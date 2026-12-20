"""Vzdaleny pristup: prikaz na jinem zarizeni uctu (SSH uvnitr relace) pres apssh_app.Device.exec a program apssh.

@component apssh-python-tests
@purpose Test vzdaleneho pristupu proti malemu relay na 127.0.0.1: heslo jen poprve a pak povoleni, spatna hesla a blokace, ktera prezije restart sluzby, vychozi zakaz, zruseni a odvolani povoleni, program apssh exec a listen --allow-exec.
@depends ap-python, apssh_app-python

Heslo overuje POJMENOVANY TESTOVACI OVEROVAC (apssh_app.AccessService.for_tests) - skutecne heslo uctu se
v testech nepouziva nikdy a proti overovaci operacniho systemu se zadne heslo neposila (u programu
`apssh listen --allow-exec` se zkousi jen stav "cil chce heslo"). Prikazy vykonava skutecny shell
uctu (PowerShell / sh): "echo apssh-ok; exit 3" je platny v obou.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
import unittest

import apssh_app  # pred apssh: balicek apssh pak nacte knihovnu aplikace (s vzdalenym pristupem)
from ithaca import ap
import device_relay
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE
from test_device import Watch, wait_until

RELAY, ADDRESS = device_relay.start()
SERVICE_KEY_BYTES = bytes.fromhex(device_relay.WORLD["service_key"])
TRANSPORT = {"test_root": TEST_ROOT_FILE.read_bytes(), "connect_timeout_ms": 5000, "open_timeout_ms": 8000}
RECONNECT = {"first_delay_ms": 100, "max_delay_ms": 400}
EMAIL = "uzivatel@relay.example.test"
TEST_PASSWORD = "zkusebni-heslo-1"      # prijima jen testovaci overovac
WRONG_PASSWORD = "spatne-heslo-2"
COMMAND = "echo apssh-ok; exit 3"
PROGRAM = os.environ.get("APSSH_PROGRAM", "")


class Acceptor:
    """Cil: vlakno, ktere cte udalosti zarizeni a relace vzdaleneho pristupu predava sluzbe."""

    def __init__(self, device, service):
        self.device, self.service = device, service
        self.accepted = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            for event in self.device.wait_events(100):
                if event.event == "incoming_session" and event.application == "apssh":
                    self.service.accept(event.session_id)
                    self.accepted += 1

    def close(self):
        self.stop.set()
        self.thread.join()


@unittest.skipUnless(apssh_app.access_available(), "the apssh library is built without SSH (APSSH_WITH_SSH)")
class AccessFlow(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="apssh-access-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)
        self.cleanups = []
        self.running = []

    def tearDown(self):
        for process in self.running:
            if process.poll() is None:
                process.kill()
            process.communicate()
        for close in reversed(self.cleanups):
            close()
        self.assertEqual(RELAY.failures, [])

    def profile(self, name: str) -> str:
        return os.path.join(self.folder.name, name)

    def open(self, name: str) -> apssh_app.Device:
        device = apssh_app.Device(self.profile(name), transport=TRANSPORT, reconnect=RECONNECT,
                                  primary_service_key_pin=SERVICE_KEY_BYTES)
        self.cleanups.append(device.free)
        return device

    def pair(self):
        """Dve zarizeni jednoho uctu, obe pripojena: (cil "pc", volajici "mac")."""
        pc, mac = self.open("pc"), self.open("mac")
        for device, name in ((pc, "PC-pracovna"), (mac, "MacBook")):
            device.set_setting("name", name)
            device.set_setting("relay", ADDRESS)
            device.set_setting("realm", device_relay.WORLD["realm"])   # realm zkusebniho relay, ne vychozi realm apssh
        pc_seen, mac_seen = Watch(pc), Watch(mac)
        pc.connect()
        pc.wait_connected(20000)
        pc.register_account(EMAIL)
        pc_seen.wait("registration_email_confirmed")
        pc.complete_registration(REGISTRATION_TOTP)
        pc_seen.wait("registration_completed")
        mac.connect()
        mac.wait_connected(20000)
        mac.request_device_add(EMAIL)
        mac_seen.wait("device_add_started")
        mac.confirm_device_add(DEVICE_ADD_TOTP)
        mac_seen.wait("pairing_code_ready")
        request = pc_seen.wait("device_add_requested")
        mac.confirm_pairing_code()
        pc.approve_device_add(request.pairing_id)
        mac_seen.wait("device_add_completed")
        wait_until(lambda: all(record.status_known and record.online for record in mac.devices()), "both devices online")
        return pc, mac

    def serve(self, device, **options):
        """Sluzba cile s testovacim overovacem a vlakno, ktere ji predava prichozi relace."""
        service = apssh_app.AccessService.for_tests(device, TEST_PASSWORD, failure_delay_ms=0, **options)
        acceptor = Acceptor(device, service)
        self.cleanups.append(service.free)
        self.cleanups.append(acceptor.close)
        return service

    def reason(self, call) -> tuple:
        with self.assertRaises(ap.ApError) as raised:
            call()
        return raised.exception.name, raised.exception.detail

    def test_new_profile_registers_in_the_apssh_realm(self):
        device = self.open("realm")
        self.assertEqual(device.status().settings.realm, "apssh")
        device.set_setting("realm", "firma")                        # volba uzivatele (--realm) vychozi realm prebije
        self.assertEqual(device.status().settings.realm, "firma")

    def test_password_only_the_first_time_then_grant_end_and_revoke(self):
        pc, mac = self.pair()
        pc_id, mac_id = pc.status().device_id, mac.status().device_id
        service = self.serve(pc, allow_exec=True)
        info = service.info()
        self.assertEqual((info.verifier, info.verifier_test_only, info.verifier_available, info.allow_exec), ("test", True, True, True))
        self.assertTrue(info.account)
        self.assertTrue(info.host_key_fingerprint.startswith("SHA256:"))
        self.assertTrue(os.path.isfile(os.path.join(self.profile("pc"), "apssh.ssh_host_key")))

        # Bez hesla a bez povoleni: cil chce heslo. Spatne heslo je odmitnuto.
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND)), ("VerificationFailed", "password_required"))
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND, password=WRONG_PASSWORD)), ("VerificationFailed", "bad_password"))
        self.assertEqual(service.grants(), [])

        # Spravne heslo: prikaz probehne a zarizeni dostane povoleni.
        done = mac.exec(pc_id, COMMAND, password=TEST_PASSWORD)
        self.assertEqual(done.exit_status, 3)
        self.assertIn(b"apssh-ok", done.stdout)
        self.assertTrue(done.used_password)
        self.assertEqual(done.host_key_fingerprint, info.host_key_fingerprint)
        self.assertEqual([grant.device_id for grant in service.grants()], [mac_id])

        # Dalsi prikaz uz heslo nechce (a predane heslo se nepouzije).
        done = mac.exec(pc_id, COMMAND)
        self.assertEqual((done.exit_status, done.used_password), (3, False))
        # Chyba prikazu jde na stderr a navratovy kod neni nula (prikaz plati v PowerShellu i v sh).
        done = mac.exec(pc_id, "ls apssh-neexistuje-xyz", password=WRONG_PASSWORD)
        self.assertFalse(done.used_password)
        self.assertNotEqual(done.exit_status, 0)
        self.assertIn(b"apssh-neexistuje-xyz", done.stderr)
        self.assertEqual(done.stdout, b"")

        # Volajici zrusi sve povoleni: priste znovu heslo. Zruseni bez povoleni nic nedela.
        mac.end_access(pc_id)
        self.assertEqual(service.grants(), [])
        mac.end_access(pc_id)
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND)), ("VerificationFailed", "password_required"))

        # Cil povoleni odvola.
        mac.exec(pc_id, COMMAND, password=TEST_PASSWORD)
        service.revoke(mac_id)
        self.assertEqual(self.reason(lambda: service.revoke(mac_id))[0], "NotFound")
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND)), ("VerificationFailed", "password_required"))
        mac.exec(pc_id, COMMAND, password=TEST_PASSWORD)
        self.assertEqual(service.revoke_all(), 1)

        # Log obou stran nese udalosti SSH, ale zadne heslo ani prikaz.
        wait_until(lambda: service.info().connections == 0, "the target finished all sessions")
        for name, expected in (("pc", ("ssh_authenticated", "access_granted", "exec_finished", "access_ended")),
                               ("mac", ("ssh_started", "exec_started"))):
            with open(os.path.join(self.profile(name), "ap.log"), encoding="utf-8", errors="replace") as file:
                log = file.read()
            for event in expected:
                self.assertIn(event, log, name)
            for secret in (TEST_PASSWORD, WRONG_PASSWORD, "apssh-ok"):
                self.assertNotIn(secret, log, name)

    def test_three_bad_passwords_block_and_the_block_survives_a_restart(self):
        pc, mac = self.pair()
        pc_id = pc.status().device_id
        service = self.serve(pc, allow_exec=True)
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND, password=WRONG_PASSWORD)), ("VerificationFailed", "bad_password"))
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND, password=WRONG_PASSWORD)), ("VerificationFailed", "bad_password"))
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND, password=WRONG_PASSWORD)), ("Busy", "blocked:900"))
        # Behem blokace neprojde ani spravne heslo (cil ho vubec neoveruje).
        name, detail = self.reason(lambda: mac.exec(pc_id, COMMAND, password=TEST_PASSWORD))
        self.assertEqual(name, "Busy")
        self.assertRegex(detail, r"^blocked:(900|8\d\d)$")
        self.assertEqual(service.grants(), [])
        attempts = os.path.join(self.profile("pc"), "apssh.ssh_attempts.json")
        with open(attempts, encoding="utf-8") as file:
            stored = file.read()
        self.assertIn('"blocked_until"', stored)
        self.assertNotIn(WRONG_PASSWORD, stored)

        # Novy start sluzby: blokace plati dal (povoleni by se naopak ztratilo).
        self.cleanups.pop()()      # vlakno prijimani
        self.cleanups.pop()()      # sluzba
        self.serve(pc, allow_exec=True)
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND, password=TEST_PASSWORD))[0], "Busy")

    def test_remote_commands_are_denied_by_default(self):
        pc, mac = self.pair()
        pc_id = pc.status().device_id
        service = self.serve(pc)
        self.assertFalse(service.info().allow_exec)
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND, password=TEST_PASSWORD)), ("Unsupported", "policy_denied"))
        service.set_allow_exec(True)
        done = mac.exec(pc_id, COMMAND, password=TEST_PASSWORD)
        self.assertEqual(done.exit_status, 3)
        self.assertFalse(done.output_truncated)
        # Mez vystupu: zbytek se zahodi, kod prikazu plati.
        cut = mac.exec(pc_id, COMMAND, max_output_bytes=4)
        self.assertEqual((cut.exit_status, cut.output_truncated, len(cut.stdout) + len(cut.stderr)), (3, True, 4))
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND, max_output_bytes=-1))[0], "InvalidArgument")
        # Po konci prikazu nezustava na cili ani u volajiciho zadna relace (nehromadi se).
        deadline = time.monotonic() + 15
        while (pc.sessions() or mac.sessions()) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual((pc.sessions(), mac.sessions()), ([], []))
        self.assertEqual(service.info().connections, 0)

        # Vypnuti spousteni ukonci i to, co uz bezi: povoleni zmizi a bezici prikaz skonci.
        self.assertEqual(len(service.grants()), 1)
        outcome = {}

        def long_command():
            try:
                outcome["done"] = mac.exec(pc_id, "sleep 30")
            except ap.ApError as error:
                outcome["error"] = error

        runner = threading.Thread(target=long_command, daemon=True)
        runner.start()
        wait_until(lambda: service.info().connections > 0, "the long command runs on the target")
        time.sleep(0.5)
        started = time.monotonic()
        service.set_allow_exec(False)
        runner.join(20)
        self.assertFalse(runner.is_alive())
        self.assertLess(time.monotonic() - started, 15)
        self.assertNotEqual(getattr(outcome.get("done"), "exit_status", None), 0)
        self.assertEqual(service.grants(), [])
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND)), ("Unsupported", "policy_denied"))
        # Po novem zapnuti chce cil zase heslo.
        service.set_allow_exec(True)
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND)), ("VerificationFailed", "password_required"))
        # Spatne argumenty.
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, ""))[0], "InvalidArgument")
        self.assertEqual(self.reason(lambda: mac.exec(pc_id[:8], COMMAND))[0], "InvalidArgument")
        self.assertEqual(self.reason(lambda: apssh_app.AccessService.for_tests(pc, "kratke"))[0], "InvalidArgument")

    # --- program apssh ---

    def program(self, profile: str, *arguments, keyboard: str = ""):
        if not PROGRAM or not os.path.isfile(PROGRAM):
            self.fail("APSSH_PROGRAM does not point to the built apssh program: %r" % PROGRAM)
        environment = dict(os.environ, APSSH_TEST_ROOT_FILE=str(TEST_ROOT_FILE), APSSH_TEST_SOFTWARE_KEYS="1")
        environment.pop("ITHACA_CONFIG_DIR", None)
        process = subprocess.Popen([PROGRAM, "--profile", self.profile(profile), "--service-key", device_relay.WORLD["service_key"], "--realm", device_relay.WORLD["realm"], "--timeout", "30", *arguments],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
        process.stdin.write(keyboard.encode("utf-8"))
        process.stdin.close()
        self.running.append(process)
        return process

    def finish(self, process, expected: int) -> tuple:
        try:
            process.wait(timeout=90)
        except subprocess.TimeoutExpired:
            process.kill()
        output, errors = process.stdout.read(), process.stderr.read()
        process.stdout.close()
        process.stderr.close()
        self.running.remove(process)
        self.assertEqual(process.returncode, expected, "output:\n%r\nerrors:\n%s" % (output, errors.decode("utf-8", "replace")))
        return output, errors.decode("utf-8", "replace")

    def test_program_exec_against_a_target_with_the_test_verifier(self):
        pc, mac = self.pair()
        self.serve(pc, allow_exec=True)
        # Profil volajiciho prevezme program (profil smi mit otevreny jediny proces).
        self.cleanups.remove(mac.free)
        mac.free()

        # Heslo jde klavesnici (zde rourou), nikdy argumentem; navratovy kod je kod prikazu.
        output, errors = self.finish(self.program("mac", "exec", "PC-pracovna", "--", "echo", "apssh-ok;", "exit", "3",
                                                  keyboard=TEST_PASSWORD + "\n"), 3)
        self.assertIn(b"apssh-ok", output)
        self.assertIn("Password for", errors)
        self.assertNotIn(TEST_PASSWORD, errors)
        self.assertNotIn(TEST_PASSWORD.encode(), output)
        # Podruhe uz heslo nechce; --end-access povoleni zrusi.
        output, errors = self.finish(self.program("mac", "exec", "PC-pracovna", "--end-access", "--", COMMAND), 3)
        self.assertIn(b"apssh-ok", output)
        self.assertNotIn("Password for", errors)
        # Bez hesla (vstup hned konci) a bez povoleni: 255.
        output, errors = self.finish(self.program("mac", "exec", "PC-pracovna", "--", COMMAND), 255)
        self.assertEqual(output, b"")
        self.assertIn("password", errors)
        # Spatne heslo a pak spravne v jednom spojeni.
        output, errors = self.finish(self.program("mac", "exec", "PC-pracovna", "--", COMMAND,
                                                  keyboard=WRONG_PASSWORD + "\n" + TEST_PASSWORD + "\n"), 3)
        self.assertIn("The password does not match", errors)
        # Spatne pouziti a nezname zarizeni.
        self.finish(self.program("mac", "exec", "PC-pracovna"), 2)
        self.finish(self.program("mac", "exec", "Neznamy", "--", COMMAND), 255)

    def test_program_shell_against_a_target_with_the_test_verifier(self):
        pc, mac = self.pair()
        self.serve(pc, allow_exec=True)
        self.cleanups.remove(mac.free)
        mac.free()

        # Heslo a pak prikazy terminalu jdou rourou; 42 se ve vstupu nevyskytuje, takze nejde o ozvenu.
        if os.name == "nt":
            typed = "echo apssh-shell-$(40+2)\r" + "exit 4\r"
        else:
            typed = "echo apssh-shell-$((40+2))\n" + "exit 4\n"
        output, errors = self.finish(self.program("mac", "shell", "PC-pracovna", keyboard=TEST_PASSWORD + "\n" + typed), 4)
        self.assertIn(b"apssh-shell-42", output)
        self.assertIn("Password for", errors)
        self.assertNotIn(TEST_PASSWORD.encode(), output)
        self.finish(self.program("mac", "shell"), 2)
        self.finish(self.program("mac", "shell", "Neznamy"), 255)

    def test_program_listen_denies_by_default_and_asks_for_the_password_when_allowed(self):
        pc, mac = self.pair()
        pc_id = pc.status().device_id
        self.cleanups.remove(pc.free)
        pc.free()
        wait_until(lambda: pc_id not in RELAY.online, "the target device is offline")

        # listen bez --allow-exec: vzdaleny prikaz se odmitne.
        listener = self.program("pc", "listen", "--wait", "60")
        wait_until(lambda: pc_id in RELAY.online, "the listening program is online")
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND)), ("Unsupported", "policy_denied"))
        listener.kill()
        self.finish(listener, listener.wait())
        wait_until(lambda: pc_id not in RELAY.online, "the listening program is offline")

        # listen --allow-exec: po startu se zepta na pristupove heslo (dvakrat). Neshoda = konec.
        self.finish(self.program("pc", "listen", "--allow-exec", "--wait", "60", keyboard="prvni-heslo\njine-heslo\n"), 2)
        listener = self.program("pc", "listen", "--allow-exec", "--wait", "60", keyboard=TEST_PASSWORD + "\n" + TEST_PASSWORD + "\n")
        wait_until(lambda: pc_id in RELAY.online, "the listening program is online again")
        self.assertEqual(self.reason(lambda: mac.exec(pc_id, COMMAND)), ("VerificationFailed", "password_required"))
        # Heslo zvolene po startu plati (neoveruje ho operacni system).
        self.assertEqual(mac.exec(pc_id, COMMAND, password=TEST_PASSWORD)["exit_status"], 3)
        listener.kill()
        output, _ = self.finish(listener, listener.wait())
        self.assertIn("Remote commands are ALLOWED", output.decode("utf-8", "replace"))

    def test_context_managers_friendly_helpers_and_instant_revocation_e2e(self):
        """Overi `with` context managery, auto_accept, vyhledani podle jmena, ExecResult a REV-HIGH-11."""
        pc_dir, mac_dir = self.profile("ctx-pc"), self.profile("ctx-mac")
        with apssh_app.Device(
            pc_dir, relay=ADDRESS, realm=device_relay.WORLD["realm"], name="Server-Alfa",
            transport=TRANSPORT, reconnect=RECONNECT, primary_service_key_pin=SERVICE_KEY_BYTES, auto_connect=True,
        ) as pc:
            pc_watch = Watch(pc)
            pc.register_account(EMAIL)
            pc_watch.wait("registration_email_confirmed")
            pc.complete_registration(REGISTRATION_TOTP)
            pc_watch.wait("registration_completed")

            with apssh_app.Device(
                mac_dir, relay=ADDRESS, realm=device_relay.WORLD["realm"], name="Klient-Beta",
                transport=TRANSPORT, reconnect=RECONNECT, primary_service_key_pin=SERVICE_KEY_BYTES, auto_connect=True,
            ) as mac:
                mac_watch = Watch(mac)
                mac.request_device_add(EMAIL)
                mac_watch.wait("device_add_started")
                mac.confirm_device_add(DEVICE_ADD_TOTP)
                mac_watch.wait("pairing_code_ready")
                req = pc_watch.wait("device_add_requested")
                mac.confirm_pairing_code()
                pc.approve_device_add(req.pairing_id)
                mac_watch.wait("device_add_completed")
                wait_until(lambda: len(mac.online_devices()) == 1, "Server-Alfa online")

                self.assertEqual(len(pc.device_id), 32)
                self.assertEqual(len(pc.device_id_hex), 64)
                found = mac.find_device("Server-Alfa")
                self.assertEqual(found.device_id, pc.device_id)
                self.assertEqual(mac.find_device(pc.device_id_hex[:8]).device_id, pc.device_id)

                with apssh_app.AccessService.for_tests(
                    pc, TEST_PASSWORD, allow_exec=True, auto_accept=True, failure_delay_ms=0,
                ) as svc:
                    self.assertTrue(svc.accepting)
                    self.assertTrue(svc.allow_exec)

                    # Volani podle jmena zarizeni + ExecResult + exec_text + check_exit.
                    res = mac.exec("Server-Alfa", "echo ahoj-python", password=TEST_PASSWORD)
                    self.assertTrue(res.ok)
                    self.assertIn("ahoj-python", res.stdout_text)
                    self.assertEqual(res.raise_for_status(), res)

                    txt = mac.exec_text(pc.device_id_hex, "echo rychly-text")
                    self.assertIn("rychly-text", txt)

                    with self.assertRaises(apssh_app.CommandExecutionError) as cm:
                        mac.exec("Server-Alfa", COMMAND, check_exit=True)
                    self.assertEqual(cm.exception.exit_status, 3)

                    # Odvolani povoleni podle jmena zarizeni v AccessService.
                    self.assertEqual(len(svc.grants()), 1)
                    svc.revoke("Klient-Beta")
                    self.assertEqual(svc.grants(), [])

                    # Znovu ziskat grant a spustit dlouhy prikaz `sleep 30`, behem nehoz cil odvola zarizeni z uctu!
                    self.assertTrue(mac.exec("Server-Alfa", "echo znovu-grant", password=TEST_PASSWORD).ok)
                    self.assertEqual(len(svc.grants()), 1)

                    holder = {}

                    def run_long():
                        try:
                            holder["res"] = mac.exec("Server-Alfa", "sleep 30")
                        except apssh_app.ApError as exc:
                            holder["err"] = exc

                    worker = threading.Thread(target=run_long, daemon=True)
                    worker.start()
                    wait_until(lambda: svc.info().connections > 0, "long SSH command started on Server-Alfa")
                    time.sleep(0.3)

                    # REV-HIGH-11 E2E: odvolani Klient-Beta z uctu okamzite smaze grant a utne zivou SSH relaci!
                    t0 = time.monotonic()
                    pc.revoke("Klient-Beta")
                    worker.join(15.0)
                    self.assertFalse(worker.is_alive())
                    self.assertLess(time.monotonic() - t0, 12.0)
                    self.assertEqual(svc.grants(), [])
                    wait_until(lambda: svc.info().connections == 0, "revoked SSH connection closed immediately")

                self.assertTrue(svc.closed)
                self.assertFalse(svc.accepting)
            self.assertTrue(mac.closed)
        self.assertTrue(pc.closed)

        with open(os.path.join(pc_dir, "ap.log"), encoding="utf-8", errors="replace") as log_file:
            pc_log = log_file.read()
        self.assertIn('"reason":"account_revoked"', pc_log)

    def test_cross_account_contact_sessions_are_immediately_rejected_l32(self):
        """L-32: AccessService.accept() / serve() okamzite odmitne cross-account kontaktni relaci."""
        from ithaca.ap import _native as ap_native

        prev_cross = list(RELAY.realm_policy["cross_account_applications"])
        RELAY.realm_policy["cross_account_applications"] = prev_cross + ["apssh"]
        self.addCleanup(lambda: RELAY.realm_policy.__setitem__("cross_account_applications", prev_cross))

        with apssh_app.Device(
            self.profile("l32-pc"),
            relay=ADDRESS,
            realm=device_relay.WORLD["realm"],
            name="Target-Account-A",
            transport=TRANSPORT,
            reconnect=RECONNECT,
            primary_service_key_pin=SERVICE_KEY_BYTES,
            contact_applications=["apssh"],
            auto_connect=True,
        ) as pc, apssh_app.Device(
            self.profile("l32-stranger"),
            relay=ADDRESS,
            realm=device_relay.WORLD["realm"],
            name="Caller-Account-B",
            transport=TRANSPORT,
            reconnect=RECONNECT,
            primary_service_key_pin=SERVICE_KEY_BYTES,
            contact_applications=["apssh"],
            auto_connect=True,
        ) as stranger:
            pc_watch, stranger_watch = Watch(pc), Watch(stranger)
            pc.register_account("l32-account-a@relay.example.test")
            pc_watch.wait("registration_email_confirmed")
            pc.complete_registration(REGISTRATION_TOTP)
            pc_watch.wait("registration_completed")

            stranger.register_account("l32-account-b@relay.example.test")
            stranger_watch.wait("registration_email_confirmed")
            stranger.complete_registration(REGISTRATION_TOTP)
            stranger_watch.wait("registration_completed")

            def peer_record(dev) -> dict:
                st = dev.status()
                signed_list = RELAY.accounts[st.user_id]["signed_list"]
                entry = ap.core.describe_device_list(signed_list).devices[0]
                return {
                    "device_id": entry.device_id.hex(),
                    "signing_key": entry.signing_key.hex(),
                    "key_agreement_key": entry.key_agreement_key.hex(),
                    "user_fp": st.safety_code.hex(),
                }

            ap_native.check(ap_native.lib.ap_device_set_contact_peers(
                pc.pointer, *ap_native.json_argument([peer_record(stranger)])))
            ap_native.check(ap_native.lib.ap_device_set_contact_peers(
                stranger.pointer, *ap_native.json_argument([peer_record(pc)])))

            with apssh_app.AccessService.for_tests(pc, TEST_PASSWORD, allow_exec=True, failure_delay_ms=0) as svc:
                # 1. Cizi ucet otevira relaci "apssh" jako overeny kontakt -> AccessService.accept() ji okamzite odmitne!
                caller_session = stranger.connect_to(pc.device_id, "apssh", 10000)
                self.addCleanup(caller_session.free)
                incoming = pc_watch.wait("incoming_session")
                self.assertEqual(incoming.application, "apssh")
                err_name, err_detail = self.reason(lambda: svc.accept(incoming.session_id))
                self.assertEqual(err_name, "VerificationFailed")
                self.assertIn("cross-account", err_detail)
                self.assertEqual(svc.grants(), [])
                self.assertEqual(svc.info().connections, 0)
                caller_session.close()


if __name__ == "__main__":
    unittest.main()
