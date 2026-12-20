"""Testy programu apchat (nativni okno nad ithaca::gui + CLI prikazy) a apchat-totp-helper (--ipc-stdio + okno).

@component apchat-python-tests
@purpose Overuje CLI prikazy programu apchat (status, register, device-add, approve, devices, chat, history), zamek profilu (kod 4), vychozi profil <ITHACA_CONFIG_DIR>/apchat vedle apssh, nativni okno --hidden --frames a izolovany apchat-totp-helper (--ipc-stdio a --hidden --frames).
@depends apchat-python
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import time
import unittest

import apchat  # noqa: F401  (knihovna apchat pro balicek ithaca.ap)
import device_relay
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE

RELAY, ADDRESS = device_relay.start()
SERVICE_KEY_HEX = device_relay.WORLD["service_key"]
PROGRAM = os.environ.get("APCHAT_PROGRAM", "")
TOTP_HELPER_PROGRAM = os.environ.get("APCHAT_TOTP_HELPER_PROGRAM", "")
TEST_HOOKS_ENABLED = os.environ.get("APCHAT_TEST_HOOKS_ENABLED", "0") in ("1", "ON", "TRUE", "true")
EMAIL = "tomas@example.test"
LIMIT = 30.0


class ProgramAndWindowFlow(unittest.TestCase):
    def setUp(self):
        if not PROGRAM or not os.path.isfile(PROGRAM):
            self.fail("APCHAT_PROGRAM does not point to the built apchat program: %r" % PROGRAM)
        self.folder = tempfile.TemporaryDirectory(prefix="apchat-prog-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)

    def tearDown(self):
        self.assertEqual(RELAY.failures, [])

    def profile(self, name: str) -> str:
        return os.path.join(self.folder.name, name)

    def base_env(self, extra: dict | None = None) -> dict:
        env = dict(os.environ, APSSH_TEST_ROOT_FILE=str(TEST_ROOT_FILE))
        env.pop("APSSH_LANGUAGE", None)
        env["AP_REALM"] = device_relay.WORLD["realm"]
        if extra:
            env.update(extra)
        return env

    def run_cli(self, *args: str, stdin_text: str | None = None, env_extra: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PROGRAM, *args],
            input=stdin_text.encode("utf-8") if stdin_text is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=self.base_env(env_extra),
            timeout=LIMIT,
            check=False,
        )

    def test_cli_registration_pairing_notes_history_and_profile_lock(self):
        pc_prof = self.profile("pc")
        nb_prof = self.profile("nb")

        # 1. status na novem profilu bez spojeni.
        st0 = self.run_cli("--profile", pc_prof, "--name", "pc-chat", "status")
        self.assertEqual(st0.returncode, 0, st0.stdout.decode("utf-8", "replace"))
        self.assertIn("unregistered", st0.stdout.decode("utf-8", "replace"))

        if not TEST_HOOKS_ENABLED:
            # V produkcnim Release buildu (H-11) MUSI byt APSSH_TEST_ROOT_FILE ignorovano
            # a --hidden / --frames zakazano!
            reg_rel = self.run_cli("--profile", pc_prof, "--relay", ADDRESS, "--pin", SERVICE_KEY_HEX,
                                   "register", EMAIL, stdin_text=REGISTRATION_TOTP + "\n")
            self.assertNotEqual(reg_rel.returncode, 0)
            self.assertNotIn("APSSH_TEST_ROOT_FILE", reg_rel.stdout.decode("utf-8", "replace"))

            from ithaca import ap
            held = ap.Device(nb_prof)
            try:
                locked = self.run_cli("--profile", nb_prof, "status")
                self.assertEqual(locked.returncode, 4, locked.stdout.decode("utf-8", "replace"))
            finally:
                held.free()
            return

        # 2. register prvniho zarizeni s Zero-TOFU --pin (kod ze stdin, v test-hooks rezimu).
        reg = self.run_cli("--profile", pc_prof, "--relay", ADDRESS, "--pin", SERVICE_KEY_HEX,
                           "register", EMAIL, stdin_text=REGISTRATION_TOTP + "\n")
        self.assertEqual(reg.returncode, 0, reg.stdout.decode("utf-8", "replace"))
        self.assertIn("Account created:", reg.stdout.decode("utf-8", "replace"))

        # 3. device-add druheho zarizeni + soubezne approve na prvnim zarizeni.
        approve_out: list[subprocess.CompletedProcess] = []

        def run_approver():
            res = self.run_cli("--profile", pc_prof, "--wait", "20", "approve", stdin_text="y\n")
            approve_out.append(res)

        approver = threading.Thread(target=run_approver, daemon=True)
        approver.start()
        time.sleep(0.4)

        add_res = self.run_cli("--profile", nb_prof, "--relay", ADDRESS, "--pin", SERVICE_KEY_HEX,
                               "--name", "notebook-chat", "device-add", EMAIL,
                               stdin_text=DEVICE_ADD_TOTP + "\ny\n")
        approver.join(LIMIT)
        self.assertEqual(add_res.returncode, 0, add_res.stdout.decode("utf-8", "replace"))
        self.assertEqual(len(approve_out), 1)
        self.assertEqual(approve_out[0].returncode, 0, approve_out[0].stdout.decode("utf-8", "replace"))

        # 4. devices, chat on, chat notes a history notes (nad v2 ulozistem!).
        devs = self.run_cli("--profile", pc_prof, "devices")
        self.assertEqual(devs.returncode, 0, devs.stdout.decode("utf-8", "replace"))
        self.assertIn("pc-chat", devs.stdout.decode("utf-8", "replace"))
        self.assertIn("notebook-chat", devs.stdout.decode("utf-8", "replace"))

        on_res = self.run_cli("--profile", pc_prof, "chat", "on")
        self.assertEqual(on_res.returncode, 0, on_res.stdout.decode("utf-8", "replace"))

        # Posleme zpravu do Poznamek (bez druheho beziciho procesu skonci kodem 5 = nedoruceno v limitu, ale ulozeno).
        send_res = self.run_cli("--profile", pc_prof, "--timeout", "1", "chat", "notes", "--", "Ahoj z CLI testu")
        self.assertIn(send_res.returncode, (0, 5), send_res.stdout.decode("utf-8", "replace"))

        hist = self.run_cli("--profile", pc_prof, "history", "notes", "--limit", "10")
        self.assertEqual(hist.returncode, 0, hist.stdout.decode("utf-8", "replace"))
        self.assertIn("Ahoj z CLI testu", hist.stdout.decode("utf-8", "replace"))

        # Log neobsahuje plaintext zpravy.
        with open(os.path.join(pc_prof, "ap.log"), encoding="utf-8", errors="replace") as f:
            self.assertNotIn("Ahoj z CLI testu", f.read())

        # 5. Zamek profilu: druhy proces nad otevrenym profilem skonci navratovym kodem 4.
        from ithaca import ap
        held = ap.Device(nb_prof)
        try:
            locked = self.run_cli("--profile", nb_prof, "status")
            self.assertEqual(locked.returncode, 4, locked.stdout.decode("utf-8", "replace"))
            locked_win = self.run_cli("--profile", nb_prof, "--no-connect", "--hidden", "--frames", "2", "window")
            self.assertEqual(locked_win.returncode, 4, locked_win.stdout.decode("utf-8", "replace"))
        finally:
            held.free()

    def test_own_default_profile_and_native_window_frames(self):
        config_dir = self.profile("config")
        os.makedirs(config_dir)

        # Vychozi profil lezi v <ITHACA_CONFIG_DIR>/apchat, ne v koreni <ITHACA_CONFIG_DIR> (kde bezi apssh).
        st = self.run_cli("status", env_extra={"ITHACA_CONFIG_DIR": config_dir})
        self.assertEqual(st.returncode, 0, st.stdout.decode("utf-8", "replace"))
        self.assertTrue(os.path.isfile(os.path.join(config_dir, "apchat", "ap.device.json")))
        self.assertFalse(os.path.exists(os.path.join(config_dir, "ap.device.json")))

        gui_prof = self.profile("gui_prof")
        win = self.run_cli("--profile", gui_prof, "--no-connect", "--hidden", "--frames", "3", "gui",
                           env_extra={"ITHACA_CONFIG_DIR": config_dir})
        out_txt = win.stdout.decode("utf-8", "replace")
        if TEST_HOOKS_ENABLED:
            if "Unsupported" not in out_txt and "cannot open" not in out_txt.lower():
                self.assertEqual(win.returncode, 0, out_txt)
            self.assertTrue(os.path.isfile(os.path.join(gui_prof, "ap.device.json")))
        else:
            # V Release buildu (H-11) musi byt test-capture priznak --hidden striktne odmitnut!
            self.assertNotEqual(win.returncode, 0, out_txt)

    def test_totp_helper_ipc_stdio_isolation(self):
        if not TOTP_HELPER_PROGRAM or not os.path.isfile(TOTP_HELPER_PROGRAM):
            self.fail("APCHAT_TOTP_HELPER_PROGRAM neni nastaven: %r" % TOTP_HELPER_PROGRAM)

        vault_path = os.path.join(self.folder.name, "totp_dir", "ipc.totp.vault")
        requests = "\n".join([
            json.dumps({"cmd": "status", "id": 1}),
            json.dumps({"cmd": "unlock", "pin": "123456", "id": 2}),
            json.dumps({"cmd": "add_uri", "uri": "otpauth://totp/X:a@example.test?secret=JBSWY3DPEHPK3PXP", "id": 3}),
            json.dumps({"cmd": "store_gateway_totp", "host": "relay.example.test", "account": "a@example.test", "secret": "JBSWY3DPEHPK3PXP", "id": 4}),
            json.dumps({"cmd": "autofill_code", "host": "relay.example.test", "account": "a@example.test", "id": 5}),
            json.dumps({"cmd": "verify_code", "code": "123456", "now_sec": 1000, "id": 6}),
            json.dumps({"cmd": "lock", "id": 7}),
        ]) + "\n"

        proc = subprocess.run(
            [TOTP_HELPER_PROGRAM, "--vault", vault_path, "--ipc-stdio"],
            input=requests.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=LIMIT,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        lines = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 7)

        # 1. status -> ok=True, initialized=False, exists=False, unlocked=False, zadne seedy.
        self.assertEqual((lines[0]["id"], lines[0]["ok"], lines[0]["initialized"], lines[0]["unlocked"]),
                         (1, True, False, False))
        # 2..6. PIN, add_uri, operace nad zamcenym trezorem i now_sec jsou v IPC odmitnuty!
        self.assertFalse(lines[1]["ok"])
        self.assertFalse(lines[2]["ok"])
        self.assertFalse(lines[3]["ok"])
        self.assertFalse(lines[4]["ok"])
        self.assertFalse(lines[5]["ok"])
        # 7. lock -> ok=True, unlocked=False.
        self.assertEqual((lines[6]["id"], lines[6]["ok"], lines[6]["unlocked"]), (7, True, False))

        # Single-instance FileLock (H-13): soubezna druha instance nad stejnou slozkou trezoru selze fail-closed!
        holder = subprocess.Popen(
            [TOTP_HELPER_PROGRAM, "--vault", vault_path, "--ipc-stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert holder.stdin is not None and holder.stdout is not None
            holder.stdin.write((json.dumps({"cmd": "status", "id": 10}) + "\n").encode("utf-8"))
            holder.stdin.flush()
            first_reply = json.loads(holder.stdout.readline().decode("utf-8"))
            self.assertTrue(first_reply["ok"])

            second = subprocess.run(
                [TOTP_HELPER_PROGRAM, "--vault", vault_path, "--ipc-stdio"],
                input=(json.dumps({"cmd": "status", "id": 11}) + "\n").encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10.0,
                check=False,
            )
            self.assertNotEqual(second.returncode, 0)
        finally:
            if holder.stdin:
                holder.stdin.close()
            holder.wait(timeout=10.0)


if __name__ == "__main__":
    unittest.main()
