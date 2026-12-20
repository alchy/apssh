"""Radkovy program apssh: cely prubeh dvou zarizeni nad skutecnou siti.

@component apssh-python-tests
@purpose Test radkoveho programu apssh proti malemu relay na 127.0.0.1: registrace, pridani zarizeni se schvalenim, seznam, relace s 1 MiB, prejmenovani, odvolani, navratove kody a jazyk textu.
@depends -

Protistrana: device_relay.DeviceRelay knihovny (python/tests/apssh_api v ithaca-lib, na PYTHONPATH)
za testovacim serverem TLS + WebSocket. Program dostava kody a potvrzeni standardnim vstupem.
Cesta k programu je v promenne APSSH_PROGRAM (registrace testu v apssh/CMakeLists.txt).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

import device_relay
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE
from test_device import wait_until

RELAY, ADDRESS = device_relay.start()
REALM = device_relay.WORLD["realm"]   # zkusebni relay a podepsane seznamy fixtur jsou v tomto realmu, ne ve vychozim realmu apssh
SERVICE_KEY = device_relay.WORLD["service_key"]
EMAIL = "uzivatel@relay.example.test"


PROGRAM = os.environ.get("APSSH_PROGRAM", "")


class ProgramFlow(unittest.TestCase):
    """Radkovy program apssh jako podproces: kody a potvrzeni dostava standardnim vstupem."""

    def setUp(self):
        if not PROGRAM or not os.path.isfile(PROGRAM):
            self.fail("APSSH_PROGRAM does not point to the built apssh program: %r" % PROGRAM)
        self.folder = tempfile.TemporaryDirectory(prefix="apssh-program-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)
        self.running = []

    def tearDown(self):
        for process in self.running:
            if process.poll() is None:
                process.kill()
            process.communicate()
        self.assertEqual(RELAY.failures, [])

    def start(self, profile: str, *arguments, keyboard: str = "", with_service_key: bool = True):
        environment = dict(os.environ, APSSH_TEST_ROOT_FILE=str(TEST_ROOT_FILE), APSSH_TEST_SOFTWARE_KEYS="1")
        environment.pop("ITHACA_CONFIG_DIR", None)
        cmd = [PROGRAM, "--profile", os.path.join(self.folder.name, profile), "--relay", ADDRESS]
        if with_service_key:
            cmd += ["--service-key", SERVICE_KEY]
        cmd += ["--realm", REALM, "--timeout", "30", *arguments]
        process = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
        process.stdin.write(keyboard.encode("ascii"))
        process.stdin.flush()
        self.running.append(process)
        return process

    def finish(self, process, expected: int = 0) -> str:
        try:
            output, errors = process.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            process.kill()
            output, errors = process.communicate()
            self.fail("apssh did not finish; output:\n%s\n%s" % (output.decode("utf-8", "replace"), errors.decode("utf-8", "replace")))
        self.running.remove(process)
        text = output.decode("utf-8", "replace")
        self.assertEqual(process.returncode, expected, "output:\n%s\nerrors:\n%s" % (text, errors.decode("utf-8", "replace")))
        return text

    def run_program(self, profile: str, *arguments, keyboard: str = "", expected: int = 0, with_service_key: bool = True) -> str:
        return self.finish(self.start(profile, *arguments, keyboard=keyboard, with_service_key=with_service_key), expected)

    def test_zero_tofu_rejects_unpinned_non_dns_relay_and_interactive_setup_wizard_works(self):
        # H-01: Pripojeni k 127.0.0.1 bez --service-key a bez DNS TXT zaznamu selze fail-closed (kod 3).
        self.run_program("unpinned", "status", expected=3, with_service_key=False)

        # H-01 / C-07: Interaktivni `apssh setup` (1: novy ucet R1, 2: pridani druheho zarizeni R2).
        setup_email = "setup-wizard@relay.example.test"
        r1_out = self.run_program(
            "setup-a",
            "setup",
            keyboard=f"1\n{setup_email}\nSetup-Primary\n{REGISTRATION_TOTP}\n",
        )
        self.assertIn("Step 1/4", r1_out)
        self.assertIn("Step 2/4", r1_out)
        self.assertIn("Step 3/4", r1_out)
        self.assertIn("no built-in TOTP vault", r1_out)
        self.assertIn("Step 4/4", r1_out)
        self.assertIn("Setup-Primary", r1_out)
        self.assertIn("device_id:", r1_out)

        online_before = set(RELAY.online)
        approver = self.start("setup-a", "approve", keyboard="y\n")
        wait_until(lambda: len(RELAY.online - online_before) >= 1, "setup-a approver online")
        r2_out = self.run_program(
            "setup-b",
            "setup",
            keyboard=f"2\n{setup_email}\nSetup-Secondary\n{DEVICE_ADD_TOTP}\ny\n",
        )
        self.finish(approver)
        self.assertIn("Setup complete.", r2_out)
        self.assertIn("Setup-Secondary", r2_out)
        self.assertIn("device_id:", r2_out)

    def test_whole_flow_with_the_program(self):
        online_before = set(RELAY.online)

        def newly_online(count: int):
            return lambda: len(RELAY.online - online_before) >= count

        # Registrace: kod z telefonu jde klavesnici (zde rourou), nikdy argumentem.
        output = self.run_program("a", "--name", "PC-pracovna", "register", EMAIL, keyboard=REGISTRATION_TOTP + "\n")
        self.assertIn("Account created", output)
        self.assertNotIn(REGISTRATION_TOTP, output)
        status = self.run_program("a", "status")
        self.assertIn("registered", status)
        self.assertIn("PC-pracovna", status)

        # Pridani druheho zarizeni: schvalujici pocitac ceka na zadost, nove zarizeni zada kod a potvrdi parovaci kod.
        approver = self.start("a", "approve", keyboard="a\n")
        wait_until(newly_online(1), "the approving computer is online")
        added = self.run_program("b", "--name", "PC-druhy", "device-add", EMAIL, keyboard=DEVICE_ADD_TOTP + "\na\n")
        approved = self.finish(approver)
        self.assertIn("This device is in the account", added)
        self.assertIn("The device has been added", approved)

        def code_lines(text: str) -> list:
            lines = text.splitlines()
            start = next(index for index, line in enumerate(lines) if "Pairing code" in line)
            return [line.strip() for line in lines[start + 1:start + 5] if line.startswith("    ")]

        self.assertTrue(code_lines(added))
        self.assertEqual(code_lines(added), code_lines(approved))        # obe strany ukazuji stejny parovaci kod

        devices = self.run_program("b", "devices")
        self.assertIn("PC-pracovna", devices)
        self.assertIn("PC-druhy", devices)

        # Relace: jedna strana nasloucha a vraci data, druha posle 1 MiB a zmeri.
        wait_until(lambda: not (RELAY.online - online_before), "previous commands are offline")
        listener = self.start("a", "listen", "--once")
        wait_until(newly_online(1), "the listening computer is online")
        measured = self.run_program("b", "connect", "PC-pracovna", "--size", str(1 << 20))
        self.assertIn("direct ", measured)   # obe zarizeni na jednom pocitaci: prima cesta vyjde
        self.assertIn("%d B, the data match" % (1 << 20), measured)
        self.assertIn("returned %d B" % (1 << 20), self.finish(listener))

        # Prejmenovani a odvolani; odvolane zarizeni se uz nespoji.
        self.assertIn("has a new name", self.run_program("a", "rename", "PC-druhy", "Notebook"))
        self.assertIn("Notebook", self.run_program("a", "devices"))
        self.run_program("a", "revoke", "Notebook", keyboard="n\n", expected=1)      # bez potvrzeni se nic nestane
        self.assertIn("has been revoked", self.run_program("a", "revoke", "Notebook", "--yes"))
        self.assertNotIn("Notebook", self.run_program("a", "devices"))
        listener = self.start("a", "listen", "--once", "--wait", "20")
        wait_until(newly_online(1), "the listening computer is online again")
        refused = self.start("b", "connect", "PC-pracovna", "--size", "16")
        self.assertNotEqual(refused.wait(90), 0)
        self.running.remove(refused)
        refused.communicate()
        listener.kill()

        # Spatne pouziti ma vlastni navratovy kod.
        self.run_program("a", "nonsense", expected=2)

        # Jazyk: vychozi anglictina, --lang cs prepne texty a ulozi se do profilu; stroji ctene
        # hodnoty (jmeno stavu) zustavaji. Anglictinu vrati --lang en.
        czech = self.run_program("a", "--lang", "cs", "status")
        self.assertIn("účet:", czech)
        self.assertIn("registered", czech)
        self.assertIn("účet:", self.run_program("a", "status"))
        self.assertIn("account:", self.run_program("a", "--lang", "en", "status"))


if __name__ == "__main__":
    unittest.main()
