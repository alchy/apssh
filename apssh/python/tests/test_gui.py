"""Testy nativniho okna `apssh gui` (ithaca::gui) a spojeni pres autentizovanou HTTP proxy.

@component apssh-python-tests
@purpose Test nativniho C++20 okna `apssh gui --hidden --frames 3`, ulozeni PNG snimku pres `--screenshot`, zamku profilu, pripojeni k relay brane i pruchodu pres autentizovanou HTTP CONNECT proxy bez uniku tajemstvi do logu.
@depends ap-python, apssh_app-python
"""
from __future__ import annotations

import base64
import os
import socket
import struct
import subprocess
import tempfile
import threading
import unittest

import apssh_app
import device_relay
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE
from test_device import Watch, wait_until

RELAY, ADDRESS = device_relay.start()
SERVICE_KEY = device_relay.WORLD["service_key"]
SERVICE_KEY_BYTES = bytes.fromhex(SERVICE_KEY)
PROGRAM = os.environ.get("APSSH_PROGRAM", "")
EMAIL = "uzivatel@relay.example.test"
TEST_PASSWORD = "zkusebni-heslo-gui-1"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


class BasicProxy:
    """Zkusebni HTTP CONNECT proxy: vyzaduje Basic autentizaci a tuneluje pouze na 127.0.0.1."""

    PASSWORD = "heslo-proxy-tajne"

    def __init__(self):
        self.expected = "Basic " + base64.b64encode(("jan:" + self.PASSWORD).encode("utf-8")).decode("ascii")
        self.tunnels = 0
        self.refused = 0
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    def serve(self, client):
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    part = client.recv(4096)
                    if not part:
                        return
                    data += part
                head, data = data.split(b"\r\n\r\n", 1)
                lines = head.decode("latin-1").split("\r\n")
                if ("Proxy-Authorization: " + self.expected) in lines:
                    break
                self.refused += 1
                client.sendall(b'HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic realm="t"\r\nContent-Length: 2\r\n\r\nno')
            port = int(lines[0].split()[1].rsplit(":", 1)[1])
            target = socket.create_connection(("127.0.0.1", port))
            self.tunnels += 1
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            threading.Thread(target=self.pipe, args=(target, client), daemon=True).start()
            self.pipe(client, target)
        except OSError:
            pass

    @staticmethod
    def pipe(source, sink):
        try:
            while True:
                part = source.recv(65536)
                if not part:
                    break
                sink.sendall(part)
        except OSError:
            pass
        for one in (source, sink):
            try:
                one.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        self.server.close()


class NativeGuiTests(unittest.TestCase):
    def setUp(self):
        if not PROGRAM or not os.path.isfile(PROGRAM):
            self.fail("APSSH_PROGRAM does not point to the built apssh program: %r" % PROGRAM)
        self.folder = tempfile.TemporaryDirectory(prefix="apssh-native-gui-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)

    def tearDown(self):
        self.assertEqual(RELAY.failures, [])

    def profile(self, name: str) -> str:
        return os.path.join(self.folder.name, name)

    def run_cli(self, profile_name: str, *arguments: str, extra_env: dict | None = None,
                stdin_text: str = "") -> subprocess.CompletedProcess:
        env = dict(os.environ, APSSH_TEST_ROOT_FILE=str(TEST_ROOT_FILE), APSSH_TEST_SOFTWARE_KEYS="1")
        env.pop("ITHACA_CONFIG_DIR", None)
        env.pop("APSSH_TEST_ACCESS_PASSWORD", None)
        env.pop("APSSH_PROXY_PASSWORD", None)
        env.pop("APSSH_LANGUAGE", None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [PROGRAM, "--profile", self.profile(profile_name), *arguments],
            input=stdin_text.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=60,
            check=False,
        )

    def test_native_gui_hidden_frames_screenshot_and_profile_lock(self):
        screenshot_path = os.path.join(self.folder.name, "apssh-gui.png")
        proc = self.run_cli(
            "pc",
            "--relay", "relay.example.test",
            "--name", "PC-pracovna",
            "--lang", "cs",
            "gui",
            "--no-connect",
            "--hidden",
            "--frames", "3",
            "--screenshot", screenshot_path,
        )
        out_text = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, out_text)
        self.assertTrue(os.path.isfile(screenshot_path), "screenshot PNG was not created")
        with open(screenshot_path, "rb") as f:
            png_data = f.read(32)
        self.assertTrue(png_data.startswith(PNG_MAGIC))
        width, height = struct.unpack(">II", png_data[16:24])
        self.assertGreaterEqual(width, 920)
        self.assertGreaterEqual(height, 600)

        # Nastaveni z prikazove radky bylo ulozeno do profilu.
        with apssh_app.Device(self.profile("pc")) as dev:
            st = dev.status()
            self.assertEqual(st.settings.relay, "relay.example.test")
            self.assertEqual(st.settings.name, "PC-pracovna")
            self.assertEqual(st.settings.language, "cs")

            # Zamek profilu: bezici Device drzi profil, dalsi `apssh gui` skonci s kodem 4.
            locked = self.run_cli("pc", "gui", "--no-connect", "--hidden", "--frames", "3")
            self.assertEqual(locked.returncode, 4)

    def test_native_gui_connects_to_relay_and_proxy_keeps_secrets_clean(self):
        proxy = BasicProxy()
        self.addCleanup(proxy.close)

        # 1. Nativni `apssh gui --hidden --frames 6` se pripoji k testovacimu relay pres autentizovanou proxy.
        proc = self.run_cli(
            "gui-node",
            "--relay", ADDRESS,
            "--service-key", SERVICE_KEY,
            "--realm", device_relay.WORLD["realm"],
            "--name", "Stanice-GUI",
            "--proxy", f"jan@127.0.0.1:{proxy.port}",
            "gui",
            "--hidden",
            "--frames", "6",
            extra_env={
                "APSSH_PROXY_PASSWORD": BasicProxy.PASSWORD,
                "APSSH_TEST_ACCESS_PASSWORD": TEST_PASSWORD,
            },
        )
        combined = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, combined)
        self.assertIn("TEST verifier", combined)
        self.assertNotIn(BasicProxy.PASSWORD, combined)
        self.assertNotIn(TEST_PASSWORD, combined)
        self.assertGreaterEqual(proxy.tunnels, 1)

        log_path = os.path.join(self.profile("gui-node"), "ap.log")
        if os.path.isfile(log_path):
            with open(log_path, encoding="utf-8", errors="replace") as f:
                log_content = f.read()
            self.assertNotIn(BasicProxy.PASSWORD, log_content)
            self.assertNotIn(TEST_PASSWORD, log_content)

        # 2. Kompletni registrace, parovani a vzdaleny prikaz pres Python API a CLI exec pres stejnou proxy.
        transport = {"test_root": TEST_ROOT_FILE.read_bytes(), "connect_timeout_ms": 5000, "open_timeout_ms": 8000}
        with apssh_app.Device(
            self.profile("pc-target"),
            relay=ADDRESS,
            realm=device_relay.WORLD["realm"],
            name="PC-target",
            transport=transport,
            primary_service_key_pin=SERVICE_KEY_BYTES,
        ) as pc, apssh_app.Device(
            self.profile("mac-caller"),
            relay=ADDRESS,
            realm=device_relay.WORLD["realm"],
            name="Mac-caller",
            transport=transport,
            primary_service_key_pin=SERVICE_KEY_BYTES,
        ) as mac:
            pc_watch, mac_watch = Watch(pc), Watch(mac)
            pc.connect_and_wait(20000)
            pc.register_account(EMAIL)
            pc_watch.wait("registration_email_confirmed")
            pc.complete_registration(REGISTRATION_TOTP)
            pc_watch.wait("registration_completed")

            mac.connect_and_wait(20000)
            mac.request_device_add(EMAIL)
            mac_watch.wait("device_add_started")
            mac.confirm_device_add(DEVICE_ADD_TOTP)
            mac_watch.wait("pairing_code_ready")
            req = pc_watch.wait("device_add_requested")
            mac.confirm_pairing_code()
            pc.approve_device_add(req.pairing_id)
            mac_watch.wait("device_add_completed")
            wait_until(lambda: len(mac.online_devices()) == 1, "target online")

            if apssh_app.access_available():
                with apssh_app.AccessService.for_tests(
                    pc, TEST_PASSWORD, allow_exec=True, auto_accept=True, failure_delay_ms=0
                ):
                    mac.close()
                    exec_proc = self.run_cli(
                        "mac-caller",
                        "--proxy", f"jan@127.0.0.1:{proxy.port}",
                        "exec", "PC-target", "--", "echo", "apssh-proxy-ok",
                        extra_env={"APSSH_PROXY_PASSWORD": BasicProxy.PASSWORD},
                        stdin_text=TEST_PASSWORD + "\n",
                    )
                    self.assertEqual(exec_proc.returncode, 0, exec_proc.stderr.decode("utf-8", "replace"))
                    self.assertIn(b"apssh-proxy-ok", exec_proc.stdout)
                    self.assertNotIn(BasicProxy.PASSWORD.encode(), exec_proc.stdout + exec_proc.stderr)
                    self.assertGreaterEqual(proxy.tunnels, 2)


if __name__ == "__main__":
    unittest.main()
