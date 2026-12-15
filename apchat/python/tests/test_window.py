"""Program apchat proti malemu relay na 127.0.0.1: okno (API stranky), dva profily, vlastni profil vedle apssh.

@component apchat-python-tests
@purpose Test programu apchat: ochrana stranky (token, CSP), zalozeni uctu a pridani druheho zarizeni pres API okna, schvaleni v seznamu, Poznamky mezi dvema profily s dorucenim, zamek nastaveni po pripojeni, "pise" po konci relace, vypnuty chat po restartu, spoustec prohlizece, zamek profilu, vychozi profil v podslozce apchat (vedle profilu apssh) a texty bez obsahu zprav v logu.
@depends apchat-python
"""
from __future__ import annotations

import http.client
import json
import os
import queue
import re
import signal
import subprocess
import tempfile
import threading
import time
import unittest

import apchat  # noqa: F401  (knihovna apchat pro balicek ithaca.ap)
import device_relay
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE

RELAY, ADDRESS = device_relay.start()
PROGRAM = os.environ.get("APCHAT_PROGRAM", "")
EMAIL = "tomas@firma.cz"
LIMIT = 30.0
URL_LINE = re.compile(r"(?:window running at|okno běží na) http://127\.0\.0\.1:(\d+)/#token=([A-Za-z0-9_-]+)")


def wait_until(condition, what: str, timeout: float = LIMIT):
    deadline = time.monotonic() + timeout
    while True:
        result = condition()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise AssertionError("did not happen: " + what)
        time.sleep(0.1)


class Window:
    """Jeden program `apchat window` v podprocesu: port, token a pozadavky na jeho API."""

    def __init__(self, *arguments: str, environment: dict | None = None, expect_start: bool = True):
        env = dict(os.environ, APSSH_TEST_ROOT_FILE=str(TEST_ROOT_FILE))
        env.pop("APSSH_LANGUAGE", None)
        env["AP_REALM"] = device_relay.WORLD["realm"]   # zkusebni relay a fixtury jsou v tomto realmu, ne ve vychozim realmu apchat
        env.update(environment or {})
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        self.process = subprocess.Popen([PROGRAM, *arguments, "window", "--no-browser"], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, creationflags=flags)
        self.lines = []
        found = queue.Queue()

        def read():
            for raw in self.process.stdout:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                self.lines.append(line)
                match = URL_LINE.search(line)
                if match:
                    found.put(match.groups())
            found.put(None)

        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()
        self.port, self.token = 0, ""
        if expect_start:
            try:
                result = found.get(timeout=LIMIT)
            except queue.Empty:
                result = None
            if result is None:
                self.kill()
                raise AssertionError("apchat window did not start:\n" + self.output())
            self.port, self.token = int(result[0]), result[1]

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d/#token=%s" % (self.port, self.token)

    def request(self, method: str, path: str, body=None, token: bool = True):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        sent = {"Host": "127.0.0.1:%d" % self.port}
        if token:
            sent["Authorization"] = "Bearer " + self.token
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            sent["Content-Type"] = "application/json"
        try:
            connection.request(method, path, body=raw, headers=sent)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def state(self) -> dict:
        status, _, data = self.request("GET", "/api/state")
        assert status == 200, data
        return json.loads(data)

    def act(self, name: str, body=None, expect: int = 200) -> dict:
        status, _, data = self.request("POST", "/api/" + name, body if body is not None else {})
        assert status == expect, (name, status, data.decode("utf-8", "replace"))
        return json.loads(data)

    def output(self) -> str:
        return "\n".join(self.lines)

    def interrupt(self) -> int:
        if self.process.poll() is None:
            self.process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
        try:
            return self.process.wait(30)
        except subprocess.TimeoutExpired:
            self.kill()
            raise AssertionError("apchat did not end after Ctrl+C:\n" + self.output())

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.reader.join(5)
        self.process.stdout.close()


def register_pair(first: Window, second: Window) -> None:
    """Prvni okno zalozi ucet, druhe se prida a prvni ho schvali - vse pres API stranky jako uzivatel."""
    first.act("register", {"email": EMAIL})
    wait_until(lambda: first.state()["device"]["pending"] == "registration_waiting_code", "registration code step")
    first.act("register/code", {"code": REGISTRATION_TOTP})
    wait_until(lambda: first.state()["device"]["registration"] == "registered", "first registered")
    second.act("device-add", {"email": EMAIL})
    wait_until(lambda: second.state()["device"]["pending"] == "device_add_waiting_code", "device add code step")
    second.act("device-add/code", {"code": DEVICE_ADD_TOTP})
    wait_until(lambda: second.state()["device"]["pending"] == "device_add_waiting_pairing", "pairing step")
    requests = wait_until(lambda: first.state()["requests"], "request in the list")
    # Parovaci kod je na obou stranach stejny.
    assert requests[0]["pairing_code"] == second.state()["device"]["pairing_code"]
    second.act("device-add/confirm")
    first.act("approve", {"pairing_id": requests[0]["pairing_id"]})
    wait_until(lambda: second.state()["device"]["registration"] == "registered", "second registered")


class WindowFlow(unittest.TestCase):
    def setUp(self):
        if not PROGRAM or not os.path.isfile(PROGRAM):
            self.fail("APCHAT_PROGRAM does not point to the built apchat program: %r" % PROGRAM)
        self.folder = tempfile.TemporaryDirectory(prefix="apchat-window-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)
        self.started = []

    def tearDown(self):
        for window in self.started:
            window.kill()
        self.assertEqual(RELAY.failures, [])

    def window(self, *arguments: str, **options) -> Window:
        running = Window(*arguments, **options)
        self.started.append(running)
        return running

    def profile(self, name: str) -> str:
        return os.path.join(self.folder.name, name)

    def test_two_profiles_notes_delivery_and_clean_log(self):
        pc = self.window("--profile", self.profile("pc"), "--relay", ADDRESS, "--name", "pc-chat")
        nb = self.window("--profile", self.profile("nb"), "--relay", ADDRESS, "--name", "notebook-chat", "--lang", "cs")
        self.assertIn("okno běží na", nb.output())
        for window in (pc, nb):
            wait_until(lambda: window.state()["device"]["connected"], "connected")
            self.assertEqual(window.state()["device"]["role"], "client")
        register_pair(pc, nb)
        for window in (pc, nb):
            wait_until(lambda: window.state()["chat"]["enabled"], "chat on after joining the account")
        notes = pc.state()["notes_id"]
        self.assertEqual(notes, nb.state()["notes_id"])
        nb_id = nb.state()["device"]["device_id"]
        wait_until(lambda: any(d["device_id"] == nb_id and d["online"] and d["chat"] for d in pc.state()["devices"]), "nb online")

        sent = pc.act("chat/send", {"conversation_id": notes, "text": "Ahoj z pc <b>tučně</b>"})
        self.assertTrue(sent["own"])
        wait_until(lambda: any(m["text"] == "Ahoj z pc <b>tučně</b>" for m in
                               nb.act("chat/history", {"conversation_id": notes})["messages"]), "nb got the note")
        wait_until(lambda: pc.act("chat/history", {"conversation_id": notes})["messages"][-1]["delivered_to"] == [nb_id],
                   "delivered to nb")
        nb.act("chat/send", {"conversation_id": notes, "text": "Odpověď z notebooku"})
        wait_until(lambda: len(pc.act("chat/history", {"conversation_id": notes})["messages"]) == 2, "pc got the answer")
        unread = {c["conversation_id"]: c["unread"] for c in pc.state()["conversations"]}
        self.assertEqual(unread[notes], 1)
        pc.act("chat/read", {"conversation_id": notes})
        pc.act("chat/presence", {"state": "away", "note": "na obědě"})
        wait_until(lambda: any(d.get("state") == "away" for d in nb.state()["devices"]), "nb sees the presence")
        nb.act("chat/history", {"conversation_id": "00"}, expect=400)
        nb.act("nic", expect=404)
        # Relay a jmeno po pripojeni k uctu nejdou zmenit; jazyk ano (a zustane v profilu).
        pc.act("settings", {"name": "jine-jmeno"}, expect=409)
        pc.act("settings", {"relay": "relay.example.org:443"}, expect=409)
        pc.act("settings", {"language": "cs"})
        self.assertEqual(pc.state()["device"]["language"], "cs")
        self.assertEqual(pc.state()["device"]["name"], "pc-chat")
        # "Pise" zmizi, kdyz okno protejsku skonci (relace konci, typing false uz neprijde).
        nb.act("chat/typing", {"conversation_id": notes, "active": True})
        wait_until(lambda: pc.state()["typing"], "pc sees nb typing")

        # Druhy program nad stejnym profilem skonci (zamek), okno bezi dal.
        second = self.window("--profile", self.profile("pc"), expect_start=False)
        self.assertEqual(second.process.wait(LIMIT), 4)
        self.assertIn("another process", second.output())
        pc.act("chat/enable", {"on": False})
        self.assertEqual(nb.interrupt(), 0)
        wait_until(lambda: pc.state()["typing"] == [], "typing ends with the session", 9.0)   # pod 10 s okna: zrusi ho konec relace
        self.assertEqual(pc.interrupt(), 0)
        # Okno nezapne chat, ktery uzivatel vypnul.
        again = self.window("--profile", self.profile("pc"), "--no-connect")
        self.assertFalse(again.state()["chat"]["enabled"])
        self.assertIn("okno běží na", again.output())   # jazyk z profilu (nastaveny v okne)
        self.assertEqual(again.interrupt(), 0)
        for name in ("pc", "nb"):
            with open(os.path.join(self.profile(name), "ap.log"), encoding="utf-8", errors="replace") as log:
                text = log.read()
            self.assertIn('"chat_session_opened"', text)
            self.assertNotIn("Ahoj", text)
            self.assertNotIn("Odpověď", text)

    def test_page_protection_and_own_default_profile(self):
        # Vychozi profil: <ITHACA_CONFIG_DIR>/apchat, ne profil apssh v teze slozce.
        config = self.profile("config")
        os.makedirs(config)
        window = self.window("--relay", ADDRESS, "--no-connect", environment={"ITHACA_CONFIG_DIR": config})
        self.assertTrue(os.path.isfile(os.path.join(config, "apchat", "ap.device.json")))
        self.assertFalse(os.path.exists(os.path.join(config, "ap.device.json")))
        # apssh nad svym vychozim profilem (stejna slozka konfigurace) bezi vedle: jiny zamek.
        from ithaca import ap
        beside = ap.Device(config)
        self.assertNotEqual(beside.status().device_id, bytes.fromhex(window.state()["device"]["device_id"]))
        beside.free()
        status, headers, page = window.request("GET", "/", token=False)
        self.assertEqual(status, 200)
        self.assertIn(b"app.js", page)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(window.request("GET", "/api/state", token=False)[0], 401)
        status, _, _ = window.request("POST", "/api/chat/send", {"conversation_id": "00" * 16, "text": "x"}, token=False)
        self.assertEqual(status, 401)
        self.assertEqual(window.state()["device"]["registration"], "unregistered")
        self.assertEqual(window.interrupt(), 0)


if __name__ == "__main__":
    unittest.main()
