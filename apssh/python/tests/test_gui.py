"""Program `apssh gui`: dva programy (dva profily) proti malemu relay na 127.0.0.1, jen pres HTTP API.

@component apssh-python-tests
@purpose Test weboveho rozhrani apssh gui: odkaz s tokenem, registrace, pridani zarizeni se schvalenim, zkouska spojeni s prijetim a odmitnutim, prikaz na jinem zarizeni s testovacim overovacem (APSSH_TEST_ACCESS_PASSWORD), zamek profilu, radny konec po Ctrl+C a zadne tajemstvi v logu, vystupu ani odpovedich.
@depends ap-python, apssh_app-python

Heslo prikazu overuje TESTOVACI OVEROVAC knihovny - program ho pouzije jen s promennou prostredi
APSSH_TEST_ACCESS_PASSWORD (dostane ji jen cil "pc"). Skutecne heslo uctu se nepouziva nikdy.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import queue
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest

import apssh_app  # pred apssh: balicek apssh pak nacte knihovnu aplikace (s vzdalenym pristupem)
from ithaca import ap
import device_relay
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE

RELAY, ADDRESS = device_relay.start()
PROGRAM = os.environ.get("APSSH_PROGRAM", "")
EMAIL = "tomas@firma.cz"
TEST_PASSWORD = "zkusebni-heslo-gui-1"
PAGE_PASSWORD = "heslo-stranky-gui-3"
WRONG_PASSWORD = "spatne-heslo-gui-2"
COMMAND = "echo apssh-ok; exit 3"
LIMIT = 30.0
URL_LINE = re.compile(r"(?:interface running at|rozhraní běží na) http://127\.0\.0\.1:(\d+)/#token=([A-Za-z0-9_-]+)")


def wait_until(condition, what: str, timeout: float = LIMIT):
    deadline = time.monotonic() + timeout
    while True:
        result = condition()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise AssertionError("did not happen: " + what)
        time.sleep(0.1)


class Gui:
    """Jeden program `apssh gui` v podprocesu: port, token a pozadavky na jeho API."""

    def __init__(self, profile: str, *arguments: str, environment: dict | None = None, expect_start: bool = True):
        env = dict(os.environ, APSSH_TEST_ROOT_FILE=str(TEST_ROOT_FILE))
        env.pop("ITHACA_CONFIG_DIR", None)
        env.pop("APSSH_TEST_ACCESS_PASSWORD", None)
        env.pop("APSSH_LANGUAGE", None)
        env.update(environment or {})
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        # Bez testovaciho overovace se program po startu pta na pristupove heslo (dvakrat) a API chce prihlaseni.
        self.password = None if "APSSH_TEST_ACCESS_PASSWORD" in (environment or {}) else PAGE_PASSWORD
        self.session = ""
        self.process = subprocess.Popen([PROGRAM, "--profile", profile, "--realm", device_relay.WORLD["realm"], *arguments, "gui", "--no-browser"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        env=env, creationflags=flags)
        try:
            if self.password:
                self.process.stdin.write((self.password + "\n" + self.password + "\n").encode("utf-8"))
            self.process.stdin.close()
        except OSError:
            pass   # program uz skoncil (zamceny profil)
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
                raise AssertionError("apssh gui did not start:\n" + self.output())
            self.port, self.token = int(result[0]), result[1]
            if self.password:
                status, _, data = self.request("POST", "/api/login", {"password": self.password})
                assert status == 200, data
                self.session = json.loads(data)["session"]

    def request(self, method: str, path: str, body=None, headers=None, token: bool = True):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=150)
        sent = {"Host": "127.0.0.1:%d" % self.port}
        if token:
            sent["Authorization"] = "Bearer " + self.token
        if self.session:
            sent["X-Ap-Session"] = self.session
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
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
        """Ctrl+C (Windows: Ctrl+Break skupine procesu); vrati navratovy kod."""
        if self.process.poll() is None:
            self.process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
        try:
            return self.process.wait(30)
        except subprocess.TimeoutExpired:
            self.kill()
            raise AssertionError("apssh gui did not end after Ctrl+C:\n" + self.output())

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.reader.join(5)
        self.process.stdout.close()


class GuiFlow(unittest.TestCase):
    def setUp(self):
        if not PROGRAM or not os.path.isfile(PROGRAM):
            self.fail("APSSH_PROGRAM does not point to the built apssh program: %r" % PROGRAM)
        self.folder = tempfile.TemporaryDirectory(prefix="apssh-gui-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)
        self.started = []

    def tearDown(self):
        for gui in self.started:
            gui.kill()
        self.assertEqual(RELAY.failures, [])

    def profile(self, name: str) -> str:
        return os.path.join(self.folder.name, name)

    def gui(self, name: str, *arguments: str, **options) -> Gui:
        running = Gui(self.profile(name), *arguments, **options)
        self.started.append(running)
        return running

    def test_page_security_lock_and_clean_end(self):
        pc = self.gui("pc", "--name", "PC-pracovna", "--lang", "cs")
        self.assertIn("rozhraní běží na", pc.output())       # --lang cs: hlasky programu cesky
        status, headers, page = pc.request("GET", "/", token=False)
        self.assertEqual(status, 200)
        self.assertIn(b"app.js", page)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(pc.request("GET", "/api/state", token=False)[0], 401)
        self.assertEqual(pc.request("GET", "/api/state", headers={"Host": "relay.example.org"})[0], 421)
        self.assertEqual(pc.request("POST", "/api/connect", {}, headers={"Origin": "http://relay.example.org"})[0], 403)
        self.assertEqual(pc.request("POST", "/api/connect", {}, headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(pc.request("PUT", "/api/connect")[0], 405)
        self.assertEqual(pc.request("POST", "/api/settings", {"values": {"x": "y" * 70000}})[0], 413)
        self.assertNotIn("Access-Control-Allow-Origin", pc.request("GET", "/api/state")[1])
        # Token sam nestaci: bez prihlaseni heslem 403, spatne heslo se neprijme.
        session, pc.session = pc.session, ""
        self.assertEqual(pc.request("GET", "/api/state")[0], 403)
        self.assertEqual(pc.request("POST", "/api/login", {"password": WRONG_PASSWORD})[0], 403)
        pc.session = session
        self.assertNotIn(PAGE_PASSWORD, pc.output())
        state = pc.state()
        self.assertEqual(state["status"]["settings"]["language"], "cs")
        self.assertFalse(state["status"]["connected"])                     # bez relay se nepripojuje
        # Proud udalosti: hned prvni snimek.
        connection = http.client.HTTPConnection("127.0.0.1", pc.port, timeout=10)
        connection.request("GET", "/api/events", headers={"Host": "127.0.0.1:%d" % pc.port, "Authorization": "Bearer " + pc.token,
                                                        "X-Ap-Session": pc.session})
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertTrue(response.getheader("Content-Type").startswith("text/event-stream"))
        self.assertTrue(response.fp.readline().startswith(b"data: {"))
        connection.close()

        # Druhy program nad stejnym profilem: profil je zamceny (navratovy kod 4).
        second = self.gui("pc", expect_start=False)
        self.assertEqual(second.process.wait(30), 4, second.output())

        # Ctrl+C: radny konec s kodem 0.
        self.assertEqual(pc.interrupt(), 0, pc.output())
        self.assertIn("apssh: konec", pc.output())

    def test_page_order_of_use_wizard_and_reasons(self):
        """Poradi podle pouziti (docs/gui-flow.md): cast Pripojeni prvni, pruvodce, duvody tlacitek, varovani, zkratka ztraceneho uctu."""
        pc = self.gui("pc", "--name", "PC-pracovna", "--lang", "cs")
        _, _, html = pc.request("GET", "/", token=False)
        _, _, script = pc.request("GET", "/app.js", token=False)
        html, script = html.decode("utf-8"), script.decode("utf-8")
        # navigace: Pripojeni (service), Zarizeni, akce (soubory, tunely, spojeni, prichozi, mapa), Nastaveni
        block = script[script.index("const views = ["):]
        block = block[:block.index("];")]
        ids = re.findall(r'id: "([a-z]+)"', block)
        self.assertEqual(ids, ["service", "devices", "files", "tunnels", "sessions", "incoming", "map", "settings"])
        self.assertEqual(block.count("separator: true"), 3)
        self.assertIn('"nav.setup": "Setup"', script)
        self.assertIn('"nav.setup": "Připojení"', script)
        # pruvodce: pet kroku a jejich ovladace jsou ve strance
        for element in ("wizard", "step_1", "step_2", "step_3", "step_4", "step_5", "wiz_relay", "wiz_name", "wiz_save", "wiz_connect",
                        "wiz_create", "wiz_join", "wiz_reset", "wiz_code_matches", "setup_done", "account_reason", "add_device_reason"):
            self.assertIn('id="%s"' % element, html, element)
        self.assertNotIn("http://", html)
        # duvody zakazanych tlacitek: v obou jazycich, presne texty
        for key, en, cs in (("no_relay", "First enter the relay (step 1).", "Nejdřív zadej relay (krok 1)."),
                            ("not_connected", "First connect to the relay (step 2).", "Nejdřív se připoj k relay (krok 2)."),
                            ("connecting", "Waiting for the connection to the relay (step 2).", "Čekám na spojení s relay (krok 2)."),
                            ("add_device", "A device can be added once this device is in an account", "Zařízení lze přidat, až bude toto zařízení v účtu")):
            self.assertIn('"reason.%s": "%s' % (key, en), script)
            self.assertIn('"reason.%s": "%s' % (key, cs), script)
        self.assertIn("another operation (registration or adding) is in progress".lower(), script.lower())
        self.assertIn("Právě probíhá jiná operace", script)
        self.assertIn("function account_blocker()", script)
        # varovani pred novym zalozenim uctu je obecne (relay neprozrazuje, zda e-mail zna)
        self.assertIn("If you already have an account, choose Add to an existing account. Creating it again replaces the old account "
                      "and the other devices lose access.", script)
        self.assertIn("Pokud už účet máš, zvol „Přidat k existujícímu účtu“. Nové založení starý účet nahradí a ostatní zařízení ztratí přístup.", script)
        self.assertIn('account_button("account.use_existing"', script)
        # zkratka ztraceneho uctu: smazat ucet z profilu (account/reset) a znovu pridat
        self.assertIn("function fix_lost_account()", script)
        self.assertIn('act("account/reset")', script)
        self.assertIn('id="onboarding_reset"', html)
        # spojeni: misto slepe uliceky prikaz na prikazove radce
        self.assertIn("apssh shell &lt;device&gt;", html)
        self.assertIn('"sessions.soon_text": "The interactive terminal works on the command line:"', script)
        # stav profilu bez uctu: pruvodce se ukaze (neni v uctu, relay prazdny); registrovany ho schova (viz tok niz)
        status = pc.state()["status"]
        self.assertEqual((status["registration"], status["pending"], status["settings"]["relay"], status["connected"]),
                         ("unregistered", "none", "", False))
        self.assertIn('const setup_complete = () => S().status.registration === "registered" && S().status.pending === "none";', script)

    @unittest.skipUnless(apssh_app.access_available(), "the apssh library is built without SSH (APSSH_WITH_SSH)")
    def test_register_add_test_and_exec_through_the_api(self):
        pc = self.gui("pc", "--relay", ADDRESS, "--name", "PC-pracovna",
                      environment={"APSSH_TEST_ACCESS_PASSWORD": TEST_PASSWORD})
        mac = self.gui("mac", "--relay", ADDRESS, "--name", "MacBook")
        self.assertIn("TEST verifier", pc.output())
        wait_until(lambda: pc.state()["status"]["connected"], "pc connected")
        wait_until(lambda: mac.state()["status"]["connected"], "mac connected")
        bodies = []

        # --- registrace: spatny kod jde zadat znovu ---
        pc.act("register", {"email": EMAIL})
        state = wait_until(lambda: (lambda s: s if s["status"]["pending"] == "registration_waiting_code" else None)(pc.state()),
                           "registration waits for the code")
        self.assertEqual(state["registration_code"], device_relay.WORLD["registration_code"])
        pc.act("register/code", {"code": "000000"})
        self.assertEqual(wait_until(lambda: pc.state()["failure"], "bad code reported")["error"], "bad_code")
        pc.act("register/code", {"code": "12ab"}, expect=400)
        pc.act("register/code", {"code": REGISTRATION_TOTP})
        wait_until(lambda: pc.state()["status"]["registration"] == "registered", "pc registered")
        self.assertEqual(pc.state()["outcome"]["code"], "registration_completed")
        self.assertEqual(pc.state()["status"]["pending"], "none")      # pruvodce hotov: registrovan a nic nevisi

        # --- pridani druheho zarizeni se schvalenim ---
        mac.act("device-add", {"email": EMAIL})
        wait_until(lambda: mac.state()["status"]["pending"] == "device_add_waiting_code", "device add waits for the code")
        mac.act("device-add/code", {"code": DEVICE_ADD_TOTP})
        wait_until(lambda: mac.state()["status"]["pending"] == "device_add_waiting_pairing", "pairing code")
        requests = wait_until(lambda: pc.state()["pending_requests"], "request on pc")
        self.assertEqual(requests[0]["pairing_code"], mac.state()["status"]["pairing_code"])
        mac.act("device-add/confirm-pairing")
        pc.act("requests/approve", {"pairing_id": requests[0]["pairing_id"]})
        wait_until(lambda: mac.state()["status"]["registration"] == "registered", "mac registered")
        pc_id, mac_id = pc.state()["status"]["device_id"], mac.state()["status"]["device_id"]
        wait_until(lambda: any(d["device_id"] == pc_id and d["status_known"] and d["online"] for d in mac.state()["devices"]),
                   "pc online for mac")

        # --- cesty k relay i prima cesta (P2P): kazdy zmeri svou a posle ji druhemu (aplikace `route`, bez zadosti) ---
        wait_until(lambda: len(pc.state()["routes"]) == 2 and len(mac.state()["routes"]) == 2, "routes exchanged")
        self.assertEqual(pc.state()["routes"][mac_id]["hops"], mac.state()["routes"][mac_id]["hops"])
        self.assertIn(pc.state()["routes"][mac_id]["path"], ("none", "relay", "direct"))
        self.assertIsInstance(pc.state()["routes"][mac_id]["direct_hops"], list)
        self.assertEqual(pc.state()["pending_incoming"], [])
        self.assertEqual(pc.state()["sessions"], [])

        # --- zkouska spojeni: prijata, pak odmitnuta ---
        mac.act("devices/test", {"device_id": pc_id, "size": 128 * 1024})
        incoming = wait_until(lambda: pc.state()["pending_incoming"], "incoming session on pc")
        self.assertEqual(incoming[0]["from_device_name"], "MacBook")
        pc.act("incoming/accept", {"session_id": incoming[0]["session_id"]})
        test = wait_until(lambda: (lambda t: t if t and t["phase"] in ("done", "failed") else None)(mac.state()["tests"].get(pc_id)),
                          "test finished", timeout=90)
        self.assertEqual(test["phase"], "done", test)
        self.assertEqual(test["bytes"], 128 * 1024)
        # Po relaci je v sjednocenem snimku routes znamy stav prime cesty (direct nebo relay).
        mac_route_to_pc = mac.state()["routes"][pc_id]
        self.assertIn(mac_route_to_pc["path"], ("direct", "relay"))
        self.assertGreater(mac_route_to_pc["direct_updated_at"], 0)
        mac.act("devices/test", {"device_id": pc_id, "size": 0})
        incoming = wait_until(lambda: pc.state()["pending_incoming"], "second incoming session")
        pc.act("incoming/reject", {"session_id": incoming[0]["session_id"]})
        test = wait_until(lambda: (lambda t: t if t["phase"] in ("done", "failed") else None)(mac.state()["tests"][pc_id]),
                          "rejected test finished", timeout=60)
        self.assertEqual((test["phase"], test["error"]), ("failed", "not_accepted"))

        # --- prikaz: vypnuto -> heslo chybi -> spatne -> spravne -> uz bez hesla ---
        def run(body, expect=200):
            status, _, data = mac.request("POST", "/api/exec", body)
            bodies.append(data.decode("utf-8", "replace"))
            self.assertEqual(status, expect, data)
            return json.loads(data)

        self.assertEqual(run({"device_id": pc_id, "command": COMMAND, "password": TEST_PASSWORD})["reason"], "policy_denied")
        pc.act("access/allow", {"allow": True})
        self.assertEqual(run({"device_id": pc_id, "command": COMMAND})["reason"], "password_required")
        self.assertEqual(run({"device_id": pc_id, "command": COMMAND, "password": WRONG_PASSWORD})["reason"], "bad_password")
        result = run({"device_id": pc_id, "command": COMMAND, "password": TEST_PASSWORD})
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["exit_status"], 3)
        self.assertIn("apssh-ok", result["stdout"])
        self.assertTrue(result["used_password"])
        result = run({"device_id": pc_id, "command": COMMAND})
        self.assertEqual((result["ok"], result["used_password"]), (True, False))
        # Dlouhy stdout (vic nez 16 MiB) nevytlaci stderr: kazdy proud ma vlastni mez stranky.
        if os.name == "nt":
            flood = "[Console]::Out.Write('x' * 17MB); [Console]::Out.Flush(); [Console]::Error.Write('apssh-end')"
        else:
            flood = "head -c 17825792 /dev/zero | tr '\\0' x; echo apssh-end >&2"
        result = run({"device_id": pc_id, "command": flood})
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["stdout_truncated"])
        self.assertEqual(len(result["stdout"]), 256 * 1024)
        self.assertIn("apssh-end", result["stderr"])
        self.assertFalse(result["stderr_truncated"])
        grants = pc.state()["access"]["grants"]
        self.assertEqual([(g["device_id"], g["name"]) for g in grants], [(mac_id, "MacBook")])
        mac.act("devices/end-access", {"device_id": pc_id})
        wait_until(lambda: pc.state()["access"]["grants"] == [], "grant ended on pc")
        run({"device_id": pc_id, "command": ""}, expect=400)
        bodies.append(json.dumps(pc.state()))
        bodies.append(json.dumps(mac.state()))

        # --- konec a tajemstvi: kody, e-mail ani heslo nejsou v logu, vystupu ani odpovedich ---
        self.assertEqual(pc.interrupt(), 0, pc.output())
        self.assertEqual(mac.interrupt(), 0, mac.output())
        for gui, name in ((pc, "pc"), (mac, "mac")):
            with open(os.path.join(self.profile(name), "ap.log"), encoding="utf-8", errors="replace") as file:
                log = file.read()
            self.assertIn("hello_completed", log)
            for secret in (REGISTRATION_TOTP, DEVICE_ADD_TOTP, EMAIL, TEST_PASSWORD, WRONG_PASSWORD):
                self.assertNotIn(secret, log, name)
                self.assertNotIn(secret, gui.output(), name)
            self.assertNotIn("apssh-ok", log)
        for body in bodies:
            self.assertNotIn(TEST_PASSWORD, body)
            self.assertNotIn(WRONG_PASSWORD, body)


class BasicProxy:
    """Zkusebni HTTP proxy: jen CONNECT s uzivatelem `jan` a heslem; cil vzdy na tomto pocitaci."""

    PASSWORD = "heslo proxy"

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


class GuiThroughProxy(unittest.TestCase):
    """Cely prubeh (registrace, pridani, zkouska, prikaz) se vsemi spojenimi k relay pres proxy."""

    setUp = GuiFlow.setUp
    tearDown = GuiFlow.tearDown
    profile = GuiFlow.profile

    def gui(self, name: str, *arguments: str, **options) -> Gui:
        options["environment"] = dict(options.get("environment") or {}, APSSH_PROXY_PASSWORD=BasicProxy.PASSWORD)
        running = Gui(self.profile(name), "--proxy", "jan@127.0.0.1:%d" % self.proxy.port, *arguments, **options)
        self.started.append(running)
        self.assertNotIn(BasicProxy.PASSWORD, running.output())
        return running

    @unittest.skipUnless(apssh_app.access_available(), "the apssh library is built without SSH (APSSH_WITH_SSH)")
    def test_everything_goes_through_the_proxy(self):
        self.proxy = BasicProxy()
        self.addCleanup(self.proxy.close)
        GuiFlow.test_register_add_test_and_exec_through_the_api(self)
        self.assertGreater(self.proxy.tunnels, 4)   # compat, ridici spojeni obou a datove nohy
        for gui in self.started:
            self.assertNotIn(BasicProxy.PASSWORD, gui.output())


if __name__ == "__main__":
    unittest.main()
