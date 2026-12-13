"""Spolecne pro testy sluzby: testovaci relay knihovny a sluzba jako podproces.

Relay testu je deps/ithaca-lib/python/tests/apssh_api/device_relay.py (automat ControlServer
knihovny + uloziste v pameti za testovacim serverem TLS + WebSocket na 127.0.0.1). Kody
z autentikatoru jsou jeho pevne hodnoty. Kazda sluzba bezi jako `python -m apssh_app` ve vlastnim
procesu s vlastnim profilem; testy s ni mluvi jen pres HTTP API.

Knihovna: promenna APSSH_LIBRARY (jinak build*/apssh v ithaca-lib), balicek apssh z deps.
"""
from __future__ import annotations

import http.client
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

APP_DIR = Path(__file__).resolve().parents[1]
LIB_DIR = APP_DIR.parent / "deps" / "ithaca-lib"
for path in (LIB_DIR / "python" / "tests" / "apssh_api", LIB_DIR / "python", APP_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

LIMIT = 30.0
URL_LINE = re.compile(r"rozhraní běží na http://127\.0\.0\.1:(\d+)/#token=([A-Za-z0-9_-]+)")


def wait_until(condition, what: str, timeout: float = LIMIT):
    deadline = time.monotonic() + timeout
    while True:
        result = condition()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise AssertionError("did not happen: " + what)
        time.sleep(0.1)


class Running:
    """Sluzba v podprocesu: port, token a pozadavky na jeji HTTP API."""

    def __init__(self, process, lines):
        self.process = process
        self.lines = lines              # vsechny radky stdout + stderr (kontrola, ze v nich neni tajemstvi)
        self.port = 0
        self.token = ""

    def request(self, method: str, path: str, body=None, headers=None, token=True, raw: bytes | None = None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        sent = {"Host": "127.0.0.1:%d" % self.port}
        if token:
            sent["Authorization"] = "Bearer " + self.token
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        try:
            connection.request(method, path, body=raw, headers=sent)
            response = connection.getresponse()
            data = response.read()
            return response.status, dict(response.getheaders()), data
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

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def _environment(test_root: Path | None, extra: dict | None = None) -> dict:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join([str(APP_DIR), str(LIB_DIR / "python")])
    environment["PYTHONUTF8"] = "1"
    environment.pop("ITHACA_CONFIG_DIR", None)
    environment.pop("APSSH_TEST_ACCESS_PASSWORD", None)     # testovaci overovac jen tam, kde ho test chce
    if test_root is not None:
        environment["APSSH_TEST_ROOT_FILE"] = str(test_root)
    environment.update(extra or {})
    return environment


def launch(profile: Path, *arguments: str, test_root: Path | None = None, expect_start: bool = True,
           environment: dict | None = None) -> Running:
    process = subprocess.Popen(
        [sys.executable, "-m", "apssh_app", "--profile", str(profile), "--no-browser", *arguments],
        cwd=str(APP_DIR), env=_environment(test_root, environment), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
    lines = []
    found = queue.Queue()

    def read():
        for line in process.stdout:
            lines.append(line.rstrip("\n"))
            match = URL_LINE.search(line)
            if match:
                found.put(match.groups())
        found.put(None)

    threading.Thread(target=read, daemon=True).start()
    running = Running(process, lines)
    if not expect_start:
        return running
    try:
        result = found.get(timeout=LIMIT)
    except queue.Empty:
        result = None
    if result is None:
        running.stop()
        raise AssertionError("service did not start:\n" + running.output())
    running.port, running.token = int(result[0]), result[1]
    return running


@pytest.fixture(scope="session")
def relay():
    """Testovaci relay v tomto procesu: relay (pocitadla, failures), address, test_root, kody."""
    try:
        import device_relay
    except ImportError as error:        # chybi cffi nebo knihovna - viditelne, ne tise
        pytest.skip("apssh library not available: %s" % error)
    server, address = device_relay.start()
    return SimpleNamespace(relay=server, address=address, test_root=device_relay.TEST_ROOT_FILE,
                           registration_totp=device_relay.REGISTRATION_TOTP, device_add_totp=device_relay.DEVICE_ADD_TOTP,
                           registration_code=device_relay.WORLD["registration_code"])


@pytest.fixture
def services(tmp_path):
    started = []

    def start(name: str, *arguments: str, **options) -> Running:
        running = launch(tmp_path / name, *arguments, **options)
        started.append(running)
        return running

    yield start
    for running in started:
        running.stop()
