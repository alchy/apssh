"""Prikaz na jinem zarizeni pres HTTP API dvou sluzeb: povoleni na cili, heslo jen poprve, spatne heslo,
odebrani a ukonceni povoleni, restart cile; heslo neni v logu, vystupu, stavu ani v odpovedich.

Heslo overuje TESTOVACI OVEROVAC knihovny (AccessService.for_tests), ktery sluzba pouzije jen
s promennou prostredi APSSH_TEST_ACCESS_PASSWORD - dostane ji jen cil "pc". Skutecne heslo uctu
se nepouziva nikdy; volajici "mac" (bez promenne) zadne heslo neprijima - jeho overovac je systemovy.
Prikazy vykonava skutecny shell uctu (PowerShell / sh): "echo apssh-ok; exit 3" plati v obou.
"""
from __future__ import annotations

import json
import os

import pytest

from conftest import wait_until

EMAIL = "tomas@example.org"
TEST_PASSWORD = "zkusebni-heslo-app-1"      # prijima jen testovaci overovac
WRONG_PASSWORD = "spatne-heslo-app-2"
COMMAND = "echo apssh-ok; exit 3"
TEST_ENVIRONMENT = {"APSSH_TEST_ACCESS_PASSWORD": TEST_PASSWORD}


def _access_available() -> bool:
    try:
        import apssh
        return bool(apssh.access_available())
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _access_available(), reason="the apssh library is built without SSH")


def connected(service):
    return lambda: service.state()["status"]["connected"]


def pair(relay, pc, mac):
    """Registrace pc a pridani mac se schvalenim (jako test_flow); vrati (pc_id, mac_id)."""
    wait_until(connected(pc), "pc connected")
    wait_until(connected(mac), "mac connected")
    pc.act("register", {"email": EMAIL})
    wait_until(lambda: pc.state()["status"]["pending"] == "registration_waiting_code", "registration waits for the code")
    pc.act("register/code", {"code": relay.registration_totp})
    wait_until(lambda: pc.state()["status"]["registration"] == "registered", "pc registered")
    mac.act("device-add", {"email": EMAIL})
    wait_until(lambda: mac.state()["status"]["pending"] == "device_add_waiting_code", "device add waits for the code")
    mac.act("device-add/code", {"code": relay.device_add_totp})
    wait_until(lambda: mac.state()["status"]["pending"] == "device_add_waiting_pairing", "pairing code")
    requests = wait_until(lambda: pc.state()["pending_requests"], "request on pc")
    mac.act("device-add/confirm-pairing")
    pc.act("requests/approve", {"pairing_id": requests[0]["pairing_id"]})
    wait_until(lambda: mac.state()["status"]["registration"] == "registered", "mac registered")
    pc_id, mac_id = pc.state()["status"]["device_id"], mac.state()["status"]["device_id"]
    wait_until(lambda: any(device["device_id"] == pc_id and device["status_known"] and device["online"]
                           for device in mac.state()["devices"]), "pc online in the list of mac")
    return pc_id, mac_id


class Recorder:
    """Vsechny odpovedi HTTP API (kontrola, ze v zadne neni heslo)."""

    def __init__(self):
        self.bodies = []

    def exec(self, service, body, expect: int = 200) -> dict:
        status, _, data = service.request("POST", "/api/exec", body)
        self.bodies.append(data.decode("utf-8", "replace"))
        assert status == expect, (status, data.decode("utf-8", "replace"))
        return json.loads(data)

    def state(self, service) -> dict:
        state = service.state()
        self.bodies.append(json.dumps(state, ensure_ascii=False))
        return state


def test_exec_through_the_api(relay, services, tmp_path):
    pc = services("pc", "--relay", relay.address, "--name", "PC-pracovna", test_root=relay.test_root,
                  environment=TEST_ENVIRONMENT)
    mac = services("mac", "--relay", relay.address, "--name", "MacBook", test_root=relay.test_root)
    pc_id, mac_id = pair(relay, pc, mac)
    seen = Recorder()

    # --- vychozi stav: cil ma sluzbu prikazu, spousteni vypnute; testovaci overovac jen u pc ---
    access = seen.state(pc)["access"]
    assert access["available"] is True and access["error"] == ""
    assert access["allow_exec"] is False and access["grants"] == []
    assert access["verifier"] == "test" and access["verifier_test_only"] is True
    assert access["host_key_fingerprint"].startswith("SHA256:")
    assert "TESTOVACÍ ověřovač" in pc.output()
    assert seen.state(mac)["access"]["verifier_test_only"] is False      # bez promenne system, ne test

    # --- spousteni vypnute: cil odmitne i se spravnym heslem ---
    result = seen.exec(mac, {"device_id": pc_id, "command": COMMAND, "password": TEST_PASSWORD})
    assert (result["ok"], result["reason"]) == (False, "policy_denied")

    pc.act("access/allow", {"allow": True})
    assert seen.state(pc)["access"]["allow_exec"] is True
    pc.act("access/allow", {"allow": "ano"}, expect=400)

    # --- bez hesla: cil ho chce; spatne heslo je odmitnuto (jeden pokus na volani) ---
    result = seen.exec(mac, {"device_id": pc_id, "command": COMMAND})
    assert (result["ok"], result["reason"]) == (False, "password_required")
    assert "heslo" in result["text"]
    result = seen.exec(mac, {"device_id": pc_id, "command": COMMAND, "password": WRONG_PASSWORD})
    assert (result["ok"], result["reason"]) == (False, "bad_password")
    assert seen.state(pc)["access"]["grants"] == []
    assert seen.state(mac)["remote"][pc_id]["granted"] is False

    # --- spravne heslo: prikaz probehne, mac dostane povoleni ---
    result = seen.exec(mac, {"device_id": pc_id, "command": COMMAND, "password": TEST_PASSWORD})
    assert result["ok"] is True, result
    assert result["exit_status"] == 3 and "apssh-ok" in result["stdout"]
    assert result["used_password"] is True and result["stdout_truncated"] is False
    grants = seen.state(pc)["access"]["grants"]
    assert [(grant["device_id"], grant["name"]) for grant in grants] == [(mac_id, "MacBook")]
    assert seen.state(mac)["remote"][pc_id] == {"granted": True, "running": False}

    # --- dalsi prikaz bez hesla; chyba prikazu jde na stderr ---
    result = seen.exec(mac, {"device_id": pc_id, "command": COMMAND})
    assert (result["ok"], result["exit_status"], result["used_password"]) == (True, 3, False)
    result = seen.exec(mac, {"device_id": pc_id, "command": "ls apssh-neexistuje-xyz"})
    assert result["ok"] is True and result["exit_status"] != 0
    assert "apssh-neexistuje-xyz" in result["stderr"] and result["stdout"] == ""
    # Prikazy cile nededi testovaci heslo z prostredi sluzby.
    listing = "Get-ChildItem Env: | Out-String -Width 400" if os.name == "nt" else "env"
    result = seen.exec(mac, {"device_id": pc_id, "command": listing})
    assert result["ok"] is True and "PATH" in result["stdout"].upper()
    assert "APSSH_TEST_ACCESS_PASSWORD" not in result["stdout"]
    # Po konci prikazu na cili nic nebezi a relace prikazu se v Pripojenych neukazuji.
    wait_until(lambda: seen.state(pc)["access"]["connections"] == 0, "command sessions finished on pc", timeout=20)
    assert seen.state(pc)["sessions"] == []

    # --- cil povoleni odebere: priste znovu heslo ---
    pc.act("access/revoke", {"device_id": mac_id})
    assert seen.state(pc)["access"]["grants"] == []
    pc.act("access/revoke", {"device_id": mac_id}, expect=404)
    result = seen.exec(mac, {"device_id": pc_id, "command": COMMAND})
    assert result["reason"] == "password_required"

    # --- volajici povoleni ukonci sam ---
    assert seen.exec(mac, {"device_id": pc_id, "command": COMMAND, "password": TEST_PASSWORD})["ok"] is True
    assert len(seen.state(pc)["access"]["grants"]) == 1
    mac.act("devices/end-access", {"device_id": pc_id})
    wait_until(lambda: seen.state(pc)["access"]["grants"] == [], "grant ended on pc")
    assert seen.state(mac)["remote"][pc_id]["granted"] is False
    mac.act("devices/end-access", {"device_id": pc_id})                 # bez povoleni nic nedela

    # --- spatne vstupy ---
    seen.exec(mac, {"device_id": pc_id, "command": ""}, expect=400)
    seen.exec(mac, {"device_id": pc_id, "command": "x" * 5000}, expect=400)
    seen.exec(mac, {"device_id": pc_id, "command": COMMAND, "password": 12345}, expect=400)
    seen.exec(mac, {"device_id": pc_id[:10], "command": COMMAND}, expect=400)
    mac.act("access/revoke", {"device_id": "zz"}, expect=400)

    # --- restart cile: spousteni je zase vypnute, povoleni zadne ---
    seen.exec(mac, {"device_id": pc_id, "command": COMMAND, "password": TEST_PASSWORD})
    pc.stop()
    pc_output = pc.output()
    pc2 = services("pc", test_root=relay.test_root, environment=TEST_ENVIRONMENT)
    wait_until(connected(pc2), "pc connected again")
    access = seen.state(pc2)["access"]
    assert access["allow_exec"] is False and access["grants"] == []
    wait_until(lambda: any(device["device_id"] == pc_id and device["status_known"] and device["online"]
                           for device in mac.state()["devices"]), "pc online again for mac")
    result = seen.exec(mac, {"device_id": pc_id, "command": COMMAND, "password": TEST_PASSWORD})
    assert (result["ok"], result["reason"]) == (False, "policy_denied")

    # --- heslo ani vystup prikazu nejsou v logu profilu, ve vystupu sluzby ani ve stavu ---
    pc2.stop()
    mac.stop()
    outputs = {"pc": pc_output + "\n" + pc2.output(), "mac": mac.output()}
    for name in ("pc", "mac"):
        log = (tmp_path / name / "apssh.log").read_text(encoding="utf-8", errors="replace")
        assert "ssh_started" in log or "ssh_authenticated" in log, name
        for secret in (TEST_PASSWORD, WRONG_PASSWORD):
            assert secret not in log, name
            assert secret not in outputs[name], name
        assert "apssh-ok" not in log and "apssh-ok" not in outputs[name]
    for body in seen.bodies:
        assert TEST_PASSWORD not in body and WRONG_PASSWORD not in body
    assert relay.relay.failures == []


def test_output_is_clipped_and_reasons_have_texts():
    import apssh
    from apssh_app import service

    text, clipped = service.clip_output(b"a" * (service.EXEC_OUTPUT_MAX + 10))
    assert clipped is True and len(text) == service.EXEC_OUTPUT_MAX
    assert service.clip_output(b"\xff ok") == ("� ok", False)
    reason, text = service.exec_reason(apssh.ApsshError(16, "Busy", "Busy: blocked:900"))
    assert reason == "blocked" and "15 min" in text
    assert service.exec_reason(apssh.VerificationFailedError(11, "VerificationFailed", "bad_password"))[0] == "bad_password"
