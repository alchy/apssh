"""Cely prubeh pres HTTP API dvou sluzeb: registrace, pridani zarizeni se schvalenim, overeni spojeni.

Dve sluzby (dva procesy, dva profily) proti testovacimu relay knihovny na 127.0.0.1. Kazde cekani ma
mez a ceka na stav, ne na cas.
"""
from __future__ import annotations

from conftest import wait_until

EMAIL = "tomas@example.org"
TEST_SIZE = 256 * 1024


def connected(service):
    return lambda: service.state()["status"]["connected"]


def test_register_add_device_and_check_connection(relay, services, tmp_path):
    pc = services("pc", "--relay", relay.address, "--name", "PC-pracovna", test_root=relay.test_root)
    mac = services("mac", "--relay", relay.address, "--name", "Mac-docasny", test_root=relay.test_root)
    wait_until(connected(pc), "pc connected")
    wait_until(connected(mac), "mac connected")
    pc_id = pc.state()["status"]["device_id"]
    mac_id = mac.state()["status"]["device_id"]
    assert pc.state()["status"]["registration"] == "unregistered"

    # --- registrace prvniho zarizeni ---
    pc.act("register", {"email": EMAIL})
    state = wait_until(lambda: (lambda s: s if s["status"]["pending"] == "registration_waiting_code" else None)(pc.state()),
                       "registration waits for the code")
    assert state["registration_code"] == relay.registration_code
    pc.act("register/code", {"code": "000000"})                       # spatny kod: muze se zadat znovu
    failure = wait_until(lambda: pc.state()["failure"], "bad code reported")
    assert failure["error"] == "bad_code"
    assert pc.state()["status"]["pending"] == "registration_waiting_code"
    pc.act("register/code", {"code": "12ab"}, expect=400)               # jen cislice
    pc.act("register/code", {"code": relay.registration_totp})
    wait_until(lambda: pc.state()["status"]["registration"] == "registered", "pc registered")
    state = pc.state()
    assert state["outcome"]["ok"] is True
    assert state["failure"] is None
    safety = state["status"]["safety_code"]
    assert [device["name"] for device in state["devices"]] == ["PC-pracovna"]

    # --- jmeno bez uctu jde zmenit i za behu (sluzba odpoji, ulozi a znovu pripoji) ---
    mac.act("settings", {"values": {"name": "MacBook"}})
    assert mac.state()["status"]["settings"]["name"] == "MacBook"
    wait_until(connected(mac), "mac connected again")

    # --- pridani druheho zarizeni se schvalenim na prvnim ---
    mac.act("device-add", {"email": EMAIL})
    wait_until(lambda: mac.state()["status"]["pending"] == "device_add_waiting_code", "device add waits for the code")
    mac.act("device-add/code", {"code": relay.device_add_totp})
    wait_until(lambda: mac.state()["status"]["pending"] == "device_add_waiting_pairing", "pairing code on the new device")
    requests = wait_until(lambda: pc.state()["pending_requests"], "request on the approving computer")
    assert requests[0]["device_name"] == "MacBook"
    assert requests[0]["new_device_id"] == mac_id
    assert requests[0]["pairing_code"] == mac.state()["status"]["pairing_code"]     # uzivatel porovna oba kody
    mac.act("device-add/confirm-pairing")
    pc.act("requests/approve", {"pairing_id": requests[0]["pairing_id"]})
    wait_until(lambda: mac.state()["status"]["registration"] == "registered", "mac registered")
    assert mac.state()["status"]["safety_code"] == safety                            # otisk uctu je na obou stejny
    assert pc.state()["pending_requests"] == []
    wait_until(lambda: sorted(device["name"] for device in mac.state()["devices"]) == ["MacBook", "PC-pracovna"],
               "both devices in the list")

    # --- overeni spojeni: mac -> pc, pc prijme, ozvena + rychlost ---
    def pc_online_for_mac():
        return any(device["device_id"] == pc_id and device["status_known"] and device["online"]
                   for device in mac.state()["devices"])

    wait_until(pc_online_for_mac, "pc online in the list of mac")
    mac.act("devices/test", {"device_id": pc_id, "size": TEST_SIZE})
    incoming = wait_until(lambda: pc.state()["pending_incoming"], "incoming session on pc")
    assert incoming[0]["from_device_name"] == "MacBook"
    assert incoming[0]["supported"] is True
    assert 0 < incoming[0]["remaining_s"] <= 30
    pc.act("incoming/accept", {"session_id": incoming[0]["session_id"]})
    test = wait_until(lambda: (lambda t: t if t and t["phase"] in ("done", "failed") else None)(mac.state()["tests"].get(pc_id)),
                      "test finished", timeout=90)
    assert test["phase"] == "done", test
    assert test["ok"] is True and test["bytes"] == TEST_SIZE
    assert test["rtt_ms"] > 0 and test["seconds"] > 0
    wait_until(lambda: pc.state()["sessions"] == [] and mac.state()["sessions"] == [], "sessions closed")

    # --- odmitnuta zkouska: pc odmitne ---
    mac.act("devices/test", {"device_id": pc_id, "size": 0})
    incoming = wait_until(lambda: pc.state()["pending_incoming"], "second incoming session")
    pc.act("incoming/reject", {"session_id": incoming[0]["session_id"]})
    test = wait_until(lambda: (lambda t: t if t["phase"] in ("done", "failed") else None)(mac.state()["tests"][pc_id]),
                      "rejected test finished", timeout=60)
    assert test["phase"] == "failed"
    assert "nepřijala" in test["error"]

    # --- prejmenovani pres API ---
    pc.act("devices/rename", {"device_id": mac_id, "name": "Mac-novy"})
    wait_until(lambda: "Mac-novy" in [device["name"] for device in mac.state()["devices"]], "renamed in the other list")

    # --- tajemstvi nejsou v logu profilu ani ve vystupu sluzby ---
    pc.stop()
    mac.stop()
    for service, name in ((pc, "pc"), (mac, "mac")):
        log = (tmp_path / name / "apssh.log").read_text(encoding="utf-8", errors="replace")
        assert "hello_completed" in log
        for secret in (relay.registration_totp, relay.device_add_totp, EMAIL):
            assert secret not in log
            assert secret not in service.output()
    assert relay.relay.failures == []
