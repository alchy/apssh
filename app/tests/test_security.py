"""Bezpecnost HTTP rozhrani: token, Host, Origin, Sec-Fetch-Site, CORS, typ obsahu, naslouchani.

Sluzba bez relay (--no-connect): bezpecnost rozhrani na spojeni nezavisi.
"""
from __future__ import annotations

import json

import pytest

from conftest import launch


@pytest.fixture
def service(services):
    return services("alone", "--no-connect")


def test_api_needs_the_token(service):
    assert service.request("GET", "/api/state", token=False)[0] == 401
    assert service.request("GET", "/api/state", headers={"Authorization": "Bearer " + "x" * 43})[0] == 401
    assert service.request("GET", "/api/state", headers={"Authorization": service.token})[0] == 401   # bez Bearer
    assert service.request("GET", "/api/events", token=False)[0] == 401
    assert service.request("POST", "/api/connect", body={}, token=False)[0] == 401
    status, _, data = service.request("GET", "/api/state")
    assert status == 200
    assert service.token not in data.decode("utf-8")
    # Token v adrese neplati (nesmi koncit v historii ani v logu).
    assert service.request("GET", "/api/state?token=" + service.token, token=False)[0] == 401


def test_foreign_host_is_refused(service):
    # DNS rebinding: stranka utocnika na jinem jmenu, ktere se prelozi na 127.0.0.1.
    for host in ("evil.example:%d" % service.port, "127.0.0.1", "127.0.0.1:1", "localhost.evil.example:%d" % service.port):
        assert service.request("GET", "/api/state", headers={"Host": host})[0] == 421, host
        assert service.request("GET", "/", headers={"Host": host}, token=False)[0] == 421, host
    assert service.request("GET", "/api/state", headers={"Host": "localhost:%d" % service.port})[0] == 200


def test_foreign_origin_and_cross_site_are_refused(service):
    for origin in ("http://evil.example", "null", "http://127.0.0.1:1", "https://127.0.0.1:%d" % service.port):
        assert service.request("POST", "/api/disconnect", body={}, headers={"Origin": origin})[0] == 403, origin
        assert service.request("GET", "/api/state", headers={"Origin": origin})[0] == 403, origin
    assert service.request("GET", "/api/state", headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert service.request("GET", "/api/state", headers={"Sec-Fetch-Site": "same-site"})[0] == 403
    same = {"Origin": "http://127.0.0.1:%d" % service.port, "Sec-Fetch-Site": "same-origin"}
    assert service.request("GET", "/api/state", headers=same)[0] == 200


def test_no_cors_and_only_json_actions(service):
    status, headers, _ = service.request("OPTIONS", "/api/state", headers={
        "Origin": "http://127.0.0.1:%d" % service.port, "Access-Control-Request-Method": "POST"})
    assert status == 405
    assert not any(name.lower().startswith("access-control-") for name in headers)
    status, headers, _ = service.request("GET", "/api/state")
    assert not any(name.lower().startswith("access-control-") for name in headers)
    # "Jednoducha" zadost z formulare (text/plain) se nevykona ani s tokenem.
    status, _, _ = service.request("POST", "/api/disconnect", raw=b"{}", headers={"Content-Type": "text/plain"})
    assert status == 415
    assert service.request("POST", "/api/register/code", body={"code": "<script>"})[0] == 400
    assert service.request("POST", "/api/devices/revoke", body={"device_id": "00"})[0] == 400
    assert service.request("POST", "/api/nonsense", body={})[0] == 404
    assert service.request("POST", "/api/settings", body={"values": {"role": "admin"}})[0] == 400
    status, _, _ = service.request("POST", "/api/settings", raw=b"x" * (128 * 1024), headers={"Content-Type": "application/json"})
    assert status == 413


def test_page_headers(service):
    status, headers, body = service.request("GET", "/", token=False)
    assert status == 200
    assert service.token.encode("ascii") not in body
    csp = headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    for path in ("/app.js", "/app.css"):
        assert service.request("GET", path, token=False)[0] == 200
    assert service.request("GET", "/../apssh_app/web.py", token=False)[0] == 404
    assert service.request("GET", "/service.py", token=False)[0] == 404


def test_settings_roundtrip(service):
    state = service.act("settings", {"values": {"realm": "firma", "role": "server", "name": "Stroj-A", "log.level": "debug"}})
    settings = state["status"]["settings"]
    assert (settings["realm"], settings["role"], settings["name"], settings["log.level"]) == ("firma", "server", "Stroj-A", "debug")
    # Role server se nepripojuje: zkouska spojeni je odmitnuta.
    status, _, data = service.request("POST", "/api/devices/test", body={"device_id": "00" * 32})
    assert status == 409, data
    assert "přijímám" in json.loads(data)["error"]


def test_listen_elsewhere_needs_explicit_switch(tmp_path):
    refused = launch(tmp_path / "remote", "--listen", "0.0.0.0", expect_start=False)
    assert refused.process.wait(30) == 2
    allowed = launch(tmp_path / "remote", "--listen", "0.0.0.0", "--allow-remote", "--no-connect")
    try:
        assert "POZOR" in allowed.output()
        assert allowed.request("GET", "/api/state")[0] == 200
    finally:
        allowed.stop()


def test_profile_has_one_owner(services, tmp_path):
    services("shared", "--no-connect")
    second = launch(tmp_path / "shared", "--no-connect", expect_start=False)
    assert second.process.wait(30) == 4
