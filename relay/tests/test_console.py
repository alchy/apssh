"""Testy konzole spravce: zalozeni, prihlaseni dvema kody, pohledy auditu, provozni log, sloty a zamek.

@component relay_tests
@purpose Konzole jako v access-manageru (relace v pameti, CSRF, no-store) s auditem prihlaseni a zmen.
@depends relay
"""
from __future__ import annotations

import re

import pyotp
from fake_device import proxy_headers

from ap_relay import admin_accounts


async def _admin(relay):
    enrolment = await admin_accounts.create_admin(relay.ctx.redis, relay.ctx.secret_box, "relay-admin",
                                                  "ap", relay.clock.now(), events=relay.ctx.events)
    assert enrolment.uri.startswith("otpauth://totp/ap:ap-admin-relay-admin")
    return enrolment.secret


async def _login(relay, secret: str, offset: int = 0):
    now = relay.clock.now() + offset
    totp = pyotp.TOTP(secret)
    return await relay.console.post("/login", data={
        "name": "relay-admin", "code1": totp.at(now), "code2": totp.at(now + 30),
    }, allow_redirects=False)


def _csrf(text: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', text).group(1)


async def test_create_admin_only_once(relay):
    mark = relay.mark()
    await _admin(relay)
    assert relay.events(mark) == ["admin_created ok"]
    created = relay.messages(mark)[0]
    assert (created["realm"], created["user_id"], created["device_id"]) == ("ap", "relay-admin", "")
    again = await admin_accounts.create_admin(relay.ctx.redis, relay.ctx.secret_box, "relay-admin",
                                              "ap", relay.clock.now())
    assert again is None


async def test_login_two_codes_and_views(relay):
    secret = await _admin(relay)
    response = await relay.console.get("/audit", allow_redirects=False)
    assert response.status == 302 and response.headers["Location"] == "/login"
    mark = relay.mark()
    response = await _login(relay, secret)
    assert response.status == 302 and response.headers["Location"] == "/audit"
    # stejne kody podruhe neprojdou (anti-replay)
    replay = await _login(relay, secret)
    assert replay.status == 200 and "nepodařilo" in await replay.text()
    assert relay.events(mark) == ["admin_login ok", "admin_login bad_code"]

    await relay.client.get("/ap/v1/realms", headers=proxy_headers())
    page = await relay.console.get("/audit?view=admins")
    text = await page.text()
    assert page.headers["Cache-Control"] == "no-store"
    assert "admin_login" in text and "relay-admin" in text
    page = await relay.console.get("/log")
    assert "realms_requested" in await page.text()
    page = await relay.console.get("/lang?to=en&next=/audit", allow_redirects=True)
    assert "Operations log" in await page.text()


async def test_codes_must_be_consecutive(relay):
    secret = await _admin(relay)
    totp = pyotp.TOTP(secret)
    now = relay.clock.now()
    response = await relay.console.post("/login", data={
        "name": "relay-admin", "code1": totp.at(now), "code2": totp.at(now + 60)})
    assert "nepodařilo" in await response.text()
    response = await relay.console.post("/login", data={
        "name": "nekdo", "code1": totp.at(now), "code2": totp.at(now + 30)})
    assert "nepodařilo" in await response.text()


async def test_login_throttle(relay):
    secret = await _admin(relay)
    for _ in range(5):
        await relay.console.post("/login", data={"name": "relay-admin", "code1": "000000", "code2": "000001"})
    mark = relay.mark()
    response = await _login(relay, secret)
    assert "nepodařilo" in await response.text()
    assert relay.events(mark) == ["admin_login throttled"]
    relay.clock.advance(61)
    response = await _login(relay, secret)
    assert response.status == 302


async def test_realm_slots_and_lock(relay):
    secret = await _admin(relay)
    await _login(relay, secret)
    page = await relay.console.get("/realms")
    csrf = _csrf(await page.text())
    response = await relay.console.post("/realms/firma", data={"slots_total": "5"}, allow_redirects=False)
    assert response.status == 400                       # bez CSRF
    mark = relay.mark()
    response = await relay.console.post("/realms/firma", data={"csrf": csrf, "slots_total": "5", "locked": "1"},
                                        allow_redirects=False)
    assert response.status == 302
    assert await relay.ctx.store.realm_state("firma") == (5, True, 0)
    assert relay.events(mark) == ["write ok setting=slots_total", "write ok setting=locked"]
    # udalost spravce: realm konzole, ucet spravce, bez zarizeni; zmeneny realm v `target_realm`
    written = relay.messages(mark)
    assert (written[0]["realm"], written[0]["user_id"], written[0]["device_id"]) == ("ap", "relay-admin", "")
    assert [(item["target_realm"], item["value"]) for item in written] == [("firma", "5"), ("firma", "true")]
    response = await relay.console.post("/realms/firma", data={"csrf": csrf, "slots_total": "-1"},
                                        allow_redirects=False)
    assert response.headers["Location"] == "/realms?failed=1"
    response = await relay.client.get("/ap/v1/realms", headers=proxy_headers())
    assert (await response.json())[1] == {"name": "firma", "slots_total": 5, "slots_free": 5, "locked": True}
    # odhlaseni
    mark = relay.mark()
    response = await relay.console.post("/logout", data={"csrf": csrf}, allow_redirects=False)
    assert response.status == 302
    assert relay.events(mark) == ["admin_logout ok"]
    response = await relay.console.get("/realms", allow_redirects=False)
    assert response.status == 302


async def test_open_redirect_blocked(relay):
    response = await relay.console.get("/lang?to=cs&next=//evil.example.org", allow_redirects=False)
    assert response.headers["Location"] == "/"


async def test_console_sec_fetch_site_headers_unknown_admin_throttle_and_used_slots(relay):
    from fake_device import Identity
    from ap_relay.admin_console import CONSOLE_SESSIONS

    secret = await _admin(relay)

    # 1. Sec-Fetch-Site ochrana proti cross-site POST vč. POST /login (Login-DoS CSRF pres SSH tunel)
    cross_login = await relay.console.post("/login", data={
        "name": "relay-admin", "code1": "000000", "code2": "000001",
    }, headers={"Sec-Fetch-Site": "cross-site"}, allow_redirects=False)
    assert cross_login.status == 403
    assert "frame-ancestors 'none'" in cross_login.headers["Content-Security-Policy"]
    assert cross_login.headers["X-Frame-Options"] == "DENY"
    assert cross_login.headers["X-Content-Type-Options"] == "nosniff"
    assert cross_login.headers["Referrer-Policy"] == "no-referrer"

    # 2. Sjednoceny admin_throttle i pro nezname jmeno spravce
    for index in range(5):
        await relay.console.post("/login", data={
            "name": f"neznamy-{index}", "code1": "000000", "code2": "000001",
        })
    mark = relay.mark()
    throttled_resp = await _login(relay, secret)
    assert throttled_resp.status == 200 and "nepodařilo" in await throttled_resp.text()
    assert relay.events(mark) == ["admin_login throttled"]

    # Po vyprseni zamku prihlaseni s `Sec-Fetch-Site: same-origin` projde a uklidi expirovane session
    relay.clock.advance(61)
    sessions = relay.console.app[CONSOLE_SESSIONS]
    stale_token = sessions.create("relay-admin", "cs", relay.clock.now() - 7200, 3600)
    assert stale_token in sessions._sessions
    now = relay.clock.now()
    totp = pyotp.TOTP(secret)
    ok_login = await relay.console.post("/login", data={
        "name": "relay-admin", "code1": totp.at(now), "code2": totp.at(now + 30),
    }, headers={"Sec-Fetch-Site": "same-origin"}, allow_redirects=False)
    assert ok_login.status == 302
    assert stale_token not in sessions._sessions

    # 3. Ochrana realm_change pred `new_total < used`
    await relay.register(Identity("pc", "PC-pracovna"), realm="firma")
    assert await relay.ctx.store.realm_state("firma") == (1, False, 1)
    page = await relay.console.get("/realms")
    assert "Content-Security-Policy" in page.headers
    csrf = _csrf(await page.text())

    too_low = await relay.console.post("/realms/firma", data={"csrf": csrf, "slots_total": "0"},
                                       headers={"Sec-Fetch-Site": "same-origin"}, allow_redirects=False)
    assert too_low.status == 302 and too_low.headers["Location"] == "/realms?failed=1"
    assert await relay.ctx.store.realm_state("firma") == (1, False, 1)
