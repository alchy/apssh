"""Testy R1 (registrace) a R3 (reset uctu) vcetne posloupnosti udalosti auditu.

@component relay_tests
@purpose Cela registrace, vyprseni, spatny kod 3x, plny a zamceny realm, zruseni, reset uctu.
@depends relay
"""
from __future__ import annotations

import pyotp
from conftest import EMAIL, assert_messages_match_fixtures
from fake_device import Identity, UserKey, proxy_headers

from apssh_relay import keys

PC = Identity("pc", "PC-pracovna")


async def test_full_registration(relay):
    mark = relay.mark()
    device, user_id, _secret = await relay.register(PC, UserKey())
    assert user_id.startswith("u_")
    assert relay.events(mark) == [
        "connect ok device_state=unregistered",
        "register ok step=register",
        "register ok step=email_sent",
        "register ok step=email_confirmed",
        "register ok step=confirm",
        "register ok step=account_init",
        "device_list_stored ok",
        "account_created ok",
    ]
    # e-mail: odkaz a kod registrace; adresa jen jako napoveda v auditu
    recipient, _subject, body = relay.mailer.sent[0]
    assert recipient == EMAIL and "https://relay.example.org/reg/" in body
    assert all(EMAIL not in record.message for record in relay.records)
    assert any('"email_hint":"t***@firma.cz"' in record.message for record in relay.records)
    # ucet obsadil slot
    total, locked, used = await relay.ctx.store.realm_state("apssh")
    assert (total, locked, used) == (256, False, 1)
    # po novem hello je zarizeni registrovane a dostane seznam a stav
    await device.close()
    device = await relay.device(PC)
    reply = await device.hello()
    assert reply["result"] == {"device_state": "registered", "protocol_version": 1, "user_id": user_id}
    await device.notification("device_list_update")
    status = await device.notification("devices_status")
    assert status["devices"][0]["device_id"] == PC.device_id and status["devices"][0]["online"]
    checked = assert_messages_match_fixtures(relay.devices)
    assert {"hello", "register", "register_confirm", "empty", "register_email_confirmed",
            "device_list_update", "devices_status"} <= checked


async def test_registration_page_get_does_not_confirm(relay):
    device = await relay.device(PC)
    await device.hello()
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    token = relay.registration_token()
    for _ in range(2):          # skener odkazu v e-mailu
        response = await relay.client.get(f"/reg/{token}", headers=proxy_headers())
        text = await response.text()
        assert response.status == 200 and reply["result"]["registration_code"] in text
        assert response.headers["Cache-Control"] == "no-store"
    record = await relay.ctx.store.load_registration(reply["result"]["registration_id"])
    assert record["state"] == "waiting_email"
    # anglicky podle Accept-Language
    response = await relay.client.get(f"/reg/{token}", headers={**proxy_headers(),
                                                                "Accept-Language": "en-US,en;q=0.9"})
    assert "Confirm e-mail" in await response.text()
    response = await relay.client.get("/reg/AAAA", headers=proxy_headers())
    assert response.status == 404


async def test_registration_link_expires(relay):
    device = await relay.device(PC)
    await device.hello()
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    registration_id = reply["result"]["registration_id"]
    mark = relay.mark()
    relay.clock.advance(30 * 60)
    from apssh_relay import expiry
    await expiry.sweep(relay.ctx)
    expired = await device.notification("register_expired")
    assert expired == {"type": "register_expired", "registration_id": registration_id}
    assert relay.events(mark) == ["register expired step=expired"]
    assert await relay.ctx.store.load_registration(registration_id) is None
    assert await relay.ctx.redis.get(keys.pending(PC.device_id)) is None


async def test_code_expires_after_email_confirmation(relay):
    device = await relay.device(PC)
    await device.hello()
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    secret = await relay.confirm_email(relay.registration_token())
    await device.notification("register_email_confirmed")
    relay.clock.advance(5 * 60)
    from apssh_relay import expiry
    await expiry.sweep(relay.ctx)
    await device.notification("register_expired")
    result = await device.call("register_confirm", registration_id=reply["result"]["registration_id"],
                               totp_code=relay.code(secret))
    assert result["error"] == {"code": "expired"}
    # rozpracovany ucet zmizel, slot neobsazen
    assert (await relay.ctx.store.realm_state("apssh"))[2] == 0


async def test_three_bad_codes_block(relay):
    device = await relay.device(PC, address="203.0.113.50")
    await device.hello()
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    registration_id = reply["result"]["registration_id"]
    secret = await relay.confirm_email(relay.registration_token())
    good = relay.code(secret)
    bad = "000000" if good != "000000" else "111111"
    mark = relay.mark()
    for _ in range(3):
        result = await device.call("register_confirm", registration_id=registration_id, totp_code=bad)
        assert result["error"] == {"code": "bad_code"}
    result = await device.call("register_confirm", registration_id=registration_id, totp_code=good)
    assert result["error"]["code"] == "throttled" and 1 <= result["error"]["retry_after"] <= 900
    assert relay.events(mark) == ["register bad_code step=confirm"] * 3 + ["register throttled step=confirm"]


async def test_full_and_locked_realm(relay):
    # realm firma ma jediny slot
    await relay.register(PC, UserKey(), realm="firma")
    other = Identity("laptop", "PC-notebook")
    device = await relay.device(other)
    await device.hello("firma")
    result = await device.call("register", email="jana@firma.cz", device_name=other.name,
                               device_class="computer", realm="firma")
    assert result["error"] == {"code": "realm_full"}
    # realm v register musi byt realm z hello
    result = await device.call("register", email="jana@firma.cz", device_name=other.name,
                               device_class="computer", realm="apssh")
    assert result["error"] == {"code": "invalid"}
    await relay.ctx.store.set_realm_value("apssh", "locked", 1)
    await device.close()
    device = await relay.device(other)
    await device.hello("apssh")
    result = await device.call("register", email="jana@firma.cz", device_name=other.name,
                               device_class="computer", realm="apssh")
    assert result["error"] == {"code": "realm_locked"}


async def test_unknown_realm(relay):
    device = await relay.device(PC)
    mark = relay.mark()
    reply = await device.hello("neznamy")
    assert reply["error"] == {"code": "realm_unknown"}
    assert relay.events(mark) == ["hello_rejected error_code=realm_unknown"]


async def test_register_cancel(relay):
    device = await relay.device(PC)
    await device.hello()
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    mark = relay.mark()
    result = await device.call("register_cancel", registration_id=reply["result"]["registration_id"])
    assert result["result"] == {}
    assert relay.events(mark) == ["register ok step=cancelled"]
    response = await relay.client.get(f"/reg/{relay.registration_token()}", headers=proxy_headers())
    assert response.status == 404


async def test_reconnect_sees_pending_registration(relay):
    device = await relay.device(PC)
    await device.hello()
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    await device.close()
    device = await relay.device(PC)
    hello = await device.hello()
    assert hello["result"]["device_state"] == "unregistered"
    assert hello["result"]["pending"] == {"kind": "registration", "id": reply["result"]["registration_id"],
                                          "state": "waiting_email",
                                          "expires_at": reply["result"]["expires_at"]}


async def test_account_reset(relay):
    user_key = UserKey()
    old_device, user_id, secret = await relay.register(PC, user_key)
    # nove zarizeni (napr. po ztrate) zaklada ucet znovu se stavajicim autentikatorem
    laptop = Identity("laptop", "PC-notebook")
    device = await relay.device(laptop)
    await device.hello()
    mark = relay.mark()
    reply = await device.call("register", email=EMAIL, device_name=laptop.name, device_class="computer",
                              realm="apssh")
    token = relay.registration_token()
    assert await relay.confirm_email(token) == ""          # zadne nove QR
    response = await relay.client.get(f"/reg/{token}", headers=proxy_headers())
    assert "stávajícího autentikátoru" in await response.text()
    await device.notification("register_email_confirmed")
    result = await device.call("register_confirm", registration_id=reply["result"]["registration_id"],
                               totp_code=pyotp.TOTP(secret).at(relay.clock.now()))
    assert result["result"] == {"user_id": user_id}
    new_key = UserKey("new-user")
    device_list = new_key.signed_list(version=1, user_id=user_id, realm="apssh",
                                      issued_at=relay.clock.now(), devices=[laptop])
    result = await device.call("account_init", user_public_key=new_key.public_key,
                               device_list=list(device_list))
    assert result["result"] == {}
    bye = await old_device.notification("bye")
    assert bye["reason"] == "revoked"
    await relay.settle()
    events = relay.events(mark)
    assert events[:7] == [
        "register ok step=register", "register ok step=email_sent", "register ok step=email_confirmed",
        "register ok step=confirm", "register ok step=account_init", "device_list_stored ok",
        "account_reset ok",
    ]
    assert "disconnect ok reason=bye_revoked" in events
    assert relay.mailer.sent[-1][0] == EMAIL                 # upozorneni na reset
    account = await relay.ctx.store.get_account_list(user_id)
    assert account.device_ids() == {laptop.device_id}
    assert (await relay.ctx.store.realm_state("apssh"))[2] == 1
