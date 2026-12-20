"""Testy R1 (registrace) a R3 (reset uctu) vcetne posloupnosti udalosti auditu.

@component relay_tests
@purpose Cela registrace, vyprseni, spatny kod 3x, plny a zamceny realm, zruseni, pending po vypadku, e-mail neodesel, reset uctu.
@depends relay
"""
from __future__ import annotations

from conftest import EMAIL
from fake_device import Identity, proxy_headers

from ap_relay import expiry, keys


def _pc() -> Identity:
    return Identity("pc", "PC-pracovna")


async def _started(relay, identity: Identity, realm: str = "ap", address: str = "203.0.113.7"):
    """Zarizeni po `register` (ceka na potvrzeni e-mailu)."""
    device = await relay.device(identity, realm=realm, address=address)
    await device.do("start_registration", EMAIL)
    created = await device.wait("registration_created")
    return device, created


async def test_full_registration(relay):
    pc = _pc()
    mark = relay.mark()
    device, user_id, _secret = await relay.register(pc)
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
    assert any('"email_hint":"t***@example.test"' in record.message for record in relay.records)
    # ucet obsadil slot, relay drzi seznam, ktery podepsalo zarizeni
    assert await relay.ctx.store.realm_state("ap") == (256, False, 1)
    account = await relay.ctx.store.get_account_list(user_id)
    assert account.version == 1 and account.device_ids() == {pc.device_id}
    assert account.signed_device_list == pc.account["signed_device_list"]
    # stav zarizeni prisel po dokonceni registrace
    status = await device.wait("devices_status_received")
    assert status["devices"][0]["device_id"] == pc.device_id and status["devices"][0]["online"]
    # po novem spojeni je zarizeni registrovane a dostane stav uctu
    await device.close()
    await relay.settle()
    mark = relay.mark()
    device = await relay.device(pc)
    hello = device.events[0]
    assert (hello["event"], hello["device_state"], hello["user_id"]) == ("hello_completed", "registered", user_id)
    await device.wait("devices_status_received")
    assert relay.events(mark) == ["connect ok device_state=registered"]


async def test_registration_page_get_does_not_confirm(relay):
    device, created = await _started(relay, _pc())
    token = relay.registration_token()
    for _ in range(2):          # skener odkazu v e-mailu
        response = await relay.client.get(f"/reg/{token}", headers=proxy_headers())
        text = await response.text()
        assert response.status == 200 and created["registration_code"] in text
        assert response.headers["Cache-Control"] == "no-store"
    record = await relay.ctx.store.load_registration(created["registration_id"])
    assert record["state"] == "waiting_email"
    # anglicky podle Accept-Language
    response = await relay.client.get(f"/reg/{token}", headers={**proxy_headers(),
                                                                "Accept-Language": "en-US,en;q=0.9"})
    assert "Confirm e-mail" in await response.text()
    response = await relay.client.get("/reg/AAAA", headers=proxy_headers())
    assert response.status == 404


async def test_registration_link_expires(relay):
    pc = _pc()
    device, created = await _started(relay, pc)
    mark = relay.mark()
    relay.clock.advance(30 * 60)
    await expiry.sweep(relay.ctx)
    expired = await device.wait("registration_expired")
    assert expired["registration_id"] == created["registration_id"]
    assert relay.events(mark) == ["register expired step=expired"]
    assert await relay.ctx.store.load_registration(created["registration_id"]) is None
    assert await relay.ctx.redis.get(keys.pending(pc.device_id)) is None


async def test_code_expires_after_email_confirmation(relay):
    device, created = await _started(relay, _pc())
    await relay.confirm_email(relay.registration_token())
    await device.wait("registration_email_confirmed")
    relay.clock.advance(5 * 60)
    await expiry.sweep(relay.ctx)
    await device.wait("registration_expired")
    # rozpracovany ucet zmizel, slot neobsazen
    assert (await relay.ctx.store.realm_state("ap"))[2] == 0
    assert relay.events()[-1] == "register expired step=expired"


async def test_three_bad_codes_block(relay):
    device, created = await _started(relay, _pc(), address="203.0.113.50")
    secret = await relay.confirm_email(relay.registration_token())
    await device.wait("registration_email_confirmed")
    good = relay.code(secret)
    bad = "000000" if good != "000000" else "111111"
    mark = relay.mark()
    for _ in range(3):
        await device.do("confirm_registration", bad)
        failed = await device.wait("operation_failed")
        assert (failed["operation"], failed["error_code"]) == ("register_confirm", "bad_code")
    await device.do("confirm_registration", good)
    failed = await device.wait("operation_failed")
    assert failed["error_code"] == "throttled" and 1 <= failed["retry_after"] <= 900
    assert relay.events(mark) == ["register bad_code step=confirm"] * 3 + ["register throttled step=confirm limit=totp"]


async def test_full_and_locked_realm(relay):
    # realm firma ma jediny slot
    await relay.register(_pc(), realm="firma")
    other = Identity("laptop", "PC-notebook")
    device = await relay.device(other, realm="firma")
    mark = relay.mark()
    await device.do("start_registration", "jana@example.test")
    failed = await device.wait("operation_failed")
    assert (failed["operation"], failed["error_code"]) == ("register", "realm_full")
    await relay.ctx.store.set_realm_value("ap", "locked", 1)
    await device.close()
    device = await relay.device(other, realm="ap")
    await device.do("start_registration", "jana@example.test")
    failed = await device.wait("operation_failed")
    assert failed["error_code"] == "realm_locked"
    assert relay.events(mark) == ["register realm_full step=register", "disconnect ok reason=bye_shutdown",
                                  "connect ok device_state=unregistered", "register realm_locked step=register"]


async def test_unknown_realm(relay):
    device = await relay.device(_pc(), realm="neznamy", hello=False)
    mark = relay.mark()
    failed = await device.wait("operation_failed")
    assert (failed["operation"], failed["error_code"]) == ("hello", "realm_unknown")
    assert relay.events(mark) == ["hello_rejected error_code=realm_unknown"]


async def test_register_cancel(relay):
    device, created = await _started(relay, _pc())
    mark = relay.mark()
    await device.do("cancel_registration")
    await device.wait("registration_cancelled")
    await relay.settle()
    assert relay.events(mark) == ["register ok step=cancelled"]
    response = await relay.client.get(f"/reg/{relay.registration_token()}", headers=proxy_headers())
    assert response.status == 404
    assert await relay.ctx.store.load_registration(created["registration_id"]) is None


async def test_reconnect_sees_pending_registration(relay):
    pc = _pc()
    device, created = await _started(relay, pc)
    await device.drop()
    await relay.settle()
    device = await relay.device(pc)
    hello = device.events[0]
    assert hello["device_state"] == "unregistered"
    assert hello["pending_id"] == created["registration_id"]
    pending = {key: value for key, value in hello["pending"].items() if key != "id"}   # `pending.id` = hex text
    assert pending == {"kind": "registration", "state": "waiting_email", "expires_at": created["expires_at"]}
    # registrace pokracuje na novem spojeni: potvrzeni e-mailu a kod
    secret = await relay.confirm_email(relay.registration_token())
    await device.wait("registration_email_confirmed")
    await device.do("confirm_registration", relay.code(secret))
    await device.wait("registration_completed")


async def test_email_failure(relay):
    relay.mailer.fail = True
    device = await relay.device(_pc())
    mark = relay.mark()
    await device.do("start_registration", EMAIL)
    failed = await device.wait("operation_failed")
    assert (failed["error_code"], failed["retry_after"]) == ("unavailable", 60)
    assert relay.events(mark) == ["register ok step=register", "register email_failed step=email_sent",
                                  "email_failed ok email_kind=registration"]
    # registrace nevznikla: zadny odkaz ani rozpracovana operace
    assert await relay.ctx.redis.get(keys.pending(device.identity.device_id)) is None
    assert await relay.ctx.store.due(relay.clock.now() + 3600) == []


async def test_account_reset(relay):
    pc = _pc()
    old_device, user_id, secret = await relay.register(pc)
    old_list = pc.account["signed_device_list"]
    # nove zarizeni (napr. po ztrate) zaklada ucet znovu se stavajicim autentikatorem
    laptop = Identity("laptop", "PC-notebook")
    device = await relay.device(laptop)
    mark = relay.mark()
    await device.do("start_registration", EMAIL)
    await device.wait("registration_created")
    token = relay.registration_token()
    assert await relay.confirm_email(token) == ""          # zadne nove QR
    response = await relay.client.get(f"/reg/{token}", headers=proxy_headers())
    assert "stávajícího autentikátoru" in await response.text()
    await device.wait("registration_email_confirmed")
    await device.do("confirm_registration", relay.code(secret))
    completed = await device.wait("registration_completed")
    assert completed["user_id"] == user_id
    closed = await old_device.wait("connection_closed")
    assert closed["reason"] == "bye_revoked"
    await relay.settle()
    assert relay.events(mark) == [
        "register ok step=register", "register ok step=email_sent", "register ok step=email_confirmed",
        "register ok step=confirm", "register ok step=account_init", "device_list_stored ok",
        "account_reset ok", "disconnect ok reason=bye_revoked",
    ]
    assert relay.mailer.sent[-1][0] == EMAIL and "znovu" in relay.mailer.sent[-1][1]   # upozorneni na reset
    account = await relay.ctx.store.get_account_list(user_id)
    assert account.device_ids() == {laptop.device_id} and account.signed_device_list != old_list
    assert (await relay.ctx.store.realm_state("ap"))[2] == 1
    # stare zarizeni po novem spojeni: ucet uz nezna (registration_lost)
    again = await relay.device(pc)
    hello = again.events[0]
    assert hello["device_state"] == "unregistered" and hello["registration_lost"]


async def test_reset_notice_email_failure(relay):
    old_device, user_id, secret = await relay.register(_pc())
    laptop = Identity("laptop", "PC-notebook")
    device = await relay.device(laptop)
    await device.do("start_registration", EMAIL)
    await device.wait("registration_created")
    await relay.confirm_email(relay.registration_token())
    await device.wait("registration_email_confirmed")
    relay.mailer.fail = True
    mark = relay.mark()
    await device.do("confirm_registration", relay.code(secret))
    await device.wait("registration_completed")
    await relay.settle()
    assert "email_failed ok email_kind=account_reset" in relay.events(mark)


async def test_one_time_qr_headers_and_confirmed_registration_hijack_protection(relay):
    """QR a tajemstvi se vykresli jen v prime odpovedi na prvni POST; cizi zarizeni nesmi smazat potvrzenou registraci."""
    victim_dev, created = await _started(relay, _pc())
    token = relay.registration_token()

    # 1. Prvni POST potvrdi e-mail a jednorazove ukaze QR + secret_text + bezpecnostni hlavicky
    first_post = await relay.client.post(f"/reg/{token}", headers=proxy_headers("198.51.100.20"))
    first_html = await first_post.text()
    assert first_post.status == 200
    csp = first_post.headers["Content-Security-Policy"]
    assert "form-action 'self'" in csp and "frame-ancestors 'none'" in csp and "img-src 'self' data:" in csp
    assert first_post.headers["X-Frame-Options"] == "DENY"
    assert first_post.headers["X-Content-Type-Options"] == "nosniff"
    assert first_post.headers["Referrer-Policy"] == "no-referrer"
    assert '<div class="qr"><svg' in first_html
    import re
    secret = re.search(r'<p class="secret">([A-Z2-7]+)</p>', first_html).group(1)
    await victim_dev.wait("registration_email_confirmed")

    # 2. Nasledny GET ani opakovany POST uz QR ani secret_text NEvykresli (AM-05)
    for method in (relay.client.get, relay.client.post):
        again = await method(f"/reg/{token}", headers=proxy_headers("198.51.100.20"))
        body = await again.text()
        assert again.status == 200
        assert secret not in body
        assert '<div class="qr">' not in body
        assert "jednorázově zobrazen" in body

    # 3. Cizi zarizeni zkusi `start_registration` na stejny e-mail -> `throttled` (`registration_email`),
    # registrace obeti zustava ziva a dokoncitelna (AM-06)!
    attacker = await relay.device(Identity("attacker", "PC-utocnik"), address="198.51.100.99")
    await attacker.do("start_registration", EMAIL)
    failed = await attacker.wait("operation_failed")
    assert (failed["operation"], failed["error_code"]) == ("register", "throttled")
    assert failed["retry_after"] >= 1
    assert (await relay.ctx.store.load_registration(created["registration_id"]))["state"] == "waiting_code"

    await victim_dev.do("confirm_registration", relay.code(secret))
    completed = await victim_dev.wait("registration_completed")
    assert completed["user_id"].startswith("u_")
