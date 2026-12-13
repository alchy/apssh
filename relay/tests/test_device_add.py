"""Testy R2 (pridani zarizeni): vice pocitacu, schvaleni, zamitnuti, vyprseni, peer_offline, stale_list.

@component relay_tests
@purpose Brana pridani zarizeni vcetne posloupnosti udalosti auditu a e-mailu „nove zarizeni“.
@depends relay
"""
from __future__ import annotations

from conftest import EMAIL, assert_messages_match_fixtures
from fake_device import Identity, UserKey

from apssh_relay import expiry

PC = Identity("pc", "PC-pracovna")
LAPTOP = Identity("laptop", "PC-notebook")
PHONE = Identity("phone", "Telefon", device_class="phone", role="client")
WRAPPED = bytes(113)


async def _account_with_two_computers(relay):
    """Ucet s PC a notebookem (oba online); vrat (pc, laptop, user_id, secret, user_key, seznam)."""
    user_key = UserKey()
    pc, user_id, secret = await relay.register(PC, user_key)
    first = (await relay.ctx.store.get_account_list(user_id)).list_bytes
    laptop = await relay.device(LAPTOP)
    await laptop.hello()
    request = await laptop.call("device_add_request", email=EMAIL, device_name=LAPTOP.name,
                                device_class="computer", key_agreement_key=LAPTOP.key_agreement_key,
                                key_agreement_signature=LAPTOP.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    await laptop.call("device_add_confirm", pairing_id=pairing_id, totp_code=relay.code(secret))
    await pc.notification("device_add_pending")
    added_at = {"pc": relay.clock.now() - 30}
    device_list = user_key.signed_list(version=2, user_id=user_id, realm="apssh",
                                       issued_at=relay.clock.now(), devices=[PC, LAPTOP], previous=first,
                                       added_at=added_at)
    await pc.call("device_add_approve", pairing_id=pairing_id, device_list=list(device_list),
                  wrapped_user_key=WRAPPED)
    await laptop.notification("device_add_result")
    await pc.drain()
    await laptop.drain()
    pc.inbox.clear()
    laptop.inbox.clear()
    relay.clock.advance(30)
    return pc, laptop, user_id, secret, user_key, device_list


async def test_phone_added_with_two_computers(relay):
    pc, laptop, user_id, secret, user_key, current = await _account_with_two_computers(relay)
    phone = await relay.device(PHONE, address="198.51.100.9")
    hello = await phone.hello()
    assert hello["result"]["device_state"] == "unregistered"
    mark = relay.mark()
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    confirm = await phone.call("device_add_confirm", pairing_id=pairing_id, totp_code=relay.code(secret))
    assert confirm["result"] == {"user_public_key": user_key.public_key}
    # zadost dostanou oba pocitace online
    pending_pc = await pc.notification("device_add_pending")
    pending_laptop = await laptop.notification("device_add_pending")
    assert pending_pc == pending_laptop
    assert pending_pc["client_address"] == "198.51.100.9" and pending_pc["signing_key"] == PHONE.signing_key
    assert "replaces_device_id" not in pending_pc
    # telefon po pripojeni znovu vidi cekani na schvaleni
    device_list = user_key.signed_list(version=3, user_id=user_id, realm="apssh",
                                       issued_at=relay.clock.now(), devices=[PC, LAPTOP, PHONE],
                                       previous=current[0])
    # telefon nesmi dostat zabaleny klic (neni pocitac)
    wrong = await laptop.call("device_add_approve", pairing_id=pairing_id, device_list=list(device_list),
                              wrapped_user_key=WRAPPED)
    assert wrong["error"] == {"code": "invalid"}
    approve = await laptop.call("device_add_approve", pairing_id=pairing_id, device_list=list(device_list))
    assert approve["result"] == {}
    result = await phone.notification("device_add_result")
    assert result == {"type": "device_add_result", "pairing_id": pairing_id, "outcome": "approved",
                      "device_list": list(device_list)}
    resolved = await pc.notification("device_add_resolved")
    assert resolved["resolved_by_device_id"] == LAPTOP.device_id and resolved["outcome"] == "approved"
    update = await pc.notification("device_list_update")
    assert update["device_list"] == list(device_list)
    # druhe rozhodnuti uz neplati
    late = await pc.call("device_add_reject", pairing_id=pairing_id)
    assert late["error"] == {"code": "already_resolved"}
    assert relay.events(mark) == [
        "device_add ok step=request", "device_add ok step=confirm", "device_add invalid step=approve",
        "device_add ok step=approve", "device_list_stored ok", "device_added ok",
        "device_add already_resolved step=reject",
    ]
    # e-mail „nove zarizeni“ s adresou zadatele
    recipient, _subject, body = relay.mailer.sent[-1]
    assert recipient == EMAIL and "Telefon" in body and "198.51.100.9" in body
    # telefon je ted registrovany: muze se spojit
    await phone.drain()
    assert (await relay.ctx.store.get_account_list(user_id)).version == 3
    checked = assert_messages_match_fixtures(relay.devices)
    assert {"device_add_request", "device_add_confirm", "device_add_pending", "device_add_result",
            "device_add_resolved", "error"} <= checked


async def test_reject(relay):
    pc, user_id, secret = await relay.register(PC, UserKey())
    phone = await relay.device(PHONE)
    await phone.hello()
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    await phone.call("device_add_confirm", pairing_id=pairing_id, totp_code=relay.code(secret))
    await pc.notification("device_add_pending")
    mark = relay.mark()
    assert (await pc.call("device_add_reject", pairing_id=pairing_id))["result"] == {}
    result = await phone.notification("device_add_result")
    assert result["outcome"] == "rejected"
    assert relay.events(mark) == ["device_add ok step=reject"]
    # telefon zustava neregistrovany
    connect = await phone.call("connect", target_device_id=PC.device_id, application="ssh")
    assert connect["error"] == {"code": "not_allowed"}


async def test_expiry_and_peer_offline(relay):
    pc, user_id, secret = await relay.register(PC, UserKey())
    phone = await relay.device(PHONE)
    await phone.hello()
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    await phone.call("device_add_confirm", pairing_id=pairing_id, totp_code=relay.code(secret))
    await pc.notification("device_add_pending")
    mark = relay.mark()
    relay.clock.advance(5 * 60)
    await expiry.sweep(relay.ctx)
    result = await phone.notification("device_add_result")
    assert result == {"type": "device_add_result", "pairing_id": pairing_id, "outcome": "expired"}
    assert relay.events(mark) == ["device_add expired step=expired"]
    late = await pc.call("device_add_approve", pairing_id=pairing_id,
                         device_list=list(UserKey().signed_list(version=2, user_id=user_id, realm="apssh",
                                                                issued_at=1, devices=[PC, PHONE])))
    assert late["error"] == {"code": "expired"}

    # zadny pocitac online -> peer_offline (az po overeni kodu)
    await pc.close()
    await relay.settle()
    relay.clock.advance(30)
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    confirm = await phone.call("device_add_confirm", pairing_id=request["result"]["pairing_id"],
                               totp_code=relay.code(secret))
    assert confirm["error"] == {"code": "peer_offline"}


async def test_stale_list(relay):
    pc, laptop, user_id, secret, user_key, current = await _account_with_two_computers(relay)
    phone = await relay.device(PHONE)
    await phone.hello()
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    await phone.call("device_add_confirm", pairing_id=pairing_id, totp_code=relay.code(secret))
    # seznam navazany na starou verzi (verze 2 je uz drzena)
    stale = user_key.signed_list(version=2, user_id=user_id, realm="apssh", issued_at=relay.clock.now(),
                                 devices=[PC, LAPTOP, PHONE], previous=b"jina vetev")
    mark = relay.mark()
    result = await pc.call("device_add_approve", pairing_id=pairing_id, device_list=list(stale))
    assert result["error"] == {"code": "stale_list"}
    assert relay.events(mark) == ["device_add stale_list step=approve"]


async def test_unknown_account_gives_bad_code(relay):
    phone = await relay.device(PHONE)
    await phone.hello()
    request = await phone.call("device_add_request", email="nikdo@firma.cz", device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    assert "result" in request            # odpoved neprozradi, zda ucet existuje
    confirm = await phone.call("device_add_confirm", pairing_id=request["result"]["pairing_id"],
                               totp_code="123456")
    assert confirm["error"] == {"code": "bad_code"}


async def test_three_bad_codes_block_pairing(relay):
    pc, user_id, secret = await relay.register(PC, UserKey())
    phone = await relay.device(PHONE)
    await phone.hello()
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    good = relay.code(secret)
    bad = "000000" if good != "000000" else "111111"
    for _ in range(3):
        assert (await phone.call("device_add_confirm", pairing_id=pairing_id,
                                 totp_code=bad))["error"] == {"code": "bad_code"}
    blocked = await phone.call("device_add_confirm", pairing_id=pairing_id, totp_code=good)
    assert blocked["error"]["code"] == "throttled"
    # blok plati i pro novy pairing_id stejneho zarizeni (ucet x zarizeni)
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    blocked = await phone.call("device_add_confirm", pairing_id=request["result"]["pairing_id"],
                               totp_code=good)
    assert blocked["error"]["code"] == "throttled"


async def test_replaces_hint_and_revocation(relay):
    """Preinstalovany notebook se stejnym jmenem: napoveda replaces_device_id, stary dostane bye revoked."""
    pc, laptop, user_id, secret, user_key, current = await _account_with_two_computers(relay)
    new_laptop = Identity("laptop-new", "pc-NOTEBOOK")
    device = await relay.device(new_laptop)
    await device.hello()
    request = await device.call("device_add_request", email=EMAIL, device_name=new_laptop.name,
                                device_class="computer", key_agreement_key=new_laptop.key_agreement_key,
                                key_agreement_signature=new_laptop.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    await device.call("device_add_confirm", pairing_id=pairing_id, totp_code=relay.code(secret))
    pending = await pc.notification("device_add_pending")
    assert pending["replaces_device_id"] == LAPTOP.device_id
    device_list = user_key.signed_list(version=3, user_id=user_id, realm="apssh", issued_at=relay.clock.now(),
                                       devices=[PC, new_laptop], previous=current[0])
    assert (await pc.call("device_add_approve", pairing_id=pairing_id, device_list=list(device_list),
                          wrapped_user_key=WRAPPED))["result"] == {}
    assert (await laptop.notification("bye"))["reason"] == "revoked"
    await relay.settle()
    assert "disconnect ok reason=bye_revoked" in relay.events()


async def test_reconnect_sees_approved_pending(relay):
    """Telefon se odpoji pred vysledkem: po pripojeni ho najde v `pending`, pak hello se seznamem."""
    user_key = UserKey()
    pc, user_id, secret = await relay.register(PC, user_key)
    first = (await relay.ctx.store.get_account_list(user_id)).list_bytes
    phone = await relay.device(PHONE)
    await phone.hello()
    request = await phone.call("device_add_request", email=EMAIL, device_name=PHONE.name,
                               device_class="phone", key_agreement_key=PHONE.key_agreement_key,
                               key_agreement_signature=PHONE.key_agreement_signature)
    pairing_id = request["result"]["pairing_id"]
    await phone.call("device_add_confirm", pairing_id=pairing_id, totp_code=relay.code(secret))
    await pc.notification("device_add_pending")
    await phone.close()
    await relay.settle()
    device_list = user_key.signed_list(version=2, user_id=user_id, realm="apssh", issued_at=relay.clock.now(),
                                       devices=[PC, PHONE], previous=first)
    assert (await pc.call("device_add_approve", pairing_id=pairing_id,
                          device_list=list(device_list)))["result"] == {}
    phone = await relay.device(PHONE)
    hello = await phone.hello()
    assert hello["result"] == {
        "device_state": "unregistered", "protocol_version": 1,
        "pending": {"kind": "device_add", "id": pairing_id, "state": "approved",
                    "expires_at": request["result"]["expires_at"], "user_public_key": user_key.public_key,
                    "device_list": list(device_list)},
    }
    hello = await phone.hello(device_list=device_list)
    assert hello["result"] == {"device_state": "registered", "protocol_version": 1, "user_id": user_id}
    # dalsi hello uz pending nehlasi
    hello = await phone.hello()
    assert "pending" not in hello["result"]
    assert "hello" in assert_messages_match_fixtures(relay.devices)
