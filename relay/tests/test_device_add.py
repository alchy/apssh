"""Testy R2 (pridani zarizeni): vice pocitacu, schvaleni, zamitnuti, vyprseni, peer_offline, stale_list.

@component relay_tests
@purpose Brana pridani zarizeni vcetne posloupnosti udalosti auditu a e-mailu „nove zarizeni“.
@depends relay
"""
from __future__ import annotations

from conftest import EMAIL
from fake_device import Identity

from apssh_relay import device_add, expiry, limits


def _pc() -> Identity:
    return Identity("pc", "PC-pracovna")


def _laptop() -> Identity:
    return Identity("laptop", "PC-notebook")


def _phone() -> Identity:
    return Identity("phone", "Telefon", device_class="phone", role="client")


async def _account_with_two_computers(relay):
    """Ucet s PC a notebookem (oba online); vrat (pc, laptop, user_id, secret)."""
    pc, user_id, secret = await relay.register(_pc())
    await pc.pump()
    pc.inbox.clear()
    laptop = await relay.add_device(_laptop(), secret, pc)
    await laptop.pump()
    laptop.inbox.clear()
    return pc, laptop, user_id, secret


async def test_phone_added_with_two_computers(relay):
    pc, laptop, user_id, secret = await _account_with_two_computers(relay)
    assert (await relay.ctx.store.get_account_list(user_id)).version == 2
    phone_identity = _phone()
    mark = relay.mark()
    phone, pairing_id = await relay.request_device_add(phone_identity, secret, address="198.51.100.9")
    # zadost dostanou oba pocitace online, se stejnym parovacim kodem jako telefon
    code = (phone.events[-1])["pairing_code"]
    pending_pc = await pc.wait("device_add_requested", pairing_id=pairing_id)
    pending_laptop = await laptop.wait("device_add_requested", pairing_id=pairing_id)
    assert pending_pc["pairing_code"] == pending_laptop["pairing_code"] == code
    assert pending_pc["client_address"] == "198.51.100.9" and pending_pc["new_device_id"] == phone_identity.device_id
    assert pending_pc["expires_at"] == relay.clock.now() + 300
    assert not pending_pc.get("replaces_device_id")
    # schvali notebook
    await laptop.do("approve_device_add", pairing_id)
    assert (await laptop.wait("device_add_decided"))["approved"]
    await relay.settle()
    await phone.do("confirm_pairing_code")
    completed = await phone.wait("device_add_completed")
    assert not completed.get("wrapped_user_key")          # telefon (klient) klic uctu nedostava
    resolved = await pc.wait("device_add_resolved_elsewhere")
    assert resolved["resolved_by_device_id"] == laptop.identity.device_id and resolved["outcome"] == "approved"
    changed = await pc.wait("device_list_changed")
    assert changed["version"] == 3
    await relay.settle()
    assert relay.events(mark) == [
        "connect ok device_state=unregistered",
        "device_add ok step=request", "device_add ok step=confirm",
        "device_add ok step=approve", "device_list_stored ok", "device_added ok",
        "connect ok device_state=registered",
    ]
    # e-mail „nove zarizeni“ s adresou zadatele
    recipient, _subject, body = relay.mailer.sent[-1]
    assert recipient == EMAIL and "Telefon" in body and "198.51.100.9" in body
    assert (await relay.ctx.store.get_account_list(user_id)).version == 3
    # druhe rozhodnuti uz neplati (jadro zna rozhodnuti z device_add_resolved)
    await phone.wait("hello_completed", device_state="registered")


async def test_reject(relay):
    pc, user_id, secret = await relay.register(_pc())
    phone, pairing_id = await relay.request_device_add(_phone(), secret)
    await pc.wait("device_add_requested", pairing_id=pairing_id)
    mark = relay.mark()
    await pc.do("reject_device_add", pairing_id)
    assert not (await pc.wait("device_add_decided"))["approved"]
    ended = await phone.wait("device_add_ended")
    assert ended["end"] == "rejected"
    await relay.settle()
    assert relay.events(mark) == ["device_add ok step=reject"]
    assert not phone.client.state()["registered"]


async def test_expiry_announced_to_computers(relay):
    pc, laptop, user_id, secret = await _account_with_two_computers(relay)
    phone, pairing_id = await relay.request_device_add(_phone(), secret)
    await pc.wait("device_add_requested", pairing_id=pairing_id)
    await laptop.wait("device_add_requested", pairing_id=pairing_id)
    mark = relay.mark()
    relay.clock.advance(5 * 60)
    await expiry.sweep(relay.ctx)
    ended = await phone.wait("device_add_ended")
    assert ended["end"] == "expired"
    for computer in (pc, laptop):
        resolved = await computer.wait("device_add_resolved_elsewhere")
        assert resolved["outcome"] == "expired" and not resolved.get("resolved_by_device_id")
    assert relay.events(mark) == ["device_add expired step=expired"]
    # prosla zadost se uz neda schvalit - pocitac ji po oznameni nezna
    assert await relay.ctx.store.load_pairing(pairing_id) is None


async def test_peer_offline(relay):
    pc, user_id, secret = await relay.register(_pc())
    await pc.close()
    await relay.settle()
    phone = await relay.device(_phone())
    await phone.do("start_device_add", EMAIL)
    await phone.wait("device_add_created")
    mark = relay.mark()
    await phone.do("confirm_device_add", relay.code(secret))
    failed = await phone.wait("operation_failed")
    assert failed["error_code"] == "peer_offline"
    assert relay.events(mark) == ["device_add peer_offline step=confirm"]


async def test_stale_list(relay):
    """Schvaleni se seznamem navazanym na jiny drzeny seznam: relay neulozi (porovnani a ulozeni atomicky)."""
    pc, laptop, user_id, secret = await _account_with_two_computers(relay)
    phone, pairing_id = await relay.request_device_add(_phone(), secret)
    await pc.wait("device_add_requested", pairing_id=pairing_id)
    session = relay.ctx.hub.get(pc.identity.device_id)
    account = await relay.ctx.store.get_account_list(user_id)
    command = {"pairing_id": pairing_id, "user_id": user_id, "realm": "apssh",
               "new_device_id": phone.identity.device_id, "signed_device_list": account.signed_device_list,
               "version": account.version + 1, "list_hash": bytes(32), "held_list_hash": bytes(32)}
    result = await device_add.approve_device_add(relay.ctx, session, command)
    assert result["status"] == "stale_list"
    assert (await relay.ctx.store.get_account_list(user_id)).version == account.version
    # zadost dal ceka - skutecne schvaleni projde
    await pc.do("approve_device_add", pairing_id)
    assert (await pc.wait("device_add_decided"))["approved"]


async def test_unknown_account_gives_bad_code(relay):
    phone = await relay.device(_phone())
    mark = relay.mark()
    await phone.do("start_device_add", "nikdo@firma.cz")
    await phone.wait("device_add_created")           # odpoved neprozradi, zda ucet existuje
    await phone.do("confirm_device_add", "123456")
    failed = await phone.wait("operation_failed")
    assert failed["error_code"] == "bad_code"
    assert relay.events(mark) == ["device_add ok step=request", "device_add bad_code step=confirm"]


async def test_three_bad_codes_block_pairing(relay):
    pc, user_id, secret = await relay.register(_pc())
    phone = await relay.device(_phone())
    await phone.do("start_device_add", EMAIL)
    await phone.wait("device_add_created")
    good = relay.code(secret)
    bad = "000000" if good != "000000" else "111111"
    mark = relay.mark()
    for _ in range(3):
        await phone.do("confirm_device_add", bad)
        assert (await phone.wait("operation_failed"))["error_code"] == "bad_code"
    await phone.do("confirm_device_add", good)
    assert (await phone.wait("operation_failed"))["error_code"] == "throttled"
    # blok plati i pro novy pairing_id stejneho zarizeni (ucet x zarizeni)
    phone.client.discard_device_add()
    await phone.do("start_device_add", EMAIL)
    await phone.wait("device_add_created")
    await phone.do("confirm_device_add", good)
    assert (await phone.wait("operation_failed"))["error_code"] == "throttled"
    assert relay.events(mark) == ["device_add bad_code step=confirm"] * 3 + [
        "device_add throttled step=confirm limit=totp",
        "device_add expired step=expired",          # nova zadost nahradila predchozi rozpracovanou
        "device_add ok step=request", "device_add throttled step=confirm limit=totp"]


async def test_no_email_only_limit(relay):
    """Pridani zarizeni nema limit na samotny e-mail: cizi zadosti na adresu uctu vlastnika nezablokuji."""
    pc, user_id, secret = await relay.register(_pc())
    for index in range(limits.DEVICE_ADD_ADDRESS.count):
        stranger = await relay.device(Identity(f"cizi{index}", "Cizi"), address=f"192.0.2.{index + 1}")
        await stranger.do("start_device_add", EMAIL)
        await stranger.wait("device_add_created")
        await stranger.close()
    # vlastnik z jine adresy projde
    phone, pairing_id = await relay.request_device_add(_phone(), secret, address="198.51.100.77")
    await pc.wait("device_add_requested", pairing_id=pairing_id)
    # limit adresy plati dal (adresa 192.0.2.1 uz jednu zadost ma)
    blocked = await relay.device(Identity("dalsi", "Dalsi"), address="192.0.2.1")
    for _ in range(limits.DEVICE_ADD_ADDRESS.count - 1):
        await blocked.do("start_device_add", EMAIL)
        await blocked.wait("device_add_created")
    mark = relay.mark()
    await blocked.do("start_device_add", EMAIL)
    failed = await blocked.wait("operation_failed")
    assert failed["error_code"] == "throttled"
    assert relay.events(mark) == ["device_add throttled step=request limit=device_add_address"]


async def test_replaces_hint_and_revocation(relay):
    """Preinstalovany notebook se stejnym jmenem: napoveda replaces_device_id, stary dostane bye revoked."""
    pc, laptop, user_id, secret = await _account_with_two_computers(relay)
    new_laptop = Identity("laptop-new", "pc-NOTEBOOK")
    device, pairing_id = await relay.request_device_add(new_laptop, secret)
    pending = await pc.wait("device_add_requested", pairing_id=pairing_id)
    assert pending["replaces_device_id"] == laptop.identity.device_id
    await pc.do("approve_device_add", pairing_id)
    await pc.wait("device_add_decided")
    closed = await laptop.wait("connection_closed")
    assert closed["reason"] == "bye_revoked"
    await relay.settle()
    assert "disconnect ok reason=bye_revoked" in relay.events()
    account = await relay.ctx.store.get_account_list(user_id)
    assert account.device_ids() == {pc.identity.device_id, new_laptop.device_id}


async def test_reconnect_sees_approved_pending(relay):
    """Telefon se odpoji pred vysledkem: po pripojeni ho najde v `pending` a dokonci pridani."""
    pc, user_id, secret = await relay.register(_pc())
    phone_identity = _phone()
    phone, pairing_id = await relay.request_device_add(phone_identity, secret)
    await pc.wait("device_add_requested", pairing_id=pairing_id)
    await phone.drop()
    await relay.settle()
    await pc.do("approve_device_add", pairing_id)
    await pc.wait("device_add_decided")
    await relay.settle()
    phone = await relay.device(phone_identity, hello=False)
    hello = await phone.wait("hello_completed")
    assert hello["device_state"] == "unregistered"
    assert hello["pending"]["kind"] == "device_add" and hello["pending"]["state"] == "approved"
    assert hello["pending_id"] == pairing_id
    # automat zarizeni obnovi parovani; uzivatel potvrdi kod a zarizeni posle hello se seznamem
    await phone.wait("device_add_code_ready")
    await phone.do("confirm_pairing_code")
    await phone.wait("device_add_completed")
    hello = await phone.wait("hello_completed", device_state="registered")
    assert hello["user_id"] == user_id
    await relay.settle()
    # rozpracovana operace je pryc: dalsi spojeni uz pending nehlasi
    await phone.close()
    await relay.settle()
    phone = await relay.device(phone_identity)
    assert phone.events[0]["device_state"] == "registered" and phone.events[0]["pending"] is None
    assert phone.events[0]["pending_id"] == b""


async def test_device_added_email_failure(relay):
    """Upozorneni „nove zarizeni“ neodeslo: zarizeni pridano, audit `email_failed` (druh device_added)."""
    pc, user_id, secret = await relay.register(_pc())
    phone, pairing_id = await relay.request_device_add(_phone(), secret)
    await pc.wait("device_add_requested", pairing_id=pairing_id)
    relay.mailer.fail = True
    mark = relay.mark()
    await pc.do("approve_device_add", pairing_id)
    await pc.wait("device_add_decided")
    await relay.settle()
    assert relay.events(mark) == ["device_add ok step=approve", "device_list_stored ok", "device_added ok",
                                  "email_failed ok email_kind=device_added"]
    assert (await relay.ctx.store.get_account_list(user_id)).version == 2
