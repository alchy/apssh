"""Testy nahrazeni zarizeni na limitu `max_devices`: limit + 1 jen jako nahrazeni, lhuta, kontakty a dokonceni odvolanim.

@component relay_tests
@purpose Druhe zarizeni na limitu 1 jen jako (jedine) nahrazeni, treti vzdy ne, bez zapnuti ne, po lhute ho relay vyradi, nahrazujici zarizeni nema pristup ke kontaktum, dokonceni odvolanim v obou poradich.
@depends relay
"""
from __future__ import annotations

import pytest
from fake_device import Identity

from ap_relay import expiry, replacement, store

from conftest import _relay_environment
from test_contacts import RAW, account, befriend, edges, failure

REPLACING = {**RAW, "realm.apchat.max_devices": 1, "realm.apchat.max_devices_replacement_hours": 24}
EMAIL = "alice@example.org"
DAY = 24 * 3600


@pytest.fixture(autouse=True)
def long_presence(monkeypatch):
    monkeypatch.setattr(store, "PRESENCE_SECONDS", 10**6)


async def add_second(relay, pc, secret, label="second", approve=True):
    """Tok pridani druheho zarizeni uctu `alice` v realmu apchat (zadost, schvaleni, potvrzeni kodu)."""
    device, pairing_id = await relay.request_device_add(Identity(label, label.upper()), secret, email=EMAIL, realm="apchat")
    await pc.wait("device_add_requested", pairing_id=pairing_id)
    await pc.do("approve_device_add", pairing_id)
    await pc.wait("device_add_decided")
    await relay.settle()
    await device.do("confirm_pairing_code")
    await device.wait("device_add_completed")
    await relay.settle()
    await device.pump()
    await pc.pump()
    device.inbox.clear()
    pc.inbox.clear()
    relay.clock.advance(30)
    return device


async def refused_third(relay, secret, label="third"):
    newcomer = await relay.device(Identity(label, label.upper()), realm="apchat")
    await newcomer.do("start_device_add", EMAIL)
    await newcomer.wait("device_add_created")
    await newcomer.do("confirm_device_add", relay.code(secret))
    return (await failure(newcomer, "device_add_confirm"))["error_code"]


async def pending(relay, user_id):
    return await replacement.get(relay.ctx, user_id)


async def test_second_device_is_a_replacement_and_the_third_is_refused():
    async for relay in _relay_environment(REPLACING):
        pc, user_id, secret = await account(relay, "alice")
        second = await add_second(relay, pc, secret)
        record = await pending(relay, user_id)
        assert record is not None and record["device_id"] == second.identity.device_id
        assert record["expires_at"] == record["started_at"] + DAY
        assert len((await relay.ctx.store.get_account_list(user_id)).devices) == 2
        relay.clock.advance(30)
        assert await refused_third(relay, secret) == "device_limit"
        await pc.pump()
        assert not [e for e in pc.inbox if e["event"] == "device_add_requested"]


async def test_without_the_replacement_hours_the_second_device_is_refused():
    async for relay in _relay_environment({**RAW, "realm.apchat.max_devices": 1}):
        pc, user_id, secret = await account(relay, "alice")
        newcomer = await relay.device(Identity("second", "SECOND"), realm="apchat")
        await newcomer.do("start_device_add", EMAIL)
        await newcomer.wait("device_add_created")
        await newcomer.do("confirm_device_add", relay.code(secret))
        assert (await failure(newcomer, "device_add_confirm"))["error_code"] == "device_limit"
        assert await pending(relay, user_id) is None


async def test_status_tells_the_remaining_time_and_the_deadline_excludes_the_newer_device():
    async for relay in _relay_environment(REPLACING):
        pc, user_id, secret = await account(relay, "alice")
        second = await add_second(relay, pc, secret)
        from ap_relay import broadcast
        await broadcast.send_devices_status(relay.ctx, user_id)
        await pc.pump()
        status = [e for e in pc.inbox if e["event"] == "devices_status_received"][-1]
        entries = {entry["device_id"]: entry for entry in status["devices"]}
        assert "replacement_expires_in" not in entries[pc.identity.device_id]
        assert 0 < entries[second.identity.device_id]["replacement_expires_in"] <= DAY
        pc.inbox.clear()

        relay.clock.advance(DAY + 1)
        await expiry.sweep(relay.ctx)
        await relay.settle()
        closed = await second.wait("connection_closed")
        assert closed["reason"] == "bye_revoked"
        await pc.pump()
        status = [e for e in pc.inbox if e["event"] == "devices_status_received"][-1]
        assert {e["device_id"]: e for e in status["devices"]}[second.identity.device_id]["replacement_expires_in"] == 0
        # relay ho nevede jako zarizeni uctu, v podepsanem seznamu zustava az do `revoke`
        assert await replacement.is_excluded(relay.ctx, user_id, second.identity.device_id)
        assert len((await relay.ctx.store.get_account_list(user_id)).devices) == 2
        relay.clock.advance(30)
        assert await refused_third(relay, secret) == "device_limit"
        again = await relay.device(second.identity, realm="apchat")
        await again.pump()
        hello = [e for e in again.events if e["event"] == "hello_completed"][-1]
        assert hello["device_state"] != "registered"

        # uzivatel ho odvola na puvodnim zarizeni: zaznam se uvolni a nahrazeni jde zacit znovu
        await pc.do("revoke_device", second.identity.device_id)
        await relay.settle()
        assert await pending(relay, user_id) is None
        relay.clock.advance(30)
        await add_second(relay, pc, secret, label="fourth")
        assert (await pending(relay, user_id)) is not None


async def test_pending_device_has_no_access_to_contacts():
    async for relay in _relay_environment(REPLACING):
        alice, alice_id, secret = await account(relay, "alice")
        bob, bob_id, _ = await account(relay, "bob")
        await befriend(relay, alice, bob)
        second = await add_second(relay, alice, secret)
        # nahrazujici zarizeni: zadne pozvanky, kontakty ani spojeni s kontaktem
        for operation, arguments in (("invite_create", (b"\x09" * 8, b"\x09" * 40)), ("contact_list", ()),
                                     ("contact_remove", (bob_id,)), ("invite_fetch", (b"\x09" * 8,))):
            await second.do(operation, *arguments)
            assert (await failure(second, operation))["error_code"] == "not_allowed"
        await second.do("connect_contact", bob.identity.device_id, "chat")
        assert (await failure(second, "connect"))["error_code"] == "not_allowed"
        # a ani kontakt se na nej nedostane
        await bob.do("connect_contact", second.identity.device_id, "chat")
        assert (await failure(bob, "connect"))["error_code"] == "not_allowed"
        # puvodni zarizeni hranu dal ma, v uctu se nahrazujici zarizeni se zbytkem uctu spojit smi
        await bob.do("connect_contact", alice.identity.device_id, "chat")
        await bob.wait("connect_accepted")
        assert await edges(alice) == [bob_id]
        await second.do("connect", alice.identity.device_id, "apssh")
        await second.wait("connect_accepted")


@pytest.mark.parametrize("new_revokes_old", [True, False])
async def test_revoking_completes_or_cancels_the_replacement(new_revokes_old):
    async for relay in _relay_environment(REPLACING):
        alice, alice_id, secret = await account(relay, "alice")
        bob, bob_id, _ = await account(relay, "bob")
        await befriend(relay, alice, bob)
        second = await add_second(relay, alice, secret)
        if new_revokes_old:
            # dokonceno: nove zarizeni odvola puvodni; ucet je na limitu a nove zarizeni uz ke kontaktum smi
            await second.do("revoke_device", alice.identity.device_id)
            closed = await alice.wait("connection_closed")
            assert closed["reason"] == "bye_revoked"
            await relay.settle()
            assert await pending(relay, alice_id) is None
            assert await edges(second) == [bob_id]
            await second.do("connect_contact", bob.identity.device_id, "chat")
            await second.wait("connect_accepted")
            remaining = {second.identity.device_id}
        else:
            # zruseno: puvodni zarizeni odvola nove
            await alice.do("revoke_device", second.identity.device_id)
            closed = await second.wait("connection_closed")
            assert closed["reason"] == "bye_revoked"
            await relay.settle()
            assert await pending(relay, alice_id) is None
            assert await edges(alice) == [bob_id]
            remaining = {alice.identity.device_id}
        assert (await relay.ctx.store.get_account_list(alice_id)).device_ids() == remaining
        # ucet je znovu na limitu: nahrazeni jde zacit znovu (a treti pri nem ne)
        relay.clock.advance(30)
        survivor = second if new_revokes_old else alice
        await add_second(relay, survivor, secret, label="next")
        assert await pending(relay, alice_id) is not None
