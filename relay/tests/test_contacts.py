"""Testy uvodu do kontaktu: pozvanky (QR), hrany mezi ucty, spojeni po hrane, limity, izolace.

@component relay_tests
@purpose Cely tok pozvanky, jedna ziva pozvanka, spotreba pri prvnim doruceni, lhuty, brana spojeni mezi ucty, limity a max_devices.
@depends relay
"""
from __future__ import annotations

import asyncio
import json

import pytest
from fake_device import Identity

from ap_relay import expiry, keys, store

from conftest import _relay_environment

RAW = {
    "public_host": "relay.example.org",
    "admin.realm": "apssh",
    "realm.apssh.slots_total": 16,
    "realm.apchat.slots_total": 16,
    "realm.apchat.contacts": True,
    "realm.apchat.client_role_applications": ["chat"],
    "realm.other.slots_total": 16,
    "realm.other.contacts": True,
}


@pytest.fixture(autouse=True)
def long_presence(monkeypatch):
    """Hodiny testu se posouvaji rucne; pritomnost zarizeni (90 s) by jinak vyprsela, aniz by ji obnovil ping."""
    monkeypatch.setattr(store, "PRESENCE_SECONDS", 10**6)


def handle_of(number: int) -> bytes:
    return bytes([number]) * 8


def box_of(number: int) -> bytes:
    return bytes([number]) * 40


async def account(relay, label: str, realm: str = "apchat"):
    """Ucet s jednim zarizenim; vrat (spojeni, user_id, tajemstvi TOTP)."""
    device, user_id, secret = await relay.register(Identity(label, label.upper()), email=f"{label}@example.org", realm=realm)
    await device.pump()
    device.inbox.clear()
    return device, user_id, secret


async def failure(device, operation: str) -> dict:
    return await device.wait("operation_failed", operation=operation)


async def create(owner, number: int) -> bytes:
    await owner.do("invite_create", handle_of(number), box_of(number))
    created = await owner.wait("invite_created")
    assert created["handle"] == handle_of(number) and created["expires_in"] == 300
    return handle_of(number)


async def befriend(relay, owner, guest, number: int = 1) -> None:
    """Cely tok pozvanky az po schvaleni; po nem maji oba ucty hranu."""
    handle = await create(owner, number)
    await guest.do("invite_fetch", handle)
    assert (await guest.wait("invite_fetched"))["box"] == box_of(number)
    await guest.do("invite_accept", handle, box_of(number + 100))
    await guest.wait("invite_accepted")
    await owner.wait("invite_requested")
    await owner.do("invite_done", handle)
    await owner.wait("invite_approved")
    await guest.wait("invite_result_received")
    await relay.settle()


async def edges(device) -> list[str]:
    await device.do("contact_list")
    return [item["user_id"] for item in (await device.wait("contact_list_received"))["contacts"]]


async def test_full_flow_creates_the_edge_for_both():
    async for relay in _relay_environment(RAW):
        alice, alice_id, _ = await account(relay, "alice")
        bob, bob_id, _ = await account(relay, "bob")
        handle = await create(alice, 1)
        await bob.do("invite_fetch", handle)
        assert (await bob.wait("invite_fetched"))["box"] == box_of(1)
        assert await edges(alice) == [] and await edges(bob) == []

        await bob.do("invite_accept", handle, box_of(101))
        accepted = await bob.wait("invite_accepted")
        assert accepted["expires_in"] == 300
        request = await alice.wait("invite_requested")
        assert request["handle"] == handle and request["box"] == box_of(101) and request["expires_in"] == 300
        await bob.do("invite_status", handle)
        waiting = await bob.wait("invite_status_received")
        assert (waiting["state"], waiting["expires_in"]) == ("waiting", 300)
        assert await edges(alice) == []          # hrana vznika az po invite_done

        relay.clock.advance(100)
        await alice.do("invite_done", handle)
        await alice.wait("invite_approved")
        result = await bob.wait("invite_result_received")
        assert result["handle"] == handle and result["outcome"] == "done"
        assert await edges(alice) == [bob_id] and await edges(bob) == [alice_id]
        await bob.do("invite_status", handle)
        assert (await bob.wait("invite_status_received"))["state"] == "done"
        # box_b se neukladal a po spotrebe neni ani box_a
        assert await relay.ctx.redis.hget(keys.invite(handle), "box_a") == b""


async def test_logs_never_carry_handle_or_boxes():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        mark = relay.mark()
        await befriend(relay, alice, bob)
        text = " ".join(record.message for record in relay.records[mark:])
        for secret in (handle_of(1), box_of(1), box_of(101)):
            assert secret.hex() not in text
        steps = [(m["event"], m.get("step")) for m in relay.messages(mark) if m["event"] in ("invite", "contact")]
        assert ("invite", "create") in steps and ("invite", "accept") in steps and ("invite", "done") in steps
        assert ("contact", "created") in steps


async def test_reject_gives_no_edge_and_tells_the_guest():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        handle = await create(alice, 1)
        await bob.do("invite_accept", handle, box_of(101))
        await bob.wait("invite_accepted")
        await alice.wait("invite_requested")
        await alice.do("invite_reject", handle)
        await alice.wait("invite_reject_done")
        assert (await bob.wait("invite_result_received"))["outcome"] == "rejected"
        assert await edges(alice) == [] and await edges(bob) == []
        await bob.do("invite_status", handle)
        assert (await bob.wait("invite_status_received"))["state"] == "rejected"
        await alice.do("invite_done", handle)               # po odmitnuti uz schvalit nejde
        assert (await failure(alice, "invite_done"))["error_code"] == "invite_invalid"


async def test_new_invite_cancels_the_old_one():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        old = await create(alice, 1)
        new = await create(alice, 2)
        cancelled = await alice.wait("invite_cancelled_by_relay")
        assert cancelled["handle"] == old
        await bob.do("invite_fetch", old)
        assert (await failure(bob, "invite_fetch"))["error_code"] == "invite_invalid"
        await bob.do("invite_fetch", new)
        assert (await bob.wait("invite_fetched"))["box"] == box_of(2)


async def test_cancel_invalidates_the_qr_and_is_quiet_for_strangers():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        handle = await create(alice, 1)
        await bob.do("invite_cancel", handle)               # cizi zrusit nemuze, ale nic se nedozvi
        await bob.wait("invite_cancel_done")
        await bob.do("invite_fetch", handle)
        await bob.wait("invite_fetched")
        await alice.do("invite_cancel", handle)
        await alice.wait("invite_cancel_done")
        await bob.do("invite_fetch", handle)
        assert (await failure(bob, "invite_fetch"))["error_code"] == "invite_invalid"
        await bob.do("invite_accept", handle, box_of(101))
        assert (await failure(bob, "invite_accept"))["error_code"] == "invite_invalid"


async def test_invalid_handles_look_the_same_and_cost_the_same():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        other, _, _ = await account(relay, "carol", realm="other")
        handle = await create(alice, 1)
        expired = await create(alice, 2)
        relay.clock.advance(301)
        fresh = await create(alice, 3)
        await other.do("invite_create", handle_of(9), box_of(9))
        await other.wait("invite_created")
        calls = []
        original = relay.ctx.redis.execute_command

        async def counting(*arguments, **options):
            calls.append(arguments[0])
            return await original(*arguments, **options)
        relay.ctx.redis.execute_command = counting
        answers = []
        # neexistujici, prosly (rizeny hodinami), cizi realm, vlastni uchyt a zruseny
        await alice.do("invite_cancel", fresh)
        await alice.wait("invite_cancel_done")
        for who, target in ((bob, handle_of(7)), (bob, expired), (bob, handle_of(9)), (alice, fresh), (bob, fresh)):
            calls.clear()
            await who.do("invite_fetch", target)
            answers.append(((await failure(who, "invite_fetch"))["error_code"], tuple(calls)))
        assert {answer[0] for answer in answers} == {"invite_invalid"}
        assert len({answer[1] for answer in answers}) == 1        # stejna prace u vsech pripadu
        relay.ctx.redis.execute_command = original


async def test_expired_qr_and_sweeper_clean_up():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        handle = await create(alice, 1)
        relay.clock.advance(299)
        await bob.do("invite_fetch", handle)
        await bob.wait("invite_fetched")
        relay.clock.advance(2)
        await bob.do("invite_fetch", handle)
        assert (await failure(bob, "invite_fetch"))["error_code"] == "invite_invalid"
        mark = relay.mark()
        await expiry.sweep(relay.ctx)
        assert not await relay.ctx.redis.exists(keys.invite(handle))
        assert not await relay.ctx.redis.exists(keys.invite_live((await relay.ctx.store.get_device(alice.identity.device_id))["user_id"]))
        assert "invite expired step=expired" in relay.events(mark)


async def test_accept_with_owner_offline_burns_nothing():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        handle = await create(alice, 1)
        await alice.drop()
        await relay.settle()
        await bob.do("invite_accept", handle, box_of(101))
        assert (await failure(bob, "invite_accept"))["error_code"] == "peer_offline"
        alice = await relay.device(alice.identity, realm="apchat")
        await bob.do("invite_accept", handle, box_of(101))      # tentyz QR dal plati
        await bob.wait("invite_accepted")
        assert (await alice.wait("invite_requested"))["box"] == box_of(101)


async def test_two_scans_race_one_wins_and_replay_is_refused():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        carol, _, _ = await account(relay, "carol")
        handle = await create(alice, 1)
        await asyncio.gather(bob.do("invite_accept", handle, box_of(101)), carol.do("invite_accept", handle, box_of(102)))
        outcomes = []
        for guest in (bob, carol):
            event = await guest.wait_any("invite_accepted", "operation_failed")
            outcomes.append((event["event"], event.get("error_code")))
        assert sorted(outcomes) == [("invite_accepted", None), ("operation_failed", "invite_invalid")]
        await alice.wait("invite_requested")
        await alice.pump()
        assert not [e for e in alice.inbox if e["event"] == "invite_requested"]     # jedina zadost
        # opakovani (stejny box_b znovu) po spotrebe QR: invite_invalid
        for guest in (bob, carol):
            await guest.do("invite_accept", handle, box_of(101))
            assert (await failure(guest, "invite_accept"))["error_code"] == "invite_invalid"
        # nikdo jiny nez ten, kdo QR prijal, se na vysledek neptá
        winner = bob if outcomes[0][0] == "invite_accepted" else carol
        loser = carol if winner is bob else bob
        await loser.do("invite_status", handle)
        assert (await failure(loser, "invite_status"))["error_code"] == "invite_invalid"
        await winner.do("invite_status", handle)
        assert (await winner.wait("invite_status_received"))["state"] == "waiting"


async def test_approval_window_and_result_retention():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        handle = await create(alice, 1)
        await bob.do("invite_accept", handle, box_of(101))
        await bob.wait("invite_accepted")
        await alice.wait("invite_requested")
        relay.clock.advance(120)
        await bob.do("invite_status", handle)
        assert (await bob.wait("invite_status_received"))["expires_in"] == 180
        relay.clock.advance(181)
        await alice.do("invite_done", handle)
        assert (await failure(alice, "invite_done"))["error_code"] == "invite_expired"
        await relay.settle()
        assert (await bob.wait("invite_result_received"))["outcome"] == "expired"
        assert await edges(alice) == []
        await bob.do("invite_status", handle)
        assert (await bob.wait("invite_status_received"))["state"] == "expired"
        relay.clock.advance(15 * 60 + 1)
        await expiry.sweep(relay.ctx)
        await bob.do("invite_status", handle)
        assert (await failure(bob, "invite_status"))["error_code"] == "invite_invalid"
        assert not await relay.ctx.redis.exists(keys.invite(handle))


async def test_sweeper_expires_the_approval_and_tells_the_guest():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        handle = await create(alice, 1)
        await bob.do("invite_accept", handle, box_of(101))
        await bob.wait("invite_accepted")
        relay.clock.advance(301)
        mark = relay.mark()
        await expiry.sweep(relay.ctx)
        await relay.settle()
        assert (await bob.wait("invite_result_received"))["outcome"] == "expired"
        assert "invite expired step=expired" in relay.events(mark)
        await bob.do("invite_status", handle)
        assert (await bob.wait("invite_status_received"))["state"] == "expired"


async def test_connect_needs_an_edge_and_looks_the_same_without_one():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        carol, _, _ = await account(relay, "carol")
        stranger, _, _ = await account(relay, "dave", realm="other")
        unknown = bytes(32)
        for target in (bob.identity.device_id, stranger.identity.device_id, unknown):
            await alice.do("connect_contact", target, "chat")
            assert (await failure(alice, "connect"))["error_code"] == "not_allowed"

        await befriend(relay, alice, bob)
        await alice.do("connect_contact", bob.identity.device_id, "chat")
        accepted = await alice.wait("connect_accepted")
        assert accepted["target_device_id"] == bob.identity.device_id
        # hrana neznamena hranu s dalsimi ucty ani s cizim realmem
        for target in (carol.identity.device_id, stranger.identity.device_id, unknown):
            await alice.do("connect_contact", target, "chat")
            assert (await failure(alice, "connect"))["error_code"] == "not_allowed"
        # hrana plati v obou smerech a jen na online zarizeni
        await bob.do("connect_contact", alice.identity.device_id, "chat")
        await bob.wait("connect_accepted")
        await bob.drop()
        await relay.settle()
        await alice.do("connect_contact", bob.identity.device_id, "chat")
        assert (await failure(alice, "connect"))["error_code"] == "not_allowed"


async def test_remove_deletes_the_edge_for_both_and_tells_nobody():
    async for relay in _relay_environment(RAW):
        alice, alice_id, _ = await account(relay, "alice")
        bob, bob_id, _ = await account(relay, "bob")
        await befriend(relay, alice, bob)
        await alice.do("contact_remove", bob_id)
        assert (await alice.wait("contact_removed"))["user_id"] == bob_id
        await relay.settle()
        await bob.pump()
        assert bob.inbox == []                              # druha strana se nic nedozvi
        assert await edges(alice) == [] and await edges(bob) == []
        await bob.do("connect_contact", alice.identity.device_id, "chat")
        assert (await failure(bob, "connect"))["error_code"] == "not_allowed"
        await alice.do("contact_remove", bob_id)            # opakovane smazani je v poradku
        await alice.wait("contact_removed")


async def test_realm_without_contacts_refuses_everything():
    async for relay in _relay_environment(RAW):
        ssh, _, _ = await account(relay, "ssh", realm="apssh")
        _, someone, _ = await account(relay, "someone", realm="apssh")
        calls = (("invite_create", (handle_of(1), box_of(1))), ("invite_cancel", (handle_of(1),)),
                 ("invite_fetch", (handle_of(1),)), ("invite_accept", (handle_of(1), box_of(1))),
                 ("invite_reject", (handle_of(1),)), ("invite_done", (handle_of(1),)),
                 ("invite_status", (handle_of(1),)), ("contact_remove", (someone,)), ("contact_list", ()))
        for operation, arguments in calls:
            await ssh.do(operation, *arguments)
            assert (await failure(ssh, operation))["error_code"] == "not_allowed", operation


async def test_max_edges_is_checked_at_accept_and_at_done():
    async for relay in _relay_environment({**RAW, "contacts.max_edges": 1}):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        carol, _, _ = await account(relay, "carol")
        dave, _, _ = await account(relay, "dave")
        await befriend(relay, alice, bob)
        # bob je plny: prijeti cizi pozvanky skonci contact_limit a nic nespotrebuje
        handle = await create(dave, 5)
        await bob.do("invite_accept", handle, box_of(105))
        assert (await failure(bob, "invite_accept"))["error_code"] == "contact_limit"
        # carol prijme pozvanku plne alice: limit alice se pozna az pri schvaleni
        handle = await create(alice, 6)
        await carol.do("invite_accept", handle, box_of(106))
        await carol.wait("invite_accepted")
        await alice.wait("invite_requested")
        await alice.do("invite_done", handle)
        assert (await failure(alice, "invite_done"))["error_code"] == "contact_limit"
        assert len(await edges(alice)) == 1 and await edges(carol) == []


async def test_rate_limits():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        for number in range(1, 21):
            await alice.do("invite_create", handle_of(number), box_of(number))
            await alice.wait("invite_created")
        await alice.do("invite_create", handle_of(21), box_of(21))
        refused = await failure(alice, "invite_create")
        assert refused["error_code"] == "throttled" and refused["retry_after"] > 0
        for _ in range(30):
            await bob.do("invite_fetch", handle_of(200))
            assert (await failure(bob, "invite_fetch"))["error_code"] == "invite_invalid"
        await bob.do("invite_fetch", handle_of(200))
        assert (await failure(bob, "invite_fetch"))["error_code"] == "throttled"
        for _ in range(10):
            await bob.do("invite_accept", handle_of(201), box_of(1))
            assert (await failure(bob, "invite_accept"))["error_code"] == "invite_invalid"
        await bob.do("invite_accept", handle_of(201), box_of(1))
        assert (await failure(bob, "invite_accept"))["error_code"] == "throttled"
        relay.clock.advance(3600)                           # nove okno
        await bob.do("invite_accept", handle_of(201), box_of(1))
        assert (await failure(bob, "invite_accept"))["error_code"] == "invite_invalid"


async def test_fetch_is_limited_per_address_too():
    async for relay in _relay_environment(RAW):
        # ctyri zarizeni z jedne adresy: kazde pod svym limitem, dohromady nad limitem adresy
        devices = [(await account(relay, f"user{index}"))[0] for index in range(4)]
        refused = 0
        for round_ in range(8):
            for device in devices:
                await device.do("invite_fetch", handle_of(200 + round_))
                event = await device.wait("operation_failed", operation="invite_fetch")
                refused += event["error_code"] == "throttled"
        assert refused == 4 * 8 - 30


async def test_max_devices_refuses_a_second_device():
    async for relay in _relay_environment({**RAW, "realm.apchat.max_devices": 1}):
        pc, _, secret = await account(relay, "alice")
        newcomer = await relay.device(Identity("second", "SECOND"), realm="apchat")
        await newcomer.do("start_device_add", "alice@example.org")
        await newcomer.wait("device_add_created")
        await newcomer.do("confirm_device_add", relay.code(secret))
        refused = await failure(newcomer, "device_add_confirm")
        assert refused["error_code"] == "device_limit"
        await pc.pump()
        assert not [e for e in pc.inbox if e["event"] == "device_add_requested"]    # pocitac se nic nedozvi


async def test_max_devices_allows_up_to_the_limit():
    async for relay in _relay_environment({**RAW, "realm.apchat.max_devices": 2}):
        pc, _, secret = await account(relay, "alice")
        second, pairing_id = await relay.request_device_add(Identity("second", "SECOND"), secret,
                                                            email="alice@example.org", realm="apchat")
        await pc.wait("device_add_requested", pairing_id=pairing_id)
        await pc.do("approve_device_add", pairing_id)
        await pc.wait("device_add_decided")
        await relay.settle()
        await second.do("confirm_pairing_code")
        await second.wait("device_add_completed")
        relay.clock.advance(60)
        third = await relay.device(Identity("third", "THIRD"), realm="apchat")
        await third.do("start_device_add", "alice@example.org")
        await third.wait("device_add_created")
        await third.do("confirm_device_add", relay.code(secret))
        assert (await failure(third, "device_add_confirm"))["error_code"] == "device_limit"


async def test_account_reset_drops_edges_and_the_live_invite():
    async for relay in _relay_environment(RAW):
        alice, alice_id, secret = await account(relay, "alice")
        bob, bob_id, _ = await account(relay, "bob")
        await befriend(relay, alice, bob)
        handle = await create(alice, 7)
        await alice.drop()
        await relay.settle()
        reset, user_id, _ = await relay.register(Identity("alice2", "ALICE2"), email="alice@example.org",
                                                 realm="apchat", secret=secret)
        assert user_id == alice_id
        assert await edges(bob) == [] and await edges(reset) == []
        assert not await relay.ctx.redis.exists(keys.invite(handle))
        assert not await relay.ctx.redis.exists(keys.invite_live(alice_id))


async def test_audit_trail_has_the_invite_steps():
    async for relay in _relay_environment(RAW):
        alice, _, _ = await account(relay, "alice")
        bob, _, _ = await account(relay, "bob")
        mark = relay.mark()
        await befriend(relay, alice, bob)
        await bob.do("invite_accept", handle_of(1), box_of(1))
        await failure(bob, "invite_accept")
        events = relay.events(mark)
        assert "invite ok step=create" in events and "invite ok step=fetch" in events
        assert "invite ok step=accept" in events and "invite ok step=done" in events
        assert "invite invite_invalid step=accept" in events
        records = [json.loads(r.message) for r in relay.records[mark:]]
        assert all("handle" not in r and "box" not in r for r in records)
