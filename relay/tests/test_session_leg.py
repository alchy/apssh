"""Relace mezi zarizenimi pres datovou nohu relay: dve skutecne `ap.core.DeviceSession`.

@component relay_tests
@purpose Po connect / incoming_session dve DeviceSession pres WebSocket nohy relay: overeny protejsek, 1 MiB obema smery, radne zavreni a utnuti, 4001, 4002, zarizeni mimo seznam, 4 KiB pred sparovanim.
@depends -

Relay tu nic nerozhoduje o duvere: ap obal (handshake, overeni protejsku podle seznamu,
zaviraci ramec) dela relace knihovny na obou koncich, relay jen preleva sifru a pise audit
`session_close` s tim, co o konci vidi (zavreni WebSocketu, ne zaviraci ramec).
"""
from __future__ import annotations

import asyncio

from ithaca import ap

import ithaca.ap.core
from fake_device import Identity, SessionLeg

MEBIBYTE = 1024 * 1024


def pattern(size: int, salt: int) -> bytes:
    block = bytes((index * 31 + salt) & 0xFF for index in range(4099))
    return (block * (size // len(block) + 1))[:size]


async def _connect(relay, caller, target):
    await caller.do("connect", target.identity.device_id, "ssh")
    accepted = await caller.wait("connect_accepted")
    incoming = await target.wait("incoming_session_received")
    return accepted, incoming


async def _open_both(relay, caller, target):
    """Obe nohy; volajici prvni a jeho handshake relay drzi, nez prijde cil."""
    accepted, incoming = await _connect(relay, caller, target)
    caller_leg = await SessionLeg.from_event(relay.client, caller, accepted, relay.clock)
    await asyncio.sleep(0.1)
    target_leg = await SessionLeg.from_event(relay.client, target, incoming, relay.clock)
    await caller_leg.wait("session_opened")
    await target_leg.wait("session_opened")
    return accepted, caller_leg, target_leg


def _session_config(identity: Identity, event, token: bytes, peer_device_id: bytes) -> dict:
    """Konfigurace relace volajiciho jako z `open_session`, ale s vlastnim tokenem / klici."""
    account = identity.account
    return {"role": "caller", "session_id": event["session_id"], "session_token": token,
            "peer_device_id": peer_device_id, "leg_node": event["leg_node"],
            "account": {"user_id": account["user_id"], "user_public_key": account["user_public_key"],
                        "realm": "ap", "signed_device_list": account["signed_device_list"]}}


async def test_two_sessions_exchange_a_mebibyte_each_way_and_close_cleanly(relay):
    pc, laptop, user_id = await relay.two_devices()
    mark = relay.mark()
    accepted, caller, target = await _open_both(relay, laptop, pc)
    # protejsek overila relace knihovny podle podepsaneho seznamu, ne relay
    assert caller.last("session_opened")["peer_device_id"] == pc.identity.device_id
    assert target.last("session_opened")["peer_device_id"] == laptop.identity.device_id

    to_target, to_caller = pattern(MEBIBYTE, 7), pattern(MEBIBYTE, 91)

    async def push(leg, payload):
        for start in range(0, len(payload), 100_000):
            await leg.send(payload[start:start + 100_000])

    await asyncio.gather(push(caller, to_target), push(target, to_caller))
    await target.until(lambda: len(target.received) >= MEBIBYTE, timeout=30)
    await caller.until(lambda: len(caller.received) >= MEBIBYTE, timeout=30)
    assert bytes(target.received) == to_target and bytes(caller.received) == to_caller

    await caller.close()
    closed = await target.wait("session_closed")
    assert (closed["reason"], closed["clean"]) == ("peer", True)
    assert (caller.last("session_closed")["reason"], caller.last("session_closed")["clean"]) == ("local", True)
    await target.finished()

    audit = await relay.wait_event("session_close", mark)
    assert bytes.fromhex(audit["session_id"]) == accepted["session_id"]
    assert audit["reason"] == "peer"
    # relay prelil presne to, co relace poslaly za tokenem (sifra je o neco delsi nez data)
    assert (audit["bytes_to_target"], audit["bytes_to_caller"]) == (caller.wire_bytes, target.wire_bytes)
    assert audit["bytes_to_target"] > MEBIBYTE and audit["bytes_to_caller"] > MEBIBYTE
    assert relay.events(mark) == ["session_open ok", "session_close ok reason=peer"]
    # log relace je z katalogu a nenese token
    messages = [entry["message"] for entry in target.log]
    assert any(message.startswith('{"event":"e2e_handshake_completed"') for message in messages)
    assert not any(accepted["session_token"].hex() in message.lower() for message in messages)


async def test_truncation_by_one_side_is_not_a_clean_close(relay):
    pc, laptop, user_id = await relay.two_devices()
    mark = relay.mark()
    _accepted, caller, target = await _open_both(relay, laptop, pc)
    await caller.send(b"abc")
    await target.until(lambda: bytes(target.received) == b"abc")
    await caller.cut()                            # WebSocket zmizi bez zaviraciho ramce
    closed = await target.wait("session_closed")
    assert (closed["reason"], closed["clean"]) == ("peer", False)
    assert bytes(target.received) == b"abc"       # prijata data jsou prava, proud nemusi byt cely
    audit = await relay.wait_event("session_close", mark)
    assert audit["reason"] == "peer" and audit["bytes_to_target"] == caller.wire_bytes


async def test_wrong_token_closes_4001(relay):
    pc, laptop, user_id = await relay.two_devices()
    accepted, _incoming = await _connect(relay, laptop, pc)
    mark = relay.mark()
    session = ap.core.DeviceSession(
        _session_config(laptop.identity, accepted, bytes(32), pc.identity.device_id),
        laptop.identity.keys, relay.clock.now_ms())
    leg = await SessionLeg.open(relay.client, session, relay.clock)
    failed = await leg.wait("session_failed")
    assert (failed["transport_reason"], leg.ws.close_code) == ("token_invalid", 4001)
    assert relay.events(mark) == ["leg_rejected reason=token_invalid"]


async def test_second_leg_never_arrives_4002(relay):
    pc, laptop, user_id = await relay.two_devices()
    accepted, _incoming = await _connect(relay, laptop, pc)
    mark = relay.mark()
    leg = await SessionLeg.from_event(relay.client, laptop, accepted, relay.clock)
    failed = await leg.wait("session_failed")     # limit sparovani je v testu 0,5 s
    assert (failed["transport_reason"], leg.ws.close_code) == ("pair_timeout", 4002)
    audit = await relay.wait_event("session_close", mark)
    # handshake volajiciho relay podrzel a nikomu nepredal
    assert (audit["reason"], audit["bytes_to_target"], audit["bytes_to_caller"]) == ("pair_timeout", 0, 0)


async def test_device_outside_the_list_is_refused_by_the_peer(relay):
    """Napadeny relay preda token nohy zarizeni mimo seznam: zadna relace se neotevre."""
    pc, laptop, user_id = await relay.two_devices()
    accepted, incoming = await _connect(relay, laptop, pc)
    outsider = Identity("cizi", "PC-cizi")
    outsider.account = laptop.identity.account     # ma i kopii seznamu, jen v nem neni
    session = ap.core.DeviceSession(
        _session_config(outsider, accepted, accepted["session_token"], pc.identity.device_id),
        outsider.keys, relay.clock.now_ms())
    mark = relay.mark()
    intruder = await SessionLeg.open(relay.client, session, relay.clock)
    target = await SessionLeg.from_event(relay.client, pc, incoming, relay.clock)
    # cil ceka notebook (z incoming_session); handshake je vazany na ocekavane zarizeni
    assert (await intruder.wait("session_failed"))["reason"] == "decrypt_failed"
    assert (await target.wait("session_failed"))["reason"] == "closed"
    assert intruder.last("session_opened") is None and target.last("session_opened") is None
    audit = await relay.wait_event("session_close", mark)
    assert audit["reason"] == "peer"


async def test_relay_naming_an_outsider_as_caller_gets_peer_unknown(relay):
    """Relay lze i o volajicim: cil ocekava zarizeni mimo seznam a jeho relace ho odmitne podle seznamu."""
    pc, laptop, user_id = await relay.two_devices()
    accepted, incoming = await _connect(relay, laptop, pc)
    outsider = Identity("cizi", "PC-cizi")
    outsider.account = laptop.identity.account
    intruder_config = _session_config(outsider, accepted, accepted["session_token"], pc.identity.device_id)
    intruder = await SessionLeg.open(relay.client, ap.core.DeviceSession(
        intruder_config, outsider.keys, relay.clock.now_ms()), relay.clock)
    target_config = dict(_session_config(pc.identity, incoming, incoming["session_token"], outsider.device_id),
                         role="target")
    target = await SessionLeg.open(relay.client, ap.core.DeviceSession(
        target_config, pc.identity.keys, relay.clock.now_ms()), relay.clock)
    failed = await target.wait("session_failed")
    assert failed["reason"] == "peer_unknown"
    assert target.last("session_opened") is None
    await intruder.wait("session_failed")
    assert intruder.last("session_opened") is None


async def test_l08_device_replacement_tears_down_open_data_session(relay):
    """L-08: Nahrazeni zarizeni v `approve_device_add` okamzite utne otevrenou datovou nohu stareho zarizeni."""
    pc, user_id, secret = await relay.register(Identity("pc", "PC-pracovna"))
    await pc.pump()
    pc.inbox.clear()
    laptop = await relay.add_device(Identity("laptop", "PC-notebook"), secret, pc)
    await laptop.pump()
    laptop.inbox.clear()

    _accepted, caller_leg, target_leg = await _open_both(relay, laptop, pc)
    await caller_leg.send(b"pred-nahrazenim")
    await target_leg.until(lambda: bytes(target_leg.received) == b"pred-nahrazenim")

    mark = relay.mark()
    replacement, pairing_id = await relay.request_device_add(Identity("laptop-2", "PC-notebook"), secret)
    pending = await pc.wait("device_add_requested", pairing_id=pairing_id)
    assert pending["replaces_device_id"] == laptop.identity.device_id
    await pc.do("approve_device_add", pairing_id)
    await pc.wait("device_add_decided")

    assert (await laptop.wait("connection_closed"))["reason"] == "bye_revoked"
    assert (await caller_leg.wait("session_closed"))["clean"] is False
    assert (await target_leg.wait("session_closed"))["clean"] is False
    audit = await relay.wait_event("session_close", mark)
    assert audit["reason"] == "bye_revoked"
    await replacement.close()
