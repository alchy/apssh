"""Testy spojeni (connect -> incoming_session) a datove nohy (sparovani, prelevani, 4001, 4002).

@component relay_tests
@purpose Role cile, peer_offline, tokeny jednorazove, sparovani do limitu, bajty po smerech v auditu a na ucet.
@depends relay
"""
from __future__ import annotations

import asyncio

import apssh.errors
import pytest
from aiohttp import WSMsgType
from fake_device import Identity, proxy_headers

from apssh_relay import keys
from apssh_relay.events import utc_day


async def _two_devices(relay):
    """Ucet s PC (both) a notebookem (client), oba online."""
    pc, user_id, secret = await relay.register(Identity("pc", "PC-pracovna"))
    await pc.pump()
    pc.inbox.clear()
    laptop = await relay.add_device(Identity("laptop", "PC-notebook", role="client"), secret, pc)
    await laptop.pump()
    laptop.inbox.clear()
    await pc.pump()
    pc.inbox.clear()
    return pc, laptop, user_id


async def _connect(caller, target):
    """`connect` z volajiciho; vrat (prijato, prichozi u cile)."""
    await caller.do("connect", target.identity.device_id, "ssh")
    accepted = await caller.wait("connect_accepted")
    incoming = await target.wait("incoming_session_received")
    return accepted, incoming


async def _leg(relay, token: bytes):
    ws = await relay.client.ws_connect("/apssh/v1/leg/1", headers=proxy_headers())
    await ws.send_bytes(token)
    return ws


async def test_connect_and_pipe(relay):
    pc, laptop, user_id = await _two_devices(relay)
    mark = relay.mark()
    accepted, incoming = await _connect(laptop, pc)
    assert accepted["leg_node"] == "1" and len(accepted["session_token"]) == 32
    assert accepted["target_device_id"] == pc.identity.device_id
    assert incoming["session_id"] == accepted["session_id"]
    assert incoming["from_device_id"] == laptop.identity.device_id
    assert incoming["session_token"] != accepted["session_token"]

    caller = await _leg(relay, accepted["session_token"])
    target = await _leg(relay, incoming["session_token"])
    await caller.send_bytes(b"\x00\x30" + bytes(48))
    message = await target.receive(timeout=5)
    assert message.type == WSMsgType.BINARY and message.data == b"\x00\x30" + bytes(48)
    await target.send_bytes(b"odpoved")
    assert (await caller.receive(timeout=5)).data == b"odpoved"
    await caller.close()
    message = await target.receive(timeout=5)
    assert message.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING)
    await target.close()
    await relay.settle()
    assert relay.events(mark) == ["session_open ok", "session_close ok reason=peer"]
    closed = relay.messages(mark)[-1]
    assert (closed["bytes_to_target"], closed["bytes_to_caller"]) == (50, 7)
    traffic = await relay.ctx.redis.get(keys.traffic("apssh", user_id, utc_day(relay.clock.now())))
    assert int(traffic) == 50 + 7


async def test_token_is_single_use_and_invalid_closes_4001(relay):
    pc, laptop, user_id = await _two_devices(relay)
    accepted, _incoming = await _connect(laptop, pc)
    token = accepted["session_token"]
    first = await _leg(relay, token)
    await asyncio.sleep(0.05)
    mark = relay.mark()
    second = await _leg(relay, token)               # stejny token podruhe
    message = await second.receive(timeout=5)
    assert message.type == WSMsgType.CLOSE and second.close_code == 4001
    assert relay.events(mark) == ["leg_rejected reason=token_invalid"]
    # spatna delka tokenu
    third = await _leg(relay, b"kratky")
    await third.receive(timeout=5)
    assert third.close_code == 4001
    # prvni noha bez protejsku: 4002 po limitu sparovani (v testu 0,5 s)
    message = await first.receive(timeout=5)
    assert message.type == WSMsgType.CLOSE and first.close_code == 4002
    await relay.settle()
    assert relay.events()[-1] == "session_close ok reason=pair_timeout"
    closed = relay.messages()[-1]
    assert (closed["bytes_to_target"], closed["bytes_to_caller"]) == (0, 0)


async def test_expired_token(relay):
    pc, laptop, user_id = await _two_devices(relay)
    accepted, _incoming = await _connect(laptop, pc)
    relay.clock.advance(31)
    leg = await _leg(relay, accepted["session_token"])
    await leg.receive(timeout=5)
    assert leg.close_code == 4001


async def test_target_role_and_offline(relay):
    pc, laptop, user_id = await _two_devices(relay)
    mark = relay.mark()
    # notebook ma roli client: na nej se pripojit nelze
    await pc.do("connect", laptop.identity.device_id, "ssh")
    assert (await pc.wait("operation_failed"))["error_code"] == "not_allowed"
    # sam na sebe a cizi zarizeni odmitne uz automat zarizeni (pred odeslanim); kdyby zprava prisla,
    # odmitne ji jadro relay (invalid / not_allowed) - pokryto testy knihovny, relay je neopakuje
    for target in (pc.identity.device_id, bytes(32)):
        with pytest.raises(apssh.errors.InvalidArgumentError):
            await pc.do("connect", target, "ssh")
    await pc.close()
    await relay.settle()
    await laptop.do("connect", pc.identity.device_id, "ssh")
    assert (await laptop.wait("operation_failed"))["error_code"] == "peer_offline"
    events = relay.events(mark)
    assert events[0] == "session_open not_allowed"
    assert events[-1] == "session_open peer_offline"


async def test_unregistered_cannot_connect(relay):
    device = await relay.device(Identity("pc", "PC-pracovna"))
    with pytest.raises(apssh.errors.ApsshError):
        await device.do("connect", bytes(32), "ssh")


async def test_leg_on_other_node_is_not_found(relay):
    response = await relay.client.get("/apssh/v1/leg/2", headers=proxy_headers())
    assert response.status == 404


async def test_pipe_backpressure_large_transfer(relay):
    """Vetsi prenos v mnoha zpravach dorazi cely a ve spravnem poradi."""
    pc, laptop, user_id = await _two_devices(relay)
    accepted, incoming = await _connect(laptop, pc)
    caller = await _leg(relay, accepted["session_token"])
    target = await _leg(relay, incoming["session_token"])
    chunks = [bytes([index % 256]) * 16384 for index in range(64)]

    async def send():
        for chunk in chunks:
            await caller.send_bytes(chunk)

    sender = asyncio.create_task(send())
    received = b""
    while len(received) < sum(map(len, chunks)):
        received += (await target.receive(timeout=5)).data
    await sender
    assert received == b"".join(chunks)
    await caller.close()
    await target.close()
