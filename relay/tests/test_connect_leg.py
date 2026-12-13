"""Testy spojeni (connect -> incoming_session) a datove nohy (sparovani, prelevani, 4001, 4002).

@component relay_tests
@purpose Role cile, peer_offline, tokeny jednorazove, sparovani do limitu, pocitani bajtu na ucet.
@depends relay
"""
from __future__ import annotations

import asyncio

from aiohttp import WSMsgType
from conftest import EMAIL, assert_messages_match_fixtures
from fake_device import Identity, UserKey, proxy_headers

from apssh_relay import keys
from apssh_relay.events import utc_day

PC = Identity("pc", "PC-pracovna")
LAPTOP = Identity("laptop", "PC-notebook", role="client")
WRAPPED = bytes(113)


async def _two_devices(relay):
    """Ucet s PC (both) a notebookem (client), oba online."""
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
    device_list = user_key.signed_list(version=2, user_id=user_id, realm="apssh", issued_at=relay.clock.now(),
                                       devices=[PC, LAPTOP], previous=first)
    await pc.call("device_add_approve", pairing_id=pairing_id, device_list=list(device_list),
                  wrapped_user_key=WRAPPED)
    await laptop.notification("device_add_result")
    await pc.drain()
    await laptop.drain()
    pc.inbox.clear()
    laptop.inbox.clear()
    return pc, laptop, user_id


async def _leg(relay, token: bytes):
    ws = await relay.client.ws_connect("/apssh/v1/leg/1", headers=proxy_headers())
    await ws.send_bytes(token)
    return ws


async def test_connect_and_pipe(relay):
    pc, laptop, user_id = await _two_devices(relay)
    mark = relay.mark()
    reply = await laptop.call("connect", target_device_id=PC.device_id, application="ssh")
    result = reply["result"]
    assert result["leg_node"] == "1" and len(result["session_token"]) == 32
    incoming = await pc.notification("incoming_session")
    assert incoming["session_id"] == result["session_id"] and incoming["from_device_id"] == LAPTOP.device_id
    assert incoming["session_token"] != result["session_token"]

    caller = await _leg(relay, result["session_token"])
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
    traffic = await relay.ctx.redis.get(keys.traffic("apssh", user_id, utc_day(relay.clock.now())))
    assert int(traffic) == 50 + 7
    assert "connect" in assert_messages_match_fixtures(relay.devices)
    assert "incoming_session" in assert_messages_match_fixtures(relay.devices)


async def test_token_is_single_use_and_invalid_closes_4001(relay):
    pc, laptop, user_id = await _two_devices(relay)
    reply = await laptop.call("connect", target_device_id=PC.device_id, application="ssh")
    token = reply["result"]["session_token"]
    first = await _leg(relay, token)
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


async def test_expired_token(relay):
    pc, laptop, user_id = await _two_devices(relay)
    reply = await laptop.call("connect", target_device_id=PC.device_id, application="ssh")
    relay.clock.advance(31)
    leg = await _leg(relay, reply["result"]["session_token"])
    await leg.receive(timeout=5)
    assert leg.close_code == 4001


async def test_target_role_and_offline(relay):
    pc, laptop, user_id = await _two_devices(relay)
    mark = relay.mark()
    # notebook ma roli client: na nej se pripojit nelze
    refused = await pc.call("connect", target_device_id=LAPTOP.device_id, application="ssh")
    assert refused["error"] == {"code": "not_allowed"}
    # sam na sebe
    refused = await pc.call("connect", target_device_id=PC.device_id, application="ssh")
    assert refused["error"] == {"code": "invalid"}
    # cizi zarizeni
    refused = await laptop.call("connect", target_device_id=bytes(32), application="ssh")
    assert refused["error"] == {"code": "not_allowed"}
    await pc.close()
    await relay.settle()
    offline = await laptop.call("connect", target_device_id=PC.device_id, application="ssh")
    assert offline["error"] == {"code": "peer_offline"}
    events = relay.events(mark)
    assert events[:3] == ["session_open not_allowed", "session_open invalid", "session_open not_allowed"]
    assert events[-1] == "session_open peer_offline"


async def test_unregistered_cannot_connect(relay):
    device = await relay.device(PC)
    await device.hello()
    refused = await device.call("connect", target_device_id=bytes(32), application="ssh")
    assert refused["error"] == {"code": "not_allowed"}


async def test_leg_on_other_node_is_not_found(relay):
    response = await relay.client.get("/apssh/v1/leg/2", headers=proxy_headers())
    assert response.status == 404


async def test_pipe_backpressure_large_transfer(relay):
    """Vetsi prenos v mnoha zpravach dorazi cely a ve spravnem poradi."""
    pc, laptop, user_id = await _two_devices(relay)
    reply = await laptop.call("connect", target_device_id=PC.device_id, application="ssh")
    incoming = await pc.notification("incoming_session")
    caller = await _leg(relay, reply["result"]["session_token"])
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
