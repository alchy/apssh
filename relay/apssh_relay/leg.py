"""Datova noha (`/apssh/v1/leg/<uzel>`): token v prvni zprave, sparovani do 30 s, preleva bajty.

@component relay
@purpose Sparuje dve nohy relace podle jednorazovych tokenu a preleva bajty oboustranne se zpetnym tlakem.
@depends -

Relay v noze nic necte ani nepridava (apssh-protocol.md kap. 7). Do
sparovani druhou nohu necte vubec - drzi tak 0 B prijatych dat (mez je 4 KiB)
a zpetny tlak dela TCP. Po sparovani `send_bytes` ceka na vyprazdneni
vystupu, takze rychly odesilatel nepreplni pamet relay.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from aiohttp import WSMsgType, web

from .context import CLIENT_ADDRESS, RELAY, RelayContext
from .events import utc_day

TOKEN_BYTES = 32
CLOSE_TOKEN_INVALID = 4001
CLOSE_PAIR_TIMEOUT = 4002


@dataclass
class WaitingLeg:
    side: str
    ws: web.WebSocketResponse
    paired: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())
    done: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())


@dataclass
class LegBroker:
    """Nohy cekajici na protejsek (jen tento uzel; jine uzly az s M4)."""

    waiting: dict[bytes, WaitingLeg] = field(default_factory=dict)


LEG_BROKER = web.AppKey("leg_broker", LegBroker)


async def _copy(source: web.WebSocketResponse, target: web.WebSocketResponse, counter: list[int]) -> None:
    while True:
        message = await source.receive()
        if message.type != WSMsgType.BINARY:
            return
        counter[0] += len(message.data)
        await target.send_bytes(message.data)


async def _pipe(first: web.WebSocketResponse, second: web.WebSocketResponse) -> int:
    """Prelevej oba smery, dokud jedna noha neskonci; pak zavri obe. Vraci pocet bajtu."""
    counter = [0]
    tasks = [asyncio.create_task(_copy(first, second, counter)),
             asyncio.create_task(_copy(second, first, counter))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for ws in (first, second):
            if not ws.closed:
                await ws.close()
    return counter[0]


async def _session_closed(ctx: RelayContext, session_id: bytes, reason: str, byte_count: int) -> None:
    record = await ctx.store.get_session(session_id)
    if record is None:
        return
    if byte_count:
        await ctx.store.add_traffic(record["realm"], record["user_id"], utc_day(ctx.clock.now()), byte_count)
    await ctx.events.audit("session_close", realm=record["realm"], device_id=record["caller_device_id"],
                           user_id=record["user_id"], client_address=record["caller_address"],
                           session_id=session_id, reason=reason)


async def leg_handler(request: web.Request) -> web.WebSocketResponse:
    ctx: RelayContext = request.app[RELAY]
    broker: LegBroker = request.app[LEG_BROKER]
    if request.match_info["node"] != ctx.node:
        raise web.HTTPNotFound()
    ws = web.WebSocketResponse(compress=False, max_msg_size=4 * 65536)
    await ws.prepare(request)
    client_address = request[CLIENT_ADDRESS]

    async def reject(reason: str, code: int) -> web.WebSocketResponse:
        await ctx.events.relay("leg_rejected", client_address=client_address, reason=reason)
        await ws.close(code=code)
        return ws

    try:
        first = await ws.receive(timeout=ctx.timing.leg_pair_seconds)
    except asyncio.TimeoutError:
        return await reject("token_invalid", CLOSE_TOKEN_INVALID)
    if first.type != WSMsgType.BINARY or len(first.data) != TOKEN_BYTES:
        return await reject("token_invalid", CLOSE_TOKEN_INVALID)
    token_record = await ctx.store.take_leg_token(first.data)
    if token_record is None or token_record["expires_at"] <= ctx.clock.now():
        return await reject("token_invalid", CLOSE_TOKEN_INVALID)
    session_id = bytes.fromhex(token_record["session_id"])
    side = token_record["side"]

    other = broker.waiting.get(session_id)
    if other is None:
        waiting = WaitingLeg(side, ws)
        broker.waiting[session_id] = waiting
        try:
            await asyncio.wait_for(asyncio.shield(waiting.paired), ctx.timing.leg_pair_seconds)
        except asyncio.TimeoutError:
            broker.waiting.pop(session_id, None)
            await ws.close(code=CLOSE_PAIR_TIMEOUT)
            await _session_closed(ctx, session_id, "pair_timeout", 0)
            return ws
        await waiting.done
        return ws
    if other.side == side:
        return await reject("token_invalid", CLOSE_TOKEN_INVALID)
    broker.waiting.pop(session_id, None)
    other.paired.set_result(True)
    try:
        byte_count = await _pipe(other.ws, ws)
        await _session_closed(ctx, session_id, "peer", byte_count)
    finally:
        if not other.done.done():
            other.done.set_result(None)
    return ws
