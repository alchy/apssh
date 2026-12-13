"""Ridici spojeni zarizeni (`/apssh/v1/control`): obal relay, stav zarizeni, rozdeleni zprav.

@component relay
@purpose Jedno ridici spojeni: handshake a ramce pres jadro, stavovy automat, keepalive, mez 35 minut.
@depends -

Kryptografii i kodek dela jadro (`core_api`); tady je jen stav spojeni
a pravidla katalogu zprav (apssh-messages.md kap. 1 a 3):
  * pred `hello` smi jen `hello` (jinak `not_allowed`);
  * `unregistered` smi registraci a pridani zarizeni, `registered` spojeni
    a schvalovani pridani; `ping` a opakovane `hello` vzdy;
  * chybna nebo neznama zprava bez znameho `request_id` -> `bye invalid`.
"""
from __future__ import annotations

import asyncio
import secrets

from aiohttp import WSMsgType, web
from redis.exceptions import RedisError

from . import broadcast, connect, device_add, hello, registration
from .context import CLIENT_ADDRESS, RELAY, RelayContext
from .core_api import AuthenticatedDevice

#: Jaka zprava je v jakem stavu zarizeni povolena (po `hello`).
UNREGISTERED = "unregistered"
REGISTERED = "registered"
HANDLERS = {
    "hello": (hello.handle_hello, {UNREGISTERED, REGISTERED}),
    "register": (registration.handle_register, {UNREGISTERED}),
    "register_confirm": (registration.handle_register_confirm, {UNREGISTERED}),
    "account_init": (registration.handle_account_init, {UNREGISTERED}),
    "register_cancel": (registration.handle_register_cancel, {UNREGISTERED}),
    "device_add_request": (device_add.handle_request, {UNREGISTERED}),
    "device_add_confirm": (device_add.handle_confirm, {UNREGISTERED}),
    "device_add_approve": (device_add.handle_approve, {REGISTERED}),
    "device_add_reject": (device_add.handle_reject, {REGISTERED}),
    "connect": (connect.handle_connect, {REGISTERED}),
}

#: Kdyz Redis nebo jiny zdroj selze, zarizeni dostane `unavailable` s touto prodlevou.
UNAVAILABLE_RETRY_SECONDS = 5


class ControlSession:
    """Stav jednoho ridiciho spojeni. Transport ma `send_bytes` a `close`."""

    def __init__(self, ctx: RelayContext, transport, client_address: str) -> None:
        self.ctx = ctx
        self.transport = transport
        self.client_address = client_address
        self.connection_id = secrets.token_hex(8)
        self.envelope = ctx.core.create_envelope()
        self.device: AuthenticatedDevice | None = None
        self.hello_done = False
        self.realm = ""
        self.device_info: dict = {}
        self.user_id = ""                       # neprazdne prave u registrovaneho zarizeni
        now = ctx.clock.now()
        self.opened_at = now
        self.last_received = now
        self.last_ping_sent = now
        self.next_request_id = 1
        self.open_pings: set[int] = set()
        self.closed = False
        self.close_reason = "peer"
        self._send_lock = asyncio.Lock()

    # == stav ===============================================================

    @property
    def device_id(self) -> bytes:
        return self.device.device_id if self.device else b""

    @property
    def state(self) -> str:
        return REGISTERED if self.user_id else UNREGISTERED

    # == odesilani ==========================================================

    async def _send(self, plaintext: bytes) -> None:
        # Citac nonce obalu musi jit ve stejnem poradi jako ramce na drate:
        # zapecetit a odeslat pod jednim zamkem (zpravy sem posilaji i jina spojeni).
        async with self._send_lock:
            if self.closed:
                return
            await self.transport.send_bytes(self.envelope.seal(plaintext))

    async def reply(self, request_type: str, request_id: int, result: dict) -> None:
        await self._send(self.ctx.core.codec.encode_result(request_type, request_id, result))

    async def error(self, request_id: int, code: str, retry_after: int | None = None) -> None:
        await self._send(self.ctx.core.codec.encode_error(request_id, code, retry_after))

    async def notify(self, message_type: str, fields: dict) -> None:
        await self._send(self.ctx.core.codec.encode_notification(message_type, fields))

    async def send_ping(self, now: int) -> None:
        request_id = self.next_request_id
        self.next_request_id += 1
        self.open_pings.add(request_id)
        self.last_ping_sent = now
        await self._send(self.ctx.core.codec.encode_request("ping", request_id, {}))

    async def close(self, reason: str, bye: str | None = None) -> None:
        """Zavri spojeni; `reason` z vyctu close_reason jde do auditu `disconnect`."""
        if self.closed:
            return
        if bye is not None and self.device is not None:
            try:
                await self.notify("bye", {"reason": bye})
            except (ConnectionError, RuntimeError):
                pass
        self.closed = True
        self.close_reason = reason
        try:
            await self.transport.close()
        except (ConnectionError, RuntimeError):
            pass

    # == prijem =============================================================

    async def receive_bytes(self, data: bytes) -> None:
        """Bajty z WebSocketu -> jadro -> zpravy."""
        result = self.envelope.receive(data)
        if result.outgoing:
            await self.transport.send_bytes(result.outgoing)
        if result.authenticated is not None:
            self.device = result.authenticated
        for plaintext in result.messages:
            if self.closed:
                return
            await self._handle_message(plaintext)
        if result.failure and not self.closed:
            await self._envelope_failed(result.failure)

    async def _envelope_failed(self, failure: str) -> None:
        if not self.hello_done:
            await self.ctx.events.relay("relay_handshake_rejected", client_address=self.client_address,
                                        reason=failure if failure != "protocol_error" else "message_length")
            self.closed = True
            await self.transport.close()
            return
        await self.close("decrypt_failed" if failure == "decrypt_failed" else "protocol_error")

    async def _handle_message(self, plaintext: bytes) -> None:
        message = self.ctx.core.codec.decode_from_device(plaintext)
        self.last_received = self.ctx.clock.now()
        if message.error is not None:
            if message.kind == "request" and message.request_id is not None and message.error in (
                    "invalid", "unknown_type"):
                await self.error(message.request_id, message.error)
                return
            await self.close("protocol_error", bye="invalid")
            return
        if message.kind == "response":
            if message.request_id in self.open_pings:
                self.open_pings.discard(message.request_id)
                await self._refresh_presence()
                return
            await self.close("protocol_error", bye="invalid")
            return
        if message.kind == "notification":
            if message.type == "bye":
                await self.close("bye_" + str(message.fields["reason"]))
                return
            await self.close("protocol_error", bye="invalid")
            return
        await self._dispatch(message.type, message.request_id, dict(message.fields))

    async def _dispatch(self, message_type: str, request_id: int, fields: dict) -> None:
        if message_type == "ping":
            await self._refresh_presence()
            await self.reply("ping", request_id, {})
            return
        handler, allowed = HANDLERS[message_type]
        if message_type != "hello" and (not self.hello_done or self.state not in allowed):
            await self.error(request_id, "not_allowed")
            return
        try:
            await handler(self.ctx, self, request_id, fields)
        except RedisError:
            await self.error(request_id, "unavailable", UNAVAILABLE_RETRY_SECONDS)

    async def _refresh_presence(self) -> None:
        if self.hello_done and self.ctx.hub.get(self.device_id) is self:
            await self.ctx.store.set_presence(self.device_id, self.ctx.node, self.connection_id,
                                              self.ctx.clock.now())

    # == casovace ===========================================================

    async def check_timers(self, now: int) -> None:
        """Keepalive (ping kazdych 25 s, ticho 60 s = mrtve) a mez 35 minut pro neregistrovana."""
        if self.closed or not self.hello_done:
            return
        timing = self.ctx.timing
        if now - self.last_received >= timing.keepalive_timeout_seconds:
            await self.close("keepalive_timeout")
            return
        if not self.user_id and now - self.opened_at >= timing.unregistered_connection_seconds:
            await self.close("bye_expired", bye="expired")
            return
        if now - self.last_ping_sent >= timing.ping_interval_seconds:
            await self.send_ping(now)

    # == konec ==============================================================

    async def finish(self) -> None:
        """Uklid po zavreni: rejstrik, pritomnost, audit `disconnect`, stav ostatnim."""
        self.closed = True
        if not self.hello_done:
            return
        ctx = self.ctx
        was_current = ctx.hub.get(self.device_id) is self
        ctx.hub.remove(self.device_id, self)
        await ctx.store.clear_presence(self.device_id, self.connection_id)
        await ctx.events.audit("disconnect", realm=self.realm, device_id=self.device_id,
                               user_id=self.user_id, client_address=self.client_address,
                               reason=self.close_reason)
        if self.user_id and was_current:
            await broadcast.send_devices_status(ctx, self.user_id)


async def control_handler(request: web.Request) -> web.WebSocketResponse:
    """WebSocket `/apssh/v1/control`. Hranice zprav WebSocketu nenesou vyznam."""
    ctx: RelayContext = request.app[RELAY]
    ws = web.WebSocketResponse(max_msg_size=2 * 65537, compress=False)
    await ws.prepare(request)
    session = ControlSession(ctx, ws, request[CLIENT_ADDRESS])
    loop = asyncio.get_running_loop()
    handshake_deadline = loop.time() + ctx.timing.handshake_seconds
    try:
        while not session.closed:
            if session.device is None:
                timeout = max(0.0, handshake_deadline - loop.time())
            else:
                timeout = float(ctx.timing.ping_interval_seconds)
            try:
                message = await ws.receive(timeout=timeout)
            except asyncio.TimeoutError:
                if session.device is None:
                    await ctx.events.relay("relay_handshake_rejected",
                                           client_address=session.client_address, reason="closed")
                    session.closed = True
                    break
                await session.check_timers(ctx.clock.now())
                continue
            if message.type == WSMsgType.BINARY:
                await session.receive_bytes(message.data)
            elif message.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED):
                break
            elif message.type == WSMsgType.ERROR:
                session.close_reason = "network"
                break
            else:  # text zpravy protokol nezna
                await session.close("protocol_error", bye="invalid")
    finally:
        if not ws.closed:
            await ws.close()
        await session.finish()
    return ws
