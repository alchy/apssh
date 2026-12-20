"""Ridici spojeni zarizeni (`/ap/v1/control`): WebSocket <-> automat jadra, prikazy, casovac, doruceni.

@component relay
@purpose Jedno ridici spojeni: bajty pres `ap.server.ControlServer`, vyrizeni jeho prikazu nad ulozistem, `tick` podle `next_wake_ms`.
@depends -

Vse, co je videt na jednom spojeni (obal relay, kodek, stav zarizeni, ktera zprava je kdy
dovolena, ping, meze spojeni, duvody `bye`, auditni zaznamy spojeni), dela jadro. Relay:
  * nosi bajty mezi WebSocketem a automatem (`receive` / `take_output`),
  * vyrizuje prikazy automatu (`take_commands`) funkcemi z `HANDLERS` a vraci vysledky
    (`complete`),
  * doruci oznameni od jinych spojeni (`post` -> `offer_notification`) a zavreni (`post_close` -> `close`),
  * vola `tick` nejpozdeji v `next_wake_ms`,
  * zapise log jadra (`take_log`) a po konci uklidi rejstrik a pritomnost.

Prace se spojenim bezi pod zamkem spojeni; jine spojeni sem nic nepise primo, jen prida do
fronty (`post`), takze dve spojeni na sebe nikdy necekaji.
"""
from __future__ import annotations

import asyncio
import contextlib
import secrets
from collections import deque

from aiohttp import WSMsgType, web
from redis.exceptions import RedisError

from . import broadcast, connect, device_add, groups, hello, invites, registration
from .context import CLIENT_ADDRESS, RELAY, RelayContext

#: Kdyz Redis nebo jiny zdroj selze, zarizeni dostane `unavailable` s touto prodlevou.
UNAVAILABLE_RETRY_SECONDS = 5
TIMER_MIN_SLEEP_SECONDS = 0.05
TIMER_MAX_SLEEP_SECONDS = 60.0     # tick je idempotentni; delsi spanek nema smysl ani pri skoku hodin


async def _close_transport(ctx: RelayContext, session, command) -> None:
    """Automat spojeni skoncil; WebSocket zavre a rejstrik uklidi `_flush` / `_cleanup`."""
    return None


def _require_registered(session, command: dict) -> tuple[str, str, bytes] | None:
    """Over prihlasene registrovane zarizeni a shodu realmu/uctu; jinak None (`not_allowed`)."""
    realm = session.realm
    user_id = session.user_id
    device_id = session.device_id
    if not realm or not user_id or not device_id:
        return None
    command_realm = command.get("realm")
    if command_realm is not None and command_realm != realm:
        return None
    command_user = command.get("user_id")
    if command_user is not None and command_user != user_id:
        return None
    return realm, user_id, device_id


def _not_allowed(ctx: RelayContext) -> dict:
    return ctx.core.result("not_allowed") if ctx.core is not None else {"status": "not_allowed"}


async def _invite_create(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, device_id = auth
    box_a = command["box_a"] if "box_a" in command else command.get("box", b"")
    return await invites.invite_create(
        ctx, realm=realm, user_id=user_id, device_id=device_id,
        handle=command.get("handle", b""), box_a=box_a,
    )


async def _invite_cancel(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, _device_id = auth
    return await invites.invite_cancel(
        ctx, realm=realm, user_id=user_id, handle=command.get("handle", b""),
    )


async def _invite_fetch(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, _user_id, device_id = auth
    return await invites.invite_fetch(
        ctx, realm=realm, device_id=device_id, handle=command.get("handle", b""),
        client_address=getattr(session, "client_address", ""),
    )


async def _invite_accept(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, device_id = auth
    box_b = command["box_b"] if "box_b" in command else command.get("box", b"")
    return await invites.invite_accept(
        ctx, realm=realm, user_id=user_id, device_id=device_id,
        handle=command.get("handle", b""), box_b=box_b,
    )


async def _invite_done(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, _device_id = auth
    return await invites.invite_done(
        ctx, realm=realm, user_id=user_id, handle=command.get("handle", b""),
    )


async def _invite_reject(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, _device_id = auth
    return await invites.invite_reject(
        ctx, realm=realm, user_id=user_id, handle=command.get("handle", b""),
    )


async def _invite_status(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, _device_id = auth
    return await invites.invite_status(
        ctx, realm=realm, user_id=user_id, handle=command.get("handle", b""),
    )


async def _contact_remove(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, _device_id = auth
    return await invites.contact_remove(
        ctx, realm=realm, user_id=user_id, peer_user_id=command.get("peer_user_id", ""),
    )


async def _group_edges_sync(ctx: RelayContext, session, command: dict) -> dict:
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, user_id, _device_id = auth
    group_id = command.get("group_id", "")
    raw_members = command.get("member_user_ids", ())
    remove = bool(command.get("remove", False))
    res_fn = ctx.core.result if ctx.core is not None else (lambda s="ok", **kw: {"status": s, **kw})
    if not isinstance(raw_members, (list, tuple)):
        return res_fn("invalid")
    if not remove:
        if not raw_members:
            return res_fn("invalid")
        existing = await ctx.store.get_group_edges(realm, group_id)
        if existing is None or existing["admin_user_id"] == user_id:
            members = [user_id, *raw_members]
        else:
            members = list(raw_members)
    else:
        members = list(raw_members)
    outcome = await groups.group_edges_sync(
        ctx, realm=realm, actor_user_id=user_id, group_id=group_id,
        members=members, remove=remove,
    )
    status = outcome["status"]
    if status == "ok":
        return res_fn("ok")
    if status == "group_member_limit":
        return res_fn("invalid")
    if status in ("invalid", "not_allowed"):
        return res_fn(status)
    return res_fn("not_allowed")


async def _log_control_error(ctx: RelayContext, session, where: str, exc: BaseException) -> None:
    """Zapis sanitizovanou chybu ridiciho spojeni bez uniku tracebacku na drat ani do logu (L-12)."""
    if ctx.events is None:
        return
    with contextlib.suppress(Exception):
        await ctx.events.internal_error(
            where,
            type(exc).__name__,
            client_address=getattr(session, "client_address", ""),
        )


async def _push_register(ctx: RelayContext, session, command: dict) -> dict:
    """Registrace mobilniho push tokenu; v produkci vychoze vypnuta (`push_disabled`, H-06)."""
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, _user_id, device_id = auth
    if not ctx.config.push_enabled or ctx.push is None or not ctx.push.enabled:
        return {"status": "push_disabled"}
    return await ctx.push.register_token(
        realm,
        device_id,
        str(command.get("platform", "")),
        str(command.get("token", "")),
    )


async def _push_unregister(ctx: RelayContext, session, command: dict) -> dict:
    """Odregistrace mobilniho push tokenu; v produkci vychoze vypnuta (`push_disabled`, H-06)."""
    auth = _require_registered(session, command)
    if auth is None:
        return _not_allowed(ctx)
    realm, _user_id, device_id = auth
    if not ctx.config.push_enabled or ctx.push is None or not ctx.push.enabled:
        return {"status": "push_disabled"}
    return await ctx.push.unregister_token(realm, device_id)


#: Prikaz jadra -> vyrizovac `async (ctx, session, command) -> vysledek | None`.
HANDLERS = {
    "lookup_device": hello.lookup_device,
    "store_device_list": hello.store_device_list,
    "session_ready": hello.session_ready,
    "refresh_presence": hello.refresh_presence,
    "start_registration": registration.start_registration,
    "verify_registration_code": registration.verify_registration_code,
    "create_account": registration.create_account,
    "cancel_registration": registration.cancel_registration,
    "start_device_add": device_add.start_device_add,
    "verify_device_add_code": device_add.verify_device_add_code,
    "approve_device_add": device_add.approve_device_add,
    "reject_device_add": device_add.reject_device_add,
    "open_session": connect.open_session,
    "invite_create": _invite_create,
    "invite_cancel": _invite_cancel,
    "invite_fetch": _invite_fetch,
    "invite_accept": _invite_accept,
    "invite_done": _invite_done,
    "invite_reject": _invite_reject,
    "invite_status": _invite_status,
    "contact_remove": _contact_remove,
    "group_edges_sync": _group_edges_sync,
    "push_register": _push_register,
    "push_unregister": _push_unregister,
    "close_transport": _close_transport,
}


class ControlSession:
    """Jedno ridici spojeni: automat jadra, WebSocket a fronta doruceni od jinych spojeni."""

    def __init__(self, ctx: RelayContext, ws, client_address: str) -> None:
        self.ctx = ctx
        self.ws = ws
        self.client_address = client_address
        self.connection_id = secrets.token_hex(8)
        options = {"timing": ctx.timing.connection} if ctx.timing.connection else {}
        self.core = ctx.core.create_connection(client_address, ctx.clock.now_ms(), **options)
        self.state = self.core.state()
        self._lock = asyncio.Lock()
        self._outbox: deque = deque()
        self._later: list = []
        self._tasks: set = set()
        self._timer: asyncio.Task | None = None
        self._closing: asyncio.Task | None = None
        self._cleaned = False

    # == stav (snimek automatu po posledni praci) ===========================

    @property
    def device_id(self) -> bytes:
        return self.state["device_id"] if self.state["authenticated"] else b""

    @property
    def user_id(self) -> str:
        """Neprazdne prave u registrovaneho zarizeni (rozhodlo jadro)."""
        return self.state["user_id"]

    @property
    def realm(self) -> str:
        return self.state["realm"]

    @property
    def closed(self) -> bool:
        return self.state["closed"]

    # == vstupy =============================================================

    def start(self) -> None:
        self.ctx.hub.connections.add(self)
        if self.ctx.timing.timers:
            self._timer = asyncio.create_task(self._run_timer())

    async def receive(self, data: bytes) -> None:
        """Bajty z WebSocketu (hranice zprav WebSocketu nenesou vyznam)."""
        async with self._lock:
            if self.closed:
                return
            try:
                with contextlib.suppress(self.ctx.core.ApError):
                    self.core.receive(data, self.ctx.clock.now_ms())   # chybu obalu jadro zapise a spojeni zavre
                await self._process()
            except Exception as exc:  # noqa: BLE001 - L-12: fail closed bez uniku tracebacku na drat
                await _log_control_error(self.ctx, self, "receive", exc)
                await self._fail_closed()

    async def tick(self) -> None:
        """Casove meze spojeni (handshake, ping, ticho, neregistrovane spojeni)."""
        async with self._lock:
            if self.closed:
                return
            try:
                self.core.tick(self.ctx.clock.now_ms())
                await self._process()
            except Exception as exc:  # noqa: BLE001 - L-12: fail closed
                await _log_control_error(self.ctx, self, "tick", exc)
                await self._fail_closed()

    async def transport_closed(self, reason: str) -> None:
        """WebSocket skoncil (`peer` / `network` / `protocol`)."""
        async with self._lock:
            if not self.closed:
                self.core.transport_closed(reason)
            await self._process()
            await self._cleanup()

    def post(self, notification: dict) -> None:
        """Oznameni od jineho spojeni nebo od relay (stranka, vyprseni); doruci se pod zamkem tohoto spojeni."""
        self._outbox.append(("notify", notification))
        self._kick()

    def post_close(self, reason: str) -> None:
        """`bye` (`shutdown` / `replaced` / `revoked`) a konec spojeni."""
        self._outbox.append(("close", reason))
        self._kick()

    def later(self, action) -> None:
        """Akce (`async () -> None`) az po vysledku prave vyrizovaneho prikazu."""
        self._later.append(action)

    async def settle(self) -> None:
        """Pockej na doruceni ve fronte (testy, ukonceni uzlu)."""
        # Hotova uloha muze byt v mnozine, dokud nedobehne jeji callback - jen nehotove, jinak smycka bez cekani.
        while pending := [task for task in self._tasks if not task.done()]:
            await asyncio.gather(*pending, return_exceptions=True)

    # == prace se spojenim ==================================================

    def _kick(self) -> None:
        task = asyncio.create_task(self._drain())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _drain(self) -> None:
        async with self._lock:
            try:
                await self._process()
            except Exception as exc:  # noqa: BLE001 - L-12: fail closed
                await _log_control_error(self.ctx, self, "drain", exc)
                await self._fail_closed()

    async def _fail_closed(self) -> None:
        """Bezpecne ukonci automat i WebSocket bez odeslani detailu chyby na drat (L-12)."""
        self._outbox.clear()
        self._later.clear()
        if not self.core.state()["closed"]:
            with contextlib.suppress(Exception):
                self.core.close("shutdown")
        self.state = self.core.state()
        with contextlib.suppress(Exception):
            await self.ctx.events.write_core(self.core.take_log())
        await self._cleanup()

    async def _process(self) -> None:
        """Vyrid prikazy automatu a frontu doruceni, pak odesli vystup a zapis log."""
        while True:
            commands = self.core.take_commands()
            for command in commands:
                await self._handle(command)
            if self._outbox:
                self._deliver(*self._outbox.popleft())
                continue
            if not commands:
                break
        await self._flush()

    def _deliver(self, kind: str, value) -> None:
        if self.core.state()["closed"]:
            return
        if kind == "notify":
            # False = spojeni oznameni ted neprijima (pred hello, jiny stav zarizeni) - zahodit;
            # vadne oznameni je chyba relay a vyjimka projde.
            self.core.offer_notification(value)
        else:
            self.core.close(value)

    async def _handle(self, command) -> None:
        ctx = self.ctx
        cmd_name = str(command.get("command", ""))
        handler = HANDLERS.get(cmd_name)
        self.state = self.core.state()          # vyrizovac vidi stav, ve kterem jadro prikaz vydalo
        internal_fault = False
        if handler is None:
            internal_fault = True
            await _log_control_error(ctx, self, f"unknown_command:{cmd_name}", KeyError(cmd_name))
            result = ctx.core.result("unavailable", retry_after=UNAVAILABLE_RETRY_SECONDS)
        else:
            try:
                result = await handler(ctx, self, command)
            except (RedisError, OSError):
                result = ctx.core.result("unavailable", retry_after=UNAVAILABLE_RETRY_SECONDS)
            except Exception as exc:  # noqa: BLE001 - L-12: catch-all bez uniku Python tracebacku
                internal_fault = True
                await _log_control_error(ctx, self, f"handler:{cmd_name}", exc)
                result = ctx.core.result("unavailable", retry_after=UNAVAILABLE_RETRY_SECONDS)
        if command["awaits_result"] and not self.core.state()["closed"]:
            now_ms = ctx.clock.now_ms()
            try:
                self.core.complete(command["id"], result, now_ms)
            except (ctx.core.ApError, ValueError, TypeError):
                # Vysledek, ktery k prikazu nepatri, je chyba relay; zarizeni nesmi cekat navzdy.
                fallback = ("not_allowed" if isinstance(result, dict)
                            and result.get("status") == "push_disabled" else "unavailable")
                self.core.complete(command["id"], ctx.core.result(fallback), now_ms)
        if internal_fault:
            self._later.clear()
            await self._fail_closed()
            return
        self.state = self.core.state()
        await ctx.events.write_core(self.core.take_log())
        later, self._later = self._later, []
        for action in later:
            try:
                await action()
            except (RedisError, OSError):
                pass
            except Exception as exc:  # noqa: BLE001 - L-12: sanitizovane zalogovani selhani deferred akce
                await _log_control_error(ctx, self, f"later:{cmd_name}", exc)

    async def _flush(self) -> None:
        await self.ctx.events.write_core(self.core.take_log())
        data = self.core.take_output()
        if data and not self.ws.closed:
            with contextlib.suppress(ConnectionError, RuntimeError):
                await self.ws.send_bytes(data)
        self.state = self.core.state()
        if self.closed:
            await self._cleanup()

    async def _cleanup(self) -> None:
        """Po konci spojeni: zavrit WebSocket, uklidit rejstrik a pritomnost, stav ostatnim."""
        if self._cleaned:
            return
        self._cleaned = True
        ctx = self.ctx
        ctx.hub.connections.discard(self)
        if self._timer is not None and self._timer is not asyncio.current_task():
            self._timer.cancel()
        if not self.ws.closed:
            # Zavreni ceka na odpoved protejsku (az `timeout` WebSocketu) - nedrzet tim zamek ani frontu.
            self._closing = asyncio.create_task(self.ws.close())
        if not self.state["hello_done"]:
            return
        device_id, user_id = self.device_id, self.user_id
        was_current = ctx.hub.remove(device_id, self)
        with contextlib.suppress(RedisError, OSError):
            await ctx.store.clear_presence(device_id, self.connection_id)
            if was_current and user_id:
                await broadcast.send_devices_status(ctx, user_id)

    async def _run_timer(self) -> None:
        """`tick` nejpozdeji v `next_wake_ms` (0 = automat je zavreny)."""
        while True:
            wake = self.core.next_wake_ms()
            if wake == 0:
                return
            delay = (wake - self.ctx.clock.now_ms()) / 1000
            await asyncio.sleep(min(TIMER_MAX_SLEEP_SECONDS, max(TIMER_MIN_SLEEP_SECONDS, delay)))
            await self.tick()


async def control_handler(request: web.Request) -> web.WebSocketResponse:
    """WebSocket `/ap/v1/control`."""
    ctx: RelayContext = request.app[RELAY]
    ws = web.WebSocketResponse(max_msg_size=2 * 65537, compress=False)
    await ws.prepare(request)
    session = ControlSession(ctx, ws, request[CLIENT_ADDRESS])
    session.start()
    reason = "peer"
    try:
        async for message in ws:
            if message.type == WSMsgType.BINARY:
                await session.receive(message.data)
            elif message.type == WSMsgType.TEXT:
                # Protokol zna jen binarni zpravy: transport porusil protokol (v auditu
                # `protocol_error`), WebSocket konci kodem 1003 (nepodporovana data).
                reason = "protocol"
                await ws.close(code=1003)
                break
            elif message.type == WSMsgType.ERROR:
                reason = "network"
                break
        if ws.close_code is None:
            reason = "network"
    except (ConnectionError, asyncio.TimeoutError):
        reason = "network"
    except Exception as exc:  # noqa: BLE001 - L-12: catch-all na urovni WebSocket smycky, fail closed
        reason = "network"
        await _log_control_error(ctx, session, "control_handler", exc)
        if not ws.closed:
            with contextlib.suppress(Exception):
                await ws.close(code=1011)
    finally:
        with contextlib.suppress(Exception):
            await session.transport_closed(reason)
        with contextlib.suppress(Exception):
            await session.settle()
    return ws
