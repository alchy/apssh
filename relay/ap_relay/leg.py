"""Datova noha (`/ap/v1/leg/<uzel>`): token v prvni zprave, sparovani do 30 s, preleva bajty.

@component relay
@purpose Sparuje dve nohy relace podle jednorazovych tokenu a preleva bajty oboustranne se zpetnym tlakem.
@depends -

Relay v noze nic necte ani nepridava (ap-protocol.md kap. 7). Volajici posle handshake
ap obalu hned za tokenem a na druhou nohu neceka: relay ty bajty do sparovani podrzi,
nejvys `HOLD_LIMIT_BYTES` (4 KiB); vic = poruseni protokolu, noha konci kodem 1009.
Po sparovani nejdriv odejde podrzene, pak se preleva; `send_bytes` ceka na vyprazdneni
vystupu, takze rychly odesilatel nepreplni pamet relay (zpetny tlak dela TCP).

Duvod v auditu `session_close` je to, co relay o konci vidi (obsah nevidi, zaviraci ramec
ap obalu nepozna): `peer` = noha poslala zavreni WebSocketu, `network` = spojeni zmizelo
bez nej, `protocol_error` = textova zprava nebo prekrocena mez pred sparovanim,
`pair_timeout` = druha noha neprisla. Radny konec od utnuti rozlisi az zarizeni.
"""
from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterable
from dataclasses import dataclass, field

from aiohttp import WSMsgType, web
from redis.exceptions import RedisError

from .context import CLIENT_ADDRESS, RELAY, RelayContext
from .events import utc_day

TOKEN_BYTES = 32
HOLD_LIMIT_BYTES = 4096
CLOSE_TOKEN_INVALID = 4001
CLOSE_PAIR_TIMEOUT = 4002
CLOSE_TOO_BIG = 1009
#: Nejvetsi zprava WebSocketu nohy (hranice zprav nenesou vyznam; ramec obalu ma nejvys 64 KiB).
MAXIMUM_MESSAGE_BYTES = 4 * 65536


@dataclass
class WaitingLeg:
    """Prvni noha relace: ceka na protejsek a drzi, co mezitim poslala."""

    side: str
    ws: web.WebSocketResponse
    paired: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())
    done: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())


@dataclass
class ActiveLegSession:
    """Sledovana cekajici nebo spojena datova relace pro okamzite utnuti pri `revoke` / `contact_remove`."""

    session_id: bytes
    realm: str
    caller_user_id: str
    target_user_id: str
    caller_device_id: bytes
    target_device_id: bytes
    websockets: set[web.WebSocketResponse] = field(default_factory=set)
    abort: asyncio.Event = field(default_factory=asyncio.Event)
    terminated_reason: str | None = None


@dataclass
class LegBroker:
    """Nohy cekajici na protejsek a aktivni prelevane relace (jen tento uzel; jine uzly az s M4)."""

    waiting: dict[bytes, WaitingLeg] = field(default_factory=dict)
    active: dict[bytes, ActiveLegSession] = field(default_factory=dict)
    issued: dict[bytes, dict] = field(default_factory=dict)
    terminated_ids: set[bytes] = field(default_factory=set)
    #: Bezici relace (cekani a prelevani). Bezi mimo handler pozadavku: aiohttp handler nohy,
    #: jejiz spojeni skonci, zrusi - audit a zavreni druhe nohy ale musi dobehnout.
    tasks: set = field(default_factory=set)

    def register_session(self, session_id: bytes, *, realm: str, caller_user_id: str,
                         target_user_id: str, caller_device_id: bytes, target_device_id: bytes,
                         created_at: int = 0) -> None:
        """Zaznamenej vydanou relaci z `open_session`, aby sla utnout i pred pripojenim nohou."""
        if len(self.issued) > 4096:
            # Bezpecnostni pojistka proti hromadeni nevyuzitych zaznamu v pameti.
            oldest = next(iter(self.issued))
            self.issued.pop(oldest, None)
        self.issued[session_id] = {
            "realm": realm,
            "caller_user_id": caller_user_id,
            "target_user_id": target_user_id,
            "caller_device_id": caller_device_id,
            "target_device_id": target_device_id,
            "created_at": created_at,
        }

    async def _terminate_sessions(self, ctx: RelayContext, session_ids: set[bytes], *, reason: str) -> int:
        to_close: list[web.WebSocketResponse] = []
        for sid in sorted(session_ids):
            if len(self.terminated_ids) > 4096:
                self.terminated_ids.clear()
            self.terminated_ids.add(sid)
            self.issued.pop(sid, None)
            with contextlib.suppress(RedisError, OSError):
                await ctx.store.invalidate_session(sid)
            entry = self.active.get(sid)
            if entry is not None:
                entry.terminated_reason = reason
                entry.abort.set()
                to_close.extend(entry.websockets)
        if to_close:
            await _close_legs(*to_close)
        return len(session_ids)

    async def terminate_for_devices(self, ctx: RelayContext, device_ids: Iterable[bytes], *,
                                    reason: str = "bye_revoked") -> int:
        """Okamzite utni vsechny cekajici i aktivni datove relace odvolanych zarizeni (L-08)."""
        targets = set(device_ids)
        if not targets:
            return 0
        matched: set[bytes] = set()
        for sid, meta in list(self.issued.items()):
            if meta["caller_device_id"] in targets or meta["target_device_id"] in targets:
                matched.add(sid)
        for sid, entry in list(self.active.items()):
            if entry.caller_device_id in targets or entry.target_device_id in targets:
                matched.add(sid)
        if not matched:
            return 0
        return await self._terminate_sessions(ctx, matched, reason=reason)

    async def terminate_between_users(self, ctx: RelayContext, realm: str, user_a: str, user_b: str, *,
                                      reason: str = "bye_revoked") -> int:
        """Okamzite utni vsechny meziuctove datove relace mezi `user_a` a `user_b` po `contact_remove` (M-10)."""
        if not realm or not user_a or not user_b or user_a == user_b:
            return 0
        pair = {user_a, user_b}
        matched: set[bytes] = set()
        for sid, meta in list(self.issued.items()):
            if meta["realm"] == realm and {meta["caller_user_id"], meta["target_user_id"]} == pair:
                matched.add(sid)
        for sid, entry in list(self.active.items()):
            if entry.realm == realm and {entry.caller_user_id, entry.target_user_id} == pair:
                matched.add(sid)
        if not matched:
            return 0
        return await self._terminate_sessions(ctx, matched, reason=reason)

    async def terminate_for_user_cross_account(self, ctx: RelayContext, realm: str, user_id: str, *,
                                               reason: str = "bye_revoked") -> int:
        """Utni vsechny meziuctove datove relace uctu `user_id` (napr. pri R3 resetu uctu)."""
        if not realm or not user_id:
            return 0
        matched: set[bytes] = set()
        for sid, meta in list(self.issued.items()):
            if (meta["realm"] == realm
                    and meta["caller_user_id"] != meta["target_user_id"]
                    and user_id in (meta["caller_user_id"], meta["target_user_id"])):
                matched.add(sid)
        for sid, entry in list(self.active.items()):
            if (entry.realm == realm
                    and entry.caller_user_id != entry.target_user_id
                    and user_id in (entry.caller_user_id, entry.target_user_id)):
                matched.add(sid)
        if not matched:
            return 0
        return await self._terminate_sessions(ctx, matched, reason=reason)


LEG_BROKER = web.AppKey("leg_broker", LegBroker)


def _end_reason(message) -> str | None:
    """Duvod konce nohy podle zpravy WebSocketu; None = binarni data."""
    if message.type == WSMsgType.BINARY:
        return None
    if message.type == WSMsgType.TEXT:
        return "protocol_error"
    if message.type == WSMsgType.CLOSE:
        return "peer"
    return "network"                  # CLOSED / ERROR: spojeni zmizelo bez zavreni WebSocketu


async def _copy(source: web.WebSocketResponse, target: web.WebSocketResponse, counter: list[int],
                first: asyncio.Task | None = None) -> str:
    """Preleva zpravy `source` -> `target`, dokud noha neskonci; vrati duvod konce.

    `first` = cteni, ktere zacalo uz pred sparovanim (jeho vysledek je prvni zprava).
    """
    while True:
        message = await first if first is not None else await source.receive()
        first = None
        reason = _end_reason(message)
        if reason is not None:
            return reason
        try:
            await target.send_bytes(message.data)
        except (ConnectionError, RuntimeError):
            return "network"
        counter[0] += len(message.data)


async def _pipe(caller: web.WebSocketResponse, target: web.WebSocketResponse, counters: dict[str, list[int]],
                first: dict[str, asyncio.Task | None],
                active_entry: ActiveLegSession | None = None) -> str:
    """Prelevej oba smery, dokud jedna noha neskonci nebo neni relace odvolana; vrat duvod.

    `counters["caller"]` = bajty od volajiciho k cili, `counters["target"]` = opacne.
    """
    tasks = {asyncio.create_task(_copy(caller, target, counters["caller"], first.get("caller"))): "caller",
             asyncio.create_task(_copy(target, caller, counters["target"], first.get("target"))): "target"}
    abort_task = asyncio.create_task(active_entry.abort.wait()) if active_entry is not None else None
    wait_set = set(tasks) | ({abort_task} if abort_task is not None else set())
    reason = "network"
    try:
        done, _ = await asyncio.wait(wait_set, return_when=asyncio.FIRST_COMPLETED)
        if active_entry is not None and active_entry.terminated_reason is not None:
            reason = active_entry.terminated_reason
        else:
            finished_copy = next((t for t in done if t in tasks), None)
            reason = finished_copy.result() if finished_copy is not None else "bye_revoked"
    finally:
        for task in tasks:
            task.cancel()
        if abort_task is not None:
            abort_task.cancel()
        await asyncio.gather(*wait_set, return_exceptions=True)
    if active_entry is not None and active_entry.terminated_reason is not None:
        return active_entry.terminated_reason
    return reason


async def _close_legs(*closing) -> None:
    """Zavri nohy (`ws` nebo `(ws, kod)`) soubezne: zavreni ceka na odpoved protejsku (az `timeout`
    WebSocketu) a mlcici noha nesmi zdrzet tu druhou."""
    calls = []
    for item in closing:
        ws, code = item if isinstance(item, tuple) else (item, 1000)
        if ws is not None and not ws.closed:
            calls.append(ws.close(code=code))
    await asyncio.gather(*calls, return_exceptions=True)


async def _session_closed(ctx: RelayContext, session_id: bytes, reason: str, to_target: int, to_caller: int) -> None:
    """Audit `session_close` (nevznika na ridicim spojeni - pise ho relay) a provoz uctu za den.

    Nedostupny Redis zaznam ztrati (nohy se zavrou i tak); radek auditu sam ma nahradni cil.
    """
    try:
        record = await ctx.store.get_session(session_id)
        if record is None:
            return
        if to_target + to_caller:
            await ctx.store.add_traffic(record["realm"], record["user_id"], utc_day(ctx.clock.now()),
                                        to_target + to_caller)
    except (RedisError, OSError):
        return
    await ctx.events.audit("session_close", realm=record["realm"], device_id=record["caller_device_id"],
                           user_id=record["user_id"], client_address=record["caller_address"],
                           session_id=session_id, reason=reason, bytes_to_target=to_target,
                           bytes_to_caller=to_caller)


async def _wait_for_peer(ctx: RelayContext, broker: LegBroker, session_id: bytes,
                         waiting: WaitingLeg, active_entry: ActiveLegSession) -> None:
    """Prvni noha: drz jeji bajty (do 4 KiB), dokud neprijde druha; pak prelevej."""
    ws = waiting.ws
    loop = asyncio.get_running_loop()
    deadline = loop.time() + ctx.timing.leg_pair_seconds
    held: list[bytes] = []
    held_bytes = 0
    reading: asyncio.Task | None = None
    abort_task = asyncio.create_task(active_entry.abort.wait())
    reason = None
    try:
        while not waiting.paired.done():
            if active_entry.terminated_reason is not None:
                reason = active_entry.terminated_reason
                break
            if reading is None:
                reading = asyncio.create_task(ws.receive())
            remaining = deadline - loop.time()
            if remaining <= 0:
                reason = "pair_timeout"
                break
            await asyncio.wait(
                {reading, waiting.paired, abort_task},
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if active_entry.terminated_reason is not None:
                reason = active_entry.terminated_reason
                break
            if not reading.done():
                continue
            message, reading = reading.result(), None
            reason = _end_reason(message)
            if reason is not None:
                break
            held_bytes += len(message.data)
            if held_bytes > HOLD_LIMIT_BYTES:
                reason = "protocol_error"
                break
            held.append(message.data)
    except BaseException:
        if reading is not None:
            reading.cancel()
        abort_task.cancel()
        raise
    finally:
        abort_task.cancel()
        await asyncio.gather(abort_task, return_exceptions=True)
    if active_entry.terminated_reason is not None:
        reason = active_entry.terminated_reason
    if reason is not None:
        # Noha skoncila pred sparovanim (nebo nesmi cekat dal); druhou nohu uz nikdo nepotka.
        if broker.waiting.get(session_id) is waiting:
            del broker.waiting[session_id]
        if reading is not None:
            reading.cancel()
            await asyncio.gather(reading, return_exceptions=True)
        code = {"pair_timeout": CLOSE_PAIR_TIMEOUT, "protocol_error": CLOSE_TOO_BIG}.get(reason, 1000)
        other = waiting.paired.result()[1] if waiting.paired.done() else None
        await _session_closed(ctx, session_id, reason, 0, 0)
        await _close_legs((ws, code), other)
        return
    other_side, other = waiting.paired.result()
    active_entry.websockets.add(other)
    if active_entry.terminated_reason is not None:
        if reading is not None:
            reading.cancel()
            await asyncio.gather(reading, return_exceptions=True)
        await _session_closed(ctx, session_id, active_entry.terminated_reason, 0, 0)
        await _close_legs(ws, other)
        return
    counters = {"caller": [0], "target": [0]}
    try:
        for chunk in held:                      # podrzene bajty jdou protejsku jako prvni
            await other.send_bytes(chunk)
            counters[waiting.side][0] += len(chunk)
    except (ConnectionError, RuntimeError):
        if reading is not None:
            reading.cancel()
            await asyncio.gather(reading, return_exceptions=True)
        final_reason = active_entry.terminated_reason or "network"
        await _session_closed(ctx, session_id, final_reason, *_directions(counters))
        await _close_legs(ws, other)
        return
    legs = {waiting.side: ws, other_side: other}
    reason = await _pipe(legs["caller"], legs["target"], counters, {waiting.side: reading}, active_entry)
    await _session_closed(ctx, session_id, active_entry.terminated_reason or reason, *_directions(counters))
    await _close_legs(ws, other)


def _directions(counters: dict[str, list[int]]) -> tuple[int, int]:
    """(bajty k cili, bajty k volajicimu)."""
    return counters["caller"][0], counters["target"][0]


async def leg_handler(request: web.Request) -> web.WebSocketResponse:
    ctx: RelayContext = request.app[RELAY]
    broker: LegBroker = request.app[LEG_BROKER]
    if request.match_info["node"] != ctx.node:
        raise web.HTTPNotFound()
    ws = web.WebSocketResponse(compress=False, max_msg_size=MAXIMUM_MESSAGE_BYTES)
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
    if session_id in broker.terminated_ids:
        return await reject("token_invalid", CLOSE_TOKEN_INVALID)
    session_record = await ctx.store.get_session(session_id)
    if session_record is not None and session_record.get("terminated") == "1":
        return await reject("token_invalid", CLOSE_TOKEN_INVALID)

    other = broker.waiting.get(session_id)
    if other is None:
        waiting = WaitingLeg(side, ws)
        issued_meta = broker.issued.pop(session_id, None)
        caller_uid = str((session_record or {}).get("user_id") or (issued_meta or {}).get("caller_user_id", ""))
        target_uid = str(
            (session_record or {}).get("target_user_id")
            or (issued_meta or {}).get("target_user_id")
            or caller_uid
        )
        active_entry = ActiveLegSession(
            session_id=session_id,
            realm=str((session_record or {}).get("realm") or (issued_meta or {}).get("realm", "")),
            caller_user_id=caller_uid,
            target_user_id=target_uid,
            caller_device_id=bytes((session_record or {}).get("caller_device_id")
                                   or (issued_meta or {}).get("caller_device_id", b"")),
            target_device_id=bytes((session_record or {}).get("target_device_id")
                                   or (issued_meta or {}).get("target_device_id", b"")),
            websockets={ws},
        )
        broker.waiting[session_id] = waiting
        broker.active[session_id] = active_entry

        async def run() -> None:
            try:
                await _wait_for_peer(ctx, broker, session_id, waiting, active_entry)
            finally:
                if broker.waiting.get(session_id) is waiting:
                    del broker.waiting[session_id]
                if broker.active.get(session_id) is active_entry:
                    del broker.active[session_id]
                broker.issued.pop(session_id, None)
                if not waiting.done.done():
                    waiting.done.set_result(None)

        task = asyncio.create_task(run())
        broker.tasks.add(task)
        task.add_done_callback(broker.tasks.discard)
        await asyncio.shield(waiting.done)
        return ws
    if other.side == side:
        return await reject("token_invalid", CLOSE_TOKEN_INVALID)
    del broker.waiting[session_id]
    active_entry = broker.active.get(session_id)
    if active_entry is not None:
        active_entry.websockets.add(ws)
    other.paired.set_result((side, ws))
    # Prelevani i zavreni obou noh vede uloha prvni nohy (drzi jeji podrzene bajty a rozbehnute cteni).
    await asyncio.shield(other.done)
    return ws
