"""Uvod do kontaktu: pozvanky (QR) a hrany mezi ucty; prikazy jadra `invite_create` ... `contact_list`.

@component relay
@purpose Brana pozvanek: limity, jedna zivá pozvanka uctu, spotreba pri prvnim doruceni, lhuta schvaleni, hrany, uklid.
@depends -

Relay vidi jen uchyt (8 B) a boxy; tajemstvi pozvanky `k` nezna a boxy nectou (zakon 2). `box_a` drzi
po dobu platnosti QR, `box_b` jen preda online zarizeni zakladatele a neuklada. Hranou se rozhoduje o
spojeni mezi ucty (`connect.py`); vznika az potvrzenim `invite_done`.

Stavy pozvanky: `waiting` (QR plati; nejvys jedna na ucet) -> `accepted` (prvni DORUCENY `invite_accept`
ji spotreboval; zakladatel ma lhutu na schvaleni) -> `done` / `rejected` / `expired`. Vysledek se po
konci drzi `invite_result_seconds` kvuli `invite_status` a pak se smaze. Cizi, neexistujici, prosle,
zrusene i pouzite uchyty davaji stejnou odpoved `invite_invalid` po stejne praci (jedno cteni zaznamu,
zadne dalsi dotazy pred rozhodnutim).

Realm bez `realm.<jmeno>.contacts` na vsechny prikazy odpovi `not_allowed`.
"""
from __future__ import annotations

from redis.exceptions import WatchError

from . import broadcast, keys, limits, replacement
from .addresses import limit_subject
from .context import RelayContext
from .store import decode_hash

BINARY = ("handle", "creator_device", "accepter_device", "box_a")
INTEGERS = ("expires_at", "accepted_at", "result_until")
#: Stavy po konci (vysledek se drzi pro `invite_status`).
ENDED = ("done", "rejected", "expired")


# == pomocne ================================================================

def _remaining(record: dict, now: int) -> int:
    return max(1, record["expires_at"] - now)


async def _load(ctx: RelayContext, handle: bytes) -> dict | None:
    raw = await ctx.redis.hgetall(keys.invite(handle))
    return decode_hash(raw, BINARY, INTEGERS) if raw else None


def _usable(record: dict | None, realm: str, user_id: str, now: int) -> bool:
    """Zivy QR: existuje, ceka na prijeti, neprosel, stejny realm a neni muj vlastni."""
    return (record is not None and record["state"] == "waiting" and record["expires_at"] > now
            and record["realm"] == realm and record["creator_user"] != user_id)


async def _online_session(ctx: RelayContext, device_id: bytes, user_id: str):
    """Pripojene a online zarizeni uctu, nebo None."""
    session = ctx.hub.get(device_id)
    if (session is not None and not session.closed and session.user_id == user_id
            and await ctx.store.is_online(device_id, ctx.clock.now())
            and not await replacement.is_pending(ctx, user_id, device_id)):
        return session
    return None


async def _creator_session(ctx: RelayContext, record: dict):
    """Zarizeni zakladatele, kam jde zadost: to, ktere pozvanku zalozilo, jinak jine online zarizeni uctu."""
    session = await _online_session(ctx, record["creator_device"], record["creator_user"])
    if session is not None:
        return session
    for candidate in broadcast.account_sessions(ctx, record["creator_user"]):
        if (await ctx.store.is_online(candidate.device_id, ctx.clock.now())
                and not await replacement.is_pending(ctx, record["creator_user"], candidate.device_id)):
            return candidate
    return None


async def _accepter_session(ctx: RelayContext, record: dict):
    session = await _online_session(ctx, record["accepter_device"], record["accepter_user"])
    if session is not None:
        return session
    for candidate in broadcast.account_sessions(ctx, record["accepter_user"]):
        if (await ctx.store.is_online(candidate.device_id, ctx.clock.now())
                and not await replacement.is_pending(ctx, record["accepter_user"], candidate.device_id)):
            return candidate
    return None


async def _delete(ctx: RelayContext, record: dict) -> None:
    """Smaz zaznam pozvanky, mez a (kdyz na ni ukazuje) ukazatel ziveho QR."""
    handle = record["handle"]
    async with ctx.redis.pipeline(transaction=True) as pipe:
        pipe.delete(keys.invite(handle))
        pipe.zrem(keys.DEADLINES, keys.deadline_invite(handle))
        await pipe.execute()
    live = await ctx.redis.get(keys.invite_live(record["creator_user"]))
    if live is not None and live == handle.hex().encode():
        await ctx.redis.delete(keys.invite_live(record["creator_user"]))


async def _transition(ctx: RelayContext, handle: bytes, expected: str, fields: dict, deadline: int,
                      *, extra=None) -> bool:
    """Atomicky prechod stavu pozvanky (plati prvni) a nova mez; `extra(pipe)` pridava zapisy do stejne transakce."""
    key = keys.invite(handle)
    async with ctx.redis.pipeline(transaction=True) as pipe:
        while True:
            try:
                await pipe.watch(key)
                state = await pipe.hget(key, "state")
                if state is None or state.decode() != expected:
                    await pipe.reset()
                    return False
                pipe.multi()
                pipe.hset(key, mapping=fields)
                pipe.expire(key, max(1, deadline - ctx.clock.now()) + 3600)
                pipe.zadd(keys.DEADLINES, {keys.deadline_invite(handle): deadline})
                if extra is not None:
                    extra(pipe)
                await pipe.execute()
                return True
            except WatchError:
                continue


async def _end(ctx: RelayContext, record: dict, state: str, **fields) -> bool:
    """Konec pozvanky (`done` / `rejected` / `expired`): vysledek se drzi pro `invite_status`."""
    until = ctx.clock.now() + ctx.timing.invite_result_seconds
    return await _transition(ctx, record["handle"], "accepted",
                             {"state": state, "result_until": until, **fields}, until)


# == prikazy ================================================================

async def invite_create(ctx: RelayContext, session, command) -> dict:
    realm, user_id, handle = command["realm"], command["user_id"], command["handle"]
    if not ctx.config.contacts_enabled(realm):
        return ctx.core.result("not_allowed")
    now = ctx.clock.now()
    retry_after = await limits.hit(ctx.redis, limits.INVITE_CREATE, user_id, now)
    if retry_after is not None:
        return ctx.core.result("throttled", retry_after=retry_after, limit=limits.INVITE_CREATE.name)
    expires_at = now + ctx.timing.invite_seconds
    live_key, key = keys.invite_live(user_id), keys.invite(handle)
    old_record = None
    async with ctx.redis.pipeline(transaction=True) as pipe:
        while True:
            try:
                await pipe.watch(live_key, key)
                if await pipe.exists(key):
                    await pipe.reset()
                    return ctx.core.result("invite_invalid")
                old = await pipe.get(live_key)
                old_record = None
                if old is not None:
                    raw = await pipe.hgetall(keys.invite(bytes.fromhex(old.decode())))
                    old_record = decode_hash(raw, BINARY, INTEGERS) if raw else None
                pipe.multi()
                pipe.hset(key, mapping={
                    "handle": handle, "state": "waiting", "realm": realm, "creator_user": user_id,
                    "creator_device": session.device_id, "box_a": command["box"], "expires_at": expires_at})
                pipe.expire(key, ctx.timing.invite_seconds + 3600)
                pipe.set(live_key, handle.hex(), ex=ctx.timing.invite_seconds + 3600)
                pipe.zadd(keys.DEADLINES, {keys.deadline_invite(handle): expires_at})
                if old_record is not None and old_record["state"] == "waiting":
                    pipe.delete(keys.invite(old_record["handle"]))
                    pipe.zrem(keys.DEADLINES, keys.deadline_invite(old_record["handle"]))
                await pipe.execute()
                break
            except WatchError:
                continue
    if old_record is not None and old_record["state"] == "waiting":
        old_handle, old_device = old_record["handle"], old_record["creator_device"]

        async def cancelled() -> None:
            broadcast.notify_device(ctx, old_device, {"type": "invite_cancelled", "handle": old_handle})
        session.later(cancelled)
    return ctx.core.result("ok", expires_in=ctx.timing.invite_seconds)


async def invite_cancel(ctx: RelayContext, session, command) -> dict:
    if not ctx.config.contacts_enabled(command["realm"]):
        return ctx.core.result("not_allowed")
    record = await _load(ctx, command["handle"])
    # Cizi nebo neexistujici uchyt: stejne `ok` bez uceku (zrusit jde jen vlastni nepouzity QR).
    if record is not None and record["creator_user"] == command["user_id"] and record["state"] == "waiting":
        await _delete(ctx, record)
    return ctx.core.result("ok")


async def invite_fetch(ctx: RelayContext, session, command) -> dict:
    realm, user_id = command["realm"], command["user_id"]
    if not ctx.config.contacts_enabled(realm):
        return ctx.core.result("not_allowed")
    now = ctx.clock.now()
    for limit, subject in ((limits.INVITE_FETCH_DEVICE, session.device_id.hex()),
                           (limits.INVITE_FETCH_ADDRESS, limit_subject(session.client_address))):
        retry_after = await limits.hit(ctx.redis, limit, subject, now)
        if retry_after is not None:
            return ctx.core.result("throttled", retry_after=retry_after, limit=limit.name)
    record = await _load(ctx, command["handle"])
    if not _usable(record, realm, user_id, now):
        return ctx.core.result("invite_invalid")
    return ctx.core.result("ok", box=record["box_a"])


async def invite_accept(ctx: RelayContext, session, command) -> dict:
    realm, user_id, handle = command["realm"], command["user_id"], command["handle"]
    if not ctx.config.contacts_enabled(realm):
        return ctx.core.result("not_allowed")
    now = ctx.clock.now()
    retry_after = await limits.hit(ctx.redis, limits.INVITE_ACCEPT, session.device_id.hex(), now)
    if retry_after is not None:
        return ctx.core.result("throttled", retry_after=retry_after, limit=limits.INVITE_ACCEPT.name)
    record = await _load(ctx, handle)
    if not _usable(record, realm, user_id, now):
        return ctx.core.result("invite_invalid")
    if await ctx.redis.zcard(keys.contacts(user_id)) >= ctx.config.max_edges:
        return ctx.core.result("contact_limit")
    target = await _creator_session(ctx, record)
    if target is None:
        return ctx.core.result("peer_offline")      # nic se nespotrebovalo, QR dal plati
    expires_at = now + ctx.timing.approval_seconds
    live_key = keys.invite_live(record["creator_user"])

    burned = await _transition(
        ctx, handle, "waiting",
        {"state": "accepted", "accepter_user": user_id, "accepter_device": session.device_id,
         "accepted_at": now, "expires_at": expires_at, "box_a": b""}, expires_at)
    if not burned:
        return ctx.core.result("invite_invalid")    # druhy sken stejneho QR prohral
    live = await ctx.redis.get(live_key)
    if live is not None and live == handle.hex().encode():
        await ctx.redis.delete(live_key)
    target.post({"type": "invite_request", "handle": handle, "box": command["box"],
                 "expires_in": ctx.timing.approval_seconds})
    return ctx.core.result("ok", expires_in=ctx.timing.approval_seconds)


async def _decide(ctx: RelayContext, session, command, *, approve: bool) -> dict:
    """`invite_done` / `invite_reject`: rozhoduje ucet zakladatele po `invite_accept`."""
    realm, user_id, handle = command["realm"], command["user_id"], command["handle"]
    if not ctx.config.contacts_enabled(realm):
        return ctx.core.result("not_allowed")
    now = ctx.clock.now()
    record = await _load(ctx, handle)
    if record is None or record["creator_user"] != user_id or record["realm"] != realm:
        return ctx.core.result("invite_invalid")
    if record["state"] == "expired" or (record["state"] == "accepted" and record["expires_at"] <= now):
        if record["state"] == "accepted":
            await _expire_accepted(ctx, record)
        return ctx.core.result("invite_expired")
    if record["state"] != "accepted":
        return ctx.core.result("invite_invalid")    # nepouzity QR, uz rozhodnuto (opakovany done)
    other = record["accepter_user"]
    if approve:
        key_a, key_b = keys.contacts(user_id), keys.contacts(other)
        limit = ctx.config.max_edges
        until = now + ctx.timing.invite_result_seconds
        async with ctx.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(keys.invite(handle), key_a, key_b)
                    state = await pipe.hget(keys.invite(handle), "state")
                    if state is None or state.decode() != "accepted":
                        await pipe.reset()
                        return ctx.core.result("invite_invalid")
                    exists = await pipe.zscore(key_a, other) is not None
                    if not exists and (await pipe.zcard(key_a) >= limit or await pipe.zcard(key_b) >= limit):
                        await pipe.reset()
                        return ctx.core.result("contact_limit")
                    pipe.multi()
                    pipe.zadd(key_a, {other: now}, nx=True)
                    pipe.zadd(key_b, {user_id: now}, nx=True)
                    pipe.hset(keys.invite(handle), mapping={"state": "done", "result_until": until})
                    pipe.expire(keys.invite(handle), ctx.timing.invite_result_seconds + 3600)
                    pipe.zadd(keys.DEADLINES, {keys.deadline_invite(handle): until})
                    await pipe.execute()
                    break
                except WatchError:
                    continue
        outcome = "done"
    else:
        if not await _end(ctx, record, "rejected"):
            return ctx.core.result("invite_invalid")
        outcome = "rejected"

    async def told() -> None:
        target = await _accepter_session(ctx, record)
        if target is not None:
            target.post({"type": "invite_result", "handle": handle, "outcome": outcome})
    session.later(told)
    return ctx.core.result("ok")


async def invite_done(ctx: RelayContext, session, command) -> dict:
    return await _decide(ctx, session, command, approve=True)


async def invite_reject(ctx: RelayContext, session, command) -> dict:
    return await _decide(ctx, session, command, approve=False)


async def invite_status(ctx: RelayContext, session, command) -> dict:
    if not ctx.config.contacts_enabled(command["realm"]):
        return ctx.core.result("not_allowed")
    now = ctx.clock.now()
    record = await _load(ctx, command["handle"])
    if (record is None or record["state"] == "waiting" or record.get("accepter_user") != command["user_id"]
            or record["realm"] != command["realm"]):
        return ctx.core.result("invite_invalid")
    if record["state"] == "accepted":
        if record["expires_at"] > now:
            return ctx.core.result("ok", invite_state="waiting", expires_in=_remaining(record, now))
        return ctx.core.result("ok", invite_state="expired")
    return ctx.core.result("ok", invite_state=record["state"])


async def contact_remove(ctx: RelayContext, session, command) -> dict:
    if not ctx.config.contacts_enabled(command["realm"]):
        return ctx.core.result("not_allowed")
    user_id, other = command["user_id"], command["contact_user_id"]
    async with ctx.redis.pipeline(transaction=True) as pipe:
        pipe.zrem(keys.contacts(user_id), other)
        pipe.zrem(keys.contacts(other), user_id)
        await pipe.execute()
    return ctx.core.result("ok")        # druha strana se nic nedozvi; zadna oznameni


async def contact_list(ctx: RelayContext, session, command) -> dict:
    if not ctx.config.contacts_enabled(command["realm"]):
        return ctx.core.result("not_allowed")
    edges = await ctx.redis.zrange(keys.contacts(command["user_id"]), 0, -1, withscores=True)
    return ctx.core.result("ok", contacts=[{"user_id": member.decode(), "since": int(score)}
                                           for member, score in edges])


# == hrany a uklid ==========================================================

async def has_edge(ctx: RelayContext, user_id: str, other: str) -> bool:
    return await ctx.redis.zscore(keys.contacts(user_id), other) is not None


async def drop_account(ctx: RelayContext, user_id: str) -> None:
    """Reset uctu: hrany a ziva pozvanka zanikaji (po novem klici uctu by stare hrany nic neznamenaly)."""
    peers = await ctx.redis.zrange(keys.contacts(user_id), 0, -1)
    async with ctx.redis.pipeline(transaction=True) as pipe:
        for peer in peers:
            pipe.zrem(keys.contacts(peer.decode()), user_id)
        pipe.delete(keys.contacts(user_id))
        await pipe.execute()
    live = await ctx.redis.get(keys.invite_live(user_id))
    if live is not None:
        record = await _load(ctx, bytes.fromhex(live.decode()))
        if record is not None:
            await _delete(ctx, record)
        await ctx.redis.delete(keys.invite_live(user_id))


# == vyprseni (sweeper) =====================================================

async def _expire_accepted(ctx: RelayContext, record: dict) -> None:
    """Lhuta schvaleni uplynula: konec `expired`, ten, kdo pozvanku prijal, se to dozvi."""
    if not await _end(ctx, record, "expired"):
        return
    target = await _accepter_session(ctx, record)
    if target is not None:
        target.post({"type": "invite_result", "handle": record["handle"], "outcome": "expired"})
    await _audit_expired(ctx, record)


async def _audit_expired(ctx: RelayContext, record: dict) -> None:
    await ctx.events.audit("invite", realm=record["realm"], device_id=record["creator_device"],
                           user_id=record["creator_user"], outcome="expired", step="expired", limit="")


async def sweep_invite(ctx: RelayContext, handle: bytes) -> None:
    """Prosla mez pozvanky podle jejiho stavu."""
    record = await _load(ctx, handle)
    member = keys.deadline_invite(handle)
    now = ctx.clock.now()
    if record is None:
        await ctx.store.unschedule(member)
    elif record["state"] == "waiting":
        if record["expires_at"] <= now:
            await _delete(ctx, record)
            await _audit_expired(ctx, record)
        else:
            await ctx.store.schedule(member, record["expires_at"])
    elif record["state"] == "accepted":
        if record["expires_at"] <= now:
            await _expire_accepted(ctx, record)
        else:
            await ctx.store.schedule(member, record["expires_at"])
    elif record["result_until"] <= now:
        await _delete(ctx, record)
    else:
        await ctx.store.schedule(member, record["result_until"])
