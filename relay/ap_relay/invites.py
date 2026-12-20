"""Pozvanky kontaktu (`invite_*`) a sprava hran kontaktu (`contact_remove`).

@component relay
@purpose Osobni QR pozvanky mezi ucty v realmu s povolenymi kontakty (`apchat`), symetricke hrany bez duvery v relay.
@depends -

Zakon 2: relay je neduveryhodny a zustava ciste protokolovy. Nic nepodepisuje,
nezna tajemstvi `k`, neumi rozsifrovat `box_a` ani `box_b`. `box_b` se v Redisu
nikdy neuklada - jen se preda online tvurci pozvanky.
"""
from __future__ import annotations

from . import limits
from .addresses import limit_subject
from .context import RelayContext

#: Delka uchytu pozvanky (8 B = 64 bitu nahody).
HANDLE_BYTES = 8
#: Platnost zive pozvanky (QR) merena hodinami relay (5 minut).
INVITE_TTL_SECONDS = 300
#: Lhuta na schvaleni po `invite_accept` merena hodinami relay (5 minut).
APPROVAL_TTL_SECONDS = 300
#: Jak dlouho relay drzi vysledek (`done` / `rejected` / `expired`) pro `invite_status` (15 minut).
RESULT_TTL_SECONDS = 15 * 60
#: Bezpecnostni strop velikosti sifrovaneho boxu (16 KiB - vejde se i podepsany device_list vetsiho uctu).
MAX_BOX_BYTES = 16384


def _result(ctx: RelayContext, status: str = "ok", **fields) -> dict:
    if ctx.core is not None:
        return ctx.core.result(status, **fields)
    return {"status": status, **{name: value for name, value in fields.items() if value is not None}}


def _valid_handle(handle: object) -> bool:
    return isinstance(handle, bytes) and len(handle) == HANDLE_BYTES


def _valid_box(box: object) -> bool:
    return isinstance(box, bytes) and 1 <= len(box) <= MAX_BOX_BYTES


def _notify_user(ctx: RelayContext, realm: str, user_id: str, notification: dict) -> None:
    """Posli oznameni vsem aktualne online spojenim daneho uctu v realmu."""
    for session in list(ctx.hub.sessions.values()):
        if not session.closed and session.realm == realm and session.user_id == user_id:
            session.post(notification)


async def invite_create(ctx: RelayContext, *, realm: str, user_id: str,
                        device_id: bytes, handle: bytes, box_a: bytes) -> dict:
    """Zaloz novou zivou pozvanku (nejvys 1 na ucet; starsi zivou zrusi)."""
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    if not _valid_handle(handle) or not _valid_box(box_a):
        return _result(ctx, "invite_invalid")
    now = ctx.clock.now()
    retry_after = await limits.hit(ctx.redis, limits.INVITE_CREATE, f"{realm}:{user_id}", now)
    if retry_after is not None:
        return _result(ctx, "throttled", retry_after=retry_after)

    expires_at = now + INVITE_TTL_SECONDS
    created, replaced = await ctx.store.create_invite(
        realm, user_id, device_id, handle, box_a, expires_at, now,
    )
    if not created:
        # Kolize uchytu dava stejnou chybu `invite_invalid`, aby neslo sondovat obsazene uchyty.
        return _result(ctx, "invite_invalid")
    if replaced is not None:
        old_session = ctx.hub.get(replaced["creator_device_id"])
        if old_session is not None and not old_session.closed and old_session.user_id == user_id:
            old_session.post({"type": "invite_cancelled", "handle": replaced["handle"]})
    return _result(ctx, "ok", handle=handle, expires_in=INVITE_TTL_SECONDS)


async def invite_cancel(ctx: RelayContext, *, realm: str, user_id: str, handle: bytes) -> dict:
    """Zrus zivou pozvanku (jen tvurce); hned smaze `box_a` i uchyt."""
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    if not _valid_handle(handle):
        return _result(ctx, "invite_invalid")
    cancelled = await ctx.store.cancel_invite(realm, user_id, handle)
    return _result(ctx, "ok") if cancelled else _result(ctx, "invite_invalid")


async def invite_fetch(ctx: RelayContext, *, realm: str, device_id: bytes, handle: bytes,
                       client_address: str = "") -> dict:
    """Nacti `box_a` zive pozvanky bez jejiho spotrebovani.

    Neexistujici, prosla, zrusena, spotrebovana i z jineho realmu vraci jedinou chybu `invite_invalid`.
    """
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    now = ctx.clock.now()
    if client_address:
        addr_retry = await limits.hit(
            ctx.redis, limits.INVITE_FETCH_ADDRESS, limit_subject(client_address), now,
        )
        if addr_retry is not None:
            return _result(ctx, "throttled", retry_after=addr_retry)
    retry_after = await limits.hit(ctx.redis, limits.INVITE_FETCH, f"{realm}:{device_id.hex()}", now)
    if retry_after is not None:
        return _result(ctx, "throttled", retry_after=retry_after)
    if not _valid_handle(handle):
        return _result(ctx, "invite_invalid")

    record = await ctx.store.load_invite(handle)
    if (record is None or record["realm"] != realm or record["state"] != "live"
            or record["expires_at"] <= now or not record.get("box_a")):
        return _result(ctx, "invite_invalid")
    return _result(ctx, "ok", box=record["box_a"], expires_in=max(1, record["expires_at"] - now))


async def invite_accept(ctx: RelayContext, *, realm: str, user_id: str,
                        device_id: bytes, handle: bytes, box_b: bytes) -> dict:
    """Atomicky prijmi pozvanku a predej `box_b` online tvurci (`box_b` se nikdy neuklada)."""
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    now = ctx.clock.now()
    retry_after = await limits.hit(ctx.redis, limits.INVITE_ACCEPT, f"{realm}:{device_id.hex()}", now)
    if retry_after is not None:
        return _result(ctx, "throttled", retry_after=retry_after)
    if not _valid_handle(handle) or not _valid_box(box_b):
        return _result(ctx, "invite_invalid")

    def _creator_online(creator_device_id: bytes, creator_user_id: str) -> bool:
        target = ctx.hub.get(creator_device_id)
        return (target is not None and not target.closed
                and target.user_id == creator_user_id and target.realm == realm)

    status, record = await ctx.store.accept_invite(
        realm, handle, user_id, now, APPROVAL_TTL_SECONDS, ctx.config.contacts_max_edges,
        is_creator_online=_creator_online,
    )
    if status == "own_account":
        return _result(ctx, "not_allowed")
    if status != "ok" or record is None:
        return _result(ctx, status)

    creator_session = ctx.hub.get(record["creator_device_id"])
    if creator_session is not None and not creator_session.closed:
        creator_session.post({
            "type": "invite_request",
            "handle": handle,
            "box": box_b,
            "expires_in": APPROVAL_TTL_SECONDS,
        })
    return _result(ctx, "ok", expires_in=APPROVAL_TTL_SECONDS)


async def invite_done(ctx: RelayContext, *, realm: str, user_id: str, handle: bytes) -> dict:
    """Tvurce schvaluje kontakt (`now <= accepted_at + 300`): vznikne symetricka hrana."""
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    if not _valid_handle(handle):
        return _result(ctx, "invite_invalid")
    now = ctx.clock.now()
    status, record = await ctx.store.resolve_invite(
        realm, user_id, handle, approve=True, now=now,
        approval_seconds=APPROVAL_TTL_SECONDS, result_ttl_seconds=RESULT_TTL_SECONDS,
        max_edges=ctx.config.contacts_max_edges,
    )
    if status != "done" or record is None:
        return _result(ctx, status)
    _notify_user(ctx, realm, record["acceptor_user_id"], {
        "type": "invite_result", "handle": handle, "outcome": "done",
    })
    return _result(ctx, "ok")


async def invite_reject(ctx: RelayContext, *, realm: str, user_id: str, handle: bytes) -> dict:
    """Tvurce odmita pozvanku: vysledek `rejected` drzen 15 minut, zadna hrana nevznikne."""
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    if not _valid_handle(handle):
        return _result(ctx, "invite_invalid")
    now = ctx.clock.now()
    status, record = await ctx.store.resolve_invite(
        realm, user_id, handle, approve=False, now=now,
        approval_seconds=APPROVAL_TTL_SECONDS, result_ttl_seconds=RESULT_TTL_SECONDS,
        max_edges=ctx.config.contacts_max_edges,
    )
    if status != "rejected" or record is None:
        return _result(ctx, status)
    _notify_user(ctx, realm, record["acceptor_user_id"], {
        "type": "invite_result", "handle": handle, "outcome": "rejected",
    })
    return _result(ctx, "ok")


async def invite_status(ctx: RelayContext, *, realm: str, user_id: str, handle: bytes) -> dict:
    """Dotaz na vysledek pozvanky - odpoved dostane JEN `acceptor_user_id`, ostatni `invite_invalid`."""
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    if not _valid_handle(handle):
        return _result(ctx, "invite_invalid")
    now = ctx.clock.now()
    record = await ctx.store.load_invite(handle)
    if record is None or record["realm"] != realm or record.get("acceptor_user_id") != user_id:
        return _result(ctx, "invite_invalid")

    state = record["state"]
    if state == "pending":
        deadline = record["accepted_at"] + APPROVAL_TTL_SECONDS
        if now > deadline:
            await ctx.store.expire_invite(handle, now, RESULT_TTL_SECONDS)
            return _result(ctx, "ok", outcome="expired")
        return _result(ctx, "ok", outcome="pending", expires_in=max(1, deadline - now))
    if state in ("done", "rejected", "expired"):
        if record["result_expires_at"] <= now:
            await ctx.store.delete_invite_result(handle, now)
            return _result(ctx, "invite_invalid")
        return _result(ctx, "ok", outcome=state)
    return _result(ctx, "invite_invalid")


async def contact_remove(ctx: RelayContext, *, realm: str, user_id: str, peer_user_id: str) -> dict:
    """Smaz spolecnou hranu kontaktu, vycisti skupinove hrany a utni aktivni datove nohy bez oznameni (M-10)."""
    if not ctx.config.contacts_enabled_for(realm):
        return _result(ctx, "not_allowed")
    if not peer_user_id or peer_user_id == user_id:
        return _result(ctx, "invalid")
    await ctx.store.remove_contact_edge(realm, user_id, peer_user_id)
    if ctx.leg_broker is not None:
        await ctx.leg_broker.terminate_between_users(
            ctx, realm, user_id, peer_user_id, reason="bye_revoked",
        )
    return _result(ctx, "ok")
