"""Vyprseni registraci a parovani (sweeper) a nahrazeni rozpracovane operace zarizeni.

@component relay
@purpose Zneplatni prosle registrace (ucet a slot pryc) a parovani, oznami to zarizeni a zapise do auditu.
@depends -

Rozhoduje `expires_at` v zaznamu proti hodinam relay. Clen ZSET `deadlines`
se pri zmene meze prepise (ZADD), takze sweeper vidi vzdy platnou mez.
"""
from __future__ import annotations

from . import keys
from .context import RelayContext

REGISTRATION_OPEN = ("waiting_email", "waiting_code", "waiting_account_init")
PAIRING_OPEN = ("waiting_code", "waiting_approval")


def registration_member(registration_id: bytes) -> str:
    return f"registration:{registration_id.hex()}"


def pairing_member(pairing_id: bytes) -> str:
    return f"pairing:{pairing_id.hex()}"


async def discard_registration(ctx: RelayContext, registration_id: bytes, *, step: str,
                               notify: bool) -> None:
    """Zrus registraci: zaznam, odkaz, rozpracovany ucet a slot. `step` = `expired` / `cancelled`."""
    store = ctx.store
    record = await store.load_registration(registration_id)
    await store.unschedule(registration_member(registration_id))
    if record is None:
        return
    async with ctx.redis.pipeline(transaction=True) as pipe:
        pipe.delete(keys.registration(registration_id))
        if record.get("page_key"):
            pipe.delete(record["page_key"])
        await pipe.execute()
    email_key = keys.registration_email(record["realm"], record["email"])
    if await ctx.redis.get(email_key) == registration_id.hex().encode():
        await ctx.redis.delete(email_key)
    await store.clear_pending(record["device_id"], "registration", registration_id)
    if record["state"] not in REGISTRATION_OPEN:
        return                          # dokoncena registrace - jen uklid
    user_id = record.get("user_id", "")
    if user_id and not record["reset"]:
        user = await store.get_user(user_id)
        if user is not None and user["state"] in ("pending", "creating"):
            await store.delete_user(user_id)
            await store.release_slot(record["realm"], user_id)
    if notify:
        session = ctx.hub.get(record["device_id"])
        if session is not None and not session.closed:
            await session.notify("register_expired", {"registration_id": registration_id})
    await ctx.events.audit(
        "register", realm=record["realm"], device_id=record["device_id"], user_id="",
        client_address=record["client_address"], outcome="expired" if step == "expired" else "ok",
        registration_id=registration_id, step=step, email_hint=ctx.events.email_hint(record["email"]),
    )


async def discard_pairing(ctx: RelayContext, pairing_id: bytes, *, notify: bool) -> None:
    """Zrus parovani; otevrene parovani oznami novemu zarizeni `device_add_result expired`."""
    store = ctx.store
    record = await store.load_pairing(pairing_id)
    await store.unschedule(pairing_member(pairing_id))
    if record is None:
        return
    await ctx.redis.delete(keys.pairing(pairing_id))
    await store.clear_pending(record["device_id"], "device_add", pairing_id)
    if record["state"] not in PAIRING_OPEN:
        return
    if notify:
        session = ctx.hub.get(record["device_id"])
        if session is not None and not session.closed:
            await session.notify("device_add_result", {"pairing_id": pairing_id, "outcome": "expired"})
    await ctx.events.audit(
        "device_add", realm=record["realm"], device_id=record["device_id"], user_id="",
        client_address=record["client_address"], outcome="expired", pairing_id=pairing_id,
        step="expired", email_hint=ctx.events.email_hint(record["email"]),
    )


async def drop_device_operation(ctx: RelayContext, device_id: bytes) -> None:
    """Zarizeni zaklada novou operaci - jeho predchozi rozpracovana vyprsi (bez oznameni jemu)."""
    pointer = await ctx.store.get_pending(device_id)
    if pointer is None:
        return
    kind, operation_id = pointer
    if kind == "registration":
        await discard_registration(ctx, operation_id, step="expired", notify=False)
    else:
        await discard_pairing(ctx, operation_id, notify=False)


async def sweep(ctx: RelayContext) -> None:
    """Zpracuj vsechny prosle meze (vola se periodicky; testy po posunu hodin)."""
    now = ctx.clock.now()
    for member in await ctx.store.due(now):
        kind, hex_id = member.split(":", 1)
        operation_id = bytes.fromhex(hex_id)
        if kind == "registration":
            await discard_registration(ctx, operation_id, step="expired", notify=True)
        elif kind == "pairing":
            await discard_pairing(ctx, operation_id, notify=True)
        else:
            await ctx.store.unschedule(member)
