"""Prikazy jadra kolem `hello`: `lookup_device`, `store_device_list`, `session_ready`, `refresh_presence`.

@component relay
@purpose Co relay vi o zarizeni (ucet, rozpracovana operace), ulozeni novejsiho seznamu, zapis spojeni a pritomnosti.
@depends -

O stavu zarizeni (`unregistered` / `registered`), o pravidlech seznamu i o tom, co z `pending`
zarizeni dostane, rozhoduje jadro (`ControlServer`); relay jen vyda, co drzi, a ulozi, co jadro
prijalo.
"""
from __future__ import annotations

from . import broadcast, replacement
from .context import RelayContext
from .store import NewList

#: Stavy zaznamu, ktere se v `pending` hlasi (ap-messages.md kap. 3).
REGISTRATION_PENDING = ("waiting_email", "waiting_code", "waiting_account_init")
PAIRING_PENDING = ("waiting_code", "waiting_approval", "approved", "rejected")


def new_list(ctx: RelayContext, signed_device_list: bytes, version: int, list_hash: bytes) -> NewList:
    """Seznam z prikazu jadra se souhrnem zarizeni pro doruceni."""
    described = ctx.core.describe_device_list(signed_device_list)
    devices = tuple({"device_id": entry["device_id"], "name": entry["name"], "device_class": entry["device_class"]}
                    for entry in described["devices"])
    return NewList(signed_device_list, version, list_hash, devices)


async def build_pending(ctx: RelayContext, device_id: bytes, now: int) -> dict | None:
    """Rozpracovana operace zarizeni, kterou relay jeste drzi - nebo None."""
    pointer = await ctx.store.get_pending(device_id)
    if pointer is None:
        return None
    kind, operation_id = pointer
    if kind == "registration":
        record = await ctx.store.load_registration(operation_id)
        if record is None or record["expires_at"] <= now or record["state"] not in REGISTRATION_PENDING:
            return None
        pending = {"kind": "registration", "id": operation_id, "state": record["state"],
                   "expires_at": record["expires_at"]}
        if record["state"] == "waiting_account_init":
            pending["user_id"] = record["user_id"]
        return pending
    record = await ctx.store.load_pairing(operation_id)
    if record is None or record["expires_at"] <= now or record["state"] not in PAIRING_PENDING:
        return None
    pending = {"kind": "device_add", "id": operation_id, "state": record["state"],
               "expires_at": record["expires_at"]}
    if record["state"] in ("waiting_approval", "approved"):
        pending["user_public_key"] = record["user_public_key"]
    if record["state"] == "approved":
        pending["device_list"] = record["signed_device_list"]
        if record.get("wrapped_user_key"):
            pending["wrapped_user_key"] = record["wrapped_user_key"]
    return pending


async def lookup_device(ctx: RelayContext, session, command) -> dict:
    if ctx.config.realm(command["realm"]) is None:
        return ctx.core.result("realm_unknown")
    device_id = session.device_id
    fields = {}
    record = await ctx.store.get_device(device_id)
    user_id = record.get("user_id", "") if record.get("realm") == command["realm"] else ""
    if user_id and await replacement.is_excluded(ctx, user_id, device_id):
        user_id = ""    # nahrazujici zarizeni po uplynuti lhuty: relay ho vyradil (viz replacement.py)
    if user_id:
        user = await ctx.store.get_user(user_id)
        account = await ctx.store.get_account_list(user_id)
        if user is not None and user["state"] == "active" and account is not None:
            fields["account"] = {"user_id": user_id, "user_public_key": user["user_public_key"],
                                 "signed_device_list": account.signed_device_list}
    fields["pending"] = await build_pending(ctx, device_id, ctx.clock.now())
    return ctx.core.result("ok", **fields)


async def store_device_list(ctx: RelayContext, session, command) -> dict:
    """Zarizeni prineslo novejsi seznam (jadro ho overilo): ulozit, drzi-li relay stale ten predchozi."""
    removed = await ctx.store.store_account_list(
        command["user_id"], command["realm"],
        new_list(ctx, command["signed_device_list"], command["version"], command["list_hash"]),
        held_list_hash=command["held_list_hash"])
    if removed is None:
        return ctx.core.result("stale_list")
    broadcast.revoke(ctx, removed)
    await replacement.reconcile(ctx, command["user_id"])   # odvolani dokoncuje (nebo ruzi) nahrazeni zarizeni
    return ctx.core.result("ok")


async def session_ready(ctx: RelayContext, session, command) -> dict:
    """`hello` proslo: zapsat spojeni (predchozi tehoz zarizeni konci `replaced`), pritomnost, adresu."""
    device_id = session.device_id
    now = ctx.clock.now()
    previous = ctx.hub.put(device_id, session)
    if previous is not None and previous is not session:
        previous.post_close("replaced")
    await ctx.store.save_device_info(device_id, command["device_info"])
    await ctx.store.add_address(device_id, session.client_address, now)
    await ctx.store.set_presence(device_id, ctx.node, session.connection_id, now)
    if command.get("finished_device_add") is not None:
        await ctx.store.delete_pairing(command["finished_device_add"], device_id)
    user_id = command["user_id"]
    if user_id:
        if command["list_changed"]:
            await broadcast.send_device_list_update(ctx, user_id, exclude=(device_id,))
        # Stav zarizeni az po odpovedi na `hello` (zarizeni je pak registrovane i v jadre).
        session.later(lambda: broadcast.send_devices_status(ctx, user_id))
    return ctx.core.result("ok")


async def refresh_presence(ctx: RelayContext, session, command) -> None:
    """`ping` nebo odpoved na nej: zarizeni zije."""
    if ctx.hub.get(session.device_id) is session:
        await ctx.store.set_presence(session.device_id, ctx.node, session.connection_id, ctx.clock.now())
