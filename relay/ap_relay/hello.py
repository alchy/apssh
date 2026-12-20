"""Prikazy jadra kolem `hello`: `lookup_device`, `store_device_list`, `session_ready`, `refresh_presence`.

@component relay
@purpose Co relay vi o zarizeni (ucet, rozpracovana operace), ulozeni novejsiho seznamu, zapis spojeni a pritomnosti.
@depends -

O stavu zarizeni (`unregistered` / `registered`), o pravidlech seznamu i o tom, co z `pending`
zarizeni dostane, rozhoduje jadro (`ControlServer`); relay jen vyda, co drzi, a ulozi, co jadro
prijalo.
"""
from __future__ import annotations

from . import broadcast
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


async def build_pending(ctx: RelayContext, device_id: bytes, realm: str, now: int) -> dict | None:
    """Rozpracovana operace zarizeni v danem realmu, kterou relay jeste drzi - nebo None."""
    pointer = await ctx.store.get_pending(device_id)
    if pointer is None:
        return None
    kind, operation_id = pointer
    if kind == "registration":
        record = await ctx.store.load_registration(operation_id)
        if (record is None or record.get("realm") != realm
                or record["expires_at"] <= now or record["state"] not in REGISTRATION_PENDING):
            return None
        pending = {"kind": "registration", "id": operation_id, "state": record["state"],
                   "expires_at": record["expires_at"]}
        if record["state"] == "waiting_account_init":
            pending["user_id"] = record["user_id"]
        return pending
    record = await ctx.store.load_pairing(operation_id)
    if (record is None or record.get("realm") != realm
            or record["expires_at"] <= now or record["state"] not in PAIRING_PENDING):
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


async def lookup_account_for_migration(ctx: RelayContext, realm: str, user_id: str) -> dict | None:
    """Vyhledej ucet podle `(realm, user_id)` pro atomicky `hello` bootstrap pri migraci/recovery.

    Povoleno jen pro aktivni ucet patrici primo do pozadovaneho `realm`; cizi realm vraci None.
    Vraci `user_id`, `user_public_key` a `signed_device_list` pro overeni v `ControlServer`.
    """
    if not realm or not user_id or ctx.config.realm(realm) is None:
        return None
    user = await ctx.store.get_user(user_id)
    if user is None or user.get("realm") != realm or user.get("state") != "active":
        return None
    account = await ctx.store.get_account_list(user_id)
    if account is None:
        return None
    return {
        "user_id": user_id,
        "user_public_key": user["user_public_key"],
        "signed_device_list": account.signed_device_list,
    }


async def lookup_device(ctx: RelayContext, session, command) -> dict:
    realm = command["realm"]
    if ctx.config.realm(realm) is None:
        return ctx.core.result("realm_unknown")
    device_id = session.device_id
    contacts_on = ctx.config.contacts_enabled_for(realm)
    max_dev = ctx.config.max_devices_for(realm)
    fields: dict[str, object] = {
        "realm_policy": {
            "allow_phone_user_key": bool(contacts_on or max_dev == 1),
            "max_devices": max_dev,
            "cross_account_applications": ["chat"] if contacts_on else [],
        },
    }
    record = await ctx.store.get_device(device_id)
    user_id = record.get("user_id", "") if record and record.get("realm") == realm else ""
    hint_user_id = command.get("hint_user_id") or command.get("user_id")
    if user_id:
        user = await ctx.store.get_user(user_id)
        account = await ctx.store.get_account_list(user_id)
        if user is not None and user["state"] == "active" and account is not None:
            fields["account"] = {"user_id": user_id, "user_public_key": user["user_public_key"],
                                 "signed_device_list": account.signed_device_list}
    elif hint_user_id:
        migration_account = await lookup_account_for_migration(ctx, realm, hint_user_id)
        if migration_account is not None:
            fields["account"] = migration_account
    fields["pending"] = await build_pending(ctx, device_id, realm, ctx.clock.now())
    return ctx.core.result("ok", **fields)


async def store_device_list(ctx: RelayContext, session, command) -> dict:
    """Zarizeni prineslo novejsi seznam (jadro ho overilo): ulozit, drzi-li relay stale ten predchozi."""
    realm = command["realm"]
    user_id = command["user_id"]
    user = await ctx.store.get_user(user_id)
    if user is None or user.get("realm") != realm or user.get("state") != "active":
        return ctx.core.result("not_allowed")
    next_list = new_list(ctx, command["signed_device_list"], command["version"], command["list_hash"])
    if len(next_list.devices) > ctx.config.max_devices_for(realm):
        return ctx.core.result("not_allowed")
    outcome, removed = await ctx.store.store_account_list(
        user_id, realm, next_list, held_list_hash=command["held_list_hash"])
    if outcome != "ok":
        return ctx.core.result(outcome)
    if removed:
        await broadcast.revoke_devices(ctx, realm, removed)
    if ctx.hub.get(session.device_id) is session:
        async def notify_remaining() -> None:
            await broadcast.send_device_list_update(ctx, user_id, exclude=(session.device_id,))
            await broadcast.send_devices_status(ctx, user_id)

        if hasattr(session, "later"):
            session.later(notify_remaining)
        else:
            await notify_remaining()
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
