"""Zprava `hello`: realm, verze, stav zarizeni, rozpracovana operace (`pending`), prevzeti seznamu.

@component relay
@purpose Vyrizeni `hello` - urci `unregistered` / `registered`, nabidne `pending` a prevezme vyssi platny seznam.
@depends -

`hello` jde na spojeni poslat znovu (napr. po ulozeni vysledku pridani
zarizeni z `pending`); kazde `hello` stav zarizeni vyhodnoti znovu.
"""
from __future__ import annotations

from . import broadcast
from .context import RelayContext
from .core_api import SUPPORTED_PROTOCOL_VERSIONS

#: Stavy zaznamu, ktere se v `pending` hlasi (apssh-messages.md kap. 3).
REGISTRATION_PENDING = ("waiting_email", "waiting_code", "waiting_account_init")
PAIRING_PENDING = ("waiting_code", "waiting_approval", "approved", "rejected")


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
        pending["device_list"] = (record["list_bytes"], record["signature"])
        if record.get("wrapped_user_key"):
            pending["wrapped_user_key"] = record["wrapped_user_key"]
    return pending


async def take_device_list(ctx: RelayContext, session, user_id: str, device_list) -> bool:
    """Pouzij pravidla prijeti na seznam z `hello`; prevezmi jen `accepted`. Vraci True pri zmene."""
    user = await ctx.store.get_user(user_id)
    held = await ctx.store.get_account_list(user_id)
    list_bytes, signature = device_list
    decision = ctx.core.device_lists.accept(
        list_bytes, signature, user_public_key=user["user_public_key"], user_id=user_id,
        realm=session.realm, held_list_bytes=held.list_bytes if held else None,
    )
    common = {"realm": session.realm, "device_id": session.device_id, "user_id": user_id,
              "client_address": session.client_address}
    if decision.result == "accepted":
        await ctx.store.store_account_list(user_id, session.realm, decision, list_bytes, signature)
        await ctx.events.audit("device_list_stored", **common, version=decision.version,
                               list_hash=decision.list_hash)
        return True
    if decision.result != "unchanged":
        await ctx.events.audit("device_list_refused", **common, version=decision.version,
                               list_hash=decision.list_hash, reason=decision.result)
    return False


async def handle_hello(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    realm = fields["realm"]
    info = dict(fields["device_info"])
    device_id = session.device_id
    now = ctx.clock.now()

    if ctx.config.realm(realm) is None:
        await ctx.events.relay("hello_rejected", client_address=session.client_address,
                               device_id=device_id, error_code="realm_unknown")
        await session.error(request_id, "realm_unknown")
        return
    if session.hello_done and realm != session.realm:
        await session.error(request_id, "invalid")
        return
    common = set(fields["protocol_versions"]) & set(SUPPORTED_PROTOCOL_VERSIONS)

    record = await ctx.store.get_device(device_id)
    user_id = record.get("user_id", "") if record.get("realm") == realm else ""
    account = await ctx.store.get_account_list(user_id) if user_id else None
    registered = account is not None and device_id in account.device_ids()

    if not common:
        await ctx.events.audit("connect", realm=realm, device_id=device_id,
                               user_id=user_id if registered else "",
                               client_address=session.client_address, outcome="version_incompatible",
                               device_state="registered" if registered else "unregistered",
                               apssh_version=info["apssh_version"], os_version=info["os_version"])
        await session.error(request_id, "version_incompatible")
        return

    session.realm = realm
    session.device_info = info
    list_changed = False
    if registered and "device_list" in fields:
        list_changed = await take_device_list(ctx, session, user_id, fields["device_list"])

    pending = await build_pending(ctx, device_id, now)
    if registered and pending is not None:
        if pending["kind"] == "device_add" and pending["state"] == "approved" and "device_list" not in fields:
            # Vysledek pridani zarizeni jeste neni ulozeny na zarizeni: hlasime ho
            # v `pending` a zarizeni zustava neregistrovane, dokud seznam nepotvrdi
            # dalsim `hello` se seznamem (fixture hello_result_pending_device_add_approved).
            registered = False
        else:
            if pending["kind"] == "device_add":
                await ctx.store.clear_pending(device_id, "device_add", pending["id"])
            pending = None

    session.user_id = user_id if registered else ""
    session.hello_done = True
    previous = ctx.hub.put(device_id, session)
    if previous is not None and previous is not session:
        await previous.close("bye_replaced", bye="replaced")
    await ctx.store.save_device_info(device_id, info)
    await ctx.store.add_address(device_id, session.client_address, now)
    await ctx.store.set_presence(device_id, ctx.node, session.connection_id, now)

    await ctx.events.audit("connect", realm=realm, device_id=device_id, user_id=session.user_id,
                           client_address=session.client_address, outcome="ok",
                           device_state=session.state, apssh_version=info["apssh_version"],
                           os_version=info["os_version"])
    result = {"device_state": session.state, "protocol_version": max(common)}
    if session.user_id:
        result["user_id"] = session.user_id
    if pending is not None:
        result["pending"] = pending
    await session.reply("hello", request_id, result)

    if session.user_id:
        if list_changed:
            await broadcast.send_device_list_update(ctx, session.user_id)
        else:
            current = await ctx.store.get_account_list(session.user_id)
            await session.notify("device_list_update",
                                 {"device_list": (current.list_bytes, current.signature)})
        await broadcast.send_devices_status(ctx, session.user_id)
