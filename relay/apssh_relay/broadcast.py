"""Rozeslani stavu uctu zarizenim online: `device_list_update` a `devices_status`.

@component relay
@purpose Komu z uctu poslat seznam zarizeni a stav (online, device_info, posledni adresy - neovereno).
@depends -
"""
from __future__ import annotations

from .context import RelayContext

#: devices_status nese 1-64 zarizeni (CDDL).
MAXIMUM_STATUS_DEVICES = 64


def account_sessions(ctx: RelayContext, user_id: str, device_ids) -> list:
    """Ridici spojeni registrovanych zarizeni uctu na tomto uzlu."""
    sessions = []
    for device_id in sorted(device_ids):
        session = ctx.hub.get(device_id)
        if session is not None and not session.closed and session.user_id == user_id:
            sessions.append(session)
    return sessions


async def send_device_list_update(ctx: RelayContext, user_id: str, exclude: tuple[bytes, ...] = ()) -> None:
    """Aktualni podepsany seznam vsem zarizenim uctu online (po kazde zmene)."""
    account = await ctx.store.get_account_list(user_id)
    if account is None:
        return
    for session in account_sessions(ctx, user_id, account.device_ids()):
        if session.device_id in exclude:
            continue
        await session.notify("device_list_update",
                             {"device_list": (account.list_bytes, account.signature)})


async def devices_status_payload(ctx: RelayContext, user_id: str) -> list[dict]:
    account = await ctx.store.get_account_list(user_id)
    if account is None:
        return []
    now = ctx.clock.now()
    devices = []
    for entry in sorted(account.devices, key=lambda item: item["device_id"]):
        record = await ctx.store.get_device(entry["device_id"])
        info = record.get("device_info")
        if not info:
            continue                    # zarizeni se k relay jeste nepripojilo
        addresses = await ctx.store.recent_addresses(entry["device_id"])
        devices.append({
            "device_id": entry["device_id"],
            "online": await ctx.store.is_online(entry["device_id"], now),
            "device_info": info,
            "recent_addresses": [{"address": item["address"], "seen_at": item["seen_at"]}
                                 for item in addresses],
        })
    return devices[:MAXIMUM_STATUS_DEVICES]


async def send_devices_status(ctx: RelayContext, user_id: str) -> None:
    """Stav zarizeni uctu vsem jeho zarizenim online (po hello, odpojeni a zmene seznamu)."""
    devices = await devices_status_payload(ctx, user_id)
    if not devices:
        return
    account = await ctx.store.get_account_list(user_id)
    for session in account_sessions(ctx, user_id, account.device_ids()):
        await session.notify("devices_status", {"devices": devices})
