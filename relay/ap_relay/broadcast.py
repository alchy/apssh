"""Doruceni mezi spojenimi: oznameni zarizenim uctu, `device_list_update`, `devices_status`, odvolani.

@component relay
@purpose Komu z uctu poslat oznameni a stav (online, device_info, posledni adresy - neovereno); zavreni odvolanych.
@depends -

Oznameni jde do fronty ciloveho spojeni (`ControlSession.post`); jeho automat ho zakoduje,
nebo odmitne, kdyz stavu zarizeni nepatri. Registrovane zarizeni uctu = spojeni, jehoz automat
ma `user_id` uctu (rozhodlo jadro).
"""
from __future__ import annotations

from .context import RelayContext

#: devices_status nese 1-64 zarizeni (CDDL).
MAXIMUM_STATUS_DEVICES = 64


def account_sessions(ctx: RelayContext, user_id: str, exclude=()) -> list:
    """Ridici spojeni registrovanych zarizeni uctu na tomto uzlu (podle device_id)."""
    return [session for device_id, session in sorted(ctx.hub.sessions.items())
            if session.user_id == user_id and not session.closed and device_id not in exclude]


def notify_device(ctx: RelayContext, device_id: bytes, notification: dict) -> bool:
    """Oznameni jednomu zarizeni, je-li na tomto uzlu pripojene."""
    session = ctx.hub.get(device_id)
    if session is None or session.closed:
        return False
    session.post(notification)
    return True


def revoke(ctx: RelayContext, device_ids) -> None:
    """Zarizeni vypadla ze seznamu: jejich spojeni konci `bye revoked`."""
    for device_id in sorted(device_ids):
        session = ctx.hub.get(device_id)
        if session is not None and not session.closed:
            session.post_close("revoked")


async def revoke_devices(ctx: RelayContext, realm: str, device_ids) -> None:
    """Okamzite odvolani zarizeni (L-08): push tokeny, pritomnost, ridici WS (`bye revoked`) i aktivni datove nohy."""
    targets = set(device_ids)
    if not targets:
        return
    await ctx.store.delete_push_tokens(realm, targets)
    await ctx.store.delete_presence_many(targets)
    revoke(ctx, targets)
    if ctx.leg_broker is not None:
        await ctx.leg_broker.terminate_for_devices(ctx, targets, reason="bye_revoked")


async def send_device_list_update(ctx: RelayContext, user_id: str, exclude=()) -> None:
    """Aktualni podepsany seznam zarizenim uctu online (po kazde zmene)."""
    account = await ctx.store.get_account_list(user_id)
    if account is None:
        return
    for session in account_sessions(ctx, user_id, exclude):
        session.post({"type": "device_list_update", "device_list": account.signed_device_list})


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
    for session in account_sessions(ctx, user_id):
        session.post({"type": "devices_status", "devices": devices})
