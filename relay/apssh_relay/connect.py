"""Spojeni (R4): `connect` -> `incoming_session`, dva jednorazove tokeny datove nohy.

@component relay
@purpose Overi cil v uctu, jeho roli a pritomnost; vyda kazde strane vlastni `session_token` (30 s).
@depends -

Relay tokeny nepodepisuje - jsou to nahodne hodnoty v Redisu (jen jejich
SHA-256). Zarizeni prokaze az apssh obal uvnitr nohy; volajici overi, ze
protejsek = `target_device_id`.
"""
from __future__ import annotations

import secrets

from .context import RelayContext


async def handle_connect(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    target_id, application = fields["target_device_id"], fields["application"]
    now = ctx.clock.now()
    common = {"realm": session.realm, "device_id": session.device_id, "user_id": session.user_id,
              "client_address": session.client_address}

    async def refuse(code: str) -> None:
        await ctx.events.audit("session_open", **common, outcome=code, session_id=b"",
                               target_device_id=target_id, application=application)
        await session.error(request_id, code)

    if target_id == session.device_id:
        await refuse("invalid")
        return
    account = await ctx.store.get_account_list(session.user_id)
    if account is None or target_id not in account.device_ids():
        await refuse("not_allowed")
        return
    target_record = await ctx.store.get_device(target_id)
    if target_record.get("device_info", {}).get("role") == "client":
        await refuse("not_allowed")
        return
    target = ctx.hub.get(target_id)
    if (target is None or target.closed or target.user_id != session.user_id
            or not await ctx.store.is_online(target_id, now)):
        await refuse("peer_offline")
        return

    session_id = secrets.token_bytes(16)
    caller_token, target_token = secrets.token_bytes(32), secrets.token_bytes(32)
    await ctx.store.create_session(session_id, {
        "realm": session.realm, "user_id": session.user_id, "caller_device_id": session.device_id,
        "target_device_id": target_id, "application": application,
        "caller_address": session.client_address, "created_at": now,
    }, {"caller": caller_token, "target": target_token},
        now + ctx.timing.session_token_seconds, now)
    await ctx.events.audit("session_open", **common, outcome="ok", session_id=session_id,
                           target_device_id=target_id, application=application)
    await session.reply("connect", request_id, {
        "session_id": session_id, "session_token": caller_token, "leg_node": ctx.node,
    })
    await target.notify("incoming_session", {
        "session_id": session_id, "from_device_id": session.device_id, "application": application,
        "session_token": target_token, "leg_node": ctx.node,
    })
