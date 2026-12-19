"""Spojeni (R4): prikaz jadra `open_session` -> `incoming_session`, dva jednorazove tokeny datove nohy.

@component relay
@purpose Overi roli a pritomnost cile; vyda kazde strane vlastni `session_token` (30 s).
@depends -

Ze je cil v seznamu uctu a neni to volajici, overilo jadro. Relay tokeny nepodepisuje - jsou to
nahodne hodnoty v Redisu (jen jejich SHA-256). Zarizeni prokaze az ap obal uvnitr nohy;
volajici overi, ze protejsek = `target_device_id`.

Na zarizeni s roli `client` smi mirit jen aplikace z konfigurace `realm.<jmeno>.client_role_applications`
(jinak globalni `connect.client_role_applications`; plus pomocna `direct`, kdyz seznam neni prazdny); jmena aplikaci relay v kodu nema.
"""
from __future__ import annotations

import secrets

from .context import RelayContext
from .groups import can_connect_group
from .store import Store

#: Aplikace povolene pro spojeni mezi dvema ruznymi ucty (nikdy `apssh` ani `direct`).
CROSS_ACCOUNT_APPLICATIONS = frozenset({"chat"})


async def accounts_may_connect(store: Store, realm: str, user_a: str, user_b: str,
                               application: str) -> bool:
    """Smi ucet `user_a` otevrit relaci `application` k uctu `user_b` v danem realmu?

    Vlastni ucet vzdy ano. Mezi ruznymi ucty jen pro aplikaci `chat` (nikdy `apssh` ani `direct`),
    a jen kdyz existuje aktivni hrana v `contact_edges` nebo spolecna skupina v `group_edges`.
    """
    if not user_a or not user_b:
        return False
    if user_a == user_b:
        return True
    if application not in CROSS_ACCOUNT_APPLICATIONS:
        return False
    if await store.has_contact_edge(realm, user_a, user_b):
        return True
    return await can_connect_group(store, realm, user_a, user_b)


async def open_session(ctx: RelayContext, session, command) -> dict:
    target_id, application = command["target_device_id"], command["application"]
    user_id = command["user_id"]
    realm = command["realm"]
    now = ctx.clock.now()
    target_record = await ctx.store.get_device(target_id)
    target_user_id = target_record.get("user_id", "")
    target_realm = target_record.get("realm", "")
    if target_realm and target_realm != realm:
        return ctx.core.result("not_allowed")
    if target_user_id and not await accounts_may_connect(ctx.store, realm, user_id, target_user_id, application):
        return ctx.core.result("not_allowed")
    allowed = ctx.config.client_role_applications_for(realm)
    if target_record.get("device_info", {}).get("role") == "client" and application not in allowed:
        return ctx.core.result("not_allowed")
    target = ctx.hub.get(target_id)
    expected_user = target_user_id or user_id
    if (target is None or target.closed or target.user_id != expected_user
            or target.realm != realm or not await ctx.store.is_online(target_id, now)):
        return ctx.core.result("peer_offline")

    session_id = secrets.token_bytes(16)
    caller_token, target_token = secrets.token_bytes(32), secrets.token_bytes(32)
    await ctx.store.create_session(session_id, {
        "realm": command["realm"], "user_id": user_id, "caller_device_id": session.device_id,
        "target_device_id": target_id, "application": application,
        "caller_address": session.client_address, "created_at": now,
    }, {"caller": caller_token, "target": target_token},
        now + ctx.timing.session_token_seconds, now)
    target.post({"type": "incoming_session", "session_id": session_id, "from_device_id": session.device_id,
                 "application": application, "session_token": target_token, "leg_node": ctx.node})
    return ctx.core.result("ok", id=session_id, session_token=caller_token, leg_node=ctx.node)
