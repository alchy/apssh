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
    return await store.accounts_may_connect(realm, user_a, user_b)


async def open_session(ctx: RelayContext, session, command) -> dict:
    target_id, application = command["target_device_id"], command["application"]
    user_id = command["user_id"]
    realm = command["realm"]
    now = ctx.clock.now()
    if target_id == session.device_id:
        return ctx.core.result("not_allowed")

    own_list = await ctx.store.get_account_list(user_id)
    is_own_device = own_list is not None and own_list.entry(target_id) is not None
    target_record = await ctx.store.get_device(target_id)
    target_user_id = target_record.get("user_id", "")
    target_realm = target_record.get("realm", "")

    if is_own_device:
        if (target_realm and target_realm != realm) or (target_user_id and target_user_id != user_id):
            return ctx.core.result("not_allowed")
        expected_user = user_id
    else:
        if not (ctx.config.contacts_enabled_for(realm)
                and bool(target_user_id)
                and target_user_id != user_id
                and target_realm == realm
                and await accounts_may_connect(ctx.store, realm, user_id, target_user_id, application)):
            return ctx.core.result("not_allowed")
        expected_user = target_user_id

    allowed = ctx.config.client_role_applications_for(realm)
    if target_record.get("device_info", {}).get("role") == "client" and application not in allowed:
        return ctx.core.result("not_allowed")
    target = ctx.hub.get(target_id)
    if (target is None or target.closed or target.user_id != expected_user
            or target.realm != realm or not await ctx.store.is_online(target_id, now)):
        if ctx.config.push_enabled and ctx.push is not None and ctx.push.enabled:
            await ctx.push.notify_wake(realm, target_id)
        return ctx.core.result("peer_offline")

    session_id = secrets.token_bytes(16)
    caller_token, target_token = secrets.token_bytes(32), secrets.token_bytes(32)
    await ctx.store.create_session(session_id, {
        "realm": command["realm"], "user_id": user_id, "target_user_id": expected_user,
        "caller_device_id": session.device_id, "target_device_id": target_id,
        "application": application, "caller_address": session.client_address, "created_at": now,
    }, {"caller": caller_token, "target": target_token},
        now + ctx.timing.session_token_seconds, now)
    if ctx.leg_broker is not None:
        ctx.leg_broker.register_session(
            session_id, realm=realm, caller_user_id=user_id, target_user_id=expected_user,
            caller_device_id=session.device_id, target_device_id=target_id, created_at=now,
        )
    target.post({"type": "incoming_session", "session_id": session_id, "from_device_id": session.device_id,
                 "application": application, "session_token": target_token, "leg_node": ctx.node})
    return ctx.core.result("ok", id=session_id, session_token=caller_token, leg_node=ctx.node)
