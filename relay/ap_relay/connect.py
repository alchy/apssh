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

from . import keys, replacement
from .context import RelayContext

async def _contact_target(ctx: RelayContext, command, now: int, caller_device_id: bytes):
    """Spojeni na zarizeni jineho uctu: jen po hrane, v realmu s funkci a na online zarizeni.

    Vsechny dotazy se provedou vzdy (i kdyz uz je jasno, ze to nepujde) a kazda zamitnuti davaji
    stejnou odpoved `not_allowed`: neexistujici zarizeni, cizi realm, bez hrany, offline i role
    `client` se navenek nelisi ani odpovedi, ani poctem dotazu.
    """
    target_id, user_id, realm = command["target_device_id"], command["user_id"], command["realm"]
    record = await ctx.store.get_device(target_id)
    owner, owner_realm = record.get("user_id", ""), record.get("realm", "")
    edge = await ctx.redis.zscore(keys.contacts(user_id), owner or "-") is not None
    # Nahrazujici zarizeni (limit + 1) nema hrany: ani jako volajici, ani jako cil (stejna odpoved jako jinde).
    caller_pending = await replacement.is_pending(ctx, user_id, caller_device_id)
    target_pending = await replacement.is_pending(ctx, owner, target_id)
    online = await ctx.store.is_online(target_id, now)
    target = ctx.hub.get(target_id)
    allowed = ctx.config.client_role_applications_for(realm)
    role_ok = (record.get("device_info", {}).get("role") != "client"
               or command["application"] in allowed)
    reachable = (target is not None and not target.closed and target.user_id == owner and online
                 and not caller_pending and not target_pending)
    if (ctx.config.contacts_enabled(realm) and owner and owner != user_id and owner_realm == realm
            and edge and role_ok and reachable):
        return target
    return None


async def open_session(ctx: RelayContext, session, command) -> dict:
    target_id, application = command["target_device_id"], command["application"]
    user_id = command["user_id"]
    now = ctx.clock.now()
    if not command.get("in_account", True):
        target = await _contact_target(ctx, command, now, session.device_id)
        if target is None:
            return ctx.core.result("not_allowed")
        return await _start(ctx, session, command, target, now)
    target_record = await ctx.store.get_device(target_id)
    allowed = ctx.config.client_role_applications_for(command["realm"])
    if target_record.get("device_info", {}).get("role") == "client" and application not in allowed:
        return ctx.core.result("not_allowed")
    target = ctx.hub.get(target_id)
    if (target is None or target.closed or target.user_id != user_id
            or not await ctx.store.is_online(target_id, now)):
        return ctx.core.result("peer_offline")

    return await _start(ctx, session, command, target, now)


async def _start(ctx: RelayContext, session, command, target, now: int) -> dict:
    """Relace a dva tokeny; cili se posle `incoming_session`."""
    target_id, application = command["target_device_id"], command["application"]
    user_id = command["user_id"]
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
