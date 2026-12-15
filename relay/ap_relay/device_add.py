"""Pridani zarizeni (R2): prikazy jadra `start_device_add` ... `reject_device_add` a doruceni pocitacum.

@component relay
@purpose Brana pridani zarizeni: limit adresy, TOTP, rozeslani zadosti pocitacum online, prvni rozhodnuti plati, ulozeni seznamu.
@depends -

Relay nic nepodepisuje: novy seznam podepise schvalujici pocitac uzivatelskym klicem, ktery relay
nema; parovaci kod porovna uzivatel na obou zarizenich; podpis dohodoveho klice, pravidla
seznamu i to, ze nove zarizeni v seznamu je, overilo jadro. `replaces_device_id` je jen
napoveda (shoda jmena po NFC bez rozdilu velikosti pismen) - schvalujici pocitac shodu urci sam.
Limit jen na e-mail u pridani neni (cizi clovek by s nim zablokoval vlastnika): plati limit
adresy a blokace kodu na parovani a na ucet x zarizeni.
"""
from __future__ import annotations

import json
import secrets
import unicodedata

from . import broadcast, expiry, hello, keys, limits, mailer, replacement, totp
from .addresses import limit_subject
from .context import RelayContext
from .registration import send_notice


def _same_name(left: str, right: str) -> bool:
    return unicodedata.normalize("NFC", left).casefold() == unicodedata.normalize("NFC", right).casefold()


async def start_device_add(ctx: RelayContext, session, command) -> dict:
    now = ctx.clock.now()
    retry_after = await limits.hit(ctx.redis, limits.DEVICE_ADD_ADDRESS, limit_subject(session.client_address), now)
    if retry_after is not None:
        return ctx.core.result("throttled", retry_after=retry_after, limit=limits.DEVICE_ADD_ADDRESS.name)

    # Odpoved je stejna, at ucet existuje, nebo ne; neexistujici se projevi az jako bad_code.
    realm = command["realm"]
    user_id = await ctx.store.active_user_for_email(realm, command["email"]) or ""
    await expiry.drop_device_operation(ctx, session.device_id)
    pairing_id = secrets.token_bytes(16)
    expires_at = now + ctx.timing.pairing_seconds
    await ctx.store.save_record(keys.pairing(pairing_id), {
        "pairing_id": pairing_id, "state": "waiting_code", "realm": realm, "email": command["email"],
        "user_id": user_id, "device_id": session.device_id, "signing_key": command["signing_key"],
        "device_name": command["device_name"], "device_class": command["device_class"],
        "key_agreement_key": command["key_agreement_key"],
        "key_agreement_signature": command["key_agreement_signature"],
        "client_address": session.client_address, "requested_at": now, "expires_at": expires_at,
    }, now)
    await ctx.store.set_pending(session.device_id, "device_add", pairing_id)
    await ctx.store.schedule(keys.deadline_pairing(pairing_id), expires_at)
    return ctx.core.result("ok", id=pairing_id, expires_at=expires_at)


def _max_devices(ctx: RelayContext, realm: str) -> int:
    """Nejvyssi pocet zarizeni uctu v realmu (0 = bez meze)."""
    settings = ctx.config.realm(realm)
    return settings.max_devices if settings is not None else 0


async def _online_computers(ctx: RelayContext, user_id: str) -> list:
    """Spojeni pocitacu uctu (trida podle drzeneho seznamu), ktera jsou online."""
    account = await ctx.store.get_account_list(user_id)
    if account is None:
        return []
    computers = {entry["device_id"] for entry in account.devices if entry["device_class"] == "computer"}
    now = ctx.clock.now()
    return [session for session in broadcast.account_sessions(ctx, user_id)
            if session.device_id in computers and await ctx.store.is_online(session.device_id, now)]


async def verify_device_add_code(ctx: RelayContext, session, command) -> dict:
    pairing_id, code = command["pairing_id"], command["totp_code"]
    now = ctx.clock.now()
    record = await ctx.store.load_pairing(pairing_id)
    if record is None or record["device_id"] != session.device_id or record["expires_at"] <= now:
        return ctx.core.result("expired")
    email, user_id = record["email"], record["user_id"]
    if record["state"] != "waiting_code":
        return ctx.core.result("not_allowed", email=email)
    scopes = [("pairing", pairing_id.hex())]
    if user_id:
        scopes.append(("account_device", f"{user_id}:{session.device_id.hex()}"))
    retry_after = await limits.totp_blocked(ctx.redis, scopes, now)
    if retry_after is not None:
        return ctx.core.result("throttled", retry_after=retry_after, email=email)   # limit "" = totp

    user = await ctx.store.get_user(user_id) if user_id else None
    accepted = False
    if user is not None:
        secret = ctx.secret_box.open(user["totp_secret"], user_id)
        step = totp.matching_step(secret, code, now)
        accepted = step is not None and await totp.consume_steps(ctx.redis, user_id, (step,))
    if not accepted:
        await limits.totp_failed(ctx.redis, scopes, now)
        return ctx.core.result("bad_code", email=email)
    await limits.totp_succeeded(ctx.redis, scopes)

    account_now = await ctx.store.get_account_list(user_id)
    maximum = _max_devices(ctx, record["realm"])
    if maximum and account_now is not None and len(account_now.devices) >= maximum:
        # Na limitu smi prijit jedno nahrazujici zarizeni (limit + 1), je-li nahrazeni zapnute a zadne nebezi.
        replacing = (replacement.enabled(ctx, record["realm"]) and len(account_now.devices) == maximum
                     and await replacement.get(ctx, user_id) is None)
        if not replacing:
            return ctx.core.result("device_limit", email=email, user_id=user_id)

    computers = await _online_computers(ctx, user_id)
    if not computers:
        return ctx.core.result("peer_offline", email=email, user_id=user_id)

    account = await ctx.store.get_account_list(user_id)
    replaces = next((entry["device_id"] for entry in account.devices
                     if entry["device_id"] != session.device_id
                     and _same_name(entry["name"], record["device_name"])), None)
    await ctx.store.save_record(keys.pairing(pairing_id), {
        "state": "waiting_approval", "user_public_key": user["user_public_key"],
        "replaces_device_id": replaces or b"",
        "notified": json.dumps([computer.device_id.hex() for computer in computers]),
    }, now)
    pending = {
        "type": "device_add_pending", "pairing_id": pairing_id, "device_name": record["device_name"],
        "device_class": record["device_class"], "signing_key": record["signing_key"],
        "key_agreement_key": record["key_agreement_key"],
        "key_agreement_signature": record["key_agreement_signature"],
        "requested_at": record["requested_at"], "expires_at": record["expires_at"],
        "client_address": record["client_address"], "replaces_device_id": replaces,
    }
    for computer in computers:
        computer.post(pending)
    return ctx.core.result("ok", user_id=user_id, user_public_key=user["user_public_key"], email=email)


async def _decided(ctx: RelayContext, record: dict, outcome: str, approver: bytes, *,
                   signed_device_list: bytes = b"", wrapped_user_key: bytes = b"") -> None:
    """Vysledek novemu zarizeni a rozhodnuti ostatnim pocitacum, ktere zadost dostaly."""
    pairing_id = record["pairing_id"]
    result = {"type": "device_add_result", "pairing_id": pairing_id, "outcome": outcome}
    if outcome == "approved":
        result["device_list"] = signed_device_list
        result["wrapped_user_key"] = wrapped_user_key or None
    broadcast.notify_device(ctx, record["device_id"], result)
    for hex_id in json.loads(record.get("notified", "[]")):
        device_id = bytes.fromhex(hex_id)
        if device_id != approver:
            broadcast.notify_device(ctx, device_id, {"type": "device_add_resolved", "pairing_id": pairing_id,
                                                     "outcome": outcome, "resolved_by_device_id": approver})


async def approve_device_add(ctx: RelayContext, session, command) -> dict:
    """Atomicky: zadost ceka a relay drzi seznam s `held_list_hash` -> ulozit seznam a rozeslat."""
    pairing_id, user_id = command["pairing_id"], command["user_id"]
    record = await ctx.store.load_pairing(pairing_id)
    user = await ctx.store.get_user(user_id)
    email = user["email"] if user else ""
    if record is None or record["expires_at"] <= ctx.clock.now():
        return ctx.core.result("expired", email=email)
    if record["device_id"] != command["new_device_id"]:
        return ctx.core.result("invalid", email=email)
    wrapped = command.get("wrapped_user_key") or b""
    new_list = hello.new_list(ctx, command["signed_device_list"], command["version"], command["list_hash"])
    maximum = _max_devices(ctx, command["realm"])
    claimed = False
    if maximum and len(new_list.devices) > maximum:
        # Rozhoduje novy seznam: jen limit + 1 a jen jako (jedine) nahrazeni zarizeni uctu na limitu.
        held = await ctx.store.get_account_list(user_id)
        allowed = (replacement.enabled(ctx, command["realm"]) and len(new_list.devices) == maximum + 1
                   and held is not None and len(held.devices) == maximum)
        if not allowed or not await replacement.claim(ctx, user_id, command["realm"], record["device_id"],
                                                      ctx.clock.now()):
            return ctx.core.result("device_limit", email=email, user_id=user_id)
        claimed = True
    outcome, removed = await ctx.store.resolve_pairing(
        pairing_id, user_id,
        {"state": "approved", "signed_device_list": command["signed_device_list"], "wrapped_user_key": wrapped,
         "resolved_by_device_id": session.device_id},
        list_change=(command["realm"], new_list, command["held_list_hash"]))
    if outcome != "ok":
        if claimed:
            await replacement.release(ctx, user_id)
        return ctx.core.result(outcome, email=email)
    await replacement.reconcile(ctx, user_id)   # nahrazujici zarizeni v seznamu je, ucet je nad limitem: zaznam zustane

    async def afterwards() -> None:
        await _decided(ctx, record, "approved", session.device_id,
                       signed_device_list=command["signed_device_list"], wrapped_user_key=wrapped)
        await broadcast.send_device_list_update(ctx, user_id, exclude=(session.device_id,))
        broadcast.revoke(ctx, removed | set(command.get("removed_device_ids") or ()))
        await broadcast.send_devices_status(ctx, user_id)
        subject, body = mailer.device_added_email(record["device_name"], record["device_class"],
                                                  ctx.clock.now(), record["client_address"])
        await send_notice(ctx, session, email, subject, body, "device_added", user_id=user_id,
                          realm=command["realm"])
    session.later(afterwards)
    return ctx.core.result("ok", email=email)


async def reject_device_add(ctx: RelayContext, session, command) -> dict:
    pairing_id, user_id = command["pairing_id"], command["user_id"]
    record = await ctx.store.load_pairing(pairing_id)
    user = await ctx.store.get_user(user_id)
    email = user["email"] if user else ""
    if record is None or record["expires_at"] <= ctx.clock.now():
        return ctx.core.result("expired", email=email)
    outcome, _ = await ctx.store.resolve_pairing(
        pairing_id, user_id, {"state": "rejected", "resolved_by_device_id": session.device_id})
    if outcome != "ok":
        return ctx.core.result(outcome, email=email)
    session.later(lambda: _decided(ctx, record, "rejected", session.device_id))
    return ctx.core.result("ok", email=email)
