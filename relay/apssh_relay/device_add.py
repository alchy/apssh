"""Pridani zarizeni (R2): `device_add_request` -> `confirm` -> `pending` pocitacum -> `approve` / `reject` -> `result`.

@component relay
@purpose Brana pridani zarizeni: TOTP, rozeslani zadosti pocitacum online, prvni rozhodnuti plati, prevzeti seznamu.
@depends -

Relay nic nepodepisuje: novy seznam podepise schvalujici pocitac uzivatelskym
klicem, ktery relay nema; parovaci kod porovna uzivatel na obou zarizenich.
`replaces_device_id` je jen napoveda (shoda jmena po NFC bez rozdilu velikosti
pismen) - schvalujici pocitac shodu urci sam.
"""
from __future__ import annotations

import json
import secrets
import unicodedata

from . import broadcast, expiry, keys, limits, mailer, totp
from .addresses import limit_subject
from .context import RelayContext

#: Vysledky pravidel prijeti, ktere znamenaji „seznam nenavazuje na drzeny“.
STALE_RESULTS = ("older", "unchanged", "fork", "broken_chain")


def _same_name(left: str, right: str) -> bool:
    return unicodedata.normalize("NFC", left).casefold() == unicodedata.normalize("NFC", right).casefold()


async def _audit(ctx: RelayContext, session, *, step: str, outcome: str = "ok", pairing_id: bytes = b"",
                 email: str = "", user_id: str = "") -> None:
    await ctx.events.audit(
        "device_add", realm=session.realm, device_id=session.device_id, user_id=user_id,
        client_address=session.client_address, outcome=outcome, pairing_id=pairing_id, step=step,
        email_hint=ctx.events.email_hint(email) if email else "",
    )


async def handle_request(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    email = fields["email"]
    info = session.device_info
    valid = (fields["device_name"] == info["device_name"]
             and fields["device_class"] == info["device_class"]
             and ctx.core.crypto.verify_key_agreement_signature(
                 session.device.signing_key, fields["key_agreement_key"],
                 fields["key_agreement_signature"]))
    if not valid:
        await _audit(ctx, session, step="request", outcome="invalid", email=email)
        await session.error(request_id, "invalid")
        return
    now = ctx.clock.now()
    for limit, subject in ((limits.DEVICE_ADD_ADDRESS, limit_subject(session.client_address)),
                           (limits.DEVICE_ADD_EMAIL, f"{session.realm}:{email}")):
        retry_after = await limits.hit(ctx.redis, limit, subject, now)
        if retry_after is not None:
            await _audit(ctx, session, step="request", outcome="throttled", email=email)
            await session.error(request_id, "throttled", retry_after)
            return

    # Odpoved je stejna, at ucet existuje, nebo ne; neexistujici se projevi az jako bad_code.
    user_id = await ctx.store.active_user_for_email(session.realm, email) or ""
    await expiry.drop_device_operation(ctx, session.device_id)
    pairing_id = secrets.token_bytes(16)
    expires_at = now + ctx.timing.pairing_seconds
    await ctx.store.save_record(keys.pairing(pairing_id), {
        "pairing_id": pairing_id, "state": "waiting_code", "realm": session.realm, "email": email,
        "user_id": user_id, "device_id": session.device_id, "signing_key": session.device.signing_key,
        "device_name": info["device_name"], "device_class": info["device_class"],
        "key_agreement_key": fields["key_agreement_key"],
        "key_agreement_signature": fields["key_agreement_signature"],
        "client_address": session.client_address, "requested_at": now, "expires_at": expires_at,
    }, now)
    await ctx.store.set_pending(session.device_id, "device_add", pairing_id)
    await ctx.store.schedule(expiry.pairing_member(pairing_id), expires_at)
    await _audit(ctx, session, step="request", pairing_id=pairing_id, email=email)
    await session.reply("device_add_request", request_id, {"pairing_id": pairing_id, "expires_at": expires_at})


async def _online_computers(ctx: RelayContext, user_id: str) -> list:
    account = await ctx.store.get_account_list(user_id)
    if account is None:
        return []
    computers = {entry["device_id"] for entry in account.devices if entry["device_class"] == "computer"}
    now = ctx.clock.now()
    return [session for session in broadcast.account_sessions(ctx, user_id, computers)
            if await ctx.store.is_online(session.device_id, now)]


async def handle_confirm(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    pairing_id, code = fields["pairing_id"], fields["totp_code"]
    now = ctx.clock.now()
    record = await ctx.store.load_pairing(pairing_id)
    if record is None or record["device_id"] != session.device_id or record["expires_at"] <= now:
        await _audit(ctx, session, step="confirm", outcome="expired", pairing_id=pairing_id)
        await session.error(request_id, "expired")
        return
    email, user_id = record["email"], record["user_id"]
    if record["state"] != "waiting_code":
        await _audit(ctx, session, step="confirm", outcome="not_allowed", pairing_id=pairing_id, email=email)
        await session.error(request_id, "not_allowed")
        return
    scopes = [("pairing", pairing_id.hex())]
    if user_id:
        scopes.append(("account_device", f"{user_id}:{session.device_id.hex()}"))
    retry_after = await limits.totp_blocked(ctx.redis, scopes, now)
    if retry_after is not None:
        await _audit(ctx, session, step="confirm", outcome="throttled", pairing_id=pairing_id, email=email)
        await session.error(request_id, "throttled", retry_after)
        return

    user = await ctx.store.get_user(user_id) if user_id else None
    accepted = False
    if user is not None:
        secret = ctx.secret_box.open(user["totp_secret"], user_id)
        step = totp.matching_step(secret, code, now)
        accepted = step is not None and await totp.consume_steps(ctx.redis, user_id, (step,))
    if not accepted:
        await limits.totp_failed(ctx.redis, scopes, now)
        await _audit(ctx, session, step="confirm", outcome="bad_code", pairing_id=pairing_id, email=email)
        await session.error(request_id, "bad_code")
        return
    await limits.totp_succeeded(ctx.redis, scopes)

    computers = await _online_computers(ctx, user_id)
    if not computers:
        await _audit(ctx, session, step="confirm", outcome="peer_offline", pairing_id=pairing_id,
                     email=email, user_id=user_id)
        await session.error(request_id, "peer_offline")
        return

    account = await ctx.store.get_account_list(user_id)
    replaces = next((entry["device_id"] for entry in account.devices
                     if entry["device_id"] != session.device_id
                     and _same_name(entry["name"], record["device_name"])), b"")
    await ctx.store.save_record(keys.pairing(pairing_id), {
        "state": "waiting_approval", "user_public_key": user["user_public_key"],
        "replaces_device_id": replaces,
        "notified": json.dumps([computer.device_id.hex() for computer in computers]),
    }, now)
    await _audit(ctx, session, step="confirm", pairing_id=pairing_id, email=email, user_id=user_id)
    await session.reply("device_add_confirm", request_id, {"user_public_key": user["user_public_key"]})

    pending = {
        "pairing_id": pairing_id, "device_name": record["device_name"],
        "device_class": record["device_class"], "signing_key": record["signing_key"],
        "key_agreement_key": record["key_agreement_key"],
        "key_agreement_signature": record["key_agreement_signature"],
        "requested_at": record["requested_at"], "client_address": record["client_address"],
    }
    if replaces:
        pending["replaces_device_id"] = replaces
    for computer in computers:
        await computer.notify("device_add_pending", pending)


async def _decision_record(ctx: RelayContext, session, request_id: int, pairing_id: bytes,
                           step: str) -> dict | None:
    """Spolecne kontroly `approve` / `reject`: parovani uctu tohoto pocitace, platne, nerozhodnute."""
    now = ctx.clock.now()
    record = await ctx.store.load_pairing(pairing_id)
    if record is None or record["user_id"] != session.user_id or record["expires_at"] <= now:
        await _audit(ctx, session, step=step, outcome="expired", pairing_id=pairing_id,
                     user_id=session.user_id)
        await session.error(request_id, "expired")
        return None
    if record["state"] in ("approved", "rejected"):
        await _audit(ctx, session, step=step, outcome="already_resolved", pairing_id=pairing_id,
                     email=record["email"], user_id=session.user_id)
        await session.error(request_id, "already_resolved")
        return None
    account = await ctx.store.get_account_list(session.user_id)
    entry = account.entry(session.device_id) if account else None
    if record["state"] != "waiting_approval" or entry is None or entry["device_class"] != "computer":
        await _audit(ctx, session, step=step, outcome="not_allowed", pairing_id=pairing_id,
                     email=record["email"], user_id=session.user_id)
        await session.error(request_id, "not_allowed")
        return None
    return record


async def _tell_others(ctx: RelayContext, record: dict, outcome: str, resolved_by: bytes) -> None:
    for hex_id in json.loads(record.get("notified", "[]")):
        device_id = bytes.fromhex(hex_id)
        if device_id == resolved_by:
            continue
        other = ctx.hub.get(device_id)
        if other is not None and not other.closed:
            await other.notify("device_add_resolved", {
                "pairing_id": record["pairing_id"], "outcome": outcome, "resolved_by_device_id": resolved_by,
            })


async def handle_approve(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    pairing_id = fields["pairing_id"]
    list_bytes, signature = fields["device_list"]
    wrapped = fields.get("wrapped_user_key")
    record = await _decision_record(ctx, session, request_id, pairing_id, "approve")
    if record is None:
        return
    user_id, realm, email = session.user_id, session.realm, record["email"]
    new_device_id = record["device_id"]
    if (record["device_class"] == "computer") != (wrapped is not None):
        await _audit(ctx, session, step="approve", outcome="invalid", pairing_id=pairing_id,
                     email=email, user_id=user_id)
        await session.error(request_id, "invalid")
        return
    held = await ctx.store.get_account_list(user_id)
    user = await ctx.store.get_user(user_id)
    decision = ctx.core.device_lists.accept(
        list_bytes, signature, user_public_key=user["user_public_key"], user_id=user_id, realm=realm,
        held_list_bytes=held.list_bytes if held else None,
    )
    failure = None
    if decision.result in STALE_RESULTS:
        failure = "stale_list"
    elif decision.result != "accepted" or new_device_id not in {e.device_id for e in decision.devices}:
        failure = "invalid"
    if failure:
        await _audit(ctx, session, step="approve", outcome=failure, pairing_id=pairing_id,
                     email=email, user_id=user_id)
        await session.error(request_id, failure)
        return
    resolved = await ctx.store.transition(keys.pairing(pairing_id), ("waiting_approval",), {
        "state": "approved", "list_bytes": list_bytes, "signature": signature,
        "wrapped_user_key": wrapped or b"", "resolved_by_device_id": session.device_id,
    })
    if not resolved:
        await _audit(ctx, session, step="approve", outcome="already_resolved", pairing_id=pairing_id,
                     email=email, user_id=user_id)
        await session.error(request_id, "already_resolved")
        return

    removed = await ctx.store.store_account_list(user_id, realm, decision, list_bytes, signature)
    replaced = min(removed) if removed else b""
    common = {"realm": realm, "device_id": session.device_id, "user_id": user_id,
              "client_address": session.client_address}
    await _audit(ctx, session, step="approve", pairing_id=pairing_id, email=email, user_id=user_id)
    await ctx.events.audit("device_list_stored", **common, version=decision.version,
                           list_hash=decision.list_hash)
    await ctx.events.audit("device_added", **common, pairing_id=pairing_id, new_device_id=new_device_id,
                           replaced_device_id=replaced, device_list_version=decision.version)
    await session.reply("device_add_approve", request_id, {})

    new_session = ctx.hub.get(new_device_id)
    if new_session is not None and not new_session.closed:
        result = {"pairing_id": pairing_id, "outcome": "approved", "device_list": (list_bytes, signature)}
        if wrapped is not None:
            result["wrapped_user_key"] = wrapped
        await new_session.notify("device_add_result", result)
        new_session.user_id = user_id
        await ctx.store.clear_pending(new_device_id, "device_add", pairing_id)
    await _tell_others(ctx, record, "approved", session.device_id)
    await broadcast.send_device_list_update(ctx, user_id, exclude=(new_device_id,))
    for device_id in sorted(removed):
        old = ctx.hub.get(device_id)
        if old is not None and not old.closed:
            await old.close("bye_revoked", bye="revoked")
    await broadcast.send_devices_status(ctx, user_id)
    subject, body = mailer.device_added_email(record["device_name"], record["device_class"],
                                              ctx.clock.now(), record["client_address"])
    await ctx.mailer.send(email, subject, body)


async def handle_reject(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    pairing_id = fields["pairing_id"]
    record = await _decision_record(ctx, session, request_id, pairing_id, "reject")
    if record is None:
        return
    resolved = await ctx.store.transition(keys.pairing(pairing_id), ("waiting_approval",), {
        "state": "rejected", "resolved_by_device_id": session.device_id,
    })
    if not resolved:
        await _audit(ctx, session, step="reject", outcome="already_resolved", pairing_id=pairing_id,
                     email=record["email"], user_id=session.user_id)
        await session.error(request_id, "already_resolved")
        return
    await _audit(ctx, session, step="reject", pairing_id=pairing_id, email=record["email"],
                 user_id=session.user_id)
    await session.reply("device_add_reject", request_id, {})
    new_session = ctx.hub.get(record["device_id"])
    if new_session is not None and not new_session.closed:
        await new_session.notify("device_add_result", {"pairing_id": pairing_id, "outcome": "rejected"})
        await ctx.store.clear_pending(record["device_id"], "device_add", pairing_id)
    await _tell_others(ctx, record, "rejected", session.device_id)
