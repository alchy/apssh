"""Registrace uzivatele (R1) vcetne resetu uctu (R3): `register`, `register_confirm`, `account_init`, `register_cancel`.

@component relay
@purpose Brana registrace: limity, e-mail s odkazem, TOTP v 5minutovem okne, slot, prvni seznam, reset uctu.
@depends -

Relay je jen brana (zakon 2): overi e-mail a kod z telefonu, prideli slot
a ulozi prvni seznam podepsany uzivatelskym klicem, ktery nema. Odpoved na
`register` je stejna, at ucet s e-mailem existuje, nebo ne (A7) - lisi se jen
krok 3 na strance z e-mailu (reset: kod ze stavajiciho autentikatoru).
"""
from __future__ import annotations

import base64
import hashlib
import secrets

from . import broadcast, expiry, keys, limits, mailer, totp
from .addresses import limit_subject
from .context import RelayContext

#: Prodleva, kterou zarizeni dostane, kdyz se e-mail nepodari odeslat.
EMAIL_RETRY_SECONDS = 60


async def _audit(ctx: RelayContext, session, *, step: str, outcome: str = "ok",
                 registration_id: bytes = b"", email: str = "", user_id: str = "") -> None:
    await ctx.events.audit(
        "register", realm=session.realm, device_id=session.device_id, user_id=user_id,
        client_address=session.client_address, outcome=outcome, registration_id=registration_id,
        step=step, email_hint=ctx.events.email_hint(email) if email else "",
    )


def registration_link(ctx: RelayContext, token: bytes) -> str:
    text = base64.urlsafe_b64encode(token).rstrip(b"=").decode("ascii")
    return f"https://{ctx.config['public_host']}/reg/{text}"


async def handle_register(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    email, realm = fields["email"], fields["realm"]
    info = session.device_info
    if (realm != session.realm or fields["device_name"] != info["device_name"]
            or fields["device_class"] != info["device_class"]):
        await _audit(ctx, session, step="register", outcome="invalid", email=email)
        await session.error(request_id, "invalid")
        return
    now = ctx.clock.now()
    for limit, subject in ((limits.REGISTRATION_ADDRESS, limit_subject(session.client_address)),
                           (limits.REGISTRATION_EMAIL, f"{realm}:{email}")):
        retry_after = await limits.hit(ctx.redis, limit, subject, now)
        if retry_after is not None:
            await _audit(ctx, session, step="register", outcome="throttled", email=email)
            await session.error(request_id, "throttled", retry_after)
            return

    existing_user = await ctx.store.active_user_for_email(realm, email)
    if existing_user is None:
        total, locked, used = await ctx.store.realm_state(realm)
        failure = "realm_locked" if locked else ("realm_full" if used >= total else None)
        if failure:
            await _audit(ctx, session, step="register", outcome=failure, email=email)
            await session.error(request_id, failure)
            return

    # Nova registrace tehoz e-mailu nahradi rozpracovanou (stara -> expired);
    # zarizeni muze mit rozpracovanou jen jednu operaci.
    previous = await ctx.redis.get(keys.registration_email(realm, email))
    if previous is not None:
        await expiry.discard_registration(ctx, bytes.fromhex(previous.decode()), step="expired",
                                          notify=True)
    await expiry.drop_device_operation(ctx, session.device_id)

    registration_id = secrets.token_bytes(16)
    token = secrets.token_bytes(32)
    code = f"{secrets.randbelow(10000):04d}"
    expires_at = now + ctx.timing.registration_link_seconds
    page_key = keys.registration_page(token)
    await ctx.store.save_record(keys.registration(registration_id), {
        "registration_id": registration_id, "state": "waiting_email", "realm": realm, "email": email,
        "device_id": session.device_id, "device_name": info["device_name"],
        "device_class": info["device_class"], "client_address": session.client_address,
        "registration_code": code, "page_key": page_key, "created_at": now,
        "expires_at": expires_at, "reset": int(existing_user is not None),
        "user_id": existing_user or "",
    }, now)
    ttl = ctx.timing.registration_link_seconds + 60
    await ctx.redis.set(page_key, registration_id.hex(), ex=ttl)
    await ctx.redis.set(keys.registration_email(realm, email), registration_id.hex(), ex=ttl)
    await ctx.store.set_pending(session.device_id, "registration", registration_id)
    await ctx.store.schedule(expiry.registration_member(registration_id), expires_at)
    await _audit(ctx, session, step="register", registration_id=registration_id, email=email)

    subject, body = mailer.registration_email(registration_link(ctx, token), code, expires_at)
    if not await ctx.mailer.send(email, subject, body):
        await _audit(ctx, session, step="email_sent", outcome="email_failed",
                     registration_id=registration_id, email=email)
        await _forget(ctx, registration_id)
        await session.error(request_id, "unavailable", EMAIL_RETRY_SECONDS)
        return
    await _audit(ctx, session, step="email_sent", registration_id=registration_id, email=email)
    await session.reply("register", request_id, {
        "registration_id": registration_id, "registration_code": code, "expires_at": expires_at,
    })


async def _forget(ctx: RelayContext, registration_id: bytes) -> None:
    """Uklid registrace bez dalsich udalosti (e-mail neodesel)."""
    record = await ctx.store.load_registration(registration_id)
    if record is None:
        return
    await ctx.redis.delete(keys.registration(registration_id), record["page_key"],
                           keys.registration_email(record["realm"], record["email"]))
    await ctx.store.unschedule(expiry.registration_member(registration_id))
    await ctx.store.clear_pending(record["device_id"], "registration", registration_id)


async def _own_registration(ctx: RelayContext, session, registration_id: bytes) -> dict | None:
    """Registrace, kterou zalozilo toto zarizeni v tomto realmu, jinak None."""
    record = await ctx.store.load_registration(registration_id)
    if record is None or record["device_id"] != session.device_id or record["realm"] != session.realm:
        return None
    return record


async def handle_register_confirm(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    registration_id, code = fields["registration_id"], fields["totp_code"]
    now = ctx.clock.now()
    record = await _own_registration(ctx, session, registration_id)
    if record is None or record["expires_at"] <= now:
        await _audit(ctx, session, step="confirm", outcome="expired", registration_id=registration_id)
        await session.error(request_id, "expired")
        return
    email = record["email"]
    if record["state"] != "waiting_code":
        await _audit(ctx, session, step="confirm", outcome="not_allowed",
                     registration_id=registration_id, email=email)
        await session.error(request_id, "not_allowed")
        return
    user_id = record["user_id"]
    scopes = [("registration", registration_id.hex()),
              ("account_address", f"{user_id}:{limit_subject(session.client_address)}")]
    retry_after = await limits.totp_blocked(ctx.redis, scopes, now)
    if retry_after is not None:
        await _audit(ctx, session, step="confirm", outcome="throttled",
                     registration_id=registration_id, email=email)
        await session.error(request_id, "throttled", retry_after)
        return
    if not record["reset"]:
        total, locked, used = await ctx.store.realm_state(record["realm"])
        failure = "realm_locked" if locked else ("realm_full" if used >= total else None)
        if failure:
            await _audit(ctx, session, step="confirm", outcome=failure,
                         registration_id=registration_id, email=email)
            await session.error(request_id, failure)
            return

    user = await ctx.store.get_user(user_id)
    secret = ctx.secret_box.open(user["totp_secret"], user_id)
    step = totp.matching_step(secret, code, now)
    if step is None or not await totp.consume_steps(ctx.redis, user_id, (step,)):
        await limits.totp_failed(ctx.redis, scopes, now)
        await _audit(ctx, session, step="confirm", outcome="bad_code",
                     registration_id=registration_id, email=email)
        await session.error(request_id, "bad_code")
        return
    await limits.totp_succeeded(ctx.redis, scopes)

    if not record["reset"]:
        failure = await ctx.store.reserve_slot(record["realm"], user_id)
        if failure:
            await _audit(ctx, session, step="confirm", outcome=failure,
                         registration_id=registration_id, email=email)
            await session.error(request_id, failure)
            return
        await ctx.store.set_user(user_id, state="creating")
    expires_at = now + ctx.timing.account_init_seconds
    await ctx.store.save_record(keys.registration(registration_id),
                                {"state": "waiting_account_init", "expires_at": expires_at}, now)
    await ctx.store.schedule(expiry.registration_member(registration_id), expires_at)
    await _audit(ctx, session, step="confirm", registration_id=registration_id, email=email,
                 user_id=user_id)
    await session.reply("register_confirm", request_id, {"user_id": user_id})


async def handle_account_init(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    user_public_key = fields["user_public_key"]
    list_bytes, signature = fields["device_list"]
    now = ctx.clock.now()
    pointer = await ctx.store.get_pending(session.device_id)
    record = None
    if pointer is not None and pointer[0] == "registration":
        record = await _own_registration(ctx, session, pointer[1])
    if record is None or record["state"] not in ("waiting_account_init", "completed") \
            or record["expires_at"] <= now:
        await _audit(ctx, session, step="account_init", outcome="expired",
                     registration_id=pointer[1] if pointer and pointer[0] == "registration" else b"")
        await session.error(request_id, "expired")
        return
    registration_id, user_id, realm = record["registration_id"], record["user_id"], record["realm"]
    if record["state"] == "completed":
        # Opakovani (ztracena odpoved): stejne bajty projdou, jine ne.
        same = (record.get("list_digest") == hashlib.sha256(list_bytes).hexdigest()
                and record.get("user_public_key_hex") == user_public_key.hex())
        if same:
            await session.reply("account_init", request_id, {})
        else:
            await session.error(request_id, "not_allowed")
        return

    decision = ctx.core.device_lists.check_initial(
        list_bytes, signature, user_public_key=user_public_key, user_id=user_id, realm=realm,
        signing_key=session.device.signing_key,
    )
    if decision.result != "accepted":
        await _audit(ctx, session, step="account_init", outcome="invalid",
                     registration_id=registration_id, email=record["email"], user_id=user_id)
        await session.error(request_id, "invalid")
        return

    revoked: set[bytes] = set()
    if record["reset"]:
        revoked = await ctx.store.delete_account_registry(user_id)
    await ctx.store.set_user(user_id, state="active", user_public_key=user_public_key)
    await ctx.store.set_email(realm, record["email"], user_id)
    await ctx.store.store_account_list(user_id, realm, decision, list_bytes, signature)
    await ctx.store.save_record(keys.registration(registration_id), {
        "state": "completed", "list_digest": hashlib.sha256(list_bytes).hexdigest(),
        "user_public_key_hex": user_public_key.hex(),
    }, now)
    await ctx.redis.delete(record["page_key"], keys.registration_email(realm, record["email"]))
    await ctx.store.clear_pending(session.device_id, "registration", registration_id)
    session.user_id = user_id

    await _audit(ctx, session, step="account_init", registration_id=registration_id,
                 email=record["email"], user_id=user_id)
    await ctx.events.audit("device_list_stored", realm=realm, device_id=session.device_id,
                           user_id=user_id, client_address=session.client_address,
                           version=decision.version, list_hash=decision.list_hash)
    await ctx.events.audit("account_reset" if record["reset"] else "account_created", realm=realm,
                           device_id=session.device_id, user_id=user_id,
                           client_address=session.client_address, registration_id=registration_id)
    await session.reply("account_init", request_id, {})

    if record["reset"]:
        subject, body = mailer.account_reset_email(now, session.client_address)
        await ctx.mailer.send(record["email"], subject, body)
        for device_id in sorted(revoked - {session.device_id}):
            old = ctx.hub.get(device_id)
            if old is not None and not old.closed:
                await old.close("bye_revoked", bye="revoked")
    await broadcast.send_devices_status(ctx, user_id)


async def handle_register_cancel(ctx: RelayContext, session, request_id: int, fields: dict) -> None:
    registration_id = fields["registration_id"]
    record = await _own_registration(ctx, session, registration_id)
    if record is not None and record["state"] in expiry.REGISTRATION_OPEN:
        await expiry.discard_registration(ctx, registration_id, step="cancelled", notify=False)
    await session.reply("register_cancel", request_id, {})
