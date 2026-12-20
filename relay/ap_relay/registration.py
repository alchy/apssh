"""Registrace uzivatele (R1) vcetne resetu uctu (R3): prikazy jadra pro `register` ... `register_cancel`.

@component relay
@purpose Brana registrace: limity, e-mail s odkazem, TOTP v 5minutovem okne, slot, prvni seznam, reset uctu.
@depends -

Relay je jen brana (zakon 2): overi e-mail a kod z telefonu, prideli slot a ulozi prvni
seznam podepsany uzivatelskym klicem, ktery nema. Kontroly zprav (shoda s `hello`, seznam
verze 1 s timto zarizenim) i auditni zaznamy kroku dela jadro. Odpoved na `register` je
stejna, at ucet s e-mailem existuje, nebo ne (A7) - lisi se jen krok 3 na strance z e-mailu
(reset: kod ze stavajiciho autentikatoru).
"""
from __future__ import annotations

import base64
import secrets

from . import broadcast, expiry, hello, keys, limits, mailer, totp
from .addresses import limit_subject
from .context import RelayContext
from .store import TTL_SLACK

#: Prodleva, kterou zarizeni dostane, kdyz se e-mail nepodari odeslat.
EMAIL_RETRY_SECONDS = 60


def registration_link(ctx: RelayContext, token: bytes) -> str:
    text = base64.urlsafe_b64encode(token).rstrip(b"=").decode("ascii")
    return f"https://{ctx.config['public_host']}/reg/{text}"


async def _realm_refusal(ctx: RelayContext, realm: str) -> str | None:
    total, locked, used = await ctx.store.realm_state(realm)
    if locked:
        return "realm_locked"
    return "realm_full" if used >= total else None


async def start_registration(ctx: RelayContext, session, command) -> dict:
    realm, email = command["realm"], command["email"]
    if ctx.config.realm(realm) is None:
        return ctx.core.result("realm_unknown")
    now = ctx.clock.now()
    for limit, subject in ((limits.REGISTRATION_ADDRESS, limit_subject(session.client_address)),
                           (limits.REGISTRATION_EMAIL, f"{realm}:{email}")):
        retry_after = await limits.hit(ctx.redis, limit, subject, now)
        if retry_after is not None:
            return ctx.core.result("throttled", retry_after=retry_after, limit=limit.name)

    existing_user = await ctx.store.active_user_for_email(realm, email)
    if existing_user is None:
        refusal = await _realm_refusal(ctx, realm)
        if refusal:
            return ctx.core.result(refusal)

    # Nova registrace tehoz e-mailu nahradi rozpracovanou (stara -> expired), pokud jeste
    # neni potvrzena e-mailem pro jine zarizeni (ochrana potvrzene registrace obeti).
    previous = await ctx.redis.get(keys.registration_email(realm, email))
    if previous is not None:
        prev_id = bytes.fromhex(previous.decode())
        prev_record = await ctx.store.load_registration(prev_id)
        if (prev_record is not None
                and prev_record["expires_at"] > now
                and prev_record["state"] in ("waiting_code", "waiting_account_init")
                and prev_record["device_id"] != session.device_id):
            retry_after = max(1, int(prev_record["expires_at"]) - now)
            return ctx.core.result("throttled", retry_after=retry_after,
                                   limit=limits.REGISTRATION_EMAIL.name)
        await expiry.discard_registration(ctx, prev_id, notify=True)
    await expiry.drop_device_operation(ctx, session.device_id)

    registration_id = secrets.token_bytes(16)
    token = secrets.token_bytes(32)
    code = f"{secrets.randbelow(10000):04d}"
    expires_at = now + ctx.timing.registration_link_seconds
    page_key = keys.registration_page(token)
    await ctx.store.save_record(keys.registration(registration_id), {
        "registration_id": registration_id, "state": "waiting_email", "realm": realm, "email": email,
        "device_id": session.device_id, "device_name": command["device_name"],
        "device_class": command["device_class"], "client_address": session.client_address,
        "registration_code": code, "page_key": page_key, "created_at": now,
        "expires_at": expires_at, "reset": int(existing_user is not None),
        "user_id": existing_user or "",
    }, now)
    ttl = max(1, expires_at - now) + TTL_SLACK
    await ctx.redis.set(page_key, registration_id.hex(), ex=ttl)
    await ctx.redis.set(keys.registration_email(realm, email), registration_id.hex(), ex=ttl)
    await ctx.store.set_pending(session.device_id, "registration", registration_id)
    await ctx.store.schedule(keys.deadline_registration(registration_id), expires_at)

    subject, body = mailer.registration_email(registration_link(ctx, token), code, expires_at)
    if not await ctx.mailer.send(email, subject, body):
        # Registrace nevznikla; audit (`register` email_failed, `email_failed`) zapise jadro.
        await expiry.discard_registration(ctx, registration_id, notify=False, audit=False)
        return ctx.core.result("email_failed", id=registration_id, retry_after=EMAIL_RETRY_SECONDS)
    return ctx.core.result("ok", id=registration_id, registration_code=code, expires_at=expires_at)


async def _own_registration(ctx: RelayContext, session, registration_id: bytes) -> dict | None:
    """Registrace, kterou zalozilo toto zarizeni, jinak None."""
    record = await ctx.store.load_registration(registration_id)
    if record is None or record["device_id"] != session.device_id:
        return None
    return record


async def verify_registration_code(ctx: RelayContext, session, command) -> dict:
    registration_id, code = command["registration_id"], command["totp_code"]
    now = ctx.clock.now()
    record = await _own_registration(ctx, session, registration_id)
    if record is None or record["expires_at"] <= now:
        return ctx.core.result("expired")
    email = record["email"]
    if record["state"] != "waiting_code":
        return ctx.core.result("not_allowed", email=email)
    user_id = record["user_id"]
    scopes = [("registration", registration_id.hex()),
              ("account_address", f"{user_id}:{limit_subject(session.client_address)}")]
    retry_after = await limits.totp_blocked(ctx.redis, scopes, now)
    if retry_after is not None:
        return ctx.core.result("throttled", retry_after=retry_after, email=email)   # limit "" = totp
    if not record["reset"]:
        refusal = await _realm_refusal(ctx, record["realm"])
        if refusal:
            return ctx.core.result(refusal, email=email)

    user = await ctx.store.get_user(user_id)
    secret = ctx.secret_box.open(user["totp_secret"], user_id)
    step = totp.matching_step(secret, code, now)
    if step is None or not await totp.consume_steps(ctx.redis, user_id, (step,)):
        await limits.totp_failed(ctx.redis, scopes, now)
        return ctx.core.result("bad_code", email=email)
    await limits.totp_succeeded(ctx.redis, scopes)

    if not record["reset"]:
        refusal = await ctx.store.reserve_slot(record["realm"], user_id)
        if refusal:
            return ctx.core.result(refusal, email=email)
        await ctx.store.set_user(user_id, state="creating")
    expires_at = now + ctx.timing.account_init_seconds
    moved = await ctx.store.transition(
        keys.registration(registration_id), ("waiting_code",),
        {"state": "waiting_account_init", "expires_at": expires_at}, now=now,
    )
    if not moved:
        if not record["reset"]:
            await ctx.store.release_slot(record["realm"], user_id)
            await ctx.store.delete_user(user_id)
        return ctx.core.result("expired")
    ttl = max(1, expires_at - now) + TTL_SLACK
    if record.get("page_key"):
        await ctx.redis.expire(record["page_key"], ttl)
    await ctx.redis.expire(keys.registration_email(record["realm"], email), ttl)
    await ctx.store.schedule(keys.deadline_registration(registration_id), expires_at)
    return ctx.core.result("ok", user_id=user_id, email=email, expires_at=expires_at)


async def create_account(ctx: RelayContext, session, command) -> dict:
    """`account_init` proslo kontrolou seznamu v jadre: zalozit ucet (nebo reset) a ulozit seznam."""
    now = ctx.clock.now()
    registration_id, user_id = command["registration_id"], command["user_id"]
    record = await _own_registration(ctx, session, registration_id)
    if record is None or record["state"] != "waiting_account_init" or record["expires_at"] <= now:
        return ctx.core.result("expired")
    realm, email = record["realm"], record["email"]
    if record["user_id"] != user_id or record["realm"] != command["realm"]:
        return ctx.core.result("not_allowed", email=email)

    next_list = hello.new_list(ctx, command["signed_device_list"], command["version"], command["list_hash"])
    if len(next_list.devices) > ctx.config.max_devices_for(realm):
        return ctx.core.result("not_allowed", email=email)

    outcome, revoked = await ctx.store.create_account(
        registration_id, user_id, realm, email, command["user_public_key"], next_list,
        reset=bool(record["reset"]), page_key=record.get("page_key", ""),
        device_id=session.device_id, now=now,
    )
    if outcome == "email_taken":
        await ctx.store.release_slot(realm, user_id)
        await ctx.store.delete_user(user_id)
        await expiry.discard_registration(ctx, registration_id, notify=False, audit=False)
        return ctx.core.result("not_allowed", email=email)
    if outcome != "ok":
        return ctx.core.result(outcome, email=email)

    revoked_others = set(revoked) - {session.device_id}
    if record["reset"]:
        await ctx.store.remove_all_contact_edges(realm, user_id)
        await ctx.store.remove_user_from_all_groups(realm, user_id)
        if revoked:
            await ctx.store.delete_push_tokens(realm, revoked)
        if revoked_others:
            await broadcast.revoke_devices(ctx, realm, revoked_others)
        if ctx.leg_broker is not None:
            await ctx.leg_broker.terminate_for_user_cross_account(
                ctx, realm, user_id, reason="bye_revoked",
            )

    async def afterwards() -> None:
        if record["reset"]:
            broadcast.revoke(ctx, revoked_others)
            subject, body = mailer.account_reset_email(now, session.client_address)
            await send_notice(ctx, session, email, subject, body, "account_reset", user_id=user_id, realm=realm)
        await broadcast.send_devices_status(ctx, user_id)
    session.later(afterwards)
    return ctx.core.result("ok", account_reset=bool(record["reset"]), email=email)


async def cancel_registration(ctx: RelayContext, session, command) -> dict:
    registration_id = command["registration_id"]
    record = await _own_registration(ctx, session, registration_id)
    if record is not None and record["state"] in expiry.REGISTRATION_OPEN:
        await expiry.discard_registration(ctx, registration_id, notify=False, audit=False)   # audit pise jadro
    return ctx.core.result("ok")


async def send_notice(ctx: RelayContext, session, email: str, subject: str, body: str, kind: str, *,
                      user_id: str, realm: str) -> None:
    """Upozorneni e-mailem (reset uctu, nove zarizeni); neuspech jde do auditu `email_failed`."""
    if await ctx.mailer.send(email, subject, body):
        return
    await ctx.events.audit("email_failed", realm=realm, device_id=session.device_id, user_id=user_id,
                           client_address=session.client_address, email_kind=kind,
                           email_hint=ctx.events.email_hint(email))
