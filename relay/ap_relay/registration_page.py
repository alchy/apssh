"""Registracni stranka `/reg/<token>` (R1 krok 3, R3): porovnani kodu, potvrzeni POST, QR / stavajici autentikator.

@component relay
@purpose GET ukaze kod registrace k porovnani, POST potvrdi e-mail a zalozi ucet s tajemstvim TOTP (QR).
@depends -

GET nic nemeni (e-mailove skenery odkazy otviraji samy). Po potvrzeni e-mailu
bezi 5 minut na kod z telefonu. U existujiciho aktivniho uctu (reset) stranka
nove QR neukaze a chce kod ze stavajiciho autentikatoru. Po zadani kodu
v zarizeni uz QR neni k videni (sparovany QR je nepristupny).
"""
from __future__ import annotations

import base64
import binascii
import secrets

from aiohttp import web

from . import keys, pages, totp
from .context import CLIENT_ADDRESS, RELAY, RelayContext
from .store import TTL_SLACK

TOKEN_BYTES = 32
REGISTRATION_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def _token(text: str) -> bytes | None:
    try:
        token = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    return token if len(token) == TOKEN_BYTES else None


async def _registration(ctx: RelayContext, token: bytes | None) -> dict | None:
    if token is None:
        return None
    registration_hex = await ctx.redis.get(keys.registration_page(token))
    if registration_hex is None:
        return None
    record = await ctx.store.load_registration(bytes.fromhex(registration_hex.decode()))
    if record is None or record["expires_at"] <= ctx.clock.now():
        return None
    return record


def _page(request: web.Request, status: int = 200, **values) -> web.Response:
    language = pages.language_from_header(request.headers.get("Accept-Language"))
    response = web.Response(text=pages.render("registration.html", language, **values),
                            content_type="text/html", status=status)
    # Stranka nese QR (tajemstvi) - zadna mezipamet a prisne bezpecnostni hlavicky.
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = REGISTRATION_CSP
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _qr_values_from_secret(record: dict, secret: str) -> dict:
    uri = totp.provisioning_uri(secret, label=f"{record['realm']}-user-{record['email']}",
                                issuer=record["realm"])
    return {"qr_svg": totp.qr_svg(uri), "secret_text": secret}


async def _show(ctx: RelayContext, request: web.Request, record: dict | None, *,
                qr_secret: str = "") -> web.Response:
    if record is None:
        return _page(request, status=404, state="invalid")
    values = {"state": record["state"], "registration_code": record["registration_code"],
              "reset": bool(record["reset"]), "expires_at": record["expires_at"],
              "qr_svg": "", "secret_text": ""}
    if qr_secret and record["state"] == "waiting_code" and not record["reset"]:
        values.update(_qr_values_from_secret(record, qr_secret))
    return _page(request, **values)


async def registration_get(request: web.Request) -> web.Response:
    ctx: RelayContext = request.app[RELAY]
    return await _show(ctx, request, await _registration(ctx, _token(request.match_info["token"])))


async def registration_post(request: web.Request) -> web.Response:
    ctx: RelayContext = request.app[RELAY]
    token = _token(request.match_info["token"])
    record = await _registration(ctx, token)
    if record is None or record["state"] != "waiting_email":
        return await _show(ctx, request, record)
    now = ctx.clock.now()
    registration_id = record["registration_id"]
    user_id = record["user_id"]
    plain_secret = ""
    if not record["reset"]:
        user_id = "u_" + secrets.token_hex(16)
        plain_secret = totp.new_secret()
        sealed = ctx.secret_box.seal(plain_secret, user_id)
        await ctx.store.create_user(user_id, record["realm"], record["email"], sealed, now)
    expires_at = now + ctx.timing.registration_code_seconds
    moved = await ctx.store.transition(keys.registration(registration_id), ("waiting_email",), {
        "state": "waiting_code", "user_id": user_id, "expires_at": expires_at,
    }, now=now)
    if not moved:                       # soubezne druhe potvrzeni - QR ani tajemstvi se uz neukaze
        if not record["reset"]:
            await ctx.store.delete_user(user_id)
        return await _show(ctx, request, await _registration(ctx, token))
    ttl = max(1, expires_at - now) + TTL_SLACK
    if record.get("page_key"):
        await ctx.redis.expire(record["page_key"], ttl)
    await ctx.redis.expire(keys.registration_email(record["realm"], record["email"]), ttl)
    await ctx.store.schedule(keys.deadline_registration(registration_id), expires_at)
    await ctx.events.audit(
        "register", realm=record["realm"], device_id=record["device_id"], user_id="",
        client_address=request[CLIENT_ADDRESS], registration_id=registration_id,
        step="email_confirmed", email_hint=ctx.events.email_hint(record["email"]), limit="",
    )
    session = ctx.hub.get(record["device_id"])
    if session is not None and not session.closed and not session.user_id:
        session.post({"type": "register_email_confirmed", "registration_id": registration_id,
                      "expires_at": expires_at})
    return await _show(ctx, request, await _registration(ctx, token), qr_secret=plain_secret)
