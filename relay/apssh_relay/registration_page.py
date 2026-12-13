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

TOKEN_BYTES = 32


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
    # Stranka nese QR (tajemstvi) - zadna mezipamet.
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


async def _qr_values(ctx: RelayContext, record: dict) -> dict:
    user = await ctx.store.get_user(record["user_id"])
    secret = ctx.secret_box.open(user["totp_secret"], record["user_id"])
    uri = totp.provisioning_uri(secret, label=f"{record['realm']}-user-{record['email']}",
                                issuer=record["realm"])
    return {"qr_svg": totp.qr_svg(uri), "secret_text": secret}


async def _show(ctx: RelayContext, request: web.Request, record: dict | None) -> web.Response:
    if record is None:
        return _page(request, status=404, state="invalid")
    values = {"state": record["state"], "registration_code": record["registration_code"],
              "reset": bool(record["reset"]), "expires_at": record["expires_at"],
              "qr_svg": "", "secret_text": ""}
    if record["state"] == "waiting_code" and not record["reset"]:
        values.update(await _qr_values(ctx, record))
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
    if not record["reset"]:
        user_id = "u_" + secrets.token_hex(16)
        sealed = ctx.secret_box.seal(totp.new_secret(), user_id)
        await ctx.store.create_user(user_id, record["realm"], record["email"], sealed, now)
    expires_at = now + ctx.timing.registration_code_seconds
    moved = await ctx.store.transition(keys.registration(registration_id), ("waiting_email",), {
        "state": "waiting_code", "user_id": user_id, "expires_at": expires_at,
    })
    if not moved:                       # soubezne druhe potvrzeni
        if not record["reset"]:
            await ctx.store.delete_user(user_id)
        return await _show(ctx, request, await _registration(ctx, token))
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
    return await _show(ctx, request, await _registration(ctx, token))
