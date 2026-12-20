"""Webova konzole spravce relay (vlastni port, jen 127.0.0.1 hostu; spravce pres SSH tunel).

@component relay
@purpose Prihlaseni dvema kody, cteni auditu po pohledech a provozniho logu, sloty a zamek realmu; CS/EN.
@depends -

Podle konzole access-manageru: relace jen v pameti (restart = odhlaseni),
CSRF token v kazde zmene, `Cache-Control: no-store`, casy v UTC, stejna
hlaska pro nezname jmeno, spatny kod i zamek (zadny postranni kanal).
Prihlaseni, odhlaseni i kazda zmena nastaveni jdou do auditu realmu.
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime

from aiohttp import web

from . import admin_accounts, keys, pages
from .addresses import normalize_address
from .context import RELAY, RelayContext
from .events import utc_day

COOKIE = "ap_console"
#: Pohledy auditu: jmeno -> udalosti (None = vse).
VIEWS = {
    "connections": ("connect", "disconnect", "session_open", "session_close"),
    "registrations": ("register", "account_created", "account_reset", "device_add", "device_added", "email_failed",
                      "device_list_stored", "device_list_refused"),
    "admins": ("admin_created", "admin_login", "admin_logout", "write"),
    "all": None,
}
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_LOCAL_PATH = re.compile(r"/(?![/\\])[\x21-\x5b\x5d-\x7e]*")
#: Kolik radku provozniho logu konzole ukaze.
LOG_LINES = 500
#: Nejvetsi pocet zaznamu denniho auditu nacitanych do pohledu konzole (ochrana pred OOM).
AUDIT_LINES = 1000
CONSOLE_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
#: Spolecna pole, ktera ma tabulka auditu ve vlastnich sloupcich.
_COMMON = ("time", "level", "component", "event", "realm", "node", "device_id", "user_id",
           "client_address", "outcome")


class ConsoleSessions:
    """Relace konzole jen v pameti procesu."""

    def __init__(self) -> None:
        self._sessions: dict[str, dict] = {}

    def create(self, admin: str, language: str, now: int, lifetime: int) -> str:
        expired = [key for key, item in self._sessions.items() if item["expires_at"] <= now]
        for key in expired:
            del self._sessions[key]
        token = secrets.token_urlsafe(32)
        self._sessions[token] = {"admin": admin, "csrf": secrets.token_urlsafe(16),
                                 "lang": language, "expires_at": now + lifetime}
        return token

    def get(self, token: str | None, now: int) -> dict | None:
        session = self._sessions.get(token or "")
        if session is None:
            return None
        if session["expires_at"] <= now:
            del self._sessions[token]
            return None
        return session

    def drop(self, token: str | None) -> None:
        self._sessions.pop(token or "", None)


CONSOLE_SESSIONS = web.AppKey("console_sessions", ConsoleSessions)


def _language(request: web.Request, session: dict | None) -> str:
    chosen = request.cookies.get("ap_console_lang")
    if chosen in pages.LANGUAGES:
        return chosen
    if session:
        return session["lang"]
    return pages.language_from_header(request.headers.get("Accept-Language"))


def _security_headers(response: web.StreamResponse) -> None:
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Content-Security-Policy", CONSOLE_CSP)
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")


def _page(request: web.Request, template: str, session: dict | None, **values) -> web.Response:
    language = _language(request, session)
    body = pages.render(template, language, session=session, path=request.path_qs, **values)
    response = web.Response(text=body, content_type="text/html")
    _security_headers(response)
    return response


def _address(request: web.Request) -> str:
    return normalize_address(request.remote) or "127.0.0.1"


def _format_time(milliseconds: int) -> str:
    return datetime.fromtimestamp(milliseconds / 1000, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _row(line: str) -> dict | None:
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    details = {key: value for key, value in event.items() if key not in _COMMON}
    return {
        "time": _format_time(int(event.get("time", 0))), "level": event.get("level", ""),
        "event": event.get("event", ""), "realm": event.get("realm", ""),
        "device_id": event.get("device_id", ""), "user_id": event.get("user_id", ""),
        "client_address": event.get("client_address", ""), "outcome": event.get("outcome", ""),
        "details": " ".join(f"{key}={value}" for key, value in details.items()),
    }


def create_console_app(ctx: RelayContext) -> web.Application:
    @web.middleware
    async def console_guard(request: web.Request, handler):
        if request.method == "POST":
            fetch_site = request.headers.get("Sec-Fetch-Site")
            if fetch_site is not None and fetch_site != "same-origin":
                forbidden = web.HTTPForbidden(text="cross-site")
                _security_headers(forbidden)
                raise forbidden
        try:
            response = await handler(request)
        except web.HTTPException as exc:
            _security_headers(exc)
            raise
        _security_headers(response)
        return response

    app = web.Application(middlewares=[console_guard])
    sessions = ConsoleSessions()
    app[RELAY] = ctx
    app[CONSOLE_SESSIONS] = sessions
    admin_realm = str(ctx.config["admin.realm"])
    lifetime = int(ctx.config["console.session_minutes"]) * 60
    secure_cookie = bool(ctx.config["console.secure_cookie"])

    def current(request: web.Request) -> dict | None:
        return sessions.get(request.cookies.get(COOKIE), ctx.clock.now())

    def require(request: web.Request) -> dict:
        session = current(request)
        if session is None:
            raise web.HTTPFound("/login")
        return session

    async def verify_csrf(request: web.Request, session: dict) -> dict:
        form = await request.post()
        sent = str(form.get("csrf", ""))
        if not sent or not secrets.compare_digest(sent.encode("utf-8"), session["csrf"].encode("utf-8")):
            raise web.HTTPBadRequest(text="csrf")
        return dict(form)

    async def audit_admin(event: str, request: web.Request, admin: str, outcome: str = "ok", **fields) -> None:
        """Udalost spravce: realm konzole, ucet spravce, bez zarizeni (ap-log-events.md)."""
        await ctx.events.audit(event, realm=admin_realm, user_id=admin,
                               client_address=_address(request), outcome=outcome, **fields)

    async def login_page(request: web.Request) -> web.Response:
        return _page(request, "console_login.html", None, error=False)

    async def login(request: web.Request) -> web.Response:
        form = await request.post()
        name = str(form.get("name", "")).strip()
        first, second = str(form.get("code1", "")).strip(), str(form.get("code2", "")).strip()
        now = ctx.clock.now()
        configured_admin = str(ctx.config["admin.name"])
        outcome, _retry = await admin_accounts.authenticate(
            ctx.redis, ctx.secret_box, name, first, second, _address(request), now,
            expected_name=configured_admin,
        )
        name_matches = secrets.compare_digest(name.encode("utf-8"), configured_admin.encode("utf-8"))
        await audit_admin("admin_login", request, configured_admin if name_matches else "", outcome=outcome)
        if outcome != "ok":
            return _page(request, "console_login.html", None, error=True)
        token = sessions.create(configured_admin, _language(request, None), now, lifetime)
        response = web.HTTPFound("/audit")
        response.set_cookie(COOKIE, token, httponly=True, samesite="Strict", secure=secure_cookie,
                            max_age=lifetime, path="/")
        raise response

    async def logout(request: web.Request) -> web.Response:
        session = require(request)
        await verify_csrf(request, session)
        await audit_admin("admin_logout", request, session["admin"])
        sessions.drop(request.cookies.get(COOKIE))
        response = web.HTTPFound("/login")
        response.del_cookie(COOKIE, path="/")
        raise response

    async def home(request: web.Request) -> web.Response:
        require(request)
        raise web.HTTPFound("/audit")

    async def language(request: web.Request) -> web.Response:
        target = request.query.get("next", "/")
        response = web.HTTPFound(target if _LOCAL_PATH.fullmatch(target) else "/")
        if request.query.get("to") in pages.LANGUAGES:
            response.set_cookie("ap_console_lang", request.query["to"], httponly=True,
                                samesite="Strict", secure=secure_cookie, path="/")
        raise response

    async def audit_view(request: web.Request) -> web.Response:
        session = require(request)
        view = request.query.get("view", "all")
        events = VIEWS.get(view, None) if view in VIEWS else None
        realm = request.query.get("realm", admin_realm)
        if ctx.config.realm(realm) is None:
            realm = admin_realm
        day = request.query.get("day", "")
        if not _DAY.fullmatch(day):
            day = utc_day(ctx.clock.now())
        rows = []
        for _id, entry in await ctx.redis.xrevrange(keys.audit(realm, day), count=AUDIT_LINES):
            row = _row(entry[b"line"].decode("utf-8"))
            if row is not None and (events is None or row["event"] in events):
                rows.append(row)
        return _page(request, "console_audit.html", session, rows=rows, view=view, views=list(VIEWS),
                     realm=realm, realms=[r.name for r in ctx.config.realms], day=day)

    async def log_view(request: web.Request) -> web.Response:
        session = require(request)
        entries = await ctx.redis.xrevrange(keys.operations_log(ctx.node), count=LOG_LINES)
        rows = [row for row in (_row(entry[b"line"].decode("utf-8")) for _id, entry in entries) if row]
        return _page(request, "console_log.html", session, rows=rows)

    async def realms_view(request: web.Request) -> web.Response:
        session = require(request)
        realms = []
        for realm in ctx.config.realms:
            total, locked, used = await ctx.store.realm_state(realm.name)
            realms.append({"name": realm.name, "slots_total": total, "slots_used": used, "locked": locked})
        return _page(request, "console_realms.html", session, realms=realms,
                     saved=request.query.get("saved") == "1", failed=request.query.get("failed") == "1")

    async def realm_change(request: web.Request) -> web.Response:
        session = require(request)
        form = await verify_csrf(request, session)
        name = request.match_info["name"]
        if ctx.config.realm(name) is None:
            raise web.HTTPNotFound()
        total, locked, used = await ctx.store.realm_state(name)
        slots_text = str(form.get("slots_total", total)).strip()
        new_locked = form.get("locked") == "1"
        if not slots_text.isascii() or not slots_text.isdigit() or int(slots_text) > 1_000_000:
            raise web.HTTPFound("/realms?failed=1")
        new_total = int(slots_text)
        if new_total < used:
            raise web.HTTPFound("/realms?failed=1")
        if new_total != total:
            await ctx.store.set_realm_value(name, "slots_total", new_total)
            await audit_admin("write", request, session["admin"], target_realm=name,
                              setting="slots_total", value=str(new_total))
        if new_locked != locked:
            await ctx.store.set_realm_value(name, "locked", int(new_locked))
            await audit_admin("write", request, session["admin"], target_realm=name,
                              setting="locked", value="true" if new_locked else "false")
        raise web.HTTPFound("/realms?saved=1")

    app.router.add_get("/login", login_page)
    app.router.add_post("/login", login)
    app.router.add_post("/logout", logout)
    app.router.add_get("/", home)
    app.router.add_get("/lang", language)
    app.router.add_get("/audit", audit_view)
    app.router.add_get("/log", log_view)
    app.router.add_get("/realms", realms_view)
    app.router.add_post("/realms/{name}", realm_change)
    return app
