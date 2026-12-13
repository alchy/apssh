"""HTTP rozhrani sluzby: stranka, JSON API, proud udalosti a bezpecnost.

Bezpecnost (rozhrani ovlada zarizeni, proto kazda vrstva zvlast):
  * naslouchani vychozi jen na 127.0.0.1 (jinou adresu povoli jen --allow-remote, viz __main__);
  * kazdy pozadavek /api/ nese token sezeni v hlavicce Authorization: Bearer (token je jen v pameti;
    do stranky ho prinese fragment odkazu #token=..., ktery prohlizec serveru nikdy neposle);
  * hlavicka Host musi byt jedna z povolenych (127.0.0.1:port, localhost:port, [::1]:port a co
    pridal --allowed-host) - ochrana proti DNS rebinding;
  * Origin, kdyz je, musi byt stejny puvod; Sec-Fetch-Site jiny nez same-origin / none = odmitnuto
    (CSRF); zadne CORS hlavicky, OPTIONS neni;
  * akce jen POST s application/json; telo nejvys 64 KiB;
  * CSP bez inline skriptu a stylu, bez vnejsich zdroju; stranka nesmi do ramu.
Stranka (index.html, app.css, app.js) je staticka a bez dat; vse s daty je za tokenem.
Pozadavky se nelogují (zadny access log): tela nesou kody z autentikatoru a heslo uctu cile
(akce exec - heslo se z tela vyjme, jde jen parametrem do knihovny a v odpovedi ani stavu neni).
"""
from __future__ import annotations

import asyncio
import hmac
import json
from pathlib import Path

from aiohttp import web

from .service import COMMAND_MAX, PASSWORD_MAX, Service, ServiceError, hex_bytes

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
                "/app.js": ("app.js", "text/javascript")}
MAX_BODY = 64 * 1024
MAX_STREAMS = 8
KEEPALIVE_S = 15
REFRESH_S = 10

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

SERVICE_KEY = web.AppKey("service", Service)
GUARD_KEY = web.AppKey("guard", object)
HUB_KEY = web.AppKey("hub", object)


class Guard:
    """Token sezeni a povolene hodnoty Host / Origin."""

    def __init__(self, token: str, extra_hosts=()):
        self.token = token.encode("ascii")
        self.extra_hosts = [host.lower() for host in extra_hosts]
        self.hosts = set(self.extra_hosts)

    def bind_port(self, port: int) -> None:
        self.hosts |= {"127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port}

    def host_ok(self, host: str) -> bool:
        return host.lower() in self.hosts

    def origin_ok(self, origin: str) -> bool:
        return any(origin.lower() == "http://" + host for host in self.hosts)

    def token_ok(self, header: str) -> bool:
        if not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip().encode("utf-8", "replace"), self.token)


def _refuse(status: int, text: str) -> web.Response:
    return web.json_response({"error": text}, status=status)


@web.middleware
async def guard_middleware(request: web.Request, handler):
    guard: Guard = request.app[GUARD_KEY]
    if not guard.host_ok(request.headers.get("Host", "")):
        return _refuse(421, "Nepovolený Host.")
    origin = request.headers.get("Origin")
    if origin is not None and not guard.origin_ok(origin):
        return _refuse(403, "Cizí Origin.")
    if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
        return _refuse(403, "Požadavek z cizího webu.")
    if request.path.startswith("/api/"):
        if not guard.token_ok(request.headers.get("Authorization", "")):
            return _refuse(401, "Chybí nebo nesouhlasí token sezení.")
        if request.method == "POST" and request.content_type != "application/json":
            return _refuse(415, "Akce chce application/json.")
    return await handler(request)


async def _security_headers(request: web.Request, response: web.StreamResponse) -> None:
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    for name in [name for name in response.headers if name.lower().startswith("access-control-")]:
        del response.headers[name]


class Hub:
    """Rozesila snimek stavu otevrenym proudum (po zmene, nejvys 10x za sekundu)."""

    def __init__(self, service: Service):
        self.service = service
        self.streams = set()
        self.dirty = asyncio.Event()
        self.loop = asyncio.get_running_loop()
        self.task = self.loop.create_task(self._run())

    def notify_threadsafe(self) -> None:
        try:
            self.loop.call_soon_threadsafe(self.dirty.set)
        except RuntimeError:               # smycka uz skoncila
            pass

    async def snapshot_bytes(self) -> bytes:
        state = await asyncio.to_thread(self.service.snapshot)
        return json.dumps(state, ensure_ascii=False).encode("utf-8")

    async def _run(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self.dirty.wait(), REFRESH_S)
            except TimeoutError:
                pass                        # obcasne obnoveni (stav od relay, odpocet)
            await asyncio.sleep(0.1)
            self.dirty.clear()
            if not self.streams:
                continue
            try:
                data = await self.snapshot_bytes()
            except Exception:               # fasada uz je zavrena (konec)
                continue
            for queue in list(self.streams):
                if queue.full():
                    queue.get_nowait()
                queue.put_nowait(data)


# --- obsluha ---

async def static_file(request: web.Request) -> web.Response:
    name, content_type = STATIC_FILES[request.path]
    body = await asyncio.to_thread((STATIC_DIR / name).read_bytes)
    return web.Response(body=body, content_type=content_type, charset="utf-8")


async def state(request: web.Request) -> web.Response:
    data = await request.app[HUB_KEY].snapshot_bytes()
    return web.Response(body=data, content_type="application/json", charset="utf-8")


async def events(request: web.Request) -> web.StreamResponse:
    hub: Hub = request.app[HUB_KEY]
    if len(hub.streams) >= MAX_STREAMS:
        return _refuse(503, "Příliš mnoho otevřených oken.")
    response = web.StreamResponse(headers={"Content-Type": "text/event-stream; charset=utf-8"})
    await response.prepare(request)
    queue = asyncio.Queue(maxsize=4)
    hub.streams.add(queue)
    try:
        await response.write(b"data: " + await hub.snapshot_bytes() + b"\n\n")
        while True:
            try:
                data = await asyncio.wait_for(queue.get(), KEEPALIVE_S)
            except TimeoutError:
                await response.write(b": keepalive\n\n")
                continue
            await response.write(b"data: " + data + b"\n\n")
    except (ConnectionResetError, ConnectionError):
        pass
    finally:
        hub.streams.discard(queue)
    return response


def _text(body: dict, key: str, limit: int = 254) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ServiceError("Chybí nebo je neplatné pole %s." % key, 400)
    return value.strip()


def _code(body: dict) -> str:
    """Kod z autentikatoru: jen cislice (mezery se zahodi). Nikam se neuklada."""
    value = body.get("code")
    code = value.replace(" ", "") if isinstance(value, str) else ""
    if not code.isdigit() or not 4 <= len(code) <= 10:
        raise ServiceError("Kód z autentikátoru jsou číslice (obvykle 6).", 400)
    return code


def _command(body: dict) -> str:
    value = body.get("command")
    if not isinstance(value, str) or not value.strip() or len(value) > COMMAND_MAX or "\0" in value:
        raise ServiceError("Příkaz je povinný text do %d znaků." % COMMAND_MAX, 400)
    return value


def _take_password(body: dict):
    """Heslo uctu cile vyjme z tela pozadavku (v tele dal nezustane). Prazdne = bez hesla."""
    value = body.pop("password", None)
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > PASSWORD_MAX or "\0" in value:
        raise ServiceError("Heslo musí být text do %d znaků." % PASSWORD_MAX, 400)
    return value


def _exec(service: Service, body: dict) -> dict:
    password = _take_password(body)
    try:
        return service.exec_command(hex_bytes(body.get("device_id"), 32, "device_id"), _command(body), password)
    finally:
        password = None


# Akce, ktere vraceji vlastni vysledek (ne snimek stavu).
RESULT_ACTIONS = {
    "exec": _exec,
}

ACTIONS = {
    "connect": lambda service, body: service.connect(),
    "disconnect": lambda service, body: service.disconnect(),
    "settings": lambda service, body: service.apply_settings(body.get("values") if isinstance(body.get("values"), dict) else {}),
    "register": lambda service, body: service.register(_text(body, "email")),
    "register/code": lambda service, body: service.complete_registration(_code(body)),
    "register/cancel": lambda service, body: service.cancel_registration(),
    "device-add": lambda service, body: service.request_device_add(_text(body, "email")),
    "device-add/code": lambda service, body: service.confirm_device_add(_code(body)),
    "device-add/confirm-pairing": lambda service, body: service.confirm_pairing_code(),
    "device-add/discard": lambda service, body: service.discard_device_add(),
    "outcome/dismiss": lambda service, body: service.dismiss_outcome(),
    "requests/approve": lambda service, body: service.approve(hex_bytes(body.get("pairing_id"), 16, "pairing_id")),
    "requests/reject": lambda service, body: service.reject(hex_bytes(body.get("pairing_id"), 16, "pairing_id")),
    "devices/rename": lambda service, body: service.rename(hex_bytes(body.get("device_id"), 32, "device_id"),
                                                           _text(body, "name", 64)),
    "devices/revoke": lambda service, body: service.revoke(hex_bytes(body.get("device_id"), 32, "device_id")),
    "devices/test": lambda service, body: service.start_test(hex_bytes(body.get("device_id"), 32, "device_id"),
                                                             body.get("size", 1 << 20)),
    "incoming/accept": lambda service, body: service.accept_incoming(hex_bytes(body.get("session_id"), 16, "session_id")),
    "incoming/reject": lambda service, body: service.reject_incoming(hex_bytes(body.get("session_id"), 16, "session_id")),
    "sessions/close": lambda service, body: service.close_session(hex_bytes(body.get("session_id"), 16, "session_id")),
    "devices/end-access": lambda service, body: service.end_access(hex_bytes(body.get("device_id"), 32, "device_id")),
    "access/allow": lambda service, body: service.set_allow_exec(body.get("allow")),
    "access/revoke": lambda service, body: service.revoke_access(hex_bytes(body.get("device_id"), 32, "device_id")),
    "account/reset": lambda service, body: service.reset_account(),
    "service-key/forget": lambda service, body: service.forget_service_key(),
}


async def action(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    function = ACTIONS.get(name) or RESULT_ACTIONS.get(name)
    if function is None:
        return _refuse(404, "Neznámá akce.")
    try:
        body = await request.json()
    except (ValueError, UnicodeDecodeError):
        return _refuse(400, "Tělo není JSON.")
    if not isinstance(body, dict):
        return _refuse(400, "Tělo musí být objekt JSON.")
    service = request.app[SERVICE_KEY]
    try:
        result = await asyncio.to_thread(function, service, body)
    except ServiceError as error:
        return _refuse(error.status, error.message)
    finally:
        body = None                         # telo muze nest heslo - nedrzet ho dele nez volani
    if name in RESULT_ACTIONS:
        return web.json_response(result)
    data = await request.app[HUB_KEY].snapshot_bytes()
    return web.Response(body=data, content_type="application/json", charset="utf-8")


def create_app(service: Service, guard: Guard) -> web.Application:
    app = web.Application(middlewares=[guard_middleware], client_max_size=MAX_BODY)
    app[SERVICE_KEY] = service
    app[GUARD_KEY] = guard
    for path in STATIC_FILES:
        app.router.add_get(path, static_file, allow_head=False)
    app.router.add_get("/api/state", state, allow_head=False)
    app.router.add_get("/api/events", events, allow_head=False)
    app.router.add_post("/api/{name:[a-z/-]+}", action)
    app.on_response_prepare.append(_security_headers)

    async def start_hub(app: web.Application) -> None:
        hub = Hub(service)
        app[HUB_KEY] = hub
        service.on_change = hub.notify_threadsafe

    async def stop_hub(app: web.Application) -> None:
        service.on_change = lambda: None
        app[HUB_KEY].task.cancel()

    app.on_startup.append(start_hub)
    app.on_cleanup.append(stop_hub)
    return app


async def serve(service: Service, guard: Guard, host: str, port: int, on_ready) -> None:
    """Spusti server a ceka do zruseni; on_ready(port) se zavola po navazani socketu."""
    app = create_app(service, guard)
    runner = web.AppRunner(app, access_log=None, handle_signals=False, shutdown_timeout=2)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    bound = runner.addresses[0][1]
    guard.bind_port(bound)
    on_ready(bound)
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
