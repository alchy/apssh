"""Slozeni relay: kontext, aplikace aiohttp (API + WebSocket, konzole) a beh uzlu.

@component relay
@purpose Postavi kontext a obe aplikace, zalozi realmy, spusti sweeper a nasloucha na dvou portech.
@depends -
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import signal
import sys
from pathlib import Path

import redis.asyncio as redis_asyncio
from aiohttp import web

from . import control, downloads, expiry, home_page, leg, public_api, registration_page, stun
from .admin_console import create_console_app
from .clock import Clock
from .config import ConfigError, RelayConfig
from .context import RELAY, RelayContext, Timing
from .core import Core, load_core
from .events import EventLog
from .mailer import Mailer, SmtpMailer
from .push import PushService
from .secret_box import SecretBox
from .store import Store


def build_context(config: RelayConfig, core: Core, redis, mailer: Mailer, *, clock=None,
                  timing: Timing | None = None, stdout=None, stderr=None, push=None,
                  leg_broker: leg.LegBroker | None = None) -> RelayContext:
    clock = clock or Clock()
    store = Store(redis)
    events = EventLog(core, clock, redis, node=config.node,
                      retention_days=int(config["audit.retention_days"]),
                      stream_lines=int(config["log.stream_lines"]), level=str(config["log.level"]),
                      stdout=stdout, stderr=stderr)
    if push is None:
        push = PushService(store, clock, None, enabled=False)
    return RelayContext(config=config, core=core, store=store, events=events, mailer=mailer,
                        clock=clock, secret_box=SecretBox(config.secrets.totp_key),
                        timing=timing or Timing(), push=push,
                        leg_broker=leg_broker or leg.LegBroker())


def create_relay_app(ctx: RelayContext) -> web.Application:
    """Verejna strana uzlu (za nginx): API, ridici spojeni, datova noha, registracni stranka,
    uvodni stranka se stazenim programu."""
    app = web.Application(middlewares=[public_api.proxy_guard], client_max_size=64 * 1024)
    app[RELAY] = ctx
    app[home_page.DOWNLOADS] = downloads.load(
        Path(str(ctx.config["download.directory"])),
        trusted_public_key=ctx.config.download_signing_public_key,
    )
    app.router.add_get("/", home_page.home)
    app.router.add_get("/apchat", home_page.apchat_page)
    app.router.add_get("/apssh", home_page.apssh_page)
    app.router.add_get("/download/{name}", home_page.download)
    if ctx.leg_broker is None:
        ctx.leg_broker = leg.LegBroker()
    app[leg.LEG_BROKER] = ctx.leg_broker
    app.router.add_get("/healthz", public_api.healthz)
    app.router.add_get("/ap/v1/compat", public_api.compat)
    app.router.add_get("/ap/v1/realms", public_api.realms)
    app.router.add_get("/ap/v1/control", control.control_handler)
    app.router.add_get("/ap/v1/leg/{node}", leg.leg_handler)
    app.router.add_get("/reg/{token}", registration_page.registration_get)
    app.router.add_post("/reg/{token}", registration_page.registration_post)
    return app


async def prepare(ctx: RelayContext) -> None:
    """Start uzlu: realmy z konfigurace (hodnoty ze spravy zustanou) a `relay_started`."""
    await ctx.store.init_realms(ctx.config.realms)
    await ctx.events.relay("relay_started", relay_version=ctx.config.relay_version)


def redis_client(config: RelayConfig):
    """Klient Redisu: unixovy soket (vychozi) nebo URL; ACL uzivatel a heslo z prostredi."""
    options = {"username": str(config["redis.username"]) or None,
               "password": config.secrets.redis_password or None}
    if config["redis.url"]:
        return redis_asyncio.Redis.from_url(str(config["redis.url"]), **options)
    return redis_asyncio.Redis(unix_socket_path=str(config["redis.socket"]), **options)


def _host_port(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    return host, int(port)


async def _sweeper(ctx: RelayContext) -> None:
    while True:
        await asyncio.sleep(ctx.timing.sweep_interval_seconds)
        with contextlib.suppress(Exception):
            await expiry.sweep(ctx)


def format_dns_txt_banner(public_host: str, service_public_key: bytes) -> str:
    """Sestavi prehledny vypis verejneho X25519 klice sluzby, otisku a doporuceneho DNS TXT zaznamu."""
    host = public_host.strip().rstrip(".").lower().split(":", 1)[0]
    parts = [p for p in host.split(".") if p]
    full_record = f"_ap.{host}"
    if len(parts) >= 3:
        zone = ".".join(parts[-2:])
        relative_host = f"_ap.{'.'.join(parts[:-2])}"
    elif len(parts) == 2:
        zone = host
        relative_host = "_ap"
    else:
        zone = host
        relative_host = full_record
    key_hex = service_public_key.hex()
    fp_hex = hashlib.sha256(b"ap-service/1\x00" + service_public_key).hexdigest()
    txt_val = f"v=ap1; key={key_hex}; fp={fp_hex}"
    return (
        f"[ap-relay] Zero-TOFU X25519 service_key ({host}): {key_hex}\n"
        f"[ap-relay] Otisk ap_fingerprint('service'): {fp_hex}\n"
        f"[ap-relay] Do DNS zony {zone} pridejte / overte zaznam:\n"
        f"  • Nazev (Host): {relative_host} (plne jmeno {full_record})\n"
        f"  • Typ:          TXT\n"
        f"  • TTL:          3600\n"
        f'  • Hodnota:      "{txt_val}"'
    )


async def serve(config: RelayConfig) -> None:
    """Beh uzlu az do SIGTERM / SIGINT."""
    if config.push_enabled:
        raise ConfigError(
            "push.enabled: produkcni mobilni push brana je odlozena do v1.1 "
            "(MemoryPushGateway je povolena pouze v testech)"
        )
    core = load_core(config.secrets.service_key, config.node)
    print(format_dns_txt_banner(str(config["public_host"]), core.service_public_key), file=sys.stderr, flush=True)
    mailer = SmtpMailer(str(config["smtp.host"]), int(config["smtp.port"]),
                        starttls=bool(config["smtp.starttls"]), username=str(config["smtp.username"]),
                        password=config.secrets.smtp_password, sender=str(config["smtp.sender"]),
                        timeout_seconds=int(config["smtp.timeout_seconds"]))
    ctx = build_context(config, core, redis_client(config), mailer)
    await prepare(ctx)

    runners = []
    for application, listen in ((create_relay_app(ctx), config["listen"]),
                                (create_console_app(ctx), config["console.listen"])):
        runner = web.AppRunner(application, access_log=None)
        await runner.setup()
        host, port = _host_port(str(listen))
        await web.TCPSite(runner, host, port).start()
        runners.append(runner)

    stun_transport = None
    if config["stun.listen"]:
        stun_transport = await stun.start(*_host_port(str(config["stun.listen"])))

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sign in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sign, stop.set)
    sweeper = asyncio.create_task(_sweeper(ctx))
    try:
        await stop.wait()
    finally:
        sweeper.cancel()
        if stun_transport is not None:
            stun_transport.close()
        sessions = list(ctx.hub.connections)
        for session in sessions:
            session.post_close("shutdown")
        for session in sessions:
            await session.settle()
        for runner in runners:
            await runner.cleanup()
        await ctx.redis.aclose()
