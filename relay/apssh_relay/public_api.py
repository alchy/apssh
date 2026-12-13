"""Verejne API relay (JSON, bez prihlaseni) a strazce hlavicky proxy.

@component relay
@purpose `GET /apssh/v1/compat`, `GET /apssh/v1/realms`, `GET /healthz`; adresa klienta jen s platnou X-Apssh-Proxy.
@depends -
"""
from __future__ import annotations

import base64
import re

from aiohttp import web

from . import limits
from .addresses import ADDRESS_HEADER, PROXY_HEADER, limit_subject, normalize_address, proxy_header_valid
from .context import CLIENT_ADDRESS, RELAY, RelayContext

_VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}")
#: Cesty bez hlavicky proxy: zdravotni kontrola kontejneru jde primo, ne pres nginx.
UNGUARDED_PATHS = ("/healthz",)


@web.middleware
async def proxy_guard(request: web.Request, handler):
    """Bez platne tajne hlavicky nginx relay pozadavek odmitne (cast S, PXY)."""
    if request.path in UNGUARDED_PATHS:
        return await handler(request)
    ctx: RelayContext = request.app[RELAY]
    address = normalize_address(request.headers.get(ADDRESS_HEADER))
    if not proxy_header_valid(request.headers.get(PROXY_HEADER), ctx.config.secrets.proxy_secret) \
            or address is None:
        await ctx.events.relay("proxy_header_rejected")
        raise web.HTTPForbidden(text='{"error":"forbidden"}', content_type="application/json")
    request[CLIENT_ADDRESS] = address
    return await handler(request)


def _version_tuple(text: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in text.split("."))
    return major, minor, patch


async def _throttled(ctx: RelayContext, request: web.Request, limit: limits.Limit) -> web.Response | None:
    retry_after = await limits.hit(ctx.redis, limit, limit_subject(request[CLIENT_ADDRESS]),
                                   ctx.clock.now())
    if retry_after is None:
        return None
    await ctx.events.relay("request_throttled", client_address=request[CLIENT_ADDRESS], limit=limit.name)
    return web.json_response({"error": "throttled"}, status=429,
                             headers={"Retry-After": str(retry_after)})


async def compat(request: web.Request) -> web.Response:
    ctx: RelayContext = request.app[RELAY]
    throttled = await _throttled(ctx, request, limits.COMPAT)
    if throttled is not None:
        return throttled
    client_version = request.query.get("client_version", "")
    if not _VERSION.fullmatch(client_version):
        raise web.HTTPBadRequest(text='{"error":"invalid"}', content_type="application/json")
    compatible = _version_tuple(client_version) >= _version_tuple(ctx.config.minimum_client_version)
    await ctx.events.relay("compat_requested", client_address=request[CLIENT_ADDRESS],
                           client_version=client_version, compatible=compatible)
    return web.json_response({
        "compatible": compatible,
        "relay_version": ctx.config.relay_version,
        "minimum_client_version": ctx.config.minimum_client_version,
        "service_key": base64.b64encode(ctx.core.service_public_key).decode("ascii"),
    })


async def realms(request: web.Request) -> web.Response:
    ctx: RelayContext = request.app[RELAY]
    throttled = await _throttled(ctx, request, limits.REALMS)
    if throttled is not None:
        return throttled
    await ctx.events.relay("realms_requested", client_address=request[CLIENT_ADDRESS])
    entries = []
    for realm in ctx.config.realms:
        total, locked, used = await ctx.store.realm_state(realm.name)
        entries.append({"name": realm.name, "slots_total": total,
                        "slots_free": max(0, total - used), "locked": locked})
    return web.json_response(entries)


async def healthz(request: web.Request) -> web.Response:
    """Zdravi uzlu pro HEALTHCHECK kontejneru: odpovida a Redis odpovida."""
    ctx: RelayContext = request.app[RELAY]
    try:
        await ctx.redis.ping()
    except Exception:  # noqa: BLE001 - jakakoli chyba Redisu = nezdravy
        return web.json_response({"status": "unavailable"}, status=503)
    return web.json_response({"status": "ok"})
