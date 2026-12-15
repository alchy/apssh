"""Uvodni stranka relay `/` (stazeni programu a zakladni navod) a `GET /download/<soubor>`.

@component relay
@purpose Stranka se stazenim baliku programu apssh a apchat podle systemu (jeden balik na system), SHA-256, navodem pro oba programy pro tento relay a poctivym upozornenim; stahovani jen souboru z manifestu.
@depends -

Jmeno relay v prikazech je `public_host` z konfigurace, ne hlavicka Host (tu nginx neposila a
klient by ji mohl podvrhnout). Stahuje se jen soubor, ktery je v manifestu (`downloads.py`) -
jmeno z cesty se jen porovna se seznamem, na disk se z nej cesta nesklada. Katalog logu nema
udalost pro zobrazeni stranky ani stazeni (a vycet throttle_limit nezna `home` / `download`),
proto tyto cesty neloguji; odmitnuti bez hlavicky proxy loguje strazce jako vsude.
"""
from __future__ import annotations

from aiohttp import web

from . import downloads, limits, pages
from .addresses import limit_subject
from .context import CLIENT_ADDRESS, RELAY, RelayContext

DOWNLOADS = web.AppKey("downloads", downloads.Downloads)

#: Repozitar aplikaci (apssh/, apchat/, relay/) a knihovna ithaca-lib (jadro protokolu ap).
SOURCE_URL = "https://github.com/alchy/apssh"
LIBRARY_URL = "https://github.com/alchy/ithaca-lib"

#: Bez vnejsich zdroju a bez skriptu; styly jsou v <style> stranky.
CONTENT_SECURITY_POLICY = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
                           "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

_CONTENT_TYPES = {".zip": "application/zip", ".gz": "application/gzip"}

_SYSTEM_LABELS = {
    "windows-x86_64": "Windows x86_64",
    "linux-x86_64": "Linux x86_64",
    "linux-aarch64": "Linux aarch64",
}


def _security_headers(response: web.StreamResponse) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"


def _language(request: web.Request) -> str:
    """Vychozi je anglictina (stejne jako program a jeho okno); cestina jen volbou v odkazu."""
    return "cs" if request.query.get("lang") == "cs" else "en"


async def _throttled(ctx: RelayContext, request: web.Request, limit: limits.Limit) -> web.Response | None:
    retry_after = await limits.hit(ctx.redis, limit, limit_subject(request[CLIENT_ADDRESS]), ctx.clock.now())
    if retry_after is None:
        return None
    response = web.Response(text=pages.translate(_language(request), "home.throttled"), status=429,
                            headers={"Retry-After": str(retry_after)})
    _security_headers(response)
    return response


def _size_text(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MiB"
    return f"{max(1, round(size / 1024))} KiB"


def _sha_groups(sha256: str) -> str:
    return " ".join(sha256[index:index + 8] for index in range(0, len(sha256), 8))


def _file_values(entry: downloads.DownloadFile) -> dict:
    return {
        "file": entry.file,
        "system": entry.system,
        "label": _SYSTEM_LABELS.get(entry.system, entry.system),
        "windows": entry.system.startswith("windows"),
        "size": _size_text(entry.size),
        "size_bytes": entry.size,
        "sha256": entry.sha256,
        "sha256_groups": _sha_groups(entry.sha256),
        "version": entry.version,
        "built_at": entry.built_at,
        "glibc": entry.glibc,
        "commit": entry.library_commit,
        "commit_short": entry.library_commit[:7],
        "programs": list(entry.programs),
        "apchat": "apchat" in entry.programs,
        "apps_commit": entry.apps_commit,
        "apps_commit_short": entry.apps_commit[:7],
        "apchat_version": entry.apchat_version,
        "folder": entry.file.removesuffix(".tar.gz").removesuffix(".zip"),
    }


async def home(request: web.Request) -> web.Response:
    ctx: RelayContext = request.app[RELAY]
    throttled = await _throttled(ctx, request, limits.HOME_PAGE)
    if throttled is not None:
        return throttled
    available: downloads.Downloads = request.app[DOWNLOADS]
    files = [_file_values(entry) for entry in available.files]
    windows = next((item for item in files if item["windows"]), None)
    linux = next((item for item in files if not item["windows"]), None)
    commit = available.library_commit
    apps = available.apps_commit or "main"
    language = _language(request)
    text = pages.render(
        "home.html", language,
        host=str(ctx.config["public_host"]), files=files, windows=windows, linux=linux,
        library_commit=commit, library_commit_short=commit[:7],
        apps_commit=available.apps_commit, apps_commit_short=available.apps_commit[:7],
        relay_version=ctx.config.relay_version,
        source_url=SOURCE_URL, library_url=LIBRARY_URL,
        program_url=f"{SOURCE_URL}/tree/{apps}/apssh",
        program_doc_url=f"{SOURCE_URL}/blob/{apps}/apssh/docs/program.md",
        apchat_url=f"{SOURCE_URL}/tree/{apps}/apchat",
        design_url=f"{SOURCE_URL}/blob/main/docs/spec/design.md",
    )
    response = web.Response(text=text, content_type="text/html")
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    response.headers["Cache-Control"] = "no-cache"
    _security_headers(response)
    return response


async def download(request: web.Request) -> web.StreamResponse:
    ctx: RelayContext = request.app[RELAY]
    throttled = await _throttled(ctx, request, limits.DOWNLOAD)
    if throttled is not None:
        return throttled
    entry = request.app[DOWNLOADS].get(request.match_info["name"])
    if entry is None:
        raise web.HTTPNotFound(text='{"error":"not_found"}', content_type="application/json")
    suffix = ".gz" if entry.file.endswith(".gz") else ".zip"
    response = web.FileResponse(entry.path, headers={
        "Content-Type": _CONTENT_TYPES[suffix],
        "Content-Disposition": f'attachment; filename="{entry.file}"',
        "Cache-Control": "no-cache",
    })
    _security_headers(response)
    return response
