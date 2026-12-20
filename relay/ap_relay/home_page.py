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

#: Knihovna ithaca-lib (jadro otevreneho protokolu ap).
LIBRARY_URL = "https://github.com/alchy/ithaca-lib"

#: Bez vnejsich zdroju a bez skriptu; styly jsou v <style> stranky.
CONTENT_SECURITY_POLICY = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
                           "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

_CONTENT_TYPES = {
    ".zip": "application/zip",
    ".gz": "application/gzip",
    ".apk": "application/vnd.android.package-archive",
}

_SYSTEM_LABELS = {
    "windows-x86_64": "Windows x86_64",
    "linux-x86_64": "Linux x86_64",
    "linux-aarch64": "Linux aarch64",
    "android-arm64": "Android (arm64-v8a)",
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
    is_android = entry.system.startswith("android")
    base_label = _SYSTEM_LABELS.get(entry.system, entry.system)
    label = f"{base_label} – {entry.programs[0]}" if is_android and len(entry.programs) == 1 else base_label
    return {
        "file": entry.file,
        "system": entry.system,
        "label": label,
        "windows": entry.system.startswith("windows"),
        "linux": entry.system.startswith("linux"),
        "android": is_android,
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
        "ed25519_sig": entry.ed25519_sig,
        "signed": bool(entry.ed25519_sig),
        "folder": entry.file.removesuffix(".tar.gz").removesuffix(".zip").removesuffix(".apk"),
    }


async def _render_public_page(request: web.Request, template: str, active_page: str, page_path: str) -> web.Response:
    ctx: RelayContext = request.app[RELAY]
    throttled = await _throttled(ctx, request, limits.HOME_PAGE)
    if throttled is not None:
        return throttled
    available: downloads.Downloads = request.app[DOWNLOADS]
    files = [_file_values(entry) for entry in available.files]
    windows = next((item for item in files if item["windows"]), None)
    linux = next((item for item in files if item["linux"]), None)
    desktop_files = [item for item in files if not item["android"]]
    android_files = [item for item in files if item["android"]]
    apchat_desktop = [item for item in desktop_files if "apchat" in item["programs"]]
    apchat_android = [item for item in android_files if "apchat" in item["programs"]]
    apssh_desktop = [item for item in desktop_files if "apssh" in item["programs"]]
    apssh_android = [item for item in android_files if "apssh" in item["programs"]]
    commit = available.library_commit
    ed25519_pubkey = available.ed25519_pubkey or ctx.config.download_signing_public_key
    language = _language(request)
    text = pages.render(
        template, language,
        host=str(ctx.config["public_host"]), files=files,
        desktop_files=desktop_files, android_files=android_files,
        apchat_desktop=apchat_desktop, apchat_android=apchat_android,
        apssh_desktop=apssh_desktop, apssh_android=apssh_android,
        windows=windows, linux=linux,
        library_commit=commit, library_commit_short=commit[:7],
        apps_commit=available.apps_commit, apps_commit_short=available.apps_commit[:7],
        ed25519_pubkey=ed25519_pubkey,
        ed25519_pubkey_groups=_sha_groups(ed25519_pubkey) if ed25519_pubkey else "",
        relay_version=ctx.config.relay_version,
        library_url=LIBRARY_URL,
        active_page=active_page, page_path=page_path,
    )
    response = web.Response(text=text, content_type="text/html")
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    response.headers["Cache-Control"] = "no-cache"
    _security_headers(response)
    return response


async def home(request: web.Request) -> web.Response:
    return await _render_public_page(request, "home.html", "home", "/")


async def apchat_page(request: web.Request) -> web.Response:
    return await _render_public_page(request, "apchat.html", "apchat", "/apchat")


async def apssh_page(request: web.Request) -> web.Response:
    return await _render_public_page(request, "apssh.html", "apssh", "/apssh")


async def download(request: web.Request) -> web.StreamResponse:
    ctx: RelayContext = request.app[RELAY]
    throttled = await _throttled(ctx, request, limits.DOWNLOAD)
    if throttled is not None:
        return throttled
    requested = request.match_info["name"]
    available: downloads.Downloads = request.app[DOWNLOADS]
    entry = available.get(requested)
    if entry is None:
        if requested.endswith(".sha256"):
            base_entry = available.get(requested.removesuffix(".sha256"))
            if base_entry is not None:
                response = web.Response(
                    text=f"{base_entry.sha256}  {base_entry.file}\n",
                    content_type="text/plain",
                    charset="utf-8",
                    headers={
                        "Content-Disposition": f'attachment; filename="{base_entry.file}.sha256"',
                        "Cache-Control": "no-cache",
                    },
                )
                _security_headers(response)
                return response
        elif requested.endswith(".sig"):
            base_entry = available.get(requested.removesuffix(".sig"))
            if base_entry is not None and base_entry.ed25519_sig:
                response = web.Response(
                    body=bytes.fromhex(base_entry.ed25519_sig),
                    content_type="application/octet-stream",
                    headers={
                        "Content-Disposition": f'attachment; filename="{base_entry.file}.sig"',
                        "Cache-Control": "no-cache",
                    },
                )
                _security_headers(response)
                return response
        raise web.HTTPNotFound(text='{"error":"not_found"}', content_type="application/json")
    if entry.file.endswith(".gz"):
        suffix = ".gz"
    elif entry.file.endswith(".apk"):
        suffix = ".apk"
    else:
        suffix = ".zip"
    response = web.FileResponse(entry.path, headers={
        "Content-Type": _CONTENT_TYPES[suffix],
        "Content-Disposition": f'attachment; filename="{entry.file}"',
        "Cache-Control": "no-cache",
    })
    _security_headers(response)
    return response
