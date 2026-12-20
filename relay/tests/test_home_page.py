"""Testy uvodni stranky `/`, stazeni programu a slozky stazeni (manifest, sestaveni pri stavbe obrazu).

@component relay_tests
@purpose Stranka s navodem a soubory (jeden balik apssh + apchat na system), manifest a jeho kontrola, stazeni, neznamy soubor a `..`, limit, bez souboru, odmitnuti sestaveni pro Windows z jineho commitu knihovny nebo aplikaci, licence z obou repozitaru, README bez nevyplnenych mist a s odkazy do repozitare aplikaci.
@depends relay
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

import fakeredis
import pytest
from aiohttp.test_utils import TestClient, TestServer
from yarl import URL
from conftest import CORE, START, TOTP_KEY, CapturingMailer, FakeClock
from fake_device import PROXY_SECRET, proxy_headers

from ap_relay import downloads, limits
from ap_relay.app import build_context, create_relay_app, prepare
from ap_relay.config import Secrets, build_config
from ap_relay.context import Timing

RELAY_ROOT = Path(__file__).resolve().parents[1]
COMMIT = "f6004a6c8fa175b3c908e98aaab242f14bcd6d41"
APPS_COMMIT = "820b7aa3a81b64ef3b635368e38cdd507e0d365d"
OTHER_COMMIT = "0" * 40
HOST = "relay.example.org"
PROGRAM = b"\x7fELF falesny program apssh"
CHAT_PROGRAM = b"\x7fELF falesny program apchat"
WINDOWS_ZIP = b"PK\x03\x04 falesny zip"


def _licenses(source: Path, origin: str) -> None:
    for where, relative, _ in downloads.LICENSE_FILES:
        if where == origin:
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"licence {origin} {relative}\n".encode())


def _library_source(directory: Path) -> Path:
    """Falesne zdroje knihovny: hlavicka verze a licence Mbed TLS, nlohmann/json, KCP."""
    source = directory / "ithaca-lib"
    header = source / "include" / "ithaca" / "core" / "version.h"
    header.parent.mkdir(parents=True)
    header.write_text("#define ITHACA_LIB_VERSION_MAJOR 0\n#define ITHACA_LIB_VERSION_MINOR 1\n"
                      "#define ITHACA_LIB_VERSION_PATCH 0\n", encoding="utf-8")
    _licenses(source, "library")
    return source


def _apps(directory: Path) -> downloads.Apps:
    """Falesny repozitar aplikaci (apchat/CMakeLists.txt s verzi, licence libssh v apssh/3rd-party)
    a falesne prelozene programy apssh a apchat."""
    source = directory / "apps"
    (source / "apchat").mkdir(parents=True)
    (source / "apchat" / "CMakeLists.txt").write_text("project(apchat VERSION 0.2.0 LANGUAGES C CXX)\n",
                                                      encoding="utf-8")
    _licenses(source, "apps")
    program = directory / "apssh"
    program.write_bytes(PROGRAM)
    chat = directory / "apchat"
    chat.write_bytes(CHAT_PROGRAM)
    return downloads.Apps(source, APPS_COMMIT, program, chat)


def _windows_dist(directory: Path, commit: str = COMMIT, data: bytes = WINDOWS_ZIP,
                  apps_commit: str = APPS_COMMIT) -> Path:
    dist = directory / "dist"
    dist.mkdir()
    name = f"apssh-0.1.0-{commit[:7]}-windows-x86_64.zip"
    (dist / name).write_bytes(data)
    (dist / downloads.WINDOWS_INFO).write_text(json.dumps({
        "file": name, "system": "windows-x86_64", "library_commit": commit, "version": "0.1.0",
        "programs": ["apssh", "apchat"], "apps_commit": apps_commit, "apchat_version": "0.2.0",
        "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "built_at": "2026-12-13T10:00:00Z",
    }), encoding="utf-8-sig")       # PowerShell pise i s BOM
    return dist


def _package(tmp_path: Path, dist: Path | None, source: Path | None = None,
             apps: downloads.Apps | None = None) -> tuple[Path, dict]:
    out = tmp_path / "download"
    manifest = downloads.package(out, RELAY_ROOT / "deploy" / "client-readme.txt",
                                 source or _library_source(tmp_path), COMMIT, "2.34", dist, apps or _apps(tmp_path),
                                 arch="x86_64", now=START)
    return out, manifest


async def _client(directory: Path) -> tuple[TestClient, object]:
    secrets_ = Secrets(service_key=bytes(32), proxy_secret=PROXY_SECRET, totp_key=TOTP_KEY)
    config = build_config({"public_host": HOST, "download.directory": str(directory)}, secrets_)
    ctx = build_context(config, CORE, fakeredis.FakeAsyncRedis(), CapturingMailer(), clock=FakeClock(START),
                        timing=Timing(timers=False), stdout=io.StringIO(), stderr=io.StringIO())
    await prepare(ctx)
    records: list = []
    ctx.events.subscribers.append(records.append)
    client = TestClient(TestServer(create_relay_app(ctx)))
    await client.start_server()
    return client, records


@pytest.fixture
async def site(tmp_path):
    out, manifest = _package(tmp_path, _windows_dist(tmp_path))
    client, records = await _client(out)
    try:
        yield client, manifest, records
    finally:
        await client.close()


# == slozka stazeni ==========================================================================

def test_package_builds_linux_archive_and_takes_windows(tmp_path):
    out, manifest = _package(tmp_path, _windows_dist(tmp_path))
    assert manifest["library_commit"] == COMMIT and manifest["version"] == "0.1.0"
    assert manifest["built_at"] == "2026-12-13T00:00:00Z"
    assert (manifest["apps_commit"], manifest["apchat_version"]) == (APPS_COMMIT, "0.2.0")
    windows, linux = manifest["files"]           # jeden balik na system
    assert windows["file"] == "apssh-0.1.0-f6004a6-windows-x86_64.zip"
    assert (windows["programs"], windows["apps_commit"]) == (["apssh", "apchat"], APPS_COMMIT)
    assert (out / windows["file"]).read_bytes() == WINDOWS_ZIP
    assert linux == {"file": "apssh-0.1.0-f6004a6-linux-x86_64.tar.gz", "system": "linux-x86_64",
                     "size": (out / linux["file"]).stat().st_size,
                     "sha256": hashlib.sha256((out / linux["file"]).read_bytes()).hexdigest(),
                     "library_commit": COMMIT, "version": "0.1.0", "built_at": "2026-12-13T00:00:00Z",
                     "glibc": "2.34", "programs": ["apssh", "apchat"], "apps_commit": APPS_COMMIT,
                     "apchat_version": "0.2.0"}
    with tarfile.open(out / linux["file"]) as archive:
        members = {member.name: member for member in archive.getmembers()}
        stem = "apssh-0.1.0-f6004a6-linux-x86_64"
        assert sorted(members) == sorted([f"{stem}/README.txt", f"{stem}/apssh", f"{stem}/apchat"]
                                         + [f"{stem}/{target}" for _, _, target in downloads.LICENSE_FILES])
        # libssh z aplikace apssh (repozitar aplikaci), ostatni z knihovny
        assert (archive.extractfile(f"{stem}/licenses/libssh/COPYING").read()
                == b"licence apps apssh/3rd-party/libssh/COPYING\n")
        program = members["apssh-0.1.0-f6004a6-linux-x86_64/apssh"]
        assert program.mode == 0o755 and archive.extractfile(program).read() == PROGRAM
        chat = members[f"{stem}/apchat"]
        assert chat.mode == 0o755 and archive.extractfile(chat).read() == CHAT_PROGRAM
        assert archive.extractfile(f"{stem}/licenses/kcp/LICENSE").read() == b"licence library 3rd-party/kcp/LICENSE\n"
        readme = archive.extractfile("apssh-0.1.0-f6004a6-linux-x86_64/README.txt").read().decode()
    assert COMMIT in readme and "./apssh status" in readme and "{" not in readme
    assert "glibc 2.34" in readme and "libpam.so.0" in readme
    assert "./apssh listen --allow-exec" in readme and "./apssh exec <device-name> -- hostname" in readme and "./apssh gui" in readme
    # program apssh se stavi ze slozky apssh/ repozitare aplikaci nad knihovnou na COMMIT
    assert "libssh (LGPL-2.1" in readme and "cmake -S apssh -B build-apssh" in readme
    assert f"https://github.com/alchy/apssh/tree/{APPS_COMMIT}/apssh" in readme
    assert f"https://github.com/alchy/ithaca-lib/tree/{COMMIT}" in readme
    # apchat: oba jazyky, spusteni, pridani k uctu, druhy pocitac, poznamka; profily obou programu
    assert "apchat 0.2.0" in readme and f"git checkout {APPS_COMMIT}" in readme
    assert f"https://github.com/alchy/apssh/tree/{APPS_COMMIT}/apchat" in readme
    for text in ("apchat - English", "apchat - česky", "Add this device to your account", "Second computer",
                 "Send a note", "Přidání zařízení k účtu", "Druhý počítač", "Poslat poznámku", "Me (notes)",
                 "Já (Poznámky)"):
        assert text in readme, text
    assert "~/.config/.ithaca-config/apchat" in readme and "~/.config/.ithaca-config/apssh" in readme
    assert "$XDG_CONFIG_HOME/.ithaca-config/apchat" in readme and "$XDG_CONFIG_HOME/.ithaca-config/apssh" in readme
    assert json.loads((out / "manifest.json").read_text(encoding="utf-8")) == manifest


def test_package_refuses_windows_build_from_other_commit(tmp_path):
    with pytest.raises(downloads.PackageError, match="jine|commitu"):
        _package(tmp_path, _windows_dist(tmp_path, commit=OTHER_COMMIT))


def test_package_refuses_windows_build_with_other_apps(tmp_path):
    with pytest.raises(downloads.PackageError, match="aplikaci"):
        _package(tmp_path, _windows_dist(tmp_path, apps_commit=OTHER_COMMIT))


def test_readme_template_has_only_known_places():
    template = (RELAY_ROOT / "deploy" / "client-readme.txt").read_text(encoding="utf-8")
    places = set(re.findall(r"\{([a-z_]+)\}", template))
    common = {"version", "system", "commit", "requirements", "apchat_version", "apps_commit"}
    assert places == common | set(downloads.LINUX_README)
    # Skript pro Windows vyplnuje stejne klice.
    script = (RELAY_ROOT / "deploy" / "build-windows-client.ps1").read_text(encoding="utf-8-sig")
    for key in downloads.LINUX_README:
        assert f"'{key}'" in script, key


def test_package_refuses_damaged_windows_build(tmp_path):
    dist = _windows_dist(tmp_path)
    next(dist.glob("*.zip")).write_bytes(b"jiny obsah")
    with pytest.raises(downloads.PackageError, match="SHA-256"):
        _package(tmp_path, dist)


def test_package_refuses_missing_license(tmp_path):
    apps = _apps(tmp_path)
    (apps.source / "apssh" / "3rd-party" / "libssh" / "COPYING").unlink()
    with pytest.raises(downloads.PackageError, match="licence"):
        _package(tmp_path, None, apps=apps)
    source = _library_source(tmp_path / "znovu")
    (source / "3rd-party" / "kcp" / "LICENSE").unlink()
    with pytest.raises(downloads.PackageError, match="licence"):
        _package(tmp_path, None, source, _apps(tmp_path / "znovu"))


def test_package_without_windows(tmp_path):
    empty = tmp_path / "dist"
    empty.mkdir()
    _, manifest = _package(tmp_path, empty)
    assert [entry["system"] for entry in manifest["files"]] == ["linux-x86_64"]


def test_package_with_dynamic_libssh_shared_library(tmp_path):
    """Podpora pribaleni sdilene `libssh.so*` vedle `apssh` (LGPL-2.1 §6b, `$ORIGIN` RUNPATH)."""
    base_apps = _apps(tmp_path)
    shared_so = tmp_path / "libssh.so.4"
    shared_so.write_bytes(b"\x7fELF falesna libssh.so.4")
    apps = downloads.Apps(
        base_apps.source, base_apps.commit, base_apps.apssh_program, base_apps.apchat_program,
        shared_libs=(shared_so,),
    )
    out, manifest = _package(tmp_path, None, apps=apps)
    linux = manifest["files"][0]
    with tarfile.open(out / linux["file"]) as archive:
        members = {member.name: member for member in archive.getmembers()}
        stem = "apssh-0.1.0-f6004a6-linux-x86_64"
        so_member = members[f"{stem}/libssh.so.4"]
        assert so_member.mode == 0o755
        assert archive.extractfile(so_member).read() == b"\x7fELF falesna libssh.so.4"
        readme = archive.extractfile(f"{stem}/README.txt").read().decode("utf-8")
        assert "$ORIGIN RUNPATH" in readme


def test_load_skips_bad_entries(tmp_path):
    out, manifest = _package(tmp_path, _windows_dist(tmp_path))
    assert [entry.file for entry in downloads.load(out).files] == [entry["file"] for entry in manifest["files"]]
    # poskozeny soubor, cesta ven a neexistujici soubor se nenabizeji
    (out / manifest["files"][0]["file"]).write_bytes(b"poskozeno")
    (tmp_path / "tajne.txt").write_text("x", encoding="utf-8")
    data = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    data["files"] += [dict(data["files"][1], file="../tajne.txt"), dict(data["files"][1], file="chybi.tar.gz")]
    (out / "manifest.json").write_text(json.dumps(data), encoding="utf-8")
    assert [entry.file for entry in downloads.load(out).files] == [manifest["files"][1]["file"]]
    assert downloads.load(tmp_path / "neni") == downloads.EMPTY


# == stranka a stazeni ======================================================================

@pytest.mark.parametrize("path,switch", [("/", "/?lang=cs"), ("/?lang=cs", "/")])
async def test_home_page_safety(site, path, switch):
    client, manifest, records = site
    response = await client.get(path, headers=proxy_headers())
    assert response.status == 200
    assert response.headers["Content-Type"].startswith("text/html")
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    text = await response.text()
    assert "<script" not in text and "http://" not in text
    assert "github.com/alchy/apssh" not in text
    assert 'viewBox="0 0 436 574"' in text
    allowed_nav = {"/", "/?lang=cs", "/apchat", "/apchat?lang=cs", "/apssh", "/apssh?lang=cs"}
    for url in re.findall(r'(?:src|href)="([^"]+)"', text):
        assert url == switch or url in allowed_nav or url.startswith(("/download/", "https://github.com/alchy/ithaca-lib")), url
    for entry in manifest["files"]:
        assert f'href="/download/{entry["file"]}"' in text
        assert " ".join(entry["sha256"][i:i + 8] for i in range(0, 64, 8)) in text
    assert records == []            # katalog pro stranku udalost nema


async def test_home_page(site):
    client, _, _ = site
    response = await client.get("/?lang=cs", headers=proxy_headers())
    assert response.status == 200
    text = await response.text()
    assert "Autumn Partials" in text and 'viewBox="0 0 436 574"' in text
    assert 'href="/apchat?lang=cs"' in text and 'href="/apssh?lang=cs"' in text
    assert ".\\apssh.exe gui" in text and "./apssh gui" in text
    assert f".\\apssh.exe --relay {HOST} --name pracovna register &lt;e-mail&gt;" in text
    assert f"./apssh --relay {HOST} --name notebook device-add &lt;e-mail&gt;" in text
    assert "./apssh approve" in text and ".\\apssh.exe listen" in text
    assert "./apssh connect pracovna --size 1048576" in text
    assert ".\\apssh.exe listen --allow-exec" in text and "./apssh exec pracovna -- hostname" in text
    assert "povoluje ostatním zařízením vašeho účtu spouštět" in text
    assert "zakompilovanou knihovnu libssh (LGPL-2.1)" in text and "libpam.so.0" in text
    assert "glibc 2.34" in text
    assert "chrání jen proti poškození při přenosu, ne proti podvrhu" in text
    assert "TODO / co ještě chybí" in text and "ssh-keygen -Y verify" in text
    # na verejne strance jen repozitar protokolu AP (ithaca-lib), zadny odkaz na aplikačni repo
    assert f"https://github.com/alchy/ithaca-lib/tree/{COMMIT}" in text and "examples/apssh" not in text
    assert "https://github.com/alchy/ithaca-lib" in text
    assert "github.com/alchy/apssh" not in text
    # jeden balik na system s obema programy; apchat ma vlastni kratky navod
    assert text.count('class="button" href="/download/') == 2
    assert "<code>apssh.exe</code>, <code>apchat.exe</code>" in text and "<code>apssh</code>, <code>apchat</code>" in text
    assert ".\\apchat.exe" in text and "./apchat" in text and "Já (Poznámky)" in text
    assert "apchat – chat mezi vašimi zařízeními" in text
    assert "Noise (IK / NN) + X25519" in text and "ECDSA P-256" in text


@pytest.mark.parametrize("path,lang,marker", [
    ("/apchat", "en", "Private messages, notes, and calls"),
    ("/apchat?lang=cs", "cs", "Soukromé zprávy, poznámky a hovory"),
    ("/apssh", "en", "Remote access without a public IP"),
    ("/apssh?lang=cs", "cs", "Vzdálený přístup bez veřejné IP"),
])
async def test_product_pages(site, path, lang, marker):
    client, _, records = site
    response = await client.get(path, headers=proxy_headers())
    assert response.status == 200
    assert response.headers["Content-Type"].startswith("text/html")
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    text = await response.text()
    assert f'lang="{lang}"' in text
    assert marker in text
    assert "<script" not in text and "http://" not in text
    assert "github.com/alchy/apssh" not in text
    assert "https://github.com/alchy/ithaca-lib" in text
    assert 'viewBox="0 0 436 574"' in text
    assert 'role="img"' in text
    assert "Noise (IK / NN) + X25519" in text and "ECDSA P-256" in text
    assert records == []


async def test_home_page_english(site):
    client, _, _ = site
    response = await client.get("/", headers={**proxy_headers(), "Accept-Language": "cs-CZ,cs;q=0.9"})
    text = await response.text()
    assert 'lang="en"' in text and "TODO / what is still missing" in text
    assert "apchat – chat between your devices" in text and "Me (notes)" in text


async def test_download(site):
    client, manifest, records = site
    for entry in manifest["files"]:
        response = await client.get(f"/download/{entry['file']}", headers=proxy_headers())
        assert response.status == 200
        body = await response.read()
        assert hashlib.sha256(body).hexdigest() == entry["sha256"] and len(body) == entry["size"]
        assert response.headers["Content-Disposition"] == f'attachment; filename="{entry["file"]}"'
        assert response.headers["Content-Type"] in ("application/zip", "application/gzip")
        assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert records == []


@pytest.mark.parametrize("path", ["/download/manifest.json", "/download/neni.zip", "/download/..%2Fmanifest.json",
                                  "/download/%2E%2E", "/download/..", "/download/", "/download",
                                  "/download/../manifest.json", "/download/%2E%2E/manifest.json",
                                  "/download/..%5Cmanifest.json", "/neco"])
async def test_unknown_paths_404(site, path):
    client, _, _ = site
    # Cesta jde na drat presne tak, jak je (bez normalizace `..` na strane klienta).
    url = URL(str(client.make_url("/")).rstrip("/") + path, encoded=True)
    response = await client.session.get(url, headers=proxy_headers(), allow_redirects=False)
    assert response.status == 404, path


async def test_needs_proxy_header(site):
    client, manifest, records = site
    for path in ("/", f"/download/{manifest['files'][0]['file']}"):
        response = await client.get(path, headers={"X-Real-IP": "203.0.113.7"})
        assert response.status == 403
    assert [json.loads(record.message)["event"] for record in records] == ["proxy_header_rejected"] * 2


async def test_download_limit(site):
    client, manifest, records = site
    name = manifest["files"][1]["file"]
    for _ in range(limits.DOWNLOAD.count):
        response = await client.get(f"/download/{name}", headers=proxy_headers("2001:db8:1:2::5"))
        assert response.status == 200
        await response.read()
    response = await client.get(f"/download/{name}", headers=proxy_headers("2001:db8:1:2::99"))
    assert response.status == 429 and 1 <= int(response.headers["Retry-After"]) <= 3600
    # jina /64 a stranka maji vlastni pocitadla
    response = await client.get(f"/download/{name}", headers=proxy_headers("2001:db8:1:3::5"))
    assert response.status == 200
    assert (await client.get("/", headers=proxy_headers("2001:db8:1:2::5"))).status == 200
    assert records == []            # throttle_limit katalogu `download` nezna - neloguje se


async def test_home_page_limit(site):
    client, _, _ = site
    for _ in range(limits.HOME_PAGE.count):
        assert (await client.get("/", headers=proxy_headers("198.51.100.9"))).status == 200
    response = await client.get("/", headers=proxy_headers("198.51.100.9"))
    assert response.status == 429 and "Retry-After" in response.headers


async def test_without_downloads(tmp_path):
    client, _ = await _client(tmp_path / "neni")
    try:
        response = await client.get("/?lang=cs", headers=proxy_headers())
        assert response.status == 200
        text = await response.text()
        assert "Sestavení programu není u tohoto relay k dispozici" in text
        assert "/download/" not in text
        assert f"./apssh --relay {HOST} --name pracovna register" in text
        response = await client.get("/download/apssh-0.1.0-f6004a6-linux-x86_64.tar.gz", headers=proxy_headers())
        assert response.status == 404
    finally:
        await client.close()


def _make_signed_test_apk(payload: bytes, *, include_sig_block: bool = True,
                          scheme_id: int = 0x7109871A) -> bytes:
    """Sestav minimalni platny ZIP/APK archiv s volitelnym blokem `APK Sig Block 42` (v2/v3)."""
    import struct
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", payload)
    raw = buf.getvalue()
    if not include_sig_block:
        return raw

    eocd_offset = raw.rfind(b"PK\x05\x06")
    assert eocd_offset > 0
    fields = list(struct.unpack_from("<4sHHHHIIH", raw, eocd_offset))
    cd_offset = fields[6]
    sig_payload = b"apk-v2-signature-block-0123456789abcdef"
    pair = struct.pack("<QI", 4 + len(sig_payload), scheme_id) + sig_payload
    block_size = len(pair) + 24
    apk_sig_block = (
        struct.pack("<Q", block_size)
        + pair
        + struct.pack("<Q", block_size)
        + b"APK Sig Block 42"
    )
    fields[6] = cd_offset + len(apk_sig_block)
    new_eocd = struct.pack("<4sHHHHIIH", *fields) + raw[eocd_offset + 22:]
    return raw[:cd_offset] + apk_sig_block + raw[cd_offset:eocd_offset] + new_eocd


async def test_package_and_download_android_apks(tmp_path):
    dist = _windows_dist(tmp_path)
    apchat_apk = _make_signed_test_apk(b"apchat-android-v2-signed")
    apssh_apk = _make_signed_test_apk(b"apssh-android-v3-signed", scheme_id=0xF05368C0)
    for prog, fname, apk_bytes in (
        ("apchat", "apchat-android.apk", apchat_apk),
        ("apssh", "apssh-android.apk", apssh_apk),
    ):
        (dist / fname).write_bytes(apk_bytes)
        (dist / f"{prog}-android.json").write_text(json.dumps({
            "file": fname, "system": "android-arm64", "library_commit": COMMIT,
            "version": "0.1.0", "programs": [prog], "apps_commit": APPS_COMMIT,
            "apchat_version": "0.2.0" if prog == "apchat" else "",
            "size": len(apk_bytes),
            "sha256": hashlib.sha256(apk_bytes).hexdigest(),
            "built_at": "2026-12-13T10:30:00Z",
        }), encoding="utf-8")

    out, manifest = _package(tmp_path, dist)
    android_entries = [entry for entry in manifest["files"] if entry["system"] == "android-arm64"]
    assert [entry["file"] for entry in android_entries] == ["apchat-android.apk", "apssh-android.apk"]
    assert android_entries[0]["programs"] == ["apchat"]
    assert android_entries[1]["programs"] == ["apssh"]

    client, _ = await _client(out)
    try:
        home_text = await (await client.get("/", headers=proxy_headers())).text()
        assert 'href="/download/apchat-android.apk"' in home_text
        assert 'href="/download/apssh-android.apk"' in home_text
        apchat_text = await (await client.get("/apchat", headers=proxy_headers())).text()
        assert 'href="/download/apchat-android.apk"' in apchat_text
        assert 'href="/download/apssh-android.apk"' not in apchat_text
        apssh_text = await (await client.get("/apssh", headers=proxy_headers())).text()
        assert 'href="/download/apssh-android.apk"' in apssh_text
        assert 'href="/download/apchat-android.apk"' not in apssh_text

        for name, expected in (("apchat-android.apk", apchat_apk), ("apssh-android.apk", apssh_apk)):
            response = await client.get(f"/download/{name}", headers=proxy_headers())
            assert response.status == 200
            assert response.headers["Content-Type"] == "application/vnd.android.package-archive"
            assert response.headers["Content-Disposition"] == f'attachment; filename="{name}"'
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            assert await response.read() == expected
    finally:
        await client.close()


def test_package_refuses_bad_android_metadata(tmp_path):
    dist = tmp_path / "dist"
    dist.mkdir()
    apk = _make_signed_test_apk(b"valid-sig-wrong-commit")
    (dist / "apchat-android.apk").write_bytes(apk)
    (dist / "apchat-android.json").write_text(json.dumps({
        "file": "apchat-android.apk", "system": "android-arm64", "library_commit": OTHER_COMMIT,
        "version": "0.1.0", "programs": ["apchat"], "apps_commit": APPS_COMMIT,
        "sha256": hashlib.sha256(apk).hexdigest(),
    }), encoding="utf-8")
    with pytest.raises(downloads.PackageError, match="commitu"):
        _package(tmp_path, dist)


def test_h08_take_android_rejects_unrecorded_unsigned_and_tampered_apks(tmp_path):
    """H-08: `take_android` i `downloads.load` odmitnou APK bez JSON metadat, bez `APK Sig Block 42` nebo s nesedícím SHA-256."""
    lib_src = _library_source(tmp_path)
    apps = _apps(tmp_path)

    # 1. APK vhozeno do dist/ BEZ metadata JSON -> odmitnuto
    dist_unrecorded = tmp_path / "dist-unrecorded"
    dist_unrecorded.mkdir()
    (dist_unrecorded / "apssh-android.apk").write_bytes(_make_signed_test_apk(b"unrecorded"))
    with pytest.raises(downloads.PackageError, match="apssh-android.json"):
        downloads.package(tmp_path / "out1", RELAY_ROOT / "deploy" / "client-readme.txt",
                          lib_src, COMMIT, "2.34", dist_unrecorded, apps, arch="x86_64", now=START)

    # Cizi *.apk v dist/ -> odmitnuto
    dist_rogue = tmp_path / "dist-rogue"
    dist_rogue.mkdir()
    (dist_rogue / "rogue.apk").write_bytes(_make_signed_test_apk(b"rogue"))
    with pytest.raises(downloads.PackageError, match="rogue.apk"):
        downloads.package(tmp_path / "out-rogue", RELAY_ROOT / "deploy" / "client-readme.txt",
                          lib_src, COMMIT, "2.34", dist_rogue, apps, arch="x86_64", now=START)

    # 2. Obycejny ZIP (bez `APK Sig Block 42`) i se spravnym SHA-256 v JSON -> odmitnuto!
    dist_unsigned = tmp_path / "dist-unsigned"
    dist_unsigned.mkdir()
    unsigned_apk = _make_signed_test_apk(b"unsigned-zip-only", include_sig_block=False)
    (dist_unsigned / "apchat-android.apk").write_bytes(unsigned_apk)
    (dist_unsigned / "apchat-android.json").write_text(json.dumps({
        "file": "apchat-android.apk", "system": "android-arm64", "library_commit": COMMIT,
        "version": "0.1.0", "programs": ["apchat"], "apps_commit": APPS_COMMIT,
        "size": len(unsigned_apk), "sha256": hashlib.sha256(unsigned_apk).hexdigest(),
    }), encoding="utf-8")
    with pytest.raises(downloads.PackageError, match="APK Sig Block 42"):
        downloads.package(tmp_path / "out2", RELAY_ROOT / "deploy" / "client-readme.txt",
                          lib_src, COMMIT, "2.34", dist_unsigned, apps, arch="x86_64", now=START)

    # 3. APK s `APK Sig Block 42`, ale s neznamym scheme_id (bez v2/v3 podpisu) -> odmitnuto!
    dist_bad_scheme = tmp_path / "dist-bad-scheme"
    dist_bad_scheme.mkdir()
    bad_scheme_apk = _make_signed_test_apk(b"bad-scheme", scheme_id=0x12345678)
    (dist_bad_scheme / "apchat-android.apk").write_bytes(bad_scheme_apk)
    (dist_bad_scheme / "apchat-android.json").write_text(json.dumps({
        "file": "apchat-android.apk", "system": "android-arm64", "library_commit": COMMIT,
        "version": "0.1.0", "programs": ["apchat"], "apps_commit": APPS_COMMIT,
        "size": len(bad_scheme_apk), "sha256": hashlib.sha256(bad_scheme_apk).hexdigest(),
    }), encoding="utf-8")
    with pytest.raises(downloads.PackageError, match="Scheme v2/v3"):
        downloads.package(tmp_path / "out3", RELAY_ROOT / "deploy" / "client-readme.txt",
                          lib_src, COMMIT, "2.34", dist_bad_scheme, apps, arch="x86_64", now=START)

    # 4. Podvrzene (tampered) APK s nesedícím SHA-256 -> odmitnuto!
    dist_tampered = tmp_path / "dist-tampered"
    dist_tampered.mkdir()
    good_apk = _make_signed_test_apk(b"good")
    other_apk = _make_signed_test_apk(b"tampered!")
    (dist_tampered / "apchat-android.apk").write_bytes(other_apk)
    (dist_tampered / "apchat-android.json").write_text(json.dumps({
        "file": "apchat-android.apk", "system": "android-arm64", "library_commit": COMMIT,
        "version": "0.1.0", "programs": ["apchat"], "apps_commit": APPS_COMMIT,
        "size": len(other_apk), "sha256": hashlib.sha256(good_apk).hexdigest(),
    }), encoding="utf-8")
    with pytest.raises(downloads.PackageError, match="SHA-256"):
        downloads.package(tmp_path / "out4", RELAY_ROOT / "deploy" / "client-readme.txt",
                          lib_src, COMMIT, "2.34", dist_tampered, apps, arch="x86_64", now=START)

    # 5. I pri startu relaye (`downloads.load`) se nepodepsane APK v `/opt/ap/download` odmitne!
    out_runtime = tmp_path / "out-runtime"
    downloads.package(out_runtime, RELAY_ROOT / "deploy" / "client-readme.txt",
                      lib_src, COMMIT, "2.34", None, apps, arch="x86_64", now=START)
    (out_runtime / "apchat-android.apk").write_bytes(unsigned_apk)
    m_data = json.loads((out_runtime / "manifest.json").read_text(encoding="utf-8"))
    m_data["files"].append({
        "file": "apchat-android.apk", "system": "android-arm64",
        "size": len(unsigned_apk), "sha256": hashlib.sha256(unsigned_apk).hexdigest(),
        "library_commit": COMMIT, "version": "0.1.0", "built_at": "2026-12-13T00:00:00Z",
        "glibc": "", "programs": ["apchat"], "apps_commit": APPS_COMMIT, "apchat_version": "0.2.0",
    })
    (out_runtime / "manifest.json").write_text(json.dumps(m_data), encoding="utf-8")
    loaded = downloads.load(out_runtime)
    assert all(not f.file.endswith(".apk") for f in loaded.files)


async def test_h07_ed25519_signed_downloads_sha256_sig_endpoints_and_tamper_rejection(tmp_path):
    """H-07: Ed25519 podpis manifestu a baliku, endpointy `.sha256` a `.sig`, a odmitnuti podvrzenych/nepodepsanych baliku."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from ap_relay import config

    lib_src = _library_source(tmp_path)
    apps = _apps(tmp_path)
    dist = _windows_dist(tmp_path)

    seed = bytes(range(1, 33))
    pub_hex = downloads.ed25519_public_key_from_seed(seed).hex()
    out = tmp_path / "signed-dl"
    manifest = downloads.package(
        out, RELAY_ROOT / "deploy" / "client-readme.txt",
        lib_src, COMMIT, "2.34", dist, apps, arch="x86_64", now=START,
        signing_key=seed,
    )
    assert manifest["ed25519_pubkey"] == pub_hex
    assert len(manifest["ed25519_manifest_sig"]) == 128

    # Overeni env `AP_RELAY_DOWNLOAD_PUBKEY` v `config.load_config`
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    (conf_dir / "10-relay.json").write_text(json.dumps({
        "public_host": HOST,
        "download.directory": str(out),
    }), encoding="utf-8")
    import base64
    b64_32 = base64.b64encode(bytes(32)).decode("ascii")
    loaded_cfg = config.load_config(conf_dir, {
        config.ENV_SERVICE_KEY: b64_32,
        config.ENV_TOTP_KEY: b64_32,
        config.ENV_PROXY_SECRET: PROXY_SECRET,
        config.ENV_REDIS_PASSWORD: "r",
        config.ENV_DOWNLOAD_PUBKEY: pub_hex.upper(),
    })
    assert loaded_cfg.download_signing_public_key == pub_hex

    ctx = build_context(loaded_cfg, CORE, fakeredis.FakeAsyncRedis(), CapturingMailer(),
                        clock=FakeClock(START), timing=Timing(timers=False),
                        stdout=io.StringIO(), stderr=io.StringIO())
    await prepare(ctx)
    client = TestClient(TestServer(create_relay_app(ctx)))
    await client.start_server()
    try:
        page = await client.get("/", headers=proxy_headers())
        assert page.status == 200
        html = await page.text()
        assert pub_hex in html
        assert "openssl pkeyutl -verify" in html
        pub_obj = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))

        for entry in manifest["files"]:
            fname = entry["file"]
            assert f'href="/download/{fname}.sha256"' in html
            assert f'href="/download/{fname}.sig"' in html

            raw_resp = await client.get(f"/download/{fname}", headers=proxy_headers())
            assert raw_resp.status == 200
            artifact_bytes = await raw_resp.read()

            sha_resp = await client.get(f"/download/{fname}.sha256", headers=proxy_headers())
            assert sha_resp.status == 200
            assert await sha_resp.text() == f"{entry['sha256']}  {fname}\n"

            sig_resp = await client.get(f"/download/{fname}.sig", headers=proxy_headers())
            assert sig_resp.status == 200
            sig_bytes = await sig_resp.read()
            assert len(sig_bytes) == 64
            pub_obj.verify(sig_bytes, artifact_bytes)
    finally:
        await client.close()

    # U nepodepsane slozky `.sha256` funguje, `.sig` vraci 404, a pri vyzadovanem `trusted_public_key` se nepodepsane baliky odmitnou!
    unsigned_out = tmp_path / "unsigned-dl"
    unsigned_manifest = downloads.package(
        unsigned_out, RELAY_ROOT / "deploy" / "client-readme.txt",
        lib_src, COMMIT, "2.34", None, apps, arch="x86_64", now=START,
    )
    assert downloads.load(unsigned_out, trusted_public_key=pub_hex) == downloads.EMPTY
    unsigned_client, _ = await _client(unsigned_out)
    try:
        lin_file = unsigned_manifest["files"][0]["file"]
        assert (await unsigned_client.get(f"/download/{lin_file}.sha256", headers=proxy_headers())).status == 200
        assert (await unsigned_client.get(f"/download/{lin_file}.sig", headers=proxy_headers())).status == 404
    finally:
        await unsigned_client.close()

    # Jiný `trusted_public_key` odmitne cely manifest
    other_pub = downloads.ed25519_public_key_from_seed(bytes(range(33, 65))).hex()
    assert downloads.load(out, trusted_public_key=other_pub) == downloads.EMPTY

    # Podvrzeny `.sig` sidecar na disku nebo chybejici podpis nove pridane polozky -> polozka odmitnuta!
    tampered_dir = tmp_path / "tampered-sig"
    import shutil
    shutil.copytree(out, tampered_dir)
    first_file = manifest["files"][0]["file"]
    (tampered_dir / f"{first_file}.sig").write_bytes(b"\x00" * 64)
    loaded_after_tamper = downloads.load(tampered_dir, trusted_public_key=pub_hex)
    assert first_file not in [f.file for f in loaded_after_tamper.files]
    assert len(loaded_after_tamper.files) == 1


def test_l11_deterministic_linux_archive_reproducibility(tmp_path):
    """L-11: Dve nezavisla zabaleni se stejnym `SOURCE_DATE_EPOCH` / `now` vytvori bajtove shodny `.tar.gz` archiv."""
    lib_src = _library_source(tmp_path)
    apps = _apps(tmp_path)
    out_a = tmp_path / "build-a"
    out_b = tmp_path / "build-b"
    m_a = downloads.package(out_a, RELAY_ROOT / "deploy" / "client-readme.txt",
                            lib_src, COMMIT, "2.34", None, apps, arch="x86_64", now=1735689600)
    m_b = downloads.package(out_b, RELAY_ROOT / "deploy" / "client-readme.txt",
                            lib_src, COMMIT, "2.34", None, apps, arch="x86_64", now=1735689600)
    file_a = out_a / m_a["files"][0]["file"]
    file_b = out_b / m_b["files"][0]["file"]
    assert file_a.read_bytes() == file_b.read_bytes()
    assert m_a["files"][0]["sha256"] == m_b["files"][0]["sha256"]


def test_package_with_apchat_totp_helper(tmp_path):
    base_apps = _apps(tmp_path)
    helper = tmp_path / "apchat-totp-helper"
    helper.write_bytes(b"\x7fELF falesny program apchat-totp-helper")
    apps = downloads.Apps(
        base_apps.source,
        base_apps.commit,
        base_apps.apssh_program,
        base_apps.apchat_program,
        (),
        helper,
    )
    out, manifest = _package(tmp_path, None, apps=apps)
    linux = manifest["files"][0]
    with tarfile.open(out / linux["file"]) as archive:
        members = {member.name: member for member in archive.getmembers()}
        stem = "apssh-0.1.0-f6004a6-linux-x86_64"
        helper_member = members[f"{stem}/apchat-totp-helper"]
        assert helper_member.mode == 0o755
        assert archive.extractfile(helper_member).read() == b"\x7fELF falesny program apchat-totp-helper"
