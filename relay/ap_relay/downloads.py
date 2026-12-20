"""Programy ke stazeni pribalene v obrazu relay: manifest, jeho cteni a sestaveni pri stavbe obrazu.

@component relay
@purpose Nacte a overi manifest stazeni (jmena, velikosti, SHA-256); pri stavbe obrazu zabali programy apssh a apchat do jednoho baliku na system a prevezme sestaveni pro Windows z dist/; licence zakompilovanych knihoven.
@depends -

Modul je zamerne jen nad standardni knihovnou a bez relativnich importu: stage 1 obrazu
(`Containerfile.ap-relay`) ho spousti jako samostatny skript (`python downloads.py package ...`),
relay ho importuje.

Manifest `manifest.json` ve slozce stazeni:

    {"library_commit": "<40 hex>", "version": "0.1.0", "built_at": "RRRR-MM-DDTHH:MM:SSZ",
     "apps_commit": "<40 hex>", "apchat_version": "0.1.0",
     "files": [{"file": "...", "system": "linux-x86_64", "size": 123, "sha256": "<64 hex>",
                "library_commit": "...", "version": "...", "built_at": "...",
                "glibc": "2.36", "programs": ["apssh", "apchat"],
                "apps_commit": "...", "apchat_version": "..."}, ...]}

Jeden balik na system nese oba programy vedle sebe s jednim README.txt a vsemi licencemi. Oba jsou
z repozitare aplikaci apssh (slozky apssh/ a apchat/) nad knihovnou ithaca-lib: `apps_commit` =
commit repozitare aplikaci, `library_commit` = commit ithaca-lib, na ktery v nem ukazuje podmodul
deps/ithaca-lib (kontroluje stavba obrazu i skript pro Windows). `version` = verze knihovny (tu hlasi
`apssh status`), `apchat_version` = verze z apchat/CMakeLists.txt.

Relay pri startu kazdy soubor zkontroluje (jmeno bez cesty, obycejny soubor ve slozce, velikost
a SHA-256 souhlasi s manifestem); co neprojde, nenabizi. SHA-256 v manifestu chrani jen proti
poskozeni - relay je neduveryhodny a mohl by podvrhnout soubor i manifest zaroven (design.md, S).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import platform
import re
import shutil
import sys
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path

MANIFEST = "manifest.json"
#: Jmeno souboru ke stazeni: jedna slozka cesty, zadne `..`, zadne lomitko.
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SHARED_LIB_NAME = re.compile(r"lib[A-Za-z0-9._+-]+\.so(?:\.[0-9]+)*")
#: Systemy, ktere stranka zna (poradi = poradi na strance).
SYSTEMS = ("windows-x86_64", "linux-x86_64", "linux-aarch64", "android-arm64")
#: Programy v baliku (poradi = poradi v baliku a na strance).
PROGRAMS = ("apssh", "apchat")
WINDOWS_INFO = "apssh-windows-x86_64.json"
#: Android APK v dist/: (program, vychozi soubor APK, volitelne metadata JSON).
ANDROID_APKS = (
    ("apchat", "apchat-android.apk", "apchat-android.json"),
    ("apssh", "apssh-android.apk", "apssh-android.json"),
)


@dataclass(frozen=True)
class DownloadFile:
    file: str
    system: str
    size: int
    sha256: str
    library_commit: str
    version: str
    built_at: str
    glibc: str
    path: Path
    programs: tuple[str, ...] = PROGRAMS
    apps_commit: str = ""
    apchat_version: str = ""


@dataclass(frozen=True)
class Downloads:
    library_commit: str
    version: str
    built_at: str
    files: tuple[DownloadFile, ...]
    apps_commit: str = ""
    apchat_version: str = ""

    def get(self, name: str) -> DownloadFile | None:
        for entry in self.files:
            if entry.file == name:
                return entry
        return None


EMPTY = Downloads(library_commit="", version="", built_at="", files=())


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _text(entry: dict, key: str) -> str:
    value = entry.get(key, "")
    return value if isinstance(value, str) else ""


def load(directory: Path) -> Downloads:
    """Manifest ze slozky; bez slozky nebo manifestu (nebo s neplatnym) = nic ke stazeni."""
    directory = Path(directory)
    try:
        data = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return EMPTY
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        return EMPTY
    root = directory.resolve()
    files = []
    for entry in data["files"]:
        if not isinstance(entry, dict):
            continue
        name = _text(entry, "file")
        system = _text(entry, "system")
        size = entry.get("size")
        sha256 = _text(entry, "sha256")
        commit = _text(entry, "library_commit")
        if not FILE_NAME.fullmatch(name) or system not in SYSTEMS or not _SHA256.fullmatch(sha256) \
                or not _COMMIT.fullmatch(commit) or isinstance(size, bool) or not isinstance(size, int):
            continue
        path = directory / name
        # Jen obycejny soubor primo ve slozce (zadny odkaz ven).
        if path.is_symlink() or not path.is_file() or path.resolve().parent != root:
            continue
        if path.stat().st_size != size or sha256_of(path) != sha256:
            continue
        if any(existing.file == name for existing in files):
            continue
        programs = entry.get("programs")
        if not isinstance(programs, list) or not programs or any(item not in PROGRAMS for item in programs):
            continue
        apps_commit = _text(entry, "apps_commit")
        if not _COMMIT.fullmatch(apps_commit):
            continue
        files.append(DownloadFile(file=name, system=system, size=size, sha256=sha256, library_commit=commit,
                                  version=_text(entry, "version"), built_at=_text(entry, "built_at"),
                                  glibc=_text(entry, "glibc"), path=path, programs=tuple(programs),
                                  apps_commit=apps_commit, apchat_version=_text(entry, "apchat_version")))
    files.sort(key=lambda item: (SYSTEMS.index(item.system), item.file))
    apps_commit = _text(data, "apps_commit")
    return Downloads(library_commit=_text(data, "library_commit"), version=_text(data, "version"),
                     built_at=_text(data, "built_at"), files=tuple(files),
                     apps_commit=apps_commit if _COMMIT.fullmatch(apps_commit) else "",
                     apchat_version=_text(data, "apchat_version"))


# == Sestaveni pri stavbe obrazu ==============================================================

class PackageError(RuntimeError):
    """Stavba obrazu nesmi pokracovat."""


@dataclass(frozen=True)
class Apps:
    """Zdroje a commit repozitare aplikaci (slozky apssh/ a apchat/), prelozene programy a volitelne sdilene knihovny."""
    source: Path
    commit: str
    apssh_program: Path
    apchat_program: Path
    shared_libs: tuple[Path, ...] = ()
    apchat_helper_program: Path | None = None


def apchat_version(apps_source: Path) -> str:
    """Verze z `project(apchat VERSION x.y.z)` v apchat/CMakeLists.txt repozitare aplikaci."""
    path = Path(apps_source) / "apchat" / "CMakeLists.txt"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise PackageError(f"zdroje apchat: {path} chybi") from error
    match = re.search(r"project\(apchat VERSION (\d+\.\d+\.\d+)", text)
    if match is None:
        raise PackageError(f"verze apchat: v {path} chybi project(apchat VERSION ...)")
    return match.group(1)


def library_version(header: Path) -> str:
    text = Path(header).read_text(encoding="utf-8")
    parts = []
    for part in ("MAJOR", "MINOR", "PATCH"):
        match = re.search(rf"#define ITHACA_LIB_VERSION_{part} (\d+)", text)
        if match is None:
            raise PackageError(f"verze knihovny: v {header} chybi {part}")
        parts.append(match.group(1))
    return ".".join(parts)


#: Licencni texty cizich knihoven zakompilovanych v programech: (puvod, cesta ve zdrojich, cesta v baliku).
#: Puvod `apps` = repozitar aplikaci (libssh je jen v aplikaci apssh, apssh/3rd-party), `library` =
#: ithaca-lib (3rd-party). libssh (LGPL-2.1) je v programu apssh staticky - balik nese jeji licenci
#: a README.txt postup, jak si program sestavit s vlastni verzi libssh. Mbed TLS, nlohmann/json a KCP
#: jsou v obou programech. Stejny seznam ma deploy/build-windows-client.ps1.
LICENSE_FILES = (
    ("apps", "apssh/3rd-party/libssh/COPYING", "licenses/libssh/COPYING"),
    ("apps", "apssh/3rd-party/libssh/BSD", "licenses/libssh/BSD"),
    ("apps", "apssh/3rd-party/libssh/AUTHORS", "licenses/libssh/AUTHORS"),
    ("library", "3rd-party/mbedtls/LICENSE", "licenses/mbedtls/LICENSE"),
    ("library", "3rd-party/nlohmann_json/LICENSE.MIT", "licenses/nlohmann_json/LICENSE.MIT"),
    ("library", "3rd-party/kcp/LICENSE", "licenses/kcp/LICENSE"),
    ("library", "3rd-party/sdl3/LICENSE.txt", "licenses/sdl3/LICENSE.txt"),
    ("library", "3rd-party/imgui/LICENSE.txt", "licenses/imgui/LICENSE.txt"),
    ("library", "3rd-party/fonts/OFL-Inter.txt", "licenses/fonts/OFL-Inter.txt"),
    ("library", "3rd-party/fonts/OFL-JetBrainsMono.txt", "licenses/fonts/OFL-JetBrainsMono.txt"),
    ("library", "3rd-party/fonts/OFL-BarlowCondensed.txt", "licenses/fonts/OFL-BarlowCondensed.txt"),
)


def license_files(library_source: Path, apps_source: Path) -> list[tuple[str, bytes]]:
    """Licencni texty ze zdroju; chybejici = chyba stavby (balik bez licence nesmi vzniknout)."""
    roots = {"library": Path(library_source), "apps": Path(apps_source)}
    files = []
    for origin, source, target in LICENSE_FILES:
        path = roots[origin] / source
        if not path.is_file():
            raise PackageError(f"ve zdrojich ({origin}) chybi licence {source}")
        files.append((target, path.read_bytes()))
    return files


#: Hodnoty README.txt podle systemu (Windows doplnuje stejne deploy/build-windows-client.ps1).
LINUX_README = {
    "program": "./apssh",
    "apchat": "./apchat",
    "apchat_start": "./apchat\n   (no command = native desktop window; apchat-totp-helper runs isolated TOTP)",
    "apchat_start_cs": "./apchat\n   (bez prikazu = nativni desktopove okno; apchat-totp-helper bezi izolovane)",
    "apchat_cli": "./apchat",
    "profile_apssh": "$XDG_CONFIG_HOME/.ithaca-config/apssh, else ~/.config/.ithaca-config/apssh",
    "profile_apchat": "$XDG_CONFIG_HOME/.ithaca-config/apchat, else ~/.config/.ithaca-config/apchat",
    "separator": "/",
}


def readme_text(template: str, *, version: str, system_label: str, commit: str, requirements: str,
                apchat_version: str, apps_commit: str, values: dict[str, str]) -> str:
    text = (template.replace("{version}", version).replace("{system}", system_label)
            .replace("{commit}", commit).replace("{requirements}", requirements)
            .replace("{apchat_version}", apchat_version).replace("{apps_commit}", apps_commit))
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


def linux_requirements(glibc: str, *, shared_libssh: bool = False) -> str:
    if shared_libssh:
        return (f"Linux with glibc {glibc} or newer (X11 + OpenGL for the native desktop window).\n"
                "apssh also needs the system PAM library (libpam.so.0 - present in common distributions;\n"
                "it checks the account password for exec). libstdc++ and libgcc are compiled into the\n"
                "programs; libssh (LGPL-2.1) is bundled as a shared library next to apssh ($ORIGIN RUNPATH)\n"
                "so it can be replaced with a compatible build; apchat and apchat-totp-helper are standalone.")
    return (f"Linux with glibc {glibc} or newer (X11 + OpenGL for the native desktop window).\n"
            "apssh also needs the system PAM library (libpam.so.0 - present in common distributions;\n"
            "it checks the account password for exec). libstdc++, libgcc and (in apssh) libssh are\n"
            "compiled into the programs; apchat and apchat-totp-helper are standalone.")


def _add_bytes(archive: tarfile.TarFile, name: str, data: bytes, mode: int, mtime: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.mtime = mtime
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    archive.addfile(info, io.BytesIO(data))


def _add_symlink(archive: tarfile.TarFile, name: str, target_name: str, mtime: int) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = target_name
    info.mode = 0o777
    info.mtime = mtime
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    archive.addfile(info)


def _validated_shared_libs(shared_libs: tuple[Path, ...]) -> list[Path]:
    seen: set[str] = set()
    validated: list[Path] = []
    for raw_path in shared_libs:
        lib_path = Path(raw_path)
        lib_name = lib_path.name
        if not _SHARED_LIB_NAME.fullmatch(lib_name):
            raise PackageError(f"neplatne jmeno sdilene knihovny: {lib_name!r}")
        if lib_name in seen:
            raise PackageError(f"duplicitni sdilena knihovna: {lib_name!r}")
        if not lib_path.is_symlink() and not lib_path.is_file():
            raise PackageError(f"sdilena knihovna neexistuje: {lib_path}")
        seen.add(lib_name)
        validated.append(lib_path)
    for lib_path in validated:
        if lib_path.is_symlink():
            link_target = Path(lib_path.readlink())
            if link_target.parent != Path(".") or link_target.name not in seen:
                if not lib_path.resolve().is_file():
                    raise PackageError(f"neplatny odkaz sdilene knihovny: {lib_path}")
    return validated


def package_linux(out: Path, apps: Apps, readme: str, licenses: list[tuple[str, bytes]], *,
                  version: str, commit: str, apchat_version_text: str, arch: str, glibc: str, mtime: int) -> str:
    """tar.gz: slozka apssh-<verze>-<commit7>-linux-<arch>/ s programy apssh a apchat, volitelnou libssh.so*, README.txt a licencemi."""
    shared = _validated_shared_libs(apps.shared_libs)
    shared_names = {item.name for item in shared}
    shared_libssh = any("ssh" in item.name for item in shared)
    stem = f"apssh-{version}-{commit[:7]}-linux-{arch}"
    name = f"{stem}.tar.gz"
    text = readme_text(readme, version=version, system_label=f"Linux {arch}", commit=commit,
                       requirements=linux_requirements(glibc, shared_libssh=shared_libssh),
                       apchat_version=apchat_version_text, apps_commit=apps.commit, values=LINUX_README)
    if re.search(r"\{[a-z_]+\}", text):
        raise PackageError("README.txt: nevyplnene misto " + re.search(r"\{[a-z_]+\}", text).group(0))
    with tarfile.open(out / name, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        _add_bytes(archive, f"{stem}/apssh", Path(apps.apssh_program).read_bytes(), 0o755, mtime)
        _add_bytes(archive, f"{stem}/apchat", Path(apps.apchat_program).read_bytes(), 0o755, mtime)
        if apps.apchat_helper_program is not None:
            _add_bytes(archive, f"{stem}/apchat-totp-helper",
                       Path(apps.apchat_helper_program).read_bytes(), 0o755, mtime)
        for lib_path in shared:
            if lib_path.is_symlink():
                link_target = Path(lib_path.readlink())
                if link_target.parent == Path(".") and link_target.name in shared_names:
                    _add_symlink(archive, f"{stem}/{lib_path.name}", link_target.name, mtime)
                    continue
            _add_bytes(archive, f"{stem}/{lib_path.name}", lib_path.resolve().read_bytes(), 0o755, mtime)
        _add_bytes(archive, f"{stem}/README.txt", text.encode("utf-8"), 0o644, mtime)
        for target, data in licenses:
            _add_bytes(archive, f"{stem}/{target}", data, 0o644, mtime)
    return name


def take_windows(dist: Path, out: Path, commit: str, apps_commit: str) -> dict | None:
    """Sestaveni pro Windows z dist/ (build-windows-client.ps1). Jiny commit = chyba stavby."""
    info_path = Path(dist) / WINDOWS_INFO
    if not info_path.is_file():
        return None
    info = json.loads(info_path.read_text(encoding="utf-8-sig"))
    if info.get("library_commit") != commit:
        raise PackageError(f"dist/{WINDOWS_INFO}: sestaveno z commitu knihovny {info.get('library_commit')!r}, "
                           f"obraz stavi {commit!r} - spust znovu deploy/build-windows-client.ps1 "
                           f"nebo soubory z dist/ odstran")
    if info.get("apps_commit") != apps_commit or info.get("programs") != list(PROGRAMS):
        raise PackageError(f"dist/{WINDOWS_INFO}: programy z commitu aplikaci {info.get('apps_commit')!r} "
                           f"(programy {info.get('programs')!r}), obraz stavi z {apps_commit!r} - "
                           f"spust znovu deploy/build-windows-client.ps1 nebo soubory z dist/ odstran")
    name = info.get("file", "")
    if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
        raise PackageError(f"dist/{WINDOWS_INFO}: neplatne jmeno souboru {name!r}")
    source = Path(dist) / name
    if not source.is_file():
        raise PackageError(f"dist/{name} chybi")
    digest = sha256_of(source)
    if digest != info.get("sha256"):
        raise PackageError(f"dist/{name}: SHA-256 nesouhlasi s {WINDOWS_INFO}")
    shutil.copyfile(source, out / name)
    return {"file": name, "system": "windows-x86_64", "size": source.stat().st_size, "sha256": digest,
            "library_commit": commit, "version": str(info.get("version", "")),
            "built_at": str(info.get("built_at", "")), "glibc": "", "programs": list(PROGRAMS),
            "apps_commit": apps_commit, "apchat_version": str(info.get("apchat_version", ""))}


def take_android(dist: Path, out: Path, commit: str, apps_commit: str, *,
                 version: str, apchat_version_text: str, built_at: str) -> list[dict]:
    """Android APK z dist/ (apchat-android.apk a/nebo apssh-android.apk).

    Podporuje volitelny metadata JSON (stejny bezpecnostni model jako Windows: shoda commitu
    a SHA-256) i prime vlozeni APK do dist/ s vypoctem SHA-256 a velikosti.
    """
    dist_dir = Path(dist)
    root = dist_dir.resolve()
    entries: list[dict] = []
    for program, default_apk, info_name in ANDROID_APKS:
        info_path = dist_dir / info_name
        if info_path.is_file():
            info = json.loads(info_path.read_text(encoding="utf-8-sig"))
            if info.get("library_commit") != commit:
                raise PackageError(f"dist/{info_name}: sestaveno z commitu knihovny "
                                   f"{info.get('library_commit')!r}, obraz stavi {commit!r}")
            if info.get("apps_commit") != apps_commit or info.get("programs") != [program]:
                raise PackageError(f"dist/{info_name}: programy z commitu aplikaci "
                                   f"{info.get('apps_commit')!r} (programy {info.get('programs')!r}), "
                                   f"obraz stavi z {apps_commit!r}")
            name = info.get("file", "")
            if not isinstance(name, str) or not FILE_NAME.fullmatch(name) or not name.endswith(".apk"):
                raise PackageError(f"dist/{info_name}: neplatne jmeno souboru {name!r}")
            source = dist_dir / name
            if source.is_symlink() or not source.is_file() or source.resolve().parent != root:
                raise PackageError(f"dist/{name} chybi")
            digest = sha256_of(source)
            if digest != info.get("sha256"):
                raise PackageError(f"dist/{name}: SHA-256 nesouhlasi s {info_name}")
            shutil.copyfile(source, out / name)
            entries.append({
                "file": name, "system": "android-arm64", "size": source.stat().st_size,
                "sha256": digest, "library_commit": commit,
                "version": str(info.get("version", version)),
                "built_at": str(info.get("built_at", built_at)), "glibc": "",
                "programs": [program], "apps_commit": apps_commit,
                "apchat_version": str(info.get("apchat_version",
                                               apchat_version_text if program == "apchat" else "")),
            })
            continue
        source = dist_dir / default_apk
        if source.is_symlink() or not source.is_file() or source.resolve().parent != root:
            continue
        size = source.stat().st_size
        if size <= 0:
            raise PackageError(f"dist/{default_apk} je prazdny")
        digest = sha256_of(source)
        shutil.copyfile(source, out / default_apk)
        entries.append({
            "file": default_apk, "system": "android-arm64", "size": size,
            "sha256": digest, "library_commit": commit, "version": version,
            "built_at": built_at, "glibc": "", "programs": [program],
            "apps_commit": apps_commit,
            "apchat_version": apchat_version_text if program == "apchat" else "",
        })
    return entries


def package(out: Path, readme_template: Path, library_source: Path, commit: str,
            glibc: str, dist: Path | None, apps: Apps, arch: str | None = None, now: int | None = None) -> dict:
    """Cela slozka stazeni: balik pro Linux (apssh + apchat), prevzate sestaveni pro Windows a Android, manifest."""
    if not _COMMIT.fullmatch(commit):
        raise PackageError(f"commit knihovny neni 40 hex: {commit!r}")
    if not _COMMIT.fullmatch(apps.commit):
        raise PackageError(f"commit aplikaci neni 40 hex: {apps.commit!r}")
    now = int(time.time()) if now is None else now
    built_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    arch = arch or {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine())
    if f"linux-{arch}" not in SYSTEMS:
        raise PackageError(f"nezname procesorove architektury: {arch}")
    version = library_version(Path(library_source) / "include" / "ithaca" / "core" / "version.h")
    apchat_version_text = apchat_version(apps.source)
    licenses = license_files(library_source, apps.source)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    template = Path(readme_template).read_text(encoding="utf-8")
    files = []
    windows = take_windows(dist, out, commit, apps.commit) if dist is not None else None
    if windows is not None:
        files.append(windows)
    name = package_linux(out, apps, template, licenses, version=version, commit=commit,
                         apchat_version_text=apchat_version_text, arch=arch, glibc=glibc, mtime=now)
    files.append({"file": name, "system": f"linux-{arch}", "size": (out / name).stat().st_size,
                  "sha256": sha256_of(out / name), "library_commit": commit, "version": version,
                  "built_at": built_at, "glibc": glibc, "programs": list(PROGRAMS),
                  "apps_commit": apps.commit, "apchat_version": apchat_version_text})
    if dist is not None:
        files.extend(take_android(dist, out, commit, apps.commit, version=version,
                                  apchat_version_text=apchat_version_text, built_at=built_at))
    manifest = {"library_commit": commit, "version": version, "built_at": built_at,
                "apps_commit": apps.commit, "apchat_version": apchat_version_text, "files": files}
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="downloads.py", description="Slozka stazeni pro obraz relay.")
    sub = parser.add_subparsers(dest="command", required=True)
    pack = sub.add_parser("package")
    pack.add_argument("--out", type=Path, required=True)
    pack.add_argument("--readme", type=Path, required=True)
    pack.add_argument("--library-source", type=Path, required=True, help="koren ithaca-lib")
    pack.add_argument("--library-commit", required=True)
    pack.add_argument("--apps-source", type=Path, required=True, help="koren repozitare aplikaci (apssh/, apchat/)")
    pack.add_argument("--apps-commit", required=True)
    pack.add_argument("--apssh-program", type=Path, required=True)
    pack.add_argument("--apchat-program", type=Path, required=True)
    pack.add_argument("--apchat-helper", dest="apchat_helper_program", type=Path, default=None,
                      help="samostatny izolovany proces apchat-totp-helper vedle apchat")
    pack.add_argument("--shared-lib", dest="shared_libs", action="append", type=Path, default=[],
                      help="sdilena knihovna vedle programu (napr. libssh.so* s $ORIGIN RUNPATH)")
    pack.add_argument("--glibc", required=True)
    pack.add_argument("--dist", type=Path)
    arguments = parser.parse_args(argv)
    try:
        manifest = package(arguments.out, arguments.readme, arguments.library_source,
                           arguments.library_commit, arguments.glibc, arguments.dist,
                           Apps(arguments.apps_source, arguments.apps_commit,
                                arguments.apssh_program, arguments.apchat_program,
                                tuple(arguments.shared_libs),
                                arguments.apchat_helper_program))
    except PackageError as error:
        print(f"CHYBA: {error}", file=sys.stderr)
        return 1
    for entry in manifest["files"]:
        print(f"ke stazeni: {entry['file']} ({entry['system']}, {entry['size']} B, sha256 {entry['sha256']})")
    if not any(entry["system"].startswith("windows") for entry in manifest["files"]):
        print("pozn.: sestaveni pro Windows v dist/ neni - stranka nabidne jen Linux")
    return 0


if __name__ == "__main__":
    sys.exit(main())
