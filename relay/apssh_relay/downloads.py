"""Programy ke stazeni pribalene v obrazu relay: manifest, jeho cteni a sestaveni pri stavbe obrazu.

@component relay
@purpose Nacte a overi manifest stazeni (jmena, velikosti, SHA-256); pri stavbe obrazu zabali program a prevezme sestaveni pro Windows z dist/; licence zakompilovanych knihoven.
@depends -

Modul je zamerne jen nad standardni knihovnou a bez relativnich importu: stage 1 obrazu
(`Containerfile.apssh-relay`) ho spousti jako samostatny skript (`python downloads.py package ...`),
relay ho importuje.

Manifest `manifest.json` ve slozce stazeni:

    {"library_commit": "<40 hex>", "version": "0.1.0", "built_at": "RRRR-MM-DDTHH:MM:SSZ",
     "files": [{"file": "...", "system": "linux-x86_64", "size": 123, "sha256": "<64 hex>",
                "library_commit": "...", "version": "...", "built_at": "...",
                "glibc": "2.36"}, ...]}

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
#: Systemy, ktere stranka zna (poradi = poradi na strance).
SYSTEMS = ("windows-x86_64", "linux-x86_64", "linux-aarch64")
WINDOWS_INFO = "apssh-windows-x86_64.json"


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


@dataclass(frozen=True)
class Downloads:
    library_commit: str
    version: str
    built_at: str
    files: tuple[DownloadFile, ...]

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
        files.append(DownloadFile(file=name, system=system, size=size, sha256=sha256, library_commit=commit,
                                  version=_text(entry, "version"), built_at=_text(entry, "built_at"),
                                  glibc=_text(entry, "glibc"), path=path))
    files.sort(key=lambda item: (SYSTEMS.index(item.system), item.file))
    return Downloads(library_commit=_text(data, "library_commit"), version=_text(data, "version"),
                     built_at=_text(data, "built_at"), files=tuple(files))


# == Sestaveni pri stavbe obrazu ==============================================================

class PackageError(RuntimeError):
    """Stavba obrazu nesmi pokracovat."""


def library_version(header: Path) -> str:
    text = Path(header).read_text(encoding="utf-8")
    parts = []
    for part in ("MAJOR", "MINOR", "PATCH"):
        match = re.search(rf"#define ITHACA_LIB_VERSION_{part} (\d+)", text)
        if match is None:
            raise PackageError(f"verze knihovny: v {header} chybi {part}")
        parts.append(match.group(1))
    return ".".join(parts)


#: Licencni texty cizich knihoven zakompilovanych v programu: (cesta ve zdrojich knihovny, cesta v baliku).
#: libssh (LGPL-2.1) je v programu staticky - balik nese jeji licenci a README.txt postup, jak si
#: program sestavit s vlastni verzi libssh. Stejny seznam ma deploy/build-windows-client.ps1.
LICENSE_FILES = (
    ("3rd-party/libssh/COPYING", "licenses/libssh/COPYING"),
    ("3rd-party/libssh/BSD", "licenses/libssh/BSD"),
    ("3rd-party/libssh/AUTHORS", "licenses/libssh/AUTHORS"),
    ("3rd-party/mbedtls/LICENSE", "licenses/mbedtls/LICENSE"),
    ("3rd-party/nlohmann_json/LICENSE.MIT", "licenses/nlohmann_json/LICENSE.MIT"),
)


def license_files(library_source: Path) -> list[tuple[str, bytes]]:
    """Licencni texty ze zdroju knihovny; chybejici = chyba stavby (balik bez licence nesmi vzniknout)."""
    files = []
    for source, target in LICENSE_FILES:
        path = Path(library_source) / source
        if not path.is_file():
            raise PackageError(f"ve zdrojich knihovny chybi licence {source}")
        files.append((target, path.read_bytes()))
    return files


def readme_text(template: str, *, version: str, system_label: str, commit: str, program: str,
                requirements: str) -> str:
    return (template.replace("{version}", version).replace("{system}", system_label)
            .replace("{commit}", commit).replace("{program}", program).replace("{requirements}", requirements))


def linux_requirements(glibc: str) -> str:
    return (f"Linux with glibc {glibc} or newer and the system PAM library\n"
            "(libpam.so.0 - present in common distributions; it checks the account password for exec).\n"
            "libstdc++, libgcc and libssh are compiled into the program.")


def _add_bytes(archive: tarfile.TarFile, name: str, data: bytes, mode: int, mtime: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.mtime = mtime
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    archive.addfile(info, io.BytesIO(data))


def package_linux(out: Path, program: Path, readme: str, licenses: list[tuple[str, bytes]], *, version: str,
                  commit: str, arch: str, glibc: str, mtime: int) -> str:
    """tar.gz: slozka apssh-<verze>-<commit7>-linux-<arch>/ s jedinym programem, README.txt a licencemi."""
    stem = f"apssh-{version}-{commit[:7]}-linux-{arch}"
    name = f"{stem}.tar.gz"
    text = readme_text(readme, version=version, system_label=f"Linux {arch}", commit=commit, program="./apssh",
                       requirements=linux_requirements(glibc))
    with tarfile.open(out / name, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        _add_bytes(archive, f"{stem}/apssh", Path(program).read_bytes(), 0o755, mtime)
        _add_bytes(archive, f"{stem}/README.txt", text.encode("utf-8"), 0o644, mtime)
        for target, data in licenses:
            _add_bytes(archive, f"{stem}/{target}", data, 0o644, mtime)
    return name


def take_windows(dist: Path, out: Path, commit: str) -> dict | None:
    """Sestaveni pro Windows z dist/ (build-windows-client.ps1). Jiny commit = chyba stavby."""
    info_path = Path(dist) / WINDOWS_INFO
    if not info_path.is_file():
        return None
    info = json.loads(info_path.read_text(encoding="utf-8-sig"))
    if info.get("library_commit") != commit:
        raise PackageError(f"dist/{WINDOWS_INFO}: sestaveno z commitu knihovny {info.get('library_commit')!r}, "
                           f"obraz stavi {commit!r} - spust znovu deploy/build-windows-client.ps1 "
                           f"nebo soubory z dist/ odstran")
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
            "built_at": str(info.get("built_at", "")), "glibc": ""}


def package(out: Path, program: Path, readme_template: Path, library_source: Path, commit: str,
            glibc: str, dist: Path | None, arch: str | None = None, now: int | None = None) -> dict:
    """Cela slozka stazeni: program pro Linux, prevzate sestaveni pro Windows, manifest."""
    if not _COMMIT.fullmatch(commit):
        raise PackageError(f"commit knihovny neni 40 hex: {commit!r}")
    now = int(time.time()) if now is None else now
    built_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    arch = arch or {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine())
    if f"linux-{arch}" not in SYSTEMS:
        raise PackageError(f"nezname procesorove architektury: {arch}")
    version = library_version(Path(library_source) / "include" / "ithaca" / "core" / "version.h")
    licenses = license_files(library_source)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    template = Path(readme_template).read_text(encoding="utf-8")
    files = []
    windows = take_windows(dist, out, commit) if dist is not None else None
    if windows is not None:
        files.append(windows)
    name = package_linux(out, program, template, licenses, version=version, commit=commit, arch=arch,
                         glibc=glibc, mtime=now)
    files.append({"file": name, "system": f"linux-{arch}", "size": (out / name).stat().st_size,
                  "sha256": sha256_of(out / name), "library_commit": commit, "version": version,
                  "built_at": built_at, "glibc": glibc})
    manifest = {"library_commit": commit, "version": version, "built_at": built_at, "files": files}
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="downloads.py", description="Slozka stazeni pro obraz relay.")
    sub = parser.add_subparsers(dest="command", required=True)
    pack = sub.add_parser("package")
    pack.add_argument("--out", type=Path, required=True)
    pack.add_argument("--program", type=Path, required=True)
    pack.add_argument("--readme", type=Path, required=True)
    pack.add_argument("--library-source", type=Path, required=True)
    pack.add_argument("--library-commit", required=True)
    pack.add_argument("--glibc", required=True)
    pack.add_argument("--dist", type=Path)
    arguments = parser.parse_args(argv)
    try:
        manifest = package(arguments.out, arguments.program, arguments.readme, arguments.library_source,
                           arguments.library_commit, arguments.glibc, arguments.dist)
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
