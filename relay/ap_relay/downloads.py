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
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.hazmat.primitives import serialization as _crypto_serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _Ed25519PrivateKey,
        Ed25519PublicKey as _Ed25519PublicKey,
    )
    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - stage 1 obrazu bez nainstalovaneho wheelu cryptography
    _HAS_CRYPTOGRAPHY = False

MANIFEST = "manifest.json"
#: Jmeno souboru ke stazeni: jedna slozka cesty, zadne `..`, zadne lomitko.
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ED25519_SIG_HEX = re.compile(r"[0-9a-f]{128}")
_SHARED_LIB_NAME = re.compile(r"lib[A-Za-z0-9._+-]+\.so(?:\.[0-9]+)*")
#: Magicka paticka Android APK Signing Block v2/v3 (16 ASCII bajtu tesne pred Central Directory).
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
#: Identifikatory bloku podpisu APK Signature Scheme v2, v3 a v3.1.
APK_SIG_SCHEME_IDS = frozenset({0x7109871A, 0xF05368C0, 0x1B93AD61})
#: Fixni ASN.1 DER hlavicky (RFC 8410) pro 32B Ed25519 seed (PKCS#8) a verejny klic (SPKI).
_ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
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
    ed25519_sig: str = ""


@dataclass(frozen=True)
class Downloads:
    library_commit: str
    version: str
    built_at: str
    files: tuple[DownloadFile, ...]
    apps_commit: str = ""
    apchat_version: str = ""
    ed25519_pubkey: str = ""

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


def generate_ed25519_seed() -> bytes:
    """Vygeneruj 32B nahodny soukromy seed Ed25519."""
    return os.urandom(32)


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Odvoz 32B verejny klic Ed25519 z 32B soukromeho seedu (`cryptography`, fallback `openssl`)."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed musi mit 32 bajtu")
    raw_seed = bytes(seed)
    if _HAS_CRYPTOGRAPHY:
        priv = _Ed25519PrivateKey.from_private_bytes(raw_seed)
        return priv.public_key().public_bytes(
            _crypto_serialization.Encoding.Raw,
            _crypto_serialization.PublicFormat.Raw,
        )
    with tempfile.TemporaryDirectory() as tmp:
        key_file = Path(tmp) / "key.der"
        key_file.write_bytes(_ED25519_PKCS8_PREFIX + raw_seed)
        spki = subprocess.check_output(
            ["openssl", "pkey", "-inform", "DER", "-in", str(key_file), "-pubout", "-outform", "DER"],
            stderr=subprocess.DEVNULL,
        )
    if len(spki) != len(_ED25519_SPKI_PREFIX) + 32 or not spki.startswith(_ED25519_SPKI_PREFIX):
        raise PackageError("openssl nevratil ocekavany 32B Ed25519 verejny klic")
    return spki[len(_ED25519_SPKI_PREFIX):]


def ed25519_sign(seed: bytes, data: bytes) -> bytes:
    """Podepis bajty `data` pomoci 32B Ed25519 seedu; vrati 64B podpis."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed musi mit 32 bajtu")
    raw_seed = bytes(seed)
    if _HAS_CRYPTOGRAPHY:
        return _Ed25519PrivateKey.from_private_bytes(raw_seed).sign(data)
    with tempfile.TemporaryDirectory() as tmp:
        key_file = Path(tmp) / "key.der"
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        key_file.write_bytes(_ED25519_PKCS8_PREFIX + raw_seed)
        msg_file.write_bytes(data)
        subprocess.check_call(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key_file), "-keyform", "DER",
             "-rawin", "-in", str(msg_file), "-out", str(sig_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        sig = sig_file.read_bytes()
    if len(sig) != 64:
        raise PackageError("openssl nevratil 64B Ed25519 podpis")
    return sig


def ed25519_verify(public_key: bytes, signature: bytes, data: bytes) -> bool:
    """Kryptograficky over 64B Ed25519 podpis `signature` nad `data` klicem `public_key` (32 B)."""
    if (not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32
            or not isinstance(signature, (bytes, bytearray)) or len(signature) != 64):
        return False
    raw_pub, raw_sig = bytes(public_key), bytes(signature)
    if _HAS_CRYPTOGRAPHY:
        try:
            _Ed25519PublicKey.from_public_bytes(raw_pub).verify(raw_sig, data)
            return True
        except (_CryptoInvalidSignature, ValueError):
            return False
    with tempfile.TemporaryDirectory() as tmp:
        pub_file = Path(tmp) / "pub.der"
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        pub_file.write_bytes(_ED25519_SPKI_PREFIX + raw_pub)
        msg_file.write_bytes(data)
        sig_file.write_bytes(raw_sig)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_file), "-keyform", "DER",
             "-rawin", "-in", str(msg_file), "-sigfile", str(sig_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        return proc.returncode == 0


def _canonical_manifest_payload(data: dict) -> bytes:
    """Kanonicky JSON otisk metadat manifestu pro Ed25519 podpis manifestu (H-07)."""
    files_payload = []
    for entry in data.get("files", []):
        if isinstance(entry, dict):
            files_payload.append({
                "file": _text(entry, "file"),
                "system": _text(entry, "system"),
                "size": entry.get("size"),
                "sha256": _text(entry, "sha256"),
                "library_commit": _text(entry, "library_commit"),
                "apps_commit": _text(entry, "apps_commit"),
                "ed25519_sig": _text(entry, "ed25519_sig").lower(),
            })
    canonical = {
        "domain": "ap-relay-download-manifest-v1",
        "library_commit": _text(data, "library_commit"),
        "apps_commit": _text(data, "apps_commit"),
        "version": _text(data, "version"),
        "apchat_version": _text(data, "apchat_version"),
        "built_at": _text(data, "built_at"),
        "ed25519_pubkey": _text(data, "ed25519_pubkey").lower(),
        "files": files_payload,
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _read_sig_sidecar(sig_path: Path, root: Path) -> bytes | None:
    """Nacti `<soubor>.sig` (64 syrovych bajtu nebo 128 hex znaku); neplatny / symlink = None."""
    if sig_path.is_symlink() or not sig_path.is_file() or sig_path.resolve().parent != root:
        return None
    try:
        if sig_path.stat().st_size > 512:
            return None
        raw = sig_path.read_bytes()
    except OSError:
        return None
    if len(raw) == 64:
        return raw
    try:
        hex_text = raw.decode("ascii").strip().lower()
    except UnicodeDecodeError:
        return None
    if _ED25519_SIG_HEX.fullmatch(hex_text):
        return bytes.fromhex(hex_text)
    return None


def verify_apk_signing_block(path: Path) -> None:
    """Over, ze `.apk` je platny ZIP archiv obsahujici Android APK Signing Block v2/v3 (`APK Sig Block 42`, H-08)."""
    try:
        data = Path(path).read_bytes()
    except OSError as error:
        raise PackageError(f"{path.name}: nelze precist APK") from error
    if len(data) < 54 or data[:4] != b"PK\x03\x04":
        raise PackageError(f"{path.name}: neni platny ZIP/APK archiv (chybi PK hlavicka)")

    max_comment = min(len(data) - 22, 65535)
    eocd_offset = -1
    for comment_len in range(max_comment + 1):
        candidate = len(data) - 22 - comment_len
        if data[candidate:candidate + 4] == b"PK\x05\x06":
            actual_comment = struct.unpack_from("<H", data, candidate + 20)[0]
            if actual_comment == comment_len:
                eocd_offset = candidate
                break
    if eocd_offset < 0:
        raise PackageError(f"{path.name}: neplatny APK archiv (chybi ZIP EOCD zaznam)")

    _magic, disk_no, cd_disk, _disk_entries, total_entries, cd_size, cd_offset, _comment_len = (
        struct.unpack_from("<4sHHHHIIH", data, eocd_offset)
    )
    if (disk_no != 0 or cd_disk != 0 or total_entries < 1 or cd_size < 46
            or cd_offset < 32 or cd_offset + cd_size != eocd_offset):
        raise PackageError(f"{path.name}: poskozena ZIP Central Directory v APK")
    if data[cd_offset:cd_offset + 4] != b"PK\x01\x02":
        raise PackageError(f"{path.name}: Central Directory v APK nezacina PK\\x01\\x02")

    if data[cd_offset - 16:cd_offset] != APK_SIG_BLOCK_MAGIC:
        raise PackageError(f"{path.name}: nepodepsane APK (chybi APK Sig Block 42 v2/v3)")
    footer_size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    if footer_size < 24 or footer_size > cd_offset - 8:
        raise PackageError(f"{path.name}: neplatna velikost APK Sig Block 42")
    block_start = cd_offset - 8 - footer_size
    if block_start < 30:
        raise PackageError(f"{path.name}: APK Sig Block 42 zasahuje do ZIP hlavicky")
    header_size = struct.unpack_from("<Q", data, block_start)[0]
    if header_size != footer_size:
        raise PackageError(f"{path.name}: neshoda hlavicky a paticky APK Sig Block 42")

    pairs = memoryview(data)[block_start + 8:cd_offset - 24]
    pos = 0
    found_v2_or_v3 = False
    while pos < len(pairs):
        if pos + 8 > len(pairs):
            raise PackageError(f"{path.name}: useknuty par v APK Sig Block 42")
        pair_len = struct.unpack_from("<Q", pairs, pos)[0]
        pos += 8
        if pair_len <= 4 or pair_len > len(pairs) - pos:
            raise PackageError(f"{path.name}: neplatna delka paru v APK Sig Block 42")
        scheme_id = struct.unpack_from("<I", pairs, pos)[0]
        value_len = pair_len - 4
        if scheme_id in APK_SIG_SCHEME_IDS and value_len >= 16:
            found_v2_or_v3 = True
        pos += pair_len
    if not found_v2_or_v3:
        raise PackageError(f"{path.name}: APK Sig Block 42 neobsahuje podpis APK Signature Scheme v2/v3")


def load(directory: Path, *, trusted_public_key: str = "") -> Downloads:
    """Manifest ze slozky; pri nastavenem `trusted_public_key` nebo pritomnosti `.sig` / `ed25519_pubkey`
    kryptograficky overi SHA-256 i Ed25519 podpis kazdeho souboru a odmitne podvrzene ci nepodepsane (H-07)."""
    directory = Path(directory)
    cfg_pubkey = trusted_public_key.strip().lower()
    if cfg_pubkey and not _SHA256.fullmatch(cfg_pubkey):
        return EMPTY
    try:
        data = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return EMPTY
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        return EMPTY
    root = directory.resolve()

    manifest_pubkey = _text(data, "ed25519_pubkey").strip().lower()
    manifest_sig_hex = _text(data, "ed25519_manifest_sig").strip().lower()
    any_entry_sig = any(isinstance(item, dict) and bool(_text(item, "ed25519_sig").strip())
                        for item in data["files"])
    any_sidecar_sig = any(True for _ in directory.glob("*.sig"))
    require_signatures = bool(
        cfg_pubkey or manifest_pubkey or manifest_sig_hex or any_entry_sig or any_sidecar_sig
    )

    if cfg_pubkey:
        if manifest_pubkey and manifest_pubkey != cfg_pubkey:
            return EMPTY
        active_pubkey_hex = cfg_pubkey
    elif require_signatures:
        if not _SHA256.fullmatch(manifest_pubkey):
            return EMPTY
        active_pubkey_hex = manifest_pubkey
    else:
        active_pubkey_hex = ""

    active_pubkey_bytes = bytes.fromhex(active_pubkey_hex) if active_pubkey_hex else b""
    if require_signatures and manifest_sig_hex:
        if (not _ED25519_SIG_HEX.fullmatch(manifest_sig_hex)
                or not ed25519_verify(
                    active_pubkey_bytes,
                    bytes.fromhex(manifest_sig_hex),
                    _canonical_manifest_payload(data),
                )):
            return EMPTY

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
        if name.endswith(".apk") or system.startswith("android"):
            try:
                verify_apk_signing_block(path)
            except PackageError:
                continue

        verified_sig_hex = ""
        if require_signatures:
            entry_sig_hex = _text(entry, "ed25519_sig").strip().lower()
            sidecar_path = directory / f"{name}.sig"
            sidecar_present = sidecar_path.exists() or sidecar_path.is_symlink()
            sidecar_bytes = _read_sig_sidecar(sidecar_path, root) if sidecar_present else None
            if sidecar_present and sidecar_bytes is None:
                continue
            if entry_sig_hex:
                if not _ED25519_SIG_HEX.fullmatch(entry_sig_hex):
                    continue
                if sidecar_bytes is not None and sidecar_bytes.hex() != entry_sig_hex:
                    continue
                sig_bytes = bytes.fromhex(entry_sig_hex)
            elif sidecar_bytes is not None:
                sig_bytes = sidecar_bytes
            else:
                continue
            try:
                payload_bytes = path.read_bytes()
            except OSError:
                continue
            if not ed25519_verify(active_pubkey_bytes, sig_bytes, payload_bytes):
                continue
            verified_sig_hex = sig_bytes.hex()

        files.append(DownloadFile(file=name, system=system, size=size, sha256=sha256, library_commit=commit,
                                  version=_text(entry, "version"), built_at=_text(entry, "built_at"),
                                  glibc=_text(entry, "glibc"), path=path, programs=tuple(programs),
                                  apps_commit=apps_commit, apchat_version=_text(entry, "apchat_version"),
                                  ed25519_sig=verified_sig_hex))
    if not files:
        return EMPTY
    files.sort(key=lambda item: (SYSTEMS.index(item.system), item.file))
    apps_commit = _text(data, "apps_commit")
    return Downloads(library_commit=_text(data, "library_commit"), version=_text(data, "version"),
                     built_at=_text(data, "built_at"), files=tuple(files),
                     apps_commit=apps_commit if _COMMIT.fullmatch(apps_commit) else "",
                     apchat_version=_text(data, "apchat_version"),
                     ed25519_pubkey=active_pubkey_hex)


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
    """Deterministicky tar.gz (PAX + gzip mtime=0, L-11): apssh, apchat, volitelna libssh.so*, README.txt a licence."""
    shared = sorted(_validated_shared_libs(apps.shared_libs), key=lambda item: item.name)
    shared_names = {item.name for item in shared}
    shared_libssh = any("ssh" in item.name for item in shared)
    stem = f"apssh-{version}-{commit[:7]}-linux-{arch}"
    name = f"{stem}.tar.gz"
    text = readme_text(readme, version=version, system_label=f"Linux {arch}", commit=commit,
                       requirements=linux_requirements(glibc, shared_libssh=shared_libssh),
                       apchat_version=apchat_version_text, apps_commit=apps.commit, values=LINUX_README)
    if re.search(r"\{[a-z_]+\}", text):
        raise PackageError("README.txt: nevyplnene misto " + re.search(r"\{[a-z_]+\}", text).group(0))
    with open(out / name, "wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
            with tarfile.open(mode="w", fileobj=gz_fh, format=tarfile.PAX_FORMAT) as archive:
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
                for target, data in sorted(licenses, key=lambda item: item[0]):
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
    """Android APK z dist/ (apchat-android.apk a/nebo apssh-android.apk) s tvrdou kontrolou H-08.

    Kazde APK v dist/ MUSI mit odpovidajici metadata JSON (shoda commitu a SHA-256)
    a platny kryptograficky blok podpisu APK Signature Scheme v2/v3 (`APK Sig Block 42`).
    Libovolne neevidovane nebo nepodepsane `*.apk` v dist/ zpusobi okamzitou chybu stavby.
    """
    dist_dir = Path(dist)
    if not dist_dir.is_dir():
        return []
    root = dist_dir.resolve()
    entries: list[dict] = []
    claimed_apks: set[str] = set()
    for program, default_apk, info_name in ANDROID_APKS:
        info_path = dist_dir / info_name
        default_source = dist_dir / default_apk
        if not info_path.is_file():
            if default_source.exists() or default_source.is_symlink():
                raise PackageError(
                    f"dist/{default_apk}: chybi povinny zaznam metadat a SHA-256 dist/{info_name} (H-08)"
                )
            continue
        try:
            info = json.loads(info_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as error:
            raise PackageError(f"dist/{info_name}: neplatny JSON metadat APK") from error
        if not isinstance(info, dict):
            raise PackageError(f"dist/{info_name}: metadata APK musi byt objekt JSON")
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
        expected_sha = info.get("sha256", "")
        if not isinstance(expected_sha, str) or not _SHA256.fullmatch(expected_sha):
            raise PackageError(f"dist/{info_name}: chybi platny 64-hex SHA-256 otisk")
        source = dist_dir / name
        if source.is_symlink() or not source.is_file() or source.resolve().parent != root:
            raise PackageError(f"dist/{name} chybi")
        actual_size = source.stat().st_size
        if "size" in info:
            expected_size = info["size"]
            if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size != actual_size:
                raise PackageError(f"dist/{name}: velikost nesouhlasi s {info_name}")
        digest = sha256_of(source)
        if digest != expected_sha:
            raise PackageError(f"dist/{name}: SHA-256 nesouhlasi s {info_name}")
        verify_apk_signing_block(source)
        claimed_apks.add(name)
        shutil.copyfile(source, out / name)
        if (dist_dir / f"{name}.sig").is_file() and not (dist_dir / f"{name}.sig").is_symlink():
            shutil.copyfile(dist_dir / f"{name}.sig", out / f"{name}.sig")
        entries.append({
            "file": name, "system": "android-arm64", "size": actual_size,
            "sha256": digest, "library_commit": commit,
            "version": str(info.get("version", version)),
            "built_at": str(info.get("built_at", built_at)), "glibc": "",
            "programs": [program], "apps_commit": apps_commit,
            "apchat_version": str(info.get("apchat_version",
                                           apchat_version_text if program == "apchat" else "")),
        })
    for extra_apk in sorted(dist_dir.glob("*.apk")):
        if extra_apk.name not in claimed_apks:
            raise PackageError(
                f"dist/{extra_apk.name}: neevidovany APK soubor bez odpovidajicich metadat JSON (H-08)"
            )
    return entries


def _load_signing_seed(path: Path) -> bytes:
    """Nacti 32B Ed25519 soukromy seed ze souboru (32 syrovych bajtu nebo 64 hex znaku)."""
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise PackageError(f"nelze precist podpisovy klic {path}") from error
    if len(raw) == 32:
        return raw
    try:
        text = raw.decode("ascii").strip().lower()
    except UnicodeDecodeError as error:
        raise PackageError(f"podpisovy klic {path} nema 32 bajtu ani 64 hex znaku") from error
    if not _SHA256.fullmatch(text):
        raise PackageError(f"podpisovy klic {path} musi mit 32 bajtu nebo 64 hex znaku")
    return bytes.fromhex(text)


def _normalize_arch(arch: str | None) -> str:
    raw = (arch or platform.machine()).strip().lower()
    return {"amd64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64"}.get(raw, raw)


def package(out: Path, readme_template: Path, library_source: Path, commit: str,
            glibc: str, dist: Path | None, apps: Apps, arch: str | None = None,
            now: int | None = None, *, signing_key: bytes | None = None,
            signing_pubkey: str = "", auto_attest: bool = False) -> dict:
    """Cela slozka stazeni: balik pro Linux (apssh + apchat), prevzate sestaveni pro Windows a Android, manifest."""
    if not _COMMIT.fullmatch(commit):
        raise PackageError(f"commit knihovny neni 40 hex: {commit!r}")
    if not _COMMIT.fullmatch(apps.commit):
        raise PackageError(f"commit aplikaci neni 40 hex: {apps.commit!r}")
    if now is None:
        sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
        now = int(sde) if sde.isdigit() else int(time.time())
    built_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    arch = _normalize_arch(arch)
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
        if dist is not None and (Path(dist) / f"{windows['file']}.sig").is_file():
            shutil.copyfile(Path(dist) / f"{windows['file']}.sig", out / f"{windows['file']}.sig")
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

    manifest: dict[str, object] = {
        "library_commit": commit, "version": version, "built_at": built_at,
        "apps_commit": apps.commit, "apchat_version": apchat_version_text, "files": files,
    }

    active_seed = signing_key
    clean_pubkey = signing_pubkey.strip().lower()
    if clean_pubkey and not _SHA256.fullmatch(clean_pubkey):
        raise PackageError("signing_pubkey musi byt 64 hex znaku (Ed25519)")
    if active_seed is None and auto_attest and not clean_pubkey:
        active_seed = generate_ed25519_seed()

    if active_seed is not None:
        pub_hex = ed25519_public_key_from_seed(active_seed).hex()
        if clean_pubkey and clean_pubkey != pub_hex:
            raise PackageError("signing_pubkey nesouhlasi s dodanym Ed25519 soukromym klicem")
        for entry in files:
            artifact_path = out / entry["file"]
            artifact_bytes = artifact_path.read_bytes()
            if hashlib.sha256(artifact_bytes).hexdigest() != entry["sha256"]:
                raise PackageError(f"{entry['file']}: selhala kontrola integrity SHA-256")
            sig_bytes = ed25519_sign(active_seed, artifact_bytes)
            (out / f"{entry['file']}.sig").write_bytes(sig_bytes)
            entry["ed25519_sig"] = sig_bytes.hex()
        manifest["ed25519_pubkey"] = pub_hex
        manifest["ed25519_manifest_sig"] = ed25519_sign(
            active_seed, _canonical_manifest_payload(manifest)
        ).hex()
    elif clean_pubkey:
        root = out.resolve()
        pub_bytes = bytes.fromhex(clean_pubkey)
        for entry in files:
            artifact_path = out / entry["file"]
            sig_bytes = _read_sig_sidecar(out / f"{entry['file']}.sig", root)
            if sig_bytes is None:
                raise PackageError(f"{entry['file']}: chybi platny podpis {entry['file']}.sig")
            if not ed25519_verify(pub_bytes, sig_bytes, artifact_path.read_bytes()):
                raise PackageError(f"{entry['file']}: neplatny Ed25519 podpis {entry['file']}.sig")
            entry["ed25519_sig"] = sig_bytes.hex()
        manifest["ed25519_pubkey"] = clean_pubkey

    (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    verified = load(out, trusted_public_key=str(manifest.get("ed25519_pubkey", "")))
    if len(verified.files) != len(files):
        raise PackageError("overeni zabalenych artefaktu proti manifest.json selhalo")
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
    pack.add_argument("--arch", default=None, help="cilova architektura (x86_64 / aarch64 / amd64 / arm64)")
    pack.add_argument("--dist", type=Path)
    pack.add_argument("--signing-key-file", type=Path, default=None,
                      help="32B/64-hex Ed25519 soukromy klic pro podpis artefaktu a manifestu")
    pack.add_argument("--signing-pubkey", default="",
                      help="64-hex Ed25519 verejny klic pro overeni predem dodanych .sig souboru")
    pack.add_argument("--auto-attest", action="store_true",
                      help="vygeneruj efemerni Ed25519 build-attestation klic, pokud neni dodan externi podpis")
    arguments = parser.parse_args(argv)
    try:
        seed = (_load_signing_seed(arguments.signing_key_file)
                if arguments.signing_key_file is not None and arguments.signing_key_file.is_file()
                else None)
        manifest = package(arguments.out, arguments.readme, arguments.library_source,
                           arguments.library_commit, arguments.glibc, arguments.dist,
                           Apps(arguments.apps_source, arguments.apps_commit,
                                arguments.apssh_program, arguments.apchat_program,
                                tuple(arguments.shared_libs),
                                arguments.apchat_helper_program),
                           arch=arguments.arch,
                           signing_key=seed,
                           signing_pubkey=arguments.signing_pubkey,
                           auto_attest=arguments.auto_attest)
    except PackageError as error:
        print(f"CHYBA: {error}", file=sys.stderr)
        return 1
    if manifest.get("ed25519_pubkey"):
        print(f"ed25519 pubkey: {manifest['ed25519_pubkey']}")
    for entry in manifest["files"]:
        print(f"ke stazeni: {entry['file']} ({entry['system']}, {entry['size']} B, sha256 {entry['sha256']})")
    if not any(entry["system"].startswith("windows") for entry in manifest["files"]):
        print("pozn.: sestaveni pro Windows v dist/ neni - stranka nabidne jen Linux")
    return 0


if __name__ == "__main__":
    sys.exit(main())
