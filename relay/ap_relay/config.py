"""Konfigurace relay: plochy JSON ze slozky conf.d a tajemstvi z promennych prostredi.

@component relay
@purpose Nacte conf.d/*.json (plochy tvar A2, zvyklost access-manageru) a tajemstvi jen z prostredi.
@depends -

Fragmenty `conf.d/*.json` se ctou serazene podle jmena a scitaji; stejny klic
s jinou hodnotou ve dvou souborech zavira start (jako access-manager).
Neznamy klic take - preklep v konfiguraci se ma ukazat hned, ne v provozu.
Tajemstvi v konfiguraci nikdy nejsou; jdou jen z prostredi a chybejici
promenna zastavi start s jejim jmenem.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import __version__

#: Jmena promennych prostredi s tajemstvim (CFG, cast S).
ENV_SERVICE_KEY = "AP_RELAY_SERVICE_KEY"        # X25519 soukromy klic sluzby, base64 32 B
ENV_SMTP_PASSWORD = "AP_RELAY_SMTP_PASSWORD"
ENV_PROXY_SECRET = "AP_RELAY_PROXY_SECRET"      # hodnota hlavicky X-Ap-Proxy
ENV_REDIS_PASSWORD = "AP_RELAY_REDIS_PASSWORD"
ENV_TOTP_KEY = "AP_RELAY_TOTP_KEY"              # AES-256-GCM pro tajemstvi TOTP, base64 32 B
ENV_DOWNLOAD_PUBKEY = "AP_RELAY_DOWNLOAD_PUBKEY"  # volitelny 64-hex Ed25519 verejny klic vydavatele baliku

ALL_SECRETS = (ENV_SERVICE_KEY, ENV_SMTP_PASSWORD, ENV_PROXY_SECRET, ENV_REDIS_PASSWORD, ENV_TOTP_KEY)
# Heslo SMTP muze byt prazdne: bez smtp.username se k poste nikdo neprihlasuje (viz build_config).
OPTIONAL_SECRETS = (ENV_SMTP_PASSWORD,)

_REALM_KEY = re.compile(
    r"realm\.([a-z][a-z0-9-]{0,31})\.(slots_total|locked|client_role_applications|contacts_enabled|max_devices)"
)
#: Vychozi strop poctu zarizeni na jeden ucet v realmu (CDDL devices_status: 1..64).
DEFAULT_MAX_DEVICES = 64
_REALM_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")
_NODE = re.compile(r"[a-z0-9]{1,16}")
_VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}")
_APPLICATION = re.compile(r"[a-z][a-z0-9]{0,31}")
_ED25519_PUBKEY_HEX = re.compile(r"[0-9a-fA-F]{64}")

#: Pomocna aplikace prime cesty (vyhrazene jmeno protokolu, ne aplikace). Zarizeni s roli `client`
#: ji prijima, kdyz prijima aspon jednu aplikaci - stejne pravidlo jako fasada zarizeni v knihovne.
DIRECT_HELPER = "direct"

#: Vychozi hodnoty vsech znamych klicu (jine klice konfigurace nezna).
DEFAULTS: dict[str, object] = {
    "node": "1",
    "public_host": "relay.example.org",
    "listen": "0.0.0.0:23101",
    "console.listen": "0.0.0.0:23100",
    # STUN (UDP) pro prostup NATem: adresa, na ktere relay odpovida; "" = vypnuto. Ven vede jen,
    # kdyz ho spousteci skript kontejneru zverejni.
    "stun.listen": "0.0.0.0:3478",
    "console.secure_cookie": False,
    "console.session_minutes": 60,
    "minimum_client_version": "",
    "redis.socket": "/ipc/redis.sock",
    "redis.url": "",
    "redis.username": "ap-relay",
    "smtp.host": "",
    "smtp.port": 587,
    "smtp.starttls": True,
    "smtp.username": "",
    "smtp.sender": "",
    "smtp.timeout_seconds": 20,
    "log.level": "info",
    "log.stream_lines": 10000,
    "audit.retention_days": 30,
    "admin.realm": "ap",
    "admin.name": "relay-admin",
    # Aplikace, jejichz relace smi mirit na zarizeni s roli `client` (seznam jmen aplikaci; vychozi
    # zadna). Neni-li prazdny, relay pridava vyhrazenou pomocnou aplikaci `direct` (prima cesta).
    "connect.client_role_applications": [],
    # Programy ke stazeni pribalene v obrazu (manifest.json); chybejici slozka = nic ke stazeni.
    "download.directory": "/opt/ap/download",
    # Volitelny 64-hex Ed25519 verejny klic vydavatele pro kryptograficke overeni baliku ke stazeni (H-07).
    "download.signing_public_key": "",
    # Strop poctu kontaktu (hran v `contact_edges`) na jeden ucet (contacts.md kap. 4).
    "contacts.max_edges": 512,
    # Mobilni push probuzeni je v produkci vychoze vypnute a odlozene do v1.1 (H-06).
    "push.enabled": False,
}

_KEY_ALIASES: dict[str, str] = {
    "push_enabled": "push.enabled",
    "download_signing_public_key": "download.signing_public_key",
}


class ConfigError(ValueError):
    """Konfigurace nebo prostredi nedovoli start."""


@dataclass(frozen=True)
class RealmSettings:
    """Realm z konfigurace. Pocet slotu a zamek pak meni spravce v konzoli
    (hodnoty v Redisu maji prednost - konfigurace dava jen vychozi stav)."""

    name: str
    slots_total: int = 256
    locked: bool = False
    #: Aplikace pro roli `client` jen v tomto realmu; None = plati globalni `connect.client_role_applications`.
    client_role_applications: tuple[str, ...] | None = None
    #: Zda jsou v realmu povoleny kontakty (pozvanky, hrany kontaktu, skupiny).
    contacts_enabled: bool = False
    #: Nejvetsi povoleny pocet zarizeni na jeden ucet v tomto realmu (1..64; vychozi 64).
    max_devices: int = DEFAULT_MAX_DEVICES


@dataclass(frozen=True)
class Secrets:
    """Tajemstvi z prostredi. Nikdy se nelogují ani nevypisuji."""

    service_key: bytes = b""
    smtp_password: str = ""
    proxy_secret: str = ""
    redis_password: str = ""
    totp_key: bytes = b""

    def __repr__(self) -> str:  # zadne tajemstvi ve vypisu objektu
        return "Secrets(<skryto>)"


@dataclass(frozen=True)
class RelayConfig:
    """Platna konfigurace relay."""

    values: Mapping[str, object]
    realms: tuple[RealmSettings, ...]
    secrets: Secrets

    def __getitem__(self, key: str):
        canonical = _KEY_ALIASES.get(key, key)
        return self.values[canonical]

    @property
    def node(self) -> str:
        return str(self.values["node"])

    @property
    def relay_version(self) -> str:
        return __version__

    @property
    def client_role_applications(self) -> frozenset[str]:
        """Aplikace, jejichz relace smi mirit na zarizeni s roli `client` (vcetne pomocne `direct`)."""
        applications = frozenset(self.values["connect.client_role_applications"])
        return applications | {DIRECT_HELPER} if applications else applications

    def client_role_applications_for(self, realm: str) -> frozenset[str]:
        """Aplikace pro roli `client` v realmu: `realm.<jmeno>.client_role_applications`, jinak globalni seznam."""
        settings = self.realm(realm)
        if settings is None or settings.client_role_applications is None:
            return self.client_role_applications
        applications = frozenset(settings.client_role_applications)
        return applications | {DIRECT_HELPER} if applications else applications

    @property
    def minimum_client_version(self) -> str:
        explicit = str(self.values["minimum_client_version"])
        if explicit:
            return explicit
        major, minor, _patch = __version__.split(".")
        return f"{major}.{minor}.0"

    @property
    def contacts_max_edges(self) -> int:
        return int(self.values["contacts.max_edges"])

    @property
    def push_enabled(self) -> bool:
        """Je povoleno mobilni push probuzeni (v produkci vychoze False, odlozeno do v1.1)?"""
        return bool(self.values["push.enabled"])

    @property
    def download_signing_public_key(self) -> str:
        """Volitelny 64-hex Ed25519 verejny klic vydavatele pro overeni stahovanych artefaktu."""
        return str(self.values["download.signing_public_key"])

    def contacts_enabled_for(self, realm: str) -> bool:
        """Jsou v danem realmu povoleny kontakty (`invite_*`, `contact_edges`, `group_edges`)?"""
        settings = self.realm(realm)
        return bool(settings.contacts_enabled) if settings is not None else False

    def max_devices_for(self, realm: str) -> int:
        """Nejvetsi povoleny pocet zarizeni na jeden ucet v realmu (vychozi 64)."""
        settings = self.realm(realm)
        return settings.max_devices if settings is not None else DEFAULT_MAX_DEVICES

    def realm(self, name: str) -> RealmSettings | None:
        for realm in self.realms:
            if realm.name == name:
                return realm
        return None


def _merge(target: dict, fragment: dict, source: str) -> None:
    """Sluc fragment; stejny klic s jinou hodnotou = konflikt (access-manager)."""
    for key, value in fragment.items():
        if key in target and target[key] != value:
            raise ConfigError(
                f"konflikt konfigurace u {key!r} ({source}): {target[key]!r} vs {value!r}"
            )
        target[key] = value


def read_conf_dir(conf_dir: Path) -> dict[str, object]:
    """Precti a secti vsechny `conf_dir/*.json` (ploche objekty)."""
    conf_dir = Path(conf_dir)
    if not conf_dir.is_dir():
        raise ConfigError(f"slozka konfigurace neexistuje: {conf_dir}")
    merged: dict[str, object] = {}
    for path in sorted(conf_dir.glob("*.json")):
        try:
            fragment = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            raise ConfigError(f"neplatny JSON v {path.name}: {error}") from error
        if not isinstance(fragment, dict):
            raise ConfigError(f"{path.name}: konfigurace je plochy objekt JSON")
        for key, value in fragment.items():
            if isinstance(value, dict) or (isinstance(value, list)
                                           and not all(isinstance(item, str) for item in value)):
                raise ConfigError(f"{path.name}: klic {key!r} - plochy tvar, hierarchie teckou "
                                  "(seznam jen z textu)")
        _merge(merged, fragment, path.name)
    return merged


def build_config(raw: Mapping[str, object], secrets: Secrets) -> RelayConfig:
    """Over hodnoty, doplň vychozi a sloz realmy."""
    values = dict(DEFAULTS)
    realms: dict[str, dict] = {}
    seen_canonical: dict[str, object] = {}
    for raw_key, value in raw.items():
        match = _REALM_KEY.fullmatch(raw_key)
        if match:
            realms.setdefault(match.group(1), {})[match.group(2)] = value
            continue
        key = _KEY_ALIASES.get(raw_key, raw_key)
        if key not in DEFAULTS:
            raise ConfigError(f"neznamy klic konfigurace: {raw_key!r}")
        if key in seen_canonical and seen_canonical[key] != value:
            raise ConfigError(f"konflikt konfigurace u {raw_key!r}: {seen_canonical[key]!r} vs {value!r}")
        expected = type(DEFAULTS[key])
        if expected is int and (isinstance(value, bool) or not isinstance(value, int)):
            raise ConfigError(f"{raw_key} musi byt cele cislo")
        if expected is bool and not isinstance(value, bool):
            raise ConfigError(f"{raw_key} musi byt true/false")
        if expected is str and not isinstance(value, str):
            raise ConfigError(f"{raw_key} musi byt text")
        if expected is list and (not isinstance(value, list)
                                 or not all(isinstance(item, str) for item in value)):
            raise ConfigError(f"{raw_key} musi byt seznam textu")
        seen_canonical[key] = value
        values[key] = value

    if not _NODE.fullmatch(str(values["node"])):
        raise ConfigError("node musi odpovidat [a-z0-9]{1,16}")
    if int(values["audit.retention_days"]) < 1:
        raise ConfigError("audit.retention_days musi byt >= 1")
    if int(values["log.stream_lines"]) < 1:
        raise ConfigError("log.stream_lines musi byt >= 1")
    if int(values["console.session_minutes"]) < 1:
        raise ConfigError("console.session_minutes musi byt >= 1")
    if not 1 <= int(values["smtp.port"]) <= 65535:
        raise ConfigError("smtp.port musi byt 1 ... 65535")
    if int(values["smtp.timeout_seconds"]) < 1:
        raise ConfigError("smtp.timeout_seconds musi byt >= 1")
    if not 0 <= int(values["contacts.max_edges"]) <= 100_000:
        raise ConfigError("contacts.max_edges musi byt 0 ... 100 000")
    dl_pubkey = str(values["download.signing_public_key"]).strip()
    if dl_pubkey:
        if not _ED25519_PUBKEY_HEX.fullmatch(dl_pubkey):
            raise ConfigError("download.signing_public_key musi byt 64 hex znaku (Ed25519 verejny klic)")
        values["download.signing_public_key"] = dl_pubkey.lower()
    else:
        values["download.signing_public_key"] = ""
    minimum = str(values["minimum_client_version"])
    if minimum and not _VERSION.fullmatch(minimum):
        raise ConfigError("minimum_client_version ma tvar hlavni.mensi.oprava")
    for application in values["connect.client_role_applications"]:
        if not _APPLICATION.fullmatch(application):
            raise ConfigError(f"connect.client_role_applications: neplatne jmeno aplikace {application!r}")
        if application == DIRECT_HELPER:
            raise ConfigError(f"connect.client_role_applications: {DIRECT_HELPER!r} je vyhrazene jmeno "
                              "(relay ho pridava sam)")
    if not realms:
        realms = {"ap": {}}
    settings = []
    for name in sorted(realms):
        if not _REALM_NAME.fullmatch(name):
            raise ConfigError(f"neplatne jmeno realmu: {name!r}")
        entry = realms[name]
        slots = entry.get("slots_total", 256)
        locked = entry.get("locked", False)
        if isinstance(slots, bool) or not isinstance(slots, int) or not 0 <= slots <= 1_000_000:
            raise ConfigError(f"realm.{name}.slots_total musi byt 0 ... 1 000 000")
        if not isinstance(locked, bool):
            raise ConfigError(f"realm.{name}.locked musi byt true/false")
        applications = entry.get("client_role_applications")
        if applications is not None:
            if not isinstance(applications, list) or not all(isinstance(item, str) for item in applications):
                raise ConfigError(f"realm.{name}.client_role_applications musi byt seznam textu")
            for application in applications:
                if not _APPLICATION.fullmatch(application):
                    raise ConfigError(f"realm.{name}.client_role_applications: neplatne jmeno aplikace {application!r}")
                if application == DIRECT_HELPER:
                    raise ConfigError(f"realm.{name}.client_role_applications: {DIRECT_HELPER!r} je vyhrazene jmeno "
                                      "(relay ho pridava sam)")
            applications = tuple(applications)
        contacts_enabled = entry.get("contacts_enabled", False)
        if not isinstance(contacts_enabled, bool):
            raise ConfigError(f"realm.{name}.contacts_enabled musi byt true/false")
        max_devices = entry.get("max_devices", DEFAULT_MAX_DEVICES)
        if isinstance(max_devices, bool) or not isinstance(max_devices, int) or not 1 <= max_devices <= DEFAULT_MAX_DEVICES:
            raise ConfigError(f"realm.{name}.max_devices musi byt 1 ... {DEFAULT_MAX_DEVICES}")
        settings.append(RealmSettings(name=name, slots_total=slots, locked=locked,
                                      client_role_applications=applications,
                                      contacts_enabled=contacts_enabled,
                                      max_devices=max_devices))
    if len(settings) > 64:
        raise ConfigError("nejvys 64 realmu (realms_response)")
    if values["admin.realm"] not in realms:
        raise ConfigError(f"admin.realm {values['admin.realm']!r} neni mezi realmy")
    if values["smtp.username"] and not secrets.smtp_password:
        raise ConfigError(f"smtp.username je nastaveno, chybi promenna prostredi: {ENV_SMTP_PASSWORD}")
    return RelayConfig(values=values, realms=tuple(settings), secrets=secrets)


def _decode_key(name: str, text: str) -> bytes:
    try:
        key = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ConfigError(f"{name} neni base64") from error
    if len(key) != 32:
        raise ConfigError(f"{name} musi mit 32 bajtu (base64)")
    return key


def load_secrets(environ: Mapping[str, str], required: tuple[str, ...] = ALL_SECRETS) -> Secrets:
    """Tajemstvi z prostredi; chybejici povinna promenna = start selze s jejim jmenem."""
    missing = [name for name in required if name not in OPTIONAL_SECRETS and not environ.get(name)]
    if missing:
        raise ConfigError("chybi promenna prostredi: " + ", ".join(missing))

    def get(name: str) -> str:
        return environ.get(name, "") if name in required else ""

    service_key = get(ENV_SERVICE_KEY)
    totp_key = get(ENV_TOTP_KEY)
    return Secrets(
        service_key=_decode_key(ENV_SERVICE_KEY, service_key) if service_key else b"",
        smtp_password=get(ENV_SMTP_PASSWORD),
        proxy_secret=get(ENV_PROXY_SECRET),
        redis_password=get(ENV_REDIS_PASSWORD),
        totp_key=_decode_key(ENV_TOTP_KEY, totp_key) if totp_key else b"",
    )


def load_config(conf_dir: Path, environ: Mapping[str, str] | None = None,
                required: tuple[str, ...] = ALL_SECRETS) -> RelayConfig:
    """Cela konfigurace pro start relay."""
    environ = os.environ if environ is None else environ
    secrets = load_secrets(environ, required)
    merged = read_conf_dir(conf_dir)
    env_dl_pubkey = environ.get(ENV_DOWNLOAD_PUBKEY, "").strip()
    if env_dl_pubkey:
        existing = str(
            merged.get("download.signing_public_key")
            or merged.get("download_signing_public_key")
            or ""
        ).strip()
        if existing and existing.lower() != env_dl_pubkey.lower():
            raise ConfigError(
                f"konflikt konfigurace u 'download.signing_public_key' ({ENV_DOWNLOAD_PUBKEY})"
            )
        merged["download.signing_public_key"] = env_dl_pubkey
    return build_config(merged, secrets)
