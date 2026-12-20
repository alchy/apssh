"""Testy zakladu: konfigurace a tajemstvi z prostredi, nacteni jadra, sifrovani TOTP, hranice k jadru.

@component relay_tests
@purpose Start bez jadra / bez tajemstvi selze jasne; relay nema vlastni kodek ani udalosti mimo katalog.
@depends relay
"""
from __future__ import annotations

import ast
import base64
import json
from pathlib import Path

from ithaca import ap

import ithaca.ap.core
import ithaca.ap.server
import pytest

from ap_relay import config, totp
from ap_relay.core import CoreUnavailable, load_core
from ap_relay.secret_box import SecretBox, SecretBoxError

PACKAGE = Path(__file__).resolve().parents[1] / "ap_relay"
KEY = base64.b64encode(bytes(32)).decode()
ENVIRONMENT = {config.ENV_SERVICE_KEY: KEY, config.ENV_SMTP_PASSWORD: "x", config.ENV_PROXY_SECRET: "y",
               config.ENV_REDIS_PASSWORD: "z", config.ENV_TOTP_KEY: KEY}


def _imports(path: Path) -> list[str]:
    names = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names.append(node.module or "")
    return names


def test_production_has_no_codec_and_no_test_code():
    """Obal, kodovani zprav a pravidla protokolu jsou v jadru: relay nema CBOR ani testovaci nahrady."""
    for path in PACKAGE.glob("*.py"):
        names = _imports(path)
        assert not any("fake" in name or "tests" in name or "cbor" in name for name in names), path.name
        if path.name != "core.py":      # jadro nacita jen core.load_core (importlib)
            assert not any(name == "ithaca" or name.startswith("ithaca.") for name in names), path.name
    assert not (PACKAGE / "core_api.py").exists()


def test_handlers_cover_core_commands():
    from ap_relay.control import HANDLERS
    relay_extra_commands = {
        "invite_create", "invite_cancel", "invite_fetch", "invite_accept",
        "invite_done", "invite_reject", "invite_status", "contact_remove",
        "push_register", "push_unregister",
    }
    assert set(ap.server.COMMANDS) <= set(HANDLERS)
    assert set(HANDLERS) - set(ap.server.COMMANDS) <= relay_extra_commands


def test_realm_max_devices_config():
    base = {
        "public_host": "relay.example.org",
        "admin.realm": "apssh",
        "realm.apssh.slots_total": 16,
        "realm.apchat.slots_total": 16,
        "realm.apchat.max_devices": 1,
    }
    cfg = config.build_config(base, config.Secrets())
    assert cfg.realm("apssh").max_devices == config.DEFAULT_MAX_DEVICES == 64
    assert cfg.max_devices_for("apssh") == 64
    assert cfg.realm("apchat").max_devices == 1
    assert cfg.max_devices_for("apchat") == 1
    assert cfg.max_devices_for("unknown") == 64
    for wrong in (0, -1, 65, True, "1"):
        with pytest.raises(config.ConfigError, match="max_devices"):
            config.build_config({**base, "realm.apchat.max_devices": wrong}, config.Secrets())


def test_relay_events_are_in_catalog():
    """Kazda udalost, kterou relay pise sam, je v katalogu knihovny (kanal podle volani)."""
    catalog = {entry["event"]: entry["channel"] for entry in ap.core.event_catalog()}
    calls = {"relay": "ap.relay", "audit": "ap.audit", "audit_admin": "ap.audit"}
    found = 0
    for path in PACKAGE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)):
                continue
            function = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if function in calls and isinstance(node.args[0].value, str):
                assert catalog.get(node.args[0].value) == calls[function], (path.name, node.args[0].value)
                found += 1
    assert found >= 15


def test_missing_core_fails_clearly(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "ithaca.ap.server", None)
    with pytest.raises(CoreUnavailable, match="ithaca.ap.server"):
        load_core(bytes(32))


def test_missing_secret_named(tmp_path):
    (tmp_path / "10-relay.json").write_text('{"public_host": "relay.example.org"}', encoding="utf-8")
    environment = dict(ENVIRONMENT)
    del environment[config.ENV_TOTP_KEY]
    with pytest.raises(config.ConfigError, match=config.ENV_TOTP_KEY):
        config.load_config(tmp_path, environment)
    environment[config.ENV_TOTP_KEY] = "kratky"
    with pytest.raises(config.ConfigError, match=config.ENV_TOTP_KEY):
        config.load_config(tmp_path, environment)


def test_smtp_password_needed_only_with_username(tmp_path):
    environment = dict(ENVIRONMENT)
    del environment[config.ENV_SMTP_PASSWORD]
    (tmp_path / "10-relay.json").write_text('{"public_host": "relay.example.org"}', encoding="utf-8")
    assert config.load_config(tmp_path, environment).secrets.smtp_password == ""
    environment[config.ENV_SMTP_PASSWORD] = ""
    assert config.load_config(tmp_path, environment).secrets.smtp_password == ""
    (tmp_path / "20-smtp.json").write_text('{"smtp.username": "posta"}', encoding="utf-8")
    with pytest.raises(config.ConfigError, match=config.ENV_SMTP_PASSWORD):
        config.load_config(tmp_path, environment)
    environment[config.ENV_SMTP_PASSWORD] = "tajne"
    assert config.load_config(tmp_path, environment).secrets.smtp_password == "tajne"


def test_config_merge_and_validation(tmp_path):
    (tmp_path / "10-relay.json").write_text(json.dumps({
        "public_host": "relay.example.org", "realm.firma.slots_total": 10}), encoding="utf-8")
    # realmy jsou jen ty z konfigurace: bez realmu spravce (ap) start selze
    with pytest.raises(config.ConfigError, match="admin.realm"):
        config.load_config(tmp_path, ENVIRONMENT)
    (tmp_path / "15-ap.json").write_text('{"realm.ap.slots_total": 256}', encoding="utf-8")
    (tmp_path / "20-local.json").write_text(json.dumps({"realm.firma.locked": True}), encoding="utf-8")
    relay_config = config.load_config(tmp_path, ENVIRONMENT)
    assert relay_config.realm("firma").slots_total == 10 and relay_config.realm("firma").locked
    assert relay_config.realm("ap") is not None
    assert repr(relay_config.secrets) == "Secrets(<skryto>)"
    (tmp_path / "30-bad.json").write_text('{"neznamy_klic": 1}', encoding="utf-8")
    with pytest.raises(config.ConfigError, match="neznamy_klic"):
        config.load_config(tmp_path, ENVIRONMENT)


def test_client_role_applications():
    base = {"public_host": "relay.example.org"}
    # vychozi: na zarizeni s roli client nesmi zadna aplikace (ani pomocna direct)
    assert config.build_config(base, config.Secrets()).client_role_applications == frozenset()
    chosen = config.build_config({**base, "connect.client_role_applications": ["chat"]}, config.Secrets())
    assert chosen.client_role_applications == {"chat", config.DIRECT_HELPER}
    for wrong, message in ((["direct"], "vyhrazene"), (["Chat"], "neplatne"), ("chat", "seznam textu"),
                           ([1], "seznam textu")):
        with pytest.raises(config.ConfigError, match=message):
            config.build_config({**base, "connect.client_role_applications": wrong}, config.Secrets())


def test_conf_dir_lists_only_of_texts(tmp_path):
    (tmp_path / "10-relay.json").write_text('{"connect.client_role_applications": [["chat"]]}',
                                            encoding="utf-8")
    with pytest.raises(config.ConfigError, match="seznam jen z textu"):
        config.read_conf_dir(tmp_path)


def test_secret_box_binds_owner():
    box = SecretBox(bytes(32))
    sealed = box.seal("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "u_" + "0" * 32)
    assert box.open(sealed, "u_" + "0" * 32) == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    with pytest.raises(SecretBoxError):
        box.open(sealed, "u_" + "1" * 32)          # cizi ucet: AAD nesedi


def test_totp_window_and_qr():
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    now = 1797120000
    assert totp.matching_step(secret, totp.code_for(secret, now - 30), now) == now // 30 - 1
    assert totp.matching_step(secret, totp.code_for(secret, now - 60), now) is None
    assert totp.qr_svg(totp.provisioning_uri(secret, "ap-user-tomas@example.test", "ap")).startswith("<svg")


def test_deploy_example_config_loads():
    example = PACKAGE.parent / "deploy" / "conf.d"
    relay_config = config.load_config(example, ENVIRONMENT)
    assert relay_config.node == "1"
    assert relay_config.realm("apssh").slots_total == 256 and relay_config.realm("apchat").slots_total == 256
    assert relay_config.client_role_applications_for("apchat") == {"chat", config.DIRECT_HELPER}
    assert relay_config.client_role_applications_for("apssh") == frozenset()
    assert relay_config.contacts_enabled_for("apchat") is True
    assert relay_config.contacts_enabled_for("apssh") is False
    assert relay_config.max_devices_for("apchat") == 1
    assert relay_config.max_devices_for("apssh") == 64
    names = [line.split("=")[0] for line in (PACKAGE.parent / "deploy" / "ap-relay.env.example")
             .read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    assert sorted(names) == sorted(config.ALL_SECRETS)
    assert all(line.endswith("=") for line in (PACKAGE.parent / "deploy" / "ap-relay.env.example")
               .read_text(encoding="utf-8").splitlines() if line and not line.startswith("#"))


async def test_contacts_default_false_numeric_bounds_and_mailer_hardening():
    from ap_relay.mailer import SmtpMailer
    # Realm pojmenovany `apchat` nema implicitne zapnute kontakty bez explicitni konfigurace (AM-03)
    cfg = config.build_config({
        "public_host": "relay.example.org",
        "admin.realm": "apchat",
        "realm.apchat.slots_total": 16,
    }, config.Secrets())
    assert cfg.contacts_enabled_for("apchat") is False

    # Kladne ciselne meze v konfiguraci (AM-10)
    for key, bad_value in (
        ("audit.retention_days", 0),
        ("log.stream_lines", 0),
        ("console.session_minutes", 0),
        ("smtp.port", 0),
        ("smtp.port", 65536),
        ("smtp.timeout_seconds", 0),
    ):
        with pytest.raises(config.ConfigError, match=key.split(".")[0]):
            config.build_config({"public_host": "relay.example.org", key: bad_value}, config.Secrets())

    # Ochrana SmtpMailer proti CRLF/NUL injection a vadne RFC5322 adrese (AM-10 / REV-LOW-01)
    mailer = SmtpMailer("127.0.0.1", 1, starttls=False, username="", password="", sender="ap <relay@example.org>")
    assert await mailer.send("tomas@example.test\r\nBcc: evil@example.org", "Predmet", "Telo") is False
    assert await mailer.send("tomas@example.test", "Predmet\nX-Injected: 1", "Telo") is False
    assert await mailer.send("tomas\x00@example.test", "Predmet", "Telo") is False
    assert await mailer.send("neplatna adresa @@ bez domeny", "Predmet", "Telo") is False


def test_format_dns_txt_banner():
    from ap_relay.app import format_dns_txt_banner

    pub = bytes(range(1, 33))
    banner = format_dns_txt_banner("relay.example.org", pub)
    assert "Do DNS zony example.org" in banner
    assert "_ap.relay (plne jmeno _ap.relay.example.org)" in banner
    assert f"v=ap1; key={pub.hex()}; fp=" in banner
