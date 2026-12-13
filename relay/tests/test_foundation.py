"""Testy zakladu: konfigurace a tajemstvi z prostredi, nacteni jadra, sifrovani TOTP, testovaci jadro proti zlatym souborum.

@component relay_tests
@purpose Start bez jadra / bez tajemstvi selze jasne; testovaci nahrada sedi na zlate vektory knihovny.
@depends relay
"""
from __future__ import annotations

import ast
import base64
import json
from pathlib import Path

import pytest
from fake_core import FIXTURES, FakeCodec, FakeLogEncoder

from apssh_relay import config, totp
from apssh_relay.core import CoreUnavailable, load_core
from apssh_relay.secret_box import SecretBox, SecretBoxError

PACKAGE = Path(__file__).resolve().parents[1] / "apssh_relay"
KEY = base64.b64encode(bytes(32)).decode()
ENVIRONMENT = {config.ENV_SERVICE_KEY: KEY, config.ENV_SMTP_PASSWORD: "x", config.ENV_PROXY_SECRET: "y",
               config.ENV_REDIS_PASSWORD: "z", config.ENV_TOTP_KEY: KEY}


def test_production_never_imports_fake_core():
    for path in PACKAGE.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            assert not any("fake" in name or "tests" in name for name in names), path.name


def test_missing_core_fails_clearly(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "apssh", None)
    monkeypatch.setitem(sys.modules, "apssh.server", None)
    with pytest.raises(CoreUnavailable, match="apssh.server"):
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


def test_config_merge_and_validation(tmp_path):
    (tmp_path / "10-relay.json").write_text(json.dumps({
        "public_host": "relay.example.org", "realm.firma.slots_total": 10}), encoding="utf-8")
    # realmy jsou jen ty z konfigurace: bez realmu spravce (apssh) start selze
    with pytest.raises(config.ConfigError, match="admin.realm"):
        config.load_config(tmp_path, ENVIRONMENT)
    (tmp_path / "15-apssh.json").write_text('{"realm.apssh.slots_total": 256}', encoding="utf-8")
    (tmp_path / "20-local.json").write_text(json.dumps({"realm.firma.locked": True}), encoding="utf-8")
    relay_config = config.load_config(tmp_path, ENVIRONMENT)
    assert relay_config.realm("firma").slots_total == 10 and relay_config.realm("firma").locked
    assert relay_config.realm("apssh") is not None
    assert repr(relay_config.secrets) == "Secrets(<skryto>)"
    (tmp_path / "30-bad.json").write_text('{"neznamy_klic": 1}', encoding="utf-8")
    with pytest.raises(config.ConfigError, match="neznamy_klic"):
        config.load_config(tmp_path, ENVIRONMENT)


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
    assert totp.qr_svg(totp.provisioning_uri(secret, "apssh-user-tomas@firma.cz", "apssh")).startswith("<svg")


# == testovaci jadro proti zlatym souborum knihovny ==========================================


def test_fake_log_encoder_matches_catalog_examples():
    encoder = FakeLogEncoder()
    catalog = json.loads((FIXTURES / "log-events.json").read_text(encoding="utf-8"))
    checked = 0
    for example in catalog["examples"]:
        if example["channel"] not in ("apssh.relay", "apssh.audit"):
            continue
        message = json.loads(example["message"])
        definition = encoder.events[message["event"]]
        fields = {}
        for field in definition["fields"]:
            value = message[field["name"]]
            if field["type"] in ("id16", "id32", "fingerprint"):
                value = bytes.fromhex(value)
            fields[field["name"]] = value
        record = encoder.encode(message["event"], fields)
        assert (record.channel, record.level, record.message) == (
            example["channel"], example["level"], example["message"])
        checked += 1
    assert checked >= 10
    for case in catalog["email_hint"]:
        assert encoder.email_hint(case["email"]) == case["email_hint"]


def test_fake_codec_matches_message_fixtures():
    import cbor2
    codec = FakeCodec()
    messages = json.loads((FIXTURES / "messages.json").read_text(encoding="utf-8"))
    for example in messages["messages"]:
        data = bytes.fromhex(example["cbor"])
        if example["direction"] in ("device_to_relay", "both"):
            decoded = codec.decode_from_device(data)
            assert decoded.error is None, example["name"]
        assert cbor2.dumps(cbor2.loads(data), canonical=True) == data
    for example in messages["invalid"]:
        assert codec.decode_from_device(bytes.fromhex(example["cbor"])).error is not None, example["description"]


def test_deploy_example_config_loads():
    example = PACKAGE.parent / "deploy" / "conf.d"
    relay_config = config.load_config(example, ENVIRONMENT)
    assert relay_config.node == "1" and relay_config.realm("apssh").slots_total == 256
    names = [line.split("=")[0] for line in (PACKAGE.parent / "deploy" / "apssh-relay.env.example")
             .read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    assert sorted(names) == sorted(config.ALL_SECRETS)
    assert all(line.endswith("=") for line in (PACKAGE.parent / "deploy" / "apssh-relay.env.example")
               .read_text(encoding="utf-8").splitlines() if line and not line.startswith("#"))
