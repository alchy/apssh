"""End-to-end integracni testy relay proti skutecnemu C++ jadru (`libap`) a skutecnemu `ControlClient` / `Device` pres WebSocket.

@component relay_tests
@purpose Overuje R1 + jednorazove QR, anti-hijack zarizeni, pozvanky kontaktu, cross-account connect, group_edges_sync, migraci v apchat (max_devices=1) a R3 reset uctu bez FakeCore a DummySession.
@depends relay
"""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import io
import ipaddress
import re
import secrets
import ssl
import struct
from pathlib import Path

import fakeredis
import pyotp
import pytest
from aiohttp import ClientSession, WSMsgType, web
from aiohttp.test_utils import TestClient, TestServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ithaca import ap
import ithaca.ap.core
import ithaca.ap.errors

from ap_relay import groups, keys
from ap_relay.app import build_context, create_relay_app, prepare
from ap_relay.config import Secrets, build_config
from ap_relay.context import Timing
from ap_relay.core import load_core
from ap_relay.push import MemoryPushGateway, PushService

from conftest import CapturingMailer, FakeClock, START, TOTP_KEY, describe
from fake_device import PROXY_SECRET, DeviceClient, Identity, proxy_headers


# == Deterministicke CBOR a rozbaleni/podepsani seznamu zarizeni pro testy anti-hijacku a migrace ==

def _cbor_head(major: int, length: int) -> bytes:
    prefix = major << 5
    if length < 24:
        return bytes((prefix | length,))
    if length < 256:
        return bytes((prefix | 24, length))
    if length < 65536:
        return struct.pack(">BH", prefix | 25, length)
    if length < (1 << 32):
        return struct.pack(">BI", prefix | 26, length)
    return struct.pack(">BQ", prefix | 27, length)


def _cbor_encode(value: object) -> bytes:
    """Core Deterministic CBOR (RFC 8949 kap. 4.2) pro testovaci stavbu `signed_device_list`."""
    if isinstance(value, int) and not isinstance(value, bool):
        assert value >= 0
        return _cbor_head(0, value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _cbor_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _cbor_head(4, len(value)) + b"".join(_cbor_encode(item) for item in value)
    if isinstance(value, dict):
        encoded_items = [(_cbor_encode(k), _cbor_encode(v)) for k, v in value.items()]
        encoded_items.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return _cbor_head(5, len(encoded_items)) + b"".join(k + v for k, v in encoded_items)
    raise TypeError(f"unsupported CBOR type: {type(value)!r}")


def _prefixed(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def _unwrap_user_private_key(wrapped_user_key: bytes, user_id: str, device_keys: ap.core.DeviceKeys) -> bytes:
    """Rozbal 32B skalar `user_private_key` z 113B `wrapped_user_key` pomoci softwarovych klicu zarizeni."""
    assert len(wrapped_user_key) == 113
    serialized = device_keys.serialize_for_tests()
    ka_scalar = int.from_bytes(serialized[32:64], "big")
    ka_priv = ec.derive_private_key(ka_scalar, ec.SECP256R1())
    described = device_keys.describe()
    ephemeral_bytes = wrapped_user_key[:65]
    ciphertext = wrapped_user_key[65:]
    ephemeral_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ephemeral_bytes)
    shared_secret = ka_priv.exchange(ec.ECDH(), ephemeral_pub)
    info = (
        b"ap-wrap/1"
        + _prefixed(user_id.encode("ascii"))
        + _prefixed(described["device_id"])
        + _prefixed(b"user-key")
        + _prefixed(ephemeral_bytes)
        + _prefixed(described["key_agreement_key"])
    )
    aead_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)
    return AESGCM(aead_key).decrypt(bytes(12), ciphertext, None)


def _wrap_user_private_key(user_private_key: bytes, user_id: str, target_keys: ap.core.DeviceKeys) -> bytes:
    """Zabal 32B `user_private_key` pro cilove zarizeni (`ap-wrap/1`, `user-key`)."""
    described = target_keys.describe()
    ephemeral_priv = ec.generate_private_key(ec.SECP256R1())
    ephemeral_bytes = ephemeral_priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    )
    target_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), described["key_agreement_key"])
    shared_secret = ephemeral_priv.exchange(ec.ECDH(), target_pub)
    info = (
        b"ap-wrap/1"
        + _prefixed(user_id.encode("ascii"))
        + _prefixed(described["device_id"])
        + _prefixed(b"user-key")
        + _prefixed(ephemeral_bytes)
        + _prefixed(described["key_agreement_key"])
    )
    aead_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)
    sealed = AESGCM(aead_key).encrypt(bytes(12), user_private_key, None)
    return ephemeral_bytes + sealed


def _device_entry_dict(keys_obj: ap.core.DeviceKeys, name: str, device_class: str, added_at: int) -> dict:
    described = keys_obj.describe()
    return {
        "device_id": described["device_id"],
        "name": name,
        "device_class": device_class,
        "signing_key": described["signing_key"],
        "key_agreement_key": described["key_agreement_key"],
        "key_agreement_signature": described["key_agreement_signature"],
        "added_at": added_at,
    }


def _sign_device_list(
    *,
    user_private_key: bytes,
    version: int,
    previous_list_hash: bytes,
    user_id: str,
    realm: str,
    issued_at: int,
    entries: list[dict],
) -> bytes:
    """Sestav a podepis deterministicky `signed_device_list` klicem uctu (`ap-list/1`)."""
    sorted_entries = sorted(entries, key=lambda item: item["device_id"])
    list_bytes = _cbor_encode({
        "version": version,
        "previous_list_hash": previous_list_hash,
        "user_id": user_id,
        "realm": realm,
        "issued_at": issued_at,
        "devices": sorted_entries,
    })
    priv = ec.derive_private_key(int.from_bytes(user_private_key, "big"), ec.SECP256R1())
    der_sig = priv.sign(b"ap-list/1" + list_bytes, ec.ECDSA(hashes.SHA256()))
    raw_sig = ap.core.p256_der_to_raw64(der_sig)
    return _cbor_encode([list_bytes, raw_sig])


async def _open_control_client(
    http: TestClient,
    identity: Identity,
    service_key: bytes,
    clock: FakeClock,
    *,
    realm: str,
    allow_phone_user_key: bool = False,
    address: str = "203.0.113.10",
    wait_hello: bool = True,
) -> DeviceClient:
    """Otevri skutecny `ithaca.ap.core.ControlClient` pres WebSocket s volbou `allow_phone_user_key`."""
    ws = await http.ws_connect("/ap/v1/control", headers=proxy_headers(address))
    config = {
        "service_key": service_key,
        "realm": realm,
        "device_info": identity.device_info(),
        "account": identity.account,
        "allow_phone_user_key": allow_phone_user_key,
    }
    client = ap.core.ControlClient(config, identity.keys, clock.now_ms())
    device = DeviceClient(identity, ws, client, clock)
    await device.flush()
    if wait_hello:
        await device.wait("hello_completed")
    return device


def _self_signed_tls_cert() -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


async def _wait_device_event(device: ap.Device, event_name: str, timeout_s: float = 10.0) -> dict:
    """Cekej na konkretni udalost ze skutecneho C++ `ithaca.ap.Device` (bez blokovani event loopu)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    seen: list[str] = []
    while loop.time() < deadline:
        events = await device.wait_events_async(200)
        for item in events:
            seen.append(item["event"])
            if item["event"] == event_name:
                return item
    raise AssertionError(f"udalost {event_name!r} nedorazila; videno: {seen}")


# == 1, 2, 6: R1 + jednorazove QR, Cross-Account Device Hijack, Migrace & max_devices v apchat ==

@pytest.fixture
async def real_ws_relay():
    """Skutecny `ap-relay` nad zkompilovanym `ithaca.ap.Core` (`libap`) a aiohttp WebSocketem."""
    service_private_key = ap.core.generate_service_key()
    core = load_core(service_private_key, "1")
    raw_cfg = {
        "public_host": "relay.example.org",
        "admin.realm": "apssh",
        "push.enabled": True,
        "realm.apssh.slots_total": 32,
        "realm.apssh.contacts_enabled": False,
        "realm.apchat.slots_total": 32,
        "realm.apchat.contacts_enabled": True,
        "realm.apchat.client_role_applications": ["chat"],
        "realm.apchat.max_devices": 1,
        "realm.apchat-multi.slots_total": 32,
        "realm.apchat-multi.contacts_enabled": True,
        "realm.apchat-multi.client_role_applications": ["chat"],
        "realm.apchat-multi.max_devices": 2,
    }
    secrets_ = Secrets(
        service_key=service_private_key,
        smtp_password="",
        proxy_secret=PROXY_SECRET,
        redis_password="",
        totp_key=TOTP_KEY,
    )
    cfg = build_config(raw_cfg, secrets_)
    redis = fakeredis.FakeAsyncRedis()
    clock = FakeClock(START)
    mailer = CapturingMailer()
    push_gw = MemoryPushGateway()
    ctx = build_context(
        cfg, core, redis, mailer, clock=clock,
        timing=Timing(leg_pair_seconds=1.0, timers=False),
        stdout=io.StringIO(), stderr=io.StringIO(),
    )
    ctx.push = PushService(ctx.store, clock, push_gw, enabled=True)
    records: list = []
    ctx.events.subscribers.append(records.append)
    await prepare(ctx)
    client = TestClient(TestServer(create_relay_app(ctx)))
    await client.start_server()
    opened: list[DeviceClient] = []
    try:
        yield ctx, client, clock, mailer, records, push_gw, opened
    finally:
        for dev in opened:
            if not dev.ws.closed:
                await dev.ws.close()
        for session in list(ctx.hub.connections):
            await session.settle()
        await client.close()


async def _register_via_control_client(
    ctx,
    http: TestClient,
    clock: FakeClock,
    mailer: CapturingMailer,
    opened: list[DeviceClient],
    identity: Identity,
    *,
    email: str,
    realm: str,
    allow_phone_user_key: bool = False,
    address: str = "203.0.113.10",
) -> tuple[DeviceClient, str, str]:
    dev = await _open_control_client(
        http, identity, ctx.core.service_public_key, clock,
        realm=realm, allow_phone_user_key=allow_phone_user_key, address=address,
    )
    opened.append(dev)
    await dev.do("start_registration", email)
    created = await dev.wait("registration_created")

    body = mailer.sent[-1][2]
    token = re.search(r"https://relay\.example\.org/reg/([A-Za-z0-9_-]+)", body).group(1)

    # GET jen zobrazi porovnavaci kod, zadne QR ani potvrzeni
    get_before = await http.get(f"/reg/{token}", headers=proxy_headers("198.51.100.10"))
    html_before = await get_before.text()
    assert get_before.status == 200 and created["registration_code"] in html_before
    assert '<div class="qr">' not in html_before

    # Prvni POST potvrdi e-mail a jednorazove zobrazi QR i TOTP tajemstvi
    post_resp = await http.post(f"/reg/{token}", headers=proxy_headers("198.51.100.10"))
    post_html = await post_resp.text()
    assert post_resp.status == 200
    assert '<div class="qr"><svg' in post_html
    totp_secret = re.search(r'<p class="secret">([A-Z2-7]+)</p>', post_html).group(1)

    # Druhy GET i druhy POST uz QR ani tajemstvi NEukazou
    for method in (http.get, http.post):
        repeat_resp = await method(f"/reg/{token}", headers=proxy_headers("198.51.100.10"))
        repeat_html = await repeat_resp.text()
        assert repeat_resp.status == 200
        assert totp_secret not in repeat_html
        assert '<div class="qr">' not in repeat_html

    await dev.wait("registration_email_confirmed")
    code = pyotp.TOTP(totp_secret).at(clock.now())
    await dev.do("confirm_registration", code)
    completed = await dev.wait("registration_completed")
    for session in list(ctx.hub.connections):
        await session.settle()
    clock.advance(30)
    return dev, completed["user_id"], totp_secret


async def test_e2e_r1_one_time_qr_and_cross_account_device_hijack_rejected(real_ws_relay):
    """R1 + jednorazove QR + pokus o Cross-Account Device Hijack pres `hello` i pres soubezny `device_add`."""
    ctx, http, clock, mailer, records, _push_gw, opened = real_ws_relay

    # 1. Obet zaregistruje svuj ucet v `apssh` (R1 + kontrola jednorazoveho QR uvnitr helperu)
    victim_id = Identity("victim", "PC-obet", device_class="computer", role="both")
    victim_dev, victim_uid, _victim_totp = await _register_via_control_client(
        ctx, http, clock, mailer, opened, victim_id,
        email="tomas@example.test", realm="apssh", address="203.0.113.11",
    )
    await victim_dev.wait("devices_status_received")

    # 2. Utocnik zaregistruje vlastni ucet v `apssh`
    attacker_id = Identity("attacker", "PC-utocnik", device_class="computer", role="both")
    attacker_dev, attacker_uid, attacker_totp = await _register_via_control_client(
        ctx, http, clock, mailer, opened, attacker_id,
        email="utocnik@example.test", realm="apssh", address="203.0.113.12",
    )
    await attacker_dev.wait("devices_status_received")

    # 3. Utocnik rozbali svuj `user_private_key`, vezme `DeviceEntry` obeti a podepise podvrzeny seznam v2
    attacker_priv = _unwrap_user_private_key(
        attacker_id.account["wrapped_user_key"], attacker_uid, attacker_id.keys,
    )
    attacker_v1 = ap.core.describe_device_list(attacker_id.account["signed_device_list"])
    victim_v1 = ap.core.describe_device_list(victim_id.account["signed_device_list"])
    forged_v2 = _sign_device_list(
        user_private_key=attacker_priv,
        version=2,
        previous_list_hash=attacker_v1["list_hash"],
        user_id=attacker_uid,
        realm="apssh",
        issued_at=clock.now(),
        entries=[
            _device_entry_dict(attacker_id.keys, "PC-utocnik", "computer", attacker_v1["devices"][0]["added_at"]),
            _device_entry_dict(victim_id.keys, "PC-obet", "computer", victim_v1["devices"][0]["added_at"]),
        ],
    )
    await attacker_dev.close()
    for session in list(ctx.hub.connections):
        await session.settle()

    # Utocnik se pripoji se skutecnym `ControlClient` nesoucim podvrzeny seznam v2 s `DeviceEntry` obeti
    mark = len(records)
    hijack_identity = Identity("attacker-v2", "PC-utocnik", device_class="computer", role="both")
    hijack_identity.keys = attacker_id.keys
    hijack_identity.device_id = attacker_id.device_id
    hijack_identity.signing_key = attacker_id.signing_key
    hijack_identity.account = {
        **attacker_id.account,
        "signed_device_list": forged_v2,
    }
    hijack_client = await _open_control_client(
        http, hijack_identity, ctx.core.service_public_key, clock,
        realm="apssh", address="203.0.113.12",
    )
    opened.append(hijack_client)
    for session in list(ctx.hub.connections):
        await session.settle()

    # C++ `ControlServer` podvrzeny seznam odmitl (`device_list_refused`), Redis nebyl prepsan a obet zije!
    audit_events = [describe(rec) for rec in records[mark:]]
    assert any(ev.startswith("device_list_refused") for ev in audit_events), audit_events
    stored_attacker_list = await ctx.store.get_account_list(attacker_uid)
    assert stored_attacker_list.version == 1 and stored_attacker_list.device_ids() == {attacker_id.device_id}
    victim_record = await ctx.store.get_device(victim_id.device_id)
    assert victim_record["user_id"] == victim_uid and victim_record["realm"] == "apssh"
    assert not victim_dev.ws.closed and victim_dev.client.state()["state"] == "ready"

    # 4. Cross-Realm Device Hijack pres `device_add`:
    # Zarizeni `target_id` uz patri k aktivnimu uctu `target_chat_uid` v realmu `apchat`.
    # V realmu `apssh` se totez `device_id` jevi jako neregistrovane; pokud vsak zahaji `device_add`
    # k uctu utocnika v `apssh` a utocnik zavola `approve_device_add`, C++ `ControlServer` vyda
    # `ApproveDeviceAdd` a Redis `WATCH/MULTI` v `store.resolve_pairing` ulozeni odmitne (`not_allowed`)!
    await hijack_client.close()
    for session in list(ctx.hub.connections):
        await session.settle()
    attacker_clean = await _open_control_client(
        http, attacker_id, ctx.core.service_public_key, clock,
        realm="apssh", address="203.0.113.12",
    )
    opened.append(attacker_clean)
    await attacker_clean.pump()
    attacker_clean.inbox.clear()

    target_own_id = Identity("target-chat", "Telefon-cil", device_class="phone", role="client")
    target_chat_dev, target_chat_uid, _ = await _register_via_control_client(
        ctx, http, clock, mailer, opened, target_own_id,
        email="cil@example.test", realm="apchat", allow_phone_user_key=True, address="203.0.113.14",
    )

    target_id = Identity("target", "PC-cil", device_class="computer", role="both")
    target_id.keys = target_own_id.keys
    target_id.device_id = target_own_id.device_id
    target_id.signing_key = target_own_id.signing_key
    add_conn = await _open_control_client(
        http, target_id, ctx.core.service_public_key, clock,
        realm="apssh", address="203.0.113.13",
    )
    opened.append(add_conn)
    await add_conn.do("start_device_add", "utocnik@example.test")
    created_add = await add_conn.wait("device_add_created")
    pairing_id = created_add["pairing_id"]
    await add_conn.do("confirm_device_add", pyotp.TOTP(attacker_totp).at(clock.now()))
    await add_conn.wait("device_add_code_ready")
    clock.advance(30)
    await attacker_clean.wait("device_add_requested", pairing_id=pairing_id)

    # Utocnik v `apssh` se pokusi schvalit `pairing_id` -> odmitnuto v Redisu jako `not_allowed`!
    await attacker_clean.do("approve_device_add", pairing_id)
    failed = await attacker_clean.wait("operation_failed")
    assert failed["error_code"] == "not_allowed"

    # Zarizeni `target_id` stale patri `target_chat_uid` v `apchat` a jeho spojeni zustava nazivu!
    target_rec = await ctx.store.get_device(target_id.device_id)
    assert target_rec["user_id"] == target_chat_uid and target_rec["realm"] == "apchat"
    assert not target_chat_dev.ws.closed and target_chat_dev.client.state()["state"] == "ready"


async def test_e2e_cross_realm_pending_isolation_and_store_device_list_hijack(real_ws_relay):
    """Zadny prusak `pending` mezi realmy a ochrana `store_device_list` v Redisu pri migracnim hijacku."""
    ctx, http, clock, mailer, records, _push_gw, opened = real_ws_relay

    # 1. Zarizeni zahaji registraci v `apssh`; po pripojeni do `apchat` nesmi videt cizi `pending`!
    shared_dev = Identity("shared-pending", "Telefon", device_class="phone", role="client")
    conn_ssh = await _open_control_client(
        http, shared_dev, ctx.core.service_public_key, clock,
        realm="apssh", address="203.0.113.31",
    )
    opened.append(conn_ssh)
    await conn_ssh.do("start_registration", "pending@example.test")
    await conn_ssh.wait("registration_created")

    conn_chat = await _open_control_client(
        http, shared_dev, ctx.core.service_public_key, clock,
        realm="apchat", allow_phone_user_key=True, address="203.0.113.31",
    )
    opened.append(conn_chat)
    chat_hello = conn_chat.events[0]
    assert chat_hello["event"] == "hello_completed"
    assert chat_hello.get("pending") is None and not chat_hello.get("pending_id")

    # 2. Obet ma vlastni ucet v `apssh`; utocnik v `apchat` podepise migracni v2 seznam
    #    nahrazujici sve zarizeni stejnym `DeviceKeys` jako obet a pripoji se s klíči oběti do `apchat`.
    #    C++ `ControlServer` v `apchat` migraci vyda jako `StoreDeviceList`, ale Redis `store_account_list`
    #    zjisti, ze `device_id` uz patri uctu obeti v `apssh`, a odmitne s `not_allowed`!
    victim = Identity("victim-ssh", "PC-obet-2", device_class="computer", role="both")
    victim_conn, victim_uid, _ = await _register_via_control_client(
        ctx, http, clock, mailer, opened, victim,
        email="obet2@example.test", realm="apssh", address="203.0.113.32",
    )

    attacker_phone = Identity("att-phone", "Telefon Utocnik", device_class="phone", role="client")
    att_conn, att_uid, _ = await _register_via_control_client(
        ctx, http, clock, mailer, opened, attacker_phone,
        email="utocnik2@example.test", realm="apchat", allow_phone_user_key=True, address="203.0.113.33",
    )
    att_priv = _unwrap_user_private_key(attacker_phone.account["wrapped_user_key"], att_uid, attacker_phone.keys)
    att_v1 = ap.core.describe_device_list(attacker_phone.account["signed_device_list"])

    hijack_mig_v2 = _sign_device_list(
        user_private_key=att_priv,
        version=2,
        previous_list_hash=att_v1["list_hash"],
        user_id=att_uid,
        realm="apchat",
        issued_at=clock.now(),
        entries=[_device_entry_dict(victim.keys, "Telefon Hijack", "phone", clock.now())],
    )
    hijack_mig_id = Identity("hijack-mig", "Telefon Hijack", device_class="phone", role="client")
    hijack_mig_id.keys = victim.keys
    hijack_mig_id.device_id = victim.device_id
    hijack_mig_id.signing_key = victim.signing_key
    hijack_mig_id.account = {
        "user_id": att_uid,
        "user_public_key": attacker_phone.account["user_public_key"],
        "signed_device_list": hijack_mig_v2,
        "wrapped_user_key": _wrap_user_private_key(att_priv, att_uid, victim.keys),
    }

    mark = len(records)
    hijack_mig_conn = await _open_control_client(
        http, hijack_mig_id, ctx.core.service_public_key, clock,
        realm="apchat", allow_phone_user_key=True, address="203.0.113.34", wait_hello=False,
    )
    opened.append(hijack_mig_conn)
    mig_hello = await hijack_mig_conn.wait("hello_completed")
    assert mig_hello["device_state"] == "unregistered"
    assert any(describe(rec).startswith("device_list_refused") for rec in records[mark:])

    # Obet v `apssh` zustava vlastnikem sveho `device_id` a jeji spojeni bezi dal!
    rec = await ctx.store.get_device(victim.device_id)
    assert rec["user_id"] == victim_uid and rec["realm"] == "apssh"
    assert not victim_conn.ws.closed and not att_conn.ws.closed


async def test_e2e_apchat_atomic_migration_max_devices_and_phone_approver(real_ws_relay):
    """Atomicka migrace `hello` Telefon A -> Telefon B v `apchat` (`max_devices=1`) + schvaleni telefonem A."""
    ctx, http, clock, mailer, records, _push_gw, opened = real_ws_relay

    # 1. Telefon A se zaregistruje v `apchat` (`max_devices = 1`, `allow_phone_user_key = True`)
    phone_a = Identity("phone-a", "Telefon A", device_class="phone", role="client")
    dev_a, user_id, totp_secret = await _register_via_control_client(
        ctx, http, clock, mailer, opened, phone_a,
        email="alice@example.test", realm="apchat", allow_phone_user_key=True, address="203.0.113.21",
    )
    await dev_a.wait("devices_status_received")
    assert phone_a.account["wrapped_user_key"] is not None
    user_priv = _unwrap_user_private_key(phone_a.account["wrapped_user_key"], user_id, phone_a.keys)
    v1_desc = ap.core.describe_device_list(phone_a.account["signed_device_list"])

    # 2. Pokus o 2 zarizeni v `apchat` (`max_devices = 1`) pres `device_add` -> odmitnuto bez `ApError`
    phone_extra = Identity("phone-extra", "Telefon Extra", device_class="phone", role="client")
    dev_extra = await _open_control_client(
        http, phone_extra, ctx.core.service_public_key, clock,
        realm="apchat", allow_phone_user_key=True, address="203.0.113.22",
    )
    opened.append(dev_extra)
    await dev_extra.do("start_device_add", "alice@example.test")
    created_add = await dev_extra.wait("device_add_created")
    await dev_extra.do("confirm_device_add", pyotp.TOTP(totp_secret).at(clock.now()))
    await dev_extra.wait("device_add_code_ready")
    clock.advance(30)
    await dev_a.wait("device_add_requested", pairing_id=created_add["pairing_id"])
    await dev_a.do("approve_device_add", created_add["pairing_id"])
    approve_failed = await dev_a.wait("operation_failed")
    assert approve_failed["error_code"] in ("invalid", "not_allowed")
    assert (await ctx.store.get_account_list(user_id)).version == 1

    # Pokus o 2 zarizeni v `apchat` (`max_devices = 1`) i primo v `hello` -> odmitnuto bez `ApError`
    two_devices_v2 = _sign_device_list(
        user_private_key=user_priv,
        version=2,
        previous_list_hash=v1_desc["list_hash"],
        user_id=user_id,
        realm="apchat",
        issued_at=clock.now(),
        entries=[
            _device_entry_dict(phone_a.keys, "Telefon A", "phone", v1_desc["devices"][0]["added_at"]),
            _device_entry_dict(phone_extra.keys, "Telefon Extra", "phone", clock.now()),
        ],
    )
    probe_two = Identity("phone-two", "Telefon Extra", device_class="phone", role="client")
    probe_two.keys = phone_extra.keys
    probe_two.device_id = phone_extra.device_id
    probe_two.signing_key = phone_extra.signing_key
    probe_two.account = {
        "user_id": user_id,
        "user_public_key": phone_a.account["user_public_key"],
        "signed_device_list": two_devices_v2,
        "wrapped_user_key": _wrap_user_private_key(user_priv, user_id, phone_extra.keys),
    }
    mark = len(records)
    dev_two = await _open_control_client(
        http, probe_two, ctx.core.service_public_key, clock,
        realm="apchat", allow_phone_user_key=True, address="203.0.113.22", wait_hello=False,
    )
    opened.append(dev_two)
    hello_two = await dev_two.wait("hello_completed")
    assert hello_two["device_state"] == "unregistered"
    assert any(describe(rec).startswith("device_list_refused") for rec in records[mark:])
    assert (await ctx.store.get_account_list(user_id)).version == 1
    assert not dev_a.ws.closed

    # 3. Atomicka migrace Telefon A -> Telefon B pres `hello` v `apchat` (`max_devices = 1`):
    # Telefon B podepise v2 obsahujici JEN `{Telefon B}` -> Telefon A dostane `bye_revoked`, Telefon B je `registered`!
    await ctx.push.register_token("apchat", phone_a.device_id, "fcm", "old-phone-a-token")
    phone_b = Identity("phone-b", "Telefon B", device_class="phone", role="client")
    migrated_v2 = _sign_device_list(
        user_private_key=user_priv,
        version=2,
        previous_list_hash=v1_desc["list_hash"],
        user_id=user_id,
        realm="apchat",
        issued_at=clock.now(),
        entries=[_device_entry_dict(phone_b.keys, "Telefon B", "phone", clock.now())],
    )
    phone_b.account = {
        "user_id": user_id,
        "user_public_key": phone_a.account["user_public_key"],
        "signed_device_list": migrated_v2,
        "wrapped_user_key": _wrap_user_private_key(user_priv, user_id, phone_b.keys),
    }
    dev_b = await _open_control_client(
        http, phone_b, ctx.core.service_public_key, clock,
        realm="apchat", allow_phone_user_key=True, address="203.0.113.23", wait_hello=False,
    )
    opened.append(dev_b)
    hello_b = await dev_b.wait("hello_completed")
    assert hello_b["device_state"] == "registered" and hello_b["user_id"] == user_id

    revoked_a = await dev_a.wait("connection_closed")
    assert revoked_a["reason"] == "bye_revoked"
    for session in list(ctx.hub.connections):
        await session.settle()
    assert await ctx.store.get_push_token("apchat", phone_a.device_id) is None
    held_after = await ctx.store.get_account_list(user_id)
    assert held_after.version == 2 and held_after.device_ids() == {phone_b.device_id}

    # 4. Schvaleni `device_add` telefonem A v realmu `apchat-multi` (`contacts_enabled=True`, `max_devices=2`)
    phone_m1 = Identity("phone-m1", "Telefon 1", device_class="phone", role="client")
    dev_m1, multi_uid, multi_totp = await _register_via_control_client(
        ctx, http, clock, mailer, opened, phone_m1,
        email="multi@example.test", realm="apchat-multi", allow_phone_user_key=True, address="203.0.113.24",
    )
    await dev_m1.wait("devices_status_received")

    phone_m2 = Identity("phone-m2", "Telefon 2", device_class="phone", role="client")
    dev_m2 = await _open_control_client(
        http, phone_m2, ctx.core.service_public_key, clock,
        realm="apchat-multi", allow_phone_user_key=True, address="203.0.113.25",
    )
    opened.append(dev_m2)
    await dev_m2.do("start_device_add", "multi@example.test")
    created_m2 = await dev_m2.wait("device_add_created")
    await dev_m2.do("confirm_device_add", pyotp.TOTP(multi_totp).at(clock.now()))
    await dev_m2.wait("device_add_code_ready")
    clock.advance(30)

    req_on_phone = await dev_m1.wait("device_add_requested", pairing_id=created_m2["pairing_id"])
    assert req_on_phone["new_device_id"] == phone_m2.device_id
    await dev_m1.do("approve_device_add", created_m2["pairing_id"])
    decided = await dev_m1.wait("device_add_decided")
    assert decided["approved"] is True
    for session in list(ctx.hub.connections):
        await session.settle()

    await dev_m2.do("confirm_pairing_code")
    done_m2 = await dev_m2.wait("device_add_completed")
    assert done_m2["user_id"] == multi_uid and done_m2["wrapped_user_key"]
    hello_m2 = await dev_m2.wait("hello_completed")
    assert hello_m2["device_state"] == "registered"


# == 3, 4, 5, 7: Pozvanky, Cross-Account Connect, GroupEdgesSync a R3 Reset nad zivym TLS `ap.Device` ==

@pytest.fixture
async def live_tls_relay(tmp_path):
    """Skutecny `ap-relay` na TLS portu `127.0.0.1` pro end-to-end testy se skutecnym C++ `ithaca.ap.Device`."""
    cert_pem, key_pem = _self_signed_tls_cert()
    cert_file = tmp_path / "relay-cert.pem"
    key_file = tmp_path / "relay-key.pem"
    cert_file.write_bytes(cert_pem)
    key_file.write_bytes(key_pem)

    service_private_key = ap.core.generate_service_key()
    core = load_core(service_private_key, "1")
    cfg = build_config({
        "public_host": "relay.example.org",
        "admin.realm": "apssh",
        "push.enabled": True,
        "realm.apssh.slots_total": 32,
        "realm.apssh.contacts_enabled": False,
        "realm.apchat.slots_total": 32,
        "realm.apchat.contacts_enabled": True,
        "realm.apchat.client_role_applications": ["chat"],
        "realm.apchat.max_devices": 1,
    }, Secrets(
        service_key=service_private_key,
        smtp_password="",
        proxy_secret=PROXY_SECRET,
        redis_password="",
        totp_key=TOTP_KEY,
    ))
    redis = fakeredis.FakeAsyncRedis()
    mailer = CapturingMailer()
    push_gw = MemoryPushGateway()
    ctx = build_context(
        cfg, core, redis, mailer,
        timing=Timing(leg_pair_seconds=5.0),
        stdout=io.StringIO(), stderr=io.StringIO(),
    )
    ctx.push = PushService(ctx.store, ctx.clock, push_gw, enabled=True)
    records: list = []
    ctx.events.subscribers.append(records.append)
    await prepare(ctx)

    relay_app = create_relay_app(ctx)

    @web.middleware
    async def reverse_proxy_headers(request: web.Request, handler):
        if "X-Ap-Proxy" not in request.headers:
            forwarded = request.clone(headers={
                **request.headers,
                "X-Ap-Proxy": PROXY_SECRET,
                "X-Real-IP": "127.0.0.1",
            })
            return await handler(forwarded)
        return await handler(request)

    relay_app.middlewares.insert(0, reverse_proxy_headers)

    ssl_server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_server.load_cert_chain(str(cert_file), str(key_file))
    runner = web.AppRunner(relay_app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_server)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    ssl_client = ssl.create_default_context(cadata=cert_pem.decode("ascii"))
    try:
        yield ctx, f"localhost:{port}", cert_pem, ssl_client, mailer, records, push_gw
    finally:
        for session in list(ctx.hub.connections):
            session.post_close("shutdown")
        for session in list(ctx.hub.connections):
            await session.settle()
        await runner.cleanup()


async def _register_live_device(
    profile_dir: Path,
    relay_host: str,
    service_public_key: bytes,
    cert_pem: bytes,
    ssl_client: ssl.SSLContext,
    mailer: CapturingMailer,
    *,
    name: str,
    email: str,
    contact_applications: list[str] | None = None,
    existing_totp_secret: str = "",
) -> tuple[ap.Device, str, str]:
    """Otevri skutecny `ithaca.ap.Device` (v realmu `apchat`) a projdi celym R1/R3 tokem pres HTTPS + WSS."""
    dev = ap.Device(
        profile=str(profile_dir),
        log=False,
        transport={"test_root": cert_pem},
        default_realm="apchat",
        primary_service_key_pin=service_public_key,
        allow_phone_user_key=True,
        client_role_applications=["chat"],
        contact_applications=contact_applications or ["chat"],
    )
    dev.set_setting("relay", relay_host)
    dev.set_setting("name", name)
    dev.set_setting("device_class", "phone")
    dev.set_setting("role", "client")
    await asyncio.to_thread(dev.connect)
    await asyncio.to_thread(dev.wait_connected, 10000)

    before_mails = len(mailer.sent)
    await asyncio.to_thread(dev.register_account, email)
    await _wait_device_event(dev, "registration_started")
    while len(mailer.sent) <= before_mails:
        await asyncio.sleep(0.02)
    token = re.search(r"https://relay\.example\.org/reg/([A-Za-z0-9_-]+)", mailer.sent[-1][2]).group(1)

    async with ClientSession() as http:
        post_resp = await http.post(f"https://{relay_host}/reg/{token}", ssl=ssl_client)
        post_html = await post_resp.text()
        assert post_resp.status == 200
        match = re.search(r'<p class="secret">([A-Z2-7]+)</p>', post_html)
        totp_secret = match.group(1) if match else existing_totp_secret
        if match:
            # Overeni jednorazoveho QR i na zivem HTTPS serveru
            get_after = await http.get(f"https://{relay_host}/reg/{token}", ssl=ssl_client)
            after_html = await get_after.text()
            assert totp_secret not in after_html and '<div class="qr">' not in after_html

    await _wait_device_event(dev, "registration_email_confirmed")
    # Pri resetu (R3) pouzijeme nasledujici TOTP krok (+30 s v okne +-1), aby nedoslo k anti-replay kolizi
    offset = 30 if existing_totp_secret and not match else 0
    code = pyotp.TOTP(totp_secret).at(int(datetime.datetime.now(datetime.UTC).timestamp()) + offset)
    await asyncio.to_thread(dev.complete_registration, code)
    completed = await _wait_device_event(dev, "registration_completed")
    return dev, completed["user_id"], totp_secret


def _contact_peer_entry(ctx_account_list, user_public_key: bytes) -> dict:
    """Sestav zaznam `ContactPeer` (`device_id`, `signing_key`, `key_agreement_key`, `user_fp`) z podepsaneho seznamu."""
    described = ap.core.describe_device_list(ctx_account_list.signed_device_list)
    entry = described["devices"][0]
    return {
        "device_id": entry["device_id"],
        "signing_key": entry["signing_key"],
        "key_agreement_key": entry["key_agreement_key"],
        "user_fp": ap.core.fingerprint("user", user_public_key),
    }


async def _exchange_chat_messages(caller: ap.Device, target: ap.Device, target_device_id: bytes) -> None:
    """Otevri skutecnou E2E sifrovanou relaci `chat` pres `/ap/v1/leg/1` a prenes zpravy obema smery."""
    connect_task = asyncio.create_task(caller.connect_to_async(target_device_id, "chat", 10000))
    incoming = await _wait_device_event(target, "incoming_session")
    target_session = await asyncio.to_thread(target.accept_incoming, incoming["session_id"])
    caller_session = await connect_task
    try:
        await asyncio.gather(
            caller_session.wait_open_async(10000),
            target_session.wait_open_async(10000),
        )
        await caller_session.send_async(b"zprava-tam")
        received_target, _ = await target_session.receive_async(5000)
        assert received_target == b"zprava-tam"

        await target_session.send_async(b"zprava-zpet")
        received_caller, _ = await caller_session.receive_async(5000)
        assert received_caller == b"zprava-zpet"
    finally:
        await asyncio.to_thread(caller_session.close)
        await asyncio.to_thread(target_session.close)
        caller_session.free()
        target_session.free()


async def test_e2e_invites_cross_account_connect_groups_and_r3_reset(live_tls_relay, tmp_path):
    """End-to-end pres skutecny C++ `ap.Device` + `libap`: pozvanky, connect, skupiny a R3 reset."""
    ctx, relay_host, cert_pem, ssl_client, mailer, records, push_gw = live_tls_relay
    devices_to_free: list[ap.Device] = []
    try:
        # 1. Registrace Alice, Boba a Carol v realmu `apchat`
        # Alice povoli klientovi poslat na drat i `shell`, abychom overili ze relay `connect("shell")` odmitne!
        alice, alice_uid, alice_totp = await _register_live_device(
            tmp_path / "alice", relay_host, ctx.core.service_public_key, cert_pem, ssl_client, mailer,
            name="AlicePhone", email="alice@example.test", contact_applications=["chat", "shell"],
        )
        devices_to_free.append(alice)

        bob, bob_uid, _bob_totp = await _register_live_device(
            tmp_path / "bob", relay_host, ctx.core.service_public_key, cert_pem, ssl_client, mailer,
            name="BobPhone", email="bob@example.test",
        )
        devices_to_free.append(bob)

        carol, carol_uid, _carol_totp = await _register_live_device(
            tmp_path / "carol", relay_host, ctx.core.service_public_key, cert_pem, ssl_client, mailer,
            name="CarolPhone", email="carol@example.test",
        )
        devices_to_free.append(carol)

        alice_user = await ctx.store.get_user(alice_uid)
        bob_user = await ctx.store.get_user(bob_uid)
        carol_user = await ctx.store.get_user(carol_uid)
        alice_peer = _contact_peer_entry(await ctx.store.get_account_list(alice_uid), alice_user["user_public_key"])
        bob_peer = _contact_peer_entry(await ctx.store.get_account_list(bob_uid), bob_user["user_public_key"])
        carol_peer = _contact_peer_entry(await ctx.store.get_account_list(carol_uid), carol_user["user_public_key"])

        # 2. Cely tok pozvanky Alice <-> Bob + self-accept (`not_allowed`)
        h_ab = b"\xa1" * 8
        await asyncio.to_thread(alice.invite_create, h_ab, b"box-alice-pro-boba")
        created_ev = await _wait_device_event(alice, "invite_created")
        assert created_ev["handle"] == h_ab

        # Self-accept: Alice se pokusi prijmout vlastni pozvanku -> `not_allowed`, pozvanka zustava ziva!
        await asyncio.to_thread(alice.invite_accept, h_ab, b"box-self")
        self_fail = await _wait_device_event(alice, "operation_failed")
        assert self_fail["operation"] == "invite_accept" and self_fail["error"] == "not_allowed"

        # Bob: invite_fetch -> invite_accept -> invite_status (pending)
        await asyncio.to_thread(bob.invite_fetch, h_ab)
        fetched_ev = await _wait_device_event(bob, "invite_fetched")
        assert fetched_ev["handle"] == h_ab and fetched_ev["box"] == b"box-alice-pro-boba"

        await asyncio.to_thread(bob.invite_accept, h_ab, b"box-bob-pro-alici")
        accepted_ev = await _wait_device_event(bob, "invite_accepted")
        assert accepted_ev["handle"] == h_ab
        req_on_alice = await _wait_device_event(alice, "invite_request_received")
        assert req_on_alice["handle"] == h_ab and req_on_alice["box"] == b"box-bob-pro-alici"

        await asyncio.to_thread(bob.invite_status, h_ab)
        pending_status = await _wait_device_event(bob, "invite_status_received")
        assert pending_status["outcome"] == "pending"

        # Alice: invite_done -> Bob dostane invite_result (`done`) i invite_status (`done`)
        await asyncio.to_thread(alice.invite_done, h_ab)
        await _wait_device_event(alice, "invite_completed")
        result_on_bob = await _wait_device_event(bob, "invite_result_received")
        assert result_on_bob["handle"] == h_ab and result_on_bob["outcome"] == "done"

        await asyncio.to_thread(bob.invite_status, h_ab)
        done_status = await _wait_device_event(bob, "invite_status_received")
        assert done_status["outcome"] == "done"
        assert await ctx.store.has_contact_edge("apchat", alice_uid, bob_uid)

        # 3. Cross-account `connect`:
        #    - `connect("chat")` mezi sparovanymi kontakty Alice <-> Bob -> `ok` (plny E2E prenos dat)
        #    - `connect("shell")` mezi sparovanymi kontakty -> `not_allowed`
        #    - `connect("chat")` na nezname `device_id` -> `not_allowed` (nikoliv `peer_offline`!)
        unknown_keys = ap.core.DeviceKeys.generate()
        unknown_desc = unknown_keys.describe()
        unknown_peer = {
            "device_id": unknown_desc["device_id"],
            "signing_key": unknown_desc["signing_key"],
            "key_agreement_key": unknown_desc["key_agreement_key"],
            "user_fp": bytes(32),
        }
        alice.set_contact_peers([bob_peer, carol_peer, unknown_peer])
        bob.set_contact_peers([alice_peer, carol_peer])
        carol.set_contact_peers([alice_peer, bob_peer])

        # 3a) `connect("chat")` Alice -> Bob (`ok`)
        await _exchange_chat_messages(alice, bob, bob_peer["device_id"])

        # 3b) `connect("shell")` Alice -> Bob (`not_allowed` v C++ `ControlServer` / `connect.py`)
        mark = len(records)
        with pytest.raises(ap.errors.InvalidArgumentError):
            await alice.connect_to_async(bob_peer["device_id"], "shell", 5000)
        shell_fail = await _wait_device_event(alice, "operation_failed")
        assert shell_fail["operation"] == "connect" and shell_fail["error"] == "not_allowed"
        assert any(describe(rec) == "session_open not_allowed" for rec in records[mark:])

        # 3c) `connect("chat")` na nezname `device_id` -> `not_allowed` (NE `peer_offline` / `NotFoundError`!)
        mark = len(records)
        with pytest.raises(ap.errors.InvalidArgumentError):
            await alice.connect_to_async(unknown_peer["device_id"], "chat", 5000)
        unknown_fail = await _wait_device_event(alice, "operation_failed")
        assert unknown_fail["operation"] == "connect" and unknown_fail["error"] == "not_allowed"
        assert "session_open peer_offline" not in [describe(rec) for rec in records[mark:]]
        assert "session_open not_allowed" in [describe(rec) for rec in records[mark:]]

        # 3d) Offline sparovany kontakt s registrovanym push tokenem -> `peer_offline` + zero-knowledge push wake!
        await ctx.push.register_token("apchat", bob_peer["device_id"], "apns", "bob-apns-token")
        await asyncio.to_thread(bob.disconnect)
        for session in list(ctx.hub.connections):
            await session.settle()
        with pytest.raises(ap.errors.ApError) as offline_exc:
            await alice.connect_to_async(bob_peer["device_id"], "chat", 5000)
        assert offline_exc.value.name == "NotFound"
        offline_fail = await _wait_device_event(alice, "operation_failed")
        assert offline_fail["operation"] == "connect" and offline_fail["error"] == "peer_offline"
        assert len(push_gw.sent) == 1
        assert push_gw.sent[0]["payload"] == {"ap_wake": 1, "urgency": "normal"}
        await asyncio.to_thread(bob.connect)
        await asyncio.to_thread(bob.wait_connected, 10000)

        # 4. `group_edges_sync`:
        #    - Bez 1:1 hrany zakladatele Alice <-> Carol musi skoncit `not_allowed` (`AM-07`)!
        await asyncio.to_thread(alice.group_edges_sync, "skupina-alpha", [bob_uid, carol_uid], False)
        grp_denied = await _wait_device_event(alice, "operation_failed")
        assert grp_denied["operation"] == "group_edges_sync" and grp_denied["error"] == "not_allowed"

        #    - Bob a Carol mezi sebou NEMAJI 1:1 hranu a pred skupinou se nespoji (`not_allowed`)
        with pytest.raises(ap.errors.InvalidArgumentError):
            await bob.connect_to_async(carol_peer["device_id"], "chat", 5000)
        bc_before = await _wait_device_event(bob, "operation_failed")
        assert bc_before["error"] == "not_allowed"

        #    - Alice navaze 1:1 kontakt s Carol (Bob a Carol mezi sebou stale NEMAJI primou 1:1 hranu!)
        h_ac = b"\xa2" * 8
        await asyncio.to_thread(alice.invite_create, h_ac, b"box-alice-pro-carol")
        await _wait_device_event(alice, "invite_created")
        await asyncio.to_thread(carol.invite_accept, h_ac, b"box-carol-pro-alici")
        await _wait_device_event(carol, "invite_accepted")
        await _wait_device_event(alice, "invite_request_received")
        await asyncio.to_thread(alice.invite_done, h_ac)
        await _wait_device_event(alice, "invite_completed")
        await _wait_device_event(carol, "invite_result_received")
        assert await ctx.store.has_contact_edge("apchat", alice_uid, carol_uid)
        assert not await ctx.store.has_contact_edge("apchat", bob_uid, carol_uid)

        #    - Nyni `group_edges_sync` zakladatelky Alice projde a umozni `connect("chat")` mezi Bobem a Carol!
        await asyncio.to_thread(alice.group_edges_sync, "skupina-alpha", [bob_uid, carol_uid], False)
        grp_ok = await _wait_device_event(alice, "group_edges_synced")
        assert grp_ok["group_id"] == "skupina-alpha" and grp_ok["remove"] is False
        assert await groups.can_connect_group(ctx.store, "apchat", bob_uid, carol_uid)
        await _exchange_chat_messages(bob, carol, carol_peer["device_id"])

        # 5. Rate-limit pozvanek (`throttled`): vycerpej zbyvajici denni limit `invite_create` (20/den) u Alice
        #    (Alice uz vytvorila 2 pozvanky: h_ab a h_ac -> zbyva 18, 21. vrati `throttled`!)
        for idx in range(18):
            handle = (0xB000 + idx).to_bytes(8, "big")
            await asyncio.to_thread(alice.invite_create, handle, b"box-limit")
            await _wait_device_event(alice, "invite_created")
        await asyncio.to_thread(alice.invite_create, b"\xff" * 8, b"box-overflow")
        throttled_ev = await _wait_device_event(alice, "operation_failed")
        assert throttled_ev["operation"] == "invite_create"
        assert throttled_ev["error"] == "throttled" and throttled_ev["retry_after"] >= 1

        # 6. Reset uctu R3 u Alice: overeni odvolani stareho zarizeni, smazani push tokenu,
        #    smazani vsech starych `contact_edges` i `group_edges`!
        await ctx.push.register_token("apchat", alice_peer["device_id"], "fcm", "alice-old-fcm")
        alice_reset, reset_uid, _ = await _register_live_device(
            tmp_path / "alice-reset", relay_host, ctx.core.service_public_key, cert_pem, ssl_client, mailer,
            name="AliceNovyTelefon", email="alice@example.test",
            existing_totp_secret=alice_totp,
        )
        devices_to_free.append(alice_reset)
        assert reset_uid == alice_uid
        await _wait_device_event(alice, "account_lost")
        for session in list(ctx.hub.connections):
            await session.settle()

        # Stare `contact_edges`, `group_edges`, `user_groups` i `push_token` stareho telefonu jsou vymazany!
        assert await ctx.store.get_push_token("apchat", alice_peer["device_id"]) is None
        assert not await ctx.store.has_contact_edge("apchat", alice_uid, bob_uid)
        assert not await ctx.store.has_contact_edge("apchat", bob_uid, alice_uid)
        assert not await ctx.store.has_contact_edge("apchat", alice_uid, carol_uid)
        assert not await groups.can_connect_group(ctx.store, "apchat", alice_uid, bob_uid)
        assert not await groups.can_connect_group(ctx.store, "apchat", alice_uid, carol_uid)
        assert await ctx.redis.scard(keys.user_groups("apchat", alice_uid)) == 0

        # Resetovana Alice se uz k Bobovi bez noveho sparovani nespoji (`not_allowed`)
        alice_reset.set_contact_peers([bob_peer])
        with pytest.raises(ap.errors.InvalidArgumentError):
            await alice_reset.connect_to_async(bob_peer["device_id"], "chat", 5000)
        after_reset_fail = await _wait_device_event(alice_reset, "operation_failed")
        assert after_reset_fail["error"] == "not_allowed"
    finally:
        for dev in reversed(devices_to_free):
            with pytest.MonkeyPatch.context():
                try:
                    await asyncio.to_thread(dev.disconnect)
                except Exception:
                    pass
                dev.free()
