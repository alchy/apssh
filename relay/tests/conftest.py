"""Spolecne pripravky testu relay: fakeredis, testovaci jadro, falesne hodiny, zachytavany e-mail.

@component relay_tests
@purpose Sestavi relay proti testovaci nahrade jadra a fakeredis; pomocne kroky toku R1 a R2.
@depends relay
"""
from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass, field

import fakeredis
import pyotp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from fake_core import FIXTURES, FakeRelayCore
from fake_device import PROXY_SECRET, DeviceClient, Identity, UserKey, proxy_headers

from apssh_relay.admin_console import create_console_app
from apssh_relay.app import build_context, create_relay_app, prepare
from apssh_relay.config import Secrets, build_config
from apssh_relay.context import Timing

START = 1797120000          # 2026-12-13 (stejny cas jako zlate vektory)
TOTP_KEY = bytes(range(32))
EMAIL = "tomas@firma.cz"


class FakeClock:
    def __init__(self, now: int) -> None:
        self.current = now

    def now(self) -> int:
        return self.current

    def now_us(self) -> int:
        return self.current * 1_000_000

    def advance(self, seconds: int) -> None:
        self.current += seconds


@dataclass
class CapturingMailer:
    sent: list = field(default_factory=list)
    fail: bool = False

    async def send(self, recipient: str, subject: str, body: str) -> bool:
        if self.fail:
            return False
        self.sent.append((recipient, subject, body))
        return True


def describe(record) -> str:
    """Kratky popis udalosti pro porovnani posloupnosti: jmeno, vysledek a rozlisujici pole."""
    message = json.loads(record.message)
    parts = [message["event"]]
    if "outcome" in message:
        parts.append(message["outcome"])
    for key in ("step", "reason", "device_state", "limit", "error_code", "setting"):
        if key in message:
            parts.append(f"{key}={message[key]}")
    return " ".join(parts)


@dataclass
class RelayEnvironment:
    ctx: object
    client: TestClient
    console: TestClient
    records: list
    clock: FakeClock
    mailer: CapturingMailer
    devices: list = field(default_factory=list)

    def events(self, since: int = 0) -> list[str]:
        return [describe(record) for record in self.records[since:]]

    def mark(self) -> int:
        return len(self.records)

    async def device(self, identity: Identity, address: str = "203.0.113.7") -> DeviceClient:
        device = await DeviceClient.open(self.client, identity, address)
        self.devices.append(device)
        return device

    async def settle(self) -> None:
        """Nech dobehnout ulohy relay (uklid odpojenych spojeni)."""
        import asyncio
        for _ in range(20):
            await asyncio.sleep(0.01)

    def code(self, secret: str, offset: int = 0) -> str:
        return pyotp.TOTP(secret).at(self.clock.now() + offset)

    def registration_token(self) -> str:
        body = self.mailer.sent[-1][2]
        return re.search(r"https://relay\.example\.org/reg/([A-Za-z0-9_-]+)", body).group(1)

    async def confirm_email(self, token: str) -> str:
        """POST na registracni stranku; vrat tajemstvi TOTP ze stranky (nove QR), nebo ''."""
        response = await self.client.post(f"/reg/{token}", headers=proxy_headers("198.51.100.20"))
        text = await response.text()
        match = re.search(r'<p class="secret">([A-Z2-7]+)</p>', text)
        return match.group(1) if match else ""

    async def register(self, identity: Identity, user_key: UserKey, email: str = EMAIL,
                       realm: str = "apssh") -> tuple[DeviceClient, str, str]:
        """Cely tok R1; vrat (spojeni, user_id, tajemstvi TOTP)."""
        device = await self.device(identity)
        await device.hello(realm)
        reply = await device.call("register", email=email, device_name=identity.name,
                                  device_class=identity.device_class, realm=realm)
        secret = await self.confirm_email(self.registration_token())
        await device.notification("register_email_confirmed")
        result = await device.call("register_confirm", registration_id=reply["result"]["registration_id"],
                                   totp_code=self.code(secret))
        user_id = result["result"]["user_id"]
        device_list = user_key.signed_list(version=1, user_id=user_id, realm=realm,
                                           issued_at=self.clock.now(), devices=[identity])
        result = await device.call("account_init", user_public_key=user_key.public_key,
                                   device_list=list(device_list))
        assert result == {"reply_to": result["reply_to"], "result": {}}
        await device.drain()
        self.clock.advance(30)          # dalsi kod TOTP az v dalsim okne (anti-replay)
        return device, user_id, secret


@pytest.fixture
async def relay():
    redis = fakeredis.FakeAsyncRedis()
    secrets_ = Secrets(service_key=bytes(32), smtp_password="", proxy_secret=PROXY_SECRET,
                       redis_password="", totp_key=TOTP_KEY)
    config = build_config({"public_host": "relay.example.org", "realm.apssh.slots_total": 256,
                           "realm.firma.slots_total": 1}, secrets_)
    clock = FakeClock(START)
    mailer = CapturingMailer()
    ctx = build_context(config, FakeRelayCore(), redis, mailer, clock=clock,
                        timing=Timing(leg_pair_seconds=0.5, handshake_seconds=2.0),
                        stdout=io.StringIO(), stderr=io.StringIO())
    records: list = []
    ctx.events.subscribers.append(records.append)
    await prepare(ctx)
    client = TestClient(TestServer(create_relay_app(ctx)))
    console = TestClient(TestServer(create_console_app(ctx)))
    await client.start_server()
    await console.start_server()
    environment = RelayEnvironment(ctx, client, console, records, clock, mailer)
    try:
        yield environment
    finally:
        for device in environment.devices:
            await device.ws.close()
        await client.close()
        await console.close()


# == shoda zprav se zlatymi priklady =========================================================

_MESSAGES = json.loads((FIXTURES / "messages.json").read_text(encoding="utf-8"))


def _shape(value):
    if isinstance(value, dict):
        return {key: _shape(item) for key, item in value.items()}
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return [_shape(value[0])]
    return type(value).__name__ if not isinstance(value, (str, bytes)) else "atom"


def _fixture_shapes() -> dict[str, list]:
    shapes: dict[str, list] = {}
    for example in _MESSAGES["messages"]:
        value = cbor_value(example["cbor"])
        if "reply_to" in value:
            rule = "error" if "error" in value else example["name"].removesuffix("_result")
            rule = {"hello_result_unregistered": "hello", "hello_result_registered": "hello",
                    "hello_result_pending_registration": "hello",
                    "hello_result_pending_account_init": "hello",
                    "hello_result_pending_device_add_approved": "hello",
                    "empty": "empty"}.get(example["name"], rule)
        else:
            rule = value["type"]
        shapes.setdefault(rule, []).append(_shape(value))
    return shapes


def cbor_value(hex_text: str):
    import cbor2
    return cbor2.loads(bytes.fromhex(hex_text))


def keys_of(shape) -> set:
    """Vsechny cesty klicu v tvaru zpravy."""
    paths = set()

    def walk(value, prefix):
        if isinstance(value, dict):
            for key, item in value.items():
                paths.add(prefix + key)
                walk(item, prefix + key + ".")
        elif isinstance(value, list) and value:
            walk(value[0], prefix + "[].")
    walk(shape, "")
    return paths


FIXTURE_SHAPES = _fixture_shapes()
#: Pravidla, jejichz vysledek je prazdna mapa (fixture `empty_result`).
EMPTY_RESULT_RULES = {"account_init", "register_cancel", "device_add_approve", "device_add_reject", "ping"}


def assert_messages_match_fixtures(devices: list[DeviceClient]) -> set[str]:
    """Kazda zprava od relay ma klice jako nektery priklad stejneho pravidla v messages.json.

    Pole, ktera jsou ve schematu volitelna, smi chybet (priklad je muze mit).
    Vrati mnozinu overenych pravidel.
    """
    checked = set()
    for device in devices:
        for rule, message in device.received:
            rule = "empty" if rule in EMPTY_RESULT_RULES and "result" in message else rule
            examples = FIXTURE_SHAPES.get(rule)
            assert examples, f"v messages.json neni priklad pro {rule}"
            own = keys_of(_shape(message))
            assert any(own <= keys_of(example) for example in examples) or any(
                keys_of(example) <= own for example in examples), (rule, own)
            # klice navic oproti vsem prikladum nejsou dovolene
            union = set().union(*(keys_of(example) for example in examples))
            assert own <= union | {"result.pending.user_id", "result.pending.user_public_key",
                                   "result.pending.device_list", "result.pending.wrapped_user_key",
                                   "replaces_device_id", "wrapped_user_key", "result.user_id",
                                   "result.pending", "result.pending.kind", "result.pending.id",
                                   "result.pending.state", "result.pending.expires_at",
                                   "error.retry_after", "device_list"}, (rule, own - union)
            checked.add(rule)
    return checked
