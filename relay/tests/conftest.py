"""Spolecne pripravky testu relay: skutecne jadro, fakeredis, falesne hodiny, zachytavany e-mail.

@component relay_tests
@purpose Sestavi relay proti skutecnemu jadru (balicek ithaca.ap) a fakeredis; pomocne kroky toku R1 a R2.
@depends relay

Jadro (sdilena knihovna `ap` a balicek `ithaca.ap`) se hleda stejne jako v provozu: balicek
z `../deps/ithaca-lib/python` (pyproject pythonpath), knihovna podle `AP_LIBRARY` nebo
`deps/ithaca-lib/build*/ap/`. Bez nich testy skonci hned s vysvetlenim.
"""
from __future__ import annotations

import asyncio
import io
import json
import re
from dataclasses import dataclass, field

import fakeredis
import pyotp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from ap_relay.core import CoreUnavailable, load_core

try:
    from ithaca import ap
    import ithaca.ap.core
    CORE = load_core(ap.core.generate_service_key(), "1")
except (ImportError, CoreUnavailable) as missing:   # pragma: no cover - zalezi na prostredi
    pytest.exit(f"testy relay potrebuji skutecne jadro (balicek ithaca.ap a sdilenou knihovnu): {missing}",
                returncode=4)

from fake_device import PROXY_SECRET, DeviceClient, Identity, proxy_headers  # noqa: E402

from ap_relay.admin_console import create_console_app  # noqa: E402
from ap_relay.app import build_context, create_relay_app, prepare  # noqa: E402
from ap_relay.config import Secrets, build_config  # noqa: E402
from ap_relay.context import Timing  # noqa: E402

START = 1797120000          # 2026-12-13 (stejny cas jako zlate vektory)
TOTP_KEY = bytes(range(32))
EMAIL = "tomas@example.test"


class FakeClock:
    def __init__(self, now: int) -> None:
        self.current = now

    def now(self) -> int:
        return self.current

    def now_ms(self) -> int:
        return self.current * 1000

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
    for key in ("step", "reason", "device_state", "limit", "error_code", "setting", "email_kind"):
        if message.get(key):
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

    def messages(self, since: int = 0) -> list[dict]:
        return [json.loads(record.message) for record in self.records[since:]]

    def mark(self) -> int:
        return len(self.records)

    async def device(self, identity: Identity, address: str = "203.0.113.7", realm: str = "ap",
                     hello: bool = True) -> DeviceClient:
        """Otevri ridici spojeni; automat sam udela handshake a `hello`."""
        device = await DeviceClient.open(self.client, identity, self.ctx.core.service_public_key, self.clock,
                                         realm=realm, address=address)
        self.devices.append(device)
        if hello:
            await device.wait("hello_completed")
            await self.settle()
        return device

    async def settle(self) -> None:
        """Nech dobehnout doruceni mezi spojenimi a uklid odpojenych spojeni."""
        for _ in range(3):
            for session in list(self.ctx.hub.connections):
                await session.settle()
            await asyncio.sleep(0.02)

    async def wait_event(self, event: str, since: int = 0, timeout: float = 5) -> dict:
        """Prvni udalost relay daneho jmena od znacky `since` (datova noha pise audit az po zavreni nohou)."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            for message in self.messages(since):
                if message["event"] == event:
                    return message
            assert loop.time() < deadline, f"udalost {event} neprisla; prisly: {self.events(since)}"
            await asyncio.sleep(0.02)

    async def tick(self) -> None:
        """Casove meze vsech spojeni (relay v testu sam `tick` nevola)."""
        for session in list(self.ctx.hub.connections):
            await session.tick()
        await self.settle()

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

    async def register(self, identity: Identity, email: str = EMAIL, realm: str = "ap",
                       secret: str = "") -> tuple[DeviceClient, str, str]:
        """Cely tok R1 (u resetu se stavajicim tajemstvim); vrat (spojeni, user_id, tajemstvi TOTP)."""
        device = await self.device(identity, realm=realm)
        await device.do("start_registration", email)
        await device.wait("registration_created")
        secret = await self.confirm_email(self.registration_token()) or secret
        await device.wait("registration_email_confirmed")
        await device.do("confirm_registration", self.code(secret))
        completed = await device.wait("registration_completed")
        await self.settle()
        self.clock.advance(30)          # dalsi kod TOTP az v dalsim okne (anti-replay)
        return device, completed["user_id"], secret

    async def two_devices(self) -> tuple[DeviceClient, DeviceClient, str]:
        """Ucet s PC (both) a notebookem (client), oba online a bez nevyzvednutych udalosti."""
        pc, user_id, secret = await self.register(Identity("pc", "PC-pracovna"))
        await pc.pump()
        pc.inbox.clear()
        laptop = await self.add_device(Identity("laptop", "PC-notebook", role="client"), secret, pc)
        await laptop.pump()
        laptop.inbox.clear()
        await pc.pump()
        pc.inbox.clear()
        return pc, laptop, user_id

    async def request_device_add(self, identity: Identity, secret: str, email: str = EMAIL,
                                 address: str = "203.0.113.7", realm: str = "ap") -> tuple[DeviceClient, bytes]:
        """Nove zarizeni: zadost a kod z telefonu; vrat (spojeni, pairing_id)."""
        device = await self.device(identity, address=address, realm=realm)
        await device.do("start_device_add", email)
        created = await device.wait("device_add_created")
        await device.do("confirm_device_add", self.code(secret))
        await device.wait("device_add_code_ready")
        await self.settle()
        return device, created["pairing_id"]

    async def add_device(self, identity: Identity, secret: str, approver: DeviceClient,
                         others: tuple = (), realm: str = "ap") -> DeviceClient:
        """Cely tok R2: zadost, schvaleni pocitacem `approver`, potvrzeni parovaciho kodu."""
        device, pairing_id = await self.request_device_add(identity, secret, realm=realm)
        requested = await approver.wait("device_add_requested", pairing_id=pairing_id)
        assert requested["new_device_id"] == identity.device_id
        for other in others:
            await other.wait("device_add_requested", pairing_id=pairing_id)
        await approver.do("approve_device_add", pairing_id)
        await approver.wait("device_add_decided")
        await self.settle()
        await device.do("confirm_pairing_code")
        await device.wait("device_add_completed")
        await self.settle()
        for other in (approver, *others):
            await other.pump()
            other.inbox.clear()
        self.clock.advance(30)
        return device


@pytest.fixture
async def relay():
    async for environment in _relay_environment({
            "public_host": "relay.example.org", "realm.ap.slots_total": 256,
            "realm.firma.slots_total": 1, "connect.client_role_applications": ["chat"]}):
        yield environment


async def _relay_environment(raw: dict):
    """Relay v pameti s danou konfiguraci (stejne jako fixture `relay`, jen jina konfigurace)."""
    redis = fakeredis.FakeAsyncRedis()
    secrets_ = Secrets(service_key=bytes(32), smtp_password="", proxy_secret=PROXY_SECRET,
                       redis_password="", totp_key=TOTP_KEY)
    config = build_config(raw, secrets_)
    clock = FakeClock(START)
    mailer = CapturingMailer()
    ctx = build_context(config, CORE, redis, mailer, clock=clock,
                        timing=Timing(leg_pair_seconds=0.5, timers=False),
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
        await environment.settle()
        await client.close()
        await console.close()
