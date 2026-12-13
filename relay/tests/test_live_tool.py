"""Nastroj zive zkousky (`tools/live/apssh_live.py`) proti relay pustenemu mistne.

@component relay_tests
@purpose Kroky register, device-add, connect a status nastroje zive zkousky proti relay na 127.0.0.1 (fakeredis, zachytavany e-mail, skutecne hodiny); kody TOTP z tajemstvi ze stranky registrace.
@depends relay

Relay bezi jako v provozu (skutecne hodiny, casovace spojeni), jen bez nginx: hlavicku proxy
posila nastroj sam (`--proxy-secret`). Clovek je nahrazeny funkci `ask`: odkaz z e-mailu
otevre stranku (POST potvrzeni), z ni vezme tajemstvi TOTP a spocita kody.
"""
from __future__ import annotations

import asyncio
import io
import json
import re
import sys
import time
from pathlib import Path

import fakeredis
import pyotp
import pytest
from aiohttp import ClientSession
from aiohttp.test_utils import TestServer
from conftest import CORE, TOTP_KEY, CapturingMailer, describe
from fake_device import PROXY_SECRET, proxy_headers

from apssh_relay.app import build_context, create_relay_app, prepare
from apssh_relay.config import Secrets, build_config
from apssh_relay.context import Timing

LIVE_TOOLS = Path(__file__).resolve().parents[2] / "tools" / "live"
sys.path.insert(0, str(LIVE_TOOLS))
import apssh_live  # noqa: E402

EMAIL = "zkouska@example.org"


@pytest.fixture
async def local_relay():
    redis = fakeredis.FakeAsyncRedis()
    secrets_ = Secrets(service_key=bytes(32), smtp_password="", proxy_secret=PROXY_SECRET,
                       redis_password="", totp_key=TOTP_KEY)
    config = build_config({"public_host": "relay.example.org", "realm.apssh.slots_total": 16}, secrets_)
    mailer = CapturingMailer()
    ctx = build_context(config, CORE, redis, mailer, timing=Timing(leg_pair_seconds=5.0),
                        stdout=io.StringIO(), stderr=io.StringIO())
    records: list = []
    ctx.events.subscribers.append(records.append)
    await prepare(ctx)
    server = TestServer(create_relay_app(ctx), host="127.0.0.1")
    await server.start_server()
    try:
        yield server, mailer, records
    finally:
        await server.close()


class Human:
    """Clovek u obou zarizeni: odkaz z e-mailu, autentikator, porovnani parovacich kodu."""

    def __init__(self, server: TestServer, mailer: CapturingMailer) -> None:
        self.server = server
        self.mailer = mailer
        self.secret = ""
        self.prompts: list[str] = []
        self.codes_used = 0

    async def open_link(self) -> None:
        """Ceka na e-mail, otevre odkaz (GET), potvrdi (POST) a „naskenuje“ QR: tajemstvi ze stranky."""
        while not self.mailer.sent:
            await asyncio.sleep(0.05)
        token = re.search(r"https://relay\.example\.org/reg/([A-Za-z0-9_-]+)", self.mailer.sent[-1][2]).group(1)
        async with ClientSession(base_url=str(self.server.make_url("/"))) as http:
            page = await http.get(f"/reg/{token}", headers=proxy_headers("127.0.0.1"))
            assert page.status == 200
            confirmed = await http.post(f"/reg/{token}", headers=proxy_headers("127.0.0.1"))
            self.secret = re.search(r'<p class="secret">([A-Z2-7]+)</p>', await confirmed.text()).group(1)

    async def ask(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if "Kod z autentikatoru" in prompt:
            # kazdy dalsi kod z dalsiho okna (relay brani opakovanemu pouziti kroku; okno +-1)
            code = pyotp.TOTP(self.secret).at(int(time.time()) + 30 * self.codes_used)
            self.codes_used += 1
            return code
        assert "Souhlasi oba kody" in prompt
        return "a"


async def test_live_tool_walks_all_four_steps(local_relay, tmp_path):
    server, mailer, records = local_relay
    human = Human(server, mailer)
    relay_address = str(server.make_url("")).rstrip("/")
    common = ["--relay", relay_address, "--proxy-secret", PROXY_SECRET]
    profile_a, profile_b = tmp_path / "zarizeni-a", tmp_path / "zarizeni-b"
    lines: list[str] = []

    # 1. registrace A: clovek mezitim otevre odkaz z e-mailu
    link = asyncio.create_task(human.open_link())
    await apssh_live.run([*common, "register", "--profile", str(profile_a), "--email", EMAIL], lines.append, human.ask)
    await link
    stored = json.loads((profile_a / "device.json").read_text(encoding="utf-8"))
    assert stored["account"]["user_id"].startswith("u_")
    assert any("[A] udalost: registration_completed" in line for line in lines)
    assert any(line.startswith("[A] log: ") for line in lines)

    # 2. pridani B, schvali A; parovaci kod se ukaze na obou
    lines.clear()
    await apssh_live.run([*common, "device-add", "--profile", str(profile_b), "--approver", str(profile_a),
                          "--email", EMAIL], lines.append, human.ask)
    rows = [line for line in lines if line.startswith(">>>     ")]
    assert len(rows) == 8 and rows[:4] == rows[4:]                # 4 radky po 4 skupinach, na obou stejne
    assert not any("session_token" in line and "<skryto>" not in line for line in lines)
    stored_b = json.loads((profile_b / "device.json").read_text(encoding="utf-8"))
    assert stored_b["account"]["user_id"] == stored["account"]["user_id"]

    # 3. spojeni A -> B a prenos 1 MiB kazdym smerem
    lines.clear()
    await apssh_live.run([*common, "connect", "--caller", str(profile_a), "--target", str(profile_b),
                          "--size", "1M"], lines.append, human.ask)
    assert sum("obsah sedi" in line for line in lines) == 2
    assert any("session_token: <skryto>" in line for line in lines)
    assert any("zavreni: B vidi reason=peer clean=True" in line for line in lines)
    assert "session_close ok reason=peer" in [describe(record) for record in records]

    # 4. stav obou zarizeni
    lines.clear()
    await apssh_live.run([*common, "status", str(profile_a), str(profile_b)], lines.append, human.ask)
    assert sum("stav registered" in line for line in lines) == 2
    assert any("[B] seznam zarizeni:" in line for line in lines)


async def test_profile_inside_the_repository_is_refused():
    with pytest.raises(SystemExit, match="uvnitr repozitare"):
        await apssh_live.run(["--relay", "relay.invalid", "status", str(LIVE_TOOLS)])
