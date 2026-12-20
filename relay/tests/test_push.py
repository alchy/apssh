"""Testy zero-knowledge push probuzeni (`PushService` a `MemoryPushGateway`, H-06 odlozeno do v1.1).

@component relay_tests
@purpose Vychozi vypnuti v produkci (`push_disabled`, zadna RAM/Redis uloziste), opt-in testovaci rezim, nulovy znalostni payload a coalescing.
@depends relay
"""
from __future__ import annotations

import io
from dataclasses import dataclass

import fakeredis
import pytest

from ap_relay import control
from ap_relay.app import build_context, serve
from ap_relay.config import ConfigError, Secrets, build_config
from ap_relay.context import Timing
from ap_relay.push import MemoryPushGateway, PushService
from ap_relay.store import Store

from conftest import CORE, CapturingMailer, FakeClock, START, TOTP_KEY
from fake_device import PROXY_SECRET


@dataclass
class _DummyControlSession:
    user_id: str
    realm: str
    device_id: bytes
    client_address: str = "203.0.113.9"
    closed: bool = False


def _make_service(*, enabled: bool = True) -> tuple[PushService, MemoryPushGateway, Store, FakeClock]:
    store = Store(fakeredis.FakeAsyncRedis())
    clock = FakeClock(START)
    gateway = MemoryPushGateway()
    return PushService(store, clock, gateway, enabled=enabled), gateway, store, clock


async def test_h06_push_disabled_by_default_in_production():
    """H-06: V produkci je `push.enabled` vychoze False; `push_register` vraci `push_disabled` a nic neuklada."""
    secrets_ = Secrets(service_key=bytes(32), proxy_secret=PROXY_SECRET, totp_key=TOTP_KEY)
    cfg = build_config({
        "public_host": "relay.example.org",
        "admin.realm": "apchat",
        "realm.apchat.slots_total": 16,
        "realm.apchat.contacts_enabled": True,
    }, secrets_)
    assert cfg.push_enabled is False
    assert cfg["push.enabled"] is False
    assert cfg["push_enabled"] is False

    ctx = build_context(
        cfg, CORE, fakeredis.FakeAsyncRedis(), CapturingMailer(),
        clock=FakeClock(START), timing=Timing(timers=False),
        stdout=io.StringIO(), stderr=io.StringIO(),
    )
    assert ctx.push is not None and ctx.push.enabled is False

    dev = b"\xdd" * 32
    sess = _DummyControlSession(user_id="u_alice", realm="apchat", device_id=dev)

    # `control.HANDLERS["push_register"]` i primy `ctx.push.register_token` odmitnou token jako `push_disabled`
    res = await control.HANDLERS["push_register"](
        ctx, sess, {"platform": "apns", "token": "prod-token-must-not-be-stored"},
    )
    assert res == {"status": "push_disabled"}
    assert await ctx.push.register_token("apchat", dev, "fcm", "tok") == {"status": "push_disabled"}
    assert await ctx.push.send_wake_ping("apchat", dev, "normal") == {"status": "push_disabled"}
    assert await control.HANDLERS["push_unregister"](ctx, sess, {}) == {"status": "push_disabled"}
    assert await ctx.store.get_push_token("apchat", dev) is None

    # Neregistrovane zarizeni dostane `not_allowed`
    unauth = _DummyControlSession(user_id="", realm="apchat", device_id=dev)
    assert await control.HANDLERS["push_register"](
        ctx, unauth, {"platform": "apns", "token": "tok"},
    ) == {"status": "not_allowed"}

    # Produkcni `serve()` odmitne zapnute `push.enabled=True`, protoze realna brana je odlozena do v1.1
    bad_prod_cfg = build_config({
        "public_host": "relay.example.org",
        "push_enabled": True,
    }, secrets_)
    with pytest.raises(ConfigError, match="v1.1"):
        await serve(bad_prod_cfg)


async def test_h06_push_opt_in_test_mode_via_control_handler():
    """H-06: V opt-in testovacim rezimu (`push.enabled=True` + explicitni `MemoryPushGateway`) registrace i wake funguji."""
    secrets_ = Secrets(service_key=bytes(32), proxy_secret=PROXY_SECRET, totp_key=TOTP_KEY)
    cfg = build_config({
        "public_host": "relay.example.org",
        "admin.realm": "apchat",
        "push.enabled": True,
        "realm.apchat.slots_total": 16,
        "realm.apchat.contacts_enabled": True,
    }, secrets_)
    assert cfg.push_enabled is True
    redis = fakeredis.FakeAsyncRedis()
    clock = FakeClock(START)
    gw = MemoryPushGateway()
    ctx = build_context(
        cfg, CORE, redis, CapturingMailer(), clock=clock, timing=Timing(timers=False),
        stdout=io.StringIO(), stderr=io.StringIO(),
    )
    ctx.push = PushService(ctx.store, clock, gw, enabled=True)

    dev = b"\xee" * 32
    sess = _DummyControlSession(user_id="u_alice", realm="apchat", device_id=dev)
    assert await control.HANDLERS["push_register"](
        ctx, sess, {"platform": "fcm", "token": "opt-in-tok-1"},
    ) == {"status": "ok"}
    assert (await ctx.store.get_push_token("apchat", dev))["token"] == "opt-in-tok-1"
    assert await ctx.push.notify_wake("apchat", dev, "normal") == {"status": "sent"}
    assert len(gw.sent) == 1
    assert await control.HANDLERS["push_unregister"](ctx, sess, {}) == {"status": "ok"}
    assert await ctx.store.get_push_token("apchat", dev) is None


async def test_push_payload_is_strictly_zero_knowledge():
    """Wake-up payload nese VYHRADNE `ap_wake` a `urgency` - zadny text, odesilatel ani `conversation_id`."""
    service, gateway, _store, _clock = _make_service(enabled=True)
    dev = b"\xaa" * 32

    assert await service.register_token("apchat", dev, "apns", "apns-tok-123") == {"status": "ok"}
    assert await service.send_wake_ping("apchat", dev, "normal") == {"status": "sent"}
    assert await service.send_wake_ping("apchat", dev, "call") == {"status": "sent"}

    assert len(gateway.sent) == 2
    assert gateway.sent[0] == {
        "platform": "apns",
        "token": "apns-tok-123",
        "payload": {"ap_wake": 1, "urgency": "normal"},
    }
    assert gateway.sent[1] == {
        "platform": "apns",
        "token": "apns-tok-123",
        "payload": {"ap_wake": 1, "urgency": "call"},
    }
    for entry in gateway.sent:
        assert set(entry["payload"].keys()) == {"ap_wake", "urgency"}


async def test_push_coalescing_10s_chat_and_30s_call():
    """Coalescing: max 1 chat (`normal`) wake-up za 10 s a max 1 hovor (`call`) za 30 s per cil."""
    service, gateway, _store, clock = _make_service(enabled=True)
    dev = b"\xbb" * 32
    assert await service.register_token("apchat", dev, "fcm", "fcm-tok-456") == {"status": "ok"}

    # Chat (`normal`): prvni projde, za 9 s sloucen, za 10 s projde znovu
    assert await service.send_wake_ping("apchat", dev, "normal") == {"status": "sent"}
    clock.advance(9)
    assert await service.send_wake_ping("apchat", dev, "normal") == {"status": "coalesced"}
    clock.advance(1)
    assert await service.send_wake_ping("apchat", dev, "normal") == {"status": "sent"}

    # Hovor (`call`): nezavisle na `normal`, okno 30 s
    assert await service.send_wake_ping("apchat", dev, "call") == {"status": "sent"}
    clock.advance(29)
    assert await service.send_wake_ping("apchat", dev, "call") == {"status": "coalesced"}
    clock.advance(1)
    assert await service.send_wake_ping("apchat", dev, "call") == {"status": "sent"}

    assert len(gateway.sent) == 4


async def test_push_registration_validation_and_unregister():
    """Validace platforem (`apns`, `apns_voip`, `fcm`), odregistrace a chybne vstupy."""
    service, gateway, _store, _clock = _make_service(enabled=True)
    dev = b"\xcc" * 32

    assert await service.send_wake_ping("apchat", dev, "normal") == {"status": "no_token"}
    assert await service.register_token("apchat", dev, "sms", "tok") == {"status": "invalid"}
    assert await service.register_token("apchat", dev, "apns_voip", "") == {"status": "invalid"}
    assert await service.register_token("apchat", dev, "apns_voip", "voip-tok-789") == {"status": "ok"}
    assert await service.send_wake_ping("apchat", dev, "urgent") == {"status": "invalid"}

    assert await service.unregister_token("apchat", dev) == {"status": "ok"}
    assert await service.send_wake_ping("apchat", dev, "call") == {"status": "no_token"}
    assert gateway.sent == []
