"""Testy zero-knowledge push probuzeni (`PushService` a `MemoryPushGateway`).

@component relay_tests
@purpose Prazdny wake-up payload bez metadat (Zakon 2), coalescing 10 s pro chat a 30 s pro hovor, registrace/odregistrace.
@depends relay
"""
from __future__ import annotations

import fakeredis

from ap_relay.push import MemoryPushGateway, PushService
from ap_relay.store import Store

from conftest import FakeClock, START


def _make_service() -> tuple[PushService, MemoryPushGateway, FakeClock]:
    store = Store(fakeredis.FakeAsyncRedis())
    clock = FakeClock(START)
    gateway = MemoryPushGateway()
    return PushService(store, clock, gateway), gateway, clock


async def test_push_payload_is_strictly_zero_knowledge():
    """Wake-up payload nese VYHRADNE `ap_wake` a `urgency` - zadny text, odesilatel ani `conversation_id`."""
    service, gateway, _clock = _make_service()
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
    service, gateway, clock = _make_service()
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
    service, gateway, _clock = _make_service()
    dev = b"\xcc" * 32

    assert await service.send_wake_ping("apchat", dev, "normal") == {"status": "no_token"}
    assert await service.register_token("apchat", dev, "sms", "tok") == {"status": "invalid"}
    assert await service.register_token("apchat", dev, "apns_voip", "") == {"status": "invalid"}
    assert await service.register_token("apchat", dev, "apns_voip", "voip-tok-789") == {"status": "ok"}
    assert await service.send_wake_ping("apchat", dev, "urgent") == {"status": "invalid"}

    assert await service.unregister_token("apchat", dev) == {"status": "ok"}
    assert await service.send_wake_ping("apchat", dev, "call") == {"status": "no_token"}
    assert gateway.sent == []
