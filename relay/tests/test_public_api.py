"""Testy verejneho API, hlavicky proxy, limitu a obecneho chovani ridiciho spojeni.

@component relay_tests
@purpose compat, realms, healthz, 403 bez X-Apssh-Proxy, 429 s Retry-After, limity registrace, handshake, ping, ticho, 35 min, konec spojeni.
@depends relay
"""
from __future__ import annotations

import asyncio
import base64
import dataclasses
import time

from aiohttp import WSMsgType
from conftest import EMAIL
from fake_device import Identity, proxy_headers

from apssh_relay import limits
from apssh_relay.clock import Clock


async def test_compat(relay):
    mark = relay.mark()
    response = await relay.client.get("/apssh/v1/compat?client_version=0.1.0", headers=proxy_headers())
    body = await response.json()
    assert response.status == 200
    assert body == {"compatible": True, "relay_version": "0.1.0", "minimum_client_version": "0.1.0",
                    "service_key": base64.b64encode(relay.ctx.core.service_public_key).decode()}
    response = await relay.client.get("/apssh/v1/compat?client_version=0.0.9", headers=proxy_headers())
    assert (await response.json())["compatible"] is False
    response = await relay.client.get("/apssh/v1/compat?client_version=x", headers=proxy_headers())
    assert response.status == 400
    assert relay.events(mark) == ["compat_requested", "compat_requested"]
    line = relay.records[mark].message
    assert line == ('{"event":"compat_requested","node":"1","client_address":"203.0.113.7",'
                    '"client_version":"0.1.0","compatible":true}')


async def test_realms(relay):
    response = await relay.client.get("/apssh/v1/realms", headers=proxy_headers())
    assert await response.json() == [
        {"name": "apssh", "slots_total": 256, "slots_free": 256, "locked": False},
        {"name": "firma", "slots_total": 1, "slots_free": 1, "locked": False},
    ]


async def test_proxy_header_required(relay):
    mark = relay.mark()
    response = await relay.client.get("/apssh/v1/realms", headers={"X-Real-IP": "203.0.113.7"})
    assert response.status == 403
    response = await relay.client.get("/apssh/v1/realms", headers={"X-Apssh-Proxy": "spatne",
                                                                   "X-Real-IP": "203.0.113.7"})
    assert response.status == 403
    assert relay.events(mark) == ["proxy_header_rejected", "proxy_header_rejected"]
    # zdravi kontejneru jde bez proxy
    response = await relay.client.get("/healthz")
    assert response.status == 200 and (await response.json()) == {"status": "ok"}


async def test_public_limit_429(relay):
    for _ in range(60):
        response = await relay.client.get("/apssh/v1/realms", headers=proxy_headers("2001:db8:1:2::5"))
        assert response.status == 200
    mark = relay.mark()
    # jina adresa ze stejne /64 sdili limit
    response = await relay.client.get("/apssh/v1/realms", headers=proxy_headers("2001:db8:1:2::99"))
    assert response.status == 429 and 1 <= int(response.headers["Retry-After"]) <= 60
    assert relay.events(mark) == ["request_throttled limit=realms"]
    # jina /64 ne
    response = await relay.client.get("/apssh/v1/realms", headers=proxy_headers("2001:db8:1:3::5"))
    assert response.status == 200
    relay.clock.advance(60)
    response = await relay.client.get("/apssh/v1/realms", headers=proxy_headers("2001:db8:1:2::99"))
    assert response.status == 200


async def _register_attempt(device, email: str) -> dict:
    """Jeden pokus `register`; uspesny hned zrusi, aby slo zkusit znovu."""
    await device.do("start_registration", email)
    while True:
        event = await device.wait_any("registration_created", "operation_failed")
        if event["event"] == "operation_failed":
            return event
        await device.do("cancel_registration")
        await device.wait("registration_cancelled")
        return event


async def test_registration_limit_per_email_and_address(relay):
    device = await relay.device(Identity("pc", "PC-pracovna"), address="203.0.113.80")
    for _ in range(limits.REGISTRATION_EMAIL.count):
        assert (await _register_attempt(device, EMAIL))["event"] == "registration_created"
    mark = relay.mark()
    refused = await _register_attempt(device, EMAIL)
    assert refused["error_code"] == "throttled" and refused["retry_after"] >= 1
    assert relay.events(mark) == ["register throttled step=register limit=registration_email"]
    # i odmitnuty pokus se pocita do limitu adresy (5/h): zbyva jeden
    assert (await _register_attempt(device, "jana@firma.cz"))["event"] == "registration_created"
    mark = relay.mark()
    refused = await _register_attempt(device, "petr@firma.cz")
    assert refused["error_code"] == "throttled"
    assert relay.events(mark) == ["register throttled step=register limit=registration_address"]


async def test_bad_handshake_logged(relay):
    ws = await relay.client.ws_connect("/apssh/v1/control", headers=proxy_headers())
    mark = relay.mark()
    await ws.send_bytes(b"\x00\x05ahoj!")
    message = await ws.receive(timeout=5)
    assert message.type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
    await relay.settle()
    assert relay.events(mark) == ["relay_handshake_rejected reason=message_length"]


async def test_text_frame_closes_connection(relay):
    """Protokol zna jen binarni zpravy; textova zprava spojeni ukonci (1003, `protocol_error`)."""
    device = await relay.device(Identity("pc", "PC-pracovna"))
    mark = relay.mark()
    await device.ws.send_str("ahoj")
    assert await device.closed() == 1003
    await relay.settle()
    assert relay.events(mark) == ["disconnect ok reason=protocol_error"]


async def test_handshake_timeout(relay):
    ws = await relay.client.ws_connect("/apssh/v1/control", headers=proxy_headers())
    await asyncio.sleep(0.05)
    mark = relay.mark()
    relay.clock.advance(31)
    await relay.tick()
    message = await ws.receive(timeout=5)
    assert message.type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
    assert relay.events(mark) == ["relay_handshake_rejected reason=timeout"]


async def _keep_alive(relay, device, seconds: int, step: int = 20) -> None:
    """Posun hodin po krocich; relay pinga, zarizeni odpovida."""
    session = relay.ctx.hub.get(device.identity.device_id)
    for _ in range(seconds // step):
        relay.clock.advance(step)
        await session.tick()
        # Pong musi k relay dorazit pred dalsim posunem hodin (jinak 60 s ticha = keepalive_timeout);
        # kratsi cekani bylo pod zatizi nestabilni.
        await device.pump(0.05)
        await asyncio.sleep(0.01)
        await session.settle()


async def test_unregistered_connection_limit(relay):
    device = await relay.device(Identity("pc", "PC-pracovna"))
    mark = relay.mark()
    await _keep_alive(relay, device, 35 * 60 - 20)
    assert not device.ws.closed                    # spojeni je zive (pongy)
    await _keep_alive(relay, device, 40)
    closed = await device.wait("connection_closed")
    assert closed["reason"] == "bye_expired"
    await relay.settle()
    assert relay.events(mark) == ["disconnect ok reason=bye_expired"]


async def test_registered_connection_stays(relay):
    device, user_id, _secret = await relay.register(Identity("pc", "PC-pracovna"))
    await _keep_alive(relay, device, 40 * 60)
    assert not device.ws.closed and device.client.state()["state"] == "ready"


async def test_replaced_connection(relay):
    identity = Identity("pc", "PC-pracovna")
    first = await relay.device(identity)
    mark = relay.mark()
    await relay.device(identity)
    closed = await first.wait("connection_closed")
    assert closed["reason"] == "bye_replaced"
    await relay.settle()
    assert relay.events(mark) == ["connect ok device_state=unregistered", "disconnect ok reason=bye_replaced"]


async def test_keepalive_timeout(relay):
    device = await relay.device(Identity("pc", "PC-pracovna"))
    mark = relay.mark()
    relay.clock.advance(61)
    await relay.tick()
    assert await device.closed() is not None
    await relay.settle()
    assert relay.events(mark) == ["disconnect ok reason=keepalive_timeout"]


async def test_device_closes_cleanly(relay):
    identity = Identity("pc", "PC-pracovna")
    device = await relay.device(identity)
    mark = relay.mark()
    await device.close()
    await relay.settle()
    assert relay.events(mark) == ["disconnect ok reason=bye_shutdown"]
    assert relay.ctx.hub.get(identity.device_id) is None


async def test_network_drop(relay):
    identity = Identity("pc", "PC-pracovna")
    device = await relay.device(identity)
    mark = relay.mark()
    await device.drop()
    await relay.settle()
    assert relay.events(mark)[0].startswith("disconnect ok reason=")
    assert relay.ctx.hub.get(identity.device_id) is None
    assert not relay.ctx.hub.connections


async def test_connection_timer_runs_without_test_ticks(relay):
    """V provozu si spojeni casovac ridi samo (`next_wake_ms`): handshake bez zarizeni skonci po limitu.

    Skutecne hodiny a mez handshaku zkracena volbou jadra (`timing.handshake_timeout_ms`).
    """
    relay.ctx.clock = Clock()
    relay.ctx.timing = dataclasses.replace(relay.ctx.timing, timers=True,
                                           connection={"handshake_timeout_ms": 300})
    mark = relay.mark()
    started = time.monotonic()
    ws = await relay.client.ws_connect("/apssh/v1/control", headers=proxy_headers())
    message = await ws.receive(timeout=5)
    assert 0.25 < time.monotonic() - started < 3
    assert message.type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
    await relay.settle()
    assert relay.events(mark) == ["relay_handshake_rejected reason=timeout"]
