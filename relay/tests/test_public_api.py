"""Testy verejneho API, hlavicky proxy, limitu a obecneho chovani ridiciho spojeni.

@component relay_tests
@purpose compat, realms, healthz, 403 bez X-Apssh-Proxy, 429 s Retry-After, limity registrace, handshake, ping, 35 min.
@depends -
"""
from __future__ import annotations

import base64

from aiohttp import WSMsgType
from conftest import EMAIL
from fake_device import DeviceClient, Identity, proxy_headers

PC = Identity("pc", "PC-pracovna")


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


async def test_registration_limit_per_email_and_address(relay):
    device = await relay.device(PC, address="203.0.113.80")
    await device.hello()
    for _ in range(3):
        reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                                  realm="apssh")
        assert "result" in reply
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    assert reply["error"]["code"] == "throttled" and reply["error"]["retry_after"] >= 1
    # i odmitnuty pokus se pocita do limitu adresy (5/h): zbyva jeden
    for index in range(1):
        reply = await device.call("register", email=f"jana{index}@firma.cz", device_name=PC.name,
                                  device_class="computer", realm="apssh")
        assert "result" in reply
    reply = await device.call("register", email="petr@firma.cz", device_name=PC.name,
                              device_class="computer", realm="apssh")
    assert reply["error"]["code"] == "throttled"
    assert relay.events()[-1] == "register throttled step=register"


async def test_email_failure(relay):
    relay.mailer.fail = True
    device = await relay.device(PC)
    await device.hello()
    mark = relay.mark()
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    assert reply["error"] == {"code": "unavailable", "retry_after": 60}
    assert relay.events(mark) == ["register ok step=register", "register email_failed step=email_sent"]


async def test_bad_handshake_logged(relay):
    ws = await relay.client.ws_connect("/apssh/v1/control", headers=proxy_headers())
    mark = relay.mark()
    await ws.send_bytes(b"\x00\x05ahoj!")
    message = await ws.receive(timeout=5)
    assert message.type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
    await relay.settle()
    assert relay.events(mark) == ["relay_handshake_rejected reason=message_length"]


async def test_message_before_hello_not_allowed(relay):
    device = await relay.device(PC)
    reply = await device.call("register", email=EMAIL, device_name=PC.name, device_class="computer",
                              realm="apssh")
    assert reply["error"] == {"code": "not_allowed"}
    reply = await device.call("ping")
    assert reply["result"] == {}


async def test_unknown_type_and_invalid(relay):
    device = await relay.device(PC)
    await device.hello()
    reply = await device.call("neco_noveho")
    assert reply["error"] == {"code": "unknown_type"}
    reply = await device.call("register", email="NE-EMAIL", device_name=PC.name, device_class="computer",
                              realm="apssh")
    assert reply["error"] == {"code": "invalid"}


async def test_unregistered_connection_limit(relay):
    device = await relay.device(PC)
    await device.hello()
    mark = relay.mark()
    session = relay.ctx.hub.get(PC.device_id)
    relay.clock.advance(35 * 60)
    session.last_received = relay.clock.now()       # spojeni je zive (pongy), ale neregistrovane
    await session.check_timers(relay.clock.now())
    bye = await device.notification("bye")
    assert bye["reason"] == "expired"
    await relay.settle()
    assert relay.events(mark) == ["disconnect ok reason=bye_expired"]


async def test_replaced_connection(relay):
    first = await relay.device(PC)
    await first.hello()
    second = await relay.device(PC)
    await second.hello()
    assert (await first.notification("bye"))["reason"] == "replaced"


async def test_relay_ping(relay):
    device = await relay.device(PC)
    await device.hello()
    session = relay.ctx.hub.get(PC.device_id)
    relay.clock.advance(25)
    await session.check_timers(relay.clock.now())
    ping = await device.notification("ping")
    assert set(ping) == {"type", "request_id"}
    await device.send({"reply_to": ping["request_id"], "result": {}})
    await relay.settle()
    assert session.open_pings == {} or not session.open_pings


async def test_keepalive_timeout(relay):
    device = await relay.device(PC)
    await device.hello()
    session = relay.ctx.hub.get(PC.device_id)
    mark = relay.mark()
    relay.clock.advance(61)
    await session.check_timers(relay.clock.now())
    assert await device.closed() is not None
    await relay.settle()
    assert relay.events(mark) == ["disconnect ok reason=keepalive_timeout"]


async def test_device_client_closes_cleanly(relay):
    device: DeviceClient = await relay.device(PC)
    await device.hello()
    mark = relay.mark()
    await device.send({"type": "bye", "reason": "shutdown"})
    await device.closed()
    await relay.settle()
    assert relay.events(mark) == ["disconnect ok reason=bye_shutdown"]
    assert relay.ctx.hub.get(PC.device_id) is None
