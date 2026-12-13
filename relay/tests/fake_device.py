"""Testovaci zarizeni: skutecny automat zarizeni z knihovny (`apssh.core.ControlClient`) pres WebSocket.

@component relay_tests
@purpose Strana zarizeni pro testy toku: klice DeviceKeys, ControlClient a DeviceSession, bajty pres aiohttp WebSocket k relay v testu.
@depends -

Zarizeni nic nesimuluje: obal relay, zpravy, podpisy seznamu, parovaci kod i apssh obal
relace dela automat knihovny. Test jen nosi bajty (`flush`, `pump`, ctecka nohy) a ceka na
udalosti automatu (`wait`).
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field

import apssh
import apssh.core
from aiohttp import WSMsgType

PROXY_SECRET = "proxy-secret-pro-testy"


def proxy_headers(address: str = "203.0.113.7") -> dict[str, str]:
    return {"X-Apssh-Proxy": PROXY_SECRET, "X-Real-IP": address}


@dataclass
class Identity:
    """Zarizeni: softwarove klice z knihovny a ucet, jak by ho zarizeni ulozilo na disk."""

    label: str
    name: str
    device_class: str = "computer"
    role: str = "both"
    account: dict | None = None      # user_id, user_public_key, signed_device_list, wrapped_user_key

    def __post_init__(self) -> None:
        self.keys = apssh.core.DeviceKeys.generate()
        described = self.keys.describe()
        self.device_id = described["device_id"]
        self.signing_key = described["signing_key"]

    def device_info(self) -> dict:
        return {"device_name": self.name, "device_class": self.device_class, "role": self.role,
                "os_account": ".\\tomas", "os_version": "Windows 11 26100", "apssh_version": "1.0.0"}

    def remember(self, event) -> None:
        """Co by vrstva nad automatem ulozila (udalosti registrace, pridani a zmeny seznamu)."""
        name = event["event"]
        if name in ("registration_completed", "device_add_completed"):
            self.account = {"user_id": event["user_id"], "user_public_key": event["user_public_key"],
                            "signed_device_list": event["signed_device_list"],
                            "wrapped_user_key": event.get("wrapped_user_key") or None}
        elif name == "device_list_changed" and self.account is not None:
            self.account["signed_device_list"] = event["signed_device_list"]


@dataclass
class DeviceClient:
    """Ridici spojeni zarizeni k relay v testu."""

    identity: Identity
    ws: object
    client: object
    clock: object
    events: list = field(default_factory=list)       # vsechny udalosti automatu v poradi
    inbox: list = field(default_factory=list)        # udalosti, ktere test jeste nevyzvedl
    log: list = field(default_factory=list)          # log automatu zarizeni

    @classmethod
    async def open(cls, http, identity: Identity, service_key: bytes, clock, realm: str = "apssh",
                   address: str = "203.0.113.7") -> DeviceClient:
        ws = await http.ws_connect("/apssh/v1/control", headers=proxy_headers(address))
        config = {"service_key": service_key, "realm": realm, "device_info": identity.device_info(),
                  "account": identity.account}
        client = apssh.core.ControlClient(config, identity.keys, clock.now_ms())
        device = cls(identity, ws, client, clock)
        await device.flush()
        return device

    # == bajty ==============================================================

    def _collect(self) -> None:
        for event in self.client.take_events():
            self.identity.remember(event)
            self.events.append(event)
            self.inbox.append(event)
        self.log += self.client.take_log()

    async def flush(self) -> None:
        data = self.client.take_output()
        if data and not self.ws.closed:
            await self.ws.send_bytes(data)
        self._collect()

    async def _receive_one(self, timeout: float) -> bool:
        """Jedna zprava WebSocketu do automatu; False = spojeni skoncilo."""
        message = await self.ws.receive(timeout=timeout)
        if message.type == WSMsgType.BINARY:
            try:
                self.client.receive(message.data, self.clock.now_ms())
            except apssh.ApsshError:
                pass                       # automat chybu sam zapsal a spojeni zavrel
            await self.flush()
            return True
        if self.client.state()["state"] != "closed":
            self.client.transport_closed("peer")
        self._collect()
        return False

    async def pump(self, timeout: float = 0.05) -> None:
        """Zpracuj vse, co uz doslo."""
        while True:
            try:
                if not await self._receive_one(timeout):
                    return
            except asyncio.TimeoutError:
                return

    # == udalosti ===========================================================

    async def wait(self, event: str, timeout: float = 5, **match):
        """Prvni nevyzvednuta udalost daneho jmena (a hodnot poli); jinak cekej na sit."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            for index, item in enumerate(self.inbox):
                if item["event"] == event and all(item.get(key) == value for key, value in match.items()):
                    return self.inbox.pop(index)
            remaining = deadline - loop.time()
            assert remaining > 0, f"udalost {event} neprisla; prisly: {[e['event'] for e in self.inbox]}"
            try:
                alive = await self._receive_one(remaining)
            except asyncio.TimeoutError:
                continue
            assert alive or any(item["event"] == event for item in self.inbox), \
                f"spojeni skoncilo, cekalo se na {event}; prisly: {[e['event'] for e in self.inbox]}"

    async def wait_any(self, *events: str, timeout: float = 5):
        """Prvni nevyzvednuta udalost z vyctu (napr. vysledek nebo chyba operace)."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            for index, item in enumerate(self.inbox):
                if item["event"] in events:
                    return self.inbox.pop(index)
            remaining = deadline - loop.time()
            assert remaining > 0, f"zadna z {events} neprisla; prisly: {[e['event'] for e in self.inbox]}"
            try:
                if not await self._receive_one(remaining):
                    remaining = 0
            except asyncio.TimeoutError:
                continue

    def names(self) -> list[str]:
        return [event["event"] for event in self.events]

    async def do(self, operation: str, *arguments) -> None:
        """Operace automatu (`start_registration`, `approve_device_add` ...) a odeslani vystupu."""
        getattr(self.client, operation)(*arguments, self.clock.now_ms())
        await self.flush()

    async def closed(self, timeout: float = 5) -> int | None:
        """Pockej na zavreni spojeni relayem; vrat kod zavreni WebSocketu."""
        while await self._receive_one(timeout):
            pass
        return self.ws.close_code

    async def close(self) -> None:
        """Zarizeni konci (`bye shutdown`)."""
        if self.client.state()["state"] != "closed":
            self.client.close()
            await self.flush()
        await self.ws.close()

    async def drop(self) -> None:
        """Vypadek site: WebSocket zmizi bez `bye`."""
        await self.ws.close()
        if self.client.state()["state"] != "closed":
            self.client.transport_closed("network")
        self._collect()


#: Kod zavreni WebSocketu nohy -> duvod pro `DeviceSession.transport_closed` (apssh-protocol.md kap. 7).
LEG_CLOSE_REASONS = {4001: "token_invalid", 4002: "pair_timeout", 1009: "protocol"}
#: Nejvetsi zprava, kterou zarizeni do nohy posle (hranice zprav nenesou vyznam).
LEG_MESSAGE_BYTES = 65536


class SessionLeg:
    """Skutecna `apssh.core.DeviceSession` nad WebSocketem datove nohy relay v testu.

    Ctecka bezi na pozadi: kazdou zpravu preda relaci, odesle jeji vystup a sebere udalosti.
    Vystup relace jde po zpravach nejvys 64 KiB; prvni vystup (32 B tokenu) jde sam.
    """

    def __init__(self, session, ws, clock) -> None:
        self.session = session
        self.ws = ws
        self.clock = clock
        self.events: list = []
        self.log: list = []
        self.received = bytearray()
        self.wire_bytes = 0                  # bajty poslane do nohy za tokenem (to, co relay preleje)
        self._send_lock = asyncio.Lock()
        self._changed = asyncio.Event()
        self._reader: asyncio.Task | None = None

    @classmethod
    async def open(cls, http, session, clock, leg_node: str = "1", address: str = "203.0.113.7") -> SessionLeg:
        ws = await http.ws_connect(f"/apssh/v1/leg/{leg_node}", headers=proxy_headers(address),
                                   max_msg_size=0)
        leg = cls(session, ws, clock)
        await leg.flush()
        leg.wire_bytes -= 32                     # prvni zprava = token nohy, relay ji nepreleva
        leg._reader = asyncio.create_task(leg._read())
        return leg

    @classmethod
    async def from_event(cls, http, device: DeviceClient, event, clock) -> SessionLeg:
        """Relace z `connect_accepted` / `incoming_session_received` automatu zarizeni."""
        return await cls.open(http, device.client.open_session(event, clock.now_ms()), clock, event["leg_node"])

    # == bajty ==============================================================

    def _collect(self) -> None:
        self.events += self.session.take_events()
        self.received += self.session.take_received()
        self.log += self.session.take_log()
        self._changed.set()

    async def flush(self) -> None:
        async with self._send_lock:              # poradi vystupu = poradi zprav
            while data := self.session.take_output():
                for start in range(0, len(data), LEG_MESSAGE_BYTES):
                    if self.ws.closed:
                        break
                    await self.ws.send_bytes(data[start:start + LEG_MESSAGE_BYTES])
                    self.wire_bytes += len(data[start:start + LEG_MESSAGE_BYTES])
        self._collect()

    async def _read(self) -> None:
        while True:
            message = await self.ws.receive()
            if message.type == WSMsgType.BINARY:
                try:
                    self.session.receive(message.data, self.clock.now_ms())
                except apssh.ApsshError:
                    pass                          # relace chybu sama zapsala a skoncila
                await self.flush()
                if self.session.state()["state"] == "closed":
                    await self.ws.close()         # relace skoncila (zaviraci ramec, chyba): konec nohy
                    return
                continue
            if message.type == WSMsgType.CLOSE:
                reason = LEG_CLOSE_REASONS.get(self.ws.close_code, "peer")
            else:
                reason = "network"
            if self.session.state()["state"] != "closed":
                self.session.transport_closed(reason)
            self._collect()
            return

    # == aplikace ===========================================================

    async def send(self, payload: bytes) -> None:
        self.session.send(payload)
        await self.flush()

    async def close(self) -> None:
        """Radny konec: zaviraci ramec, pak zavreni WebSocketu."""
        self.session.close()
        await self.flush()
        await self.ws.close()
        await self.finished()

    async def cut(self) -> None:
        """Utnuti: WebSocket se zavre bez zaviraciho ramce."""
        await self.ws.close()
        await self.finished()

    async def finished(self, timeout: float = 5) -> None:
        await asyncio.wait_for(asyncio.shield(self._reader), timeout)

    async def until(self, condition: Callable[[], bool], timeout: float = 5) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            self._changed.clear()
            if condition():
                return
            remaining = deadline - loop.time()
            assert remaining > 0, f"podminka nenastala; udalosti relace: {self.names()}"
            try:
                await asyncio.wait_for(self._changed.wait(), remaining)
            except asyncio.TimeoutError:
                pass

    async def wait(self, event: str, timeout: float = 5):
        await self.until(lambda: self.last(event) is not None, timeout)
        return self.last(event)

    def last(self, event: str):
        for item in reversed(self.events):
            if item["event"] == event:
                return item
        return None

    def names(self) -> list[str]:
        return [item["event"] for item in self.events]
