"""Testovaci zarizeni: skutecny automat zarizeni z knihovny (`apssh.core.ControlClient`) pres WebSocket.

@component relay_tests
@purpose Strana zarizeni pro testy toku: klice DeviceKeys, ControlClient, bajty pres aiohttp WebSocket k relay v testu.
@depends -

Zarizeni nic nesimuluje: obal relay, zpravy, podpisy seznamu i parovaci kod dela automat
knihovny. Test jen nosi bajty (`flush`, `pump`) a ceka na udalosti automatu (`wait`).
"""
from __future__ import annotations

import asyncio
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
