"""Zarizeni pro zivou zkousku: profil na disku, ridici spojeni a relace pres datovou nohu relay.

Jen nosi bajty mezi WebSocketem (aiohttp) a automaty knihovny (`apssh.core.ControlClient`,
`apssh.core.DeviceSession`) a uklada, co automat ohlasi. Logika protokolu tu neni: zpravy,
podpisy, parovaci kod, apssh obal i casove meze dela knihovna.

Profil = slozka (mimo repozitar) se souborem `device.json`: klice zarizeni
(`DeviceKeys.serialize_for_tests`, jen pro zkousky - klic neni v cipu), udaje zarizeni, realm,
klic sluzby relay a ucet (user_id, verejny klic uzivatele, podepsany seznam, obaleny klic).
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import time
from collections.abc import Callable
from pathlib import Path

import aiohttp
import apssh
import apssh.core

#: Nejvetsi zprava, kterou skript posle do nohy (hranice zprav WebSocketu nenesou vyznam).
LEG_MESSAGE_BYTES = 65536
#: Kod zavreni nohy -> duvod pro `DeviceSession.transport_closed` (apssh-protocol.md kap. 7).
LEG_CLOSE_REASONS = {4001: "token_invalid", 4002: "pair_timeout", 1009: "protocol"}
PROFILE_FILE = "device.json"
_ACCOUNT_BYTES = ("user_public_key", "signed_device_list", "wrapped_user_key")


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def _b64(value: bytes | None) -> str | None:
    return base64.b64encode(value).decode() if value is not None else None


def _unb64(value: str | None) -> bytes | None:
    return base64.b64decode(value) if value is not None else None


#: Pole, ktera se nevypisuji (jednorazove tokeny nohy - do logu ani na obrazovku nepatri).
SECRET_FIELDS = ("session_token",)


def describe_value(value) -> str:
    """Kratky tisk hodnoty udalosti: kratke bajty hex, dlouhe jen delka, tokeny skryte."""
    if isinstance(value, (bytes, bytearray)):
        return value.hex() if len(value) <= 32 else f"<{len(value)} B>"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{key}: {'<skryto>' if key in SECRET_FIELDS else describe_value(item)}"
                               for key, item in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(describe_value(item) for item in value) + "]"
    return repr(value)


def describe_event(event) -> str:
    fields = {key: value for key, value in event.items() if key != "event"}
    return f"{event['event']} {describe_value(fields)}" if fields else event["event"]


# == profil ===================================================================


class Profile:
    """Stav jednoho zarizeni mezi kroky zkousky (soubor `device.json` ve slozce profilu)."""

    def __init__(self, folder: Path, data: dict) -> None:
        self.folder = folder
        self.data = data
        self.keys = apssh.core.DeviceKeys.from_serialized(_unb64(data["keys"]))
        self.device_id = self.keys.describe()["device_id"]

    @classmethod
    def create(cls, folder: Path, realm: str, device_info: dict) -> Profile:
        folder.mkdir(parents=True, exist_ok=True)
        if (folder / PROFILE_FILE).exists():
            raise SystemExit(f"profil {folder} uz existuje - pro nove zarizeni zvol prazdnou slozku")
        keys = apssh.core.DeviceKeys.generate()
        profile = cls(folder, {"keys": _b64(keys.serialize_for_tests()), "realm": realm,
                               "device_info": device_info, "service_key": None, "account": None})
        profile.save()
        return profile

    @classmethod
    def load(cls, folder: Path) -> Profile:
        path = folder / PROFILE_FILE
        if not path.exists():
            raise SystemExit(f"profil {folder} neexistuje (nejdriv krok register / device-add)")
        return cls(folder, json.loads(path.read_text(encoding="utf-8")))

    def save(self) -> None:
        path = self.folder / PROFILE_FILE
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
        if os.name != "nt":
            os.chmod(temporary, 0o600)          # obsahuje soukrome klice zarizeni
        temporary.replace(path)

    @property
    def name(self) -> str:
        return self.data["device_info"]["device_name"]

    @property
    def realm(self) -> str:
        return self.data["realm"]

    def account(self) -> dict | None:
        stored = self.data.get("account")
        if stored is None:
            return None
        account = dict(stored)
        for key in _ACCOUNT_BYTES:
            account[key] = _unb64(account.get(key))
        return account

    def set_account(self, account: dict) -> None:
        stored = dict(account)
        for key in _ACCOUNT_BYTES:
            stored[key] = _b64(stored.get(key) or None)
        self.data["account"] = stored
        self.save()

    def remember(self, event) -> None:
        """Co vrstva nad automatem uklada: novy ucet a novejsi podepsany seznam."""
        name = event["event"]
        if name in ("registration_completed", "device_add_completed"):
            self.set_account({"user_id": event["user_id"], "user_public_key": event["user_public_key"],
                              "signed_device_list": event["signed_device_list"],
                              "wrapped_user_key": event.get("wrapped_user_key") or None})
        elif name == "device_list_changed" and self.data.get("account") is not None:
            account = self.account()
            account["signed_device_list"] = event["signed_device_list"]
            self.set_account(account)


# == relay ====================================================================


class Relay:
    """Adresa relay a hlavicky. `base` = `https://<jmeno>` (nebo `http://127.0.0.1:<port>` v testu)."""

    def __init__(self, address: str, proxy_secret: str = "") -> None:
        self.base = address.rstrip("/") if "://" in address else f"https://{address}"
        # Bez nginx (jen mistni zkouska) musi hlavicku proxy poslat klient sam.
        self.headers = {"X-Apssh-Proxy": proxy_secret, "X-Real-IP": "127.0.0.1"} if proxy_secret else {}

    def url(self, path: str) -> str:
        return self.base + path

    async def service_key(self, http: aiohttp.ClientSession, profile: Profile, out) -> bytes:
        """Klic sluzby z `compat`; pri prvnim pouziti se ulozi do profilu, pak se jen porovna."""
        async with http.get(self.url("/apssh/v1/compat"), params={"client_version": "0.1.0"},
                            headers=self.headers) as response:
            compat = await response.json()
        out(f"compat: compatible={compat['compatible']} relay_version={compat['relay_version']}")
        key = base64.b64decode(compat["service_key"])
        stored = _unb64(profile.data.get("service_key"))
        if stored is None:
            profile.data["service_key"] = _b64(key)
            profile.save()
        elif stored != key:
            raise SystemExit("klic sluzby relay se zmenil proti profilu - jiny relay nebo vymeneny klic")
        return key


# == ridici spojeni ===========================================================


class LiveControl:
    """Ridici spojeni zarizeni: automat `ControlClient` nad WebSocketem, ctecka a casovac na pozadi."""

    def __init__(self, label: str, profile: Profile, client, ws, out) -> None:
        self.label = label
        self.profile = profile
        self.client = client
        self.ws = ws
        self.out = out
        self.inbox: list = []
        self._changed = asyncio.Event()
        self._send_lock = asyncio.Lock()
        self._tasks: list[asyncio.Task] = []

    @classmethod
    async def open(cls, http: aiohttp.ClientSession, relay: Relay, profile: Profile, label: str, out) -> LiveControl:
        service_key = await relay.service_key(http, profile, out)
        config = {"service_key": service_key, "realm": profile.realm, "device_info": profile.data["device_info"],
                  "account": profile.account()}
        ws = await http.ws_connect(relay.url("/apssh/v1/control"), headers=relay.headers)
        control = cls(label, profile, apssh.core.ControlClient(config, profile.keys, now_ms()), ws, out)
        await control.flush()
        control._tasks = [asyncio.create_task(control._read()), asyncio.create_task(control._timer())]
        return control

    def _collect(self) -> None:
        for event in self.client.take_events():
            self.profile.remember(event)
            self.inbox.append(event)
            self.out(f"[{self.label}] udalost: {describe_event(event)}")
        for entry in self.client.take_log():
            self.out(f"[{self.label}] log: {entry['message']}")
        self._changed.set()

    async def flush(self) -> None:
        async with self._send_lock:
            data = self.client.take_output()
            if data and not self.ws.closed:
                await self.ws.send_bytes(data)
        self._collect()

    async def _read(self) -> None:
        while True:
            message = await self.ws.receive()
            if message.type == aiohttp.WSMsgType.BINARY:
                try:
                    self.client.receive(message.data, now_ms())
                except apssh.ApsshError:
                    pass                          # automat chybu zapsal a spojeni zavrel
                await self.flush()
                continue
            if self.client.state()["state"] != "closed":
                self.client.transport_closed("peer" if message.type == aiohttp.WSMsgType.CLOSE else "network")
            self._collect()
            return

    async def _timer(self) -> None:
        """`tick` nejpozdeji v `next_wake_ms` (ping, meze); 0 = automat skoncil."""
        while True:
            wake = self.client.next_wake_ms()
            if wake == 0:
                return
            await asyncio.sleep(min(60.0, max(0.05, (wake - now_ms()) / 1000)))
            self.client.tick(now_ms())
            await self.flush()

    async def do(self, operation: str, *arguments) -> None:
        """Operace automatu (`start_registration`, `connect` ...) a odeslani vystupu."""
        getattr(self.client, operation)(*arguments, now_ms())
        await self.flush()

    async def wait_any(self, *events: str, timeout: float = 30, **match):
        """Prvni nevyzvednuta udalost z vyctu (a s hodnotami poli `match`)."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            self._changed.clear()
            for index, item in enumerate(self.inbox):
                if item["event"] in events and all(item.get(key) == value for key, value in match.items()):
                    return self.inbox.pop(index)
            if self.client.state()["state"] == "closed":
                raise SystemExit(f"[{self.label}] ridici spojeni skoncilo, cekalo se na {events}")
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise SystemExit(f"[{self.label}] {events} neprislo do {timeout:.0f} s")
            try:
                await asyncio.wait_for(self._changed.wait(), remaining)
            except asyncio.TimeoutError:
                pass

    async def close(self) -> None:
        """Konec spojeni (`bye shutdown`)."""
        if self.client.state()["state"] != "closed":
            self.client.close()
            await self.flush()
        await self.ws.close()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)


# == relace mezi zarizenimi ===================================================


class LiveSession:
    """Relace `DeviceSession` nad WebSocketem datove nohy relay."""

    def __init__(self, label: str, control: LiveControl, session, ws, out) -> None:
        self.label = label
        self.control = control
        self.session = session
        self.ws = ws
        self.out = out
        self.events: list = []
        self.received = bytearray()
        self.received_at: float | None = None
        self.wire_bytes = 0
        self._changed = asyncio.Event()
        self._send_lock = asyncio.Lock()
        self._reader: asyncio.Task | None = None

    @classmethod
    async def open(cls, http: aiohttp.ClientSession, relay: Relay, control: LiveControl, event,
                   label: str, out) -> LiveSession:
        """Relace z `connect_accepted` / `incoming_session_received`; noha na stejny host jako ridici spojeni."""
        session = control.client.open_session(event, now_ms())
        ws = await http.ws_connect(relay.url(f"/apssh/v1/leg/{event['leg_node']}"), headers=relay.headers,
                                   max_msg_size=0)
        live = cls(label, control, session, ws, out)
        await live.flush()                       # prvni vystup = 32 B tokenu, sam v prvni zprave
        live.wire_bytes -= 32
        live._reader = asyncio.create_task(live._read())
        return live

    def _collect(self) -> None:
        for event in self.session.take_events():
            self.events.append(event)
            self.out(f"[{self.label}] relace: {describe_event(event)}")
            if event["event"] == "device_list_changed":
                # Novejsi seznam od protejsku: ulozit a predat automatu ridiciho spojeni.
                self.control.client.accept_peer_device_list(event["signed_device_list"], now_ms())
                self.control.profile.remember(event)
        received = self.session.take_received()
        if received:
            self.received += received
            self.received_at = time.perf_counter()
        for entry in self.session.take_log():
            self.out(f"[{self.label}] log relace: {entry['message']}")
        self._changed.set()

    async def flush(self) -> None:
        async with self._send_lock:
            while data := self.session.take_output():
                for start in range(0, len(data), LEG_MESSAGE_BYTES):
                    if self.ws.closed:
                        break
                    piece = data[start:start + LEG_MESSAGE_BYTES]
                    await self.ws.send_bytes(piece)
                    self.wire_bytes += len(piece)
        self._collect()

    async def _read(self) -> None:
        while True:
            message = await self.ws.receive()
            if message.type == aiohttp.WSMsgType.BINARY:
                try:
                    self.session.receive(message.data, now_ms())
                except apssh.ApsshError:
                    pass                          # relace chybu zapsala a skoncila
                await self.flush()
                if self.session.state()["state"] == "closed":
                    await self.ws.close()
                    return
                continue
            if message.type == aiohttp.WSMsgType.CLOSE:
                reason = LEG_CLOSE_REASONS.get(self.ws.close_code, "peer")
            else:
                reason = "network"
            if self.session.state()["state"] != "closed":
                self.session.transport_closed(reason)
            self._collect()
            return

    async def send(self, payload: bytes) -> None:
        self.session.send(payload)
        await self.flush()

    async def until(self, condition: Callable[[], bool], timeout: float, what: str) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            self._changed.clear()
            if condition():
                return
            if self.session.state()["state"] == "closed" and self._reader is not None and self._reader.done():
                raise SystemExit(f"[{self.label}] relace skoncila, cekalo se na {what}")
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise SystemExit(f"[{self.label}] {what} nenastalo do {timeout:.0f} s")
            try:
                await asyncio.wait_for(self._changed.wait(), remaining)
            except asyncio.TimeoutError:
                pass

    def last(self, event: str):
        for item in reversed(self.events):
            if item["event"] == event:
                return item
        return None

    async def close(self) -> None:
        """Radny konec: zaviraci ramec, pak zavreni nohy."""
        if self.session.state()["state"] != "closed":
            self.session.close()
            await self.flush()
        await self.ws.close()
        await self.finished()

    async def finished(self, timeout: float = 10) -> None:
        if self._reader is not None:
            await asyncio.wait_for(asyncio.shield(self._reader), timeout)
