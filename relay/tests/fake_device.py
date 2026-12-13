"""Testovaci zarizeni: identita s falesnymi klici a klient ridiciho spojeni pres WebSocket.

@component relay_tests
@purpose Strana zarizeni pro testy toku (falesny obal z fake_core, CBOR pres cbor2); NIKDY DO PROVOZU.
@depends -
"""
from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass, field

import cbor2
from aiohttp import WSMsgType

from fake_core import (
    FAKE_TAG,
    RELAY_CONTEXT,
    canonical,
    device_id_of,
    fake_public_key,
    fake_sign,
    handshake_hash,
    key_agreement_signature,
)

PROXY_SECRET = "proxy-secret-pro-testy"


def proxy_headers(address: str = "203.0.113.7") -> dict[str, str]:
    return {"X-Apssh-Proxy": PROXY_SECRET, "X-Real-IP": address}


@dataclass
class Identity:
    """Zarizeni: podpisovy a dohodovy klic (falesne), id = skutecny otisk."""

    label: str
    name: str
    device_class: str = "computer"
    role: str = "both"

    def __post_init__(self) -> None:
        self.signing_key = fake_public_key(self.label + "/signing")
        self.key_agreement_key = fake_public_key(self.label + "/agreement")
        self.device_id = device_id_of(self.signing_key)
        self.key_agreement_signature = key_agreement_signature(self.signing_key, self.key_agreement_key)

    def device_info(self) -> dict:
        return {"device_name": self.name, "device_class": self.device_class, "role": self.role,
                "os_account": ".\\tomas", "os_version": "Windows 11 26100", "apssh_version": "1.0.0"}

    def entry(self, added_at: int) -> dict:
        return {"device_id": self.device_id, "name": self.name, "device_class": self.device_class,
                "signing_key": self.signing_key, "key_agreement_key": self.key_agreement_key,
                "key_agreement_signature": self.key_agreement_signature, "added_at": added_at}


@dataclass
class UserKey:
    label: str = "user"

    def __post_init__(self) -> None:
        self.public_key = fake_public_key(self.label + "/user")

    def signed_list(self, *, version: int, user_id: str, realm: str, issued_at: int,
                    devices: list[Identity], previous: bytes | None = None,
                    added_at: dict | None = None) -> tuple[bytes, bytes]:
        """Podepsany seznam `(list_bytes, signature)`; zarizeni serazena podle device_id."""
        added_at = added_at or {}
        content = {
            "version": version,
            "previous_list_hash": hashlib.sha256(previous).digest() if previous else bytes(32),
            "user_id": user_id, "realm": realm, "issued_at": issued_at,
            "devices": [device.entry(added_at.get(device.label, issued_at))
                        for device in sorted(devices, key=lambda item: item.device_id)],
        }
        list_bytes = canonical(content)
        return list_bytes, fake_sign(self.public_key, b"apssh-list/1" + list_bytes)


@dataclass
class DeviceClient:
    """Ridici spojeni zarizeni k relay v testu."""

    identity: Identity
    ws: object
    inbox: list = field(default_factory=list)
    received: list = field(default_factory=list)     # (pravidlo, zprava) vsech prijatych zprav
    request_types: dict = field(default_factory=dict)
    next_id: int = 1

    @classmethod
    async def open(cls, client, identity: Identity, address: str = "203.0.113.7") -> DeviceClient:
        ws = await client.ws_connect("/apssh/v1/control", headers=proxy_headers(address))
        device = cls(identity, ws)
        await device.handshake()
        return device

    async def handshake(self) -> None:
        message1 = hashlib.sha256(self.identity.label.encode()).digest() + bytes(16)
        await self.ws.send_bytes(len(message1).to_bytes(2, "big") + message1)
        reply = await self.ws.receive(timeout=5)
        message2 = reply.data[2:]
        auth = canonical({
            "signing_key": self.identity.signing_key,
            "signature": fake_sign(self.identity.signing_key,
                                   RELAY_CONTEXT + handshake_hash(message1, message2)),
            "protocol_versions": [1],
        })
        await self.send_frame(auth)

    async def send_frame(self, plaintext: bytes) -> None:
        frame = plaintext + FAKE_TAG
        await self.ws.send_bytes(len(frame).to_bytes(2, "big") + frame)

    async def send(self, message: dict) -> None:
        await self.send_frame(canonical(message))

    async def _receive_one(self, timeout: float = 5) -> dict | None:
        message = await self.ws.receive(timeout=timeout)
        if message.type != WSMsgType.BINARY:
            return None
        data = message.data
        assert int.from_bytes(data[:2], "big") == len(data) - 2
        assert data[-16:] == FAKE_TAG
        decoded = cbor2.loads(data[2:-16])
        if "reply_to" in decoded:
            rule = self.request_types.get(decoded["reply_to"], "?")
            self.received.append(("error" if "error" in decoded else rule, decoded))
        else:
            self.received.append((decoded["type"], decoded))
        return decoded

    async def call(self, message_type: str, **fields) -> dict:
        """Posli pozadavek a vrat odpoved (`result` nebo `error`); oznameni jdou do `inbox`."""
        request_id = self.next_id
        self.next_id += 1
        self.request_types[request_id] = message_type
        await self.send({"type": message_type, "request_id": request_id, **fields})
        while True:
            message = await self._receive_one()
            assert message is not None, "spojeni skoncilo bez odpovedi"
            if message.get("reply_to") == request_id:
                return message
            self.inbox.append(message)

    async def notification(self, message_type: str, timeout: float = 5) -> dict:
        for index, message in enumerate(self.inbox):
            if message.get("type") == message_type:
                return self.inbox.pop(index)
        while True:
            message = await self._receive_one(timeout)
            assert message is not None, f"spojeni skoncilo, cekalo se na {message_type}"
            if message.get("type") == message_type:
                return message
            self.inbox.append(message)

    async def drain(self, timeout: float = 0.05) -> None:
        """Nacti vse, co uz doslo (do `inbox`)."""
        while True:
            try:
                message = await self._receive_one(timeout)
            except asyncio.TimeoutError:
                return
            if message is None:
                return
            self.inbox.append(message)

    async def hello(self, realm: str = "apssh", device_list=None) -> dict:
        fields = {"realm": realm, "protocol_versions": [1], "device_info": self.identity.device_info()}
        if device_list is not None:
            fields["device_list"] = list(device_list)
        return await self.call("hello", **fields)

    async def closed(self, timeout: float = 5) -> int | None:
        """Pockej na zavreni spojeni relayem; vrat kod zavreni."""
        while True:
            message = await self.ws.receive(timeout=timeout)
            if message.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING):
                return self.ws.close_code
            if message.type == WSMsgType.BINARY:
                data = message.data
                decoded = cbor2.loads(data[2:-16])
                self.received.append((decoded.get("type", "?"), decoded))
                self.inbox.append(decoded)

    async def close(self) -> None:
        await self.ws.close()
