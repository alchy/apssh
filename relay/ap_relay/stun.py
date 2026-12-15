"""STUN (RFC 8489, jen Binding): zarizeni se zepta, z jake adresy a portu ho relay vidi.

@component relay
@purpose Odpoved na dotaz STUN pres UDP pro prostup NATem; nic neuklada, neloguje a nepreposila.
@depends -

Odpovida jen na spravne utvoreny Binding Request a jen adresou odesilatele (nejvys 44 B, takze se
k zesilovani provozu nehodi). Pocet odpovedi na jednu adresu je omezeny pevnym oknem v pameti.
Dotaz neni overeny: kdo se zepta, dozvi se jen svou vlastni adresu.
"""
from __future__ import annotations

import asyncio
import ipaddress
import struct
import time

_COOKIE = b"\x21\x12\xa4\x42"
_REQUEST = 0x0001
_SUCCESS = 0x0101
_XOR_MAPPED_ADDRESS = 0x0020
_WINDOW_SECONDS = 10
_PER_WINDOW = 30          # odpovedi na jednu adresu za okno (klient se pta po 0,5 s, nejvys par sekund)
_ADDRESSES_MAX = 4096     # pojistka pameti; po zaplneni se v okne novym adresam neodpovida


def reply(data: bytes, host: str, port: int) -> bytes | None:
    """Odpoved na datagram `data` od `host:port`, nebo None, kdyz to neni Binding Request."""
    if not 20 <= len(data) <= 548 or data[4:8] != _COOKIE:
        return None
    kind, length = struct.unpack("!HH", data[:4])
    if kind != _REQUEST or length % 4 or 20 + length != len(data):
        return None
    address = ipaddress.ip_address(host.split("%", 1)[0])
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    mask = data[4:20]                       # magicke cislo + cislo transakce
    value = bytes((0, 1 if address.version == 4 else 2)) + struct.pack("!H", port ^ 0x2112)
    value += bytes(a ^ b for a, b in zip(address.packed, mask))
    attribute = struct.pack("!HH", _XOR_MAPPED_ADDRESS, len(value)) + value
    return struct.pack("!HH", _SUCCESS, len(attribute)) + data[4:20] + attribute


class StunProtocol(asyncio.DatagramProtocol):
    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._window = -1
        self._counts: dict[str, int] = {}
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:
        self._transport = transport

    def datagram_received(self, data: bytes, address) -> None:
        host, port = address[0], address[1]
        answer = reply(data, host, port)
        if answer is None or self._transport is None or not self._allowed(host):
            return
        self._transport.sendto(answer, address)

    def error_received(self, error) -> None:      # treba ICMP "port nedostupny" od odesilatele
        pass

    def _allowed(self, host: str) -> bool:
        window = int(self._clock() // _WINDOW_SECONDS)
        if window != self._window:
            self._window, self._counts = window, {}
        count = self._counts.get(host, 0)
        if count >= _PER_WINDOW or (count == 0 and len(self._counts) >= _ADDRESSES_MAX):
            return False
        self._counts[host] = count + 1
        return True


async def start(host: str, port: int) -> asyncio.DatagramTransport:
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(StunProtocol, local_addr=(host, port))
    return transport
