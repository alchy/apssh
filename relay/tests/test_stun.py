"""STUN relay: spravny dotaz dostane adresu odesilatele, vse ostatni nic; pocet odpovedi je omezeny.

@component relay-tests
@purpose Test odpovedi STUN a jejiho omezeni.
@depends relay
"""
import asyncio
import socket
import struct

from apssh_relay import stun

COOKIE = b"\x21\x12\xa4\x42"
REQUEST = struct.pack("!HH", 1, 0) + COOKIE + bytes(range(12))


def mapped(answer: bytes) -> tuple[bytes, int]:
    assert answer[:2] == b"\x01\x01" and answer[4:20] == REQUEST[4:20]
    assert answer[20:22] == b"\x00\x20"
    port = struct.unpack("!H", answer[26:28])[0] ^ 0x2112
    return bytes(a ^ b for a, b in zip(answer[28:], answer[4:20])), port


def test_reply_carries_the_sender_address():
    assert mapped(stun.reply(REQUEST, "192.0.2.7", 41658)) == (socket.inet_aton("192.0.2.7"), 41658)
    assert mapped(stun.reply(REQUEST, "::ffff:192.0.2.7", 5)) == (socket.inet_aton("192.0.2.7"), 5)
    assert mapped(stun.reply(REQUEST, "2001:db8::1", 65535)) == (socket.inet_pton(socket.AF_INET6, "2001:db8::1"), 65535)
    assert len(stun.reply(REQUEST, "2001:db8::1", 1)) <= 44


def test_anything_else_is_ignored():
    for data in (b"", REQUEST[:19], b"\x01\x01" + REQUEST[2:], REQUEST[:4] + b"abcd" + REQUEST[8:],
                 REQUEST + b"\x00", struct.pack("!HH", 1, 8) + REQUEST[4:], REQUEST + bytes(600)):
        assert stun.reply(data, "192.0.2.7", 1) is None


def test_answers_are_limited_per_address():
    sent = []
    now = [0.0]

    class Transport:
        def sendto(self, data, address):
            sent.append(address)

    protocol = stun.StunProtocol(clock=lambda: now[0])
    protocol.connection_made(Transport())
    for _ in range(100):
        protocol.datagram_received(REQUEST, ("192.0.2.7", 1))
    assert len(sent) == 30
    protocol.datagram_received(REQUEST, ("192.0.2.8", 1))
    now[0] = 10.0
    protocol.datagram_received(REQUEST, ("192.0.2.7", 1))
    assert len(sent) == 32


def test_over_a_real_socket():
    async def run():
        transport = await stun.start("127.0.0.1", 0)
        port = transport.get_extra_info("sockname")[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(("127.0.0.1", 0))
            client.setblocking(False)
            loop = asyncio.get_running_loop()
            await loop.sock_sendto(client, REQUEST, ("127.0.0.1", port))
            answer = await asyncio.wait_for(loop.sock_recv(client, 100), 5)
            assert mapped(answer) == (socket.inet_aton("127.0.0.1"), client.getsockname()[1])
        transport.close()

    asyncio.run(run())
