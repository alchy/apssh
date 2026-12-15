"""Zlate vektory apchat: apchat/tests/fixtures/chat-frames.json.

@component apchat-tools
@purpose Vyrobi (nebo s --check overi) zlate vektory relace `chat`: id konverzaci, klice uloziste a ramce v1 i odmitnuta tela, referencnim kodekem apssh_cbor.
@depends -
"""
import argparse
import hashlib
import hmac
import json
import pathlib
import sys

# Referencni kodek CBOR je v knihovne (deps/ithaca-lib/tools/apssh).
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "deps" / "ithaca-lib" / "tools" / "apssh"))
import apssh_cbor  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "chat-frames.json"

A = bytes([0x11]) * 32
B = bytes([0x22]) * 32
STREAM_A = bytes([0xA1]) * 8
STREAM_B = bytes([0xB2]) * 8
USER_ID = "u_0123456789abcdef0123456789abcdef"
OTHER_USER_ID = "u_fedcba9876543210fedcba9876543210"
MASTER = bytes(range(32))


def self_conversation_id(user_id):
    return hashlib.sha256(b"apchat-self/1\x00" + user_id.encode("ascii")).digest()[:16]


def contact_conversation_id(a, b):
    low, high = sorted([a, b])
    return hashlib.sha256(b"apchat-contact/1\x00" + low.encode("ascii") + b"\x00" + high.encode("ascii")).digest()[:16]


def hkdf_sha256(ikm, info, length=32):
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()   # prazdna sul = 32 nul (RFC 5869)
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def hexed(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {key: hexed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [hexed(item) for item in value]
    return value


def build():
    own = self_conversation_id(USER_ID)
    pair = contact_conversation_id(USER_ID, OTHER_USER_ID)
    message = {"type": "message", "conversation_id": pair, "origin_device_id": A, "stream": STREAM_A, "seq": 1,
               "sent_at_ms": 1765700000000, "text": "Ahoj"}
    frames = [
        ("hello_1", {"type": "hello", "protocol_versions": [1], "device_id": A}),
        ("hello_1_2", {"type": "hello", "protocol_versions": [1, 2], "device_id": A}),
        ("sync_contact", {"type": "sync", "conversation_id": pair, "kind": "contact",
                         "have": [{"origin_device_id": A, "stream": STREAM_A, "seq": 3}], "more": False}),
        ("sync_self_empty", {"type": "sync", "conversation_id": own, "kind": "self", "have": [], "more": False}),
        ("message_ahoj", message),
        ("message_self_lines", {"type": "message", "conversation_id": own, "origin_device_id": B, "stream": STREAM_B,
                                "seq": 2, "sent_at_ms": 1765700000001, "text": "řádek 1\nřádek 2"}),
        ("ack_1", {"type": "ack", "conversation_id": pair, "origin_device_id": A, "stream": STREAM_A,
                   "received": 1, "have": 1}),
        ("ack_gap", {"type": "ack", "conversation_id": pair, "origin_device_id": A, "stream": STREAM_A,
                     "received": 3, "have": 1}),
        ("presence_away", {"type": "presence", "state": "away", "note": "", "changed_at": 1765700000}),
        ("typing_on", {"type": "typing", "conversation_id": pair, "active": True}),
        ("bye_idle", {"type": "bye", "reason": "idle"}),
    ]
    refusals = [
        ("extra_key", dict(message, command="ls"), "field"),
        ("missing_key", {key: item for key, item in message.items() if key != "stream"}, "field"),
        ("text_empty", dict(message, text=""), "field"),
        ("text_too_long", dict(message, text="a" * 8193), "field"),
        ("text_control", dict(message, text="a\x01b"), "text"),
        ("seq_zero", dict(message, seq=0), "field"),
        ("seq_too_big", dict(message, seq=2 ** 53), "field"),
        ("stream_short", dict(message, stream=bytes(7)), "field"),
        ("versions_descending", {"type": "hello", "protocol_versions": [2, 1], "device_id": A}, "field"),
        ("versions_empty", {"type": "hello", "protocol_versions": [], "device_id": A}, "field"),
        ("have_unsorted", {"type": "sync", "conversation_id": pair, "kind": "contact", "more": False,
                           "have": [{"origin_device_id": B, "stream": STREAM_B, "seq": 1},
                                    {"origin_device_id": A, "stream": STREAM_A, "seq": 1}]}, "have_order"),
        ("have_duplicate", {"type": "sync", "conversation_id": pair, "kind": "contact", "more": False,
                            "have": [{"origin_device_id": A, "stream": STREAM_A, "seq": 1},
                                     {"origin_device_id": A, "stream": STREAM_A, "seq": 2}]}, "have_order"),
        ("kind_group", {"type": "sync", "conversation_id": pair, "kind": "group", "have": [], "more": False}, "field"),
        ("ack_received_zero", {"type": "ack", "conversation_id": pair, "origin_device_id": A, "stream": STREAM_A,
                               "received": 0, "have": 0}, "field"),
        ("type_skip", {"type": "skip", "conversation_id": pair}, "unknown_type"),
        ("bye_later", {"type": "bye", "reason": "later"}, "field"),
        ("note_newline", {"type": "presence", "state": "away", "note": "a\nb", "changed_at": 1}, "text"),
    ]
    return {
        "format": 1,
        "ids": {"user_id": USER_ID, "device_a": A.hex(), "device_b": B.hex(), "stream_a": STREAM_A.hex(),
                "stream_b": STREAM_B.hex(), "self_conversation_id": own.hex(), "other_user_id": OTHER_USER_ID, "contact_conversation_id": pair.hex()},
        "keys": {"master": MASTER.hex(),
                 "conversation_key": hkdf_sha256(MASTER, b"apchat-store/1\x00" + pair).hex(),
                 "state_key": hkdf_sha256(MASTER, b"apchat-state/1").hex()},
        "frames": [{"name": name, "json": hexed(frame),
                    "frame": (lambda body: (len(body).to_bytes(2, "big") + body).hex())(apssh_cbor.encode(frame))}
                   for name, frame in frames],
        "refusals": [{"name": name, "body": apssh_cbor.encode(frame).hex(), "reason": reason}
                     for name, frame, reason in refusals],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="jen porovnat se souborem")
    parser.add_argument("--output", default=str(FIXTURE))
    arguments = parser.parse_args()
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    path = pathlib.Path(arguments.output)
    if arguments.check:
        if not path.exists() or path.read_bytes() != text.encode("utf-8"):
            print("chat-frames.json is out of date: run apchat/tools/generate_chat_fixture.py", file=sys.stderr)
            return 1
        return 0
    path.write_bytes(text.encode("utf-8"))   # vzdy LF, i na Windows
    return 0


if __name__ == "__main__":
    sys.exit(main())
