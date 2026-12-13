"""TESTOVACI NAHRADA JADRA PROTOKOLU - NIKDY DO PROVOZU.

@component relay_tests
@purpose Zjednodusene plneni rozhrani core_api pro testy toku relay (bez sifrovani, falesne podpisy).
@depends relay

##############################################################################################
#  POZOR: Tohle NENI jadro protokolu apssh a NESMI se pouzit mimo testy.                      #
#                                                                                            #
#  * obal relay NESIFRUJE (ramce jsou otevreny text s nulovou "znackou"),                    #
#  * "podpisy" jsou SHA-512 nad verejnym klicem a daty - podvrhne je kdokoli,                #
#  * validace zprav pokryva jen to, co potrebuji testy toku.                                 #
#                                                                                            #
#  Provozni kod relay tenhle modul nikdy neimportuje; jadro nacita jen                       #
#  `apssh_relay.core.load_core` z knihovny ithaca-lib (`apssh.server`).                      #
##############################################################################################
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path

import cbor2

from apssh_relay.core_api import (
    AuthenticatedDevice,
    DeviceEntry,
    EnvelopeResult,
    IncomingMessage,
    ListDecision,
    LogRecord,
)

FIXTURES = Path(__file__).resolve().parents[2] / "deps" / "ithaca-lib" / "tests" / "fixtures" / "apssh"
MAXIMUM_MESSAGE = 65519
HANDSHAKE_BYTES = 48
FAKE_TAG = bytes(16)
RELAY_CONTEXT = b"apssh/1 relay\x00init\x00"


# == falesne klice a podpisy ==================================================================


def fake_public_key(label: str) -> bytes:
    """65 B ve tvaru nekomprimovaneho bodu P-256 (0x04 || X || Y) - jen tvar, ne bod."""
    return b"\x04" + hashlib.sha256(label.encode() + b"/x").digest() + hashlib.sha256(label.encode() + b"/y").digest()


def fake_sign(public_key: bytes, data: bytes) -> bytes:
    """Falesny „podpis“ 64 B: SHA-512(znacka || verejny klic || data). Spocita ho kdokoli."""
    return hashlib.sha512(b"apssh-fake-signature" + public_key + data).digest()


def fingerprint(role: bytes, key: bytes) -> bytes:
    """Skutecny tvar otisku (apssh-protocol.md kap. 2) - jen SHA-256, zadna kryptografie navic."""
    return hashlib.sha256(role + b"\x00" + key).digest()


def device_id_of(signing_key: bytes) -> bytes:
    return fingerprint(b"apssh-device/1", signing_key)


def key_agreement_signature(signing_key: bytes, key_agreement_key: bytes) -> bytes:
    return fake_sign(signing_key, b"apssh-ka/1" + device_id_of(signing_key) + key_agreement_key)


def canonical(value) -> bytes:
    return cbor2.dumps(value, canonical=True)


# == validace podle schematu (jen pro testy) ==================================================

_REALM = re.compile(r"[a-z][a-z0-9-]{0,31}")
_EMAIL = re.compile(r"[a-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[a-z0-9.-]{1,189}")
_USER_ID = re.compile(r"u_[0-9a-f]{32}")
_APPLICATION = re.compile(r"[a-z][a-z0-9]{0,31}")
_VERSION_TEXT = re.compile(r"[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}")
_ADDRESS = re.compile(r"[0-9a-f.:]{2,45}")
_LEG_NODE = re.compile(r"[a-z0-9]{1,16}")


def _text(pattern):
    return lambda value: isinstance(value, str) and pattern.fullmatch(value) is not None


def _size(length):
    return lambda value: isinstance(value, bytes) and len(value) == length


def _uint(maximum):
    return lambda value: type(value) is int and 0 <= value <= maximum


def _enum(*values):
    return lambda value: isinstance(value, str) and value in values


def _device_name(value) -> bool:
    return (isinstance(value, str) and 1 <= len(value.encode("utf-8")) <= 64
            and not any(ord(char) < 0x20 or ord(char) == 0x7F for char in value))


def _protocol_versions(value) -> bool:
    return (isinstance(value, list) and 1 <= len(value) <= 8
            and all(type(item) is int and 1 <= item <= 65535 for item in value)
            and value == sorted(set(value)))


def _p256(value) -> bool:
    return isinstance(value, bytes) and len(value) == 65 and value[0] == 4


def _signed_list(value) -> bool:
    return (isinstance(value, (list, tuple)) and len(value) == 2 and isinstance(value[0], bytes)
            and isinstance(value[1], bytes) and len(value[1]) == 64)


def _text_size(low, high):
    return lambda value: isinstance(value, str) and low <= len(value.encode("utf-8")) <= high


TYPES = {
    "request_id": _uint(4294967295), "timestamp": _uint(1099511627775), "device_id": _size(32),
    "p256": _p256, "signature": _size(64), "user_id": _text(_USER_ID), "realm": _text(_REALM),
    "email": _text(_EMAIL), "device_name": _device_name, "device_class": _enum("computer", "phone"),
    "role": _enum("client", "server", "both"), "application": _text(_APPLICATION),
    "id16": _size(16), "registration_code": _text(re.compile(r"[0-9]{4}")),
    "totp_code": _text(re.compile(r"[0-9]{6}")), "session_token": _size(32),
    "leg_node": _text(_LEG_NODE), "wrapped_user_key": _size(113),
    "protocol_versions": _protocol_versions, "signed_list": _signed_list,
    "client_address": _text(_ADDRESS), "bool": lambda value: isinstance(value, bool),
    "protocol_version": lambda value: type(value) is int and 1 <= value <= 65535,
    "device_state": _enum("unregistered", "registered"),
    "outcome": _enum("approved", "rejected", "expired"),
    "bye_reason": _enum("shutdown", "replaced", "revoked", "invalid", "expired"),
}

DEVICE_INFO = ({"device_name": "device_name", "device_class": "device_class", "role": "role",
                "os_account": _text_size(1, 128), "os_version": _text_size(1, 64),
                "apssh_version": _text(_VERSION_TEXT)}, {})


def _check_map(value, schema) -> bool:
    required, optional = schema
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        return False
    if not set(required) <= set(value) or not set(value) <= set(required) | set(optional):
        return False
    for key, item in value.items():
        rule = required.get(key) or optional.get(key)
        check = TYPES[rule] if isinstance(rule, str) else rule
        if not check(item):
            return False
    return True


TYPES["device_info"] = lambda value: _check_map(value, DEVICE_INFO)


def _recent(value) -> bool:
    return _check_map(value, ({"address": "client_address", "seen_at": "timestamp"}, {}))


def _device_status(value) -> bool:
    return _check_map(value, ({"device_id": "device_id", "online": "bool", "device_info": "device_info",
                               "recent_addresses": lambda items: isinstance(items, list)
                               and len(items) <= 5 and all(_recent(item) for item in items)}, {}))


DEVICE_REQUESTS = {
    "hello": ({"realm": "realm", "protocol_versions": "protocol_versions", "device_info": "device_info"},
              {"device_list": "signed_list"}),
    "register": ({"email": "email", "device_name": "device_name", "device_class": "device_class",
                  "realm": "realm"}, {}),
    "register_confirm": ({"registration_id": "id16", "totp_code": "totp_code"}, {}),
    "account_init": ({"user_public_key": "p256", "device_list": "signed_list"}, {}),
    "register_cancel": ({"registration_id": "id16"}, {}),
    "device_add_request": ({"email": "email", "device_name": "device_name", "device_class": "device_class",
                            "key_agreement_key": "p256", "key_agreement_signature": "signature"}, {}),
    "device_add_confirm": ({"pairing_id": "id16", "totp_code": "totp_code"}, {}),
    "device_add_approve": ({"pairing_id": "id16", "device_list": "signed_list"},
                           {"wrapped_user_key": "wrapped_user_key"}),
    "device_add_reject": ({"pairing_id": "id16"}, {}),
    "connect": ({"target_device_id": "device_id", "application": "application"}, {}),
    "ping": ({}, {}),
}

EMPTY = ({}, {})


def _pending(value) -> bool:
    if not isinstance(value, dict):
        return False
    base = {"kind": _enum("registration", "device_add"), "id": "id16", "state": lambda _v: True,
            "expires_at": "timestamp"}
    kind, state = value.get("kind"), value.get("state")
    if kind == "registration" and state in ("waiting_email", "waiting_code"):
        return _check_map(value, (base, {}))
    if kind == "registration" and state == "waiting_account_init":
        return _check_map(value, ({**base, "user_id": "user_id"}, {}))
    if kind == "device_add" and state in ("waiting_code", "rejected"):
        return _check_map(value, (base, {}))
    if kind == "device_add" and state == "waiting_approval":
        return _check_map(value, ({**base, "user_public_key": "p256"}, {}))
    if kind == "device_add" and state == "approved":
        return _check_map(value, ({**base, "user_public_key": "p256", "device_list": "signed_list"},
                                  {"wrapped_user_key": "wrapped_user_key"}))
    return False


def _hello_result(value) -> bool:
    if not _check_map(value, ({"device_state": "device_state", "protocol_version": "protocol_version"},
                              {"user_id": "user_id", "pending": _pending})):
        return False
    return ("user_id" in value) == (value["device_state"] == "registered")


RESULTS = {
    "hello": _hello_result,
    "register": ({"registration_id": "id16", "registration_code": "registration_code",
                  "expires_at": "timestamp"}, {}),
    "register_confirm": ({"user_id": "user_id"}, {}),
    "account_init": EMPTY, "register_cancel": EMPTY, "device_add_approve": EMPTY,
    "device_add_reject": EMPTY, "ping": EMPTY,
    "device_add_request": ({"pairing_id": "id16", "expires_at": "timestamp"}, {}),
    "device_add_confirm": ({"user_public_key": "p256"}, {}),
    "connect": ({"session_id": "id16", "session_token": "session_token", "leg_node": "leg_node"}, {}),
}


def _device_add_result(value) -> bool:
    base = {"pairing_id": "id16", "outcome": "outcome"}
    if value.get("outcome") == "approved":
        return _check_map(value, ({**base, "device_list": "signed_list"},
                                  {"wrapped_user_key": "wrapped_user_key"}))
    return _check_map(value, (base, {}))


NOTIFICATIONS = {
    "register_email_confirmed": ({"registration_id": "id16", "expires_at": "timestamp"}, {}),
    "register_expired": ({"registration_id": "id16"}, {}),
    "device_add_pending": ({"pairing_id": "id16", "device_name": "device_name",
                            "device_class": "device_class", "signing_key": "p256",
                            "key_agreement_key": "p256", "key_agreement_signature": "signature",
                            "requested_at": "timestamp", "client_address": "client_address"},
                           {"replaces_device_id": "device_id"}),
    "device_add_result": _device_add_result,
    "device_add_resolved": ({"pairing_id": "id16", "outcome": "outcome",
                             "resolved_by_device_id": "device_id"}, {}),
    "incoming_session": ({"session_id": "id16", "from_device_id": "device_id",
                          "application": "application", "session_token": "session_token",
                          "leg_node": "leg_node"}, {}),
    "device_list_update": ({"device_list": "signed_list"}, {}),
    "devices_status": ({"devices": lambda items: isinstance(items, list) and 1 <= len(items) <= 64
                        and all(_device_status(item) for item in items)}, {}),
    "bye": ({"reason": "bye_reason"}, {}),
}
ERROR_CODES_PLAIN = ("version_incompatible", "realm_unknown", "realm_full", "realm_locked", "bad_code",
                     "expired", "peer_offline", "already_resolved", "stale_list", "not_allowed",
                     "invalid", "unknown_type")


def _valid(schema, value) -> bool:
    return schema(value) if callable(schema) else _check_map(value, schema)


def _wire(value):
    """Python hodnota -> CBOR: n-tice (list_bytes, signature) je pole."""
    if isinstance(value, dict):
        return {key: _wire(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_wire(item) for item in value]
    return value


def check_error(error) -> bool:
    if not isinstance(error, dict):
        return False
    code = error.get("code")
    if code in ("throttled", "unavailable"):
        return set(error) == {"code", "retry_after"} and _uint(86400)(error["retry_after"]) \
            and error["retry_after"] >= 1
    return set(error) == {"code"} and code in ERROR_CODES_PLAIN


class FakeCodec:
    """Kodek CBOR pres cbor2 (kanonicky = deterministicky pro tyto zpravy)."""

    def decode_from_device(self, data: bytes) -> IncomingMessage:
        if len(data) > MAXIMUM_MESSAGE:
            return IncomingMessage(None, None, None, {}, "too_large")
        try:
            message = cbor2.loads(data)
        except Exception:  # noqa: BLE001
            return IncomingMessage(None, None, None, {}, "invalid")
        if not isinstance(message, dict) or not all(isinstance(key, str) for key in message):
            return IncomingMessage(None, None, None, {}, "invalid")
        is_canonical = canonical(message) == data
        if "reply_to" in message:
            request_id = message["reply_to"] if _uint(4294967295)(message["reply_to"]) else None
            fields = {key: value for key, value in message.items() if key != "reply_to"}
            ok = is_canonical and request_id is not None and (
                fields == {"result": {}} or (set(fields) == {"error"} and check_error(fields["error"])))
            return IncomingMessage("response", None, request_id, fields, None if ok else "invalid")
        message_type = message.get("type")
        fields = {key: value for key, value in message.items() if key not in ("type", "request_id")}
        if "request_id" in message:
            request_id = message["request_id"] if _uint(4294967295)(message["request_id"]) else None
            if request_id is None or not isinstance(message_type, str):
                return IncomingMessage("request", None, request_id, fields, "invalid")
            if message_type not in DEVICE_REQUESTS:
                return IncomingMessage("request", message_type, request_id, fields, "unknown_type")
            ok = is_canonical and _check_map(fields, DEVICE_REQUESTS[message_type])
            return IncomingMessage("request", message_type, request_id, fields, None if ok else "invalid")
        ok = is_canonical and message_type == "bye" and _check_map(fields, NOTIFICATIONS["bye"])
        return IncomingMessage("notification", message_type, None, fields, None if ok else "invalid")

    def encode_result(self, request_type: str, request_id: int, result: Mapping[str, object]) -> bytes:
        value = _wire(dict(result))
        if not _valid(RESULTS[request_type], value):
            raise ValueError(f"vysledek {request_type} neodpovida schematu: {value!r}")
        return canonical({"reply_to": request_id, "result": value})

    def encode_error(self, request_id: int, code: str, retry_after: int | None = None) -> bytes:
        error = {"code": code} if retry_after is None else {"code": code, "retry_after": retry_after}
        if not check_error(error):
            raise ValueError(f"chyba neodpovida schematu: {error!r}")
        return canonical({"reply_to": request_id, "error": error})

    def encode_notification(self, message_type: str, fields: Mapping[str, object]) -> bytes:
        value = _wire(dict(fields))
        if not _valid(NOTIFICATIONS[message_type], value):
            raise ValueError(f"oznameni {message_type} neodpovida schematu: {value!r}")
        return canonical({"type": message_type, **value})

    def encode_request(self, message_type: str, request_id: int, fields: Mapping[str, object]) -> bytes:
        if message_type != "ping" or fields:
            raise ValueError("relay posila jako pozadavek jen ping")
        return canonical({"type": "ping", "request_id": request_id})


# == obal relay (BEZ SIFROVANI) ================================================================


def handshake_hash(message1: bytes, message2: bytes) -> bytes:
    return hashlib.sha256(b"fake-noise-nk" + message1 + message2).digest()


class FakeEnvelope:
    """Ramce `delka (2 B) || data`; handshake 48 + 48 B; sifrovy ramec = text || 16 nul."""

    def __init__(self) -> None:
        self._buffer = b""
        self._message1: bytes | None = None
        self._hash = b""
        self._authenticated = False
        self._failed = False

    def _frames(self):
        while len(self._buffer) >= 2:
            length = int.from_bytes(self._buffer[:2], "big")
            if len(self._buffer) < 2 + length:
                return
            frame, self._buffer = self._buffer[2:2 + length], self._buffer[2 + length:]
            yield frame

    def receive(self, data: bytes) -> EnvelopeResult:
        if self._failed:
            return EnvelopeResult(failure="closed")
        self._buffer += data
        outgoing, authenticated, messages = b"", None, []
        for frame in self._frames():
            if self._message1 is None:
                if len(frame) != HANDSHAKE_BYTES:
                    self._failed = True
                    return EnvelopeResult(failure="message_length")
                self._message1 = frame
                message2 = hashlib.sha256(frame).digest() + bytes(16)
                self._hash = handshake_hash(frame, message2)
                outgoing += len(message2).to_bytes(2, "big") + message2
                continue
            if len(frame) < 17:
                self._failed = True
                return EnvelopeResult(outgoing, authenticated, tuple(messages),
                                      "message_length" if not self._authenticated else "protocol_error")
            plaintext, tag = frame[:-16], frame[-16:]
            if tag != FAKE_TAG:
                self._failed = True
                return EnvelopeResult(outgoing, authenticated, tuple(messages), "decrypt_failed")
            if not self._authenticated:
                failure = self._check_auth(plaintext)
                if isinstance(failure, str):
                    self._failed = True
                    return EnvelopeResult(outgoing, None, (), failure)
                authenticated = failure
                self._authenticated = True
                continue
            messages.append(plaintext)
        return EnvelopeResult(outgoing, authenticated, tuple(messages))

    def _check_auth(self, plaintext: bytes):
        try:
            frame = cbor2.loads(plaintext)
        except Exception:  # noqa: BLE001
            return "auth_frame_invalid"
        if not isinstance(frame, dict) or set(frame) != {"signing_key", "signature", "protocol_versions"} \
                or not _p256(frame["signing_key"]) or not _size(64)(frame["signature"]) \
                or not _protocol_versions(frame["protocol_versions"]) or canonical(frame) != plaintext:
            return "auth_frame_invalid"
        if frame["signature"] != fake_sign(frame["signing_key"], RELAY_CONTEXT + self._hash):
            return "signature_invalid"
        if 1 not in frame["protocol_versions"]:
            return "version_mismatch"
        return AuthenticatedDevice(device_id_of(frame["signing_key"]), frame["signing_key"],
                                   tuple(frame["protocol_versions"]))

    def seal(self, message: bytes) -> bytes:
        if not self._authenticated:
            raise ValueError("zarizeni neni overene")
        if not 1 <= len(message) <= MAXIMUM_MESSAGE:
            raise ValueError("delka ridici zpravy")
        frame = message + FAKE_TAG
        return len(frame).to_bytes(2, "big") + frame


# == seznam zarizeni ===========================================================================

LIST_KEYS = {"version", "previous_list_hash", "user_id", "realm", "issued_at", "devices"}
ENTRY_KEYS = {"device_id", "name", "device_class", "signing_key", "key_agreement_key",
              "key_agreement_signature", "added_at"}


def _parse_list(list_bytes: bytes):
    try:
        content = cbor2.loads(list_bytes)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(content, dict) or set(content) != LIST_KEYS or canonical(content) != list_bytes:
        return None
    if not (_uint(4294967295)(content["version"]) and content["version"] >= 1
            and _size(32)(content["previous_list_hash"]) and TYPES["user_id"](content["user_id"])
            and TYPES["realm"](content["realm"]) and TYPES["timestamp"](content["issued_at"])
            and isinstance(content["devices"], list) and 1 <= len(content["devices"]) <= 64):
        return None
    if (content["version"] == 1) != (content["previous_list_hash"] == bytes(32)):
        return None
    entries = []
    for entry in content["devices"]:
        if not isinstance(entry, dict) or set(entry) != ENTRY_KEYS:
            return None
        if not (_p256(entry["signing_key"]) and _p256(entry["key_agreement_key"])
                and _device_name(entry["name"]) and TYPES["device_class"](entry["device_class"])
                and TYPES["timestamp"](entry["added_at"])
                and entry["device_id"] == device_id_of(entry["signing_key"])
                and entry["key_agreement_signature"] == key_agreement_signature(
                    entry["signing_key"], entry["key_agreement_key"])):
            return None
        entries.append(DeviceEntry(entry["device_id"], entry["name"], entry["device_class"],
                                   entry["signing_key"], entry["key_agreement_key"], entry["added_at"]))
    identifiers = [entry.device_id for entry in entries]
    if identifiers != sorted(set(identifiers)):
        return None
    return content, tuple(entries)


class FakeDeviceLists:
    """Pravidla prijeti 1-10 (apssh-registry.md kap. 4) s falesnym podpisem."""

    def accept(self, list_bytes, signature, *, user_public_key, user_id, realm, held_list_bytes):
        list_hash = hashlib.sha256(list_bytes).digest() if isinstance(list_bytes, bytes) else b""
        if not isinstance(list_bytes, bytes) or not _size(64)(signature):
            return ListDecision("invalid", list_hash)
        if signature != fake_sign(user_public_key, b"apssh-list/1" + list_bytes):
            return ListDecision("bad_signature", list_hash)
        parsed = _parse_list(list_bytes)
        if parsed is None:
            return ListDecision("invalid", list_hash)
        content, entries = parsed
        version = content["version"]
        decision = lambda result: ListDecision(result, list_hash, version, entries)  # noqa: E731
        if content["user_id"] != user_id or content["realm"] != realm:
            return decision("wrong_account")
        if held_list_bytes is None:
            return decision("accepted")
        held = cbor2.loads(held_list_bytes)
        if version < held["version"]:
            return decision("older")
        if version == held["version"]:
            return decision("unchanged" if list_bytes == held_list_bytes else "fork")
        if version == held["version"] + 1 and content["previous_list_hash"] != hashlib.sha256(
                held_list_bytes).digest():
            return decision("broken_chain")
        return decision("accepted")

    def check_initial(self, list_bytes, signature, *, user_public_key, user_id, realm, signing_key):
        decision = self.accept(list_bytes, signature, user_public_key=user_public_key, user_id=user_id,
                               realm=realm, held_list_bytes=None)
        if decision.result == "accepted" and (decision.version != 1 or len(decision.devices) != 1
                                              or decision.devices[0].signing_key != signing_key):
            return ListDecision("invalid", decision.list_hash, decision.version, decision.devices)
        return decision


class FakeCrypto:
    def verify_key_agreement_signature(self, signing_key, key_agreement_key, signature) -> bool:
        return _p256(signing_key) and _p256(key_agreement_key) and signature == key_agreement_signature(
            signing_key, key_agreement_key)

    def device_id(self, signing_key: bytes) -> bytes:
        return device_id_of(signing_key)

    def service_key_fingerprint(self, service_public_key: bytes) -> bytes:
        return fingerprint(b"apssh-service/1", service_public_key)


# == koder logu (katalog ze zlateho souboru knihovny) ==========================================


class FakeLogEncoder:
    """Koder podle `log-events.json` a pravidel apssh-log-events.md kap. 2 (json.dumps)."""

    def __init__(self) -> None:
        catalog = json.loads((FIXTURES / "log-events.json").read_text(encoding="utf-8"))
        self.events = {event["event"]: event for event in catalog["events"]}
        self.enums = catalog["enums"]

    def _value(self, kind: str, value):
        if kind in ("id16", "id32", "fingerprint"):
            if not isinstance(value, bytes) or len(value) not in (0, {"id16": 16}.get(kind, 32)):
                raise ValueError(f"{kind}: {value!r}")
            return value.hex().upper()
        if kind in ("integer", "seconds"):
            if type(value) is not int or value < 0:
                raise ValueError(f"{kind}: {value!r}")
            return value
        if kind == "boolean":
            if not isinstance(value, bool):
                raise ValueError(f"{kind}: {value!r}")
            return value
        if not isinstance(value, str):
            raise ValueError(f"{kind}: {value!r}")
        if kind.startswith("enum:") and value not in self.enums[kind[5:]]:
            raise ValueError(f"{kind}: {value!r}")
        return value[:64]

    def encode(self, event: str, fields: Mapping[str, object]) -> LogRecord:
        definition = self.events[event]
        names = [field["name"] for field in definition["fields"]]
        if set(fields) != set(names):
            raise ValueError(f"{event}: pole {sorted(set(fields) ^ set(names))}")
        message = {"event": event}
        for field in definition["fields"]:
            message[field["name"]] = self._value(field["type"], fields[field["name"]])
        text = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
        return LogRecord(definition["channel"], definition["level"], text)

    def email_hint(self, email: str) -> str:
        local, _, domain = email.lower().partition("@")
        return f"{local[:1]}***@{domain}"


# == cele jadro ================================================================================


class FakeRelayCore:
    """TESTOVACI jadro: `RelayCore` bez kryptografie. NIKDY DO PROVOZU."""

    def __init__(self, service_private_key: bytes = bytes(range(32))) -> None:
        self.codec = FakeCodec()
        self.device_lists = FakeDeviceLists()
        self.crypto = FakeCrypto()
        self.log = FakeLogEncoder()
        self._service_public_key = hashlib.sha256(b"fake-x25519" + service_private_key).digest()

    @property
    def service_public_key(self) -> bytes:
        return self._service_public_key

    def create_envelope(self) -> FakeEnvelope:
        return FakeEnvelope()
