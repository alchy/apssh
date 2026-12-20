"""Jednoduche a bezpecne Python rozhrani pro jadro apchat v2 (libapchat_v2).

@component apchat-python
@purpose Trida ChatServiceV2 (with context manager) a vyjimka ApchatV2Error nad stabilnim C ABI apchat_c_v2.h bez surovych CFFI ukazatelu na verejnem rozhrani.
@depends -
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import cffi

PACKAGE_DIR = Path(__file__).resolve().parent
APCHAT_ROOT = PACKAGE_DIR.parents[1]
IN_SOURCE_TREE = (APCHAT_ROOT / "CMakeLists.txt").is_file() and (APCHAT_ROOT / "python" / "apchat") == PACKAGE_DIR

CDEF_BEGIN = "/* APCHAT-V2-CDEF-BEGIN */"
CDEF_END = "/* APCHAT-V2-CDEF-END */"

_BASE_AP_CDEF = """
typedef struct ap_buffer {
    uint8_t* data;
    size_t   size;
} ap_buffer;

typedef struct ap_device_keys_callbacks {
    int32_t (*signing_public_key)(void* user_data, uint8_t* out_key, size_t out_capacity);
    int32_t (*agreement_public_key)(void* user_data, uint8_t* out_key, size_t out_capacity);
    int32_t (*sign)(void* user_data, const uint8_t* message, size_t message_size, uint8_t* out_sig, size_t out_capacity);
    int32_t (*agree)(void* user_data, const uint8_t* peer_public_key, size_t peer_key_size, uint8_t* out_secret,
                     size_t out_capacity);
    const char* (*key_store_name)(void* user_data);
    void* user_data;
    void (*destroy)(void* user_data);
    int32_t (*delete_keys)(void* user_data);
} ap_device_keys_callbacks;
"""

_FALLBACK_V2_CDEF = """
typedef struct apchat_v2_service     apchat_v2_service;
typedef struct apchat_v2_blob_reader apchat_v2_blob_reader;

uint32_t apchat_v2_api_version(void);
void     apchat_v2_buffer_free(ap_buffer* buffer);
int      apchat_v2_last_error(ap_buffer* out_text);
int      apchat_v2_last_error_json(ap_buffer* out_json);
int      apchat_v2_p256_der_to_raw64(const uint8_t* der_sig, size_t der_size, ap_buffer* out_raw64);

int  apchat_v2_open(const char* config_json, size_t config_size, apchat_v2_service** out);
int  apchat_v2_open_with_keys(const char* config_json, size_t config_size,
                              const ap_device_keys_callbacks* hw_keys, apchat_v2_service** out);
void apchat_v2_free(apchat_v2_service* svc);
int  apchat_v2_start(apchat_v2_service* svc);
int  apchat_v2_close(apchat_v2_service* svc);
int  apchat_v2_wipe_device(apchat_v2_service* svc);

int apchat_v2_set_wake_callback(apchat_v2_service* svc, void (*cb)(void*), void* ctx);
int apchat_v2_drain_events(apchat_v2_service* svc, ap_buffer* out_json);
int apchat_v2_wait_events(apchat_v2_service* svc, int timeout_ms, ap_buffer* out_json);

int apchat_v2_on_foreground(apchat_v2_service* svc);
int apchat_v2_on_background(apchat_v2_service* svc);
int apchat_v2_on_network_changed(apchat_v2_service* svc);
int apchat_v2_on_push_wake(apchat_v2_service* svc, uint32_t budget_ms);

int apchat_v2_snapshot(apchat_v2_service* svc, const char* kind,
                       const char* params_json, size_t params_size, ap_buffer* out_json);
int apchat_v2_dispatch_intent(apchat_v2_service* svc, const char* action,
                              const char* params_json, size_t params_size, ap_buffer* out_json);

int apchat_v2_blob_import_fd(apchat_v2_service* svc, int fd, const char* conv_id_hex,
                             const char* mime_hint, const char* filename, const char* caption,
                             ap_buffer* out_json);
int apchat_v2_blob_import_handle(apchat_v2_service* svc, void* win32_handle, const char* conv_id_hex,
                                 const char* mime_hint, const char* filename, const char* caption,
                                 ap_buffer* out_json);
int  apchat_v2_blob_reader_open(apchat_v2_service* svc, const char* blob_id_hex, apchat_v2_blob_reader** out);
int  apchat_v2_blob_reader_read_at(apchat_v2_blob_reader* reader, uint64_t offset,
                                   uint8_t* dst, size_t len, size_t* out_read);
void apchat_v2_blob_reader_close(apchat_v2_blob_reader* reader);

int apchat_v2_invite_parse(const char* uri_or_code, ap_buffer* out_json);
int apchat_v2_invite_create(apchat_v2_service* svc, const char* display_name, ap_buffer* out_json);
int apchat_v2_invite_accept(apchat_v2_service* svc, const char* uri_or_code,
                            const char* box_a_hex, const char* display_name, ap_buffer* out_json);
int apchat_v2_invite_complete(apchat_v2_service* svc, const char* handle_hex,
                              const char* box_b_hex, ap_buffer* out_json);
int apchat_v2_upsert_contact(apchat_v2_service* svc, const char* contact_json, size_t contact_size);
int apchat_v2_verify_contact_safety_code(apchat_v2_service* svc, const char* user_fp_hex,
                                         const char* safety_code);

int apchat_v2_gateway_configure(apchat_v2_service* svc, const char* config_json,
                                size_t config_size, ap_buffer* out_json);
int apchat_v2_register_account(apchat_v2_service* svc, const char* email, ap_buffer* out_json);
int apchat_v2_device_add(apchat_v2_service* svc, const char* email, ap_buffer* out_json);
int apchat_v2_submit_totp_code(apchat_v2_service* svc, const char* totp_code, ap_buffer* out_json);
int apchat_v2_approve_device_add(apchat_v2_service* svc, const char* pairing_id_hex,
                                 int approve, ap_buffer* out_json);
int apchat_v2_revoke_device(apchat_v2_service* svc, const char* device_id_hex,
                            ap_buffer* out_json);
int apchat_v2_list_account_devices(apchat_v2_service* svc, ap_buffer* out_json);
int apchat_v2_status_json(apchat_v2_service* svc, ap_buffer* out_json);

int apchat_v2_call_start(apchat_v2_service* svc, const char* params_json,
                         size_t params_size, ap_buffer* out_json);
int apchat_v2_call_accept(apchat_v2_service* svc, const char* params_json,
                          size_t params_size, ap_buffer* out_json);
int apchat_v2_call_mode(apchat_v2_service* svc, const char* params_json,
                        size_t params_size, ap_buffer* out_json);
int apchat_v2_call_hangup(apchat_v2_service* svc, const char* params_json,
                          size_t params_size, ap_buffer* out_json);
"""

APCHAT_V2_EXPECTED_VERSION = 20000
APCHAT_V2_ERR_UNSUPPORTED = 5


class ApchatV2Error(RuntimeError):
    """Strukturovana chyba z jadra apchat v2 (bez surovych cest a internich ukazatelu)."""

    def __init__(self, message: str, *, rc: int = -1, code: str = "error",
                 error_domain: str = "policy", subcode: str = "error",
                 category: str = "internal", relay_error: str = "", retry_after_sec: int = 0):
        super().__init__(message)
        self.rc = rc
        self.code = code
        self.error_domain = error_domain
        self.subcode = subcode
        self.category = category
        self.relay_error = relay_error
        self.retry_after_sec = retry_after_sec


def _library_file_name() -> str:
    if sys.platform == "win32":
        return "apchat_v2.dll"
    if sys.platform == "darwin":
        return "libapchat_v2.dylib"
    return "libapchat_v2.so"


def _find_v2_library() -> Path:
    name = _library_file_name()
    candidates: list[Path] = []
    if os.environ.get("APCHAT_V2_LIBRARY"):
        candidates.append(Path(os.environ["APCHAT_V2_LIBRARY"]))
    candidates.append(PACKAGE_DIR / name)
    if IN_SOURCE_TREE:
        repo_root = APCHAT_ROOT.parent
        candidates += sorted(repo_root.glob("build*apchat*/" + name))
        candidates += sorted(repo_root.glob("build*apchat*/lib/" + name))
        candidates.append(repo_root / "dist" / "apchat" / name)
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise ImportError(
        "apchat.v2: knihovna %s nenalezena (hledano: %s); preloz apchat nebo nastav APCHAT_V2_LIBRARY"
        % (name, ", ".join(str(c) for c in candidates))
    )


def _load_v2_declarations() -> str:
    candidates: list[Path] = []
    if os.environ.get("APCHAT_V2_HEADER"):
        candidates.append(Path(os.environ["APCHAT_V2_HEADER"]))
    candidates.append(PACKAGE_DIR / "apchat_c_v2.h")
    if IN_SOURCE_TREE:
        candidates.append(APCHAT_ROOT / "include" / "apchat" / "v2" / "apchat_c_v2.h")
    for candidate in candidates:
        if candidate.is_file():
            raw = candidate.read_text(encoding="utf-8")
            start = raw.find(CDEF_BEGIN)
            end = raw.find(CDEF_END)
            if start >= 0 and end > start:
                body = raw[start + len(CDEF_BEGIN):end]
                return re.sub(r"\bAPCHAT_V2_API\b", "", body)
    return _FALLBACK_V2_CDEF


_FFI: cffi.FFI | None = None
_LIB: Any = None


def _get_binding() -> tuple[cffi.FFI, Any]:
    global _FFI, _LIB
    if _FFI is not None and _LIB is not None:
        return _FFI, _LIB
    lib_path = _find_v2_library()
    ffi = cffi.FFI()
    ffi.cdef(_BASE_AP_CDEF + "\n" + _load_v2_declarations())
    lib = ffi.dlopen(str(lib_path))
    built = int(lib.apchat_v2_api_version())
    if built // 10000 != APCHAT_V2_EXPECTED_VERSION // 10000 or built < APCHAT_V2_EXPECTED_VERSION:
        raise ImportError(
            "apchat.v2: nekompatibilni verze ABI knihovny (%d != %d)" % (built, APCHAT_V2_EXPECTED_VERSION)
        )
    _FFI, _LIB = ffi, lib
    return ffi, lib


def _take_buffer_bytes(ffi: cffi.FFI, lib: Any, buf: Any) -> bytes:
    try:
        if buf.data == ffi.NULL or buf.size == 0:
            return b""
        return bytes(ffi.buffer(buf.data, buf.size))
    finally:
        lib.apchat_v2_buffer_free(buf)


def _raise_last_error(ffi: cffi.FFI, lib: Any, rc: int) -> None:
    msg_buf = ffi.new("ap_buffer*")
    msg_text = "apchat v2 error (rc=%d)" % rc
    if lib.apchat_v2_last_error(msg_buf) == 0:
        raw_msg = _take_buffer_bytes(ffi, lib, msg_buf).decode("utf-8", "replace")
        if raw_msg:
            msg_text = raw_msg

    err_buf = ffi.new("ap_buffer*")
    info: dict[str, Any] = {}
    if lib.apchat_v2_last_error_json(err_buf) == 0:
        raw_json = _take_buffer_bytes(ffi, lib, err_buf).decode("utf-8", "replace")
        if raw_json:
            try:
                info = json.loads(raw_json)
            except ValueError:
                info = {}

    raise ApchatV2Error(
        msg_text,
        rc=rc,
        code=str(info.get("code", "error")),
        error_domain=str(info.get("error_domain", "policy")),
        subcode=str(info.get("subcode", str(info.get("code", "error")))),
        category=str(info.get("category", "internal")),
        relay_error=str(info.get("relay_error", "")),
        retry_after_sec=int(info.get("retry_after_sec", 0)),
    )


def _hex_arg(value: str | bytes | bytearray | memoryview, expected_bytes: int | None = None, name: str = "id") -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if expected_bytes is not None and len(raw) != expected_bytes:
            raise ValueError("%s musi mit presne %d bajtu (dostano %d)" % (name, expected_bytes, len(raw)))
        return raw.hex()
    if isinstance(value, str):
        cleaned = value.strip()
        if expected_bytes is not None and len(cleaned) != expected_bytes * 2:
            raise ValueError("%s musi mit presne %d hex znaku" % (name, expected_bytes * 2))
        bytes.fromhex(cleaned)
        return cleaned.lower()
    raise TypeError("%s musi byt bytes nebo hex str" % name)


def _encode_json_arg(ffi: cffi.FFI, payload: dict[str, Any] | None) -> tuple[Any, int]:
    if payload is None:
        return ffi.NULL, 0
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    c_buf = ffi.from_buffer("char[]", encoded)
    # Vracime i encoded, aby pamet zustala nazivu po dobu volani C funkce!
    return (c_buf, encoded), len(encoded)


def p256_der_to_raw64(der_signature: bytes | bytearray | memoryview) -> bytes:
    """Prevede ASN.1 DER ECDSA-P256 podpis na kanonickych 64 bajtu r || s (Low-S)."""
    ffi, lib = _get_binding()
    raw = bytes(der_signature)
    c_in = ffi.from_buffer("uint8_t[]", raw) if raw else ffi.NULL
    out = ffi.new("ap_buffer*")
    rc = lib.apchat_v2_p256_der_to_raw64(c_in, len(raw), out)
    if rc != 0:
        _raise_last_error(ffi, lib, rc)
    return _take_buffer_bytes(ffi, lib, out)


def parse_invite_uri(uri_or_code: str) -> dict[str, Any]:
    """Kanonicky zparsuje a zvaliduje `apchat://invite/v2/<41-znaku>` nebo 41zn. Crockford Base32 kod."""
    ffi, lib = _get_binding()
    raw = uri_or_code.encode("utf-8")
    out = ffi.new("ap_buffer*")
    rc = lib.apchat_v2_invite_parse(raw, out)
    if rc != 0:
        _raise_last_error(ffi, lib, rc)
    payload = _take_buffer_bytes(ffi, lib, out)
    return json.loads(payload.decode("utf-8"))


class ChatServiceV2:
    """Vysokourovnova sluzba apchat v2 se sifrovanym SQLite/Blob ulozistem a volitelnym zivym relay transportem.

    Priklad pouziti:
        with ChatServiceV2(store_dir="/cesta/k/ulozisti") as chat:
            conv_id = chat.self_conversation_id
            chat.send_text(conv_id, "Ahoj z Pythonu!")
            print(chat.history(conv_id)["messages"])
    """

    @staticmethod
    def generate_master_key() -> bytes:
        """Vygeneruje novy kryptograficky nahodny 32bajtovy hlavni klic uloziste (CSPRNG OS)."""
        return os.urandom(32)

    def __init__(
        self,
        store_dir: str | os.PathLike[str],
        master_key: bytes | bytearray | memoryview | str | None = None,
        *,
        profile_dir: str | os.PathLike[str] | None = None,
        primary_relay: str | None = None,
        primary_service_key: bytes | str | None = None,
        secondary_relay: dict[str, Any] | str | None = None,
        device_keys: bytes | str | None = None,
        auto_start: bool = True,
        **extra_config: Any,
    ) -> None:
        ffi, lib = _get_binding()
        self._ffi = ffi
        self._lib = lib
        self._ptr = ffi.NULL
        self._closed = False

        cfg: dict[str, Any] = dict(extra_config)
        cfg["store_dir"] = os.fspath(store_dir)
        if master_key is not None:
            cfg["master_key_hex"] = _hex_arg(master_key, expected_bytes=32, name="master_key")
        if profile_dir is not None:
            cfg["profile_dir"] = os.fspath(profile_dir)
        if primary_relay is not None:
            cfg["primary_relay"] = primary_relay
        if primary_service_key is not None:
            if isinstance(primary_service_key, str) and not primary_service_key.strip():
                cfg["primary_service_key_hex"] = ""
            else:
                cfg["primary_service_key_hex"] = _hex_arg(
                    primary_service_key, expected_bytes=32, name="primary_service_key"
                )
        if secondary_relay is not None:
            cfg["secondary_relay"] = secondary_relay
        if device_keys is not None:
            cfg["device_keys_hex"] = _hex_arg(device_keys, expected_bytes=64, name="device_keys")

        cfg_bytes = bytearray(json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        c_cfg = ffi.from_buffer("char[]", cfg_bytes)
        out = ffi.new("apchat_v2_service**")
        try:
            rc = lib.apchat_v2_open(c_cfg, len(cfg_bytes), out)
        finally:
            for idx in range(len(cfg_bytes)):
                cfg_bytes[idx] = 0

        if rc != 0:
            _raise_last_error(ffi, lib, rc)
        self._ptr = out[0]

        if auto_start:
            try:
                self.start()
            except Exception:
                self.close()
                raise

    def __enter__(self) -> "ChatServiceV2":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _require_open(self) -> Any:
        if self._closed or self._ptr == self._ffi.NULL:
            raise ApchatV2Error("ChatServiceV2 je jiz uzavrena", code="closed", category="protocol")
        return self._ptr

    def start(self) -> None:
        """Spusti asynchronni Core Worker vlakno sluzby."""
        ptr = self._require_open()
        rc = self._lib.apchat_v2_start(ptr)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)

    def close(self) -> None:
        """Bezpecne zastavi sluzbu, odpoji transport a uvolni nativni zdroje."""
        if self._closed:
            return
        self._closed = True
        ptr = self._ptr
        self._ptr = self._ffi.NULL
        if ptr != self._ffi.NULL:
            try:
                self._lib.apchat_v2_close(ptr)
            finally:
                self._lib.apchat_v2_free(ptr)

    def wipe_device(self) -> None:
        """Kryptograficky skartuje lokalni databazi, prilohy, fronty QoS i profil zarizeni."""
        ptr = self._require_open()
        rc = self._lib.apchat_v2_wipe_device(ptr)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)

    # ---- Obecne snapshot / dispatch API ---------------------------------------------------------

    def snapshot(self, kind: str, params: dict[str, Any] | None = None) -> Any:
        """Precte konzistentni JSON snapshot daneho druhu (napr. 'self', 'conversations', 'history', 'gateway')."""
        ptr = self._require_open()
        kind_b = kind.encode("utf-8")
        encoded_pair, p_len = _encode_json_arg(self._ffi, params)
        c_params = self._ffi.NULL if params is None else encoded_pair[0]
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_snapshot(ptr, kind_b, c_params, p_len, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8")) if raw else None

    def dispatch(self, action: str, params: dict[str, Any] | None = None, *, expect_reply: bool = True) -> Any:
        """Provede domenovy zamer (intent) v jadru v2 a vrati dekodovanou JSON odpoved."""
        ptr = self._require_open()
        act_b = action.encode("utf-8")
        encoded_pair, p_len = _encode_json_arg(self._ffi, params)
        c_params = self._ffi.NULL if params is None else encoded_pair[0]
        out = self._ffi.new("ap_buffer*") if expect_reply else self._ffi.NULL
        rc = self._lib.apchat_v2_dispatch_intent(ptr, act_b, c_params, p_len, out)
        if rc != 0:
            if out != self._ffi.NULL:
                self._lib.apchat_v2_buffer_free(out)
            _raise_last_error(self._ffi, self._lib, rc)
        if not expect_reply:
            return None
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8")) if raw else None

    def drain_events(self) -> list[dict[str, Any]]:
        """Neblokujicim zpusobem vybere vsechny cekajici udalosti ze sluzby."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_drain_events(ptr, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8")) if raw else []

    def wait_events(self, timeout_ms: int = 0) -> list[dict[str, Any]]:
        """Pocka nejdele `timeout_ms` milisekund na nove udalosti."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_wait_events(ptr, int(timeout_ms), out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8")) if raw else []

    # ---- Identita, konverzace a E2EE zpravy -----------------------------------------------------

    def self_info(self) -> dict[str, Any]:
        """Vrati vlastni user_fp, device_id, self_conversation_id a stav pritomnosti."""
        return self.snapshot("self")

    @property
    def self_conversation_id(self) -> str:
        """32znakove hex ID vlastni konverzace Poznamky (self-notes)."""
        return str(self.self_info()["self_conversation_id"])

    @property
    def self_user_fp(self) -> str:
        """64znakove hex ID otisku uzivatele (userKeyFingerprint)."""
        return str(self.self_info()["self_user_fp"])

    def conversations(self) -> list[dict[str, Any]]:
        """Seznam konverzaci s poctem neprectenych zprav a casem posledni aktivity."""
        return list(self.snapshot("conversations"))

    def send_text(self, conversation_id: str | bytes, text: str) -> dict[str, Any]:
        """Podepise, zasifrovane ulozi a zaradi do QoS fronty textovou zpravu."""
        cid = _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")
        return self.dispatch("send_text", {"conversation_id": cid, "text": text})

    def history(
        self,
        conversation_id: str | bytes,
        limit: int = 50,
        before: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Vrati stranku historie konverzace {'messages': [...], 'has_more': bool, 'next_cursor': ...}."""
        cid = _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")
        params: dict[str, Any] = {"conversation_id": cid, "limit": int(limit)}
        if before is not None:
            params["before"] = before
        return self.snapshot("history", params)

    def mark_read(self, conversation_id: str | bytes) -> None:
        """Oznaci konverzaci jako prectenou."""
        cid = _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")
        self.dispatch("mark_read", {"conversation_id": cid}, expect_reply=False)

    # ---- Kontakty a QR pozvanky -----------------------------------------------------------------

    def upsert_contact(self, user_fp: str | bytes, display_name: str = "", **fields: Any) -> None:
        """Ulozi nebo aktualizuje kontakt v sifrovanem adresari."""
        fp_hex = _hex_arg(user_fp, expected_bytes=32, name="user_fp")
        payload: dict[str, Any] = {"user_fp": fp_hex, "display_name": display_name}
        payload.update(fields)
        self.dispatch("upsert_contact", payload, expect_reply=False)

    def contacts(self) -> list[dict[str, Any]]:
        """Vrati vsechny ulozene kontakty."""
        return list(self.snapshot("contacts"))

    def block_contact(self, user_fp: str | bytes, blocked: bool = True) -> None:
        """Zablokuje nebo odblokuje kontakt (plati pro vsechny typy ramcu vcetne Presence/Ack/Read)."""
        fp_hex = _hex_arg(user_fp, expected_bytes=32, name="user_fp")
        self.dispatch("block_contact", {"user_fp": fp_hex, "blocked": bool(blocked)}, expect_reply=False)

    def delete_contact(self, user_fp: str | bytes) -> None:
        """Smaze kontakt z adresare a synchronizuje seznam povolenych peeru."""
        fp_hex = _hex_arg(user_fp, expected_bytes=32, name="user_fp")
        self.dispatch("contact_remove", {"user_fp": fp_hex}, expect_reply=False)

    def create_invite(self, name: str = "") -> dict[str, Any]:
        """Vytvori jednorazovou QR pozvanku (41zn. Crockford Base32 kod + sifrovany box_a)."""
        res = dict(self.dispatch("invite_create", {"name": name}))
        if "handle_hex" in res and "handle" not in res:
            res["handle"] = res["handle_hex"]
        return res

    def verify_invite(self, code: str, box_a: str | bytes) -> dict[str, Any]:
        """Overi pozvanku bez jejiho prijeti a vrati 64-hex i formatovany safety code."""
        box_a_hex = _hex_arg(box_a, name="box_a")
        return self.dispatch("invite_verify", {"code": code, "box_a_hex": box_a_hex})

    def accept_invite(self, code: str, box_a: str | bytes, name: str = "") -> dict[str, Any]:
        """Prijme pozvanku, ulozi overeny kontakt a vrati sifrovanou odpoved box_b + safety code."""
        box_a_hex = _hex_arg(box_a, name="box_a")
        res = dict(self.dispatch("invite_accept", {"code": code, "box_a_hex": box_a_hex, "name": name}))
        if "handle_hex" in res and "handle" not in res:
            res["handle"] = res["handle_hex"]
        return res

    def verify_contact_safety_code(self, user_fp: str | bytes, safety_code: str = "") -> None:
        """Potvrdi bezpecnostni kod kryptograficky sparovaneho kontaktu a povysi `key_verified = True`."""
        ptr = self._require_open()
        fp_hex = _hex_arg(user_fp, expected_bytes=32, name="user_fp").encode("utf-8")
        sc_b = safety_code.encode("utf-8")
        rc = self._lib.apchat_v2_verify_contact_safety_code(ptr, fp_hex, sc_b)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)

    def complete_invite(self, handle: str | bytes, box_b: str | bytes | None = None) -> dict[str, Any]:
        """Dokonci vymenu pozvanky na strane tvurce (s box_b) nebo prijemce."""
        handle_hex = _hex_arg(handle, expected_bytes=8, name="handle")
        params: dict[str, Any] = {"handle_hex": handle_hex}
        if box_b is not None:
            params["box_b_hex"] = _hex_arg(box_b, name="box_b")
        return self.dispatch("invite_done", params)

    # ---- Zapisniky (scratchpads), skupiny a pripominky ------------------------------------------

    def commit_scratchpad(
        self,
        conversation_id: str | bytes,
        pad_id: str | bytes,
        title: str,
        body: str,
    ) -> dict[str, Any]:
        """Ulozi zmenu sdileneho zapisniku (3 nezavisle LWW Lamport citace)."""
        cid = _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")
        pid = _hex_arg(pad_id, expected_bytes=16, name="pad_id")
        return self.dispatch(
            "scratchpad_commit",
            {"conversation_id": cid, "pad_id": pid, "title": title, "body": body},
            expect_reply=False,
        ) or {"conversation_id": cid, "pad_id": pid}

    def scratchpads(self, conversation_id: str | bytes) -> list[dict[str, Any]]:
        """Vrati vsechny zapisniky v dane konverzaci."""
        cid = _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")
        return list(self.snapshot("scratchpads", {"conversation_id": cid}))

    def create_group(self, name: str, members: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Vytvori podepsanou skupinu (az 32 clenu) a synchronizuje hrany skupiny."""
        return self.dispatch("create_group", {"name": name, "members": list(members or [])})

    def groups(self) -> list[dict[str, Any]]:
        """Vrati seznam skupinovych konverzaci."""
        return list(self.snapshot("groups"))

    def offer_reminder(
        self,
        conversation_id: str | bytes,
        fire_at_ms: int,
        text: str,
        *,
        repeat_weekdays_mask: int = 0,
        now_ms: int = 0,
    ) -> dict[str, Any]:
        """Navrhne novou sdilenou pripominku v konverzaci."""
        cid = _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")
        return self.dispatch(
            "reminder_offer",
            {
                "conversation_id": cid,
                "fire_at_ms": int(fire_at_ms),
                "text": text,
                "repeat_weekdays_mask": int(repeat_weekdays_mask),
                "now_ms": int(now_ms),
            },
        )

    def reminders(self, conversation_id: str | bytes | None = None) -> dict[str, Any]:
        """Vrati seznam pripominek (volitelne filtrovany podle konverzace)."""
        params = None
        if conversation_id is not None:
            params = {"conversation_id": _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")}
        return self.snapshot("reminders", params)

    # ---- Streamovane prilohy (MediaGuard: EXIF/XMP/GPS strip + zakaz SVG/HTML) ------------------

    def import_attachment(
        self,
        conversation_id: str | bytes,
        source: str | os.PathLike[str] | bytes | bytearray | memoryview,
        *,
        mime_hint: str = "application/octet-stream",
        filename: str = "",
        caption: str = "",
    ) -> dict[str, Any]:
        """Streamovane naimportuje, ocisti pres MediaGuard a zasifruje prilohu bez plaintextu v ulozisti."""
        ptr = self._require_open()
        cid = _hex_arg(conversation_id, expected_bytes=16, name="conversation_id")
        out = self._ffi.new("ap_buffer*")

        if isinstance(source, (bytes, bytearray, memoryview)):
            with tempfile.TemporaryFile() as tmp:
                tmp.write(bytes(source))
                tmp.flush()
                tmp.seek(0)
                rc = self._lib.apchat_v2_blob_import_fd(
                    ptr,
                    tmp.fileno(),
                    cid.encode("utf-8"),
                    mime_hint.encode("utf-8"),
                    (filename or "attachment.bin").encode("utf-8"),
                    caption.encode("utf-8"),
                    out,
                )
        else:
            path = Path(source)
            resolved_name = filename or path.name
            with open(path, "rb") as f:
                rc = self._lib.apchat_v2_blob_import_fd(
                    ptr,
                    f.fileno(),
                    cid.encode("utf-8"),
                    mime_hint.encode("utf-8"),
                    resolved_name.encode("utf-8"),
                    caption.encode("utf-8"),
                    out,
                )

        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))

    def read_blob(self, blob_id: str | bytes, *, offset: int = 0, length: int | None = None) -> bytes:
        """Nahodny (random-access) desifrovany odcet prilohy z BlobStoreV2 primo do pameti."""
        ptr = self._require_open()
        bid = _hex_arg(blob_id, expected_bytes=32, name="blob_id")
        reader_out = self._ffi.new("apchat_v2_blob_reader**")
        rc = self._lib.apchat_v2_blob_reader_open(ptr, bid.encode("utf-8"), reader_out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        reader = reader_out[0]
        try:
            chunks: list[bytes] = []
            cur_off = int(offset)
            remaining = None if length is None else max(0, int(length))
            step_size = 49152
            buf = self._ffi.new("uint8_t[]", step_size)
            got = self._ffi.new("size_t*")
            while remaining is None or remaining > 0:
                ask = step_size if remaining is None else min(step_size, remaining)
                rc = self._lib.apchat_v2_blob_reader_read_at(reader, cur_off, buf, ask, got)
                if rc != 0:
                    _raise_last_error(self._ffi, self._lib, rc)
                n = int(got[0])
                if n == 0:
                    break
                chunks.append(bytes(self._ffi.buffer(buf, n)))
                cur_off += n
                if remaining is not None:
                    remaining -= n
                if n < ask:
                    break
            return b"".join(chunks)
        finally:
            self._lib.apchat_v2_blob_reader_close(reader)

    # ---- Sifrovana zaloha .apbackup (Argon2id) a zivy stav brany --------------------------------

    def export_backup(
        self,
        file_path: str | os.PathLike[str],
        passphrase: str,
        *,
        include_blobs: bool = True,
        kdf_mem_kib: int = 65536,
        kdf_iterations: int = 3,
        kdf_parallelism: int = 1,
    ) -> dict[str, Any]:
        """Vyexportuje streamovanou Argon2id + AES-256-GCM zalohu .apbackup."""
        return self.dispatch(
            "export_backup",
            {
                "file_path": os.fspath(file_path),
                "passphrase": passphrase,
                "include_blobs": bool(include_blobs),
                "kdf_mem_kib": int(kdf_mem_kib),
                "kdf_iterations": int(kdf_iterations),
                "kdf_parallelism": int(kdf_parallelism),
            },
        )

    def import_backup(self, file_path: str | os.PathLike[str], passphrase: str) -> dict[str, Any]:
        """Overi .apbackup ve staging ulozisti (vcetne verifyEof) a bezpecne obnovi stav."""
        return self.dispatch(
            "import_backup",
            {"file_path": os.fspath(file_path), "passphrase": passphrase},
        )

    def gateway_status(self) -> dict[str, Any]:
        """Vrati 6stavovou diagnostiku brany ('gateway_state', 'connected', 'registered', 'relay', ...)."""
        return self.snapshot("gateway")

    def devices(self) -> list[dict[str, Any]]:
        """Vrati seznam zarizeni uctu (je-li otevren profile_dir)."""
        snap = self.snapshot("devices")
        if isinstance(snap, list):
            return snap
        return list(snap.get("devices", [])) if isinstance(snap, dict) else []

    def status(self) -> dict[str, Any]:
        """Vrati kombinovany JSON status ('self', 'gateway', 'devices')."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_status_json(ptr, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))

    def set_invisible(self, invisible: bool) -> dict[str, Any]:
        """Prepne neviditelny rezim v jadru i na zivem transportu a ulozi ho do app_settings."""
        return self.dispatch("set_invisible", {"invisible": bool(invisible)})

    def configure_gateway(self, config: dict[str, Any]) -> dict[str, Any]:
        """Nakonfiguruje primarni/sekundarni relay a volitelny rucni X25519 service_key pin."""
        ptr = self._require_open()
        encoded_pair, p_len = _encode_json_arg(self._ffi, config)
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_gateway_configure(ptr, encoded_pair[0], p_len, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))

    def register_account(self, email: str) -> dict[str, Any]:
        """Zahaji registraci noveho uctu na pripojene brane."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_register_account(ptr, email.encode("utf-8"), out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))

    def device_add(self, email: str) -> dict[str, Any]:
        """Zahaji pridani tohoto zarizeni k existujicimu uctu."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_device_add(ptr, email.encode("utf-8"), out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))

    def submit_totp_code(self, totp_code: str) -> dict[str, Any]:
        """Potvrdi registraci nebo pridani zarizeni 6mistnym TOTP kodem."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_submit_totp_code(ptr, totp_code.encode("utf-8"), out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))

    def approve_device_add(self, pairing_id: str | bytes, approve: bool = True) -> dict[str, Any]:
        """Schvali nebo zamitne cekajici zadost o pridani noveho zarizeni."""
        ptr = self._require_open()
        pid = _hex_arg(pairing_id, expected_bytes=16, name="pairing_id").encode("utf-8")
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_approve_device_add(ptr, pid, 1 if approve else 0, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))

    def revoke_device(self, device_id: str | bytes) -> list[dict[str, Any]]:
        """Odvola zarizeni ze seznamu zarizeni uctu."""
        ptr = self._require_open()
        did = _hex_arg(device_id, expected_bytes=32, name="device_id").encode("utf-8")
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_revoke_device(ptr, did, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return list(json.loads(raw.decode("utf-8")))

    def list_account_devices(self) -> list[dict[str, Any]]:
        """Vrati seznam vsech zarizeni uctu pres C ABI apchat_v2_list_account_devices."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_list_account_devices(ptr, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return list(json.loads(raw.decode("utf-8")))

    # ---- Odlozene VoIP hovory (H-05: v1.0 vzdy selze s APCHAT_V2_ERR_UNSUPPORTED) ----------------

    def call_start(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        ptr = self._require_open()
        encoded_pair, p_len = _encode_json_arg(self._ffi, params)
        c_params = self._ffi.NULL if params is None else encoded_pair[0]
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_v2_call_start(ptr, c_params, p_len, out)
        if rc != 0:
            _raise_last_error(self._ffi, self._lib, rc)
        raw = _take_buffer_bytes(self._ffi, self._lib, out)
        return json.loads(raw.decode("utf-8"))


__all__ = [
    "APCHAT_V2_EXPECTED_VERSION",
    "APCHAT_V2_ERR_UNSUPPORTED",
    "ApchatV2Error",
    "ChatServiceV2",
    "p256_der_to_raw64",
    "parse_invite_uri",
]
