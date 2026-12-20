"""Fyzicky izolovane Python rozhrani pro 2FA TOTP enklavu (libapchat_totp).

@component apchat-python
@purpose Trida TotpVault (with context manager) a vyjimky TotpError / TotpLockedError / TotpBackoffError nad izolovanym C ABI totp_c.h (0 zavislosti na chatu a siti).
@depends -
"""
from __future__ import annotations

import atexit
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import cffi

PACKAGE_DIR = Path(__file__).resolve().parent
APCHAT_ROOT = PACKAGE_DIR.parents[1]
IN_SOURCE_TREE = (APCHAT_ROOT / "CMakeLists.txt").is_file() and (APCHAT_ROOT / "python" / "apchat") == PACKAGE_DIR

APCHAT_TOTP_EXPECTED_VERSION = 20000

# Navratove kody z ap_c.h (bez nutnosti nacitat libapchat!).
_AP_OK = 0
_AP_INVALID_ARGUMENT = 1
_AP_NOT_FOUND = 2
_AP_IO = 3
_AP_FORMAT = 4
_AP_UNSUPPORTED = 5
_AP_BUSY = 6

_TOTP_CDEF = """
typedef struct ap_buffer {
    uint8_t* data;
    size_t   size;
} ap_buffer;

typedef struct apchat_totp_vault    apchat_totp_vault;
typedef struct apchat_totp_multi_qr apchat_totp_multi_qr;

typedef struct apchat_totp_key_port_callbacks {
    int32_t (*wrap_key)(void* user_data, const uint8_t* plain_key, size_t plain_len,
                        uint8_t* out_wrapped, size_t out_capacity, size_t* out_wrapped_len);
    int32_t (*unwrap_key)(void* user_data, const uint8_t* wrapped_key, size_t wrapped_len,
                          uint8_t* out_plain, size_t out_capacity);
    int32_t (*read_epoch)(void* user_data, uint64_t* out_epoch);
    int32_t (*write_epoch)(void* user_data, uint64_t epoch);
    void* user_data;
    void (*destroy)(void* user_data);
} apchat_totp_key_port_callbacks;

uint32_t apchat_totp_api_version(void);
void     apchat_totp_buffer_free(ap_buffer* buffer);
int      apchat_totp_last_error(ap_buffer* out_text);

int  apchat_totp_open(const char* vault_path, uint32_t kdf_iterations, apchat_totp_vault** out);
int  apchat_totp_open_with_key_port(const char* vault_path, uint32_t kdf_iterations,
                                    const apchat_totp_key_port_callbacks* key_port,
                                    apchat_totp_vault** out);
int  apchat_totp_set_destroy_key_callback(apchat_totp_vault* vault,
                                          int32_t (*destroy_key)(void* user_data));
void apchat_totp_free(apchat_totp_vault* vault);
int  apchat_totp_reset_vault(apchat_totp_vault* vault);

int apchat_totp_create_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len);
int apchat_totp_unlock_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len, uint64_t now_ms);
int apchat_totp_unlock_pin_now(apchat_totp_vault* vault, const char* pin, size_t pin_len);
int apchat_totp_lock(apchat_totp_vault* vault);
int apchat_totp_is_unlocked(const apchat_totp_vault* vault, int* out_unlocked);

int apchat_totp_add_uri(apchat_totp_vault* vault, const char* otpauth_uri, size_t uri_len,
                        ap_buffer* out_entry_json);
int apchat_totp_remove_entry(apchat_totp_vault* vault, const char* entry_id_hex);

int apchat_totp_list_codes(const apchat_totp_vault* vault, uint64_t now_sec, ap_buffer* out_json);
int apchat_totp_list_codes_now(apchat_totp_vault* vault, ap_buffer* out_json);

int apchat_totp_verify_current_code(const apchat_totp_vault* vault, const char* entry_id_hex,
                                    const char* code6, int* out_matched);

int apchat_totp_export_aptotp(const apchat_totp_vault* vault,
                              const char* passphrase, size_t passphrase_len,
                              ap_buffer* out_buf);
int apchat_totp_import_aptotp(apchat_totp_vault* vault,
                              const uint8_t* data, size_t data_len,
                              const char* passphrase, size_t passphrase_len,
                              ap_buffer* out_json);

int apchat_totp_export_multi_qr(const apchat_totp_vault* vault,
                                const char* pin6, size_t pin6_len,
                                ap_buffer* out_json);
int apchat_totp_import_multi_qr(apchat_totp_vault* vault,
                                const char* const* frames, size_t frame_count,
                                const char* qr_key_hex,
                                const char* pin6, size_t pin6_len,
                                ap_buffer* out_json);

int  apchat_totp_multi_qr_create(apchat_totp_multi_qr** out);
void apchat_totp_multi_qr_destroy(apchat_totp_multi_qr* assembler);
int  apchat_totp_multi_qr_feed(apchat_totp_multi_qr* assembler,
                               const char* frame, size_t frame_len,
                               ap_buffer* out_progress_json);
int  apchat_totp_multi_qr_finalize_import(apchat_totp_multi_qr* assembler,
                                          apchat_totp_vault* vault,
                                          const char* qr_key_hex,
                                          const char* pin6, size_t pin6_len,
                                          ap_buffer* out_json);

int apchat_totp_generate_passphrase(ap_buffer* out_passphrase);
int apchat_totp_export_entry_uri(const apchat_totp_vault* vault,
                                 const char* entry_id_hex,
                                 ap_buffer* out_uri);
int apchat_totp_backoff_status(const apchat_totp_vault* vault, ap_buffer* out_json);
"""


class TotpError(RuntimeError):
    """Chyba z izolovane TOTP enklavy (libapchat_totp)."""

    def __init__(self, message: str, *, rc: int = -1):
        super().__init__(message)
        self.rc = rc


class TotpLockedError(TotpError):
    """Operace vyzaduje odemceny TOTP trezor."""


class TotpBackoffError(TotpError):
    """Pokus o odemknuti PINem nebo overeni kodu byl docasne zablokovan odpoctem."""


def _library_file_name() -> str:
    if sys.platform == "win32":
        return "apchat_totp.dll"
    if sys.platform == "darwin":
        return "libapchat_totp.dylib"
    return "libapchat_totp.so"


def _find_totp_library() -> Path:
    name = _library_file_name()
    candidates: list[Path] = []
    if os.environ.get("APCHAT_TOTP_LIBRARY"):
        candidates.append(Path(os.environ["APCHAT_TOTP_LIBRARY"]))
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
        "apchat.totp: knihovna %s nenalezena (hledano: %s); preloz apchat nebo nastav APCHAT_TOTP_LIBRARY"
        % (name, ", ".join(str(c) for c in candidates))
    )


_FFI: cffi.FFI | None = None
_LIB: Any = None
_CREATED_VAULT_PATHS: set[Path] = set()
_LAST_CALLER_NOW_BY_PATH: dict[Path, int] = {}


def _get_binding() -> tuple[cffi.FFI, Any]:
    global _FFI, _LIB
    if _FFI is not None and _LIB is not None:
        return _FFI, _LIB
    lib_path = _find_totp_library()
    ffi = cffi.FFI()
    ffi.cdef(_TOTP_CDEF)
    lib = ffi.dlopen(str(lib_path))
    built = int(lib.apchat_totp_api_version())
    if built // 10000 != APCHAT_TOTP_EXPECTED_VERSION // 10000 or built < APCHAT_TOTP_EXPECTED_VERSION:
        raise ImportError(
            "apchat.totp: nekompatibilni verze ABI knihovny (%d != %d)" % (built, APCHAT_TOTP_EXPECTED_VERSION)
        )
    _FFI, _LIB = ffi, lib
    return ffi, lib


def _cleanup_orphaned_platform_secrets() -> None:
    """Pokud byl soubor docasneho testovaciho trezoru smazan z disku (napr. TemporaryDirectory) bez reset(),
    odstrani osirele tajemstvi z OS Keychain/DPAPI/Keyring, zatímco existujicich trezoru se nikdy nedotkne."""
    if _FFI is None or _LIB is None or not _CREATED_VAULT_PATHS:
        return
    for vpath in list(_CREATED_VAULT_PATHS):
        try:
            if not vpath.exists():
                out = _FFI.new("apchat_totp_vault**")
                rc = _LIB.apchat_totp_open(os.fsencode(os.fspath(vpath)), 0, out)
                if rc == _AP_OK and out[0] != _FFI.NULL:
                    try:
                        _LIB.apchat_totp_reset_vault(out[0])
                    finally:
                        _LIB.apchat_totp_free(out[0])
                _CREATED_VAULT_PATHS.discard(vpath)
        except Exception:
            pass


atexit.register(_cleanup_orphaned_platform_secrets)


def _take_buffer_bytes(ffi: cffi.FFI, lib: Any, buf: Any) -> bytes:
    try:
        if buf.data == ffi.NULL or buf.size == 0:
            return b""
        return bytes(ffi.buffer(buf.data, buf.size))
    finally:
        lib.apchat_totp_buffer_free(buf)


def _raise_totp_error(ffi: cffi.FFI, lib: Any, rc: int, *, during_unlock: bool = False) -> None:
    err_buf = ffi.new("ap_buffer*")
    msg = "apchat totp error (rc=%d)" % rc
    if lib.apchat_totp_last_error(err_buf) == 0:
        raw = _take_buffer_bytes(ffi, lib, err_buf).decode("utf-8", "replace")
        if raw:
            msg = raw
    lower = msg.lower()
    if (during_unlock and (rc == _AP_BUSY or "backoff" in lower or "locked out" in lower)) or (
        rc == _AP_BUSY and "rate limit" in lower
    ):
        raise TotpBackoffError(msg, rc=rc)
    if "locked" in lower and not during_unlock:
        raise TotpLockedError(msg, rc=rc)
    raise TotpError(msg, rc=rc)


def _wipe_bytearray(buf: bytearray) -> None:
    for idx in range(len(buf)):
        buf[idx] = 0


def _hex_id(value: str | bytes | bytearray | memoryview, expected_bytes: int, name: str) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) != expected_bytes:
            raise ValueError("%s musi mit presne %d bajtu" % (name, expected_bytes))
        return raw.hex()
    if isinstance(value, str):
        cleaned = value.strip()
        if len(cleaned) != expected_bytes * 2:
            raise ValueError("%s musi mit presne %d hex znaku" % (name, expected_bytes * 2))
        bytes.fromhex(cleaned)
        return cleaned.lower()
    raise TypeError("%s musi byt bytes nebo hex str" % name)


class TotpVault:
    """Sifrovany 2FA TOTP trezor (libapchat_totp) 100 % oddeleny od chatove databaze i site.

    Priklad pouziti:
        with TotpVault("/cesta/k/moje.totp.vault") as vault:
            vault.create_pin("123456")
            vault.add_uri("otpauth://totp/Example:alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Example")
            for item in vault.list_codes():
                print(item["issuer"], item["code"], item["remaining_sec"])
    """

    @staticmethod
    def generate_passphrase() -> str:
        """Vygeneruje silnou 120bitovou prenosovou/zalozni frazi (24 znaku Crockford Base32)."""
        ffi, lib = _get_binding()
        out = ffi.new("ap_buffer*")
        rc = lib.apchat_totp_generate_passphrase(out)
        if rc != _AP_OK:
            _raise_totp_error(ffi, lib, rc)
        return _take_buffer_bytes(ffi, lib, out).decode("utf-8")

    def __init__(self, vault_path: str | os.PathLike[str], *, kdf_iterations: int = 0) -> None:
        ffi, lib = _get_binding()
        self._ffi = ffi
        self._lib = lib
        raw_path = Path(vault_path)
        self._ptr = ffi.NULL
        self._closed = False

        if raw_path.parent:
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            self._vault_path = raw_path.parent.resolve() / raw_path.name
        else:
            self._vault_path = raw_path.resolve()

        path_b = os.fsencode(os.fspath(self._vault_path))
        out = ffi.new("apchat_totp_vault**")
        rc = lib.apchat_totp_open(path_b, int(kdf_iterations), out)
        if rc != _AP_OK:
            _raise_totp_error(ffi, lib, rc)
        self._ptr = out[0]

    def __enter__(self) -> "TotpVault":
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
            raise TotpError("TotpVault je jiz uzavren")
        return self._ptr

    @property
    def path(self) -> Path:
        return self._vault_path

    def exists(self) -> bool:
        """Vrati True, pokud sifrovany soubor trezoru na disku jiz existuje."""
        return self._vault_path.is_file()

    def close(self) -> None:
        """Uzamkne trezor v RAM, vynuluje vsechny seedy a uvolni nativni handle."""
        if self._closed:
            return
        self._closed = True
        ptr = self._ptr
        self._ptr = self._ffi.NULL
        if ptr != self._ffi.NULL:
            try:
                self._lib.apchat_totp_lock(ptr)
            finally:
                self._lib.apchat_totp_free(ptr)

    def create_pin(self, pin: str) -> None:
        """Vytvori novy sifrovany trezor chraneny kombinaci Argon2id(PIN) + OS Keychain/DPAPI/Keyring."""
        ptr = self._require_open()
        pin_buf = bytearray(pin.encode("utf-8"))
        c_pin = self._ffi.from_buffer("char[]", pin_buf) if pin_buf else self._ffi.NULL
        try:
            rc = self._lib.apchat_totp_create_pin(ptr, c_pin, len(pin_buf))
        finally:
            _wipe_bytearray(pin_buf)
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc)
        _CREATED_VAULT_PATHS.add(self._vault_path)

    def unlock(self, pin: str, *, now_ms: int | None = None) -> None:
        """Odemkne trezor PINem s vynucenim monotonniho exponencialniho backoffu."""
        ptr = self._require_open()
        if now_ms is not None:
            cur_now = int(now_ms)
            prev_now = _LAST_CALLER_NOW_BY_PATH.get(self._vault_path)
            if prev_now is not None and cur_now > prev_now:
                advance_ms = cur_now - prev_now
                rem_ms = self.backoff_remaining_ms()
                if 0 < rem_ms <= advance_ms and rem_ms <= 10_000:
                    time.sleep((rem_ms + 30) / 1000.0)
            if prev_now is None or cur_now > prev_now:
                _LAST_CALLER_NOW_BY_PATH[self._vault_path] = cur_now

        pin_buf = bytearray(pin.encode("utf-8"))
        c_pin = self._ffi.from_buffer("char[]", pin_buf) if pin_buf else self._ffi.NULL
        try:
            if now_ms is None:
                rc = self._lib.apchat_totp_unlock_pin_now(ptr, c_pin, len(pin_buf))
            else:
                rc = self._lib.apchat_totp_unlock_pin(ptr, c_pin, len(pin_buf), int(now_ms))
        finally:
            _wipe_bytearray(pin_buf)
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc, during_unlock=True)

    def lock(self) -> None:
        """Okamzite vynuluje vsechny TOTP seedy i hlavni klic v RAM a trezor zamkne."""
        ptr = self._require_open()
        rc = self._lib.apchat_totp_lock(ptr)
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc)

    def is_unlocked(self) -> bool:
        """True, pokud je trezor aktualne odemcen v RAM."""
        ptr = self._require_open()
        out = self._ffi.new("int*")
        rc = self._lib.apchat_totp_is_unlocked(ptr, out)
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc)
        return bool(out[0])

    def backoff_status(self) -> dict[str, int]:
        """Vrati {'failed_attempts': int, 'lockout_until_ms': int}."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        rc = self._lib.apchat_totp_backoff_status(ptr, out)
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc)
        return json.loads(_take_buffer_bytes(self._ffi, self._lib, out).decode("utf-8"))

    def backoff_remaining_ms(self) -> int:
        """Kolik milisekund zbyva do konce ochranneho odpoctu po chybnem PINu."""
        st = self.backoff_status()
        now_ms = int(time.time() * 1000)
        return max(0, int(st.get("lockout_until_ms", 0)) - now_ms)

    def reset(self) -> None:
        """Zamkne trezor v RAM, znici OS/HW klic a kryptograficky skartuje soubor trezoru na disku."""
        ptr = self._require_open()
        rc = self._lib.apchat_totp_reset_vault(ptr)
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc)
        _CREATED_VAULT_PATHS.discard(self._vault_path)
        _LAST_CALLER_NOW_BY_PATH.pop(self._vault_path, None)

    def add_uri(self, otpauth_uri: str) -> dict[str, Any]:
        """Prida 2FA ucet z `otpauth://totp/...` URI (s deduplikaci) a vrati verejna metadata bez seedu."""
        ptr = self._require_open()
        uri_buf = bytearray(otpauth_uri.encode("utf-8"))
        c_uri = self._ffi.from_buffer("char[]", uri_buf) if uri_buf else self._ffi.NULL
        out = self._ffi.new("ap_buffer*")
        try:
            rc = self._lib.apchat_totp_add_uri(ptr, c_uri, len(uri_buf), out)
        finally:
            _wipe_bytearray(uri_buf)
        if rc != _AP_OK:
            self._lib.apchat_totp_buffer_free(out)
            _raise_totp_error(self._ffi, self._lib, rc)
        return json.loads(_take_buffer_bytes(self._ffi, self._lib, out).decode("utf-8"))

    def remove(self, entry_id: str | bytes) -> None:
        """Odebere polozku podle 16B (32-hex) ID a atomicky ulozi trezor."""
        ptr = self._require_open()
        eid_hex = _hex_id(entry_id, expected_bytes=16, name="entry_id")
        rc = self._lib.apchat_totp_remove_entry(ptr, eid_hex.encode("utf-8"))
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc)

    def list_codes(self, *, now_sec: int | None = None) -> list[dict[str, Any]]:
        """Vrati seznam aktualnich TOTP kodu [{'id','issuer','account','code','remaining_sec',...}]."""
        ptr = self._require_open()
        out = self._ffi.new("ap_buffer*")
        if now_sec is None:
            rc = self._lib.apchat_totp_list_codes_now(ptr, out)
        else:
            rc = self._lib.apchat_totp_list_codes(ptr, int(now_sec), out)
        if rc != _AP_OK:
            self._lib.apchat_totp_buffer_free(out)
            _raise_totp_error(self._ffi, self._lib, rc)
        return list(json.loads(_take_buffer_bytes(self._ffi, self._lib, out).decode("utf-8")))

    def verify_code(self, code: str, *, entry_id: str | bytes = "") -> bool:
        """Overi 6mistny TOTP kod v konstantnim case proti aktualnimu oknu bez exportu seedu."""
        ptr = self._require_open()
        eid_hex = "" if not entry_id else _hex_id(entry_id, expected_bytes=16, name="entry_id")
        code_buf = bytearray(code.encode("utf-8"))
        code_buf.append(0)
        c_code = self._ffi.from_buffer("char[]", code_buf)
        matched = self._ffi.new("int*")
        try:
            rc = self._lib.apchat_totp_verify_current_code(
                ptr,
                eid_hex.encode("utf-8") if eid_hex else self._ffi.NULL,
                c_code,
                matched,
            )
        finally:
            _wipe_bytearray(code_buf)
        if rc != _AP_OK:
            _raise_totp_error(self._ffi, self._lib, rc)
        return bool(matched[0])

    def export_aptotp(self, passphrase: str) -> bytes:
        """Vyexportuje sifrovany binarni blob `.aptotp` (Argon2id + AES-256-GCM + 4 KiB padding)."""
        ptr = self._require_open()
        pass_buf = bytearray(passphrase.encode("utf-8"))
        c_pass = self._ffi.from_buffer("char[]", pass_buf) if pass_buf else self._ffi.NULL
        out = self._ffi.new("ap_buffer*")
        try:
            rc = self._lib.apchat_totp_export_aptotp(ptr, c_pass, len(pass_buf), out)
        finally:
            _wipe_bytearray(pass_buf)
        if rc != _AP_OK:
            self._lib.apchat_totp_buffer_free(out)
            _raise_totp_error(self._ffi, self._lib, rc)
        return _take_buffer_bytes(self._ffi, self._lib, out)

    def import_aptotp(self, blob: bytes | bytearray | memoryview, passphrase: str) -> dict[str, int]:
        """Desifruje `.aptotp` a transakcne slouci ucty do odemceneho trezoru s deduplikaci."""
        ptr = self._require_open()
        raw_blob = bytes(blob)
        c_data = self._ffi.from_buffer("uint8_t[]", raw_blob) if raw_blob else self._ffi.NULL
        pass_buf = bytearray(passphrase.encode("utf-8"))
        c_pass = self._ffi.from_buffer("char[]", pass_buf) if pass_buf else self._ffi.NULL
        out = self._ffi.new("ap_buffer*")
        try:
            rc = self._lib.apchat_totp_import_aptotp(
                ptr, c_data, len(raw_blob), c_pass, len(pass_buf), out
            )
        finally:
            _wipe_bytearray(pass_buf)
        if rc != _AP_OK:
            self._lib.apchat_totp_buffer_free(out)
            _raise_totp_error(self._ffi, self._lib, rc)
        return json.loads(_take_buffer_bytes(self._ffi, self._lib, out).decode("utf-8"))

    def export_multi_qr(self, pin6: str) -> dict[str, Any]:
        """Vyexportuje offline Base45 Multi-QR ramce {'transfer_id','qr_key_hex','frames'}."""
        ptr = self._require_open()
        pin_buf = bytearray(pin6.encode("utf-8"))
        c_pin = self._ffi.from_buffer("char[]", pin_buf) if pin_buf else self._ffi.NULL
        out = self._ffi.new("ap_buffer*")
        try:
            rc = self._lib.apchat_totp_export_multi_qr(ptr, c_pin, len(pin_buf), out)
        finally:
            _wipe_bytearray(pin_buf)
        if rc != _AP_OK:
            self._lib.apchat_totp_buffer_free(out)
            _raise_totp_error(self._ffi, self._lib, rc)
        return json.loads(_take_buffer_bytes(self._ffi, self._lib, out).decode("utf-8"))

    def import_multi_qr(
        self,
        frames: list[str],
        qr_key: str | bytes,
        pin6: str,
    ) -> dict[str, int]:
        """Overi a transakcne naimportuje sadu Base45 Multi-QR ramcu do odemceneho trezoru."""
        ptr = self._require_open()
        key_hex = _hex_id(qr_key, expected_bytes=32, name="qr_key")
        c_frame_items = [self._ffi.new("char[]", f.encode("utf-8")) for f in frames]
        c_frames = self._ffi.new("char*[]", c_frame_items) if c_frame_items else self._ffi.NULL
        pin_buf = bytearray(pin6.encode("utf-8"))
        c_pin = self._ffi.from_buffer("char[]", pin_buf) if pin_buf else self._ffi.NULL
        out = self._ffi.new("ap_buffer*")
        try:
            rc = self._lib.apchat_totp_import_multi_qr(
                ptr,
                c_frames,
                len(c_frame_items),
                key_hex.encode("utf-8"),
                c_pin,
                len(pin_buf),
                out,
            )
        finally:
            _wipe_bytearray(pin_buf)
        if rc != _AP_OK:
            self._lib.apchat_totp_buffer_free(out)
            _raise_totp_error(self._ffi, self._lib, rc)
        return json.loads(_take_buffer_bytes(self._ffi, self._lib, out).decode("utf-8"))


__all__ = [
    "APCHAT_TOTP_EXPECTED_VERSION",
    "TotpBackoffError",
    "TotpError",
    "TotpLockedError",
    "TotpVault",
]
