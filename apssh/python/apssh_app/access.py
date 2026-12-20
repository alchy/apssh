"""Vzdaleny pristup aplikace apssh: prikaz na jinem zarizeni uctu (SSH uvnitr relace) a sluzba cile.

@component apssh_app-python
@purpose Device (ap.Device s context managerem, vyhledavanim zarizeni podle jmena/hex a metodami exec, exec_text, end_access), ExecResult a AccessService (cil vzdalenych prikazu s context managerem a volitelnym auto_accept vlaknem).
@depends -

Prikaz na jinem zarizeni uctu (knihovna aplikace musi byt sestavena s SSH - access_available()):

    with apssh_app.Device("/cesta/k/profilu", relay="relay.example.test", auto_connect=True) as dev:
        done = dev.exec("Server-1", "hostname", password=heslo_cile)
        print(done.exit_status, done.stdout_text)

    # Cilova stanice:
    with apssh_app.Device("/cesta/k/profilu-cile", relay="relay.example.test", auto_connect=True) as target:
        with apssh_app.AccessService(target, allow_exec=True, auto_accept=True) as svc:
            ...

Zadna protokolova logika se v Pythonu nepise podruhe: kazda operace deleguje do C API knihovny apssh.
Chyby protokolu a spojeni jsou vyjimky ApError balicku ithaca.ap.
"""
from __future__ import annotations

import asyncio
import json
import threading
import weakref

from ithaca import ap
from ithaca.ap import _native as ap_native
from ithaca.ap._native import Record, call_json, check, data, json_argument
from ithaca.ap.core import _Handle

from ._native import ffi, lib

# Jmeno aplikace relace vzdaleneho pristupu (udalost incoming_session, klic application).
REMOTE_ACCESS_APPLICATION = "apssh"
REALM = "apssh"   # realm, ve kterem se zarizeni apssh registruje (vlastni ucty)


def access_available() -> bool:
    """True = sdilena knihovna aplikace je sestavena s SSH (Device.exec a AccessService jdou pouzit)."""
    return bool(lib.apssh_access_available())


class CommandExecutionError(ap.ApError):
    """Vzdaleny prikaz probehl, ale skoncil nenulovym navratovym kodem (nebo signalem bez kodu)."""

    def __init__(self, command: str, result: "ExecResult"):
        status = result.get("exit_status")
        signal_name = result.get("exit_signal") or ""
        stderr_preview = result.stderr_text.strip()
        detail = f"exit_status={status}"
        if signal_name:
            detail += f", signal={signal_name}"
        if stderr_preview:
            detail += f": {stderr_preview[:200]}"
        super().__init__(lib.AP_INTERNAL, "CommandFailed", f"command {command!r} failed ({detail})")
        self.command = command
        self.result = result
        self.exit_status = status
        self.exit_signal = signal_name
        self.stdout = result.get("stdout", b"")
        self.stderr = result.get("stderr", b"")


class ExecResult(Record):
    """Vysledek vzdaleneho prikazu (podtrida Record / dict pro plnou zpetnou kompatibilitu).

    Klice a atributy: exit_status (int | None), exit_signal (str), stdout (bytes), stderr (bytes),
    used_password (bool), host_key_fingerprint (str), output_truncated (bool).
    Navic pohodlne vlastnosti: ok, stdout_text, stderr_text a metoda raise_for_status().
    """

    @property
    def ok(self) -> bool:
        """True, pokud cil vratil navratovy kod 0."""
        return self.get("exit_status") == 0

    @property
    def stdout_text(self) -> str:
        """Dekodovany standardni vystup v UTF-8 (neplatne bajty nahrazeny U+FFFD)."""
        raw = self.get("stdout", b"")
        return raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)

    @property
    def stderr_text(self) -> str:
        """Dekodovany chybovy vystup v UTF-8 (neplatne bajty nahrazeny U+FFFD)."""
        raw = self.get("stderr", b"")
        return raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)

    def raise_for_status(self, command: str = "<remote>") -> "ExecResult":
        """Vyhodi CommandExecutionError, pokud prikaz neskoncil s exit_status == 0."""
        if not self.ok:
            raise CommandExecutionError(command, self)
        return self


def _parse_hex_bytes(value: str) -> bytes | None:
    clean = value.strip().lower()
    if len(clean) != 64:
        return None
    try:
        return bytes.fromhex(clean)
    except ValueError:
        return None


class Device(ap.Device):
    """Zarizeni aplikace apssh: ap.Device s podporou context manageru, pohodlnym vyhledavanim zarizeni
    a spoustenim vzdalenych prikazu (exec, exec_text, end_access).
    """

    def __init__(self, profile=None, *, relay: str | None = None, name: str | None = None,
                 realm: str | None = None, auto_connect: bool = False,
                 connect_timeout_ms: int = 20000, **options):
        options.setdefault("default_realm", REALM)
        super().__init__(profile, **options)
        self._attached_services: list[weakref.ReferenceType[AccessService]] = []
        try:
            if relay is not None or name is not None or realm is not None:
                self.configure(relay=relay, name=name, realm=realm)
            if auto_connect:
                self.connect_and_wait(connect_timeout_ms)
        except Exception:
            self.close()
            raise

    def _register_service(self, service: "AccessService") -> None:
        self._attached_services.append(weakref.ref(service))

    @property
    def closed(self) -> bool:
        """True, pokud uz bylo zarizeni uzavreno a C handle uvolnen."""
        return self._pointer is None

    @property
    def device_id(self) -> bytes:
        """Kanonicke 32B ID tohoto zarizeni."""
        return self.status().device_id

    @property
    def device_id_hex(self) -> str:
        """64znakovy hex retezec ID tohoto zarizeni."""
        return self.device_id.hex()

    def close(self) -> None:
        """Bezpecne uzavre vsechny pripojene AccessService, odpoji zarizeni a uvolni nativni zdroje."""
        for ref in reversed(getattr(self, "_attached_services", [])):
            svc = ref()
            if svc is not None and not svc.closed:
                svc.close()
        if hasattr(self, "_attached_services"):
            self._attached_services.clear()
        self.free()

    def __enter__(self) -> "Device":
        return self

    def __exit__(self, *unused) -> None:
        self.close()

    # --- pohodlna konfigurace a spojeni ---

    def configure(self, *, relay: str | None = None, name: str | None = None,
                  realm: str | None = None, proxy: str | None = None,
                  direct: str | None = None, language: str | None = None) -> "Device":
        """Nastavi vybrane polozky profilu v jednom volani (jen neprazdne / zadane parametry)."""
        current = self.status().settings
        pairs = (
            ("relay", relay, current.relay),
            ("name", name, current.name),
            ("realm", realm, current.realm),
            ("proxy", proxy, current.proxy),
            ("direct", direct, current.direct),
            ("language", language, current.language),
        )
        for key, value, existing in pairs:
            if value is not None and value != existing:
                self.set_setting(key, value)
        return self

    def connect_and_wait(self, timeout_ms: int = 20000) -> "Device":
        """Zahaji spojeni s relay branou a pocka na dokonceni uvodniho `hello`."""
        if not self.status().started:
            self.connect()
        self.wait_connected(timeout_ms)
        return self

    # --- vyhledavani zarizeni podle jmena, hex prefixu nebo bytes ---

    def online_devices(self, *, include_self: bool = False) -> list[Record]:
        """Vrati seznam zarizeni uctu, ktera jsou aktualne online."""
        return [
            rec for rec in self.devices()
            if rec.online and (include_self or not rec.this_device)
        ]

    def find_device(self, target: bytes | str | dict) -> Record:
        """Najde zaznam zarizeni v podepsanem seznamu uctu podle 32B bytes, 64-hex ID,
        jednoznacneho hex prefixu (aspon 6 znaku), jmena zarizeni nebo slovniku Record.
        """
        if isinstance(target, dict) and "device_id" in target:
            raw_id = target["device_id"]
            target = bytes.fromhex(raw_id) if isinstance(raw_id, str) else bytes(raw_id)

        records = self.devices()
        if isinstance(target, (bytes, bytearray, memoryview)):
            wanted = bytes(target)
            for rec in records:
                if rec.device_id == wanted:
                    return rec
            raise ap.InvalidArgumentError(f"device {wanted.hex()} is not in the account device list")

        if isinstance(target, str):
            exact_bytes = _parse_hex_bytes(target)
            if exact_bytes is not None:
                for rec in records:
                    if rec.device_id == exact_bytes:
                        return rec
                raise ap.InvalidArgumentError(f"device {target!r} is not in the account device list")

            for rec in records:
                if rec.name == target:
                    return rec

            lower = target.strip().lower()
            if len(lower) >= 6 and all(ch in "0123456789abcdef" for ch in lower):
                matches = [rec for rec in records if rec.device_id.hex().startswith(lower)]
                if len(matches) == 1:
                    return matches[0]
                if len(matches) > 1:
                    raise ap.InvalidArgumentError(f"device prefix {target!r} matches multiple devices")

            raise ap.InvalidArgumentError(f"device {target!r} was not found in the account")

        raise TypeError(f"unsupported device target type: {type(target).__name__}")

    def resolve_device_id(self, target: bytes | str | dict) -> bytes:
        """Prevede cil (32B bytes, 64-hex retezec, jmeno zarizeni, hex prefix nebo Record) na bytes ID."""
        if isinstance(target, (bytes, bytearray, memoryview)):
            return bytes(target)
        if isinstance(target, dict) and "device_id" in target:
            raw_id = target["device_id"]
            return bytes.fromhex(raw_id) if isinstance(raw_id, str) else bytes(raw_id)
        if isinstance(target, str):
            exact_bytes = _parse_hex_bytes(target)
            if exact_bytes is not None:
                return exact_bytes
            return self.find_device(target).device_id
        raise TypeError(f"unsupported device target type: {type(target).__name__}")

    def rename(self, target: bytes | str | dict, name: str) -> None:
        super().rename(self.resolve_device_id(target), name)

    def revoke(self, target: bytes | str | dict) -> None:
        super().revoke(self.resolve_device_id(target))

    # --- prikaz na jinem zarizeni ---

    def exec(self, target: bytes | str | dict, command: str, *,
             password: str | bytes | None = None, input: bytes | str = b"",
             timeout_ms: int = 0, connect_timeout_ms: int = 30000,
             max_output_bytes: int | None = None, check_exit: bool = False) -> ExecResult:
        """Vykona prikaz na zarizeni uctu a pocka na konec.

        `target` muze byt 32B `device_id`, 64znakovy hex retezec, jmeno zarizeni v uctu
        (napr. "PC-pracovna"), jednoznacny hex prefix (>= 6 znaku) nebo zaznam z `devices()`.
        Vraci `ExecResult` (podtrida `Record` / `dict`): exit_status, exit_signal, stdout, stderr,
        stdout_text, stderr_text, ok, used_password, host_key_fingerprint, output_truncated.
        Pri `check_exit=True` vyhodi `CommandExecutionError`, pokud `exit_status != 0`.
        """
        device_id = self.resolve_device_id(target)
        input_bytes = input.encode("utf-8") if isinstance(input, str) else bytes(input)
        request = {"command": command, "timeout_ms": timeout_ms, "connect_timeout_ms": connect_timeout_ms}
        if max_output_bytes is not None:
            request["max_output_bytes"] = max_output_bytes
        if password is None:
            secret, secret_size = ffi.NULL, 0
        else:
            secret_raw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
            secret, secret_size = data(secret_raw)
        result = ffi.new("ap_buffer*")
        output = ffi.new("ap_buffer*")
        error_output = ffi.new("ap_buffer*")
        check(lib.apssh_device_exec(self.pointer, *data(device_id), *json_argument(request),
                                    *data(input_bytes), secret, secret_size,
                                    result, output, error_output))
        decoded = ap_native.decode(json.loads(ap_native.take(result).decode("utf-8")))
        decoded["stdout"] = ap_native.take(output)
        decoded["stderr"] = ap_native.take(error_output)
        outcome = ExecResult(decoded)
        if check_exit:
            outcome.raise_for_status(command)
        return outcome

    def exec_text(self, target: bytes | str | dict, command: str, *,
                  check_exit: bool = True, **options) -> str:
        """Spusti vzdaleny prikaz, zkontroluje navratovy kod 0 (pokud check_exit=True) a vrati stdout jako str."""
        return self.exec(target, command, check_exit=check_exit, **options).stdout_text

    async def exec_async(self, target: bytes | str | dict, command: str, **options) -> ExecResult:
        return await asyncio.to_thread(lambda: self.exec(target, command, **options))

    def end_access(self, target: bytes | str | dict, timeout_ms: int = 30000) -> None:
        """Zrusi na cili povoleni tohoto zarizeni (pristi prikaz bude znovu chtit heslo)."""
        device_id = self.resolve_device_id(target)
        check(lib.apssh_device_end_access(self.pointer, *data(device_id), timeout_ms))


class AccessService(_Handle):
    """Cil vzdalenych prikazu: prijima relace aplikace "apssh" a vykonava prikazy pod uctem procesu.

    Podporuje context manager `with apssh_app.AccessService(dev, allow_exec=True, auto_accept=True) as svc:`.
    Vychozi stav je ZAKAZANO (`allow_exec=False`): kazdy prikaz se odmitne.
    Pri `auto_accept=True` (nebo po zavolani `start_accepting()`) automaticky bezi na pozadi obsluzne
    vlakno, ktere predava prichozi relace aplikace "apssh" do sluzby; pri `close()` / odchodu z `with`
    se vlakno ciste zastavi pred uvolnenim sluzby.
    """

    _free = staticmethod(lib.apssh_access_service_free)

    def __init__(self, device: Device, *, allow_exec: bool = False,
                 auto_accept: bool = False, poll_ms: int = 100, **options):
        out = ffi.new("apssh_access_service**")
        check(lib.apssh_access_service_open(
            device.pointer, *json_argument({"allow_exec": allow_exec, **options}), out))
        super().__init__(out[0])
        self._init_runtime(device, auto_accept=auto_accept, poll_ms=poll_ms)

    def _init_runtime(self, device: Device, *, auto_accept: bool, poll_ms: int) -> None:
        self._device = device
        self._stop_event = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._accepted_count = 0
        self._poll_ms = max(10, int(poll_ms))
        if isinstance(device, Device):
            device._register_service(self)
        if auto_accept:
            self.start_accepting(self._poll_ms)

    @classmethod
    def for_tests(cls, device: Device, test_password: str, *, allow_exec: bool = False,
                  auto_accept: bool = False, poll_ms: int = 100, **options) -> "AccessService":
        """JEN PRO TESTY: heslo neoveruje operacni system, prijme se presne `test_password`
        (aspon 8 znaku). Testy tak nikdy nepotrebuji skutecne heslo uctu.
        """
        out = ffi.new("apssh_access_service**")
        check(lib.apssh_access_service_open_for_tests(
            device.pointer, *json_argument({"allow_exec": allow_exec, **options}),
            *data(test_password.encode("utf-8")), out))
        service = cls.__new__(cls)
        _Handle.__init__(service, out[0])
        service._init_runtime(device, auto_accept=auto_accept, poll_ms=poll_ms)
        return service

    @property
    def closed(self) -> bool:
        """True, pokud uz byla sluzba uzavrena."""
        return self._pointer is None

    @property
    def allow_exec(self) -> bool:
        """Zda sluzba aktualne povoluje vykonavani vzdalenych prikazu."""
        return bool(self.info().allow_exec)

    @allow_exec.setter
    def allow_exec(self, allow: bool) -> None:
        self.set_allow_exec(bool(allow))

    @property
    def accepting(self) -> bool:
        """True, pokud bezi automaticke prijimani prichozich relaci na pozadi."""
        return self._accept_thread is not None and self._accept_thread.is_alive()

    @property
    def accepted_sessions(self) -> int:
        """Pocet prichozich SSH relaci predanych sluzbe pres pump_once / auto_accept."""
        return self._accepted_count

    def pump_once(self, timeout_ms: int = 0) -> int:
        """Precte udalosti zarizeni a vsechny cekajici prichozi relace "apssh" preda sluzbe."""
        if self.closed or getattr(self._device, "_pointer", None) is None:
            return 0
        count = 0
        for event in self._device.wait_events(timeout_ms):
            if event.get("event") == "incoming_session" and event.get("application") == REMOTE_ACCESS_APPLICATION:
                self.accept(event["session_id"])
                count += 1
        for pending in self._device.pending_incoming():
            if pending.get("application") == REMOTE_ACCESS_APPLICATION:
                try:
                    self.accept(pending["session_id"])
                    count += 1
                except ap.ApError:
                    pass
        self._accepted_count += count
        return count

    def start_accepting(self, poll_ms: int = 100) -> "AccessService":
        """Spusti na pozadi vlakno, ktere automaticky prijima prichozi relace vzdaleneho pristupu."""
        if self.closed:
            raise ValueError("AccessService is closed")
        if self.accepting:
            return self
        self._poll_ms = max(10, int(poll_ms))
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set() and not self.closed:
                try:
                    self.pump_once(self._poll_ms)
                except Exception:
                    if self._stop_event.is_set() or self.closed:
                        break

        self._accept_thread = threading.Thread(target=_loop, name="apssh-access-acceptor", daemon=True)
        self._accept_thread.start()
        return self

    def stop_accepting(self) -> None:
        """Zastavi automaticke prijimani prichozich relaci na pozadi a pocka na dokonceni vlakna."""
        if hasattr(self, "_stop_event"):
            self._stop_event.set()
        thread = getattr(self, "_accept_thread", None)
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        self._accept_thread = None

    def close(self) -> None:
        """Zastavi obsluzne vlakno, ukonci bezici SSH relace a uvolni nativni objekt sluzby."""
        self.stop_accepting()
        self.free()

    def free(self) -> None:
        self.stop_accepting()
        super().free()

    def __enter__(self) -> "AccessService":
        return self

    def __exit__(self, *unused) -> None:
        self.close()

    def info(self) -> Record:
        """account, host_key_fingerprint, allow_exec, verifier, verifier_available, verifier_test_only, connections."""
        return call_json(lib.apssh_access_service_info, self.pointer)

    def set_allow_exec(self, allow: bool) -> None:
        check(lib.apssh_access_service_set_allow_exec(self.pointer, 1 if allow else 0))

    def accept(self, session_id: bytes) -> None:
        """Prijme prichozi relaci (udalost incoming_session s application "apssh") a obslouzi ji ve vlakne sluzby."""
        check(lib.apssh_access_service_accept(self.pointer, *data(session_id)))

    def grants(self) -> list[Record]:
        """Zarizeni s povolenim: [{device_id, granted_at_ms}]."""
        return call_json(lib.apssh_access_service_grants, self.pointer)

    def revoke(self, target: bytes | str | dict) -> None:
        """Odvola povoleni zarizeni a zavre jeho bezici relace. Vyjimka NotFound, kdyz povoleni nema."""
        if isinstance(self._device, Device):
            device_id = self._device.resolve_device_id(target)
        elif isinstance(target, str) and _parse_hex_bytes(target) is not None:
            device_id = _parse_hex_bytes(target)
        elif isinstance(target, dict) and "device_id" in target:
            raw = target["device_id"]
            device_id = bytes.fromhex(raw) if isinstance(raw, str) else bytes(raw)
        else:
            device_id = bytes(target)
        check(lib.apssh_access_service_revoke(self.pointer, *data(device_id)))

    def revoke_all(self) -> int:
        count = ffi.new("int32_t*")
        check(lib.apssh_access_service_revoke_all(self.pointer, count))
        return int(count[0])
