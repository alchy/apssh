"""Vzdaleny pristup aplikace apssh: prikaz na jinem zarizeni uctu (SSH uvnitr relace) a sluzba cile.

@component apssh_app-python
@purpose Device (ap.Device s metodami exec a end_access) a AccessService (cil vzdalenych prikazu) nad funkcemi apssh_device_exec, apssh_device_end_access a apssh_access_* ze sdilene knihovny aplikace apssh.
@depends -

Prikaz na jinem zarizeni uctu (knihovna aplikace musi byt sestavena s SSH - access_available()):

    service = apssh_app.AccessService(target_device, allow_exec=True)     # cil; vychozi je zakazano
    # cil u udalosti incoming_session s application == "apssh": service.accept(event.session_id)
    done = device.exec(target_id, "hostname", password=heslo_uctu_na_cili)   # heslo jen poprve
    done.exit_status, done.stdout, done.stderr

Zadna logika: kazda metoda je jedno volani C API. Chyby jsou vyjimky ApError balicku ithaca.ap.
"""
from __future__ import annotations

import asyncio
import json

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


class Device(ap.Device):
    """apssh.Device a navic prikaz na jinem zarizeni uctu (exec) a zruseni povoleni (end_access)."""

    def __init__(self, profile=None, **options):
        options.setdefault("default_realm", REALM)   # vlastni realm apssh; nastaveni realm ho prepise
        super().__init__(profile, **options)

    # --- prikaz na jinem zarizeni ---

    def exec(self, device_id: bytes, command: str, *, password: str | bytes | None = None, input: bytes = b"",
             timeout_ms: int = 0, connect_timeout_ms: int = 30000, max_output_bytes: int | None = None) -> Record:
        """Vykona prikaz na zarizeni uctu a pocka na konec. Vraci Record: exit_status (None = cil kod
        neposlal), exit_signal, stdout, stderr (bytes), used_password, host_key_fingerprint,
        output_truncated.

        max_output_bytes: mez vystupu drzeneho v pameti (stdout a stderr dohromady); None = vychozi
        knihovny (16 MiB), 0 = bez meze. Co se nevejde, se zahodi a output_truncated je True;
        prikaz bezi dal a exit_status plati.

        password: heslo uctu, pod kterym na cili apssh bezi. Cil ho chce jen poprve (pak ma toto
        zarizeni povoleni); None = heslo neni k dispozici. Heslo nikam neukladej ani neloguj.
        Vyjimky (duvod v error.detail): ApError Unsupported "policy_denied" /
        "verifier_unavailable", VerificationFailedError "password_required" / "bad_password" /
        "host_key_mismatch", ApError Busy "blocked:<sekund>", NotFound (cil je offline), Timeout, Io."""
        request = {"command": command, "timeout_ms": timeout_ms, "connect_timeout_ms": connect_timeout_ms}
        if max_output_bytes is not None:
            request["max_output_bytes"] = max_output_bytes
        if password is None:
            secret, secret_size = ffi.NULL, 0
        else:
            secret, secret_size = data(password.encode("utf-8") if isinstance(password, str) else password)
        result = ffi.new("ap_buffer*")
        output = ffi.new("ap_buffer*")
        error_output = ffi.new("ap_buffer*")
        check(lib.apssh_device_exec(self.pointer, *data(device_id), *json_argument(request), *data(input), secret, secret_size,
                                    result, output, error_output))
        record = ap_native.decode(json.loads(ap_native.take(result).decode("utf-8")))
        record["stdout"] = ap_native.take(output)
        record["stderr"] = ap_native.take(error_output)
        return record

    async def exec_async(self, device_id: bytes, command: str, **options) -> Record:
        return await asyncio.to_thread(lambda: self.exec(device_id, command, **options))

    def end_access(self, device_id: bytes, timeout_ms: int = 30000) -> None:
        """Zrusi na cili povoleni tohoto zarizeni (pristi prikaz bude znovu chtit heslo)."""
        check(lib.apssh_device_end_access(self.pointer, *data(device_id), timeout_ms))


class AccessService(_Handle):
    """Cil vzdalenych prikazu: prijima relace aplikace "apssh" a vykonava prikazy pod uctem procesu.

    Vychozi je ZAKAZANO (allow_exec=False): kazdy prikaz se odmitne. Heslo overuje operacni system.
    Klic hostitele a pocitadla spatnych hesel drzi v profilu zarizeni; povoleni (kdo uz heslo zadal)
    jen v pameti. Sluzbu uvolni (free) driv nez zarizeni.
    options: failure_delay_ms, max_failures, block_seconds, max_connections."""

    _free = staticmethod(lib.apssh_access_service_free)

    def __init__(self, device: Device, *, allow_exec: bool = False, **options):
        out = ffi.new("apssh_access_service**")
        check(lib.apssh_access_service_open(device.pointer, *json_argument({"allow_exec": allow_exec, **options}), out))
        super().__init__(out[0])
        self._device = device   # zarizeni musi sluzbu prezit

    @classmethod
    def for_tests(cls, device: Device, test_password: str, *, allow_exec: bool = False, **options) -> "AccessService":
        """JEN PRO TESTY: heslo neoveruje operacni system, prijme se presne `test_password`
        (aspon 8 znaku). Testy tak nikdy nepotrebuji skutecne heslo uctu."""
        out = ffi.new("apssh_access_service**")
        check(lib.apssh_access_service_open_for_tests(device.pointer, *json_argument({"allow_exec": allow_exec, **options}),
                                                      *data(test_password.encode("utf-8")), out))
        service = cls.__new__(cls)
        _Handle.__init__(service, out[0])
        service._device = device
        return service

    def info(self) -> Record:
        """account, host_key_fingerprint, allow_exec, verifier, verifier_available, verifier_test_only, connections."""
        return call_json(lib.apssh_access_service_info, self.pointer)

    def set_allow_exec(self, allow: bool) -> None:
        check(lib.apssh_access_service_set_allow_exec(self.pointer, 1 if allow else 0))

    def accept(self, session_id: bytes) -> None:
        """Prijme prichozi relaci (udalost incoming_session s application "apssh") a obslouzi ji ve vlakne sluzby."""
        check(lib.apssh_access_service_accept(self.pointer, *data(session_id)))

    def grants(self) -> list:
        """Zarizeni s povolenim: [{device_id, granted_at_ms}]."""
        return call_json(lib.apssh_access_service_grants, self.pointer)

    def revoke(self, device_id: bytes) -> None:
        """Odvola povoleni zarizeni a zavre jeho bezici relace. Vyjimka NotFound, kdyz povoleni nema."""
        check(lib.apssh_access_service_revoke(self.pointer, *data(device_id)))

    def revoke_all(self) -> int:
        count = ffi.new("int32_t*")
        check(lib.apssh_access_service_revoke_all(self.pointer, count))
        return int(count[0])
