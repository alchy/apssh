"""Sluzba: jediny vlastnik profilu (apssh.Device), snimek stavu pro rozhrani a zkusebni relace.

Vlakna:
  * cerpadlo udalosti - cte device.wait_events(), vede "Posledni udalosti", hlida mez 30 s
    prichozich zadosti a po kazde zmene zavola on_change (web z ni posle novy snimek);
  * zkouska spojeni - jedno vlakno na zkousku (connect_to, ozvena, rychlost);
  * ozvena - jedno vlakno na prijatou prichozi relaci aplikace apsshtest (vraci vse, co prijde);
  * prikazy z mych zarizeni (cil) - relace aplikace apssh predava cerpadlo knihovne (AccessService),
    ta je obslouzi ve vlastnich vlaknech; prikaz na jinem zarizeni (volajici) bezi ve vlakne pozadavku.
Vse ostatni vola web z pomocnych vlaken (asyncio.to_thread); metody fasady smi volat vice vlaken.

Tajemstvi (kody z autentikatoru, heslo uctu cile) jdou jen parametrem do fasady - nikam se
nezapisuji ani nelogují; heslo neni ve stavu, v udalostech ani v textu chyby.
"""
from __future__ import annotations

import collections
import json
import os
import statistics
import threading
import time

import apssh

from . import __version__

TEST_APPLICATION = "apsshtest"      # stejna aplikace jako `apssh connect` / `apssh listen` (ozvena)
ACCESS_APPLICATION = "apssh"        # vzdaleny pristup (SSH uvnitr relace) - obsluhuje AccessService
INCOMING_LIMIT_S = 30.0             # bez odpovedi do 30 s se prichozi relace odmitne
COMMAND_MAX = 4096                  # delka prikazu (znaky)
PASSWORD_MAX = 1024
EXEC_TIMEOUT_MS = 120000            # mez na jeden prikaz
EXEC_OUTPUT_MAX = 256 * 1024        # z kazdeho proudu (stdout, stderr) jde do stranky nejvys tolik bajtu
LOG_LINES = 200
TEST_SIZE_DEFAULT = 1 << 20
TEST_SIZE_MAX = 64 << 20
SEND_CHUNK = 64 * 1024
ROLES = ("client", "server", "both")
LOG_LEVELS = ("debug", "info", "warning", "error", "off")

# Pole udalosti, ktera smi do "Poslednich udalosti" (zadne kody, tokeny ani e-mail).
LOG_FIELDS = ("link", "connected", "close_reason", "detail", "registered", "reason", "outcome", "by_this_device",
              "device_list_version", "operation", "error", "retry_after", "what", "device_name", "from_device_name",
              "application")

# Chybove kody protokolu z udalosti operation_failed -> text pro uzivatele.
OPERATION_ERRORS = {
    "bad_code": "Kód z autentikátoru nesouhlasí – zadej ho znovu.",
    "expired": "Platnost žádosti vypršela – začni znovu.",
    "peer_offline": "Žádný počítač účtu není online. Schválit nové zařízení musí počítač, který už v účtu je.",
    "rate_limited": "Příliš mnoho pokusů – chvíli počkej.",
    "already_resolved": "Žádost už vyřídilo jiné zařízení.",
    "stale_list": "Seznam zařízení se mezitím změnil – zkus to znovu.",
    "not_allowed": "Relay operaci nepovolil.",
}

# Jmena chyb C API -> uvod hlasky pro uzivatele (text knihovny je anglicky a jde za nim).
API_ERRORS = {
    "Io": "Spojení s relay není otevřené",
    "InvalidArgument": "Teď to nejde",
    "NotFound": "Nenalezeno (zařízení je možná offline)",
    "Busy": "Zaneprázdněno",
    "Timeout": "Vypršel čas",
    "VerificationFailed": "Ověření selhalo",
    "Unsupported": "Nepodporováno",
}


class ServiceError(Exception):
    """Chyba pro uzivatele: text cesky, status = kod HTTP."""

    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.message = message
        self.status = status


def api_error_text(error: apssh.ApsshError) -> str:
    lead = API_ERRORS.get(error.name, error.name)
    return "%s: %s" % (lead, error.message) if error.message else lead


# Duvod odmitnuti prikazu na jinem zarizeni (ApsshError.detail) -> text pro uzivatele.
EXEC_REASONS = {
    "password_required": "Cíl chce heslo svého účtu (první příkaz z tohoto zařízení). Zadej ho a spusť znovu.",
    "bad_password": "Heslo nesouhlasí. Po třetím špatném hesle cíl toto zařízení na 15 minut zablokuje.",
    "policy_denied": "Cíl spouštění příkazů z mých zařízení nepovoluje (zapíná se na cíli v části Služba).",
    "verifier_unavailable": "Cíl neumí heslo ověřit (účet bez hesla, nebo ověřovač systému chybí).",
    "host_key_mismatch": "Klíč hostitele SSH na cíli nesouhlasí s klíčem z ověřené relace – spojení ukončeno.",
}


def access_available() -> bool:
    """True = knihovna je sestavena s SSH. Starsi knihovna funkci nema -> False."""
    try:
        return bool(apssh.access_available())
    except (AttributeError, apssh.ApsshError):
        return False


def exec_reason(error: apssh.ApsshError) -> tuple:
    """(duvod, text) pro chybu Device.exec / end_access. Text nikdy nenese heslo (knihovna ho do chyb nedava)."""
    detail = error.detail
    if detail in EXEC_REASONS:
        return detail, EXEC_REASONS[detail]
    if detail.startswith("blocked:"):
        try:
            minutes = max(1, -(-int(detail.split(":", 1)[1]) // 60))
        except ValueError:
            minutes = 15
        return "blocked", ("Příliš mnoho špatných hesel – cíl toto zařízení blokuje ještě asi %d min. "
                           "Během blokace heslo vůbec neověřuje." % minutes)
    if error.name == "NotFound":
        return "offline", "Cílové zařízení je offline nebo není v seznamu zařízení účtu."
    if error.name == "Timeout":
        return "timeout", "Vypršel čas (spojení s cílem nebo příkaz trval moc dlouho)."
    return error.name, api_error_text(error)


def clip_output(data: bytes, limit: int = EXEC_OUTPUT_MAX) -> tuple:
    """Vystup prikazu pro stranku: (text UTF-8, zkraceno?). Neplatne bajty -> nahradni znak."""
    data = bytes(data or b"")
    clipped = len(data) > limit
    return data[:limit].decode("utf-8", "replace"), clipped


def to_json(value):
    """Hodnoty fasady -> JSON: bajty jako hex."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(key): to_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_json(item) for item in value]
    return value


def hex_bytes(value, size: int, what: str) -> bytes:
    """Hex z pozadavku -> bajty dane delky; jinak ServiceError 400."""
    try:
        result = bytes.fromhex(value) if isinstance(value, str) else None
    except ValueError:
        result = None
    if result is None or len(result) != size:
        raise ServiceError("Neplatné %s." % what, 400)
    return result


def _receive_exactly(session, size: int, timeout_s: float) -> bytes:
    deadline = time.monotonic() + timeout_s
    received = bytearray()
    while len(received) < size:
        if time.monotonic() >= deadline:
            break
        data, info = session.receive(500)
        received += data
        if info.closed:
            break
    return bytes(received)


class Service:
    """Drzi apssh.Device a vse, co rozhrani potrebuje navic (kod registrace, chyby operaci, zkousky)."""

    def __init__(self, profile: str, *, transport: dict | None = None, reconnect: dict | None = None,
                 access_test_password: str | None = None):
        """access_test_password: JEN TESTY (promenna APSSH_TEST_ACCESS_PASSWORD, viz __main__) - hesla
        prikazu z mych zarizeni pak overuje testovaci overovac knihovny, ne operacni system."""
        self.device = apssh.Device(profile, transport=transport, reconnect=reconnect)
        self.access = None                  # AccessService (cil prikazu); None = knihovna bez SSH nebo chyba
        self.access_error = ""
        self.access_available = access_available()
        if self.access_available:
            try:
                # Vychozi je zakazano; povoleni (allow_exec) je jen v pameti a restart ho vypne.
                if access_test_password is not None:
                    self.access = apssh.AccessService.for_tests(self.device, access_test_password, allow_exec=False)
                else:
                    self.access = apssh.AccessService(self.device, allow_exec=False)
            except apssh.ApsshError as error:
                self.access_error = api_error_text(error)
        self._remote = {}                   # device_id hex -> {"granted": bool|None, "running": bool} (volajici)
        self.on_change = lambda: None
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._log = collections.deque(maxlen=LOG_LINES)
        self._registration_code = ""        # kod k porovnani se strankou relay (neni tajemstvi)
        self._failure = None                # posledni operation_failed / chyba spojeni pro uzivatele
        self._outcome = None                # posledni vysledek registrace / pridani
        self._incoming_seen = {}            # session_id hex -> cas prichodu (monotonic)
        self._tests = {}                    # device_id hex -> stav zkousky
        self._sessions = {}                 # session_id hex -> Session (nase otevrene relace)
        self._workers = []
        self._pump = threading.Thread(target=self._pump_events, name="apssh-events", daemon=True)

    # --- zivot ---

    def start(self, *, connect: bool = True) -> None:
        self._pump.start()
        if connect and self.device.status().settings.relay:
            threading.Thread(target=self._connect_quietly, name="apssh-connect", daemon=True).start()

    def close(self) -> None:
        self._stopping.set()
        for session in list(self._sessions.values()):
            try:
                session.close()
            except (apssh.ApsshError, ValueError):
                pass
        for worker in list(self._workers):
            worker.join(5)
        self._pump.join(5)
        if self.access is not None:
            self.access.free()              # zavre relace prikazu a pocka na jejich vlakna; pred zarizenim
            self.access = None
        self.device.free()

    def _connect_quietly(self) -> None:
        try:
            self.connect()
        except ServiceError:
            pass                            # chyba je ve stavu (failure) a v logu

    def _changed(self) -> None:
        try:
            self.on_change()
        except Exception:                   # odberatel nesmi shodit cerpadlo
            pass

    def _note(self, line: str) -> None:
        with self._lock:
            self._log.append(time.strftime("%H:%M:%S ") + line)

    def _fail(self, operation: str, text: str) -> None:
        with self._lock:
            self._failure = {"operation": operation, "text": text, "at": time.time()}
        self._note("%s selhalo: %s" % (operation, text))
        self._changed()

    def _call(self, operation: str, function, *arguments):
        """Jedno volani fasady; chyba -> ServiceError s ceskym textem."""
        try:
            return function(*arguments)
        except apssh.ApsshError as error:
            text = api_error_text(error)
            self._fail(operation, text)
            raise ServiceError(text) from None

    # --- udalosti ---

    def _pump_events(self) -> None:
        while not self._stopping.is_set():
            try:
                events = self.device.wait_events(500)
            except apssh.ApsshError as error:
                self._note("cteni udalosti selhalo: " + api_error_text(error))
                time.sleep(1)
                continue
            for event in events:
                self._on_event(event)
            expired = self._expire_incoming()
            if events or expired:
                self._changed()

    def _on_event(self, event) -> None:
        name = event.get("event", "?")
        fields = " ".join("%s=%s" % (key, event[key] if isinstance(event[key], str) else json.dumps(event[key]))
                          for key in LOG_FIELDS if key in event and event[key] not in ("", None))
        self._note(name + (" " + fields if fields else ""))
        if name == "incoming_session" and event.get("application") == ACCESS_APPLICATION:
            self._serve_access(event["session_id"])
            return
        with self._lock:
            if name == "registration_started":
                self._registration_code = event.get("registration_code", "")
                self._failure = None
            elif name == "operation_failed":
                error = event.get("error", "")
                self._failure = {"operation": event.get("operation", ""), "error": error,
                                 "text": OPERATION_ERRORS.get(error, "Relay operaci odmítl (%s)." % error),
                                 "at": time.time()}
            elif name == "registration_completed":
                self._outcome = {"kind": "registration", "ok": True, "text": "Účet je založen."}
                self._registration_code = ""
                self._failure = None
            elif name == "registration_ended":
                self._outcome = {"kind": "registration", "ok": False,
                                 "text": "Registrace skončila bez účtu (%s)." % event.get("reason", "")}
                self._registration_code = ""
            elif name == "device_add_completed":
                self._outcome = {"kind": "device_add", "ok": True, "text": "Zařízení je v účtu."}
                self._failure = None
            elif name == "device_add_ended":
                self._outcome = {"kind": "device_add", "ok": False,
                                 "text": "Přidání skončilo bez výsledku (%s)." % event.get("reason", "")}
            elif name == "account_lost":
                self._outcome = {"kind": "account", "ok": False,
                                 "text": "Relay toto zařízení v účtu nezná (odvoláno nebo účet založen znovu)."}
            elif name == "incoming_session":
                self._incoming_seen.setdefault(event["session_id"].hex(), time.monotonic())
            elif name == "connected":
                if self._failure and self._failure.get("operation") == "připojení":
                    self._failure = None

    def _serve_access(self, session_id: bytes) -> None:
        """Relace vzdaleneho pristupu: rozhoduje knihovna (povoleni prikazu, heslo, povoleni zarizeni).
        Kdyz je spousteni vypnute, knihovna relaci prijme a volajicimu odpovi "nepovoleno" (policy_denied) -
        volajici tak hned vi proc, misto 30 s cekani. Bez SSH v knihovne se relace odmitne."""
        try:
            if self.access is not None:
                self.access.accept(session_id)
                self._note("access_session_accepted")
            else:
                self.device.reject_incoming(session_id)
                self._note("access_session_rejected reason=unavailable")
        except apssh.ApsshError as error:
            self._note("access_session_failed " + error.name)

    def _expire_incoming(self) -> bool:
        """Prichozi zadosti starsi nez 30 s odmitne (bez odpovedi = zamitnuto)."""
        now = time.monotonic()
        with self._lock:
            old = [key for key, arrived in self._incoming_seen.items() if now - arrived >= INCOMING_LIMIT_S]
            for key in old:
                del self._incoming_seen[key]
        for key in old:
            try:
                self.device.reject_incoming(bytes.fromhex(key))
                self._note("incoming_expired")
            except apssh.ApsshError:
                pass                        # uz vyrizena nebo zanikla
        return bool(old)

    # --- snimek pro rozhrani ---

    def snapshot(self) -> dict:
        device = self.device
        status = device.status()
        devices = device.devices()
        requests = device.pending_requests()
        # Relace vzdaleneho pristupu vyrizuje cerpadlo hned; v okamziku mezi udalosti a prijetim se neukazuji.
        incoming = [entry for entry in device.pending_incoming() if entry.get("application") != ACCESS_APPLICATION]
        # Relace prikazu se neukazuji: drzi je knihovna a pocet bezicich je v access.connections. (Knihovna
        # dc83a41 navic nechava relaci apssh v Device.sessions() i po konci prikazu - viz README.)
        sessions = [entry for entry in device.sessions() if entry.get("application") != ACCESS_APPLICATION]
        access = self._access_snapshot(devices)
        now = time.monotonic()
        with self._lock:
            for entry in incoming:
                arrived = self._incoming_seen.setdefault(entry.session_id.hex(), now)
                entry["remaining_s"] = max(0, int(INCOMING_LIMIT_S - (now - arrived)))
                entry["supported"] = entry.get("application") == TEST_APPLICATION
            for session in sessions:
                session["closable"] = session.session_id.hex() in self._sessions
            return to_json({
                "status": status, "devices": devices, "pending_requests": requests, "pending_incoming": incoming,
                "sessions": sessions, "registration_code": self._registration_code, "failure": self._failure,
                "outcome": self._outcome, "tests": dict(self._tests), "log": list(self._log),
                "test_application": TEST_APPLICATION, "access_application": ACCESS_APPLICATION,
                "access": access, "remote": {key: dict(value) for key, value in self._remote.items()},
                "app_version": __version__,
            })

    def _access_snapshot(self, devices) -> dict:
        """Stav cile prikazu: dostupnost, povoleni spousteni, overovac a zarizeni s povolenim (bez hesel)."""
        result = {"available": self.access_available, "error": self.access_error, "allow_exec": False, "grants": []}
        if self.access is None:
            return result
        try:
            info = self.access.info()
            grants = self.access.grants()
        except apssh.ApsshError as error:
            result["error"] = api_error_text(error)
            return result
        names = {entry.device_id: entry.get("name", "") for entry in devices}
        result.update({key: info.get(key) for key in ("account", "host_key_fingerprint", "allow_exec", "verifier",
                                                       "verifier_available", "verifier_test_only", "connections")})
        result["grants"] = [{"device_id": grant.device_id, "name": names.get(grant.device_id, ""),
                             "granted_at_ms": grant.get("granted_at_ms")} for grant in grants]
        return result

    # --- spojeni a nastaveni ---

    def connect(self) -> None:
        if self.device.status().started:
            return
        try:
            self.device.connect()
        except apssh.ApsshError as error:
            text = api_error_text(error)
            if error.name == "VerificationFailed":
                text = ("Relay se prokázal jiným klíčem služby, než jaký má profil připnutý. Spojení se "
                        "neotevřelo. (%s)" % error.message)
            self._fail("připojení", text)
            raise ServiceError(text) from None
        self._changed()

    def disconnect(self) -> None:
        self._call("odpojení", self.device.disconnect)
        self._changed()

    def apply_settings(self, values: dict) -> None:
        """relay, realm, role, name, log.level. Zmena relay / realm / role za behu odpoji a znovu pripoji."""
        allowed = {"relay", "realm", "role", "name", "log.level"}
        unknown = set(values) - allowed
        if unknown or not all(isinstance(value, str) for value in values.values()):
            raise ServiceError("Neznámé nastavení: %s." % ", ".join(sorted(unknown)) if unknown
                               else "Hodnoty nastavení musí být text.", 400)
        if "role" in values and values["role"] not in ROLES:
            raise ServiceError("Role musí být client, server nebo both.", 400)
        if "log.level" in values and values["log.level"] not in LOG_LEVELS:
            raise ServiceError("Neznámá úroveň logu.", 400)
        status = self.device.status()
        current = status.settings
        changed = {key: value.strip() for key, value in values.items() if value.strip() != current.get(key)}
        if "log.level" in changed:
            self._call("nastavení", self.device.set_setting, "log.level", changed.pop("log.level"))
        if changed.get("name") == "":
            raise ServiceError("Jméno zařízení nesmí být prázdné.", 400)
        # Jmeno zarizeni s uctem je v podepsanem seznamu - meni ho prejmenovani (za behu spojeni);
        # bez uctu je to obycejne nastaveni jako ostatni.
        renamed = changed.pop("name", None) if status.registration == "registered" else None
        if changed:
            was_started = status.started
            if was_started:
                self._call("odpojení", self.device.disconnect)
            for key, value in changed.items():
                self._call("nastavení", self.device.set_setting, key, value)
            if was_started and self.device.status().settings.relay:
                self.connect()
        if renamed is not None:
            self._call("přejmenování", self.device.rename, status.device_id, renamed)
        self._changed()

    # --- registrace a pridani zarizeni ---

    def _clear_flow(self) -> None:
        with self._lock:
            self._failure = None
            self._outcome = None

    def register(self, email: str) -> None:
        self._clear_flow()
        self._call("registrace", self.device.register_account, email)
        self._changed()

    def complete_registration(self, code: str) -> None:
        with self._lock:
            self._failure = None
        self._call("registrace", self.device.complete_registration, code)
        self._changed()

    def cancel_registration(self) -> None:
        self._call("zrušení registrace", self.device.cancel_registration)
        self._changed()

    def request_device_add(self, email: str) -> None:
        self._clear_flow()
        self._call("přidání zařízení", self.device.request_device_add, email)
        self._changed()

    def confirm_device_add(self, code: str) -> None:
        with self._lock:
            self._failure = None
        self._call("přidání zařízení", self.device.confirm_device_add, code)
        self._changed()

    def confirm_pairing_code(self) -> None:
        self._call("párovací kód", self.device.confirm_pairing_code)
        self._changed()

    def discard_device_add(self) -> None:
        self._call("zrušení přidání", self.device.discard_device_add)
        self._changed()

    def approve(self, pairing_id: bytes) -> None:
        self._call("schválení", self.device.approve_device_add, pairing_id)
        self._changed()

    def reject(self, pairing_id: bytes) -> None:
        self._call("zamítnutí", self.device.reject_device_add, pairing_id)
        self._changed()

    def dismiss_outcome(self) -> None:
        self._clear_flow()
        self._changed()

    # --- zarizeni uctu ---

    def rename(self, device_id: bytes, name: str) -> None:
        self._call("přejmenování", self.device.rename, device_id, name)
        self._changed()

    def revoke(self, device_id: bytes) -> None:
        self._call("odvolání", self.device.revoke, device_id)
        self._changed()

    def reset_account(self) -> None:
        if self.device.status().started:
            self._call("odpojení", self.device.disconnect)
        self._call("smazání účtu", self.device.reset_account)
        self._clear_flow()
        self._changed()

    def forget_service_key(self) -> None:
        if self.device.status().started:
            self._call("odpojení", self.device.disconnect)
        self._call("zapomenutí klíče služby", self.device.forget_service_key)
        self._changed()

    # --- prichozi relace ---

    def accept_incoming(self, session_id: bytes) -> None:
        pending = {entry.session_id: entry for entry in self.device.pending_incoming()}
        entry = pending.get(session_id)
        if entry is None:
            raise ServiceError("Žádost už není (vypršela nebo ji druhá strana zrušila).", 404)
        if entry.get("application") != TEST_APPLICATION:
            raise ServiceError("Aplikace %s zatím není." % entry.get("application"), 409)
        session = self._call("přijetí relace", self.device.accept_incoming, session_id)
        with self._lock:
            self._incoming_seen.pop(session_id.hex(), None)
            self._sessions[session_id.hex()] = session
        self._spawn(self._run_echo, session_id.hex(), session)
        self._changed()

    def reject_incoming(self, session_id: bytes) -> None:
        self._call("odmítnutí relace", self.device.reject_incoming, session_id)
        with self._lock:
            self._incoming_seen.pop(session_id.hex(), None)
        self._changed()

    def close_session(self, session_id: bytes) -> None:
        with self._lock:
            session = self._sessions.get(session_id.hex())
        if session is None:
            raise ServiceError("Relace není otevřená.", 404)
        try:
            session.close()
        except (apssh.ApsshError, ValueError):
            pass
        self._changed()

    # --- prikazy z mych zarizeni (cil) ---

    def _need_access(self):
        if self.access is None:
            raise ServiceError("Příkazy na jiném zařízení tato knihovna neumí (je sestavená bez SSH)."
                               if not self.access_available else
                               "Služba příkazů se neotevřela: %s" % (self.access_error or "neznámá chyba"), 409)
        return self.access

    def set_allow_exec(self, allow) -> None:
        if not isinstance(allow, bool):
            raise ServiceError("Pole allow musí být true nebo false.", 400)
        self._call("povolení příkazů", self._need_access().set_allow_exec, allow)
        self._note("access_allow_exec %s" % ("on" if allow else "off"))
        self._changed()

    def revoke_access(self, device_id: bytes) -> None:
        try:
            self._need_access().revoke(device_id)
        except apssh.ApsshError as error:
            if error.name == "NotFound":
                raise ServiceError("Zařízení povolení nemá.", 404) from None
            raise ServiceError(api_error_text(error)) from None
        self._note("access_revoked")
        self._changed()

    # --- prikaz na jinem zarizeni (volajici) ---

    def _remote_update(self, key: str, **fields) -> None:
        with self._lock:
            self._remote[key] = dict(self._remote.get(key, {"granted": None, "running": False}), **fields)
        self._changed()

    def exec_command(self, device_id: bytes, command: str, password: str | None) -> dict:
        """Jeden prikaz na zarizeni uctu = nejvys jeden pokus s heslem. Vraci vysledek pro stranku:
        ok, exit_status, exit_signal, stdout, stderr, *_truncated, used_password; nebo ok=False, reason, text.
        Heslo jde jen parametrem do knihovny; nezapisuje se nikam, ani do textu vysledku."""
        if not self.access_available:
            raise ServiceError("Příkazy na jiném zařízení tato knihovna neumí (je sestavená bez SSH).", 409)
        if self.device.status().settings.role == "server":
            raise ServiceError("Zařízení s rolí „jen přijímám“ se nepřipojuje.", 409)
        key = device_id.hex()
        with self._lock:
            if self._remote.get(key, {}).get("running"):
                raise ServiceError("Na tomto zařízení už jeden příkaz běží.", 409)
            self._remote[key] = dict(self._remote.get(key, {"granted": None}), running=True)
        self._changed()
        granted = None
        try:
            try:
                done = self.device.exec(device_id, command, password=password, timeout_ms=EXEC_TIMEOUT_MS)
            finally:
                password = None             # knihovna heslo uz nepotrebuje; dal se nedrzi
            granted = True
            stdout, stdout_clipped = clip_output(done.stdout)
            stderr, stderr_clipped = clip_output(done.stderr)
            self._note("exec_finished exit=%s" % done.get("exit_status"))
            return {"ok": True, "exit_status": done.get("exit_status"), "exit_signal": done.get("exit_signal") or "",
                    "stdout": stdout, "stderr": stderr, "stdout_truncated": stdout_clipped,
                    "stderr_truncated": stderr_clipped, "used_password": bool(done.get("used_password")),
                    "host_key_fingerprint": done.get("host_key_fingerprint", "")}
        except apssh.ApsshError as error:
            reason, text = exec_reason(error)
            if reason in ("password_required", "bad_password", "blocked"):
                granted = False
            self._note("exec_failed reason=%s" % reason)
            return {"ok": False, "reason": reason, "text": text}
        finally:
            fields = {"running": False}
            if granted is not None:
                fields["granted"] = granted
            self._remote_update(key, **fields)

    def end_access(self, device_id: bytes) -> None:
        """Zrusi na cili povoleni tohoto zarizeni (pristi prikaz chce heslo znovu)."""
        if not self.access_available:
            raise ServiceError("Příkazy na jiném zařízení tato knihovna neumí (je sestavená bez SSH).", 409)
        try:
            self.device.end_access(device_id)
        except apssh.ApsshError as error:
            raise ServiceError("Povolení se nepodařilo ukončit: " + exec_reason(error)[1]) from None
        self._note("access_end_requested")
        self._remote_update(device_id.hex(), granted=False)

    def _spawn(self, target, *arguments) -> None:
        worker = threading.Thread(target=target, args=arguments, daemon=True)
        with self._lock:
            self._workers = [other for other in self._workers if other.is_alive()] + [worker]
        worker.start()

    def _run_echo(self, key: str, session) -> None:
        """Prijata relace aplikace apsshtest: vraci vse, co prijde (jako `apssh listen`)."""
        total = 0
        try:
            session.wait_open(int(INCOMING_LIMIT_S * 1000))
            while not self._stopping.is_set():
                data, info = session.receive(1000)
                if data:
                    total += len(data)
                    session.send(data)
                if info.closed:
                    break
            self._note("echo_finished bytes=%d" % total)
        except apssh.ApsshError as error:
            self._note("echo_failed " + api_error_text(error))
        finally:
            with self._lock:
                self._sessions.pop(key, None)
            try:
                session.close()
            except (apssh.ApsshError, ValueError):
                pass
            session.free()
            self._changed()

    # --- zkouska spojeni (ozvena + rychlost) ---

    def start_test(self, device_id: bytes, size: int = TEST_SIZE_DEFAULT) -> None:
        if not isinstance(size, int) or not 0 <= size <= TEST_SIZE_MAX:
            raise ServiceError("Velikost zkoušky musí být 0 až %d B." % TEST_SIZE_MAX, 400)
        if self.device.status().settings.role == "server":
            raise ServiceError("Zařízení s rolí „jen přijímám“ se nepřipojuje.", 409)
        key = device_id.hex()
        with self._lock:
            if self._tests.get(key, {}).get("phase") in ("connecting", "waiting_peer", "measuring"):
                raise ServiceError("Zkouška s tímto zařízením už běží.", 409)
            self._tests[key] = {"phase": "connecting", "size": size, "started_at": time.time()}
        self._spawn(self._run_test, device_id, size)
        self._changed()

    def _test_update(self, key: str, **fields) -> None:
        with self._lock:
            self._tests[key] = dict(self._tests.get(key, {}), **fields)
        self._changed()

    def _run_test(self, device_id: bytes, size: int) -> None:
        key = device_id.hex()
        session = None
        session_key = None
        try:
            started = time.monotonic()
            session = self.device.connect_to(device_id, TEST_APPLICATION, 30000)
            session_key = session.state().session_id.hex()
            with self._lock:
                self._sessions[session_key] = session
            self._test_update(key, phase="waiting_peer")
            session.wait_open(int(INCOMING_LIMIT_S * 1000) + 5000)
            setup_s = time.monotonic() - started
            self._test_update(key, phase="measuring", setup_s=round(setup_s, 3))
            # Ozvena: male bloky tam a zpet.
            round_trips = []
            for _ in range(5):
                probe = os.urandom(32)
                sent_at = time.monotonic()
                session.send(probe)
                if _receive_exactly(session, len(probe), 15) != probe:
                    raise ServiceError("Ozvěna nevrátila stejná data.")
                round_trips.append((time.monotonic() - sent_at) * 1000)
            # Rychlost: odesilani ve vlastnim vlakne, protejsek vraci hned (zpetny tlak obema smery).
            payload = os.urandom(size)
            sender_error = []

            def send_all():
                try:
                    for offset in range(0, len(payload), SEND_CHUNK):
                        session.send(payload[offset:offset + SEND_CHUNK])
                except apssh.ApsshError as error:
                    sender_error.append(error)

            transfer_started = time.monotonic()
            sender = threading.Thread(target=send_all, daemon=True)
            sender.start()
            returned = _receive_exactly(session, size, 120)
            seconds = time.monotonic() - transfer_started
            if len(returned) < size:
                session.close()             # odblokuje odesilani
            sender.join(30)
            if sender_error:
                raise sender_error[0]
            if returned != payload:
                raise ServiceError("Vrátilo se %d z %d B%s." % (len(returned), size,
                                   ", data se liší" if len(returned) == size else ""))
            self._test_update(key, phase="done", ok=True, rtt_ms=round(statistics.median(round_trips), 1),
                              bytes=size, seconds=round(seconds, 3),
                              mib_s=round(size / (1 << 20) / seconds, 2) if seconds > 0 and size else None,
                              finished_at=time.time())
            self._note("test_finished bytes=%d" % size)
        except apssh.ApsshError as error:
            text = api_error_text(error)
            if session is not None and error.message.endswith("did not open: closed"):
                # Fasada hlasi odmitnuti i nevyrizenou zadost jako VerificationFailed "... closed".
                text = "Druhá strana relaci nepřijala (odmítla ji, nebo neodpověděla do 30 s)."
            elif error.name in ("Io", "Timeout") and session is not None:
                text += " – druhá strana relaci nepřijala nebo neodpověděla do 30 s"
            self._test_update(key, phase="failed", ok=False, error=text, finished_at=time.time())
            self._note("test_failed " + error.name)
        except ServiceError as error:
            self._test_update(key, phase="failed", ok=False, error=error.message, finished_at=time.time())
            self._note("test_failed data")
        finally:
            if session is not None:
                with self._lock:
                    self._sessions.pop(session_key, None)
                try:
                    session.close()
                except (apssh.ApsshError, ValueError):
                    pass
                session.free()
                self._changed()
