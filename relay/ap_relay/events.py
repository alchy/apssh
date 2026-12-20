"""Provozni log a auditni stopa relay (zakon 9): udalosti z katalogu, koder z knihovny.

@component relay
@purpose Zapis udalosti `ap.relay` (stdout/stderr + omezeny stream) a `ap.audit` (Redis Streams po dnech).
@depends -

Prevzato z access-manageru (`log.py`, `audit.py`) a zmeneno podle zadani:
  * zpravu udalosti sklada koder z knihovny (`ap.core.encode_event`) - stejny jako
    klient; radek dela `ap.core.relay_line` (ap-log-events.md kap. 4);
  * udalosti ridiciho spojeni (connect, register, device_add ...) zakoduje uz jadro
    (`ControlServer.take_log`); relay je jen zapise (`write_core`) - sam pise jen to, co
    nevznika na spojeni (stranka z e-mailu, vyprseni, datova noha, sprava, verejne API);
  * provozni log jde jako u access-manageru: bezny provoz `stdout`, potize
    (`WARNING`, `ERROR`) `stderr`; navic do omezeneho streamu `log:<uzel>`,
    aby ho konzole precetla na jednom miste;
  * auditni stopa realmu jde do Redis Streams `audit:<realm>:RRRR-MM-DD`
    s TTL (retence 30 dni) - uzly jsou bezstavove a konzole cte jedno misto;
  * je-li znam realm, jde udalost do auditu a nikam jinam.

Cas radku je z hodin relay v okamziku zapisu, ne `timestamp_us` zaznamu jadra. Jadro dava
cas posledniho volani s casem; volani bez casu (`transport_closed`, `close`,
`offer_notification`) nesou cas nekdy o desitky sekund starsi (posledni ping), takze
`disconnect` a `bye` by v auditu stary cas mely. Na volanich s casem jsou oba casy shodne
(relay jadru predava `clock.now_ms()` tesne pred zapisem).
"""
from __future__ import annotations

import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import NamedTuple

from . import keys

RELAY_CHANNEL = "ap.relay"
AUDIT_CHANNEL = "ap.audit"
AUDIT_STREAM_MAXLEN = 200_000
_LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40}


class LogRecord(NamedTuple):
    """Zaznam loggeru: kanal, uroven (`INFO` ...) a zprava (kompaktni JSON z koderu)."""

    channel: str
    level: str
    message: str


def utc_day(timestamp_seconds: int) -> str:
    return datetime.fromtimestamp(timestamp_seconds, UTC).strftime("%Y-%m-%d")


class EventLog:
    """Jedine misto, kudy relay pise udalosti."""

    def __init__(self, core, clock, redis, *, node: str, retention_days: int = 30,
                 stream_lines: int = 10000, level: str = "info", stdout=None, stderr=None) -> None:
        self.core = core
        self.clock = clock
        self.redis = redis
        self.node = node
        self.retention_seconds = retention_days * 86400
        self.stream_lines = stream_lines
        self.minimum_level = _LEVELS.get(level.upper(), 20)
        self._stdout = stdout
        self._stderr = stderr
        #: Odberatele (testy): dostanou kazdy zaznam v poradi zapisu.
        self.subscribers: list[Callable[[LogRecord], None]] = []

    def email_hint(self, email: str) -> str:
        return self.core.email_hint(email)

    def _stream(self, level: str):
        if _LEVELS[level] >= _LEVELS["WARNING"]:
            return self._stderr or sys.stderr
        return self._stdout or sys.stdout

    async def write(self, record: LogRecord) -> None:
        """Zapis zakodovany zaznam: audit do streamu realmu, provozni log na vystup a do streamu uzlu."""
        for subscriber in self.subscribers:
            subscriber(record)
        timestamp_us = self.clock.now_us()
        line = self.core.relay_line(timestamp_us, record.level, record.channel, record.message)
        if record.channel == AUDIT_CHANNEL:
            realm = json.loads(record.message)["realm"]
            await self._audit_line(realm, line, timestamp_us)
            return
        if _LEVELS[record.level] < self.minimum_level:
            return
        stream = self._stream(record.level)
        stream.write(line)
        stream.flush()
        try:
            await self.redis.xadd(keys.operations_log(self.node), {"line": line},
                                  maxlen=self.stream_lines, approximate=True)
        except Exception:  # noqa: BLE001 - provozni log nesmi shodit pozadavek
            pass

    async def _audit_line(self, realm: str, line: str, timestamp_us: int) -> None:
        key = keys.audit(realm, utc_day(timestamp_us // 1_000_000))
        try:
            async with self.redis.pipeline(transaction=True) as pipe:
                pipe.xadd(key, {"line": line}, maxlen=AUDIT_STREAM_MAXLEN, approximate=True)
                pipe.expire(key, self.retention_seconds + 86400)
                await pipe.execute()
        except Exception:  # noqa: BLE001
            # Redis nedostupny: radek se nesmi ztratit - jediny nahradni cil je stderr.
            stream = self._stderr or sys.stderr
            stream.write(line)
            stream.flush()

    async def write_core(self, entries) -> None:
        """Zaznamy z `ControlServer.take_log()` (jadro je uz zakodovalo)."""
        for entry in entries:
            await self.write(LogRecord(entry["channel"], entry["level"], entry["message"]))

    async def relay(self, event: str, **fields) -> None:
        """Provozni log - jen co nastane driv, nez je znam realm."""
        record = self.core.encode_event(event, {"node": self.node, **fields})
        if record["channel"] != RELAY_CHANNEL:
            raise ValueError(f"udalost {event} nepatri do provozniho logu")
        await self.write(LogRecord(record["channel"], record["level"], record["message"]))

    async def audit(self, event: str, *, realm: str, device_id: bytes = b"", user_id: str = "",
                    client_address: str = "", outcome: str = "ok", **fields) -> None:
        """Auditni stopa realmu - spolecna pole a pole udalosti (poradi dava koder)."""
        record = self.core.encode_event(event, {
            "realm": realm, "node": self.node, "device_id": device_id, "user_id": user_id,
            "client_address": client_address, "outcome": outcome, **fields,
        })
        if record["channel"] != AUDIT_CHANNEL:
            raise ValueError(f"udalost {event} nepatri do auditu")
        await self.write(LogRecord(record["channel"], record["level"], record["message"]))

    async def internal_error(self, where: str, error_type: str, *, client_address: str = "") -> None:
        """Sanitizovany zaznam vnitrni chyby ridiciho kanalu bez Python tracebacku a citlivych dat (L-12)."""
        clean_where = "".join(ch for ch in str(where)[:64] if " " <= ch <= "~")
        clean_type = "".join(ch for ch in str(error_type)[:64] if ch.isalnum() or ch in ("_", "."))
        clean_addr = "".join(ch for ch in str(client_address)[:64] if " " <= ch <= "~")
        payload = json.dumps({
            "event": "control_internal_error",
            "node": self.node,
            "where": clean_where or "unknown",
            "error_type": clean_type or "Exception",
            "client_address": clean_addr,
        }, separators=(",", ":"))
        await self.write(LogRecord(RELAY_CHANNEL, "ERROR", payload))
