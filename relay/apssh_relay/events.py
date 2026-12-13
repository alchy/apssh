"""Provozni log a auditni stopa relay (zakon 9): udalosti z katalogu, koder z knihovny.

@component relay
@purpose Zapis udalosti `apssh.relay` (stdout/stderr + omezeny stream) a `apssh.audit` (Redis Streams po dnech).
@depends -

Prevzato z access-manageru (`log.py`, `audit.py`) a zmeneno podle zadani:
  * zpravu udalosti sklada koder z knihovny (`core_api.LogEncoder`) - stejny
    jako klient; relay jen prida cas, uroven a kanal (`relay_line`,
    apssh-log-events.md kap. 4);
  * provozni log jde jako u access-manageru: bezny provoz `stdout`, potize
    (`WARNING`, `ERROR`) `stderr`; navic do omezeneho streamu `log:<uzel>`,
    aby ho konzole precetla na jednom miste;
  * auditni stopa realmu jde do Redis Streams `audit:<realm>:RRRR-MM-DD`
    s TTL (retence 30 dni) - uzly jsou bezstavove a konzole cte jedno misto;
  * je-li znam realm, jde udalost do auditu a nikam jinam.
"""
from __future__ import annotations

import sys
from collections.abc import Callable
from datetime import UTC, datetime

from . import keys
from .core_api import LogEncoder, LogRecord

RELAY_CHANNEL = "apssh.relay"
AUDIT_CHANNEL = "apssh.audit"
_LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40}


def relay_line(record: LogRecord, timestamp_us: int) -> str:
    """Radek relay: `{"time","level","component",` + zprava od `"event"` dal + LF.

    Zprava se nekoduje znovu - vlozi se tak, jak ji dal koder.
    """
    if not record.message.startswith('{"event":'):
        raise ValueError("zprava udalosti musi zacinat klicem event")
    head = '{"time":%d,"level":"%s","component":"%s",' % (
        timestamp_us // 1000, record.level.lower(), record.channel,
    )
    return head + record.message[1:] + "\n"


def utc_day(timestamp_seconds: int) -> str:
    return datetime.fromtimestamp(timestamp_seconds, UTC).strftime("%Y-%m-%d")


class EventLog:
    """Jedine misto, kudy relay pise udalosti."""

    def __init__(self, encoder: LogEncoder, clock, redis, *, node: str,
                 retention_days: int = 30, stream_lines: int = 10000, level: str = "info",
                 stdout=None, stderr=None) -> None:
        self.encoder = encoder
        self.clock = clock
        self.redis = redis
        self.node = node
        self.retention_seconds = retention_days * 86400
        self.stream_lines = stream_lines
        self.minimum_level = _LEVELS.get(level.upper(), 20)
        self._stdout = stdout
        self._stderr = stderr
        #: Odberatele (testy): dostanou kazdy zaznam (kanal, uroven, zprava).
        self.subscribers: list[Callable[[LogRecord], None]] = []

    def email_hint(self, email: str) -> str:
        return self.encoder.email_hint(email)

    def _emit(self, record: LogRecord) -> None:
        for subscriber in self.subscribers:
            subscriber(record)

    def _stream(self, record: LogRecord):
        if _LEVELS[record.level] >= _LEVELS["WARNING"]:
            return self._stderr or sys.stderr
        return self._stdout or sys.stdout

    async def relay(self, event: str, **fields) -> None:
        """Provozni log - jen co nastane driv, nez je znam realm."""
        record = self.encoder.encode(event, {"node": self.node, **fields})
        if record.channel != RELAY_CHANNEL:
            raise ValueError(f"udalost {event} nepatri do provozniho logu")
        self._emit(record)
        if _LEVELS[record.level] < self.minimum_level:
            return
        line = relay_line(record, self.clock.now_us())
        stream = self._stream(record)
        stream.write(line)
        stream.flush()
        try:
            await self.redis.xadd(keys.operations_log(self.node), {"line": line},
                                  maxlen=self.stream_lines, approximate=True)
        except Exception:  # noqa: BLE001 - provozni log nesmi shodit pozadavek
            pass

    async def audit(self, event: str, *, realm: str, device_id: bytes = b"", user_id: str = "",
                    client_address: str = "", outcome: str = "ok", **fields) -> None:
        """Auditni stopa realmu - spolecna pole v poradi katalogu, pak pole udalosti."""
        record = self.encoder.encode(event, {
            "realm": realm, "node": self.node, "device_id": device_id, "user_id": user_id,
            "client_address": client_address, "outcome": outcome, **fields,
        })
        if record.channel != AUDIT_CHANNEL:
            raise ValueError(f"udalost {event} nepatri do auditu")
        self._emit(record)
        timestamp_us = self.clock.now_us()
        line = relay_line(record, timestamp_us)
        key = keys.audit(realm, utc_day(timestamp_us // 1_000_000))
        try:
            async with self.redis.pipeline(transaction=True) as pipe:
                pipe.xadd(key, {"line": line})
                pipe.expire(key, self.retention_seconds + 86400)
                await pipe.execute()
        except Exception:  # noqa: BLE001
            # Redis nedostupny: radek se nesmi ztratit - jediny nahradni cil je stderr.
            stream = self._stderr or sys.stderr
            stream.write(line)
            stream.flush()
