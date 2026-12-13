"""Hodiny relay - cas se vsude predava, testy si dosadi vlastni.

@component relay
@purpose Zdroj casu (sekundy a mikrosekundy od epochy, UTC) predavany vsem castem relay.
@depends -
"""
from __future__ import annotations

import time


class Clock:
    """Systemove hodiny. Rozhodnuti relay (vyprseni, limity) stoji jen na nich,
    nikdy na samotnem vyprseni klice v Redisu (TTL je jen uklid)."""

    def now(self) -> int:
        """Sekundy od epochy."""
        return int(time.time())

    def now_us(self) -> int:
        """Mikrosekundy od epochy - cas zaznamu logu."""
        return time.time_ns() // 1000
