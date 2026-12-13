"""Nacteni skutecneho jadra protokolu z knihovny ithaca-lib.

@component relay
@purpose Nacte jadro `apssh.server` (cffi nad C API); bez nej start selze srozumitelnou chybou.
@depends -

Relay NIKDY nepouziva testovaci nahradu jadra - ta zije jen v `tests/` a
predava se primo testum. Provozni cesta vede jen pres `load_core`.
"""
from __future__ import annotations

import importlib

from .core_api import RelayCore


class CoreUnavailable(RuntimeError):
    """Jadro protokolu neni nainstalovane nebo nema ocekavane rozhrani."""


def load_core(service_private_key: bytes) -> RelayCore:
    """Vrat jadro z `apssh.server.create_relay_core`, nebo vyhod `CoreUnavailable`."""
    try:
        server = importlib.import_module("apssh.server")
    except ImportError as missing:
        raise CoreUnavailable(
            "jadro protokolu chybi: modul apssh.server (Python balicek knihovny ithaca-lib) "
            "neni nainstalovany - relay bez nej nestartuje (viz relay/README.md)"
        ) from missing
    factory = getattr(server, "create_relay_core", None)
    if factory is None:
        raise CoreUnavailable(
            "apssh.server nema create_relay_core - verze knihovny neodpovida "
            "rozhrani apssh_relay/core_api.py"
        )
    return factory(service_private_key)
