"""Jadro protokolu z knihovny ithaca-lib (balicek Pythonu `ithaca.ap`) - jedine misto importu.

@component relay
@purpose Nacte `ithaca.ap.server` a `ithaca.ap.core` (cffi nad C API); bez nich start selze srozumitelnou chybou.
@depends -

Relay logiku protokolu nepise (HANDOVER kap. 3, zakon 2): obal relay, kodek zprav, stav
zarizeni, pravidla seznamu i auditni zaznamy spojeni dela `ap.server.ControlServer`.
Tady je jen tenka fasada, aby
  * import knihovny byl na jednom miste a jeho chyba dala jasnou hlasku (`CoreUnavailable`),
  * ostatni moduly relay mely jednu zavislost (`ctx.core`) misto primych importu.
"""
from __future__ import annotations

import importlib


class CoreUnavailable(RuntimeError):
    """Jadro protokolu neni nainstalovane nebo nema ocekavane rozhrani."""


class Core:
    """Co relay z knihovny pouziva: automat spojeni, vysledky prikazu, koder logu, popis seznamu."""

    def __init__(self, server_module, core_module, errors_module, service_private_key: bytes | None,
                 node: str) -> None:
        self._server = server_module
        self._core = core_module
        #: Chyba jadra (spatne volani nebo vstup, ktery automat odmitl).
        self.ApError = errors_module.ApError
        self.commands = tuple(server_module.COMMANDS)
        self._relay = (server_module.create_relay_core(service_private_key, node)
                       if service_private_key is not None else None)

    # == ridici spojeni =====================================================

    @property
    def service_public_key(self) -> bytes:
        """Verejny klic sluzby X25519 (32 B) - jde do odpovedi `compat`."""
        return self._relay.service_public_key()

    def create_connection(self, client_address: str, now_ms: int, **options):
        """Novy `ap.server.ControlServer` pro prave prijate ridici spojeni."""
        return self._relay.create_connection(client_address, now_ms, **options)

    def result(self, status: str = "ok", **fields) -> dict:
        """Vysledek prikazu (`ap.server.result`); pole s hodnotou None se vynechaji."""
        return self._server.result(status, **{name: value for name, value in fields.items() if value is not None})

    # == log a seznam zarizeni ==============================================

    def encode_event(self, event: str, fields: dict):
        """Udalost katalogu -> zaznam `channel`, `level`, `message`."""
        return self._core.encode_event(event, fields)

    def relay_line(self, timestamp_us: int, level: str, channel: str, message: str) -> str:
        return self._core.relay_line(timestamp_us, level, channel, message)

    def email_hint(self, email: str) -> str:
        return self._core.email_hint(email)

    def describe_device_list(self, signed_device_list: bytes):
        """Obsah seznamu BEZ overeni podpisu - jen souhrn zarizeni seznamu, ktery jadro uz overilo."""
        return self._core.describe_device_list(signed_device_list)


def load_core(service_private_key: bytes | None, node: str = "1") -> Core:
    """Vrat jadro z balicku `ithaca.ap`, nebo vyhod `CoreUnavailable`.

    `service_private_key` None = jen koder logu (prikaz `admin-create` klic sluzby nepotrebuje).
    """
    try:
        server = importlib.import_module("ithaca.ap.server")
        core = importlib.import_module("ithaca.ap.core")
        errors = importlib.import_module("ithaca.ap.errors")
    except ImportError as missing:   # vcetne ap.LibraryNotFoundError (chybi .so, hlavicka, cffi)
        raise CoreUnavailable(
            "jadro protokolu chybi: balicek ithaca.ap.server (knihovna ithaca-lib, sdilena knihovna ap) "
            f"nejde nacist ({missing}) - relay bez nej nestartuje (viz relay/README.md)"
        ) from missing
    if not hasattr(server, "create_relay_core") or not hasattr(server, "COMMANDS"):
        raise CoreUnavailable("ithaca.ap.server nema create_relay_core / COMMANDS - verze knihovny neodpovida relay")
    return Core(server, core, errors, service_private_key, node)
