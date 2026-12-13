"""Spolecny kontext relay: konfigurace, jadro, uloziste, log, e-mail, hodiny a mistni spojeni.

@component relay
@purpose Drzi zavislosti relay (predavaji se, nic globalniho) a mistni rejstrik ridicich spojeni.
@depends -
"""
from __future__ import annotations

from dataclasses import dataclass, field

from aiohttp import web

from .config import RelayConfig
from .core_api import RelayCore
from .events import EventLog
from .mailer import Mailer
from .secret_box import SecretBox
from .store import Store


@dataclass(frozen=True)
class Timing:
    """Meze protokolu (apssh-messages.md, A7, R1, R2). Testy smi zkratit jen cekani
    na sit (`leg_pair_seconds`, `handshake_seconds`); logicke meze jdou pres hodiny."""

    registration_link_seconds: int = 30 * 60       # platnost odkazu z e-mailu
    registration_code_seconds: int = 5 * 60        # od potvrzeni e-mailu do kodu z telefonu
    account_init_seconds: int = 5 * 60             # ucet "zaklada se"
    pairing_seconds: int = 5 * 60                  # pairing_id
    session_token_seconds: int = 30                # session_token
    leg_pair_seconds: float = 30.0                 # druha noha
    handshake_seconds: float = 30.0                # od otevreni do overeni zarizeni
    unregistered_connection_seconds: int = 35 * 60
    ping_interval_seconds: int = 25
    keepalive_timeout_seconds: int = 60
    sweep_interval_seconds: float = 1.0


@dataclass
class Hub:
    """Ridici spojeni zarizeni na TOMTO uzlu (device_id -> sezeni).

    MVP ma jeden uzel; doruceni na jiny uzel (pub/sub) prijde s M4.
    """

    sessions: dict[bytes, object] = field(default_factory=dict)

    def get(self, device_id: bytes):
        return self.sessions.get(device_id)

    def put(self, device_id: bytes, session) -> object | None:
        previous = self.sessions.get(device_id)
        self.sessions[device_id] = session
        return previous

    def remove(self, device_id: bytes, session) -> None:
        if self.sessions.get(device_id) is session:
            del self.sessions[device_id]


@dataclass
class RelayContext:
    config: RelayConfig
    core: RelayCore
    store: Store
    events: EventLog
    mailer: Mailer
    clock: object
    secret_box: SecretBox
    timing: Timing = field(default_factory=Timing)
    hub: Hub = field(default_factory=Hub)

    @property
    def redis(self):
        return self.store.redis

    @property
    def node(self) -> str:
        return self.config.node


#: Klice aplikace a pozadavku aiohttp (typovane, bez kolize jmen).
RELAY = web.AppKey("relay", RelayContext)
CLIENT_ADDRESS = web.RequestKey("client_address", str)
