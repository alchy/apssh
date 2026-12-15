"""Spolecny kontext relay: konfigurace, jadro, uloziste, log, e-mail, hodiny a mistni spojeni.

@component relay
@purpose Drzi zavislosti relay (predavaji se, nic globalniho) a mistni rejstrik ridicich spojeni.
@depends -
"""
from __future__ import annotations

from dataclasses import dataclass, field

from aiohttp import web

from .config import RelayConfig
from .core import Core
from .events import EventLog
from .mailer import Mailer
from .secret_box import SecretBox
from .store import Store


@dataclass(frozen=True)
class Timing:
    """Meze, ktere drzi relay (R1, R2, R4). Meze jednoho spojeni (handshake 30 s, ping 25 s,
    ticho 60 s, neregistrovane 35 min) drzi jadro (`ControlServer`), ne relay.

    `timers=False` (jen testy): relay nevola `tick` sam; test posune hodiny a zavola ho.
    `connection` (jen testy): `timing` automatu spojeni (`handshake_timeout_ms` ...); None =
    vychozi meze jadra.
    """

    registration_link_seconds: int = 30 * 60       # platnost odkazu z e-mailu
    registration_code_seconds: int = 5 * 60        # od potvrzeni e-mailu do kodu z telefonu
    account_init_seconds: int = 5 * 60             # ucet "zaklada se"
    pairing_seconds: int = 5 * 60                  # pairing_id
    session_token_seconds: int = 30                # session_token
    leg_pair_seconds: float = 30.0                 # druha noha
    invite_seconds: int = 5 * 60                   # platnost neprijateho QR pozvanky
    approval_seconds: int = 5 * 60                 # od invite_accept do schvaleni zakladatelem
    invite_result_seconds: int = 15 * 60           # jak dlouho se po konci drzi vysledek pro invite_status
    sweep_interval_seconds: float = 1.0
    timers: bool = True
    connection: dict | None = None


@dataclass
class Hub:
    """Ridici spojeni na TOMTO uzlu.

    `sessions`: device_id -> spojeni, ktere pro zarizeni plati (zapise ho `session_ready`);
    `connections`: vsechna otevrena spojeni vcetne tech pred `hello`.
    MVP ma jeden uzel; doruceni na jiny uzel (pub/sub) prijde s M4.
    """

    sessions: dict[bytes, object] = field(default_factory=dict)
    connections: set = field(default_factory=set)

    def get(self, device_id: bytes):
        return self.sessions.get(device_id)

    def put(self, device_id: bytes, session) -> object | None:
        previous = self.sessions.get(device_id)
        self.sessions[device_id] = session
        return previous

    def remove(self, device_id: bytes, session) -> bool:
        """Odeber spojeni, jen kdyz pro zarizeni stale plati; True = platilo."""
        if self.sessions.get(device_id) is session:
            del self.sessions[device_id]
            return True
        return False


@dataclass
class RelayContext:
    config: RelayConfig
    core: Core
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
