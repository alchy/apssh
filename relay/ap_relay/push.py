"""Zero-knowledge mobilni push probuzeni (APNs / PushKit / FCM) - odlozeno do v1.1 (H-06).

@component relay
@purpose Registrace push tokenu a odesilani vyhradne prazdneho wake-up pingu s coalescingem (10 s chat, 30 s hovor); v produkci vychoze vypnuto (odlozeno do v1.1).
@depends -

Zakon 2: push nese VYHRADNE prazdny wake-up payload `{"ap_wake": 1, "urgency": urgency}` -
zadny text zpravy, zadny odesilatel, zadne `conversation_id` ani jina metadata.

Stav v1.0 (H-06): produkcni integrace mobilni push brany (APNs / PushKit / FCM) je ciste
odlozena do verze v1.1. V produkci je `push.enabled = false` (`push_enabled: bool = False`
v `config.py`), takze relay nikdy tise neprijima push tokeny do volatilni RAM (`MemoryPushGateway`)
ani do Redisu a na `push_register` vraci cistou chybu `{"status": "push_disabled"}`.
Testy si branu zapinaji explicitne (`enabled=True` s `MemoryPushGateway`).
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

from .store import Store

#: Podporovane push platformy.
PLATFORMS = frozenset({"apns", "apns_voip", "fcm"})
#: Coalescing okna per cilove zarizeni a nalhavost (sekundy).
COOLDOWN_SECONDS: dict[str, int] = {
    "normal": 10,
    "call": 30,
}
#: Strop delky push tokenu.
MAX_TOKEN_LENGTH = 512


class PushGateway(Protocol):
    """Port pro odesilani push probuzeni do platformni brany (APNs / FCM)."""

    async def send(self, platform: str, token: str, payload: Mapping[str, object]) -> bool:
        ...


@dataclass
class MemoryPushGateway:
    """Pametova testovaci implementace `PushGateway` (vyhradne pro opt-in testy; v produkci vypnuta, v1.1)."""

    sent: list[dict[str, object]] = field(default_factory=list)
    fail: bool = False

    async def send(self, platform: str, token: str, payload: Mapping[str, object]) -> bool:
        if self.fail:
            return False
        self.sent.append({
            "platform": platform,
            "token": token,
            "payload": dict(payload),
        })
        return True


class PushService:
    """Sprava push tokenu a zero-knowledge wake-up pingu s coalescingem (vychoze vypnuta v produkci, H-06)."""

    def __init__(self, store: Store, clock, gateway: PushGateway | None = None, *,
                 enabled: bool = False) -> None:
        self.store = store
        self.clock = clock
        self.gateway = gateway
        self.enabled = bool(enabled and gateway is not None)

    async def register_token(self, realm: str, device_id: bytes, platform: str, token: str) -> dict:
        """Zaregistruj (nebo obnov) push token zarizeni; je-li push vypnuty, vrati `push_disabled`."""
        if not self.enabled or self.gateway is None:
            return {"status": "push_disabled"}
        if not realm or not isinstance(device_id, bytes) or not device_id:
            return {"status": "invalid"}
        if platform not in PLATFORMS:
            return {"status": "invalid"}
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
            return {"status": "invalid"}
        await self.store.save_push_token(realm, device_id, platform, token, self.clock.now())
        return {"status": "ok"}

    async def unregister_token(self, realm: str, device_id: bytes) -> dict:
        """Odregistruj push token zarizeni; je-li push vypnuty, vrati `push_disabled`."""
        if not self.enabled or self.gateway is None:
            return {"status": "push_disabled"}
        if not realm or not isinstance(device_id, bytes) or not device_id:
            return {"status": "invalid"}
        await self.store.delete_push_token(realm, device_id)
        return {"status": "ok"}

    async def send_wake_ping(self, realm: str, target_device_id: bytes,
                             urgency: str = "normal") -> dict:
        """Odesli prazdny wake-up ping s coalescingem (10 s chat, 30 s hovor).

        Payload obsahuje vyhradne `{"ap_wake": 1, "urgency": urgency}` bez jakychkoli
        metadat odesilatele, konverzace ci obsahu zpravy.
        """
        if not self.enabled or self.gateway is None:
            return {"status": "push_disabled"}
        cooldown = COOLDOWN_SECONDS.get(urgency)
        if cooldown is None or not realm or not isinstance(target_device_id, bytes) or not target_device_id:
            return {"status": "invalid"}
        record = await self.store.get_push_token(realm, target_device_id)
        if record is None:
            return {"status": "no_token"}
        allowed = await self.store.acquire_push_cooldown(
            realm, target_device_id, urgency, self.clock.now(), cooldown,
        )
        if not allowed:
            return {"status": "coalesced"}
        payload = {"ap_wake": 1, "urgency": urgency}
        try:
            delivered = await self.gateway.send(record["platform"], record["token"], payload)
        except Exception:  # noqa: BLE001 - selhani push brany nesmi shodit ridici operaci
            delivered = False
        return {"status": "sent" if delivered else "failed"}

    async def notify_wake(self, realm: str, target_device_id: bytes,
                          urgency: str = "normal") -> dict:
        """Probuzeni offline zarizeni pri prichozim spojeni (nulovy znalostni wake-up ping)."""
        return await self.send_wake_ping(realm, target_device_id, urgency=urgency)
