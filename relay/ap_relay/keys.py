"""Vsechny klice Redisu na jednom miste (popis v relay/docs/redis-keys.md).

@component relay
@purpose Jmena klicu Redisu relay - jedine misto, kde se skladaji.
@depends -

Id (zarizeni, registrace, parovani, relace) jsou v klicich hex malymi pismeny.
Tokeny (odkaz registracni stranky, token datove nohy) se do klicu davaji jen
jako SHA-256 - vypis Redisu neda platny odkaz ani token.
"""
from __future__ import annotations

import hashlib

#: ZSET vsech casovych mezi (clen `registration:<hex>` / `pairing:<hex>`, skore = expires_at).
DEADLINES = "deadlines"


def deadline_registration(registration_id: bytes) -> str:
    """Clen ZSET `deadlines` pro mez registrace."""
    return f"registration:{registration_id.hex()}"


def deadline_pairing(pairing_id: bytes) -> str:
    """Clen ZSET `deadlines` pro mez parovani."""
    return f"pairing:{pairing_id.hex()}"


def deadline_invite(handle: bytes) -> str:
    """Clen ZSET `deadlines` pro pozvanku (platnost QR, lhuta schvaleni, uchovani vysledku)."""
    return f"invite:{handle.hex()}"


def deadline_replacement(user_id: str) -> str:
    """Clen ZSET `deadlines` pro lhutu nahrazeni zarizeni uctu (nahrazujici zarizeni se po ni vyradi)."""
    return f"replacement:{user_id}"


def replacement(user_id: str) -> str:
    """HASH rozpracovaneho nahrazeni zarizeni uctu: `device_id` (nahrazujici = novejsi), `realm`, `started_at`, `expires_at`, `state` (`pending` | `expired`)."""
    return f"replacement:{user_id}"


def token_digest(token: bytes) -> str:
    """SHA-256 tokenu jako hex - jen tak smi token do klice."""
    return hashlib.sha256(token).hexdigest()


def realm(name: str) -> str:
    return f"realm:{name}"


def realm_accounts(name: str) -> str:
    return f"realm:{name}:accounts"


def user(user_id: str) -> str:
    return f"user:{user_id}"


def email(realm_name: str, address: str) -> str:
    return f"email:{realm_name}:{address}"


def account_list(user_id: str) -> str:
    return f"account_list:{user_id}"


def device(device_id: bytes) -> str:
    return f"device:{device_id.hex()}"


def device_addresses(device_id: bytes) -> str:
    return f"device_addresses:{device_id.hex()}"


def registration(registration_id: bytes) -> str:
    return f"registration:{registration_id.hex()}"


def registration_page(token: bytes) -> str:
    return f"registration_page:{token_digest(token)}"


def registration_email(realm_name: str, address: str) -> str:
    return f"registration_email:{realm_name}:{address}"


def pairing(pairing_id: bytes) -> str:
    return f"pairing:{pairing_id.hex()}"


def pending(device_id: bytes) -> str:
    return f"pending:{device_id.hex()}"


def session(session_id: bytes) -> str:
    return f"session:{session_id.hex()}"


def leg_token(token: bytes) -> str:
    return f"leg_token:{token_digest(token)}"


def presence(device_id: bytes) -> str:
    return f"presence:{device_id.hex()}"


def invite(handle: bytes) -> str:
    return f"invite:{handle.hex()}"


def invite_live(user_id: str) -> str:
    """Uchyt ziveho (jeste neprijateho) QR uctu - nejvys jeden."""
    return f"invite_live:{user_id}"


def contacts(user_id: str) -> str:
    """ZSET hran uctu: clen = `user_id` druhe strany, skore = cas vzniku."""
    return f"contacts:{user_id}"


def limit(name: str, subject: str, window_index: int) -> str:
    return f"limit:{name}:{subject}:{window_index}"


def totp_used(owner: str) -> str:
    """ZSET pouzitych casovych kroku TOTP vlastnika (`u_...` nebo `admin:<jmeno>`)."""
    return f"totp_used:{owner}"


def totp_failures(scope: str, subject: str) -> str:
    return f"totp_failures:{scope}:{subject}"


def totp_block(scope: str, subject: str) -> str:
    return f"totp_block:{scope}:{subject}"


def admin(name: str) -> str:
    return f"admin:{name}"


def admin_throttle(name: str, address_key: str) -> str:
    return f"admin_throttle:{name}:{address_key}"


def traffic(realm_name: str, user_id: str, day: str) -> str:
    return f"traffic:{realm_name}:{user_id}:{day}"


def audit(realm_name: str, day: str) -> str:
    return f"audit:{realm_name}:{day}"


def operations_log(node: str) -> str:
    return f"log:{node}"
