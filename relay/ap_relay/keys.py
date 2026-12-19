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
    """Clen ZSET `deadlines` pro mez pozvanky nebo cekajiciho schvaleni."""
    return f"invite:{handle.hex()}"


def deadline_invite_result(handle: bytes) -> str:
    """Clen ZSET `deadlines` pro smazani vysledku pozvanky (15 min po konci)."""
    return f"invite_result:{handle.hex()}"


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


def invite(handle: bytes) -> str:
    return f"invite:{handle.hex()}"


def invite_live(realm_name: str, user_id: str) -> str:
    return f"invite_live:{realm_name}:{user_id}"


def contact_edges(realm_name: str, user_id: str) -> str:
    return f"contact_edges:{realm_name}:{user_id}"


def group_edges(realm_name: str, group_id: bytes) -> str:
    return f"group_edges:{realm_name}:{group_id.hex()}"


def user_groups(realm_name: str, user_id: str) -> str:
    return f"user_groups:{realm_name}:{user_id}"


def push_token(realm_name: str, device_id: bytes) -> str:
    return f"push_token:{realm_name}:{device_id.hex()}"


def push_cooldown(realm_name: str, device_id: bytes, urgency: str) -> str:
    return f"push_cooldown:{realm_name}:{device_id.hex()}:{urgency}"
