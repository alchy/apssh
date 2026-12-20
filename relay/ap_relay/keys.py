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


def contact_cutoff(realm_name: str, user_id: str) -> str:
    """Mnozina `peer_user_id`, s nimiz byla smazana hrana `contact_remove` (blokuje i skupinovy bypass do nove pozvanky)."""
    return f"contact_cutoff:{realm_name}:{user_id}"


def normalize_group_id(group_id: bytes | str) -> str | None:
    """Preved 16B identifikator skupiny nebo textovy `group_id` (1..64 ASCII bez mezer) na token klice."""
    if isinstance(group_id, (bytes, bytearray)):
        raw = bytes(group_id)
        return raw.hex() if len(raw) == 16 else None
    if isinstance(group_id, str) and 1 <= len(group_id) <= 64 and all(0x21 <= ord(ch) <= 0x7E for ch in group_id):
        if len(group_id) == 32 and all(ch in "0123456789abcdef" for ch in group_id):
            return group_id
        return "s_" + group_id.encode("utf-8").hex()
    return None


def group_edges_token(realm_name: str, group_token: str) -> str:
    return f"group_edges:{realm_name}:{group_token}"


def group_edges(realm_name: str, group_id: bytes | str) -> str:
    token = normalize_group_id(group_id)
    if token is None:
        raise ValueError(f"neplatne group_id: {group_id!r}")
    return group_edges_token(realm_name, token)


def user_groups(realm_name: str, user_id: str) -> str:
    return f"user_groups:{realm_name}:{user_id}"


def push_token(realm_name: str, device_id: bytes) -> str:
    return f"push_token:{realm_name}:{device_id.hex()}"


def push_cooldown(realm_name: str, device_id: bytes, urgency: str) -> str:
    return f"push_cooldown:{realm_name}:{device_id.hex()}:{urgency}"
