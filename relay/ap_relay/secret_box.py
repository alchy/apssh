"""Sifrovani tajemstvi TOTP v Redisu (AES-256-GCM, klic z prostredi, AAD = user_id).

@component relay
@purpose Zapecetit a otevrit tajemstvi TOTP, aby vypis Redisu ani zaloha sama nestacily.
@depends -

Tvar ulozene hodnoty: `nonce (12 B) || sifrovy text || znacka (16 B)`.
AAD vaze tajemstvi k uctu - prohozeni hodnot mezi ucty v Redisu neprojde.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12


class SecretBoxError(ValueError):
    """Ulozene tajemstvi nejde otevrit (spatny klic, AAD nebo poskozena data)."""


class SecretBox:
    """AES-256-GCM s klicem z `APSSH_RELAY_TOTP_KEY`."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("klic pro sifrovani TOTP ma 32 bajtu")
        self._aead = AESGCM(key)

    def __repr__(self) -> str:
        return "SecretBox(<skryto>)"

    def seal(self, secret: str, owner: str) -> bytes:
        nonce = os.urandom(NONCE_BYTES)
        return nonce + self._aead.encrypt(nonce, secret.encode("ascii"), owner.encode("utf-8"))

    def open(self, sealed: bytes, owner: str) -> str:
        if len(sealed) <= NONCE_BYTES + 16:
            raise SecretBoxError("tajemstvi TOTP je poskozene")
        try:
            plain = self._aead.decrypt(sealed[:NONCE_BYTES], sealed[NONCE_BYTES:], owner.encode("utf-8"))
        except InvalidTag as error:
            raise SecretBoxError("tajemstvi TOTP nejde otevrit") from error
        return plain.decode("ascii")
