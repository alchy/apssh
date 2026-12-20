"""E-mail relay: SMTP z konfigurace (STARTTLS, prihlaseni) a texty zprav CS/EN.

@component relay
@purpose Odeslani e-mailu (registracni odkaz, upozorneni na nove zarizeni a reset uctu) pres SMTP.
@depends -

Jazyk prijemce relay v dobe odeslani nezna (pozadavek jde po ridicim spojeni,
ne z prohlizece), proto zprava nese oba jazyky - cesky a anglicky.
V testech se misto SMTP dosadi zachytavaci odesilatel.
"""
from __future__ import annotations

import asyncio
import smtplib
import ssl
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Protocol


class Mailer(Protocol):
    async def send(self, recipient: str, subject: str, body: str) -> bool:
        """Odesli zpravu; False = nepodarilo se (relay to zapise do auditu)."""
        ...


class SmtpMailer:
    """SMTP s STARTTLS a prihlasenim; blokujici smtplib bezi ve vlakne."""

    def __init__(self, host: str, port: int, *, starttls: bool, username: str, password: str,
                 sender: str, timeout_seconds: int = 20) -> None:
        self.host, self.port, self.starttls = host, port, starttls
        self.username, self._password, self.sender = username, password, sender
        self.timeout_seconds = timeout_seconds

    def __repr__(self) -> str:
        return f"SmtpMailer({self.host}:{self.port})"

    def _send_blocking(self, message: EmailMessage) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=self.timeout_seconds) as smtp:
            if self.starttls:
                smtp.starttls(context=ssl.create_default_context())
            if self.username:
                smtp.login(self.username, self._password)
            smtp.send_message(message)

    async def send(self, recipient: str, subject: str, body: str) -> bool:
        if (not recipient
                or any(ch in recipient for ch in ("\r", "\n", "\x00"))
                or any(ch in subject for ch in ("\r", "\n", "\x00"))
                or any(ch in self.sender for ch in ("\r", "\n", "\x00"))
                or "\x00" in body):
            return False
        try:
            message = EmailMessage()
            message["From"] = self.sender
            message["To"] = recipient
            message["Subject"] = subject
            if message["To"].defects or message["From"].defects or message["Subject"].defects:
                return False
            message.set_content(body)
            await asyncio.to_thread(self._send_blocking, message)
        except (OSError, smtplib.SMTPException, ValueError):
            return False
        return True


def _utc(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%d %H:%M UTC")


def registration_email(link: str, registration_code: str, expires_at: int) -> tuple[str, str]:
    """Predmet a text e-mailu s jednorazovym odkazem (platnost 30 minut)."""
    subject = "ap: potvrzení registrace / registration confirmation"
    body = (
        "Dobrý den,\n\n"
        "někdo požádal o registraci zařízení k účtu ap s touto adresou.\n"
        f"Otevřete odkaz a porovnejte kód registrace se zařízením: {registration_code}\n\n"
        f"{link}\n\n"
        f"Odkaz platí do {_utc(expires_at)}. Pokud jste o registraci nežádali, zprávu ignorujte.\n\n"
        "---\n\n"
        "Hello,\n\n"
        "someone asked to register a device with an ap account using this address.\n"
        f"Open the link and compare the registration code with the device: {registration_code}\n\n"
        f"{link}\n\n"
        f"The link is valid until {_utc(expires_at)}. If you did not ask for it, ignore this message.\n"
    )
    return subject, body


def device_added_email(device_name: str, device_class: str, added_at: int,
                       client_address: str) -> tuple[str, str]:
    """Upozorneni „bylo pridano nove zarizeni“ (R2): jmeno, trida, kdy, odkud."""
    subject = "ap: bylo přidáno nové zařízení / a new device was added"
    body = (
        "K vašemu účtu ap bylo přidáno nové zařízení.\n"
        f"Jméno: {device_name}\nTřída: {device_class}\nKdy: {_utc(added_at)}\n"
        f"Odkud (adresa podle relay, neověřeno): {client_address}\n\n"
        "Pokud jste zařízení nepřidávali vy, zkontrolujte svá zařízení.\n\n"
        "---\n\n"
        "A new device was added to your ap account.\n"
        f"Name: {device_name}\nClass: {device_class}\nWhen: {_utc(added_at)}\n"
        f"From (address as seen by the relay, unverified): {client_address}\n\n"
        "If you did not add it, check your devices.\n"
    )
    return subject, body


def account_reset_email(reset_at: int, client_address: str) -> tuple[str, str]:
    """Upozorneni na reset uctu (R3)."""
    subject = "ap: účet byl založen znovu / your account was re-created"
    body = (
        "Váš účet ap byl založen znovu pod stejnou e-mailovou adresou.\n"
        "Dosavadní zařízení k účtu už nepatří a mají nový kód bezpečnosti až po přidání.\n"
        f"Kdy: {_utc(reset_at)}\nOdkud (adresa podle relay, neověřeno): {client_address}\n\n"
        "---\n\n"
        "Your ap account was re-created under the same e-mail address.\n"
        "Previous devices no longer belong to the account.\n"
        f"When: {_utc(reset_at)}\nFrom (address as seen by the relay, unverified): {client_address}\n"
    )
    return subject, body
