"""Rozhrani, ktere relay potrebuje od kompilovaneho jadra protokolu (`apssh.server`).

@component relay
@purpose Presne rozhrani jadra protokolu pro relay: obal relay, kodek zprav, seznam zarizeni, kontroly, koder logu.
@depends -

Tohle je ZADANI pro knihovnu ithaca-lib (Python balicek `apssh`, cffi nad C API).
Relay je napsany jen proti temto tridam; logika protokolu se v Pythonu nepise
podruhe (HANDOVER kap. 3, design A8.5).

Pravidla rozhrani:
  * bez site, vlaken a hodin - vstupy a vystupy jsou bajty a proste typy
    (int, str, bytes, bool, tuple, dict); cas se nepredava, protoze ho jadro
    relay nepotrebuje (meze hlida relay svymi hodinami);
  * chyby protokolu se vraci hodnotou (pole `failure`, `error`, `result`), ne
    vyjimkou; vyjimka znamena chybu volajiciho (spatny typ argumentu);
  * vsechny bajty na drate jsou presne podle formatu v
    `deps/ithaca-lib/docs/protocols/` (apssh-protocol.md, apssh-messages.cddl,
    apssh-registry.md, apssh-log-events.md).

Jak relay jadro ziska: modul `apssh.server` ma tovarnu

    apssh.server.create_relay_core(service_private_key: bytes) -> RelayCore

kde `service_private_key` je soukromy klic sluzby X25519 (32 B) z promenne
prostredi relay. Nacteni dela `apssh_relay.core.load_core`; bez knihovny start
relay selze srozumitelnou chybou.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol

# --------------------------------------------------------------------------------------------
# Obal relay (Noise NK + overeni podpisu zarizeni) - apssh-protocol.md kap. 4 a 6
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthenticatedDevice:
    """Zarizeni prokazane overovacim ramcem obalu relay (kontroly 1, 4, 5 z kap. 5.3)."""

    device_id: bytes                       # 32 B, SHA-256("apssh-device/1" || 0x00 || signing_key)
    signing_key: bytes                     # 65 B, P-256 nekomprimovany bod
    protocol_versions: tuple[int, ...]     # verze obalu z overovaciho ramce


@dataclass(frozen=True)
class EnvelopeResult:
    """Vysledek jednoho volani `RelayEnvelope.receive`.

    `outgoing` - bajty, ktere relay posle zarizeni (v MVP jen zprava 2
    handshaku, 2 B delky + 48 B). `authenticated` je vyplnene prave jednou -
    ve volani, ve kterem jadro overilo overovaci ramec. `messages` jsou
    otevrene texty ridicich zprav (deterministicke CBOR) v poradi prijeti.
    `failure` neprazdne = spojeni zavrit bez odpovedi; hodnota je z vyctu
    `handshake_failure` katalogu logu (`message_length`, `decrypt_failed`,
    `auth_frame_invalid`, `signature_invalid`, `version_mismatch`) nebo
    `protocol_error` (spatna delka sifrovaneho ramce po overeni).
    """

    outgoing: bytes = b""
    authenticated: AuthenticatedDevice | None = None
    messages: tuple[bytes, ...] = ()
    failure: str | None = None


class RelayEnvelope(Protocol):
    """Obal relay na strane relay (odpovidajici) pro JEDNO ridici spojeni.

    Stavovy automat bez I/O: relay mu dava bajty z WebSocketu (hranice zprav
    WebSocketu nenesou vyznam - jadro si je sklada do proudu a deli na ramce
    `delka (2 B) || zprava`), jadro vraci, co poslat, a co prislo.
    Po `failure` se objekt dal nepouziva.
    """

    def receive(self, data: bytes) -> EnvelopeResult:
        """Zpracuj prijate bajty proudu (libovolny kus).

        Pred handshakem ceka zpravu 1 (`e, es`, 48 B), odpovi zpravou 2 v
        `outgoing`; pak ceka overovaci ramec (citac 0) a overi ho (kontroly
        1, 4, 5). Dokud zarizeni neni overene, `messages` je prazdne. Po
        overeni desifruje kazdy ramec do `messages`; vymena klice (rekey)
        je uvnitr jadra.
        """
        ...

    def seal(self, message: bytes) -> bytes:
        """Zasifruj jednu ridici zpravu (1 az 65 519 B) do ramce k odeslani.

        Vraci `delka (2 B) || sifrovy text || znacka`. Volat jen po overeni
        zarizeni; jinak ValueError (chyba volajiciho).
        """
        ...


# --------------------------------------------------------------------------------------------
# Kodek ridicich zprav L5 - apssh-messages.cddl, apssh-messages.md
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class IncomingMessage:
    """Ridici zprava od zarizeni po prisnem dekodovani a overeni proti schematu.

    `kind`: `request` (ma `type` a `request_id`), `response` (`request_id` je
    hodnota `reply_to`, `fields` obsahuje `result` nebo `error`),
    `notification` (ma `type`, bez `request_id`).

    `fields` jsou pole zpravy BEZ `type`, `request_id` a `reply_to`; bajty
    jako `bytes`, texty `str`, cisla `int`, pole `list`, mapy `dict`.
    Podepsany seznam (`device_list`) je `[list_bytes, signature]` - dva
    `bytes` presne tak, jak prisly (nikdy se neprekodovavaji).

    `error` (None = zprava je platna):
      * `unknown_type` - pozadavek s neznamym `type` (request_id je znamy),
      * `invalid` - zprava nejde dekodovat, je nekanonicka, ma neznamy nebo
        chybejici klic nebo hodnotu mimo schema; `kind` a `request_id` jsou
        vyplnene, kdyz je jadro z mapy precist dokazalo,
      * `too_large` - zprava je delsi nez 65 519 B.
    Relay podle toho odpovi chybou (pozadavek se znamym request_id), nebo
    posle `bye` s `reason: "invalid"` a spojeni zavre (apssh-messages.md kap. 1).
    """

    kind: Literal["request", "response", "notification"] | None
    type: str | None
    request_id: int | None
    fields: Mapping[str, object]
    error: str | None = None


class MessageCodec(Protocol):
    """Kodovani a prisne dekodovani ridicich zprav (deterministicke CBOR).

    Kodovaci metody zpravu pred vracenim overi proti schematu; zprava mimo
    schema je chyba volajiciho (ValueError) - relay nikdy neposle neplatnou
    zpravu. Bajty jsou otevreny text jednoho ramce obalu relay.
    """

    def decode_from_device(self, data: bytes) -> IncomingMessage:
        """Dekoduj zpravu ve smeru zarizeni -> relay (pozadavky `hello` ...
        `connect`, `ping`, odpoved na `ping` relay, oznameni `bye`)."""
        ...

    def encode_result(self, request_type: str, request_id: int, result: Mapping[str, object]) -> bytes:
        """`{reply_to, result}`; `request_type` urci pravidlo vysledku
        (`hello` -> `hello_result`, `ping` -> `empty_result` ...)."""
        ...

    def encode_error(self, request_id: int, code: str, retry_after: int | None = None) -> bytes:
        """`{reply_to, error: {code, retry_after?}}`; `retry_after` jen u
        `throttled` a `unavailable` (1 ... 86 400 s)."""
        ...

    def encode_notification(self, message_type: str, fields: Mapping[str, object]) -> bytes:
        """Oznameni relay -> zarizeni (`register_email_confirmed`,
        `device_add_pending`, `incoming_session`, `device_list_update`,
        `devices_status`, `bye` ...). `device_list` se predava jako
        `(list_bytes, signature)` a zakoduje jako CBOR pole beze zmeny bajtu."""
        ...

    def encode_request(self, message_type: str, request_id: int, fields: Mapping[str, object]) -> bytes:
        """Pozadavek relay -> zarizeni; v protokolu jen `ping`."""
        ...


# --------------------------------------------------------------------------------------------
# Seznam zarizeni - apssh-registry.md
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceEntry:
    """Zaznam zarizeni z prijateho seznamu (apssh-registry.md kap. 1)."""

    device_id: bytes
    name: str
    device_class: str
    signing_key: bytes
    key_agreement_key: bytes
    added_at: int


@dataclass(frozen=True)
class ListDecision:
    """Vysledek pravidel prijeti (apssh-registry.md kap. 4).

    `result`: `accepted` · `unchanged` · `invalid` · `bad_signature` ·
    `wrong_account` · `older` · `fork` · `broken_chain`.
    `list_hash` = SHA-256(list_bytes) je vyplneny vzdy (i u neplatneho
    obsahu); `version` a `devices` jen kdyz obsah prosel kontrolou platnosti
    (jinak 0 a prazdne).
    """

    result: str
    list_hash: bytes
    version: int = 0
    devices: tuple[DeviceEntry, ...] = ()


class DeviceListRules(Protocol):
    """Pravidla seznamu zarizeni - stejna jako na zarizeni (L4, sans-I/O)."""

    def accept(
        self,
        list_bytes: bytes,
        signature: bytes,
        *,
        user_public_key: bytes,
        user_id: str,
        realm: str,
        held_list_bytes: bytes | None,
    ) -> ListDecision:
        """Pouzij pravidla prijeti 1-10 na prijaty seznam.

        `held_list_bytes` = `list_bytes` seznamu, ktery relay drzi (None =
        zadny). Podpis se overuje proti `user_public_key` z `account_init`.
        """
        ...

    def check_initial(
        self,
        list_bytes: bytes,
        signature: bytes,
        *,
        user_public_key: bytes,
        user_id: str,
        realm: str,
        signing_key: bytes,
    ) -> ListDecision:
        """Kontrola `account_init` (apssh-messages.md kap. 4).

        Seznam je platny, podepsany `user_public_key`, verze 1 a obsahuje
        jedine zarizeni s podpisovym klicem `signing_key` (z obalu relay),
        `user_id` a `realm`. Vysledek `accepted`, jinak `invalid` /
        `bad_signature` / `wrong_account`.
        """
        ...


# --------------------------------------------------------------------------------------------
# Kryptograficke kontroly a otisky - apssh-protocol.md kap. 2 a 3
# --------------------------------------------------------------------------------------------


class CryptoChecks(Protocol):
    """Otisky a overeni podpisu, ktere relay potrebuje mimo obal."""

    def verify_key_agreement_signature(
        self, signing_key: bytes, key_agreement_key: bytes, signature: bytes
    ) -> bool:
        """Overi `ECDSA-P256-SHA256("apssh-ka/1" || device_id || key_agreement_key)`
        klicem `signing_key`; `device_id` jadro spocita z `signing_key`.
        Neplatny bod nebo tvar = False."""
        ...

    def device_id(self, signing_key: bytes) -> bytes:
        """Otisk `apssh-device/1` (32 B)."""
        ...

    def service_key_fingerprint(self, service_public_key: bytes) -> bytes:
        """Otisk `apssh-service/1` (32 B)."""
        ...


# --------------------------------------------------------------------------------------------
# Koder deterministickeho logu udalosti - apssh-log-events.md
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class LogRecord:
    """Zaznam loggeru: kanal (`apssh.relay` / `apssh.audit`), uroven
    (`DEBUG`, `INFO`, `WARNING`, `ERROR`) a zprava (kompaktni JSON bez konce radku)."""

    channel: str
    level: str
    message: str


class LogEncoder(Protocol):
    """Stejny koder jako klient (C++ i Python): katalog udalosti a serializace."""

    def encode(self, event: str, fields: Mapping[str, object]) -> LogRecord:
        """Zakoduj udalost z katalogu.

        `fields` musi obsahovat VSECHNA pole udalosti (poradi je jedno, koder
        ho vezme z katalogu). Typy: `text` str, `integer` / `seconds` int,
        `boolean` bool, `id16` / `id32` / `fingerprint` bytes (prazdne
        `b""` = nezname -> ""), vycet str z vyctu katalogu. Neznama udalost,
        neznamy / chybejici klic nebo hodnota mimo vycet = ValueError.
        Texty delsi nez 64 znaku Unicode koder zkrati.
        """
        ...

    def email_hint(self, email: str) -> str:
        """Zkraceny e-mail pro log (`tomas@firma.cz` -> `t***@firma.cz`)."""
        ...


# --------------------------------------------------------------------------------------------
# Cele jadro
# --------------------------------------------------------------------------------------------


class RelayCore(Protocol):
    """Vse, co relay od knihovny pouziva. Vraci `apssh.server.create_relay_core`."""

    codec: MessageCodec
    device_lists: DeviceListRules
    crypto: CryptoChecks
    log: LogEncoder

    @property
    def service_public_key(self) -> bytes:
        """Verejny klic sluzby X25519 (32 B) odvozeny z privatniho - jde do `compat`."""
        ...

    def create_envelope(self) -> RelayEnvelope:
        """Novy obal relay (odpovidajici) pro jedno ridici spojeni."""
        ...


#: Verze ridicich zprav, ktere tento relay umi (apssh-messages.md kap. 3).
SUPPORTED_PROTOCOL_VERSIONS = (1,)
