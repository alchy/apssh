"""Adresa klienta: duvera jen s platnou tajnou hlavickou proxy.

@component relay
@purpose Overi hlavicku X-Apssh-Proxy, precte X-Real-IP a odvodi klic pro limity podle adresy.
@depends -

nginx adresu klienta prepisuje do `X-Real-IP` ($remote_addr, jeden skok)
spolu s tajnou hlavickou `X-Apssh-Proxy`. Podle adresy spojeni se nginx
poznat neda (v kontejneru s `pasta` vypada kazdy mistni klient jako adresa
hostu), proto relay bez platne hlavicky pozadavek odmitne (cast S).
Adresa je jen udaj do auditu a klic limitu - zadne rozhodnuti o duvere na
ni nestoji (A7).
"""
from __future__ import annotations

import hmac
import ipaddress

PROXY_HEADER = "X-Apssh-Proxy"
ADDRESS_HEADER = "X-Real-IP"


def proxy_header_valid(sent: str | None, secret: str) -> bool:
    """Casove konstantni porovnani bajtu (ne-ASCII text nesmi hodit vyjimku)."""
    if not sent or not secret:
        return False
    return hmac.compare_digest(sent.encode("utf-8"), secret.encode("utf-8"))


def normalize_address(text: str | None) -> str | None:
    """IPv4 teckami, IPv6 podle RFC 5952 (malymi pismeny, zkracene); jinak None.

    Adresa IPv4 zabalena v IPv6 (`::ffff:a.b.c.d`) je tataz adresa IPv4.
    """
    if not text:
        return None
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


def limit_subject(address: str) -> str:
    """Klic limitu podle adresy (z access-manageru): IPv4 cela, IPv6 jen sit /64.

    Jeden pocitac ma v siti /64 2^64 adres; kazda by jinak mela vlastni pocitadlo.
    """
    parsed = ipaddress.ip_address(address)
    if parsed.version == 6:
        return str(ipaddress.ip_network((parsed, 64), strict=False))
    return str(parsed)
