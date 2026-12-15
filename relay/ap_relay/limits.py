"""Limity (Redis INCR + TTL) a blokace po spatnych kodech TOTP (A7).

@component relay
@purpose Pevna okna pocitadel podle adresy a e-mailu; blokace 15 minut po 3 spatnych kodech.
@depends -

Okno je v klici (`limit:<jmeno>:<subjekt>:<cislo okna>`), takze rozhodnuti
stoji jen na hodinach relay; TTL klice je uklid. Registrace ma limit adresy
i e-mailu; pridani zarizeni jen limit adresy (limit na samotny e-mail by cizimu
cloveku dovolil zablokovat vlastnika). Blokace po spatnych kodech
je VZDY na registraci / zadosti a na dvojici ucet x zarizeni (u registrace
ucet x adresa) - nikdy jen na e-mail, aby cizi clovek se znalosti e-mailu
nezablokoval vlastnika.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import keys


@dataclass(frozen=True)
class Limit:
    name: str          # hodnota vyctu throttle_limit / audit_limit katalogu logu
    count: int
    window_seconds: int


COMPAT = Limit("compat", 60, 60)
REALMS = Limit("realms", 60, 60)
REGISTRATION_ADDRESS = Limit("registration_address", 5, 3600)
REGISTRATION_EMAIL = Limit("registration_email", 3, 3600)
DEVICE_ADD_ADDRESS = Limit("device_add_address", 5, 3600)
#: Uvod do kontaktu: zalozeni pozvanky na ucet za den, stazeni boxu na zarizeni a na adresu za hodinu,
#: prijeti pozvanky na zarizeni za hodinu.
INVITE_CREATE = Limit("invite_create_account", 20, 86400)
INVITE_FETCH_DEVICE = Limit("invite_fetch_device", 30, 3600)
INVITE_FETCH_ADDRESS = Limit("invite_fetch_address", 30, 3600)
INVITE_ACCEPT = Limit("invite_accept_device", 10, 3600)
#: Stranka `/` a stazeni programu. Vycet throttle_limit katalogu logu tyto hodnoty nezna,
#: proto se zasah techto limitu neloguje (odpoved 429 s Retry-After ano).
HOME_PAGE = Limit("home", 60, 60)
DOWNLOAD = Limit("download", 30, 3600)

#: Spatne kody TOTP do blokace a jeji delka (A7).
TOTP_ATTEMPTS = 3
TOTP_BLOCK_SECONDS = 900


async def hit(redis, limit: Limit, subject: str, now: int) -> int | None:
    """Zapocitej pozadavek; vrat `retry_after` (s), kdyz je limit prekroceny."""
    window = now // limit.window_seconds
    key = keys.limit(limit.name, subject, window)
    async with redis.pipeline(transaction=True) as pipe:
        pipe.incr(key)
        pipe.expire(key, limit.window_seconds + 60)
        count, _ = await pipe.execute()
    if int(count) > limit.count:
        return max(1, (window + 1) * limit.window_seconds - now)
    return None


async def totp_blocked(redis, scopes: list[tuple[str, str]], now: int) -> int | None:
    """Kolik sekund jeste plati blokace nektereho z rozsahu - nebo None."""
    waits = []
    for scope, subject in scopes:
        until = await redis.get(keys.totp_block(scope, subject))
        if until is not None and int(until) > now:
            waits.append(int(until) - now)
    return max(waits) if waits else None


async def totp_failed(redis, scopes: list[tuple[str, str]], now: int) -> bool:
    """Zapocitej spatny kod ve vsech rozsazich; True, kdyz timto zacala blokace."""
    blocked = False
    for scope, subject in scopes:
        key = keys.totp_failures(scope, subject)
        since, count = await redis.hmget(key, "since", "count")
        if since is None or int(since) + TOTP_BLOCK_SECONDS <= now:
            since, count = now, 0
        count = int(count) + 1
        if count >= TOTP_ATTEMPTS:
            until = now + TOTP_BLOCK_SECONDS
            await redis.set(keys.totp_block(scope, subject), until, ex=TOTP_BLOCK_SECONDS + 60)
            await redis.delete(key)
            blocked = True
        else:
            await redis.hset(key, mapping={"since": int(since), "count": count})
            await redis.expire(key, TOTP_BLOCK_SECONDS + 60)
    return blocked


async def totp_succeeded(redis, scopes: list[tuple[str, str]]) -> None:
    """Uspech zapomene neuspechy techto rozsahu (blokaci ne - ta dobehne)."""
    for scope, subject in scopes:
        await redis.delete(keys.totp_failures(scope, subject))
