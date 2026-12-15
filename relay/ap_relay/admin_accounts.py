"""Ucet spravce relay (`relay-admin` v realmu `apssh`): zalozeni z CLI a prihlaseni dvema kody.

@component relay
@purpose Zalozeni spravce (tajemstvi TOTP sifrovane v Redisu) a overeni dvou kodu z po sobe jdoucich oken.
@depends -

Logika access-manageru (`authenticate_admin`): prvni kod se hleda v okne +-1,
druhy musi sedet PRESNE na nasledujici krok; oba kroky se spotrebuji
vse-nebo-nic. Omezovani pokusu je na dvojici jmeno x adresa a zamek se
s kazdou dalsi serii zdvojnasobi (okno, 2x, 4x ... az den) - bez zamku na
samotne jmeno, ktery by slouzil jen k vyrazeni spravce z konzole.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import keys, totp
from .addresses import limit_subject
from .secret_box import SecretBox

THROTTLE_ATTEMPTS = 5
THROTTLE_WINDOW_SECONDS = 60
THROTTLE_MAX_LOCK_SECONDS = 86400
THROTTLE_RESET_SECONDS = 86400


def admin_owner(name: str) -> str:
    """Vlastnik tajemstvi spravce (AAD sifrovani a klic anti-replay)."""
    return f"admin:{name}"


@dataclass(frozen=True)
class Enrolment:
    name: str
    secret: str
    uri: str


async def create_admin(redis, box: SecretBox, name: str, realm: str, now: int,
                       replace: bool = False, events=None) -> Enrolment | None:
    """Zaloz spravce; existujiciho jen s `replace`. Tajemstvi se ukaze jen jednou (CLI).

    `events` (EventLog) dostane audit `admin_created` (realm konzole, ucet spravce).
    """
    key = keys.admin(name)
    if await redis.exists(key) and not replace:
        return None
    secret = totp.new_secret()
    await redis.delete(key, keys.totp_used(admin_owner(name)))
    await redis.hset(key, mapping={"totp_secret": box.seal(secret, admin_owner(name)), "created_at": now})
    uri = totp.provisioning_uri(secret, label=f"{realm}-admin-{name}", issuer=realm)
    if events is not None:
        await events.audit("admin_created", realm=realm, user_id=name)
    return Enrolment(name=name, secret=secret, uri=uri)


def _lock_seconds(level: int) -> int:
    return min(THROTTLE_WINDOW_SECONDS * 2 ** min(level - 1, 30), THROTTLE_MAX_LOCK_SECONDS)


async def _throttle_state(redis, key: str, now: int) -> dict:
    raw = await redis.hgetall(key)
    state = {"failures": 0, "level": 0, "until": 0, "last": 0}
    for field_name in state:
        value = raw.get(field_name.encode())
        if value is not None:
            state[field_name] = int(value)
    if state["until"] <= now and state["last"] + THROTTLE_RESET_SECONDS <= now:
        state = {"failures": 0, "level": 0, "until": 0, "last": 0}
    return state


async def authenticate(redis, box: SecretBox, name: str, first: str, second: str,
                       address: str, now: int) -> tuple[str, int]:
    """Vrat (`ok` | `bad_code` | `throttled`, retry_after). Nezname jmeno = `bad_code`."""
    throttle_key = keys.admin_throttle(name, limit_subject(address))
    state = await _throttle_state(redis, throttle_key, now)
    if state["until"] > now:
        return "throttled", state["until"] - now
    raw = await redis.hget(keys.admin(name), "totp_secret")
    accepted = False
    if raw is not None:
        secret = box.open(raw, admin_owner(name))
        step = totp.matching_step(secret, first, now) if totp.is_code(second) else None
        accepted = (step is not None and totp.code_at_step(secret, step + 1, second)
                    and await totp.consume_steps(redis, admin_owner(name), (step, step + 1)))
    if accepted:
        await redis.delete(throttle_key)
        return "ok", 0
    state["failures"] += 1
    state["last"] = now
    if state["failures"] >= THROTTLE_ATTEMPTS:
        state["level"] += 1
        state["until"] = now + _lock_seconds(state["level"])
        state["failures"] = 0
    await redis.hset(throttle_key, mapping=state)
    await redis.expire(throttle_key, THROTTLE_RESET_SECONDS + THROTTLE_MAX_LOCK_SECONDS)
    return "bad_code", 0
