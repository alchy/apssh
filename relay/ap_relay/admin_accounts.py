"""Ucet spravce relay (`relay-admin` v realmu `ap`): zalozeni z CLI a prihlaseni dvema kody.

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
import secrets

from redis.exceptions import WatchError

from . import keys, totp
from .addresses import limit_subject
from .secret_box import SecretBox

THROTTLE_ATTEMPTS = 5
THROTTLE_WINDOW_SECONDS = 60
THROTTLE_MAX_LOCK_SECONDS = 86400
THROTTLE_RESET_SECONDS = 86400
_DUMMY_SECRET = totp.new_secret()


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
    """Zaloz spravce atomicky; existujiciho jen s `replace`. Tajemstvi se ukaze jen jednou (CLI).

    `events` (EventLog) dostane audit `admin_created` (realm konzole, ucet spravce).
    """
    key = keys.admin(name)
    used_key = keys.totp_used(admin_owner(name))
    secret = totp.new_secret()
    sealed = box.seal(secret, admin_owner(name))
    async with redis.pipeline(transaction=True) as pipe:
        while True:
            try:
                await pipe.watch(key)
                if not replace and await pipe.exists(key):
                    await pipe.reset()
                    return None
                pipe.multi()
                pipe.delete(key, used_key)
                pipe.hset(key, mapping={"totp_secret": sealed, "created_at": now})
                await pipe.execute()
                break
            except WatchError:
                continue
    uri = totp.provisioning_uri(secret, label=f"{realm}-admin-{name}", issuer=realm)
    if events is not None:
        await events.audit("admin_created", realm=realm, user_id=name)
    return Enrolment(name=name, secret=secret, uri=uri)


def _lock_seconds(level: int) -> int:
    return min(THROTTLE_WINDOW_SECONDS * 2 ** min(level - 1, 30), THROTTLE_MAX_LOCK_SECONDS)


def _decode_throttle_state(raw: dict, now: int) -> dict:
    state = {"failures": 0, "level": 0, "until": 0, "last": 0}
    for field_name in state:
        value = raw.get(field_name.encode())
        if value is not None:
            state[field_name] = int(value)
    if state["until"] <= now and state["last"] + THROTTLE_RESET_SECONDS <= now:
        state = {"failures": 0, "level": 0, "until": 0, "last": 0}
    return state


async def authenticate(redis, box: SecretBox, name: str, first: str, second: str,
                       address: str, now: int, *,
                       expected_name: str | None = None) -> tuple[str, int]:
    """Vrat (`ok` | `bad_code` | `throttled`, retry_after). Nezname jmeno = stejny `admin_throttle` i vypocet."""
    target_admin = expected_name if expected_name is not None else name
    name_ok = secrets.compare_digest(name.encode("utf-8"), target_admin.encode("utf-8"))
    throttle_key = keys.admin_throttle(target_admin, limit_subject(address))
    initial = _decode_throttle_state(await redis.hgetall(throttle_key), now)
    if initial["until"] > now:
        return "throttled", initial["until"] - now

    raw = await redis.hget(keys.admin(target_admin), "totp_secret")
    secret = box.open(raw, admin_owner(target_admin)) if raw is not None else _DUMMY_SECRET
    step = totp.matching_step(secret, first, now) if totp.is_code(second) else None
    codes_ok = step is not None and totp.code_at_step(secret, step + 1, second)
    accepted = bool(
        raw is not None
        and name_ok
        and codes_ok
        and await totp.consume_steps(redis, admin_owner(target_admin), (step, step + 1))
    )
    if accepted:
        await redis.delete(throttle_key)
        return "ok", 0

    async with redis.pipeline(transaction=True) as pipe:
        while True:
            try:
                await pipe.watch(throttle_key)
                state = _decode_throttle_state(await pipe.hgetall(throttle_key), now)
                if state["until"] > now:
                    await pipe.reset()
                    return "throttled", state["until"] - now
                state["failures"] += 1
                state["last"] = now
                if state["failures"] >= THROTTLE_ATTEMPTS:
                    state["level"] += 1
                    state["until"] = now + _lock_seconds(state["level"])
                    state["failures"] = 0
                pipe.multi()
                pipe.hset(throttle_key, mapping=state)
                pipe.expire(throttle_key, THROTTLE_RESET_SECONDS + THROTTLE_MAX_LOCK_SECONDS)
                await pipe.execute()
                return "bad_code", 0
            except WatchError:
                continue
