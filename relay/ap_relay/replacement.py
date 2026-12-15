"""Nahrazeni zarizeni na limitu `max_devices`: druhe (nahrazujici) zarizeni uctu jen na omezenou dobu.

@component relay
@purpose Drzi zaznam o rozpracovanem nahrazeni, hlida jeho lhutu a rika, ktere zarizeni zatim nesmi k hranam a kontaktum.
@depends -

Rozhodnuti vlastnika (apchat/docs/contacts.md, kap. 15, bod 8): u uctu na limitu `max_devices` smi byt
druhe zarizeni (limit + 1) jen jako NAHRAZENI - nejvys jedno rozpracovane najednou. Dokonci se tim, ze
uzivatel odvola puvodni zarizeni (na kterem koli ze dvou) a ucet je zase na limitu. Nedokonci-li se
v lhute `realm.<jmeno>.max_devices_replacement_hours`, relay NOVEJSI zarizeni vyradi.

Co relay smi a nesmi (zakon 2, relay je nedovereny):
  * Relay nepodepisuje seznamy (nema uzivatelsky klic), takze zarizeni ze seznamu nevyrazuje; vyradi ho
    jen u sebe: zavre jeho spojeni (`bye revoked`), pri dalsim `hello` ho nevede jako zarizeni uctu
    (`unregistered`), nepocita ho do hran ani kontaktu a v `devices_status` ho oznaci
    `replacement_expires_in = 0`. Z podepsaneho seznamu ho odstrani az `revoke` zarizeni se
    uzivatelskym klicem (pocitac uctu, na zaklade `devices_status`).
  * Nahrazujici zarizeni do dokonceni NESMI: zadne `invite_*`, `contact_remove`, `contact_list`,
    spojeni `connect` na zarizeni kontaktu a nesmi byt jeho cilem (vse `not_allowed`), ani dostavat
    oznameni o pozvankach. Smi vse uvnitr uctu (apssh, spojeni mezi zarizenimi uctu).
  * Zaznam se uvolni pri kazde zmene seznamu, po ktere je ucet zase na limitu (dokonceno) nebo po
    ktere v seznamu nahrazujici zarizeni neni (zruseno: stare zarizeni odvolalo nove).
"""
from __future__ import annotations

from . import broadcast, keys
from .context import RelayContext

PENDING = "pending"
EXPIRED = "expired"


def _hours(ctx: RelayContext, realm: str) -> int:
    settings = ctx.config.realm(realm)
    return settings.max_devices_replacement_hours if settings is not None else 0


def enabled(ctx: RelayContext, realm: str) -> bool:
    """Nahrazeni je zapnute jen u realmu s limitem zarizeni a nenulovou lhutou."""
    settings = ctx.config.realm(realm)
    return settings is not None and settings.max_devices > 0 and settings.max_devices_replacement_hours > 0


async def get(ctx: RelayContext, user_id: str) -> dict | None:
    """Zaznam nahrazeni uctu (`device_id`, `realm`, `started_at`, `expires_at`, `state`) nebo None."""
    raw = await ctx.redis.hgetall(keys.replacement(user_id))
    if not raw:
        return None
    data = {key.decode(): value for key, value in raw.items()}
    return {"device_id": data["device_id"], "realm": data["realm"].decode(), "state": data["state"].decode(),
            "started_at": int(data["started_at"]), "expires_at": int(data["expires_at"])}


async def pending_device(ctx: RelayContext, user_id: str) -> bytes | None:
    record = await get(ctx, user_id) if user_id else None
    return record["device_id"] if record is not None else None


async def is_pending(ctx: RelayContext, user_id: str, device_id: bytes) -> bool:
    """Je zarizeni nahrazujici (nedokoncene nebo vyrazene)? Nema pristup ke kontaktum."""
    return bool(user_id) and await pending_device(ctx, user_id) == device_id


async def is_excluded(ctx: RelayContext, user_id: str, device_id: bytes) -> bool:
    """Nahrazujici zarizeni, kterému lhuta vyprsela: relay ho nevede jako zarizeni uctu."""
    record = await get(ctx, user_id) if user_id else None
    return record is not None and record["state"] == EXPIRED and record["device_id"] == device_id


async def claim(ctx: RelayContext, user_id: str, realm: str, device_id: bytes, now: int) -> bool:
    """Zalozi zaznam nahrazeni (nejvys jedno naraz); False = uz nejake bezi."""
    expires_at = now + _hours(ctx, realm) * 3600
    async with ctx.redis.pipeline(transaction=True) as pipe:
        key = keys.replacement(user_id)
        await pipe.watch(key)
        if await pipe.exists(key):
            await pipe.reset()
            return False
        pipe.multi()
        pipe.hset(key, mapping={"device_id": device_id, "realm": realm, "state": PENDING,
                                "started_at": now, "expires_at": expires_at})
        pipe.zadd(keys.DEADLINES, {keys.deadline_replacement(user_id): expires_at})
        await pipe.execute()
    return True


async def release(ctx: RelayContext, user_id: str) -> None:
    async with ctx.redis.pipeline(transaction=True) as pipe:
        pipe.delete(keys.replacement(user_id))
        pipe.zrem(keys.DEADLINES, keys.deadline_replacement(user_id))
        await pipe.execute()


async def reconcile(ctx: RelayContext, user_id: str) -> None:
    """Po zmene seznamu uctu: dokonceno (ucet je na limitu), nebo zruseno (nahrazujici zarizeni v seznamu neni)."""
    record = await get(ctx, user_id)
    if record is None:
        return
    account = await ctx.store.get_account_list(user_id)
    settings = ctx.config.realm(record["realm"])
    members = {entry["device_id"] for entry in account.devices} if account is not None else set()
    maximum = settings.max_devices if settings is not None else 0
    if record["device_id"] not in members or not maximum or len(members) <= maximum:
        await release(ctx, user_id)
        await broadcast.send_devices_status(ctx, user_id)


async def sweep_replacement(ctx: RelayContext, user_id: str) -> None:
    """Lhuta nahrazeni uplynula: nahrazujici zarizeni se vyradi (jen u relay) a ucet se to dozvi."""
    record = await get(ctx, user_id)
    if record is None:
        await ctx.store.unschedule(keys.deadline_replacement(user_id))
        return
    await ctx.store.unschedule(keys.deadline_replacement(user_id))
    if record["state"] == EXPIRED:
        return
    await ctx.redis.hset(keys.replacement(user_id), "state", EXPIRED)
    broadcast.revoke(ctx, {record["device_id"]})
    await broadcast.send_devices_status(ctx, user_id)
    await ctx.events.audit(
        "device_add", realm=record["realm"], device_id=record["device_id"], user_id=user_id,
        client_address="", outcome="expired", pairing_id=bytes(16), step="expired", email_hint="", limit="")


async def expires_in(ctx: RelayContext, user_id: str, device_id: bytes, now: int) -> int | None:
    """Zbyvajici sekundy lhuty nahrazeni pro `device_status` (0 = vyrazeno); None = zarizeni nenahrazuje."""
    record = await get(ctx, user_id)
    if record is None or record["device_id"] != device_id:
        return None
    if record["state"] == EXPIRED:
        return 0
    return max(1, record["expires_at"] - now)
