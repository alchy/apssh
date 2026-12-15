"""Uloziste relay v Redisu: realmy a sloty, ucty, zarizeni, seznamy, registrace, parovani, relace.

@component relay
@purpose Cteni a zapis stavu relay v Redisu (klice z `keys`, popis v docs/redis-keys.md).
@depends -

Vse, co relay drzi, je v Redisu (uzly jsou bezstavove). Docasne zaznamy nesou
vlastni `expires_at`; rozhoduje se jen podle nej a hodin relay - TTL klice je
uklid (pridava rezervu, aby zaznam nezmizel driv, nez ho zpracuje sweeper).
Transakce pres vic klicu (slot, ucet, e-mail, zarizeni) jdou pres WATCH/MULTI.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from redis.exceptions import WatchError

from . import keys
from .config import RealmSettings

#: Rezerva TTL za `expires_at` (s) - uklid, ne rozhodnuti.
TTL_SLACK = 3600
#: Mez umisteni ridiciho spojeni (apssh-messages.md: 90 s, obnovuje ping).
PRESENCE_SECONDS = 90
#: Kolik poslednich adres zarizeni drzime (devices_status: nejvys 5).
RECENT_ADDRESSES = 5


def _text(value: bytes | None) -> str:
    return value.decode("utf-8") if value is not None else ""


def decode_hash(raw: Mapping[bytes, bytes], binary: Iterable[str] = (),
                integers: Iterable[str] = ()) -> dict[str, object]:
    """Hash z Redisu na slovnik: bajtova pole jako bytes, cisla int, zbytek str."""
    binary, integers = set(binary), set(integers)
    result: dict[str, object] = {}
    for raw_key, value in raw.items():
        key = raw_key.decode("utf-8")
        if key in binary:
            result[key] = bytes(value)
        elif key in integers:
            result[key] = int(value)
        else:
            result[key] = value.decode("utf-8")
    return result


@dataclass(frozen=True)
class AccountList:
    """Podepsany seznam, ktery relay drzi pro ucet (bajt po bajtu), a souhrn jeho zarizeni.

    Seznam overilo jadro (pravidla prijeti); relay si z nej drzi jen souhrn pro doruceni.
    """

    signed_device_list: bytes
    version: int
    list_hash: bytes
    devices: tuple[dict, ...]     # {device_id: bytes, name: str, device_class: str}

    def device_ids(self) -> set[bytes]:
        return {entry["device_id"] for entry in self.devices}

    def entry(self, device_id: bytes) -> dict | None:
        for entry in self.devices:
            if entry["device_id"] == device_id:
                return entry
        return None


@dataclass(frozen=True)
class NewList:
    """Seznam k ulozeni: bajty, verze a hash od jadra, souhrn zarizeni (`device_id`, `name`, `device_class`)."""

    signed_device_list: bytes
    version: int
    list_hash: bytes
    devices: tuple[dict, ...]


def _account_list(raw: Mapping[bytes, bytes]) -> AccountList:
    data = decode_hash(raw, binary=("signed_device_list", "list_hash"), integers=("version",))
    devices = tuple(
        {"device_id": bytes.fromhex(entry["device_id"]), "name": entry["name"],
         "device_class": entry["device_class"]}
        for entry in json.loads(data["devices"])
    )
    return AccountList(data["signed_device_list"], data["version"], data["list_hash"], devices)


def _write_list(pipe, user_id: str, realm: str, new_list: NewList, old: AccountList | None) -> set[bytes]:
    """Zapis seznamu a prislusnosti zarizeni do transakce; vrat zarizeni, ktera vypadla."""
    old_ids = old.device_ids() if old else set()
    new_ids = {entry["device_id"] for entry in new_list.devices}
    summary = [{"device_id": entry["device_id"].hex(), "name": entry["name"],
                "device_class": entry["device_class"]} for entry in new_list.devices]
    pipe.hset(keys.account_list(user_id), mapping={
        "signed_device_list": new_list.signed_device_list, "version": new_list.version,
        "list_hash": new_list.list_hash, "devices": json.dumps(summary),
    })
    for device_id in new_ids:
        pipe.hset(keys.device(device_id), mapping={"user_id": user_id, "realm": realm})
    for device_id in old_ids - new_ids:
        pipe.hdel(keys.device(device_id), "user_id")
    return old_ids - new_ids


def _pairing_failure(record: dict | None, expected_user: str) -> str | None:
    """Proc parovani nejde rozhodnout (stav zaznamu relay), nebo None."""
    if record is None or record.get("user_id") != expected_user:
        return "expired"
    if record["state"] in ("approved", "rejected"):
        return "already_resolved"
    if record["state"] != "waiting_approval":
        return "not_allowed"
    return None


REGISTRATION_BINARY =("device_id", "registration_id")
REGISTRATION_INTEGERS = ("expires_at", "created_at", "reset")
PAIRING_BINARY = ("pairing_id", "device_id", "signing_key", "key_agreement_key",
                  "key_agreement_signature", "signed_device_list", "wrapped_user_key",
                  "replaces_device_id", "resolved_by_device_id", "user_public_key")
PAIRING_INTEGERS = ("expires_at", "requested_at")


class Store:
    """Operace nad Redisem. Klient Redisu je `redis.asyncio` (v testech fakeredis)."""

    def __init__(self, redis) -> None:
        self.redis = redis

    # == realmy a sloty =====================================================

    async def init_realms(self, realms: Iterable[RealmSettings]) -> None:
        """Zaloz chybejici realmy z konfigurace; hodnoty ze spravy (konzole) se neprepisuji."""
        for realm in realms:
            key = keys.realm(realm.name)
            await self.redis.hsetnx(key, "slots_total", realm.slots_total)
            await self.redis.hsetnx(key, "locked", int(realm.locked))

    async def realm_state(self, name: str) -> tuple[int, bool, int]:
        """(slots_total, locked, obsazene sloty)."""
        total, locked = await self.redis.hmget(keys.realm(name), "slots_total", "locked")
        used = await self.redis.scard(keys.realm_accounts(name))
        return int(total or 0), bool(int(locked or 0)), int(used)

    async def set_realm_value(self, name: str, setting: str, value: int) -> None:
        await self.redis.hset(keys.realm(name), setting, value)

    async def reserve_slot(self, realm: str, user_id: str) -> str | None:
        """Obsad slot uctem (atomicky). Vraci None, nebo chybu `realm_full` / `realm_locked`."""
        realm_key, accounts_key = keys.realm(realm), keys.realm_accounts(realm)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(realm_key, accounts_key)
                    total, locked = await pipe.hmget(realm_key, "slots_total", "locked")
                    if int(locked or 0):
                        await pipe.reset()
                        return "realm_locked"
                    if await pipe.sismember(accounts_key, user_id):
                        await pipe.reset()
                        return None
                    if await pipe.scard(accounts_key) >= int(total or 0):
                        await pipe.reset()
                        return "realm_full"
                    pipe.multi()
                    pipe.sadd(accounts_key, user_id)
                    await pipe.execute()
                    return None
                except WatchError:
                    continue

    async def release_slot(self, realm: str, user_id: str) -> None:
        await self.redis.srem(keys.realm_accounts(realm), user_id)

    # == ucty ===============================================================

    async def create_user(self, user_id: str, realm: str, email: str, sealed_secret: bytes,
                          now: int) -> None:
        """Novy ucet ve stavu `pending` (e-mail potvrzen, slot jeste neobsazen)."""
        await self.redis.hset(keys.user(user_id), mapping={
            "realm": realm, "email": email, "state": "pending", "created_at": now,
            "totp_secret": sealed_secret,
        })

    async def get_user(self, user_id: str) -> dict | None:
        raw = await self.redis.hgetall(keys.user(user_id))
        if not raw:
            return None
        return decode_hash(raw, binary=("totp_secret", "user_public_key"), integers=("created_at",))

    async def set_user(self, user_id: str, **fields) -> None:
        await self.redis.hset(keys.user(user_id), mapping=fields)

    async def delete_user(self, user_id: str) -> None:
        await self.redis.delete(keys.user(user_id), keys.totp_used(user_id))

    async def active_user_for_email(self, realm: str, email: str) -> str | None:
        user_id = await self.redis.get(keys.email(realm, email))
        if user_id is None:
            return None
        user = await self.get_user(user_id.decode())
        if user is None or user["state"] != "active":
            return None
        return user_id.decode()

    async def set_email(self, realm: str, email: str, user_id: str) -> None:
        await self.redis.set(keys.email(realm, email), user_id)

    # == seznam zarizeni uctu ================================================

    async def get_account_list(self, user_id: str) -> AccountList | None:
        raw = await self.redis.hgetall(keys.account_list(user_id))
        if not raw:
            return None
        return _account_list(raw)

    async def store_account_list(self, user_id: str, realm: str, new_list: NewList,
                                 held_list_hash: bytes | None = None) -> set[bytes] | None:
        """Uloz seznam, ktery jadro prijalo, a prepis prislusnost zarizeni.

        `held_list_hash` = ulozit jen, kdyz relay stale drzi seznam s timto hashem (atomicky,
        WATCH); jinak None (`stale_list`). Vraci id zarizeni, ktera z uctu vypadla.
        """
        key = keys.account_list(user_id)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key)
                    raw = await pipe.hgetall(key)
                    old = _account_list(raw) if raw else None
                    if held_list_hash is not None and (old is None or old.list_hash != held_list_hash):
                        await pipe.reset()
                        return None
                    pipe.multi()
                    removed = _write_list(pipe, user_id, realm, new_list, old)
                    await pipe.execute()
                    return removed
                except WatchError:
                    continue

    async def resolve_pairing(self, pairing_id: bytes, expected_user: str, fields: Mapping[str, object],
                              list_change: tuple[str, NewList, bytes] | None = None) -> tuple[str, set[bytes]]:
        """Rozhodni parovani (plati prvni rozhodnuti) a pripadne ve stejne transakci uloz seznam.

        `list_change` = (realm, novy seznam, held_list_hash). Vraci (`ok` | `expired` |
        `already_resolved` | `not_allowed` | `stale_list`, odebrana zarizeni).
        """
        pairing_key = keys.pairing(pairing_id)
        account_key = keys.account_list(expected_user)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(pairing_key, account_key)
                    raw = await pipe.hgetall(pairing_key)
                    record = decode_hash(raw, PAIRING_BINARY, PAIRING_INTEGERS) if raw else None
                    failure = _pairing_failure(record, expected_user)
                    old = None
                    if failure is None and list_change is not None:
                        account_raw = await pipe.hgetall(account_key)
                        old = _account_list(account_raw) if account_raw else None
                        if old is None or old.list_hash != list_change[2]:
                            failure = "stale_list"
                    if failure is not None:
                        await pipe.reset()
                        return failure, set()
                    pipe.multi()
                    pipe.hset(pairing_key, mapping=dict(fields))
                    removed: set[bytes] = set()
                    if list_change is not None:
                        removed = _write_list(pipe, expected_user, list_change[0], list_change[1], old)
                    await pipe.execute()
                    return "ok", removed
                except WatchError:
                    continue

    async def delete_account_registry(self, user_id: str) -> set[bytes]:
        """Reset uctu: smaz seznam a odpoj jeho zarizeni; vrat jejich id."""
        old = await self.get_account_list(user_id)
        old_ids = old.device_ids() if old else set()
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.delete(keys.account_list(user_id))
            for device_id in old_ids:
                pipe.hdel(keys.device(device_id), "user_id")
            await pipe.execute()
        return old_ids

    # == zarizeni ===========================================================

    async def get_device(self, device_id: bytes) -> dict:
        raw = await self.redis.hgetall(keys.device(device_id))
        data = decode_hash(raw)
        if "device_info" in data:
            data["device_info"] = json.loads(data["device_info"])
        return data

    async def save_device_info(self, device_id: bytes, device_info: Mapping[str, object]) -> None:
        await self.redis.hset(keys.device(device_id), "device_info",
                              json.dumps(dict(device_info), ensure_ascii=False, sort_keys=True))

    async def add_address(self, device_id: bytes, address: str, now: int) -> None:
        """Zapis adresu (jen udaj, neovereno); stejna jako posledni jen obnovi cas."""
        key = keys.device_addresses(device_id)
        newest = await self.redis.lindex(key, 0)
        entry = json.dumps({"address": address, "seen_at": now})
        if newest is not None and json.loads(newest)["address"] == address:
            await self.redis.lset(key, 0, entry)
            return
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.lpush(key, entry)
            pipe.ltrim(key, 0, RECENT_ADDRESSES - 1)
            await pipe.execute()

    async def recent_addresses(self, device_id: bytes) -> list[dict]:
        return [json.loads(item) for item in await self.redis.lrange(keys.device_addresses(device_id), 0, -1)]

    # == docasne zaznamy (registrace, parovani) ===============================

    async def save_record(self, key: str, fields: Mapping[str, object], now: int) -> None:
        """Zapis (cast) zaznamu; TTL podle `expires_at` + rezerva."""
        clean = {name: (int(value) if isinstance(value, bool) else value)
                 for name, value in fields.items() if value is not None}
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.hset(key, mapping=clean)
            if "expires_at" in fields:
                pipe.expire(key, max(1, int(fields["expires_at"]) - now) + TTL_SLACK)
            await pipe.execute()

    async def load_registration(self, registration_id: bytes) -> dict | None:
        raw = await self.redis.hgetall(keys.registration(registration_id))
        if not raw:
            return None
        return decode_hash(raw, REGISTRATION_BINARY, REGISTRATION_INTEGERS)

    async def load_pairing(self, pairing_id: bytes) -> dict | None:
        raw = await self.redis.hgetall(keys.pairing(pairing_id))
        if not raw:
            return None
        return decode_hash(raw, PAIRING_BINARY, PAIRING_INTEGERS)

    async def transition(self, key: str, expected_states: Iterable[str],
                         fields: Mapping[str, object]) -> bool:
        """Atomicky prechod stavu zaznamu (plati prvni rozhodnuti)."""
        expected = set(expected_states)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key)
                    state = await pipe.hget(key, "state")
                    if state is None or state.decode() not in expected:
                        await pipe.reset()
                        return False
                    pipe.multi()
                    pipe.hset(key, mapping=dict(fields))
                    await pipe.execute()
                    return True
                except WatchError:
                    continue

    async def delete_pairing(self, pairing_id: bytes, device_id: bytes) -> None:
        """Parovani je u konce (zarizeni vysledek ulozilo): zaznam, mez a ukazatel pryc."""
        await self.redis.delete(keys.pairing(pairing_id))
        await self.unschedule(keys.deadline_pairing(pairing_id))
        await self.clear_pending(device_id, "device_add", pairing_id)

    async def schedule(self, member: str, expires_at: int) -> None:
        await self.redis.zadd(keys.DEADLINES, {member: expires_at})

    async def unschedule(self, member: str) -> None:
        await self.redis.zrem(keys.DEADLINES, member)

    async def due(self, now: int) -> list[str]:
        """Cleny, jejichz mez uplynula (`expires_at <= now`)."""
        return [item.decode() for item in await self.redis.zrangebyscore(keys.DEADLINES, "-inf", now)]

    async def set_pending(self, device_id: bytes, kind: str, operation_id: bytes) -> None:
        await self.redis.set(keys.pending(device_id), f"{kind}:{operation_id.hex()}")

    async def get_pending(self, device_id: bytes) -> tuple[str, bytes] | None:
        value = await self.redis.get(keys.pending(device_id))
        if value is None:
            return None
        kind, hex_id = value.decode().split(":", 1)
        return kind, bytes.fromhex(hex_id)

    async def clear_pending(self, device_id: bytes, kind: str, operation_id: bytes) -> None:
        """Smaz ukazatel rozpracovane operace, jen kdyz stale ukazuje na tuto."""
        current = await self.get_pending(device_id)
        if current == (kind, operation_id):
            await self.redis.delete(keys.pending(device_id))

    # == relace a tokeny datove nohy ========================================

    async def create_session(self, session_id: bytes, fields: Mapping[str, object],
                             tokens: Mapping[str, bytes], expires_at: int, now: int) -> None:
        """Relace a dva jednorazove tokeny (v Redisu jen jejich SHA-256)."""
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.hset(keys.session(session_id), mapping=dict(fields))
            pipe.expire(keys.session(session_id), 86400)
            for side, token in tokens.items():
                pipe.set(keys.leg_token(token),
                         json.dumps({"session_id": session_id.hex(), "side": side,
                                     "expires_at": expires_at}),
                         ex=max(1, expires_at - now) + 60)
            await pipe.execute()

    async def take_leg_token(self, token: bytes) -> dict | None:
        """Spotrebuj token (jednorazovy - GETDEL); vrat jeho zaznam."""
        value = await self.redis.getdel(keys.leg_token(token))
        return json.loads(value) if value is not None else None

    async def get_session(self, session_id: bytes) -> dict | None:
        raw = await self.redis.hgetall(keys.session(session_id))
        if not raw:
            return None
        return decode_hash(raw, binary=("caller_device_id", "target_device_id"))

    async def add_traffic(self, realm: str, user_id: str, day: str, count: int) -> None:
        key = keys.traffic(realm, user_id, day)
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.incrby(key, count)
            pipe.expire(key, 31 * 86400)
            await pipe.execute()

    # == pritomnost ==========================================================

    async def set_presence(self, device_id: bytes, node: str, connection_id: str, now: int) -> None:
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.hset(keys.presence(device_id), mapping={
                "node": node, "connection": connection_id, "expires_at": now + PRESENCE_SECONDS,
            })
            pipe.expire(keys.presence(device_id), PRESENCE_SECONDS)
            await pipe.execute()

    async def is_online(self, device_id: bytes, now: int) -> bool:
        expires_at = await self.redis.hget(keys.presence(device_id), "expires_at")
        return expires_at is not None and int(expires_at) > now

    async def clear_presence(self, device_id: bytes, connection_id: str) -> None:
        current = await self.redis.hget(keys.presence(device_id), "connection")
        if current is not None and current.decode() == connection_id:
            await self.redis.delete(keys.presence(device_id))
