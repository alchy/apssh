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
#: Mez umisteni ridiciho spojeni (ap-messages.md: 90 s, obnovuje ping).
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


async def _check_device_ownership(pipe, user_id: str, realm: str,
                                  new_list: NewList, old: AccountList | None) -> tuple[bool, set[bytes]]:
    """Sleduj `keys.device(d)` pro vsechna nova i stara zarizeni a over, ze zadne nepatri cizimu uctu/realmu."""
    old_ids = old.device_ids() if old else set()
    new_ids = {entry["device_id"] for entry in new_list.devices}
    all_ids = sorted(new_ids | old_ids)
    if all_ids:
        await pipe.watch(*(keys.device(device_id) for device_id in all_ids))
    for device_id in sorted(new_ids):
        existing_user, existing_realm = await pipe.hmget(keys.device(device_id), "user_id", "realm")
        owner = _text(existing_user)
        owner_realm = _text(existing_realm)
        if owner and (owner != user_id or owner_realm != realm):
            return False, set()
    removable_ids: set[bytes] = set()
    for device_id in sorted(old_ids - new_ids):
        owner = _text(await pipe.hget(keys.device(device_id), "user_id"))
        if owner == user_id:
            removable_ids.add(device_id)
    return True, removable_ids


def _write_list(pipe, user_id: str, realm: str, new_list: NewList, old: AccountList | None, *,
                removable_ids: set[bytes] | None = None) -> set[bytes]:
    """Zapis seznamu a prislusnosti zarizeni do transakce; vrat zarizeni, ktera vypadla."""
    old_ids = old.device_ids() if old else set()
    new_ids = {entry["device_id"] for entry in new_list.devices}
    dropped = old_ids - new_ids
    to_unassign = dropped if removable_ids is None else (dropped & removable_ids)
    summary = [{"device_id": entry["device_id"].hex(), "name": entry["name"],
                "device_class": entry["device_class"]} for entry in new_list.devices]
    pipe.hset(keys.account_list(user_id), mapping={
        "signed_device_list": new_list.signed_device_list, "version": new_list.version,
        "list_hash": new_list.list_hash, "devices": json.dumps(summary),
    })
    for device_id in new_ids:
        pipe.hset(keys.device(device_id), mapping={"user_id": user_id, "realm": realm})
    for device_id in to_unassign:
        pipe.hdel(keys.device(device_id), "user_id")
    return dropped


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
INVITE_BINARY = ("handle", "creator_device_id", "box_a")
INVITE_INTEGERS = ("expires_at", "accepted_at", "result_expires_at")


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
                                 held_list_hash: bytes | None = None) -> tuple[str, set[bytes]]:
        """Uloz seznam, ktery jadro prijalo, a prepis prislusnost zarizeni.

        `held_list_hash` = ulozit jen, kdyz relay stale drzi seznam s timto hashem (atomicky,
        WATCH); jinak `stale_list`. Pokud zarizeni v `new_list` patri cizimu uctu/realmu,
        odmitne s `not_allowed`. Vraci (`ok` | `stale_list` | `not_allowed`, odebrana zarizeni).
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
                        return "stale_list", set()
                    allowed, removable_ids = await _check_device_ownership(pipe, user_id, realm, new_list, old)
                    if not allowed:
                        await pipe.reset()
                        return "not_allowed", set()
                    pipe.multi()
                    removed = _write_list(pipe, user_id, realm, new_list, old, removable_ids=removable_ids)
                    await pipe.execute()
                    return "ok", removed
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
                    removable_ids: set[bytes] = set()
                    if failure is None and list_change is not None:
                        account_raw = await pipe.hgetall(account_key)
                        old = _account_list(account_raw) if account_raw else None
                        if old is None or old.list_hash != list_change[2]:
                            failure = "stale_list"
                        else:
                            allowed, removable_ids = await _check_device_ownership(
                                pipe, expected_user, list_change[0], list_change[1], old,
                            )
                            if not allowed:
                                failure = "not_allowed"
                    if failure is not None:
                        await pipe.reset()
                        return failure, set()
                    pipe.multi()
                    pipe.hset(pairing_key, mapping=dict(fields))
                    removed: set[bytes] = set()
                    if list_change is not None:
                        removed = _write_list(
                            pipe, expected_user, list_change[0], list_change[1], old,
                            removable_ids=removable_ids,
                        )
                    await pipe.execute()
                    return "ok", removed
                except WatchError:
                    continue

    async def create_account(self, registration_id: bytes, user_id: str, realm: str, email: str,
                             user_public_key: bytes, new_list: NewList, *, reset: bool,
                             page_key: str, device_id: bytes, now: int) -> tuple[str, set[bytes]]:
        """Atomicky aktivuj novy (nebo resetovany) ucet, prirad e-mail a uloz prvni seznam zarizeni."""
        reg_key = keys.registration(registration_id)
        email_key = keys.email(realm, email)
        reg_email_key = keys.registration_email(realm, email)
        user_key = keys.user(user_id)
        account_key = keys.account_list(user_id)
        pending_key = keys.pending(device_id)
        expected_reg_hex = registration_id.hex().encode("utf-8")
        expected_pending = f"registration:{registration_id.hex()}".encode("utf-8")
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(reg_key, email_key, reg_email_key, user_key, account_key, pending_key)
                    reg_raw = await pipe.hgetall(reg_key)
                    if not reg_raw:
                        await pipe.reset()
                        return "expired", set()
                    reg = decode_hash(reg_raw, REGISTRATION_BINARY, REGISTRATION_INTEGERS)
                    if reg.get("state") != "waiting_account_init" or reg["expires_at"] <= now:
                        await pipe.reset()
                        return "expired", set()
                    user_raw = await pipe.hgetall(user_key)
                    if not user_raw:
                        await pipe.reset()
                        return "expired", set()
                    email_owner = _text(await pipe.get(email_key))
                    if not reset:
                        if email_owner and email_owner != user_id:
                            await pipe.watch(keys.user(email_owner))
                            other_state = _text(await pipe.hget(keys.user(email_owner), "state"))
                            if other_state == "active":
                                await pipe.reset()
                                return "email_taken", set()
                    elif email_owner and email_owner != user_id:
                        await pipe.reset()
                        return "not_allowed", set()

                    old_raw = await pipe.hgetall(account_key)
                    old = _account_list(old_raw) if old_raw else None
                    allowed, removable_ids = await _check_device_ownership(pipe, user_id, realm, new_list, old)
                    if not allowed:
                        await pipe.reset()
                        return "not_allowed", set()

                    cur_reg_email = await pipe.get(reg_email_key)
                    cur_pending = await pipe.get(pending_key)
                    pipe.multi()
                    pipe.hset(user_key, mapping={"state": "active", "user_public_key": user_public_key})
                    pipe.set(email_key, user_id)
                    revoked = _write_list(pipe, user_id, realm, new_list, old, removable_ids=removable_ids)
                    pipe.delete(reg_key)
                    if page_key:
                        pipe.delete(page_key)
                    if cur_reg_email == expected_reg_hex:
                        pipe.delete(reg_email_key)
                    pipe.zrem(keys.DEADLINES, keys.deadline_registration(registration_id))
                    if cur_pending == expected_pending:
                        pipe.delete(pending_key)
                    await pipe.execute()
                    return "ok", (old.device_ids() if (reset and old is not None) else revoked)
                except WatchError:
                    continue

    async def delete_account_registry(self, user_id: str) -> set[bytes]:
        """Reset uctu: smaz seznam a odpoj jeho zarizeni; vrat jejich id."""
        account_key = keys.account_list(user_id)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(account_key)
                    raw = await pipe.hgetall(account_key)
                    old = _account_list(raw) if raw else None
                    old_ids = old.device_ids() if old else set()
                    if old_ids:
                        await pipe.watch(*(keys.device(device_id) for device_id in sorted(old_ids)))
                    removable = [
                        device_id for device_id in sorted(old_ids)
                        if _text(await pipe.hget(keys.device(device_id), "user_id")) == user_id
                    ]
                    pipe.multi()
                    pipe.delete(account_key)
                    for device_id in removable:
                        pipe.hdel(keys.device(device_id), "user_id")
                    await pipe.execute()
                    return old_ids
                except WatchError:
                    continue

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
                         fields: Mapping[str, object], *, now: int | None = None) -> bool:
        """Atomicky prechod stavu zaznamu (plati prvni rozhodnuti)."""
        expected = set(expected_states)
        clean = {name: (int(value) if isinstance(value, bool) else value)
                 for name, value in fields.items() if value is not None}
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key)
                    state = await pipe.hget(key, "state")
                    if state is None or state.decode() not in expected:
                        await pipe.reset()
                        return False
                    pipe.multi()
                    pipe.hset(key, mapping=clean)
                    if "expires_at" in fields and now is not None:
                        pipe.expire(key, max(1, int(fields["expires_at"]) - now) + TTL_SLACK)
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
        """Smaz ukazatel rozpracovane operace atomicky, jen kdyz stale ukazuje na tuto."""
        key = keys.pending(device_id)
        expected = f"{kind}:{operation_id.hex()}".encode("utf-8")
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key)
                    if await pipe.get(key) != expected:
                        await pipe.reset()
                        return
                    pipe.multi()
                    pipe.delete(key)
                    await pipe.execute()
                    return
                except WatchError:
                    continue

    # == relace a tokeny datove nohy ========================================

    async def create_session(self, session_id: bytes, fields: Mapping[str, object],
                             tokens: Mapping[str, bytes], expires_at: int, now: int) -> None:
        """Relace a dva jednorazove tokeny (v Redisu jen jejich SHA-256)."""
        stored = dict(fields)
        for side, token in tokens.items():
            stored[f"{side}_token_key"] = keys.leg_token(token)
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.hset(keys.session(session_id), mapping=stored)
            pipe.expire(keys.session(session_id), 86400)
            for side, token in tokens.items():
                pipe.set(keys.leg_token(token),
                         json.dumps({"session_id": session_id.hex(), "side": side,
                                     "expires_at": expires_at}),
                         ex=max(1, expires_at - now) + 60)
            await pipe.execute()

    async def invalidate_session(self, session_id: bytes) -> None:
        """Zneplatni relaci a pripadne dosud nespotrebovane jednorazove tokeny nohou (L-08 / M-10)."""
        session_key = keys.session(session_id)
        caller_tok, target_tok = await self.redis.hmget(session_key, "caller_token_key", "target_token_key")
        async with self.redis.pipeline(transaction=True) as pipe:
            if await self.redis.exists(session_key):
                pipe.hset(session_key, "terminated", "1")
            for raw_tok in (caller_tok, target_tok):
                if raw_tok:
                    pipe.delete(raw_tok.decode("utf-8"))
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
        key = keys.presence(device_id)
        expected = connection_id.encode("utf-8")
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key)
                    if await pipe.hget(key, "connection") != expected:
                        await pipe.reset()
                        return
                    pipe.multi()
                    pipe.delete(key)
                    await pipe.execute()
                    return
                except WatchError:
                    continue

    async def delete_presence_many(self, device_ids: Iterable[bytes]) -> None:
        """Okamzite smaz pritomnost odvolanych zarizeni bez cekani na uzavreni WebSocketu (L-08)."""
        targets = [keys.presence(device_id) for device_id in device_ids]
        if targets:
            await self.redis.delete(*targets)

    # == pozvanky kontaktu (`invite_*`) =====================================

    async def load_invite(self, handle: bytes) -> dict | None:
        raw = await self.redis.hgetall(keys.invite(handle))
        if not raw:
            return None
        return decode_hash(raw, INVITE_BINARY, INVITE_INTEGERS)

    async def create_invite(self, realm: str, creator_user_id: str, creator_device_id: bytes,
                            handle: bytes, box_a: bytes, expires_at: int,
                            now: int) -> tuple[bool, dict | None]:
        """Zaloz novou zivou pozvanku; kolize uchytu vrati (False, None).

        V ramci stejne transakce zrusi pripadnou predchozi zivou pozvanku uctu
        (nejvys 1 ziva pozvanka na ucet) a vrati jeji zaznam pro oznameni.
        """
        invite_key = keys.invite(handle)
        live_key = keys.invite_live(realm, creator_user_id)
        ttl = max(1, expires_at - now) + TTL_SLACK
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(invite_key, live_key)
                    if await pipe.exists(invite_key):
                        await pipe.reset()
                        return False, None
                    old_hex = await pipe.get(live_key)
                    old_record: dict | None = None
                    if old_hex is not None:
                        old_handle = bytes.fromhex(old_hex.decode())
                        old_key = keys.invite(old_handle)
                        await pipe.watch(old_key)
                        old_raw = await pipe.hgetall(old_key)
                        if old_raw:
                            decoded = decode_hash(old_raw, INVITE_BINARY, INVITE_INTEGERS)
                            if decoded.get("state") == "live":
                                old_record = decoded
                    pipe.multi()
                    if old_record is not None:
                        pipe.delete(keys.invite(old_record["handle"]))
                        pipe.zrem(keys.DEADLINES, keys.deadline_invite(old_record["handle"]))
                    pipe.hset(invite_key, mapping={
                        "handle": handle,
                        "realm": realm,
                        "creator_user_id": creator_user_id,
                        "creator_device_id": creator_device_id,
                        "box_a": box_a,
                        "expires_at": expires_at,
                        "state": "live",
                        "acceptor_user_id": "",
                        "accepted_at": 0,
                        "result_expires_at": 0,
                    })
                    pipe.expire(invite_key, ttl)
                    pipe.set(live_key, handle.hex(), ex=ttl)
                    pipe.zadd(keys.DEADLINES, {keys.deadline_invite(handle): expires_at})
                    await pipe.execute()
                    return True, old_record
                except WatchError:
                    continue

    async def cancel_invite(self, realm: str, creator_user_id: str, handle: bytes) -> bool:
        """Zrus zivou pozvanku (jen tvurce); hned smaze `box_a` i uchyt."""
        invite_key = keys.invite(handle)
        live_key = keys.invite_live(realm, creator_user_id)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(invite_key, live_key)
                    raw = await pipe.hgetall(invite_key)
                    if not raw:
                        await pipe.reset()
                        return False
                    record = decode_hash(raw, INVITE_BINARY, INVITE_INTEGERS)
                    if (record["realm"] != realm or record["creator_user_id"] != creator_user_id
                            or record["state"] != "live"):
                        await pipe.reset()
                        return False
                    live_hex = await pipe.get(live_key)
                    pipe.multi()
                    pipe.delete(invite_key)
                    pipe.zrem(keys.DEADLINES, keys.deadline_invite(handle))
                    if live_hex is not None and live_hex.decode() == handle.hex():
                        pipe.delete(live_key)
                    await pipe.execute()
                    return True
                except WatchError:
                    continue

    async def accept_invite(self, realm: str, handle: bytes, acceptor_user_id: str,
                            now: int, approval_seconds: int, max_edges: int, *,
                            is_creator_online=None) -> tuple[str, dict | None]:
        """Atomicky spotrebuj zivou pozvanku (stav `live` -> `pending`), `box_b` se neuklada.

        Kdyz je tvurce offline, vrati `peer_offline` a uchyt NESpotrebuje.
        """
        invite_key = keys.invite(handle)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(invite_key)
                    raw = await pipe.hgetall(invite_key)
                    if not raw:
                        await pipe.reset()
                        return "invite_invalid", None
                    record = decode_hash(raw, INVITE_BINARY, INVITE_INTEGERS)
                    if (record["realm"] != realm or record["state"] != "live"
                            or record["expires_at"] <= now):
                        await pipe.reset()
                        return "invite_invalid", None
                    creator_user_id = record["creator_user_id"]
                    creator_device_id = record["creator_device_id"]
                    if creator_user_id == acceptor_user_id:
                        await pipe.reset()
                        return "own_account", None
                    live_key = keys.invite_live(realm, creator_user_id)
                    creator_edges = keys.contact_edges(realm, creator_user_id)
                    acceptor_edges = keys.contact_edges(realm, acceptor_user_id)
                    presence_key = keys.presence(creator_device_id)
                    await pipe.watch(live_key, creator_edges, acceptor_edges, presence_key)

                    pres_expires = await pipe.hget(presence_key, "expires_at")
                    redis_online = pres_expires is not None and int(pres_expires) > now
                    hub_online = (True if is_creator_online is None
                                  else bool(is_creator_online(creator_device_id, creator_user_id)))
                    if not (redis_online and hub_online):
                        await pipe.reset()
                        return "peer_offline", None

                    already_connected = await pipe.sismember(acceptor_edges, creator_user_id)
                    if not already_connected:
                        acceptor_count = await pipe.scard(acceptor_edges)
                        creator_count = await pipe.scard(creator_edges)
                        if acceptor_count >= max_edges or creator_count >= max_edges:
                            await pipe.reset()
                            return "contact_limit", None

                    live_hex = await pipe.get(live_key)
                    approval_deadline = now + approval_seconds
                    pipe.multi()
                    pipe.hdel(invite_key, "box_a")
                    pipe.hset(invite_key, mapping={
                        "state": "pending",
                        "acceptor_user_id": acceptor_user_id,
                        "accepted_at": now,
                        "expires_at": approval_deadline,
                    })
                    pipe.expire(invite_key, max(1, approval_deadline - now) + TTL_SLACK)
                    if live_hex is not None and live_hex.decode() == handle.hex():
                        pipe.delete(live_key)
                    pipe.zadd(keys.DEADLINES, {keys.deadline_invite(handle): approval_deadline + 1})
                    await pipe.execute()
                    updated = dict(record)
                    updated.pop("box_a", None)
                    updated.update({
                        "state": "pending",
                        "acceptor_user_id": acceptor_user_id,
                        "accepted_at": now,
                        "expires_at": approval_deadline,
                    })
                    return "ok", updated
                except WatchError:
                    continue

    async def resolve_invite(self, realm: str, creator_user_id: str, handle: bytes, *,
                             approve: bool, now: int, approval_seconds: int,
                             result_ttl_seconds: int, max_edges: int) -> tuple[str, dict | None]:
        """Rozhodni cekajici pozvanku (`invite_done` / `invite_reject`).

        Schvaleni je platne jen kdyz `now <= accepted_at + approval_seconds` (300 s);
        po lhute prejde na `expired` bez vytvoreni hrany.
        """
        invite_key = keys.invite(handle)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(invite_key)
                    raw = await pipe.hgetall(invite_key)
                    if not raw:
                        await pipe.reset()
                        return "invite_invalid", None
                    record = decode_hash(raw, INVITE_BINARY, INVITE_INTEGERS)
                    if record["realm"] != realm or record["creator_user_id"] != creator_user_id:
                        await pipe.reset()
                        return "invite_invalid", None
                    if record["state"] == "expired":
                        await pipe.reset()
                        return "invite_expired", record
                    if record["state"] != "pending":
                        await pipe.reset()
                        return "invite_invalid", None

                    acceptor_user_id = record["acceptor_user_id"]
                    result_expires_at = now + result_ttl_seconds
                    if now > record["accepted_at"] + approval_seconds:
                        pipe.multi()
                        pipe.hdel(invite_key, "box_a")
                        pipe.hset(invite_key, mapping={
                            "state": "expired",
                            "result_expires_at": result_expires_at,
                        })
                        pipe.expire(invite_key, result_ttl_seconds + TTL_SLACK)
                        pipe.zrem(keys.DEADLINES, keys.deadline_invite(handle))
                        pipe.zadd(keys.DEADLINES, {keys.deadline_invite_result(handle): result_expires_at})
                        await pipe.execute()
                        updated = dict(record)
                        updated.update({"state": "expired", "result_expires_at": result_expires_at})
                        return "invite_expired", updated

                    creator_edges = keys.contact_edges(realm, creator_user_id)
                    acceptor_edges = keys.contact_edges(realm, acceptor_user_id)
                    if approve:
                        await pipe.watch(creator_edges, acceptor_edges)
                        already_connected = await pipe.sismember(creator_edges, acceptor_user_id)
                        if not already_connected:
                            creator_count = await pipe.scard(creator_edges)
                            acceptor_count = await pipe.scard(acceptor_edges)
                            if creator_count >= max_edges or acceptor_count >= max_edges:
                                await pipe.reset()
                                return "contact_limit", None

                    new_state = "done" if approve else "rejected"
                    pipe.multi()
                    if approve:
                        pipe.sadd(creator_edges, acceptor_user_id)
                        pipe.sadd(acceptor_edges, creator_user_id)
                        pipe.srem(keys.contact_cutoff(realm, creator_user_id), acceptor_user_id)
                        pipe.srem(keys.contact_cutoff(realm, acceptor_user_id), creator_user_id)
                    pipe.hdel(invite_key, "box_a")
                    pipe.hset(invite_key, mapping={
                        "state": new_state,
                        "result_expires_at": result_expires_at,
                    })
                    pipe.expire(invite_key, result_ttl_seconds + TTL_SLACK)
                    pipe.zrem(keys.DEADLINES, keys.deadline_invite(handle))
                    pipe.zadd(keys.DEADLINES, {keys.deadline_invite_result(handle): result_expires_at})
                    await pipe.execute()
                    updated = dict(record)
                    updated.update({"state": new_state, "result_expires_at": result_expires_at})
                    return new_state, updated
                except WatchError:
                    continue

    async def expire_invite(self, handle: bytes, now: int, result_ttl_seconds: int) -> dict | None:
        """Vyprseni pozvanky (sweeper nebo opozdene `invite_status`)."""
        invite_key = keys.invite(handle)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(invite_key)
                    raw = await pipe.hgetall(invite_key)
                    if not raw:
                        await pipe.reset()
                        await self.unschedule(keys.deadline_invite(handle))
                        return None
                    record = decode_hash(raw, INVITE_BINARY, INVITE_INTEGERS)
                    state = record["state"]
                    if state == "live":
                        if record["expires_at"] > now:
                            await pipe.reset()
                            return None
                        live_key = keys.invite_live(record["realm"], record["creator_user_id"])
                        await pipe.watch(live_key)
                        live_hex = await pipe.get(live_key)
                        pipe.multi()
                        pipe.delete(invite_key)
                        pipe.zrem(keys.DEADLINES, keys.deadline_invite(handle))
                        if live_hex is not None and live_hex.decode() == handle.hex():
                            pipe.delete(live_key)
                        await pipe.execute()
                        return record
                    if state == "pending":
                        if record["expires_at"] >= now:
                            await pipe.reset()
                            return None
                        result_expires_at = now + result_ttl_seconds
                        pipe.multi()
                        pipe.hdel(invite_key, "box_a")
                        pipe.hset(invite_key, mapping={
                            "state": "expired",
                            "result_expires_at": result_expires_at,
                        })
                        pipe.expire(invite_key, result_ttl_seconds + TTL_SLACK)
                        pipe.zrem(keys.DEADLINES, keys.deadline_invite(handle))
                        pipe.zadd(keys.DEADLINES, {keys.deadline_invite_result(handle): result_expires_at})
                        await pipe.execute()
                        updated = dict(record)
                        updated.update({"state": "expired", "result_expires_at": result_expires_at})
                        return updated
                    await pipe.reset()
                    await self.unschedule(keys.deadline_invite(handle))
                    return None
                except WatchError:
                    continue

    async def delete_invite_result(self, handle: bytes, now: int) -> None:
        """Smaz drzeny vysledek pozvanky po 15 minutach (bez boxu)."""
        invite_key = keys.invite(handle)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(invite_key)
                    raw = await pipe.hgetall(invite_key)
                    if not raw:
                        await pipe.reset()
                        await self.unschedule(keys.deadline_invite_result(handle))
                        return
                    record = decode_hash(raw, INVITE_BINARY, INVITE_INTEGERS)
                    if (record["state"] in ("done", "rejected", "expired")
                            and record["result_expires_at"] <= now):
                        pipe.multi()
                        pipe.delete(invite_key)
                        pipe.zrem(keys.DEADLINES, keys.deadline_invite_result(handle))
                        await pipe.execute()
                        return
                    await pipe.reset()
                    return
                except WatchError:
                    continue

    # == hrany kontaktu (`contact_edges`) ===================================

    async def has_contact_edge(self, realm: str, user_a: str, user_b: str) -> bool:
        """Over aktivni obousmernou (symetrickou) 1:1 hranu kontaktu mezi `user_a` a `user_b` (M-10)."""
        if not user_a or not user_b or user_a == user_b:
            return False
        async with self.redis.pipeline(transaction=False) as pipe:
            pipe.sismember(keys.contact_edges(realm, user_a), user_b)
            pipe.sismember(keys.contact_edges(realm, user_b), user_a)
            ab, ba = await pipe.execute()
        return bool(ab and ba)

    async def is_contact_cutoff(self, realm: str, user_a: str, user_b: str) -> bool:
        """Zda byla mezi `user_a` a `user_b` zrusena hrana `contact_remove` bez nove oboustranne pozvanky."""
        if not user_a or not user_b or user_a == user_b:
            return False
        async with self.redis.pipeline(transaction=False) as pipe:
            pipe.sismember(keys.contact_cutoff(realm, user_a), user_b)
            pipe.sismember(keys.contact_cutoff(realm, user_b), user_a)
            ab, ba = await pipe.execute()
        return bool(ab or ba)

    async def add_contact_edge(self, realm: str, user_a: str, user_b: str,
                               max_edges: int) -> str | None:
        """Pridej symetrickou hranu kontaktu se stropem `max_edges` na obou uctech."""
        key_a = keys.contact_edges(realm, user_a)
        key_b = keys.contact_edges(realm, user_b)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key_a, key_b)
                    already_ab = await pipe.sismember(key_a, user_b)
                    already_ba = await pipe.sismember(key_b, user_a)
                    if not (already_ab and already_ba):
                        if ((not already_ab and await pipe.scard(key_a) >= max_edges)
                                or (not already_ba and await pipe.scard(key_b) >= max_edges)):
                            await pipe.reset()
                            return "contact_limit"
                    pipe.multi()
                    pipe.sadd(key_a, user_b)
                    pipe.sadd(key_b, user_a)
                    pipe.srem(keys.contact_cutoff(realm, user_a), user_b)
                    pipe.srem(keys.contact_cutoff(realm, user_b), user_a)
                    await pipe.execute()
                    return None
                except WatchError:
                    continue

    async def purge_group_edges_between(self, realm: str, user_a: str, user_b: str) -> None:
        """Okamzite vyrad `user_b` ze skupin spravovanych `user_a` a `user_a` ze skupin spravovanych `user_b` (M-10)."""
        if not user_a or not user_b or user_a == user_b:
            return
        groups_a = {item.decode("utf-8") for item in await self.redis.smembers(keys.user_groups(realm, user_a))}
        groups_b = {item.decode("utf-8") for item in await self.redis.smembers(keys.user_groups(realm, user_b))}
        for group_token in sorted(groups_a | groups_b):
            group_key = keys.group_edges_token(realm, group_token)
            async with self.redis.pipeline(transaction=True) as pipe:
                while True:
                    try:
                        await pipe.watch(group_key)
                        raw = await pipe.hgetall(group_key)
                        if not raw:
                            await pipe.reset()
                            break
                        data = decode_hash(raw, integers=("updated_at",))
                        admin_id = data["admin_user_id"]
                        old_members = set(json.loads(data["members"]))
                        to_purge: str | None = None
                        if admin_id == user_a and user_b in old_members:
                            to_purge = user_b
                        elif admin_id == user_b and user_a in old_members:
                            to_purge = user_a
                        if to_purge is None:
                            await pipe.reset()
                            break
                        remaining = old_members - {to_purge}
                        pipe.multi()
                        if not remaining:
                            pipe.delete(group_key)
                        else:
                            pipe.hset(group_key, mapping={
                                "admin_user_id": admin_id,
                                "members": json.dumps(sorted(remaining)),
                            })
                        pipe.srem(keys.user_groups(realm, to_purge), group_token)
                        await pipe.execute()
                        break
                    except WatchError:
                        continue

    async def remove_contact_edge(self, realm: str, user_a: str, user_b: str) -> bool:
        """Smaz spolecnou hranu obema stranam, zaznamenej cut-off a hned vycisti oboustranne `group_edges` (M-10)."""
        if not user_a or not user_b or user_a == user_b:
            return False
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.srem(keys.contact_edges(realm, user_a), user_b)
            pipe.srem(keys.contact_edges(realm, user_b), user_a)
            pipe.sadd(keys.contact_cutoff(realm, user_a), user_b)
            pipe.sadd(keys.contact_cutoff(realm, user_b), user_a)
            removed_a, removed_b, _, _ = await pipe.execute()
        await self.purge_group_edges_between(realm, user_a, user_b)
        return bool(removed_a or removed_b)

    async def contact_edges_of(self, realm: str, user_id: str) -> set[str]:
        return {item.decode() for item in await self.redis.smembers(keys.contact_edges(realm, user_id))}

    async def remove_all_contact_edges(self, realm: str, user_id: str) -> None:
        """Reset uctu: smaz vsechny hrany kontaktu, cut-off zaznamy i pripadnou zivou pozvanku uctu."""
        peers = await self.contact_edges_of(realm, user_id)
        cutoffs = {item.decode() for item in await self.redis.smembers(keys.contact_cutoff(realm, user_id))}
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.delete(keys.contact_edges(realm, user_id), keys.contact_cutoff(realm, user_id))
            for peer in peers:
                pipe.srem(keys.contact_edges(realm, peer), user_id)
            for peer in cutoffs:
                pipe.srem(keys.contact_cutoff(realm, peer), user_id)
            await pipe.execute()
        live_hex = await self.redis.get(keys.invite_live(realm, user_id))
        if live_hex is not None:
            await self.cancel_invite(realm, user_id, bytes.fromhex(live_hex.decode()))

    # == smerovaci hrany skupin (`group_edges`) =============================

    async def get_group_edges(self, realm: str, group_id: bytes | str) -> dict | None:
        token = keys.normalize_group_id(group_id)
        if token is None:
            return None
        raw = await self.redis.hgetall(keys.group_edges_token(realm, token))
        if not raw:
            return None
        data = decode_hash(raw, integers=("updated_at",))
        return {
            "admin_user_id": data["admin_user_id"],
            "members": set(json.loads(data["members"])),
            "updated_at": data["updated_at"],
        }

    async def sync_group_edges(self, realm: str, group_id: bytes | str, actor_user_id: str,
                               members: set[str], now: int, *,
                               max_members: int = 32, max_groups_per_user: int = 128) -> str | None:
        """Atomicky synchronizuj cleny skupiny (ciste smerovaci brana, max 32 clenu).

        Novou skupinu zaklada `actor_user_id` jako admin. Existujici skupinu smi menit
        jeji admin, nebo bezny clen pouze odebranim sama sebe (odchod ze skupiny).
        Kazdy nove pridavany clen (`member != actor_user_id`) musi mit 1:1 hranu
        v `contact_edges` s `actor_user_id`.
        """
        if len(members) > max_members:
            return "group_member_limit"
        group_token = keys.normalize_group_id(group_id)
        if group_token is None:
            return "invalid"
        group_key = keys.group_edges_token(realm, group_token)
        actor_contacts_key = keys.contact_edges(realm, actor_user_id)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(group_key)
                    raw = await pipe.hgetall(group_key)
                    if raw:
                        data = decode_hash(raw, integers=("updated_at",))
                        admin_user_id = data["admin_user_id"]
                        old_members = set(json.loads(data["members"]))
                        is_admin = bool(admin_user_id) and (actor_user_id == admin_user_id)
                        is_self_leave = (actor_user_id in old_members
                                         and members == old_members - {actor_user_id})
                        if not (is_admin or is_self_leave):
                            await pipe.reset()
                            return "not_allowed"
                    else:
                        admin_user_id = actor_user_id
                        old_members = set()
                        is_self_leave = False
                        if members and actor_user_id not in members:
                            await pipe.reset()
                            return "not_allowed"

                    added = members - old_members
                    removed = old_members - members
                    all_peers = members - {actor_user_id}
                    if not is_self_leave and all_peers:
                        actor_cutoff_key = keys.contact_cutoff(realm, actor_user_id)
                        watch_keys = [actor_contacts_key, actor_cutoff_key]
                        for peer_id in sorted(all_peers):
                            watch_keys.append(keys.contact_edges(realm, peer_id))
                            watch_keys.append(keys.contact_cutoff(realm, peer_id))
                        await pipe.watch(*watch_keys)
                        for peer_id in sorted(all_peers):
                            ab = await pipe.sismember(actor_contacts_key, peer_id)
                            ba = await pipe.sismember(keys.contact_edges(realm, peer_id), actor_user_id)
                            cut_ab = await pipe.sismember(actor_cutoff_key, peer_id)
                            cut_ba = await pipe.sismember(keys.contact_cutoff(realm, peer_id), actor_user_id)
                            if not (ab and ba) or cut_ab or cut_ba:
                                await pipe.reset()
                                return "not_allowed"
                    if added:
                        await pipe.watch(*(keys.user_groups(realm, user_id) for user_id in sorted(added)))
                        for user_id in sorted(added):
                            if await pipe.scard(keys.user_groups(realm, user_id)) >= max_groups_per_user:
                                await pipe.reset()
                                return "group_limit"

                    pipe.multi()
                    if not members:
                        pipe.delete(group_key)
                    else:
                        pipe.hset(group_key, mapping={
                            "admin_user_id": admin_user_id,
                            "members": json.dumps(sorted(members)),
                            "updated_at": now,
                        })
                    for user_id in added:
                        pipe.sadd(keys.user_groups(realm, user_id), group_token)
                    for user_id in removed:
                        pipe.srem(keys.user_groups(realm, user_id), group_token)
                    await pipe.execute()
                    return None
                except WatchError:
                    continue

    async def remove_user_from_all_groups(self, realm: str, user_id: str) -> None:
        """Reset uctu: odeber uzivatele ze vsech `group_edges` v realmu a smaz `user_groups:{realm}:{user_id}`."""
        user_groups_key = keys.user_groups(realm, user_id)
        tokens = [item.decode("utf-8") for item in await self.redis.smembers(user_groups_key)]
        for group_token in tokens:
            group_key = keys.group_edges_token(realm, group_token)
            async with self.redis.pipeline(transaction=True) as pipe:
                while True:
                    try:
                        await pipe.watch(group_key)
                        raw = await pipe.hgetall(group_key)
                        if not raw:
                            await pipe.reset()
                            break
                        data = decode_hash(raw, integers=("updated_at",))
                        old_members = set(json.loads(data["members"]))
                        if user_id not in old_members and data["admin_user_id"] != user_id:
                            await pipe.reset()
                            break
                        remaining = old_members - {user_id}
                        new_admin = "" if data["admin_user_id"] == user_id else data["admin_user_id"]
                        pipe.multi()
                        if not remaining:
                            pipe.delete(group_key)
                        else:
                            pipe.hset(group_key, mapping={
                                "admin_user_id": new_admin,
                                "members": json.dumps(sorted(remaining)),
                            })
                        pipe.srem(user_groups_key, group_token)
                        await pipe.execute()
                        break
                    except WatchError:
                        continue
        await self.redis.delete(user_groups_key)

    async def share_group(self, realm: str, user_a: str, user_b: str) -> bool:
        """Sdili oba ucty aktivni skupinu podlozenou obousmernymi kontakty a bez `contact_remove` cut-offu? (M-10)"""
        if not user_a or not user_b or user_a == user_b:
            return False
        if await self.is_contact_cutoff(realm, user_a, user_b):
            return False
        common = await self.redis.sinter(
            keys.user_groups(realm, user_a),
            keys.user_groups(realm, user_b),
        )
        for raw_token in common:
            group_token = raw_token.decode("utf-8")
            raw = await self.redis.hgetall(keys.group_edges_token(realm, group_token))
            if not raw:
                continue
            data = decode_hash(raw, integers=("updated_at",))
            admin_id = data.get("admin_user_id", "")
            if not isinstance(admin_id, str) or not admin_id:
                continue
            members = set(json.loads(data["members"]))
            if not ({admin_id, user_a, user_b} <= members):
                continue
            if user_a != admin_id and not await self.has_contact_edge(realm, admin_id, user_a):
                continue
            if user_b != admin_id and not await self.has_contact_edge(realm, admin_id, user_b):
                continue
            return True
        return False

    async def accounts_may_connect(self, realm: str, user_a: str, user_b: str) -> bool:
        """Maji ucty `user_a` a `user_b` v realmu aktivni obousmerny kontakt nebo platnou spolecnou skupinu?"""
        if not user_a or not user_b:
            return False
        if user_a == user_b:
            return True
        if await self.is_contact_cutoff(realm, user_a, user_b):
            return False
        if await self.has_contact_edge(realm, user_a, user_b):
            return True
        return await self.share_group(realm, user_a, user_b)

    async def may_see_presence(self, realm: str, viewer_user_id: str, target_user_id: str) -> bool:
        """Smi `viewer_user_id` zjistovat pritomnost/stav `target_user_id` v realmu? (M-10)"""
        return await self.accounts_may_connect(realm, viewer_user_id, target_user_id)

    # == push registrace a coalescing (`push_tokens`) =======================

    async def save_push_token(self, realm: str, device_id: bytes, platform: str,
                              token: str, now: int) -> None:
        await self.redis.hset(keys.push_token(realm, device_id), mapping={
            "platform": platform,
            "token": token,
            "updated_at": now,
        })

    async def get_push_token(self, realm: str, device_id: bytes) -> dict | None:
        raw = await self.redis.hgetall(keys.push_token(realm, device_id))
        if not raw:
            return None
        return decode_hash(raw, integers=("updated_at",))

    async def delete_push_token(self, realm: str, device_id: bytes) -> bool:
        return bool(await self.redis.delete(keys.push_token(realm, device_id)))

    async def delete_push_tokens(self, realm: str, device_ids: Iterable[bytes]) -> None:
        targets = [keys.push_token(realm, device_id) for device_id in device_ids]
        if targets:
            await self.redis.delete(*targets)

    async def acquire_push_cooldown(self, realm: str, device_id: bytes, urgency: str,
                                    now: int, cooldown_seconds: int) -> bool:
        """Atomicky over a nastav coalescing okno pro wake-up ping; False = sloucit (neposilat)."""
        key = keys.push_cooldown(realm, device_id, urgency)
        async with self.redis.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key)
                    until = await pipe.get(key)
                    if until is not None and int(until) > now:
                        await pipe.reset()
                        return False
                    pipe.multi()
                    pipe.set(key, now + cooldown_seconds, ex=cooldown_seconds + 60)
                    await pipe.execute()
                    return True
                except WatchError:
                    continue
