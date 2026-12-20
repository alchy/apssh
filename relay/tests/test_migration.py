"""Testy atomicke migrace v `hello.py`, politiky `max_devices` a schvalovani z telefonu v `apchat`.

@component relay_tests
@purpose Overuje `lookup_account_for_migration` (vcetne zamitnuti ciziho realmu), atomickou vymenu Telefon A -> Telefon B, `max_devices` a schvalovani v `device_add.py`.
@depends relay
"""
from __future__ import annotations

from dataclasses import dataclass, field

import fakeredis

from ap_relay import device_add, hello
from ap_relay.config import Secrets, build_config
from ap_relay.context import Hub, RelayContext
from ap_relay.store import NewList, Store

from conftest import FakeClock, START


class FakeCore:
    """Lehka nahrada jadra pro unit testy `hello` a `device_add` bez celeho WebSocketu."""

    def __init__(self, lists: dict[bytes, list[dict]]) -> None:
        self._lists = lists

    def result(self, status: str = "ok", **fields) -> dict:
        return {"status": status, **{k: v for k, v in fields.items() if v is not None}}

    def describe_device_list(self, signed_device_list: bytes) -> dict:
        return {"devices": self._lists[signed_device_list]}


@dataclass
class DummySession:
    user_id: str
    realm: str
    device_id: bytes
    closed: bool = False
    inbox: list[dict] = field(default_factory=list)
    close_reasons: list[str] = field(default_factory=list)

    def post(self, notification: dict) -> None:
        self.inbox.append(notification)

    def post_close(self, reason: str) -> None:
        self.close_reasons.append(reason)
        self.closed = True


def _make_ctx(lists: dict[bytes, list[dict]], *, apchat_max_devices: int = 1) -> tuple[RelayContext, FakeClock]:
    cfg = build_config({
        "public_host": "relay.example.org",
        "admin.realm": "apssh",
        "realm.apssh.slots_total": 16,
        "realm.apssh.contacts_enabled": False,
        "realm.apchat.slots_total": 16,
        "realm.apchat.contacts_enabled": True,
        "realm.apchat.max_devices": apchat_max_devices,
    }, Secrets())
    clock = FakeClock(START)
    ctx = RelayContext(
        config=cfg,
        core=FakeCore(lists),   # type: ignore[arg-type]
        store=Store(fakeredis.FakeAsyncRedis()),
        events=None,            # type: ignore[arg-type]
        mailer=None,            # type: ignore[arg-type]
        clock=clock,
        secret_box=None,        # type: ignore[arg-type]
        hub=Hub(),
    )
    return ctx, clock


async def _seed_account(ctx: RelayContext, *, realm: str, user_id: str, user_pk: bytes,
                        device_id: bytes, device_class: str, signed_list: bytes, list_hash: bytes) -> None:
    await ctx.store.create_user(user_id, realm, f"{user_id}@example.org", b"sealed", ctx.clock.now())
    await ctx.store.set_user(user_id, state="active", user_public_key=user_pk)
    await ctx.store.store_account_list(
        user_id, realm,
        NewList(signed_list, 1, list_hash, ({"device_id": device_id, "name": "Telefon A", "device_class": device_class},)),
    )


async def test_lookup_account_for_migration_and_foreign_realm_rejected():
    """Migrace Telefon A -> Telefon B: `lookup_account_for_migration` vrati klic a hash jen pro vlastni realm."""
    phone_a = b"\x11" * 32
    phone_b = b"\x22" * 32
    user_pk = b"\xaa" * 32
    list_v1, hash_v1 = b"signed-list-v1", b"\x01" * 32
    list_v2, hash_v2 = b"signed-list-v2", b"\x02" * 32
    lists = {
        list_v1: [{"device_id": phone_a, "name": "Telefon A", "device_class": "phone"}],
        list_v2: [{"device_id": phone_b, "name": "Telefon B", "device_class": "phone"}],
    }
    ctx, _clock = _make_ctx(lists, apchat_max_devices=1)
    await _seed_account(
        ctx, realm="apchat", user_id="u_alice", user_pk=user_pk,
        device_id=phone_a, device_class="phone", signed_list=list_v1, list_hash=hash_v1,
    )
    sess_a = DummySession(user_id="u_alice", realm="apchat", device_id=phone_a)
    ctx.hub.put(phone_a, sess_a)
    await ctx.store.set_presence(phone_a, "1", "conn-a", ctx.clock.now())

    # 1. Cizi realm (`apssh`) musi byt zamitnut jak v helperu, tak v `lookup_device` a `store_device_list`
    assert await hello.lookup_account_for_migration(ctx, "apssh", "u_alice") is None
    assert await hello.lookup_account_for_migration(ctx, "neznamy", "u_alice") is None
    sess_b_wrong = DummySession(user_id="", realm="apssh", device_id=phone_b)
    foreign_lookup = await hello.lookup_device(ctx, sess_b_wrong, {"realm": "apssh", "user_id": "u_alice"})
    assert foreign_lookup["status"] == "ok" and "account" not in foreign_lookup
    assert await hello.store_device_list(ctx, sess_b_wrong, {
        "realm": "apssh", "user_id": "u_alice",
        "signed_device_list": list_v2, "version": 2, "list_hash": hash_v2, "held_list_hash": hash_v1,
    }) == {"status": "not_allowed"}
    assert not sess_a.close_reasons

    # 2. Vlastni realm (`apchat`): Telefon B neni v `get_device`, `lookup_device` najde ucet pres `hint_user_id`
    sess_b = DummySession(user_id="", realm="apchat", device_id=phone_b)
    lookup = await hello.lookup_device(ctx, sess_b, {"realm": "apchat", "hint_user_id": "u_alice"})
    assert lookup["status"] == "ok"
    assert lookup["realm_policy"] == {
        "allow_phone_user_key": True,
        "max_devices": 1,
        "cross_account_applications": ["chat"],
    }
    assert "device_list_hash" not in lookup["account"]
    assert lookup["account"] == {
        "user_id": "u_alice",
        "user_public_key": user_pk,
        "signed_device_list": list_v1,
    }

    # 3. Spatny held_list_hash -> `stale_list`, Telefon A zustava aktivni
    assert await hello.store_device_list(ctx, sess_b, {
        "realm": "apchat", "user_id": "u_alice",
        "signed_device_list": list_v2, "version": 2, "list_hash": hash_v2, "held_list_hash": b"\xff" * 32,
    }) == {"status": "stale_list"}
    assert not sess_a.close_reasons

    # 4. Atomicke ulozeni v2 se spravnym held_list_hash odvola Telefon A a aktivuje Telefon B
    assert await hello.store_device_list(ctx, sess_b, {
        "realm": "apchat", "user_id": "u_alice",
        "signed_device_list": list_v2, "version": 2, "list_hash": hash_v2, "held_list_hash": hash_v1,
    }) == {"status": "ok"}
    assert sess_a.close_reasons == ["revoked"]
    assert "user_id" not in await ctx.store.get_device(phone_a)
    rec_b = await ctx.store.get_device(phone_b)
    assert rec_b["user_id"] == "u_alice" and rec_b["realm"] == "apchat"
    held = await ctx.store.get_account_list("u_alice")
    assert held is not None and held.version == 2 and held.device_ids() == {phone_b}


async def test_max_devices_enforced_in_hello_and_device_add():
    """V realmu s `max_devices=1` neprojde seznam se 2 zarizenimi ani v `store_device_list`, ani v `approve_device_add`."""
    phone_a, phone_b = b"\x11" * 32, b"\x22" * 32
    list_v1, hash_v1 = b"list-1", b"\x01" * 32
    list_two, hash_two = b"list-two", b"\x02" * 32
    lists = {
        list_v1: [{"device_id": phone_a, "name": "Telefon A", "device_class": "phone"}],
        list_two: [
            {"device_id": phone_a, "name": "Telefon A", "device_class": "phone"},
            {"device_id": phone_b, "name": "Telefon B", "device_class": "phone"},
        ],
    }
    ctx, _clock = _make_ctx(lists, apchat_max_devices=1)
    await _seed_account(
        ctx, realm="apchat", user_id="u_alice", user_pk=b"\xaa" * 32,
        device_id=phone_a, device_class="phone", signed_list=list_v1, list_hash=hash_v1,
    )
    sess_a = DummySession(user_id="u_alice", realm="apchat", device_id=phone_a)

    # `store_device_list` odmitne 2 zarizeni pri `max_devices=1`
    assert await hello.store_device_list(ctx, sess_a, {
        "realm": "apchat", "user_id": "u_alice",
        "signed_device_list": list_two, "version": 2, "list_hash": hash_two, "held_list_hash": hash_v1,
    }) == {"status": "not_allowed"}
    assert (await ctx.store.get_account_list("u_alice")).version == 1

    # `approve_device_add` odmitne 2 zarizeni pri `max_devices=1`
    pairing_id = b"\x55" * 16
    await ctx.store.save_record(f"pairing:{pairing_id.hex()}", {
        "pairing_id": pairing_id, "state": "waiting_approval", "realm": "apchat",
        "email": "u_alice@example.org", "user_id": "u_alice", "device_id": phone_b,
        "device_name": "Telefon B", "device_class": "phone",
        "client_address": "203.0.113.7", "requested_at": ctx.clock.now(),
        "expires_at": ctx.clock.now() + 300,
    }, ctx.clock.now())
    res = await device_add.approve_device_add(ctx, sess_a, {
        "pairing_id": pairing_id, "user_id": "u_alice", "realm": "apchat",
        "new_device_id": phone_b, "signed_device_list": list_two,
        "version": 2, "list_hash": hash_two, "held_list_hash": hash_v1,
    })
    assert res["status"] == "not_allowed"
    assert (await ctx.store.get_account_list("u_alice")).version == 1


async def test_phone_approver_allowed_in_apchat_and_blocked_in_apssh():
    """V `apchat` (`contacts_enabled=True`) muze schvalovat i telefon; v `apssh` jen `computer`."""
    phone_chat = b"\x31" * 32
    phone_ssh = b"\x32" * 32
    ctx, _clock = _make_ctx({}, apchat_max_devices=4)
    await _seed_account(
        ctx, realm="apchat", user_id="u_chat", user_pk=b"\xaa" * 32,
        device_id=phone_chat, device_class="phone", signed_list=b"c1", list_hash=b"\x11" * 32,
    )
    await _seed_account(
        ctx, realm="apssh", user_id="u_ssh", user_pk=b"\xbb" * 32,
        device_id=phone_ssh, device_class="phone", signed_list=b"s1", list_hash=b"\x22" * 32,
    )
    sess_chat = DummySession(user_id="u_chat", realm="apchat", device_id=phone_chat)
    sess_ssh = DummySession(user_id="u_ssh", realm="apssh", device_id=phone_ssh)
    ctx.hub.put(phone_chat, sess_chat)
    ctx.hub.put(phone_ssh, sess_ssh)
    await ctx.store.set_presence(phone_chat, "1", "conn-c", ctx.clock.now())
    await ctx.store.set_presence(phone_ssh, "1", "conn-s", ctx.clock.now())

    assert await device_add._online_approvers(ctx, "apchat", "u_chat") == [sess_chat]
    assert await device_add._online_approvers(ctx, "apssh", "u_ssh") == []
