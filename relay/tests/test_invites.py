"""Testy pozvanek kontaktu (`invite_*`) a hran kontaktu (`contact_edges`, `contact_remove`).

@component relay_tests
@purpose Bezpecnostni testy z contacts.md kap. 14: soubezny accept, offline A, lhuta 299/301 s, ruseni druheho QR, cizi realm, strop 512 hran, apssh not_allowed.
@depends relay
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import fakeredis

from ap_relay import connect, expiry, invites, keys
from ap_relay.config import Secrets, build_config
from ap_relay.context import Hub, RelayContext
from ap_relay.store import Store

from conftest import FakeClock, START


@dataclass
class DummySession:
    """Lehke falesne ridici spojeni pro testy doruceni `invite_request` / `invite_cancelled` / `invite_result`."""

    user_id: str
    realm: str
    device_id: bytes
    closed: bool = False
    inbox: list[dict] = field(default_factory=list)

    def post(self, notification: dict) -> None:
        self.inbox.append(notification)


def _make_ctx(*, max_edges: int = 512, extra_realms: dict | None = None) -> tuple[RelayContext, FakeClock]:
    raw = {
        "public_host": "relay.example.org",
        "admin.realm": "apssh",
        "realm.apssh.slots_total": 16,
        "realm.apssh.contacts_enabled": False,
        "realm.apchat.slots_total": 16,
        "realm.apchat.contacts_enabled": True,
        "contacts.max_edges": max_edges,
    }
    if extra_realms:
        raw.update(extra_realms)
    cfg = build_config(raw, Secrets())
    redis = fakeredis.FakeAsyncRedis()
    clock = FakeClock(START)
    ctx = RelayContext(
        config=cfg,
        core=None,          # type: ignore[arg-type]
        store=Store(redis),
        events=None,        # type: ignore[arg-type]
        mailer=None,        # type: ignore[arg-type]
        clock=clock,
        secret_box=None,    # type: ignore[arg-type]
        hub=Hub(),
    )
    return ctx, clock


async def _online(ctx: RelayContext, user_id: str, device_id: bytes, realm: str = "apchat") -> DummySession:
    session = DummySession(user_id=user_id, realm=realm, device_id=device_id)
    ctx.hub.put(device_id, session)
    await ctx.store.set_presence(device_id, "1", f"conn-{device_id.hex()[:8]}", ctx.clock.now())
    return session


async def test_concurrent_invite_accept_only_one_succeeds():
    """Dva soubezne `invite_accept` nad stejnym uchytem: projde prave jeden, druhy dostane `invite_invalid`."""
    ctx, _clock = _make_ctx()
    dev_a, dev_b, dev_c = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
    sess_a = await _online(ctx, "u_alice", dev_a)
    handle = b"\xaa" * 8

    created = await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=handle, box_a=b"enc-a",
    )
    assert created["status"] == "ok" and created["expires_in"] == 300

    res_b, res_c = await asyncio.gather(
        invites.invite_accept(ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"enc-b"),
        invites.invite_accept(ctx, realm="apchat", user_id="u_carol", device_id=dev_c, handle=handle, box_b=b"enc-c"),
    )
    statuses = sorted([res_b["status"], res_c["status"]])
    assert statuses == ["invite_invalid", "ok"]
    assert len(sess_a.inbox) == 1
    assert sess_a.inbox[0]["type"] == "invite_request"
    assert sess_a.inbox[0]["box"] in (b"enc-b", b"enc-c")
    # box_b se v Redisu nikdy neuklada a box_a uz je smazany
    raw = await ctx.redis.hgetall(keys.invite(handle))
    assert b"box_b" not in raw and b"box_a" not in raw
    assert all(val not in (b"enc-b", b"enc-c") for val in raw.values())


async def test_invite_accept_offline_creator_keeps_handle_live():
    """`invite_accept` pri offline A vrati `peer_offline` a uchyt NESpotrebuje."""
    ctx, _clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    handle = b"\x11" * 8

    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=handle, box_a=b"box-a",
    ))["status"] == "ok"

    # A je offline -> peer_offline, pozvanka dal zije
    res = await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"box-b",
    )
    assert res == {"status": "peer_offline"}
    fetched = await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=handle)
    assert fetched["status"] == "ok" and fetched["box"] == b"box-a"

    # A se pripoji -> accept projde
    sess_a = await _online(ctx, "u_alice", dev_a)
    res2 = await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"box-b",
    )
    assert res2["status"] == "ok"
    assert sess_a.inbox[-1]["box"] == b"box-b"


async def test_approval_at_299s_succeeds_and_301s_fails_without_edge():
    """Schvaleni ve 299 s vytvori symetrickou hranu; schvaleni ve 301 s hranu nevytvori."""
    ctx, clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    await _online(ctx, "u_alice", dev_a)
    sess_b = await _online(ctx, "u_bob", dev_b)

    # Pripad 1: 299 s -> uspech, symetricka hrana, vysledek drzen 15 min
    h1 = b"\x21" * 8
    await invites.invite_create(ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h1, box_a=b"a1")
    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=h1, box_b=b"b1",
    ))["status"] == "ok"
    clock.advance(299)
    assert (await invites.invite_done(ctx, realm="apchat", user_id="u_alice", handle=h1))["status"] == "ok"
    assert await ctx.store.has_contact_edge("apchat", "u_alice", "u_bob")
    assert await ctx.store.has_contact_edge("apchat", "u_bob", "u_alice")
    assert sess_b.inbox[-1] == {"type": "invite_result", "handle": h1, "outcome": "done"}
    assert await invites.invite_status(ctx, realm="apchat", user_id="u_bob", handle=h1) == {
        "status": "ok", "outcome": "done",
    }
    # Po 15 minutach a sweeperu zaznam zmizi, hrana zustava
    clock.advance(15 * 60)
    await expiry.sweep(ctx)
    assert await ctx.store.load_invite(h1) is None
    assert await invites.invite_status(ctx, realm="apchat", user_id="u_bob", handle=h1) == {"status": "invite_invalid"}
    assert await ctx.store.has_contact_edge("apchat", "u_alice", "u_bob")

    # Pripad 2: 301 s -> po lhute, zadna hrana
    dev_c = b"\x03" * 32
    await _online(ctx, "u_alice", dev_a)
    h2 = b"\x22" * 8
    await invites.invite_create(ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h2, box_a=b"a2")
    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_carol", device_id=dev_c, handle=h2, box_b=b"b2",
    ))["status"] == "ok"
    clock.advance(301)
    assert await invites.invite_done(ctx, realm="apchat", user_id="u_alice", handle=h2) == {"status": "invite_expired"}
    assert not await ctx.store.has_contact_edge("apchat", "u_alice", "u_carol")
    assert not await ctx.store.has_contact_edge("apchat", "u_carol", "u_alice")
    assert await invites.invite_status(ctx, realm="apchat", user_id="u_carol", handle=h2) == {
        "status": "ok", "outcome": "expired",
    }


async def test_second_qr_cancels_first_and_cancel_deletes_immediately():
    """Druhe QR zrusi prvni a `invite_cancel` smaze uchyt i `box_a` hned."""
    ctx, _clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    sess_a = await _online(ctx, "u_alice", dev_a)
    h1, h2 = b"\x31" * 8, b"\x32" * 8

    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h1, box_a=b"box1",
    ))["status"] == "ok"
    # fetch pozvanku nespotrebuje
    assert (await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=h1))["status"] == "ok"
    assert (await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=h1))["status"] == "ok"

    # druha pozvanka zrusi prvni
    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h2, box_a=b"box2",
    ))["status"] == "ok"
    assert {"type": "invite_cancelled", "handle": h1} in sess_a.inbox
    assert await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=h1) == {"status": "invite_invalid"}
    assert await ctx.store.load_invite(h1) is None

    # cizi ucet nemuze zrusit h2
    assert await invites.invite_cancel(ctx, realm="apchat", user_id="u_bob", handle=h2) == {"status": "invite_invalid"}
    # tvurce zrusi h2
    assert await invites.invite_cancel(ctx, realm="apchat", user_id="u_alice", handle=h2) == {"status": "ok"}
    assert await ctx.store.load_invite(h2) is None
    assert await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=h2) == {"status": "invite_invalid"}


async def test_invite_status_authorization_reject_and_handle_collision():
    """`invite_status` jen pro `acceptor_user_id`; `invite_reject` nevytvori hranu; kolize uchytu = `invite_invalid`."""
    ctx, _clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    await _online(ctx, "u_alice", dev_a)
    handle = b"\x41" * 8

    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=handle, box_a=b"a",
    ))["status"] == "ok"
    # kolize uchytu od jineho uctu -> invite_invalid
    assert await invites.invite_create(
        ctx, realm="apchat", user_id="u_other", device_id=b"\x09" * 32, handle=handle, box_a=b"x",
    ) == {"status": "invite_invalid"}

    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"b",
    ))["status"] == "ok"
    assert await invites.invite_reject(ctx, realm="apchat", user_id="u_alice", handle=handle) == {"status": "ok"}
    assert not await ctx.store.has_contact_edge("apchat", "u_alice", "u_bob")

    # jen u_bob dostane vysledek; tvurce i treti ucet dostanou invite_invalid
    assert await invites.invite_status(ctx, realm="apchat", user_id="u_bob", handle=handle) == {
        "status": "ok", "outcome": "rejected",
    }
    assert await invites.invite_status(ctx, realm="apchat", user_id="u_alice", handle=handle) == {
        "status": "invite_invalid",
    }
    assert await invites.invite_status(ctx, realm="apchat", user_id="u_eve", handle=handle) == {
        "status": "invite_invalid",
    }


async def test_other_realm_is_invite_invalid_and_apssh_is_not_allowed():
    """Cizi realm vraci `invite_invalid`; v `apssh` jsou vsechny `invite_*` a `contact_remove` `not_allowed`."""
    ctx, _clock = _make_ctx(extra_realms={
        "realm.chat2.slots_total": 16,
        "realm.chat2.contacts_enabled": True,
    })
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    handle = b"\x51" * 8

    # V apssh vse odmitnuto jako not_allowed
    assert await invites.invite_create(
        ctx, realm="apssh", user_id="u_a", device_id=dev_a, handle=handle, box_a=b"a",
    ) == {"status": "not_allowed"}
    assert await invites.invite_fetch(ctx, realm="apssh", device_id=dev_b, handle=handle) == {"status": "not_allowed"}
    assert await invites.invite_accept(
        ctx, realm="apssh", user_id="u_b", device_id=dev_b, handle=handle, box_b=b"b",
    ) == {"status": "not_allowed"}
    assert await invites.invite_cancel(ctx, realm="apssh", user_id="u_a", handle=handle) == {"status": "not_allowed"}
    assert await invites.invite_done(ctx, realm="apssh", user_id="u_a", handle=handle) == {"status": "not_allowed"}
    assert await invites.invite_reject(ctx, realm="apssh", user_id="u_a", handle=handle) == {"status": "not_allowed"}
    assert await invites.invite_status(ctx, realm="apssh", user_id="u_b", handle=handle) == {"status": "not_allowed"}
    assert await invites.contact_remove(ctx, realm="apssh", user_id="u_a", peer_user_id="u_b") == {
        "status": "not_allowed",
    }

    # Pozvanka v apchat neni viditelna z jineho povoleneho realmu chat2 (jedina chyba invite_invalid)
    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=handle, box_a=b"a",
    ))["status"] == "ok"
    assert await invites.invite_fetch(ctx, realm="chat2", device_id=dev_b, handle=handle) == {
        "status": "invite_invalid",
    }
    assert await invites.invite_accept(
        ctx, realm="chat2", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"b",
    ) == {"status": "invite_invalid"}


async def test_contact_limit_512_and_contact_remove_disconnects_routing():
    """Strop 512 hran vraci `contact_limit`; `contact_remove` odpoji smerovani bez oznameni druhe strane."""
    ctx, _clock = _make_ctx()
    assert ctx.config.contacts_max_edges == 512
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    await _online(ctx, "u_alice", dev_a)
    sess_b = await _online(ctx, "u_bob", dev_b)

    # Naplnime u_alice presne 512 hranami
    for index in range(512):
        assert await ctx.store.add_contact_edge("apchat", "u_alice", f"u_peer_{index}", 512) is None
    assert len(await ctx.store.contact_edges_of("apchat", "u_alice")) == 512

    handle = b"\x61" * 8
    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=handle, box_a=b"a",
    ))["status"] == "ok"
    assert await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"b",
    ) == {"status": "contact_limit"}

    # Odebereme jednu hranu -> smerovani pro ni zanikne, uvolni se slot pro u_bob
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_peer_0", "chat")
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_peer_0", "apssh")
    assert await invites.contact_remove(ctx, realm="apchat", user_id="u_alice", peer_user_id="u_peer_0") == {
        "status": "ok",
    }
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_peer_0", "chat")
    assert not await ctx.store.has_contact_edge("apchat", "u_peer_0", "u_alice")

    # Ted uz u_bob projde
    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"b",
    ))["status"] == "ok"
    assert (await invites.invite_done(ctx, realm="apchat", user_id="u_alice", handle=handle))["status"] == "ok"
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")

    # Odebrani kontaktu neposila zadne oznameni druhe strane
    before = len(sess_b.inbox)
    assert await invites.contact_remove(ctx, realm="apchat", user_id="u_alice", peer_user_id="u_bob") == {
        "status": "ok",
    }
    assert len(sess_b.inbox) == before
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")


async def test_rate_limits_for_invite_operations():
    """Limity: invite_create 20/den/ucet, invite_fetch 30/h/zarizeni, invite_accept 10/h/zarizeni."""
    ctx, _clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    for index in range(20):
        h = index.to_bytes(8, "big")
        assert (await invites.invite_create(
            ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h, box_a=b"a",
        ))["status"] == "ok"
    limited = await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=b"\xff" * 8, box_a=b"a",
    )
    assert limited["status"] == "rate_limited" and limited["retry_after"] >= 1

    for _ in range(30):
        await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=b"\xee" * 8)
    assert (await invites.invite_fetch(
        ctx, realm="apchat", device_id=dev_b, handle=b"\xee" * 8,
    ))["status"] == "rate_limited"

    for _ in range(10):
        await invites.invite_accept(
            ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=b"\xee" * 8, box_b=b"b",
        )
    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=b"\xee" * 8, box_b=b"b",
    ))["status"] == "rate_limited"
