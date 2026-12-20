"""Testy pozvanek kontaktu (`invite_*`) a hran kontaktu (`contact_edges`, `contact_remove`).

@component relay_tests
@purpose Bezpecnostni testy z contacts.md kap. 14: soubezny accept, offline A, lhuta 299/301 s, ruseni druheho QR, cizi realm, strop 512 hran, apssh not_allowed.
@depends relay
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import fakeredis

from ap_relay import connect, control, expiry, invites, keys
from ap_relay.config import Secrets, build_config
from ap_relay.context import Hub, RelayContext
from ap_relay.store import Store

from conftest import CORE, FakeClock, START


@dataclass
class DummySession:
    """Lehke falesne ridici spojeni pro testy doruceni `invite_request` / `invite_cancelled` / `invite_result`."""

    user_id: str
    realm: str
    device_id: bytes
    client_address: str = "203.0.113.7"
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
        core=CORE,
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
    """Limity: invite_create 20/den/ucet, invite_fetch 30/h/zarizeni + 60/h/IP, invite_accept 10/h/zarizeni + self-accept."""
    ctx, _clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    await _online(ctx, "u_alice", dev_a)
    for index in range(20):
        h = index.to_bytes(8, "big")
        assert (await invites.invite_create(
            ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h, box_a=b"a",
        ))["status"] == "ok"
    # Self-accept (tvurce prijima vlastni pozvanku) -> not_allowed
    last_handle = (19).to_bytes(8, "big")
    assert await invites.invite_accept(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=last_handle, box_b=b"b",
    ) == {"status": "not_allowed"}

    limited = await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=b"\xff" * 8, box_a=b"a",
    )
    assert limited["status"] == "throttled" and limited["retry_after"] >= 1

    for _ in range(30):
        await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=b"\xee" * 8)
    assert (await invites.invite_fetch(
        ctx, realm="apchat", device_id=dev_b, handle=b"\xee" * 8,
    ))["status"] == "throttled"

    # IP limit na invite_fetch: rotujici device_id ze stejne IP /64 narazi po 60 pokusech
    for index in range(60):
        rot_dev = (1000 + index).to_bytes(32, "big")
        res = await invites.invite_fetch(
            ctx, realm="apchat", device_id=rot_dev, handle=b"\xee" * 8, client_address="198.51.100.77",
        )
        assert res["status"] == "invite_invalid"
    ip_limited = await invites.invite_fetch(
        ctx, realm="apchat", device_id=(2000).to_bytes(32, "big"),
        handle=b"\xee" * 8, client_address="198.51.100.77",
    )
    assert ip_limited["status"] == "throttled" and ip_limited["retry_after"] >= 1

    for _ in range(10):
        await invites.invite_accept(
            ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=b"\xee" * 8, box_b=b"b",
        )
    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=b"\xee" * 8, box_b=b"b",
    ))["status"] == "throttled"


async def test_max_box_bytes_is_16kib():
    """MAX_BOX_BYTES je 16 KiB (16384 B): presne 16 KiB projde, 16 KiB + 1 B vraci `invite_invalid`."""
    assert invites.MAX_BOX_BYTES == 16384
    ctx, _clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    sess_a = await _online(ctx, "u_alice", dev_a)
    h_big, h_ok = b"\x71" * 8, b"\x72" * 8

    # 16385 B odmitnuto
    assert await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h_big, box_a=b"x" * 16385,
    ) == {"status": "invite_invalid"}

    # presne 16384 B projde (box_a i box_b)
    payload_a = b"a" * 16384
    payload_b = b"b" * 16384
    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=h_ok, box_a=payload_a,
    ))["status"] == "ok"
    fetched = await invites.invite_fetch(ctx, realm="apchat", device_id=dev_b, handle=h_ok)
    assert fetched["status"] == "ok" and fetched["box"] == payload_a

    # box_b 16385 B odmitnuto
    assert await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=h_ok, box_b=b"y" * 16385,
    ) == {"status": "invite_invalid"}
    # box_b 16384 B projde
    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=h_ok, box_b=payload_b,
    ))["status"] == "ok"
    assert sess_a.inbox[-1]["box"] == payload_b


async def test_control_handlers_dispatch_invites_and_contact_remove():
    """`control.HANDLERS` registruje vsechny `invite_*` a `contact_remove` s kontrolou prihlaseni a realmu."""
    expected = (
        "invite_create", "invite_cancel", "invite_fetch", "invite_accept",
        "invite_done", "invite_reject", "invite_status", "contact_remove",
    )
    for name in expected:
        assert name in control.HANDLERS

    ctx, _clock = _make_ctx()
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    sess_a = await _online(ctx, "u_alice", dev_a, realm="apchat")
    sess_b = await _online(ctx, "u_bob", dev_b, realm="apchat")
    unauth = DummySession(user_id="", realm="apchat", device_id=b"\x09" * 32)
    ssh_sess = await _online(ctx, "u_ssh", b"\x08" * 32, realm="apssh")

    h1, h2, h3 = b"\x81" * 8, b"\x82" * 8, b"\x83" * 8

    # Neprihlasene (neregistrovane) zarizeni -> not_allowed pro vsechny prikazy
    for name in expected:
        assert await control.HANDLERS[name](ctx, unauth, {"handle": h1, "box_a": b"a", "box_b": b"b", "peer_user_id": "u_bob"}) == {
            "status": "not_allowed",
        }

    # Neshoda realmu v prikazu oproti relaci -> not_allowed
    assert await control.HANDLERS["invite_create"](
        ctx, sess_a, {"realm": "apssh", "handle": h1, "box_a": b"a"},
    ) == {"status": "not_allowed"}

    # Realm bez contacts_enabled (`apssh`) -> not_allowed
    assert await control.HANDLERS["invite_create"](
        ctx, ssh_sess, {"handle": h1, "box_a": b"a"},
    ) == {"status": "not_allowed"}

    # Plny pruchod: create -> fetch -> accept -> done -> status -> contact_remove
    assert (await control.HANDLERS["invite_create"](
        ctx, sess_a, {"realm": "apchat", "handle": h1, "box_a": b"box-a"},
    ))["status"] == "ok"
    fetched = await control.HANDLERS["invite_fetch"](ctx, sess_b, {"handle": h1})
    assert fetched["status"] == "ok" and fetched["box"] == b"box-a"
    assert (await control.HANDLERS["invite_accept"](
        ctx, sess_b, {"handle": h1, "box_b": b"box-b"},
    ))["status"] == "ok"
    assert sess_a.inbox[-1]["type"] == "invite_request" and sess_a.inbox[-1]["box"] == b"box-b"
    assert await control.HANDLERS["invite_done"](ctx, sess_a, {"handle": h1}) == {"status": "ok"}
    assert await control.HANDLERS["invite_status"](ctx, sess_b, {"handle": h1}) == {
        "status": "ok", "outcome": "done",
    }
    assert await ctx.store.has_contact_edge("apchat", "u_alice", "u_bob")
    assert await control.HANDLERS["contact_remove"](
        ctx, sess_a, {"peer_user_id": "u_bob"},
    ) == {"status": "ok"}
    assert not await ctx.store.has_contact_edge("apchat", "u_alice", "u_bob")

    # Cancel a reject pres control.HANDLERS
    assert (await control.HANDLERS["invite_create"](
        ctx, sess_a, {"handle": h2, "box": b"box-a2"},
    ))["status"] == "ok"
    assert await control.HANDLERS["invite_cancel"](ctx, sess_a, {"handle": h2}) == {"status": "ok"}

    assert (await control.HANDLERS["invite_create"](
        ctx, sess_a, {"handle": h3, "box_a": b"box-a3"},
    ))["status"] == "ok"
    assert (await control.HANDLERS["invite_accept"](
        ctx, sess_b, {"handle": h3, "box": b"box-b3"},
    ))["status"] == "ok"
    assert await control.HANDLERS["invite_reject"](ctx, sess_a, {"handle": h3}) == {"status": "ok"}
    assert await control.HANDLERS["invite_status"](ctx, sess_b, {"handle": h3}) == {
        "status": "ok", "outcome": "rejected",
    }


async def test_m10_contact_remove_terminates_active_legs_purges_groups_and_suppresses_presence():
    """M-10: `contact_remove` ihned ukonci otevrene datove nohy A<->B, smaze skupiny a zabrani sondovani pritomnosti."""
    import io
    from aiohttp import WSMsgType
    from aiohttp.test_utils import TestClient, TestServer
    from ap_relay import groups
    from ap_relay.app import build_context, create_relay_app, prepare
    from ap_relay.context import Timing
    from ap_relay.push import MemoryPushGateway, PushService
    from ap_relay.store import NewList
    from conftest import CapturingMailer, TOTP_KEY
    from fake_device import PROXY_SECRET, proxy_headers

    cfg = build_config({
        "public_host": "relay.example.org",
        "admin.realm": "apchat",
        "push.enabled": True,
        "realm.apchat.slots_total": 16,
        "realm.apchat.contacts_enabled": True,
        "realm.apchat.client_role_applications": ["chat"],
    }, Secrets(service_key=bytes(32), proxy_secret=PROXY_SECRET, totp_key=TOTP_KEY))
    redis = fakeredis.FakeAsyncRedis()
    clock = FakeClock(START)
    push_gw = MemoryPushGateway()
    ctx = build_context(
        cfg, CORE, redis, CapturingMailer(), clock=clock,
        timing=Timing(leg_pair_seconds=2.0, timers=False),
        stdout=io.StringIO(), stderr=io.StringIO(),
    )
    ctx.push = PushService(ctx.store, clock, push_gw, enabled=True)
    await prepare(ctx)

    dev_a, dev_b = b"\xa1" * 32, b"\xb2" * 32
    for uid, did, name in (("u_alice", dev_a, "Alice"), ("u_bob", dev_b, "Bob")):
        await ctx.store.create_user(uid, "apchat", f"{uid}@example.test", b"s", clock.now())
        await ctx.store.set_user(uid, state="active", user_public_key=b"\x11" * 32)
        await ctx.store.store_account_list(
            uid, "apchat",
            NewList(b"signed", 1, b"\x22" * 32, ({"device_id": did, "name": name, "device_class": "phone"},)),
        )
        await ctx.store.save_device_info(did, {"device_name": name, "device_class": "phone", "role": "client"})

    sess_a = await _online(ctx, "u_alice", dev_a)
    sess_b = await _online(ctx, "u_bob", dev_b)
    await ctx.push.register_token("apchat", dev_a, "apns", "alice-tok")
    await ctx.push.register_token("apchat", dev_b, "apns", "bob-tok")

    # Navazani obousmerneho kontaktu a oboustrannych skupin
    assert await ctx.store.add_contact_edge("apchat", "u_alice", "u_bob", 512) is None
    gid_ab = b"\x55" * 16
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid_ab, members=["u_alice", "u_bob"],
    ))["status"] == "ok"

    client = TestClient(TestServer(create_relay_app(ctx)))
    await client.start_server()
    try:
        # Otevreme aktivni meziuctovou datovou relaci `chat` mezi Alici a Bobem
        opened = await connect.open_session(ctx, sess_a, {
            "realm": "apchat", "user_id": "u_alice", "target_device_id": dev_b, "application": "chat",
        })
        assert opened["status"] == "ok"
        incoming = sess_b.inbox.pop()
        assert incoming["type"] == "incoming_session"

        leg_a = await client.ws_connect("/ap/v1/leg/1", headers=proxy_headers())
        leg_b = await client.ws_connect("/ap/v1/leg/1", headers=proxy_headers())
        await leg_a.send_bytes(opened["session_token"])
        await leg_b.send_bytes(incoming["session_token"])
        await leg_a.send_bytes(b"pred-remove")
        msg = await leg_b.receive(timeout=3)
        assert msg.type == WSMsgType.BINARY and msg.data == b"pred-remove"

        # Alice provede `contact_remove("u_bob")` -> datove nohy se IHNED zavrou, skupiny zmizi, zadne oznameni Bobovi
        sess_b.inbox.clear()
        assert await invites.contact_remove(
            ctx, realm="apchat", user_id="u_alice", peer_user_id="u_bob",
        ) == {"status": "ok"}
        assert sess_b.inbox == []

        close_a = await leg_a.receive(timeout=3)
        close_b = await leg_b.receive(timeout=3)
        assert close_a.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING)
        assert close_b.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING)

        # Skupinova hrana je vycistena a zadna strana uz neotevre `chat` ani nezjisti pritomnost (`not_allowed`, NE `peer_offline`!)
        assert not await groups.can_connect_group(ctx.store, "apchat", "u_alice", "u_bob")
        await ctx.store.clear_presence(dev_a, f"conn-{dev_a.hex()[:8]}")
        probe_from_b = await connect.open_session(ctx, sess_b, {
            "realm": "apchat", "user_id": "u_bob", "target_device_id": dev_a, "application": "chat",
        })
        assert probe_from_b == {"status": "not_allowed"}
        assert push_gw.sent == []  # zadny push wake pro odebrany kontakt!

        probe_from_a = await connect.open_session(ctx, sess_a, {
            "realm": "apchat", "user_id": "u_alice", "target_device_id": dev_b, "application": "chat",
        })
        assert probe_from_a == {"status": "not_allowed"}
    finally:
        await client.close()
