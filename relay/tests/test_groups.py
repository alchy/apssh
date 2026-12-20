"""Testy smerovacich hran skupin (`group_edges`, strop 32 clenu).

@component relay_tests
@purpose Strop 32 clenu, smerovani `chat` bez 1:1 hrany, odmitnuti po odebrani, zakaz `apssh` mezi cleny skupiny.
@depends relay
"""
from __future__ import annotations

import fakeredis

from ap_relay import connect, control, groups
from ap_relay.config import Secrets, build_config
from ap_relay.context import Hub, RelayContext
from ap_relay.store import Store

from conftest import CORE, FakeClock, START


def _make_ctx() -> RelayContext:
    cfg = build_config({
        "public_host": "relay.example.org",
        "admin.realm": "apssh",
        "realm.apssh.slots_total": 16,
        "realm.apssh.contacts_enabled": False,
        "realm.apchat.slots_total": 16,
        "realm.apchat.contacts_enabled": True,
    }, Secrets())
    return RelayContext(
        config=cfg,
        core=CORE,
        store=Store(fakeredis.FakeAsyncRedis()),
        events=None,        # type: ignore[arg-type]
        mailer=None,        # type: ignore[arg-type]
        clock=FakeClock(START),
        secret_box=None,    # type: ignore[arg-type]
        hub=Hub(),
    )


async def _pair_contacts(ctx: RelayContext, founder: str, *peers: str, realm: str = "apchat") -> None:
    for peer in peers:
        assert await ctx.store.add_contact_edge(realm, founder, peer, 512) is None


async def test_group_routing_allows_chat_without_1to1_edge_and_denies_apssh():
    """Zakladatel musi mit 1:1 hranu s pridavanymi cleny; clenove B a C mohou otevrit `chat` bez prime B-C hrany."""
    ctx = _make_ctx()
    gid = b"\x10" * 16

    # Bez 1:1 hrany kontaktu mezi zakladatelem a pridavanymi cleny -> not_allowed (AM-07)
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid,
        members=["u_alice", "u_bob", "u_carol"],
    ) == {"status": "not_allowed"}

    # Zakladatelka u_alice ma 1:1 hranu s u_bob a u_carol, ale u_bob a u_carol mezi sebou 1:1 hranu NEMAJI
    await _pair_contacts(ctx, "u_alice", "u_bob", "u_carol")
    res = await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid,
        members=["u_alice", "u_bob", "u_carol"],
    )
    assert res == {"status": "ok", "member_count": 3}

    # Zadna 1:1 hrana mezi B a C neexistuje, presto `chat` mezi cleny skupiny prochazi
    assert not await ctx.store.has_contact_edge("apchat", "u_bob", "u_carol")
    assert await groups.can_connect_group(ctx.store, "apchat", "u_bob", "u_carol")
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_bob", "u_carol", "chat")

    # `apssh` a `direct` mezi cizimi ucty ve skupine jsou zakazane (vlastni ucet smi vse)
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_bob", "u_carol", "apssh")
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_bob", "u_carol", "direct")
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_bob", "u_bob", "apssh")

    # Neclen nema pristup
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_bob", "u_outsider", "chat")


async def test_group_removal_and_self_leave_revokes_routing():
    """Po odebrani ze skupiny (nebo odchodu clena) je smerovani `chat` okamzite zamitnuto."""
    ctx = _make_ctx()
    gid = b"\x20" * 16
    await _pair_contacts(ctx, "u_alice", "u_bob", "u_carol")

    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid,
        members=["u_alice", "u_bob", "u_carol"],
    ))["status"] == "ok"

    # Cizi ucet ani bezny clen nemuze prepsat seznam libovolne
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_outsider", group_id=gid,
        members=["u_outsider"],
    ) == {"status": "not_allowed"}
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_bob", group_id=gid,
        members=["u_alice", "u_bob", "u_dave"],
    ) == {"status": "not_allowed"}

    # Admin odebere u_carol -> smerovani pro u_carol hned prestane platit
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid,
        members=["u_alice", "u_bob"],
    ))["status"] == "ok"
    assert not await groups.can_connect_group(ctx.store, "apchat", "u_bob", "u_carol")
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_bob", "u_carol", "chat")
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")

    # Bezny clen u_bob muze odejit sam sebe
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_bob", group_id=gid,
        members=["u_alice"],
    ))["status"] == "ok"
    assert not await groups.can_connect_group(ctx.store, "apchat", "u_alice", "u_bob")

    # Po znovupridani u_bob a naslednem `remove_contact_edge` smerovani i skupina okamzite zaniknou (M-10)
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid,
        members=["u_alice", "u_bob"],
    ))["status"] == "ok"
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")
    await ctx.store.remove_contact_edge("apchat", "u_alice", "u_bob")
    assert not await groups.can_connect_group(ctx.store, "apchat", "u_alice", "u_bob")
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")


async def test_group_member_cap_32_and_realm_restriction():
    """Strop 32 clenu ve skupine a zakaz `group_edges_sync` v realmu `apssh`."""
    ctx = _make_ctx()
    gid = b"\x30" * 16

    # V apssh nepovoleno
    assert await groups.group_edges_sync(
        ctx, realm="apssh", actor_user_id="u_0", group_id=gid, members=["u_0", "u_1"],
    ) == {"status": "not_allowed"}

    for i in range(1, 33):
        await _pair_contacts(ctx, "u_0", f"u_{i}")

    # 33 clenu -> group_member_limit
    members_33 = [f"u_{i}" for i in range(33)]
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_0", group_id=gid, members=members_33,
    ) == {"status": "group_member_limit"}

    # 32 clenu -> ok
    members_32 = [f"u_{i}" for i in range(32)]
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_0", group_id=gid, members=members_32,
    ) == {"status": "ok", "member_count": 32}
    assert await groups.can_connect_group(ctx.store, "apchat", "u_0", "u_31")


async def test_max_128_groups_per_user_and_control_handler():
    """Strop 128 skupin na ucet a dispatch `group_edges_sync` pres `control.HANDLERS`."""
    ctx = _make_ctx()
    await _pair_contacts(ctx, "u_alice", "u_bob")
    for index in range(128):
        gid = index.to_bytes(16, "big")
        res = await groups.group_edges_sync(
            ctx, realm="apchat", actor_user_id="u_alice", group_id=gid, members=["u_alice", "u_bob"],
        )
        assert res["status"] == "ok"
    overflow = await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=(128).to_bytes(16, "big"),
        members=["u_alice", "u_bob"],
    )
    assert overflow == {"status": "group_limit"}

    # Overeni registrace `group_edges_sync` v `control.HANDLERS` vcetne `remove=True`
    assert "group_edges_sync" in control.HANDLERS


async def test_m10_bidirectional_contact_required_and_cutoff_blocks_reinjection():
    """M-10: jednostranna hrana ani stara skupina nepovoli `chat`/pritomnost; po `contact_remove` nutna nova 2stranna pozvanka."""
    from ap_relay import invites, keys

    ctx = _make_ctx()
    gid_a = b"\x41" * 16
    gid_b = b"\x42" * 16
    gid_c = b"\x43" * 16

    # 1. Jednostranny zapis v Redisu (bez obousmerneho potvrzeni B -> A) NESMI povolit `sync_group_edges` ani `connect`
    await ctx.redis.sadd(keys.contact_edges("apchat", "u_alice"), "u_bob")
    assert not await ctx.store.has_contact_edge("apchat", "u_alice", "u_bob")
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid_a,
        members=["u_alice", "u_bob"],
    ) == {"status": "not_allowed"}
    await ctx.redis.delete(keys.contact_edges("apchat", "u_alice"))

    # 2. Platne obousmerne hrany: Alice<->Bob, Alice<->Carol, Bob<->Carol
    await _pair_contacts(ctx, "u_alice", "u_bob", "u_carol")
    await _pair_contacts(ctx, "u_bob", "u_carol")

    # Alice zalozi skupinu A {Alice, Bob, Carol}, Bob skupinu B {Bob, Alice}, Carol skupinu C {Carol, Alice, Bob}
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid_a,
        members=["u_alice", "u_bob", "u_carol"],
    ))["status"] == "ok"
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_bob", group_id=gid_b,
        members=["u_bob", "u_alice"],
    ))["status"] == "ok"
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_carol", group_id=gid_c,
        members=["u_carol", "u_alice", "u_bob"],
    ))["status"] == "ok"

    # 3. Alice zavola `contact_remove` na Boba:
    #    - Bob okamzite vypadne z Aliciny skupiny `gid_a`, Alice vypadne z Bobovy skupiny `gid_b`
    #    - Ani pres Carolinu spolecnou skupinu `gid_c` se Alice a Bob nespoji a nevidi pritomnost!
    assert (await invites.contact_remove(
        ctx, realm="apchat", user_id="u_alice", peer_user_id="u_bob",
    ))["status"] == "ok"

    edges_a = await ctx.store.get_group_edges("apchat", gid_a)
    assert edges_a is not None and edges_a["members"] == {"u_alice", "u_carol"}
    edges_b = await ctx.store.get_group_edges("apchat", gid_b)
    assert edges_b is not None and edges_b["members"] == {"u_bob"}

    for caller, target in (("u_alice", "u_bob"), ("u_bob", "u_alice")):
        assert not await connect.accounts_may_connect(ctx.store, "apchat", caller, target, "chat")
        assert not await groups.can_connect_group(ctx.store, "apchat", caller, target)
        assert not await ctx.store.may_see_presence("apchat", caller, target)

    # Carol stale smi komunikovat s obema (jeji hrany s Alici i Bobem zustaly nedotcene)
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_carol", "u_alice", "chat")
    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_carol", "u_bob", "chat")

    # 4. Pokus o opetovne podstrceni ex-kontaktu pres `sync_group_edges` (Alice nebo Bob) selze s `not_allowed`
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid_a,
        members=["u_alice", "u_bob", "u_carol"],
    ) == {"status": "not_allowed"}
    assert await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_bob", group_id=gid_b,
        members=["u_bob", "u_alice"],
    ) == {"status": "not_allowed"}

    # 5. Teprve nova oboustranna pozvanka (invite_create -> invite_accept -> invite_done) obnovi kontakt i skupiny
    dev_a, dev_b = b"\x01" * 32, b"\x02" * 32
    await ctx.store.set_presence(dev_a, "1", "conn-a", ctx.clock.now())

    class _OnlineSess:
        user_id = "u_alice"
        realm = "apchat"
        device_id = dev_a
        closed = False

        def post(self, _msg):
            pass

    ctx.hub.put(dev_a, _OnlineSess())
    handle = b"\x99" * 8
    assert (await invites.invite_create(
        ctx, realm="apchat", user_id="u_alice", device_id=dev_a, handle=handle, box_a=b"box-a",
    ))["status"] == "ok"
    assert (await invites.invite_accept(
        ctx, realm="apchat", user_id="u_bob", device_id=dev_b, handle=handle, box_b=b"box-b",
    ))["status"] == "ok"
    assert (await invites.invite_done(
        ctx, realm="apchat", user_id="u_alice", handle=handle,
    ))["status"] == "ok"

    assert await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")
    assert await ctx.store.may_see_presence("apchat", "u_alice", "u_bob")
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid_a,
        members=["u_alice", "u_bob", "u_carol"],
    ))["status"] == "ok"
