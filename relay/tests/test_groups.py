"""Testy smerovacich hran skupin (`group_edges`, strop 32 clenu).

@component relay_tests
@purpose Strop 32 clenu, smerovani `chat` bez 1:1 hrany, odmitnuti po odebrani, zakaz `apssh` mezi cleny skupiny.
@depends relay
"""
from __future__ import annotations

import fakeredis

from ap_relay import connect, groups
from ap_relay.config import Secrets, build_config
from ap_relay.context import Hub, RelayContext
from ap_relay.store import Store

from conftest import FakeClock, START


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
        core=None,          # type: ignore[arg-type]
        store=Store(fakeredis.FakeAsyncRedis()),
        events=None,        # type: ignore[arg-type]
        mailer=None,        # type: ignore[arg-type]
        clock=FakeClock(START),
        secret_box=None,    # type: ignore[arg-type]
        hub=Hub(),
    )


async def test_group_routing_allows_chat_without_1to1_edge_and_denies_apssh():
    """Clenove skupiny mohou otevrit `chat` bez 1:1 hrany, nikdy `apssh` ani `direct`."""
    ctx = _make_ctx()
    gid = b"\x10" * 16

    res = await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_alice", group_id=gid,
        members=["u_alice", "u_bob", "u_carol"],
    )
    assert res == {"status": "ok", "member_count": 3}

    # Zadne 1:1 hrany neexistuji, presto `chat` mezi cleny skupiny prochazi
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
    assert (await groups.group_edges_sync(
        ctx, realm="apchat", actor_user_id="u_bob", group_id=gid,
        members=["u_alice"],
    ))["status"] == "ok"
    assert not await connect.accounts_may_connect(ctx.store, "apchat", "u_alice", "u_bob", "chat")


async def test_group_member_cap_32_and_realm_restriction():
    """Strop 32 clenu ve skupine a zakaz `group_edges_sync` v realmu `apssh`."""
    ctx = _make_ctx()
    gid = b"\x30" * 16

    # V apssh nepovoleno
    assert await groups.group_edges_sync(
        ctx, realm="apssh", actor_user_id="u_0", group_id=gid, members=["u_0", "u_1"],
    ) == {"status": "not_allowed"}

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


async def test_max_128_groups_per_user():
    """Strop 128 skupin na ucet."""
    ctx = _make_ctx()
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
