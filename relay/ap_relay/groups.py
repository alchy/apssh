"""Smerovaci hrany skupin (`group_edges`) pro `apchat` (strop 32 clenu).

@component relay
@purpose Ciste protokolova smerovaci brana povolujici `connect` aplikace `chat` mezi cleny skupiny bez znalosti nazvu, klicu ci obsahu.
@depends -

Zakon 2: relay nezna nazev skupiny, role z podepsaneho rosteru, klice ani obsah zprav.
Drzi jen `(realm, group_id) -> {admin_user_id, members}` jako branu pro smerovani `chat`.
"""
from __future__ import annotations

from collections.abc import Iterable

from . import keys
from .context import RelayContext
from .store import Store

#: Delka identifikatoru skupiny v bajtech (16 B nahody); na drate take 1..64 ASCII znaku bez mezer.
GROUP_ID_BYTES = 16
#: Strop poctu clenu ve skupine (apchat-consensus bod 7).
MAX_GROUP_MEMBERS = 32
#: Strop poctu skupin na jeden ucet.
MAX_GROUPS_PER_USER = 128


async def group_edges_sync(ctx: RelayContext, *, realm: str, actor_user_id: str,
                           group_id: bytes | str, members: Iterable[str],
                           remove: bool = False) -> dict:
    """Synchronizuj cleny skupiny v realmu s povolenymi kontakty (`apchat`).

    Maximalne 32 clenu; novou skupinu zaklada `actor_user_id` jako admin, existujici
    smi upravovat jen jeji admin (nebo bezny clen odchodem sama sebe). Kazdy nove
    pridavany clen musi mit 1:1 hranu v `contact_edges` se zakladatelem/adminem.
    """
    if not ctx.config.contacts_enabled_for(realm):
        return {"status": "not_allowed"}
    if keys.normalize_group_id(group_id) is None:
        return {"status": "invalid"}
    if not actor_user_id:
        return {"status": "not_allowed"}

    cleaned: set[str] = set()
    for item in members:
        if not isinstance(item, str) or not item:
            return {"status": "invalid"}
        cleaned.add(item)

    if remove:
        existing = await ctx.store.get_group_edges(realm, group_id)
        if existing is None:
            return {"status": "ok", "member_count": 0}
        is_admin = actor_user_id == existing["admin_user_id"]
        if not cleaned:
            if is_admin:
                target_members: set[str] = set()
            elif actor_user_id in existing["members"]:
                target_members = existing["members"] - {actor_user_id}
            else:
                return {"status": "not_allowed"}
        elif is_admin:
            raw_remaining = existing["members"] - cleaned
            filtered: set[str] = set()
            for member_id in raw_remaining:
                if member_id == actor_user_id or (
                    await ctx.store.has_contact_edge(realm, actor_user_id, member_id)
                    and not await ctx.store.is_contact_cutoff(realm, actor_user_id, member_id)
                ):
                    filtered.add(member_id)
            target_members = filtered
        elif cleaned == {actor_user_id} and actor_user_id in existing["members"]:
            target_members = existing["members"] - {actor_user_id}
        else:
            return {"status": "not_allowed"}
    else:
        target_members = cleaned

    if len(target_members) > MAX_GROUP_MEMBERS:
        return {"status": "group_member_limit"}

    error = await ctx.store.sync_group_edges(
        realm, group_id, actor_user_id, target_members, ctx.clock.now(),
        max_members=MAX_GROUP_MEMBERS, max_groups_per_user=MAX_GROUPS_PER_USER,
    )
    if error is not None:
        return {"status": error}
    return {"status": "ok", "member_count": len(target_members)}


async def can_connect_group(store: Store, realm: str, user_a: str, user_b: str) -> bool:
    """Ciste smerovaci kontrola: sdili ucty `user_a` a `user_b` aspon jednu skupinu v realmu?"""
    return await store.share_group(realm, user_a, user_b)
