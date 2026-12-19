"""Smerovaci hrany skupin (`group_edges`) pro `apchat` (strop 32 clenu).

@component relay
@purpose Ciste protokolova smerovaci brana povolujici `connect` aplikace `chat` mezi cleny skupiny bez znalosti nazvu, klicu ci obsahu.
@depends -

Zakon 2: relay nezna nazev skupiny, role z podepsaneho rosteru, klice ani obsah zprav.
Drzi jen `(realm, group_id) -> {admin_user_id, members}` jako branu pro smerovani `chat`.
"""
from __future__ import annotations

from collections.abc import Iterable

from .context import RelayContext
from .store import Store

#: Delka identifikatoru skupiny (16 B nahody).
GROUP_ID_BYTES = 16
#: Strop poctu clenu ve skupine (apchat-consensus bod 7).
MAX_GROUP_MEMBERS = 32
#: Strop poctu skupin na jeden ucet.
MAX_GROUPS_PER_USER = 128


async def group_edges_sync(ctx: RelayContext, *, realm: str, actor_user_id: str,
                           group_id: bytes, members: Iterable[str]) -> dict:
    """Synchronizuj cleny skupiny v realmu s povolenymi kontakty (`apchat`).

    Maximalne 32 clenu; novou skupinu zaklada `actor_user_id` jako admin, existujici
    smi upravovat jen jeji admin (nebo bezny clen odchodem sama sebe).
    """
    if not ctx.config.contacts_enabled_for(realm):
        return {"status": "not_allowed"}
    if not isinstance(group_id, bytes) or len(group_id) != GROUP_ID_BYTES:
        return {"status": "invalid"}
    if not actor_user_id:
        return {"status": "not_allowed"}

    cleaned: set[str] = set()
    for item in members:
        if not isinstance(item, str) or not item:
            return {"status": "invalid"}
        cleaned.add(item)
    if len(cleaned) > MAX_GROUP_MEMBERS:
        return {"status": "group_member_limit"}

    error = await ctx.store.sync_group_edges(
        realm, group_id, actor_user_id, cleaned, ctx.clock.now(),
        max_members=MAX_GROUP_MEMBERS, max_groups_per_user=MAX_GROUPS_PER_USER,
    )
    if error is not None:
        return {"status": error}
    return {"status": "ok", "member_count": len(cleaned)}


async def can_connect_group(store: Store, realm: str, user_a: str, user_b: str) -> bool:
    """Ciste smerovaci kontrola: sdili ucty `user_a` a `user_b` aspon jednu skupinu v realmu?"""
    return await store.share_group(realm, user_a, user_b)
