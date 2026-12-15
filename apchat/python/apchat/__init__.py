"""apchat - chat nad protokolem ap: sluzba chatu nad apssh.Device a hacky v Pythonu.

@component apchat-python
@purpose Verejne rozhrani balicku apchat: ChatService, run_chat, open_device (zarizeni s roli client, ktere prijima chat), id konverzaci a ramce.
@depends -

Importuj apchat drive nez apssh: oba balicky pak sdileji jednu knihovnu apchat.
"""
from __future__ import annotations

from . import _native  # noqa: F401  (nastavi APSSH_LIBRARY pred importem apssh)

import apssh  # noqa: E402

from .chat import (CHAT_APPLICATION, EVENT_NAMES, ChatService, conversation_id_contact,  # noqa: E402
                   conversation_id_self, decode_frame, encode_frame, run_chat)


def open_device(profile=None, **options) -> "apssh.Device":
    """Zarizeni apchat: jako apssh.Device, ale s roli client prijme relaci chat (client_role_applications)."""
    options.setdefault("client_role_applications", [CHAT_APPLICATION])
    return apssh.Device(profile, **options)


__all__ = ["CHAT_APPLICATION", "EVENT_NAMES", "ChatService", "conversation_id_contact", "conversation_id_self",
           "decode_frame", "encode_frame", "open_device", "run_chat"]
