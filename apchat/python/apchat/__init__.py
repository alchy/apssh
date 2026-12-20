"""apchat - chat nad protokolem ap: sluzba chatu nad ap.Device a hacky v Pythonu.

@component apchat-python
@purpose Verejne rozhrani balicku apchat: ChatService, run_chat, open_device (zarizeni s roli client, ktere prijima chat), id konverzaci a ramce.
@depends -

Importuj apchat drive nez ithaca.ap: oba balicky pak sdileji jednu knihovnu apchat.
"""
from __future__ import annotations

from . import _native  # noqa: F401  (preda knihovnu balicku ithaca.ap)

from ithaca import ap  # noqa: E402

from .chat import (CHAT_APPLICATION, CHAT_REALM, EVENT_NAMES, ChatService, conversation_id_contact,  # noqa: E402
                   conversation_id_self, decode_frame, encode_frame, run_chat)


def open_device(profile=None, **options) -> "ap.Device":
    """Zarizeni apchat: jako ap.Device, ale s roli client prijme relaci chat (client_role_applications)."""
    options.setdefault("client_role_applications", [CHAT_APPLICATION])
    options.setdefault("default_realm", CHAT_REALM)
    return ap.Device(profile, **options)


def __getattr__(name: str):
    if name in ("ChatServiceV2", "ApchatV2Error"):
        from . import v2
        return getattr(v2, name)
    if name in ("TotpVault", "TotpError", "TotpLockedError", "TotpBackoffError"):
        from . import totp
        return getattr(totp, name)
    raise AttributeError("module 'apchat' has no attribute %r" % name)


__all__ = ["ApchatV2Error", "CHAT_APPLICATION", "CHAT_REALM", "ChatService", "ChatServiceV2",
           "EVENT_NAMES", "TotpBackoffError", "TotpError", "TotpLockedError", "TotpVault",
           "conversation_id_contact", "conversation_id_self", "decode_frame", "encode_frame",
           "open_device", "run_chat"]
