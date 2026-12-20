"""apssh_app - aplikace apssh pro Python: vzdaleny pristup nad balickem ithaca.ap (ithaca-lib).

@component apssh_app-python
@purpose Verejne rozhrani balicku apssh_app: Device, AccessService, ExecResult, CommandExecutionError, vyjimky ApError a access_available.
@depends -

    import apssh_app

    with apssh_app.Device("/cesta/k/profilu", relay="relay.example.test", auto_connect=True) as dev:
        done = dev.exec("Server-1", "hostname", password=heslo_cile)
        print(done.exit_status, done.stdout_text)

Sdilenou knihovnu aplikace hleda apssh_app._native (promenna APSSH_LIBRARY, slozka balicku, build*apssh*/).
Podrobny navod pro vyvojare: apssh/docs/python.md.
"""
from __future__ import annotations

from . import _native  # noqa: F401  (preda knihovnu balicku ithaca.ap)
from ithaca.ap import (  # noqa: E402
    ApError,
    FormatError,
    InternalError,
    InvalidArgumentError,
    LibraryNotFoundError,
    VerificationFailedError,
)
from .access import (  # noqa: E402
    REALM,
    REMOTE_ACCESS_APPLICATION,
    AccessService,
    CommandExecutionError,
    Device,
    ExecResult,
    access_available,
)

__all__ = [
    "REALM",
    "REMOTE_ACCESS_APPLICATION",
    "AccessService",
    "ApError",
    "CommandExecutionError",
    "Device",
    "ExecResult",
    "FormatError",
    "InternalError",
    "InvalidArgumentError",
    "LibraryNotFoundError",
    "VerificationFailedError",
    "access_available",
]
