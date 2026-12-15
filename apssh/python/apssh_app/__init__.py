"""apssh_app - aplikace apssh pro Python: vzdaleny pristup nad balickem ithaca.ap (ithaca-lib).

@component apssh_app-python
@purpose Verejne rozhrani balicku apssh_app: Device (ap.Device s prikazem na jinem zarizeni), AccessService (cil vzdalenych prikazu) a access_available.
@depends -

    import apssh_app                              # drive nez prvni pouziti ithaca.ap (stejna knihovna)
    device = apssh_app.Device(profile="C:/profily/a")
    service = apssh_app.AccessService(target_device, allow_exec=True)     # cil; vychozi je zakazano
    # cil u udalosti incoming_session s application == "apssh": service.accept(event.session_id)
    done = device.exec(target_id, "hostname", password=heslo_uctu_na_cili)   # heslo jen poprve
    done.exit_status, done.stdout, done.stderr

Sdilenou knihovnu aplikace hleda apssh_app._native (promenna APSSH_LIBRARY, slozka balicku, build*apssh*/).
Pouziti: apssh/docs/apssh_access.md.
"""
from __future__ import annotations

from . import _native  # noqa: F401  (preda knihovnu balicku ithaca.ap)

from .access import REMOTE_ACCESS_APPLICATION, AccessService, Device, access_available  # noqa: E402

__all__ = ["REMOTE_ACCESS_APPLICATION", "AccessService", "Device", "access_available"]
