"""ap-relay: nedoveryhodny prostrednik protokolu ap (brana a postak).

@component relay
@purpose Balicek serveru ap-relay; verze relay.
@depends -

Relay nic nepodepisuje, nevidi obsah a na adrese zarizeni nic nerozhoduje.
Logiku protokolu vola z knihovny (`ap.server`, nacita `core.load_core`).
"""

__version__ = "0.1.0"
