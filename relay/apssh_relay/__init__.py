"""apssh-relay: nedoveryhodny prostrednik protokolu apssh (brana a postak).

@component relay
@purpose Balicek serveru apssh-relay; verze relay.
@depends -

Relay nic nepodepisuje, nevidi obsah a na adrese zarizeni nic nerozhoduje.
Logiku protokolu vola z knihovny (`apssh.server`, nacita `core.load_core`).
"""

__version__ = "0.1.0"
