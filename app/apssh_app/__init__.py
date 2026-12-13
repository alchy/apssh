"""Mistni sluzba apssh s webovym rozhranim.

Jeden proces drzi profil zarizeni (apssh.Device - jediny vlastnik profilu) a jeho spojeni s relay
a nabizi rozhrani podle navrhu docs/gui/apssh-gui.html pres HTTP na 127.0.0.1.

    python -m apssh_app --profile <slozka> [--relay <jmeno[:port]>] [--realm <realm>]

Moduly: service (fasada, udalosti, zkusebni relace), web (HTTP API, bezpecnost, proud udalosti),
static/ (stranka bez vnejsich zdroju). Zadna logika protokolu - vse dela knihovna apssh.
"""

__version__ = "0.1.0"
