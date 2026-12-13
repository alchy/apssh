# Měření NATu a přímé cesty

Dva malé skripty (jen standardní knihovna Pythonu) pro scénář **zařízení za NATem ↔ zařízení na
veřejné adrese bez relay**. Slouží k průběžnému ověřování přímé cesty (M1c, spike S8), dokud ji
neumí knihovna sama; pak je nahradí zkouška nad skutečným protokolem.

Adresy se zadávají na příkazové řádce. Skutečné adresy do repozitáře nepatří.

## `stun_probe.py <místní port> [očekávaná adresa]`

Zeptá se tří veřejných serverů STUN, jakou vnější adresu a port přidělil NAT místnímu portu.
Ukáže, zda router **zachovává port** a zda je vnější port **stejný pro všechny cíle**.
Dotazem se serverům STUN ukáže veřejná adresa stroje.

## `udp_probe.py <adresa protějšku> <místní port> <sekundy> <jméno> [port protějšku]`

Vysílá zkušební pakety na protějšek a počítá, co přišlo zpět. Spouští se na obou stranách
zhruba současně. Strana na veřejné adrese míří na **vnější** port zjištěný `stun_probe.py`.

## `lifetime_probe.py`

Jak dlouho NAT drží UDP mapování bez provozu (podle toho se volí interval udržovacích paketů).
Strana za NATem si stranu na veřejné adrese pustí sama přes zadaný příkaz (např. ssh):

```
python lifetime_probe.py relay.example.org 47475 "ssh uzivatel@relay.example.org python3 apssh/tools/nat/lifetime_probe.py serve 47475"
```

## Postup

1. Za NATem: `python stun_probe.py 47474` → vnější port `P`.
2. Na veřejné adrese: `python3 udp_probe.py <veřejná adresa NATu> 47474 20 linux P`
3. Za NATem (do pár sekund): `python udp_probe.py <adresa serveru> 47474 16 windows 47474`

Výsledek prvního měření je v `docs/spec/design.md` u kroku M1c.
