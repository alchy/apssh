apssh {version} pro {system}
=================================

apssh spojí dvě vaše zařízení přes relay. Relay vidí jen šifrovaná data:
důvěru mezi zařízeními nesou klíče zařízení a seznam zařízení podepsaný
klíčem účtu, ne relay.

Sestaveno ze zdrojů knihovny ithaca-lib, commit {commit}:
  https://github.com/alchy/ithaca-lib/tree/{commit}/examples/apssh

POZOR – odkud program máte
  Tento soubor jste nejspíš stáhli ze stránky relay. Relay je podle návrhu
  apssh nedůvěryhodný, a tak mohl podvrhnout i program. Kontrolní součet
  SHA-256 na téže stránce chrání jen proti poškození při přenosu, ne proti
  podvrhu. Jistotu dá jen zdroj mimo relay: vlastní sestavení ze zdrojů
  (odkaz výše), později podpis vydavatele klíčem, který na serveru neleží.

Základní použití (jméno relay najdete na stránce, odkud jste program stáhli):

  {program} status
      profil, účet a stav spojení

  První zařízení – založení účtu:
  {program} --relay <relay> --name <jméno-zařízení> register <e-mail>
      v e-mailu otevřete odkaz, porovnejte kód, naskenujte QR kód
      autentikátorem v telefonu a zadejte šestimístný kód

  Další zařízení – přidání k účtu:
  {program} --relay <relay> --name <jméno-zařízení> device-add <e-mail>
      a na prvním zařízení:
  {program} approve
      párovací kódy na obou zařízeních se musí shodovat

  Spojení mezi zařízeními (zkouška):
  {program} listen                                 na jednom zařízení
  {program} connect <jméno-zařízení> --size 1048576   na druhém

  {program} bez argumentů vypíše všechny příkazy.

Profil zařízení (klíč zařízení, účet) leží ve výchozí složce uživatele;
jinou složku určí --profile <složka>. Jedna složka = jedno zařízení.
