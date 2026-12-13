apssh {version} pro {system}
=================================

apssh spojí dvě vaše zařízení přes relay. Relay vidí jen šifrovaná data:
důvěru mezi zařízeními nesou klíče zařízení a seznam zařízení podepsaný
klíčem účtu, ne relay.

Sestaveno ze zdrojů knihovny ithaca-lib, commit {commit}:
  https://github.com/alchy/ithaca-lib/tree/{commit}/examples/apssh

Požadavky:
{requirements}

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

  Příkaz na jiném zařízení účtu:
  {program} listen --allow-exec                    na cíli
  {program} exec <jméno-zařízení> -- hostname      na volajícím
      POZOR: --allow-exec povoluje ostatním zařízením vašeho účtu spouštět
      na tomto počítači příkazy pod účtem, pod kterým běží listen – po
      zadání hesla tohoto účtu OS. Povolení platí, dokud listen běží (nebo
      do exec --end-access). Bez --allow-exec listen vzdálené příkazy odmítne.

  {program} bez argumentů vypíše všechny příkazy.

Profil zařízení (klíč zařízení, účet) leží ve výchozí složce uživatele;
jinou složku určí --profile <složka>. Jedna složka = jedno zařízení.

Licence
  Program obsahuje zakompilovanou knihovnu libssh (LGPL-2.1, texty ve složce
  licenses/libssh: COPYING, BSD, AUTHORS), dále Mbed TLS (Apache-2.0) a
  nlohmann/json (MIT) – texty v licenses/.
  Program si můžete sestavit s vlastní verzí libssh ze zdrojů na commitu
  {commit}:
    git clone https://github.com/alchy/ithaca-lib.git
    cd ithaca-lib
    git checkout {commit}
    (nahraďte zdroje v 3rd-party/libssh vlastní verzí libssh; seznam
     překládaných souborů libssh je v cmake/ThirdParty.cmake)
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DITHACA_LIB_WITH_APSSH=ON
          -DITHACA_LIB_WITH_APSSH_SSH=ON -DITHACA_LIB_WITH_GUI=OFF
          -DITHACA_LIB_WITH_AUDIO=OFF -DITHACA_LIB_WITH_MIDI=OFF
          -DITHACA_LIB_WITH_VIEW3D=OFF -DITHACA_LIB_BUILD_TESTS=OFF
    cmake --build build --target apssh
  Program vznikne v build/examples/apssh/. Na Linuxu je k překladu potřeba
  hlavičky PAM (např. libpam0g-dev / pam-devel).
