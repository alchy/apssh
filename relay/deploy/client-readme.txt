apssh {version} and apchat {apchat_version} for {system}
==========================================================

This package holds two programs side by side:

  {program}    connects two of your devices (test connection, a command or
               a terminal on another device, a window in the browser)
  {apchat}   chat between your devices: notes of your account delivered to
               all of them (its own window in the browser)

Both go through a relay. The relay sees only encrypted data: trust between the
devices rests on device keys and on the device list signed by your account
key, not on the relay.

Built from the sources:
  apssh   ithaca-lib library, commit {commit}
          https://github.com/alchy/ithaca-lib/tree/{commit}/examples/apssh
  apchat  apssh repository, commit {apchat_commit}
          (with the same ithaca-lib commit)
          https://github.com/alchy/apssh/tree/{apchat_commit}/apchat

Requirements:
{requirements}

WARNING - where these programs came from
  You probably downloaded this file from the relay's page. By design the
  apssh relay is untrusted, so it could have replaced the programs. The
  SHA-256 checksum on that page only protects against transfer damage, not
  against substitution. Only a source outside the relay gives certainty:
  your own build from the sources (links above), later a publisher signature
  made with a key that is not on the server.

Where the programs keep their profiles (device key, account, history):
  apssh   {profile_apssh}
  apchat  {profile_apchat}
  The two programs are two separate devices of your account (each has its
  own key and lock), so they run side by side. ITHACA_CONFIG_DIR=<folder>
  moves both (apchat then uses <folder>{separator}apchat); --profile <folder> picks
  any other folder. "status" prints the folder in use.

==========================================================================
apchat - English
==========================================================================

1. Start
   {apchat_start}
   The window opens in your browser (a local service on 127.0.0.1). The
   console shows the link; it carries a session token - do not share it.
   Quit with Ctrl+C or by closing the console.

2. Add this device to your account (or register)
   In the window: enter the relay name (it is on the page you downloaded
   from), your account e-mail and a device name, then follow the steps:
   the six-digit code from the authenticator on your phone, then compare
   the pairing code. Approve the request on a device that already is in
   the account (in its apchat window, or "{program} approve").
   No account yet? Choose "Create a new one": open the link in the e-mail,
   compare the code, scan the QR code with the authenticator on your phone
   and enter the six-digit code.

3. Second computer
   Unpack the same package there, start apchat and add it to the account
   (step 2); approve it in the window of the first computer.

4. Send a note
   Open "Me (notes)", type and press Enter. The note goes to all your apchat
   devices; a device that is offline gets it when it comes back. The tick
   shows delivery.

   Command line instead of the window: {apchat_cli} --help

==========================================================================
apchat - česky
==========================================================================

1. Spuštění
   {apchat_start_cs}
   Okno se otevře v prohlížeči (místní služba na 127.0.0.1). Konzole ukáže
   odkaz; nese token sezení - nesdílejte ho. Konec klávesami Ctrl+C nebo
   zavřením konzole. Česky: přepněte jazyk v nastavení okna, nebo spusťte
   s --lang cs.

2. Přidání zařízení k účtu (nebo založení účtu)
   V okně zadejte jméno relay (je na stránce, odkud jste stahovali),
   e-mail účtu a jméno zařízení a pokračujte podle kroků: šestimístný kód
   z autentikátoru v telefonu, pak porovnání párovacího kódu. Žádost
   schvalte na zařízení, které už v účtu je (v jeho okně apchat, nebo
   "{program} approve").
   Ještě nemáte účet? Zvolte „Vytvořit nový": otevřete odkaz v e-mailu,
   porovnejte kód, naskenujte QR kód autentikátorem v telefonu a zadejte
   šestimístný kód.

3. Druhý počítač
   Rozbalte tam stejný balíček, spusťte apchat a přidejte ho k účtu
   (krok 2); schvalte ho v okně prvního počítače.

4. Poslat poznámku
   Otevřete „Já (Poznámky)", napište text a stiskněte Enter. Poznámka
   dojde na všechna vaše zařízení apchat; zařízení, které je offline, ji
   dostane po návratu. Doručení ukáže značka u zprávy.

   Příkazová řádka místo okna: {apchat_cli} --help

==========================================================================
apssh
==========================================================================

The window in the browser:
  {program} gui
      starts a local service on 127.0.0.1 and opens your browser; everything
      below can be done there. Quit with Ctrl+C. The printed link carries a
      session token - do not share it.

Language: English by default; for Czech add --lang cs (remembered in the
profile) or set APSSH_LANGUAGE=cs.

Command line (the relay name is on the page you downloaded from):

  {program} status
      profile, account and connection state

  First device - create the account:
  {program} --relay <relay> --name <device-name> register <e-mail>
      open the link in the e-mail, compare the code, scan the QR code with the
      authenticator on your phone and enter the six-digit code

  Another device - add it to the account:
  {program} --relay <relay> --name <device-name> device-add <e-mail>
      and on the first device:
  {program} approve
      the pairing codes on both devices must match

  Connection between devices (test):
  {program} listen                                 on one device
  {program} connect <device-name> --size 1048576   on the other

  Command on another device of the account:
  {program} listen --allow-exec                    on the target
  {program} exec <device-name> -- hostname         on the caller
  {program} shell <device-name>                    interactive terminal, like ssh
      End it with exit, or type ~. at the start of a line.
      At start listen asks for an access password of your choice (at least
      6 characters). It is not your system password or PIN and it is kept
      only in memory.
      WARNING: --allow-exec lets the other devices of your account run
      commands on this computer under the account running listen - after
      entering that access password. The permission lasts while listen runs
      (or until exec --end-access). Without --allow-exec listen refuses
      remote commands.
      "apssh gui" asks for the same kind of password in the terminal at start;
      the web page asks for it too.

  {program} --help lists all commands.

Licences
  apssh contains libssh (LGPL-2.1, compiled in; texts in licenses/libssh:
  COPYING, BSD, AUTHORS). Both programs contain Mbed TLS (Apache-2.0),
  nlohmann/json (MIT) and KCP (MIT) - texts in licenses/. apchat does not
  contain libssh.
  You can build apssh with your own version of libssh from the sources at
  commit {commit}:
    git clone https://github.com/alchy/ithaca-lib.git
    cd ithaca-lib
    git checkout {commit}
    (replace the sources in 3rd-party/libssh with your own libssh version; the
     list of compiled libssh files is in cmake/ThirdParty.cmake)
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DITHACA_LIB_WITH_APSSH=ON
          -DITHACA_LIB_WITH_APSSH_SSH=ON -DITHACA_LIB_WITH_GUI=OFF
          -DITHACA_LIB_WITH_AUDIO=OFF -DITHACA_LIB_WITH_MIDI=OFF
          -DITHACA_LIB_WITH_VIEW3D=OFF -DITHACA_LIB_BUILD_TESTS=OFF
    cmake --build build --target apssh
  The program appears in build/examples/apssh/. On Linux the build needs the
  PAM headers (e.g. libpam0g-dev / pam-devel).
  apchat from the sources at commit {apchat_commit}:
    git clone https://github.com/alchy/apssh.git
    cd apssh
    git checkout {apchat_commit}
    git submodule update --init deps/ithaca-lib
    cmake -S apchat -B build-apchat -DCMAKE_BUILD_TYPE=Release
          -DAPCHAT_BUILD_TESTS=OFF
    cmake --build build-apchat --target apchat
