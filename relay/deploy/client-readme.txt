apssh {version} and apchat {apchat_version} for {system}
==========================================================

This package holds two programs side by side:

  {program}    connects two of your devices (test connection, a command or
               a terminal on another device, native desktop GUI window)
  {apchat}   chat between your devices and verified contacts (native desktop
               GUI window + isolated apchat-totp-helper enclave process)

Both go through a relay. The relay sees only encrypted data: trust between the
devices rests on device keys and on the device list signed by your account
key, not on the relay.

Built from the sources (applications repository apssh, commit {apps_commit};
both programs over the ithaca-lib library, commit {commit}):
  apssh    https://github.com/alchy/apssh/tree/{apps_commit}/apssh
  apchat   https://github.com/alchy/apssh/tree/{apps_commit}/apchat
  library  https://github.com/alchy/ithaca-lib/tree/{commit}

Requirements:
{requirements}

WARNING - where these programs came from
  You probably downloaded this file from the relay's page. By design the
  relay of the ap protocol is untrusted, so it could have replaced the programs. The
  SHA-256 checksum on that page only protects against transfer damage, not
  against substitution. Only a source outside the relay gives certainty:
  your own build from the sources (links above), later a publisher signature
  made with a key that is not on the server.

Where the programs keep their profiles (device key, account, history):
  apssh   {profile_apssh}
  apchat  {profile_apchat}
  The two programs are two separate devices of your account (each has its
  own key and lock), so they run side by side. ITHACA_CONFIG_DIR=<folder>
  moves both (apssh uses <folder>{separator}apssh, apchat <folder>{separator}apchat);
  --profile <folder> picks any other folder. "status" prints the folder in use.

==========================================================================
apchat - English
==========================================================================

1. Start
   {apchat_start}
   Opens the native desktop GUI window directly (with screen-capture protection
   where supported by the OS and an isolated apchat-totp-helper process for TOTP).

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
   Otevře přímo nativní desktopové okno (s ochranou proti snímání obrazovky,
   kde ji systém podporuje, a s fyzicky odděleným procesem apchat-totp-helper
   pro TOTP trezor). Česky: přepněte jazyk v nastavení okna, nebo spusťte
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

Native desktop GUI window:
  {program} gui
      opens the native desktop GUI window directly (devices, R1/R2 gateway
      pairing wizard, interactive remote command terminal, live route map
      and incoming AccessService control).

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
  apssh uses libssh (LGPL-2.1, bundled as a replaceable shared library next
  to apssh; texts in licenses/libssh: COPYING, BSD, AUTHORS). The programs
  also contain Mbed TLS (Apache-2.0), nlohmann/json (MIT), KCP (MIT), SDL3
  (zlib), Dear ImGui (MIT) and SIL OFL fonts - texts in licenses/. apchat
  and apchat-totp-helper do not contain libssh.
  You can build apssh with your own version of libssh from the sources at
  commit {apps_commit} of the apssh repository:
    git clone https://github.com/alchy/apssh.git
    cd apssh
    git checkout {apps_commit}
    git submodule update --init deps/ithaca-lib
    (replace the sources in apssh/3rd-party/libssh with your own libssh
     version; the list of compiled libssh files is in apssh/cmake/Libssh.cmake)
    cmake -S apssh -B build-apssh -DCMAKE_BUILD_TYPE=Release
          -DAPSSH_BUILD_TESTS=OFF
    cmake --build build-apssh --target apssh
  The program appears in build-apssh/. On Linux the build needs the PAM
  headers (e.g. libpam0g-dev / pam-devel).
  apchat from the same sources (commit {apps_commit}, after the submodule
  step above):
    cmake -S apchat -B build-apchat -DCMAKE_BUILD_TYPE=Release
          -DAPCHAT_BUILD_TESTS=OFF
    cmake --build build-apchat --target apchat apchat-totp-helper
