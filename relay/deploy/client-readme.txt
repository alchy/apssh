apssh {version} for {system}
=================================

apssh connects two of your devices through a relay. The relay sees only
encrypted data: trust between the devices rests on device keys and on the
device list signed by your account key, not on the relay.

Built from the sources of the ithaca-lib library, commit {commit}:
  https://github.com/alchy/ithaca-lib/tree/{commit}/examples/apssh

Requirements:
{requirements}

WARNING - where this program came from
  You probably downloaded this file from the relay's page. By design the
  apssh relay is untrusted, so it could have replaced the program. The
  SHA-256 checksum on that page only protects against transfer damage, not
  against substitution. Only a source outside the relay gives certainty:
  your own build from the sources (link above), later a publisher signature
  made with a key that is not on the server.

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

The device profile (device key, account) lives in the user's default folder;
--profile <folder> selects another one. One folder = one device.

Licences
  The program contains libssh (LGPL-2.1, compiled in; texts in
  licenses/libssh: COPYING, BSD, AUTHORS), and also Mbed TLS (Apache-2.0) and
  nlohmann/json (MIT) - texts in licenses/.
  You can build the program with your own version of libssh from the sources
  at commit {commit}:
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
