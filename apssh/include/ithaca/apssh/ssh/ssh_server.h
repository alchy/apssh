// @component apssh_ssh
// @purpose   Server SSH nad proudem ByteStream (cil vzdaleneho pristupu): klic hostitele z uvodni vymeny, prihlaseni povolenim nebo heslem uctu OS, `exec` s vystupem a navratovym kodem.
// @depends   core, log, osauth, ap_secure
// @thread    worker
//
// Jedno spojeni = jedno volani serveConnection() na vlastnim vlakne volajiciho (fasada ma vlakno
// na prichozi relaci). Funkce blokuje do konce spojeni; skoncit ji z jineho vlakna jde zavrenim
// proudu (ByteStream::close).
//
// Prubeh:
//   1. Uvodni vymena pred SSH (docs/protocols/apssh-ssh.md): volajici posle znacku a
//      verzi, cil odpovi stavem a verejnym klicem hostitele. Tim je klic hostitele svazany s
//      overenou relaci mezi zarizenimi - volajici pak v SSH trva na presne tomto klici.
//   2. SSH (libssh): vymena klicu, prihlaseni, kanaly. Jmeno uzivatele v SSH se ignoruje - ucet
//      je vzdy ten, pod kterym bezi program.
//   3. Prihlaseni: ma-li volajici zarizeni povoleni (AccessControl), projde metoda `none`. Jinak
//      `keyboard-interactive` s jednou vyzvou na heslo uctu OS; heslo overi PasswordVerifier.
//      Spravne heslo = povoleni pro zarizeni. Spatne heslo se pocita (3 = blokace 15 min) a
//      odpoved se zdrzi o `failure_delay_ms`.
//   4. Kanal `session`: zadost `exec` preda prikaz portu CommandRunner (stdout / stderr zvlast,
//      vstup, navratovy kod); `pty-req` + `shell` spusti interaktivni shell na pseudoterminalu
//      (s `window-change`); subsystem `access-end@apssh` rusi povoleni volajiciho. Jine zadosti
//      (env, sftp, presmerovani) server odmita.
//
// Heslo: zije jen v odpovedi SSH a v crypto::SecretBytes po dobu overeni; nikam se nepise.
// Log (je-li `logger`): ssh_started, ssh_authentication_requested, ssh_authenticated,
// ssh_authentication_failed, access_granted, access_ended, access_blocked, channel_opened,
// exec_started, exec_finished, channel_closed (katalog aplikace ssh_events.h).
// Prikaz ani jeho vystup se neloguji. NENI RT-SAFE.
#pragma once

#include <ithaca/ap/secure/types.h>
#include <ithaca/apssh/ssh/access_control.h>
#include <ithaca/apssh/ssh/byte_stream.h>
#include <ithaca/apssh/ssh/command_runner.h>
#include <ithaca/apssh/ssh/host_key.h>
#include <ithaca/core/result.h>
#include <ithaca/log/log.h>
#include <ithaca/osauth/password_verifier.h>

#include <cstdint>
#include <functional>
#include <string>

namespace ithaca::apssh::ssh {

// Jmeno subsystemu, kterym volajici rusi sve povoleni.
inline constexpr const char* kAccessEndSubsystem = "access-end@apssh";

struct ServerConfig {
    // Povinne: klic hostitele, povoleni a pokusy, overovac hesla. Musi prezit volani.
    const HostKey*            host_key = nullptr;
    AccessControl*            access = nullptr;
    osauth::PasswordVerifier* verifier = nullptr;
    // `exec`: bez povoleni (vychozi) cil odmitne uz uvodni vymenu; s povolenim je `runner` povinny.
    bool                      allow_exec = false;
    CommandRunner*            runner = nullptr;

    ap::secure::DeviceId  peer_device_id{};   // volajici zarizeni (overil apssh obal)
    ap::secure::SessionId session_id{};       // do logu
    std::string       account;            // jmeno uctu do vyzvy a klic pocitani pokusu
    log::Logger*      logger = nullptr;

    int handshake_timeout_ms = 30000;     // uvodni vymena a jednotlive kroky SSH
    int authentication_timeout_ms = 120000;   // od zacatku SSH po prihlaseni (cas na zadani hesla)
    int idle_timeout_ms = 60000;          // prihlasene spojeni bez prikazu (bez kanalu, nebo s kanalem bez exec)
    int failure_delay_ms = 1000;          // zdrzeni odpovedi po spatnem hesle
    int max_failed_requests = 6;          // tolik neuspesnych zadosti o prihlaseni ukonci spojeni

    // Hodiny (ms od 1. 1. 1970 UTC) a cekani; prazdne = systemove. Testy je nahrazuji.
    std::function<uint64_t()>  clock_ms;
    std::function<void(int)>   sleep_ms;
    // Volitelne zpetne volani okamzite po uspesnem prihlaseni (L-30: uvolneni slotu neovereneho spojeni).
    std::function<void()>      on_authenticated;
};

// Jak spojeni dopadlo.
struct ServerReport {
    Status      status;                   // Ok = spojeni probehlo a skoncilo radne (i bez prihlaseni)
    bool        authenticated = false;
    bool        by_password = false;      // false = povolenim
    int         commands = 0;             // kolik prikazu `exec` se spustilo
    bool        access_ended = false;     // volajici zrusil sve povoleni
};

// Obslouzi jedno spojeni nad proudem; proud nakonec zavre. Chyba v `status`: InvalidArgument
// (konfigurace), Format (protejsek nemluvi uvodni vymenou), Unsupported (verze nebo `exec` neni
// povolen), Timeout, Io (spojeni spadlo), VerificationFailed (volajici se neprihlasil).
ServerReport serveConnection(ByteStream& stream, const ServerConfig& config);

}  // namespace ithaca::apssh::ssh
