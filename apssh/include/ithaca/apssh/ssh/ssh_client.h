// @component apssh_ssh
// @purpose   Klient SSH nad proudem ByteStream (volajici): overeni klice hostitele z uvodni vymeny, prihlaseni povolenim nebo heslem uctu OS, `exec`, zruseni povoleni.
// @depends   core, log, crypto, process, ap_secure
// @thread    worker
//
//   auto connection = ssh::ClientConnection::open(stream, config);       // uvodni vymena, SSH, prihlaseni
//   auto result = connection.value()->exec({.command = "hostname"});     // stdout, stderr, navratovy kod
//   connection.value()->close();
//
// Klic hostitele: cil ho posle v uvodni vymene uvnitr overene relace mezi zarizenimi; klient pri
// vymene klicu SSH prijme jen presne tento klic (jinak VerificationFailed). Soubory known_hosts
// ani konfigurace ssh se nectou.
// Heslo: cil ho chce jen pri prvnim spojeni zarizeni (pak plati povoleni). Klient si ho vyzada
// zpetnym volanim `password` - az kdyz ho cil opravdu chce - a hned po odeslani ho zahodi
// (crypto::SecretBytes se nuluje). Knihovna heslo neuklada.
//
// Chyby open(): Unsupported (cil vzdalene prikazy nepovoluje, jina verze, nebo heslo na cili
// nejde overit - text "policy_denied" / "verifier_unavailable"), VerificationFailed (klic
// hostitele nesouhlasi - "host_key_mismatch"; heslo chybi - "password_required"; heslo odmitnuto -
// "bad_password"), Busy (dvojice zarizeni x ucet je blokovana - "blocked:<sekund>"), Timeout, Io.
// Vlakna: jeden objekt obsluhuje jedno vlakno; close() smi volat i jine (zavre proud). NENI RT-SAFE.
#pragma once

#include <ithaca/ap/secure/types.h>
#include <ithaca/apssh/ssh/byte_stream.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/log/log.h>
#include <ithaca/process/pty_process.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace ithaca::apssh::ssh {

// Cil chce heslo.
struct PasswordRequest {
    std::string prompt;       // vyzva cile ("Password for PC\tomas: ")
    int         attempt = 1;  // kolikaty pokus v tomto spojeni (od 1)
};
// Vrati heslo (UTF-8), nebo nullopt = uzivatel zadani zrusil.
using PasswordProvider = std::function<std::optional<crypto::SecretBytes>(const PasswordRequest&)>;

struct ClientConfig {
    ap::secure::DeviceId  peer_device_id{};   // cil (do logu)
    ap::secure::SessionId session_id{};       // do logu
    log::Logger*      logger = nullptr;
    PasswordProvider  password;           // prazdne = heslo neni k dispozici (projde jen povoleni)
    int               timeout_ms = 30000; // uvodni vymena a jednotlive kroky SSH
    int               max_password_attempts = 3;
};

// Vychozi mez sbiraneho vystupu jednoho prikazu: 16 MiB.
inline constexpr size_t kDefaultMaxOutputBytes = 16u * 1024u * 1024u;

struct ExecRequest {
    std::string          command;         // text pro shell cile
    std::vector<uint8_t> input;           // posle se na vstup prikazu a vstup se zavre
    int                  timeout_ms = 0;  // mez na cely prikaz; 0 = bez meze
    // Vystup po castech v poradi prichodu (is_stderr rozlisi proud). Prazdne = vystup se sbira
    // do ExecResult.
    std::function<void(std::span<const uint8_t> data, bool is_stderr)> on_output;
    // Mez vystupu sbiraneho do ExecResult (stdout a stderr dohromady, bajty); 0 = bez meze. Co se
    // nevejde, se zahodi (ExecResult::output_truncated), prikaz bezi dal a jeho navratovy kod plati.
    // S on_output se nepouzije.
    size_t max_output_bytes = kDefaultMaxOutputBytes;
    // Volitelne preruseni (napr. SIGINT / SIGTERM v CLI): pri true okamzite ukonci spojeni i prikaz.
    std::function<bool()> cancel;
};

struct ExecResult {
    int                  exit_status = -1;   // navratovy kod prikazu; -1 = cil ho neposlal
    std::string          exit_signal;        // jmeno signalu, kdyz prikaz skoncil signalem
    std::vector<uint8_t> output;             // stdout (bez on_output)
    std::vector<uint8_t> error_output;       // stderr (bez on_output)
    bool                 output_truncated = false;   // vystup presahl ExecRequest::max_output_bytes a byl zkracen
};

// Interaktivni shell. Vsechny funkce vola vlakno, ktere bezi v shell().
struct ShellRequest {
    std::string      term = "xterm-256color";   // TERM pro shell cile
    process::PtySize size;                      // velikost na zacatku
    // Prida do `input`, co uzivatel prave napsal (neceka). false = uzivatel se odpojuje.
    std::function<bool(std::vector<uint8_t>& input)> read_input;
    // Aktualni velikost; pri zmene se posle cili. Prazdne = velikost se nemeni.
    std::function<process::PtySize()> current_size;
    // Vystup terminalu (bajty se sekvencemi VT).
    std::function<void(std::span<const uint8_t> data)> on_output;
};

struct ShellResult {
    int         exit_status = -1;      // navratovy kod shellu; -1 = cil ho neposlal
    std::string exit_signal;
    bool        disconnected = false;  // spojeni ukoncil uzivatel (read_input vratil false)
};

class ClientConnection {
public:
    // Uvodni vymena, SSH a prihlaseni nad proudem (proud musi prezit objekt).
    static Result<std::unique_ptr<ClientConnection>> open(ByteStream& stream, ClientConfig config);
    ~ClientConnection();
    ClientConnection(const ClientConnection&) = delete;
    ClientConnection& operator=(const ClientConnection&) = delete;

    // true = cil chtel heslo; false = proslo povoleni zarizeni.
    bool               usedPassword() const noexcept;
    // Otisk klice hostitele, ktery cil poslal a SSH potvrdilo ("SHA256:...").
    const std::string& hostKeyFingerprint() const noexcept;

    // Spusti prikaz na cili a pocka na konec. Chyba: Io (spojeni spadlo), Timeout (mez prikazu;
    // spojeni se zavre), Unsupported (cil zadost odmitl).
    Result<ExecResult> exec(const ExecRequest& request);
    // Spusti shell na pseudoterminalu cile a preda mu vstup a vystup, dokud neskonci nebo se
    // uzivatel neodpoji. Chyba: Io, Unsupported (cil terminal odmitl).
    Result<ShellResult> shell(const ShellRequest& request);
    // Pozada cil o zruseni povoleni tohoto zarizeni (`access-end@apssh`). Chyba: Io, Unsupported.
    Status endAccess();
    // Radne ukonci SSH a zavre proud. Opakovane volani nic nedela.
    void   close();

private:
    struct Impl;
    explicit ClientConnection(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}  // namespace ithaca::apssh::ssh
