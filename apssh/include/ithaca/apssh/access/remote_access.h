// @component apssh_access
// @purpose   Vzdaleny pristup nad fasadou zarizeni: AccessService (cil - prijima relace SSH, klic hostitele a pokusy drzi v profilu, pri odvolani zarizeni z uctu okamzite ukonci relace i povoleni) a RemoteConnection / exec (volajici).
// @depends   core, osauth, apssh_ssh, ap_device
// @thread    any
//
// Spojuje fasadu zarizeni (ap_device: relace mezi zarizenimi uctu) s SSH nad proudem
// (apssh_ssh). Relace vzdaleneho pristupu ma jmeno aplikace "apssh".
//
//   Cil (pocitac, na kterem se prikazy vykonavaji):
//     auto service = access::AccessService::open(*device, {.allow_exec = true});
//     // u udalosti IncomingSession s application == access::kApplication:
//     service.value()->serve(device->acceptIncoming(incoming.session_id).take());
//
//   Volajici:
//     access::ConnectOptions options;
//     options.password = [](const ssh::PasswordRequest&) { return askUser(); };   // jen kdyz cil heslo chce
//     auto done = access::exec(*device, target_id, {.command = "hostname"}, options);
//     // done.value().result.exit_status, .output, .error_output
//
// Co sluzba drzi v profilu (soukrome soubory, jen ucet vlastnika):
//   apssh.ssh_host_key       soukromy klic hostitele SSH (Ed25519); vznikne pri prvnim otevreni
//   apssh.ssh_attempts.json  pocitadla spatnych hesel a blokace (prezije restart)
// Povoleni pristupu (kdo uz heslo zadal) je JEN V PAMETI sluzby - konci odvolanim, odebranim
// zarizeni z uctu nebo koncem sluzby.
//
// Vychozi stav je ZAKAZANO: bez `allow_exec` cil kazdou relaci vzdaleneho pristupu odmitne.
// Vlakna: sluzba ma jedno vlakno na prichozi relaci; metody smi volat libovolne vlakno.
// RemoteConnection obsluhuje jedno vlakno. NENI RT-SAFE.
#pragma once

#include <ithaca/ap/device/device.h>
#include <ithaca/apssh/ssh/access_control.h>
#include <ithaca/apssh/ssh/byte_stream.h>
#include <ithaca/apssh/ssh/command_runner.h>
#include <ithaca/apssh/ssh/ssh_client.h>
#include <ithaca/core/result.h>
#include <ithaca/osauth/password_verifier.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace ithaca::apssh::access {

// Jmeno aplikace relace vzdaleneho pristupu (pole `application` zpravy `connect`).
inline constexpr const char* kApplication = "apssh";
// Realm, ve kterem se zarizeni apssh registruje (vlastni ucty, oddelene od jinych aplikaci).
inline constexpr const char* kRealm = "apssh";
// Soubory sluzby ve slozce profilu.
inline constexpr const char* kHostKeyFile = "apssh.ssh_host_key";
inline constexpr const char* kAttemptsFile = "apssh.ssh_attempts.json";

// M-23: Vynuti soukromou slozku profilu (0700 / chraneny Windows DACL, bez koncoveho symlinku) a
// soukroma prava (0600 / chraneny Windows DACL, bez symlinku) na vsech existujicich souborech profilu
// (ap.json, ap.log, ap.device.json, ap.device_keys, ap.user_key.wrapped, ap.device_list.cbor,
// apssh.ssh_host_key, apssh.ssh_attempts.json). Selze fail-closed, pokud je cesta symlink nebo
// prava nejde zabezpecit.
Status secureProfileDirectory(const std::string& directory);

// Overi, ze slozku profilu nema zamcenou jiny proces (ap.lock). Chyba: Busy, Io.
Status probeProfileUnlocked(const std::string& directory);

// ---- Cil ----------------------------------------------------------------------------------------------

// Nejmensi delka pristupoveho hesla apssh ve znacich (kodovych bodech) a nejvetsi delka v bajtech (L-30: min 8 znaku).
inline constexpr size_t kAccessPasswordMin = 8;
inline constexpr size_t kAccessPasswordMaxBytes = 4096;

// Pristupove heslo apssh: vlastni heslo, ktere si majitel cile zvoli po startu programu a ktere pak
// volajici zarizeni zadava pred prvnim prikazem. Neni to heslo ani PIN operacniho systemu. Zije jen
// v pameti procesu (nikam se neuklada); po restartu se zadava znovu. Dokud neni nastavene, verify()
// vraci Unavailable. Vlakna: vsechny metody smi volat libovolne vlakno.
class AccessPassword final : public osauth::PasswordVerifier {
public:
    const char* adapterName() const noexcept override { return "apssh_password"; }
    // false = heslo ma mene nez kAccessPasswordMin znaku, vice nez kAccessPasswordMaxBytes bajtu
    // nebo obsahuje nulovy bajt (puvodni zustava).
    bool set(crypto::SecretBytes password);
    bool isSet() const;
    osauth::VerifyResult verify(const crypto::SecretBytes& password) override;

private:
    mutable std::mutex  mutex_;
    crypto::SecretBytes password_;
};

class AccessService {
public:
    struct Options {
        bool allow_exec = false;                          // vychozi: vzdalene prikazy zakazane
        // Overovac hesla; prazdne = overovac operacniho systemu (osauth::systemPasswordVerifier).
        // Testovaci overovac (testOnly()) sem smi dat jen test.
        std::shared_ptr<osauth::PasswordVerifier> verifier;
        // Spoustec prikazu; prazdne = shell uctu (ssh::shellCommandRunner).
        std::shared_ptr<ssh::CommandRunner>       runner;
        ssh::AccessControl::Options               limits;                  // 3 pokusy, eskalujici blokace
        int                                       failure_delay_ms = 1000; // zdrzeni po spatnem hesle
        size_t                                    max_connections = 16;    // soubezne relace vzdaleneho pristupu
        size_t                                    max_unauthenticated_per_device = 2;   // L-30: max soubeznych neoverenych handshaku z 1 DeviceId
        int                                       open_timeout_ms = 30000; // otevreni relace a kroky SSH
    };
    struct Info {
        std::string account;                 // ucet, pod kterym se prikazy vykonavaji ("PC\tomas")
        std::string host_key_fingerprint;    // "SHA256:..."
        bool        allow_exec = false;
        std::string verifier;                // jmeno adapteru ("windows_logon", "pam", "none", "test")
        bool        verifier_available = false;
        bool        verifier_test_only = false;
        size_t      connections = 0;         // prave obsluhovane relace
    };
    struct Grant {
        ap::secure::DeviceId device_id{};
        uint64_t         granted_at_ms = 0;
        uint64_t         last_used_at_ms = 0;
    };

    // Otevre sluzbu nad profilem zarizeni: nacte nebo vytvori klic hostitele, nacte stav pokusu a
    // zaregistruje callback odvolani zarizeni na `device`. `device` musi sluzbu prezit.
    // Chyba: Io (soubory profilu), Format (poskozeny klic hostitele), Internal (ucet procesu).
    static Result<std::unique_ptr<AccessService>> open(ap::device::Device& device, Options options);
    ~AccessService();
    AccessService(const AccessService&) = delete;
    AccessService& operator=(const AccessService&) = delete;

    Info info() const;
    // Zapne / vypne spousteni prikazu. Vypnuti odvola vsechna povoleni (jako revokeAll) a zavre
    // bezici relace - po novem zapnuti chce cil od kazdeho zarizeni znovu heslo.
    void setAllowExec(bool allow);

    // Prevezme prijatou relaci (Device::acceptIncoming) a obslouzi ji ve vlastnim vlakne.
    // Explicitne overi, ze protejsek patri do podepsaneho seznamu zarizeni vlastniho uctu.
    // Chyba: InvalidArgument (relace neni aplikace "apssh"), VerificationFailed (protejsek neni
    // v seznamu zarizeni vlastniho uctu), Busy (prilis mnoho relaci; relace se zavre), Io (vlakno).
    Status serve(std::unique_ptr<ap::device::Session> session);

    // Obslouzi jiz overeny proud bajtu (napr. pametovy proud v C++ testech) ve vlastnim vlakne
    // sluzby se stejnou spravou povoleni, limitu i okamziteho odvolani.
    Status serveStream(std::unique_ptr<ssh::ByteStream> stream, const ap::secure::DeviceId& peer_device_id,
                       const ap::control::Id16& session_id = {});

    // Zarizeni, ktera maji povoleni (uz zadala heslo).
    std::vector<Grant> grants() const;
    // Odvola povoleni zarizeni a zavre jeho bezici relace. true = povoleni existovalo.
    bool   revoke(const ap::secure::DeviceId& device_id);
    size_t revokeAll();
    // Oreze povoleni a bezici spojeni na zarizeni, ktera zustala v uctu (`remaining`).
    // Pokud je `remaining` prazdne (AccountLost), zrusi vsechna povoleni a zavre vsechna spojeni.
    // Jinak odvola povoleni a zavre ziva spojeni zarizeni, ktera v `remaining` chybi
    // (zaloguje AccessEnded s duvodem "account_revoked"). Vraci pocet dotcenych zarizeni / povoleni.
    size_t pruneToAccountDevices(std::span<const ap::secure::DeviceId> remaining);

    // Odregistruje callback na `device`, zavre vsechny relace a pocka na jejich vlakna.
    // Dalsi serve() vraci Busy.
    void shutdown();

private:
    struct Impl;
    explicit AccessService(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

// ---- Volajici -----------------------------------------------------------------------------------------

struct ConnectOptions {
    int                   timeout_ms = 30000;   // otevreni relace a kroky SSH
    ssh::PasswordProvider password;             // prazdne = heslo neni k dispozici (projde jen povoleni)
    int                   max_password_attempts = 3;
};

// Spojeni SSH s cilovym zarizenim (relace "apssh" + SSH nad ni). Chyby open(): chyby
// Device::connectTo a Session::waitOpen (cil neni online, neni v seznamu zarizeni) a chyby
// ssh::ClientConnection::open (texty "policy_denied", "password_required", "bad_password",
// "blocked:<s>", "verifier_unavailable", "host_key_mismatch").
class RemoteConnection {
public:
    static Result<std::unique_ptr<RemoteConnection>> open(ap::device::Device& device, const ap::secure::DeviceId& target,
                                                          const ConnectOptions& options);
    ~RemoteConnection();
    RemoteConnection(const RemoteConnection&) = delete;
    RemoteConnection& operator=(const RemoteConnection&) = delete;

    ssh::ClientConnection& ssh() noexcept;
    void                   close();

private:
    struct Impl;
    explicit RemoteConnection(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

struct ExecOutcome {
    ssh::ExecResult result;
    bool            used_password = false;      // cil chtel heslo (jinak proslo povoleni)
    std::string     host_key_fingerprint;
};

// Jeden prikaz na cilovem zarizeni: spojeni, prihlaseni, prikaz, konec spojeni.
Result<ExecOutcome> exec(ap::device::Device& device, const ap::secure::DeviceId& target, const ssh::ExecRequest& request,
                         const ConnectOptions& options);
// Zrusi na cili povoleni tohoto zarizeni. Kdyz povoleni neexistuje, nic se nedeje (Ok).
Status endAccess(ap::device::Device& device, const ap::secure::DeviceId& target, int timeout_ms = 30000);

}  // namespace ithaca::apssh::access
