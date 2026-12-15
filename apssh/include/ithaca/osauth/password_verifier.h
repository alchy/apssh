// @component osauth
// @purpose   Overeni hesla uctu operacniho systemu, pod kterym bezi proces: port PasswordVerifier, adapter systemu (Windows LogonUser, Linux a macOS PAM) a informace o uctu.
// @depends   core, crypto
// @thread    any
//
// Vrstva L0 aplikace apssh (ithaca-lib docs/ap/design.md, A2): cil vzdaleneho pristupu overuje heslo
// uctu, pod kterym apssh bezi - prikazy a shell pak bezi pod timtez uctem jako podprocesy. Jineho
// uctu se komponenta nedotyka a proces pod jinym uctem nespousti (to by chtelo prava sluzby).
//
//   auto verifier = osauth::systemPasswordVerifier();
//   osauth::VerifyResult result = verifier->verify(password);    // password = crypto::SecretBytes
//   if (result.verdict == osauth::Verdict::Accepted) ...
//
// Adaptery:
//   Windows  LogonUserW(LOGON32_LOGON_NETWORK) - jen overeni, bez prav spravce i sluzby; vraceny
//            token se hned zavre. Ucet bez hesla neprojde.
//   Linux, macOS  PAM (pam_authenticate + pam_acct_mgmt) se sluzbou z nastaveni (vychozi "login").
//            Stavi se, jen kdyz jsou pri prekladu hlavicky a knihovna PAM; bez nich adapter vraci
//            Unavailable ("no_adapter"). Bez prav spravce overi PAM jen vlastni ucet procesu
//            (pam_unix si na to vola pomocnika unix_chkpwd) - presne to, co komponenta dela.
//
// Heslo se nikam neuklada, neloguje a nepredava podprocesu; docasne kopie (UTF-16 pro Windows,
// odpoved pro PAM) se po pouziti nuluji. Text duvodu je pevny kod bez tajemstvi.
// Vlakna: verify() smi volat libovolne vlakno, i vice zaroven; muze trvat (PAM pri chybe ceka).
// NENI RT-SAFE.
#pragma once

#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>

#include <cstdint>
#include <memory>
#include <string>

namespace ithaca::osauth {

// Ucet, pod kterym bezi proces.
struct Account {
    std::string name;     // jmeno uctu ("tomas")
    std::string domain;   // Windows: jmeno pocitace nebo domeny ("PC-TOMAS", "AzureAD"); jinde prazdne
    // "PC-TOMAS\tomas" nebo "tomas".
    std::string qualifiedName() const;
};

// Ucet procesu. Chyba: Io (system jmeno nevydal).
Result<Account> currentAccount();

enum class Verdict : uint8_t {
    Accepted,     // heslo patri uctu procesu
    Rejected,     // heslo nesouhlasi, nebo se ucet prihlasit nesmi (pocita se jako neuspesny pokus)
    Unavailable,  // overit nejde (chybi adapter, sluzba systemu neodpovida) - neni to pokus
};
// "accepted", "rejected", "unavailable". RT-SAFE.
const char* verdictName(Verdict verdict) noexcept;

struct VerifyResult {
    Verdict     verdict = Verdict::Unavailable;
    // Pevny kod pro log a hlaseni, bez tajemstvi: "ok", "empty_password", "bad_password",
    // "account_restricted", "account_locked", "password_expired", "no_adapter", "system_error".
    std::string reason;
};

// Port: overeni hesla uctu, pod kterym bezi proces.
class PasswordVerifier {
public:
    virtual ~PasswordVerifier() = default;
    // "windows_logon", "pam", "none", "test". RT-SAFE.
    virtual const char* adapterName() const noexcept = 0;
    // true jen u testovaciho overovace (TestPasswordVerifier); kdo ho prijme, ma to ohlasit.
    virtual bool testOnly() const noexcept { return false; }
    // Overi heslo (UTF-8). Prazdne heslo je vzdy Rejected. Chybu hlasi vysledkem.
    virtual VerifyResult verify(const crypto::SecretBytes& password) = 0;
};

struct SystemVerifierOptions {
    std::string pam_service = "login";   // jmeno sluzby PAM (soubor v /etc/pam.d); Windows ho nepouziva
};

// Overovac systemu pro tuto platformu. Nikdy nullptr: kde adapter neni, vraci verify() Unavailable.
std::unique_ptr<PasswordVerifier> systemPasswordVerifier(SystemVerifierOptions options = {});
// Ma tato knihovna adapter systemu (Windows vzdy; jinde podle PAM pri prekladu)? RT-SAFE.
bool systemPasswordVerifierAvailable() noexcept;

}  // namespace ithaca::osauth
