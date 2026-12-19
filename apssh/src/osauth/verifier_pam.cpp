// @component osauth
// @purpose   Adapter PAM (Linux, macOS): overeni hesla uctu procesu pres pam_authenticate a pam_acct_mgmt.
// @depends   -
// @thread    any
//
// Sluzba PAM je v nastaveni (vychozi "login"). Proces bez prav spravce takto overi jen vlastni
// ucet: pam_unix si na cteni /etc/shadow vola pomocnika unix_chkpwd, ktery jinemu uctu odpovi
// zaporne. Kdyz pomocnik chybi nebo sluzba neexistuje, PAM hlasi chybu sluzby - to je
// Unavailable, ne spatne heslo.
// Odpoved pro PAM se alokuje pres malloc (uvolnuje ji PAM); nase kopie hesla se nikam jinam nekopiruje.
#include <ithaca/osauth/password_verifier.h>

#include "posix_account.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include <security/pam_appl.h>

namespace ithaca::osauth {

namespace {

// Linux-PAM ani OpenPAM nejsou thread-safe; volani pam_* se proto serializuji v ramci procesu.
std::mutex g_pam_mutex;

// Rozhovor PAM: na kazdou vyzvu bez echa odpovi heslem; na vyzvu s echem (jmeno) jmenem uctu.
struct Conversation {
    const crypto::SecretBytes* password = nullptr;
    const std::string*         account = nullptr;
};

char* duplicate(const void* data, size_t size) {
    char* copy = static_cast<char*>(std::malloc(size + 1));
    if (copy == nullptr) return nullptr;
    if (size > 0) std::memcpy(copy, data, size);
    copy[size] = '\0';
    return copy;
}

void freeResponses(pam_response* responses, int count) {
    for (int index = 0; index < count; ++index) {
        if (responses[index].resp != nullptr) {
            crypto::secureZero(responses[index].resp, std::strlen(responses[index].resp));
            std::free(responses[index].resp);
        }
    }
    std::free(responses);
}

int converse(int count, const pam_message** messages, pam_response** responses, void* data) {
    if (count <= 0 || count > PAM_MAX_NUM_MSG || messages == nullptr || responses == nullptr || data == nullptr) return PAM_CONV_ERR;
    const Conversation& conversation = *static_cast<const Conversation*>(data);
    auto* replies = static_cast<pam_response*>(std::calloc(static_cast<size_t>(count), sizeof(pam_response)));
    if (replies == nullptr) return PAM_BUF_ERR;
    for (int index = 0; index < count; ++index) {
        const pam_message* message = messages[index];
        if (message == nullptr) continue;
        if (message->msg_style == PAM_PROMPT_ECHO_OFF) {
            replies[index].resp = duplicate(conversation.password->data(), conversation.password->size());
        } else if (message->msg_style == PAM_PROMPT_ECHO_ON) {
            replies[index].resp = duplicate(conversation.account->data(), conversation.account->size());
        } else {
            continue;   // PAM_ERROR_MSG, PAM_TEXT_INFO: neni co odpovedet
        }
        if (replies[index].resp == nullptr) {
            freeResponses(replies, count);
            return PAM_BUF_ERR;
        }
    }
    *responses = replies;
    return PAM_SUCCESS;
}

VerifyResult resultOf(int code) {
    switch (code) {
        case PAM_SUCCESS: return {Verdict::Accepted, "ok"};
        case PAM_AUTH_ERR:
        case PAM_USER_UNKNOWN:
        case PAM_CRED_INSUFFICIENT: return {Verdict::Rejected, "bad_password"};
        case PAM_MAXTRIES: return {Verdict::Rejected, "account_locked"};
        case PAM_PERM_DENIED: return {Verdict::Rejected, "account_restricted"};
        case PAM_ACCT_EXPIRED:
        case PAM_NEW_AUTHTOK_REQD: return {Verdict::Rejected, "password_expired"};
        default: return {Verdict::Unavailable, "system_error"};   // sluzba, pomocnik, konfigurace
    }
}

class PamVerifier final : public PasswordVerifier {
public:
    explicit PamVerifier(std::string service) : service_(std::move(service)) {}

    const char* adapterName() const noexcept override { return "pam"; }

    VerifyResult verify(const crypto::SecretBytes& password) override {
        if (password.empty()) return {Verdict::Rejected, "empty_password"};
        // Nula uvnitr hesla by PAM heslo zkratila na jiny retezec; prilis dlouhe heslo odmitame hned.
        if (password.size() > 4096 || std::memchr(password.data(), 0, password.size()) != nullptr) {
            return {Verdict::Rejected, "bad_password"};
        }
        const std::string account = detail::posixAccountName();
        if (account.empty() || service_.empty()) return {Verdict::Unavailable, "system_error"};

        const std::lock_guard<std::mutex> lock(g_pam_mutex);
        Conversation conversation{&password, &account};
        pam_conv     conv{};
        conv.conv = &converse;   // Linux-PAM i OpenPAM: zpravy jako pole ukazatelu
        conv.appdata_ptr = &conversation;
        pam_handle_t* handle = nullptr;
        int code = pam_start(service_.c_str(), account.c_str(), &conv, &handle);
        if (code != PAM_SUCCESS || handle == nullptr) return {Verdict::Unavailable, "system_error"};
        code = pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
        if (code == PAM_SUCCESS) code = pam_acct_mgmt(handle, 0);
        pam_end(handle, code);
        return resultOf(code);
    }

private:
    std::string service_;
};

}  // namespace

Result<Account> currentAccount() { return detail::posixCurrentAccount(); }

std::unique_ptr<PasswordVerifier> systemPasswordVerifier(SystemVerifierOptions options) {
    return std::make_unique<PamVerifier>(std::move(options.pam_service));
}

bool systemPasswordVerifierAvailable() noexcept { return true; }

}  // namespace ithaca::osauth
