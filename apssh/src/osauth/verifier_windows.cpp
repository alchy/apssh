// @component osauth
// @purpose   Adapter Windows: ucet procesu (GetUserNameExW) a overeni hesla pres LogonUserW bez prav spravce.
// @depends   -
// @thread    any
//
// LogonUserW s LOGON32_LOGON_NETWORK heslo jen overi (nevznika interaktivni relace, profil se
// nenacita) a nepotrebuje zadne zvlastni opravneni. Vraceny token se hned zavre - proces pod nim
// nic nespousti. Sitove prihlaseni s prazdnym heslem system odmita (zasada "ucty s prazdnym heslem
// jen z konzole"); prazdne heslo navic odmitame sami driv, nez se systemu zeptame.
#include <ithaca/osauth/password_verifier.h>

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>
#define SECURITY_WIN32
#include <security.h>

namespace ithaca::osauth {

namespace {

std::string narrow(const std::wstring& wide) {
    if (wide.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    std::string text(static_cast<size_t>(size > 0 ? size : 0), '\0');
    if (size > 0) WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), text.data(), size, nullptr, nullptr);
    return text;
}

// "DOMENA\jmeno" procesu; prazdne pri chybe.
std::wstring samName() {
    wchar_t buffer[512] = {};
    ULONG   size = 512;
    if (GetUserNameExW(NameSamCompatible, buffer, &size) != 0 && size > 0) return std::wstring(buffer, size);
    // Ucet bez tvaru SAM: aspon jmeno.
    wchar_t plain[512] = {};
    DWORD   plain_size = 512;
    if (GetUserNameW(plain, &plain_size) != 0 && plain_size > 1) return std::wstring(plain, plain_size - 1);
    return {};
}

void splitSam(const std::wstring& sam, std::wstring& domain, std::wstring& name) {
    const size_t slash = sam.find(L'\\');
    if (slash == std::wstring::npos) {
        domain = L".";
        name = sam;
    } else {
        domain = sam.substr(0, slash);
        name = sam.substr(slash + 1);
    }
}

class WindowsVerifier final : public PasswordVerifier {
public:
    const char* adapterName() const noexcept override { return "windows_logon"; }

    VerifyResult verify(const crypto::SecretBytes& password) override {
        if (password.empty()) return {Verdict::Rejected, "empty_password"};
        // Nula uvnitr hesla by LogonUserW heslo zkratila na jiny retezec; prilis dlouhe heslo odmitame hned.
        if (password.size() > 4096 || std::memchr(password.data(), 0, password.size()) != nullptr) {
            return {Verdict::Rejected, "bad_password"};
        }
        const std::wstring sam = samName();
        if (sam.empty()) return {Verdict::Unavailable, "system_error"};
        std::wstring domain;
        std::wstring name;
        splitSam(sam, domain, name);

        // Heslo UTF-8 -> UTF-16 do vlastni pameti, ktera se po pouziti vynuluje.
        const int wide_size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(password.data()),
                                                  static_cast<int>(password.size()), nullptr, 0);
        if (wide_size <= 0) return {Verdict::Rejected, "bad_password"};   // neni platne UTF-8
        std::vector<wchar_t> wide(static_cast<size_t>(wide_size) + 1, L'\0');
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(password.data()),
                            static_cast<int>(password.size()), wide.data(), wide_size);

        HANDLE     token = nullptr;
        const BOOL logged = LogonUserW(name.c_str(), domain.c_str(), wide.data(), LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &token);
        const DWORD code = logged ? ERROR_SUCCESS : GetLastError();
        crypto::secureZero(wide.data(), wide.size() * sizeof(wchar_t));
        if (logged) {
            CloseHandle(token);
            return {Verdict::Accepted, "ok"};
        }
        switch (code) {
            case ERROR_LOGON_FAILURE: return {Verdict::Rejected, "bad_password"};
            case ERROR_ACCOUNT_RESTRICTION:
            case ERROR_INVALID_LOGON_HOURS:
            case ERROR_INVALID_WORKSTATION:
            case ERROR_ACCOUNT_DISABLED:
            case ERROR_LOGON_TYPE_NOT_GRANTED:
            case ERROR_LOGON_NOT_GRANTED: return {Verdict::Rejected, "account_restricted"};
            case ERROR_ACCOUNT_LOCKED_OUT: return {Verdict::Rejected, "account_locked"};
            case ERROR_PASSWORD_EXPIRED:
            case ERROR_PASSWORD_MUST_CHANGE:
            case ERROR_ACCOUNT_EXPIRED: return {Verdict::Rejected, "password_expired"};
            default: return {Verdict::Unavailable, "system_error"};
        }
    }
};

}  // namespace

Result<Account> currentAccount() {
    const std::wstring sam = samName();
    if (sam.empty()) return makeError(ErrorCode::Io, "the system did not report the account of the process");
    std::wstring domain;
    std::wstring name;
    splitSam(sam, domain, name);
    Account account;
    account.name = narrow(name);
    account.domain = domain == L"." ? std::string() : narrow(domain);
    return account;
}

std::unique_ptr<PasswordVerifier> systemPasswordVerifier(SystemVerifierOptions) { return std::make_unique<WindowsVerifier>(); }

bool systemPasswordVerifierAvailable() noexcept { return true; }

}  // namespace ithaca::osauth
