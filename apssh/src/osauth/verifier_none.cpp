// @component osauth
// @purpose   Adapter bez PAM (Linux a macOS, kdyz pri prekladu chybi hlavicky nebo knihovna PAM): overeni hesla neni k dispozici.
// @depends   -
// @thread    any
#include <ithaca/osauth/password_verifier.h>

#include "posix_account.h"

#include <cerrno>

namespace ithaca::osauth {

namespace {

class NoVerifier final : public PasswordVerifier {
public:
    const char*  adapterName() const noexcept override { return "none"; }
    VerifyResult verify(const crypto::SecretBytes& password) override {
        if (password.empty()) return {Verdict::Rejected, "empty_password"};
        return {Verdict::Unavailable, "no_adapter"};
    }
};

}  // namespace

Result<Account> currentAccount() { return detail::posixCurrentAccount(); }

std::unique_ptr<PasswordVerifier> systemPasswordVerifier(SystemVerifierOptions) { return std::make_unique<NoVerifier>(); }

bool systemPasswordVerifierAvailable() noexcept { return false; }

}  // namespace ithaca::osauth
