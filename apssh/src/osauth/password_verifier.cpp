// @component osauth
// @purpose   Spolecna cast overeni hesla: jmena, testovaci overovac.
// @depends   -
// @thread    any
#include <ithaca/osauth/password_verifier.h>
#include <ithaca/osauth/test_password_verifier.h>

namespace ithaca::osauth {

std::string Account::qualifiedName() const { return domain.empty() ? name : domain + "\\" + name; }

const char* verdictName(Verdict verdict) noexcept {
    switch (verdict) {
        case Verdict::Accepted: return "accepted";
        case Verdict::Rejected: return "rejected";
        case Verdict::Unavailable: return "unavailable";
    }
    return "unavailable";
}

TestPasswordVerifier::TestPasswordVerifier(std::string_view expected_password)
    : expected_(crypto::ByteView(reinterpret_cast<const uint8_t*>(expected_password.data()), expected_password.size())) {}

VerifyResult TestPasswordVerifier::verify(const crypto::SecretBytes& password) {
    calls_.fetch_add(1);
    if (unavailable_.load()) return {Verdict::Unavailable, "system_error"};
    if (password.empty()) return {Verdict::Rejected, "empty_password"};
    if (expected_.empty() || !crypto::constantTimeEqual(expected_.view(), password.view())) return {Verdict::Rejected, "bad_password"};
    return {Verdict::Accepted, "ok"};
}

}  // namespace ithaca::osauth
