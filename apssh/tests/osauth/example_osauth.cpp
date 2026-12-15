// @component osauth-tests
// @purpose   Prekladany priklad ze stranky docs/api/osauth.md: overeni hesla testovacim overovacem pres port PasswordVerifier.
// @depends   osauth
#include <doctest.h>

#include <ithaca/osauth/password_verifier.h>
#include <ithaca/osauth/test_password_verifier.h>

#include <string_view>

using namespace ithaca;

namespace {

// Kod nad portem nevi, ktery overovac dostal.
bool passwordIsValid(osauth::PasswordVerifier& verifier, std::string_view typed) {
    const crypto::SecretBytes password(crypto::ByteView(reinterpret_cast<const uint8_t*>(typed.data()), typed.size()));
    return verifier.verify(password).verdict == osauth::Verdict::Accepted;
}

}  // namespace

TEST_CASE("osauth: priklad ze stranky") {
    osauth::TestPasswordVerifier verifier("heslo-jen-pro-test");
    CHECK(passwordIsValid(verifier, "heslo-jen-pro-test"));
    CHECK_FALSE(passwordIsValid(verifier, "neco-jineho"));
}
