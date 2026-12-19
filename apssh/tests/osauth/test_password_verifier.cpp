// @component osauth-tests
// @purpose   Test overeni hesla uctu: ucet procesu, prazdne heslo u adapteru systemu, testovaci overovac. Skutecne heslo se nepouziva.
// @depends   osauth
#include <doctest.h>

#include <ithaca/osauth/password_verifier.h>
#include <ithaca/osauth/test_password_verifier.h>

#include <string>
#include <string_view>

using namespace ithaca;

namespace {

crypto::SecretBytes secret(std::string_view text) {
    return crypto::SecretBytes(crypto::ByteView(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

}  // namespace

TEST_CASE("osauth: ucet procesu ma jmeno") {
    const Result<osauth::Account> account = osauth::currentAccount();
    REQUIRE(account.ok());
    CHECK_FALSE(account.value().name.empty());
    CHECK(account.value().qualifiedName().find(account.value().name) != std::string::npos);
    osauth::Account plain{"tomas", ""};
    CHECK(plain.qualifiedName() == "tomas");
    osauth::Account windows{"tomas", "PC"};
    CHECK(windows.qualifiedName() == "PC\\tomas");
}

TEST_CASE("osauth: adapter systemu odmitne prazdne heslo, aniz se systemu zepta") {
    const std::unique_ptr<osauth::PasswordVerifier> verifier = osauth::systemPasswordVerifier();
    REQUIRE(verifier != nullptr);
    CHECK_FALSE(verifier->testOnly());
    const std::string adapter = verifier->adapterName();
    CHECK((adapter == "windows_logon" || adapter == "pam" || adapter == "none"));
    CHECK(osauth::systemPasswordVerifierAvailable() == (adapter != "none"));
    const osauth::VerifyResult empty = verifier->verify(crypto::SecretBytes());
    CHECK(empty.verdict == osauth::Verdict::Rejected);
    CHECK(empty.reason == "empty_password");
    // Nulovy bajt a prilis dlouhe heslo (> 4096 B) se odmitnou jeste pred volanim OS (nezapocitavaji se do zamceni uctu).
    if (adapter != "none") {
        const std::string with_nul = std::string("abc") + '\0' + "def";
        const osauth::VerifyResult nul_res = verifier->verify(secret(with_nul));
        CHECK(nul_res.verdict == osauth::Verdict::Rejected);
        CHECK(nul_res.reason == "bad_password");
        const std::string too_long(4097, 'a');
        const osauth::VerifyResult long_res = verifier->verify(secret(too_long));
        CHECK(long_res.verdict == osauth::Verdict::Rejected);
        CHECK(long_res.reason == "bad_password");
    }
    // Pozn.: platne neprazdne heslo se tu adapteru systemu zamerne nedava - kazdy pokus je skutecny
    // pokus o prihlaseni k uctu, pod kterym testy bezi.
}

TEST_CASE("osauth: testovaci overovac prijme jen sve heslo a hlasi, ze je testovaci") {
    osauth::TestPasswordVerifier verifier("zkusebni-heslo");
    CHECK(verifier.testOnly());
    CHECK(std::string(verifier.adapterName()) == "test");
    CHECK(verifier.verify(secret("zkusebni-heslo")).verdict == osauth::Verdict::Accepted);
    const osauth::VerifyResult wrong = verifier.verify(secret("jine"));
    CHECK(wrong.verdict == osauth::Verdict::Rejected);
    CHECK(wrong.reason == "bad_password");
    CHECK(verifier.verify(secret("zkusebni-hesl")).verdict == osauth::Verdict::Rejected);
    CHECK(verifier.verify(crypto::SecretBytes()).reason == "empty_password");
    verifier.setUnavailable(true);
    const osauth::VerifyResult unavailable = verifier.verify(secret("zkusebni-heslo"));
    CHECK(unavailable.verdict == osauth::Verdict::Unavailable);
    CHECK(unavailable.reason == "system_error");
    CHECK(verifier.calls() == 5);
    CHECK(std::string(osauth::verdictName(osauth::Verdict::Accepted)) == "accepted");
    CHECK(std::string(osauth::verdictName(osauth::Verdict::Rejected)) == "rejected");
    CHECK(std::string(osauth::verdictName(osauth::Verdict::Unavailable)) == "unavailable");
}
