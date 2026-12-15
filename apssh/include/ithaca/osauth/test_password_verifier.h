// @component osauth
// @purpose   TestPasswordVerifier: overovac hesla JEN PRO TESTY - prijima jedno predem dane heslo a systemu se nepta.
// @depends   -
// @thread    any
//
// NEPATRI DO PROGRAMU. Overovac neoveruje ucet operacniho systemu: prijme heslo, ktere dostal v
// konstruktoru. Slouzi testum knihovny (skutecne heslo uzivatele se v testech nikdy nepouziva) a
// nejde zapnout nastavenim, promennou prostredi ani argumentem - jen kodem, ktery vlozi tuto
// hlavicku a objekt vyslovne preda. Kdo ho prijme (apssh_ssh, apssh_access), zapise to do logu.
#pragma once

#include <ithaca/osauth/password_verifier.h>

#include <atomic>
#include <string_view>

namespace ithaca::osauth {

class TestPasswordVerifier final : public PasswordVerifier {
public:
    // `expected_password` = jedine heslo, ktere projde (UTF-8, neprazdne).
    explicit TestPasswordVerifier(std::string_view expected_password);

    const char* adapterName() const noexcept override { return "test"; }
    bool        testOnly() const noexcept override { return true; }
    VerifyResult verify(const crypto::SecretBytes& password) override;

    // true = verify() vraci Unavailable ("system_error"), jako kdyz sluzba systemu neodpovida.
    void setUnavailable(bool unavailable) noexcept { unavailable_.store(unavailable); }
    // Kolikrat se verify() volalo.
    int  calls() const noexcept { return calls_.load(); }

private:
    crypto::SecretBytes expected_;
    std::atomic<bool>   unavailable_{false};
    std::atomic<int>    calls_{0};
};

}  // namespace ithaca::osauth
