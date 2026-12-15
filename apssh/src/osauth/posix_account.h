// @component osauth
// @purpose   Vnitrni: jmeno uctu procesu na POSIX systemech (getpwuid_r), spolecne adapterum PAM a "none".
// @depends   -
// @thread    any
#pragma once

#include <ithaca/osauth/password_verifier.h>

#include <cerrno>
#include <pwd.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace ithaca::osauth::detail {

// Jmeno uctu efektivniho uzivatele procesu; prazdne, kdyz ho system nezna.
inline std::string posixAccountName() {
    std::vector<char> buffer(4096);
    passwd  entry{};
    passwd* found = nullptr;
    for (int attempt = 0; attempt < 4; ++attempt) {
        const int code = getpwuid_r(geteuid(), &entry, buffer.data(), buffer.size(), &found);
        if (code == 0 && found != nullptr && found->pw_name != nullptr) return found->pw_name;
        if (code != ERANGE) break;
        buffer.resize(buffer.size() * 4);
    }
    return {};
}

inline Result<Account> posixCurrentAccount() {
    Account account;
    account.name = posixAccountName();
    if (account.name.empty()) return makeError(ErrorCode::Io, "the system did not report the account of the process");
    return account;
}

}  // namespace ithaca::osauth::detail
