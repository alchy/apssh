// @component apssh_ssh
// @purpose   HostKey: softwarovy klic hostitele SSH (Ed25519) - vznik, tvar pro ulozeni do profilu, verejny radek a otisk.
// @depends   core, crypto
// @thread    any
//
// Klic hostitele SSH je softwarovy klic v profilu cile (cip se do SSH nezapojuje). Duveru mu
// nedava SSH, ale apssh obal: cil posle verejny klic volajicimu UVNITR overene relace mezi
// zarizenimi (uvodni vymena pred SSH) a volajici pri vymene klicu SSH trva na presne tomto klici.
// Zadne "duveruj napoprve", zadny soubor known_hosts.
//
// Soukroma cast je text ve formatu OpenSSH drzeny v crypto::SecretBytes (nuluje se pri zaniku);
// do logu ani do chyb se nedostane. Vlakna: nemenny objekt, cist smi kdokoli.
#pragma once

#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>

#include <string>

namespace ithaca::apssh::ssh {

class HostKey {
public:
    // Novy nahodny klic Ed25519. Chyba: Internal (knihovna SSH klic nevyrobila).
    static Result<HostKey> generate();
    // Klic z ulozeneho textu (privateText()). Chyba: Format (text neni soukromy klic Ed25519).
    static Result<HostKey> fromPrivateText(const crypto::SecretBytes& private_text);
    // Nacte soukromy klic ze souboru `path` po vynuceni prav 0700 na nadrazene slozce a 0600 na
    // souboru (M-23: selze fail-closed, pokud je cesta symlink nebo prava nejde zabezpečit);
    // pokud soubor neexistuje, vygeneruje novy klic Ed25519 a atomicky ho zapise s pravy 0600.
    // Chyby: InvalidArgument, Io, Format, Internal.
    static Result<HostKey> loadOrCreateFile(const std::string& path);

    // Soukromy klic ve formatu OpenSSH ("-----BEGIN OPENSSH PRIVATE KEY----- ..."), bez hesla.
    // Jen pro ulozeni do souboru profilu s pravy vlastnika.
    const crypto::SecretBytes& privateText() const noexcept { return private_text_; }
    // Verejny klic jako "ssh-ed25519 <base64>" - presne tento text jde v uvodni vymene.
    const std::string& publicLine() const noexcept { return public_line_; }
    // Otisk pro zobrazeni: "SHA256:<base64 bez vyplne>" (stejny tvar jako ssh-keygen -l).
    const std::string& fingerprint() const noexcept { return fingerprint_; }

    HostKey(HostKey&&) noexcept = default;
    HostKey& operator=(HostKey&&) noexcept = default;

private:
    HostKey() = default;

    crypto::SecretBytes private_text_;
    std::string         public_line_;
    std::string         fingerprint_;
};

}  // namespace ithaca::apssh::ssh
