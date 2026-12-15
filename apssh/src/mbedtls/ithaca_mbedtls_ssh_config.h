// @component apssh_ssh
// @purpose   Doplnek konfigurace mbedTLS pro sestaveni apssh s SSH (APSSH_WITH_SSH): moduly, ktere navic potrebuje libssh.
// @depends   -
//
// libssh se linkuje staticky a v jednom programu smi byt jen jedna kopie mbedTLS. Sestaveni s SSH
// proto pouziva konfiguraci komponenty crypto knihovny (ithaca_mbedtls_config.h) a k ni tento doplnek:
// apssh/CMakeLists.txt ho preda knihovne volbou ITHACA_LIB_MBEDTLS_USER_CONFIG (knihovna z nej udela
// MBEDTLS_USER_CONFIG_FILE, viz cmake/ThirdParty.cmake v ithaca-lib). Bez SSH se soubor nevklada
// a preklad mbedTLS je stejny jako driv.
//
// Doplnek jen pridava; komponente crypto nic neubira a jeji chovani nemeni:
//   - zamky vlaken mbedTLS: libssh ma jeden generator nahodnych cisel pro vsechna spojeni a vola
//     ho z vice vlaken. Windows: MBEDTLS_THREADING_ALT nad SRWLOCK (ithaca_mbedtls_threading.c),
//     jinde pthread. Komponenta crypto si dal zamyka sama (PsaSession),
//   - SHA-1, MD5 a SHA-224: jen kvuli formatum SSH (otisky, stare algoritmy, ktere nenabizime),
//   - rezim CTR, generovani prvocisel, zapis klicu (PK, PEM), texty chyb a verze: vola je libssh.
// Zamerne tu NENI rezim CBC ani krivka P-521: s nimi by klient TLS zacal nabizet sady CBC a dalsi
// skupinu. SSH je nepotrebuje - komponenta apssh_ssh nabizi jen vymenu klice nad Curve25519
// a sifry AEAD (docs/apssh-ssh.md). Sady TLS 1.2 se SHA-1 jsou vsechny CBC, takze
// zapnuti SHA-1 nabidku klienta TLS nemeni; overovani certifikatu SHA-1 ani MD5 neprijima
// (vychozi profil mbedTLS).
//
// Soubor je cisty C (vkladaji ho zdroje mbedTLS).
#ifndef ITHACA_MBEDTLS_SSH_CONFIG_H
#define ITHACA_MBEDTLS_SSH_CONFIG_H

#define MBEDTLS_THREADING_C
#if defined(_WIN32)
#  define MBEDTLS_THREADING_ALT
#else
#  define MBEDTLS_THREADING_PTHREAD
#endif

#define MBEDTLS_MD5_C
#define MBEDTLS_SHA1_C
#define MBEDTLS_SHA224_C
#define MBEDTLS_CIPHER_MODE_CTR
#define MBEDTLS_GENPRIME
#define MBEDTLS_PK_WRITE_C
#define MBEDTLS_PEM_WRITE_C
#define MBEDTLS_ERROR_C
#define MBEDTLS_VERSION_C

#endif  // ITHACA_MBEDTLS_SSH_CONFIG_H
