// @component apssh_ssh
// @purpose   Funkce mbedTLS, ktere libssh vola, ale spolecna konfigurace mbedTLS je zamerne nema (rezim CBC).
// @depends   -
// @thread    any
//
// Spolecna kopie mbedTLS se preklada bez rezimu CBC, aby ho klient TLS komponenty crypto nezacal
// nabizet (src/crypto/mbedtls/ithaca_mbedtls_ssh_config.h). libssh ale ve svem kodu pro sifry CBC
// vola mbedtls_cipher_set_padding_mode, ktera bez CBC v mbedTLS neni. Sifry CBC nenabizime
// (vyslovny seznam algoritmu v src/apssh/ssh/bridge.h) a mbedTLS je bez CBC ani nezna, takze se
// sem beh nedostane; funkce tu je jen kvuli linkovani a vraci chybu.
#include "config.h"

#include <mbedtls/build_info.h>
#include <mbedtls/cipher.h>

#if !defined(MBEDTLS_CIPHER_MODE_WITH_PADDING)
int mbedtls_cipher_set_padding_mode(mbedtls_cipher_context_t *ctx, mbedtls_cipher_padding_t mode);

int mbedtls_cipher_set_padding_mode(mbedtls_cipher_context_t *ctx, mbedtls_cipher_padding_t mode)
{
    (void)ctx;
    (void)mode;
    return MBEDTLS_ERR_CIPHER_FEATURE_UNAVAILABLE;
}
#endif
