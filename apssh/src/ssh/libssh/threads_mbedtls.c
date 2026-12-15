// @component apssh_ssh
// @purpose   Napojeni libssh na spolecnou kopii mbedTLS: nahrada souboru libssh src/threads/mbedtls.c.
// @depends   crypto
// @thread    any
//
// Puvodni soubor libssh 0.12.2 ve vetvi MBEDTLS_THREADING_ALT nevraci hodnotu, takze ssh_init()
// na Windows nahodne selze, a zamky mbedTLS by navic napojil na zamky libssh a pri ssh_finalize()
// je zrusil. mbedTLS je ale v programu jedna a pouziva ji i komponenta crypto, proto zamky
// zapina spolecna funkce ithaca_mbedtls_threading_setup() (src/crypto/mbedtls) jednou za proces
// a nikdy se nerusi. Zdroje v 3rd-party/ se neupravuji - misto puvodniho souboru se preklada
// tento (stejne dve funkce: crypto_thread_init, crypto_thread_finalize).
#include "config.h"

#include "libssh/crypto.h"
#include "libssh/threads.h"
#include <libssh/callbacks.h>

#include <mbedtls/build_info.h>
#include <mbedtls/threading.h>
#if defined(MBEDTLS_USE_PSA_CRYPTO)
#include <psa/crypto.h>
#endif

#include "ithaca_mbedtls_threading.h"

#if !defined(MBEDTLS_THREADING_C)
#error "mbedTLS for libssh needs MBEDTLS_THREADING_C (src/crypto/mbedtls/ithaca_mbedtls_ssh_config.h)"
#endif

int crypto_thread_init(struct ssh_threads_callbacks_struct *user_callbacks)
{
    (void)user_callbacks;
    ithaca_mbedtls_threading_setup();
#if defined(MBEDTLS_USE_PSA_CRYPTO)
    // S MBEDTLS_USE_PSA_CRYPTO pocita vrstva PK (podpisy, overeni) pres PSA; ta musi byt
    // inicializovana driv, nez ji libssh pouzije. Volani je idempotentni a se zamky bezpecne
    // i soubezne s komponentou crypto.
    if (psa_crypto_init() != PSA_SUCCESS) {
        return SSH_ERROR;
    }
#endif
    return SSH_OK;
}

void crypto_thread_finalize(void)
{
}
