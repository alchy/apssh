// @component apssh_ssh
// @purpose   Konfigurace libssh 0.12.2 pro ithaca-lib: rucne psana nahrada generovaneho config.h (co system umi a co se z libssh stavi).
// @depends   -
//
// libssh si tento soubor jinak generuje vlastnim CMake (config.h.cmake). Zdroje v 3rd-party/libssh
// se neupravuji a jejich CMake se nepouziva (cil definuje cmake/ThirdParty.cmake), proto je seznam
// schopnosti systemu tady - pro Windows (MSVC), Linux (glibc) a macOS.
// Stavi se: klient i server SSH, backend mbedTLS. Nestavi se: sftp, scp, zlib, GSSAPI, pcap, FIDO2,
// PKCS#11, vymena klice DH-GEX a spousteni prikazu z konfigurace (ProxyCommand).
// Konfiguracni soubory systemu (ssh_config, known_hosts) knihovna necte: cesty nize vedou do
// neexistujici slozky a komponenta apssh_ssh cteni konfigurace vypina (SSH_OPTIONS_PROCESS_CONFIG).
#ifndef ITHACA_LIBSSH_CONFIG_H
#define ITHACA_LIBSSH_CONFIG_H

#define PACKAGE "libssh"
#define VERSION "0.12.2"
#define GLOBAL_CONF_DIR "/nonexistent/ithaca"
#define GLOBAL_BIND_CONFIG "/nonexistent/ithaca/libssh_server_config"
#define GLOBAL_CLIENT_CONFIG "/nonexistent/ithaca/ssh_config"

#define HAVE_LIBMBEDCRYPTO 1
#define HAVE_ECC 1
#define HAVE_MBEDTLS_CURVE25519 1
#define WITH_SERVER 1
/* WITH_SFTP je zamerne vypnute (nedefinovane), protoze apssh SFTP nepouziva. */

#define HAVE_STDINT_H 1
#define HAVE_SNPRINTF 1
#define HAVE_VSNPRINTF 1
#define HAVE_STRNCPY 1
#define HAVE_ISBLANK 1
#define HAVE_GETADDRINFO 1
#define HAVE_SELECT 1
#define HAVE_STRTOULL 1
#define HAVE_COMPILER__FUNC__ 1
#define HAVE_COMPILER__FUNCTION__ 1

#if defined(_WIN32)
#  define HAVE_IO_H 1
#  define HAVE_SYS_UTIME_H 1
#  define HAVE_WSPIAPI_H 1
#  define HAVE__SNPRINTF 1
#  define HAVE__SNPRINTF_S 1
#  define HAVE__VSNPRINTF 1
#  define HAVE__VSNPRINTF_S 1
#  define HAVE__STRTOUI64 1
#  define HAVE_SECURE_ZERO_MEMORY 1
#  define HAVE_NTOHLL 1
#  define HAVE_HTONLL 1
#  define HAVE_MSC_THREAD_LOCAL_STORAGE 1
#else
#  define HAVE_ARPA_INET_H 1
#  define HAVE_GLOB_H 1
#  define HAVE_GLOB 1
#  define HAVE_GLOB_GL_FLAGS_MEMBER 1
#  define HAVE_SYS_TIME_H 1
#  define HAVE_TERMIOS_H 1
#  define HAVE_UNISTD_H 1
#  define HAVE_IFADDRS_H 1
#  define HAVE_PTHREAD_H 1
#  define HAVE_PTHREAD 1
#  define HAVE_STRNDUP 1
#  define HAVE_CFMAKERAW 1
#  define HAVE_POLL 1
#  define HAVE_CLOCK_GETTIME 1
#  define HAVE_GCC_THREAD_LOCAL_STORAGE 1
#  define HAVE_FALLTHROUGH_ATTRIBUTE 1
#  define HAVE_UNUSED_ATTRIBUTE 1
#  define HAVE_WEAK_ATTRIBUTE 1
#  define HAVE_CONSTRUCTOR_ATTRIBUTE 1
#  define HAVE_DESTRUCTOR_ATTRIBUTE 1
#  define HAVE_GCC_VOLATILE_MEMORY_PROTECTION 1
#  if defined(__APPLE__)
#    define HAVE_UTIL_H 1
#    define HAVE_MEMSET_S 1
#    define HAVE_NTOHLL 1
#    define HAVE_HTONLL 1
#  else
#    define HAVE_PTY_H 1
#    define HAVE_UTMP_H 1
#    define HAVE_EXPLICIT_BZERO 1
#  endif
#endif

#if defined(__BIG_ENDIAN__) || (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#  define WORDS_BIGENDIAN 1
#endif

// Spolecna mbedTLS je bez rezimu CBC, takze tuto funkci nedeklaruje; libssh ji vola (libmbedcrypto.c).
// Deklarace tady, definice v mbedtls_missing.c; bez ni GCC 14 preklad odmitne (implicitni deklarace).
#include <mbedtls/build_info.h>
#include <mbedtls/cipher.h>
#if !defined(MBEDTLS_CIPHER_MODE_WITH_PADDING)
int mbedtls_cipher_set_padding_mode(mbedtls_cipher_context_t *ctx, mbedtls_cipher_padding_t mode);
#endif

#endif
