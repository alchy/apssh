# libssh (SSH pro vzdaleny pristup aplikace apssh): cil ithaca_3p_libssh (alias ithaca::3p_libssh).
# Vklada apssh/CMakeLists.txt jen s APSSH_WITH_SSH, az po knihovne (add_subdirectory ithaca-lib):
# potrebuje jeji cil ithaca_3p_mbedtls a funkci ithaca_3p_silence (cmake/ThirdParty.cmake knihovny).
#
# STATICKA knihovna: libssh je cela uvnitr programu apssh a sdilene knihovny apssh, zadny dalsi
# soubor se s nimi nesiri. Kryptografii ji dela stejna kopie mbedTLS jako komponente crypto knihovny
# (ithaca_3p_mbedtls s doplnkem konfigurace src/mbedtls/ithaca_mbedtls_ssh_config.h, ktery
# apssh/CMakeLists.txt preda knihovne v ITHACA_LIB_MBEDTLS_USER_CONFIG) - dve kopie by se pri statickem
# linkovani stretly. Licence LGPL-2.1: co z toho plyne pro sireni, je v docs/third_party.md.
# Vlastni CMake libssh se nepouziva (neni zkopirovan): seznam zdroju odpovida jeho
# src/CMakeLists.txt pro WITH_MBEDTLS, WITH_SERVER, WITH_SFTP a bez zlib, GSSAPI, GEX a NaCl;
# config.h je rucne psany v src/ssh/libssh/.
set(_libssh_dir "${APSSH_SOURCE_DIR}/3rd-party/libssh")
set(_libssh_glue "${APSSH_SOURCE_DIR}/src/ssh/libssh")
if(NOT EXISTS "${_libssh_dir}/src/session.c")
    message(FATAL_ERROR "apssh: chybi 3rd-party/libssh/src/session.c. Cizi kod je soucasti repozitare "
                        "(apssh/3rd-party/VERSIONS.md); obnov ho: git checkout -- apssh/3rd-party")
endif()

set(_libssh_names
    agent auth base64 bignum buffer callbacks channels client config connect connector crypto_common
    curve25519 sntrup761 dh ecdh error getpass gzip hybrid_mlkem init kdf kex known_hosts knownhosts legacy
    log match messages misc mlkem options packet packet_cb packet_crypt pcap pki pki_context
    pki_container_openssh poll session scp socket string threads ttyopts wrapper config_parser token
    pki_ed25519_common external/bcrypt_pbkdf external/blowfish
    # backend mbedTLS (threads/mbedtls.c nahrazuje src/ssh/libssh/threads_mbedtls.c)
    threads/noop libmbedcrypto mbedcrypto_missing pki_mbedcrypto ecdh_mbedcrypto getrandom_mbedcrypto
    md_mbedcrypto dh_key pki_ed25519 curve25519_mbedcrypto external/ed25519 external/fe25519
    external/ge25519 external/sc25519 external/sntrup761 mlkem_native external/libcrux_mlkem768_sha3
    # sftp a server
    sftp sftp_common sftp_aio sftpserver server bind bind_config)
if(WIN32)
    list(APPEND _libssh_names threads/winlocks)
else()
    list(APPEND _libssh_names threads/pthread)
endif()
set(_libssh_sources "${_libssh_glue}/threads_mbedtls.c" "${_libssh_glue}/mbedtls_missing.c")
foreach(_name IN LISTS _libssh_names)
    list(APPEND _libssh_sources "${_libssh_dir}/src/${_name}.c")
endforeach()

add_library(ithaca_3p_libssh STATIC ${_libssh_sources})
add_library(ithaca::3p_libssh ALIAS ithaca_3p_libssh)
# config.h a libssh/libssh_version.h jsou v _libssh_glue; verejne hlavicky v include/.
target_include_directories(ithaca_3p_libssh SYSTEM PUBLIC "${_libssh_dir}/include" "${_libssh_glue}")
# LIBSSH_STATIC: funkce libssh nejsou dllimport/dllexport ani viditelne ven ze sdilene knihovny.
target_compile_definitions(ithaca_3p_libssh PUBLIC LIBSSH_STATIC)
target_link_libraries(ithaca_3p_libssh PUBLIC ithaca_3p_mbedtls)
set_target_properties(ithaca_3p_libssh PROPERTIES
    C_STANDARD 99 C_STANDARD_REQUIRED ON
    C_VISIBILITY_PRESET hidden)
ithaca_3p_silence(ithaca_3p_libssh)
if(WIN32)
    target_compile_definitions(ithaca_3p_libssh PRIVATE _CRT_NONSTDC_NO_WARNINGS)
    target_link_libraries(ithaca_3p_libssh PUBLIC iphlpapi ws2_32)
else()
    target_compile_definitions(ithaca_3p_libssh PRIVATE _GNU_SOURCE)
    set(THREADS_PREFER_PTHREAD_FLAG ON)
    find_package(Threads REQUIRED)
    target_link_libraries(ithaca_3p_libssh PUBLIC Threads::Threads)
endif()
# Text licence patri ke kazdemu sirenemu souboru, ktery libssh obsahuje (program apssh,
# sdilena knihovna apssh): docs/third_party.md.
install(FILES "${_libssh_dir}/COPYING" DESTINATION licenses RENAME LICENSE-libssh.txt
    COMPONENT apssh EXCLUDE_FROM_ALL)
