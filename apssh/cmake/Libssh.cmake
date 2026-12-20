# libssh (SSH pro vzdaleny pristup aplikace apssh): cil ithaca_3p_libssh (alias ithaca::3p_libssh).
# Vklada apssh/CMakeLists.txt jen s APSSH_WITH_SSH, az po knihovne (add_subdirectory ithaca-lib):
# potrebuje jeji cil ithaca_3p_mbedtls a funkci ithaca_3p_silence (cmake/ThirdParty.cmake knihovny).
#
# SDILENA (SHARED) knihovna dle LGPL-2.1 §6b: libssh se stavi jako dynamicka knihovna
# (libssh.dylib / libssh.so / ssh.dll, OUTPUT_NAME ssh) a siri se vedle programu apssh a sdilene
# knihovny apssh (spolu s LICENSE-libssh.txt), takze uzivatel si ji muze vymenit za vlastni
# ABI-kompatibilni sestaveni libssh 0.12 bez nutnosti prelinkovat samotnou aplikaci (docs/third_party.md).
# Vnitrni symboly (vcetne staticky prilinkovane kopie mbedTLS s doplnkem konfigurace
# src/mbedtls/ithaca_mbedtls_ssh_config.h) jsou skryte (C_VISIBILITY_PRESET hidden), ven jdou
# vyhradne verejne funkce oznacene LIBSSH_API.
# Vlastni CMake libssh se nepouziva (neni zkopirovan): seznam zdroju odpovida jeho
# src/CMakeLists.txt pro WITH_MBEDTLS, WITH_SERVER a bez SFTP, SCP, pcap, zlib, GSSAPI, GEX a NaCl;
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
    log match messages misc mlkem options packet packet_cb packet_crypt pki pki_context
    pki_container_openssh poll session socket string threads ttyopts wrapper config_parser token
    pki_ed25519_common external/bcrypt_pbkdf external/blowfish
    # backend mbedTLS (threads/mbedtls.c nahrazuje src/ssh/libssh/threads_mbedtls.c)
    threads/noop libmbedcrypto mbedcrypto_missing pki_mbedcrypto ecdh_mbedcrypto getrandom_mbedcrypto
    md_mbedcrypto dh_key pki_ed25519 curve25519_mbedcrypto external/ed25519 external/fe25519
    external/ge25519 external/sc25519 external/sntrup761 mlkem_native external/libcrux_mlkem768_sha3
    # server (bez sftp/scp/pcap)
    server bind bind_config)
if(WIN32)
    list(APPEND _libssh_names threads/winlocks)
else()
    list(APPEND _libssh_names threads/pthread)
endif()
set(_libssh_sources "${_libssh_glue}/threads_mbedtls.c" "${_libssh_glue}/mbedtls_missing.c")
foreach(_name IN LISTS _libssh_names)
    list(APPEND _libssh_sources "${_libssh_dir}/src/${_name}.c")
endforeach()

add_library(ithaca_3p_libssh SHARED ${_libssh_sources})
add_library(ithaca::3p_libssh ALIAS ithaca_3p_libssh)
# config.h a libssh/libssh_version.h jsou v _libssh_glue; verejne hlavicky v include/.
target_include_directories(ithaca_3p_libssh SYSTEM PUBLIC "${_libssh_dir}/include" "${_libssh_glue}")
target_link_libraries(ithaca_3p_libssh PUBLIC ithaca_3p_mbedtls)
set_target_properties(ithaca_3p_libssh PROPERTIES
    OUTPUT_NAME ssh
    MACOSX_RPATH ON
    C_STANDARD 99 C_STANDARD_REQUIRED ON
    C_VISIBILITY_PRESET hidden
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib"
    ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
ithaca_3p_silence(ithaca_3p_libssh)
if(WIN32)
    target_compile_definitions(ithaca_3p_libssh PRIVATE LIBSSH_EXPORTS _CRT_NONSTDC_NO_WARNINGS)
    target_link_libraries(ithaca_3p_libssh PUBLIC iphlpapi ws2_32)
else()
    target_compile_definitions(ithaca_3p_libssh PRIVATE _GNU_SOURCE)
    set(THREADS_PREFER_PTHREAD_FLAG ON)
    find_package(Threads REQUIRED)
    target_link_libraries(ithaca_3p_libssh PUBLIC Threads::Threads)
    if(UNIX AND NOT APPLE)
        target_link_options(ithaca_3p_libssh PRIVATE "LINKER:--exclude-libs,ALL")
    endif()
endif()
# Text licence LGPL-2.1 v koreni slozky sestaveni (pro dist/apssh/) i pri cmake --install.
add_custom_command(TARGET ithaca_3p_libssh POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${_libssh_dir}/COPYING" "${PROJECT_BINARY_DIR}/LICENSE-libssh.txt"
    VERBATIM)
install(TARGETS ithaca_3p_libssh
    RUNTIME DESTINATION . COMPONENT apssh EXCLUDE_FROM_ALL
    LIBRARY DESTINATION lib COMPONENT apssh EXCLUDE_FROM_ALL)
install(FILES "${_libssh_dir}/COPYING" DESTINATION licenses RENAME LICENSE-libssh.txt
    COMPONENT apssh EXCLUDE_FROM_ALL)
