# apssh - aplikace nad protokolem ap (ithaca-lib): program `apssh` (radkovy program a nativni okno
# `apssh gui` nad ithaca::gui), vzdaleny pristup (SSH uvnitr relace mezi zarizenimi), sdilena knihovna
# `apssh` pro balicek Pythonu apssh_app a testy. Samostatny projekt nad knihovnou (stejne jako apchat/):
#
#   cmake -S apssh -B build-apssh -G Ninja -DCMAKE_BUILD_TYPE=Release
#   cmake --build build-apssh && ctest --test-dir build-apssh
#
# Tady je, co patri jen aplikaci apssh:
#
#   ithaca::osauth          overeni hesla uctu operacniho systemu (Windows LogonUser, jinde PAM)
#   ithaca::3p_libssh       libssh 0.12 nad mbedTLS knihovny (LGPL-2.1, SHARED §6b)     [APSSH_WITH_SSH]
#   ithaca::apssh_ssh       L3: klient a server SSH nad relaci (ByteStream)             [APSSH_WITH_SSH]
#   ithaca::apssh_access    L6: sluzba cile a prikaz na jinem zarizeni                  [APSSH_WITH_SSH]
#   ithaca::apssh_gui       L6: sjednocene nativni desktopove okno nad ithaca::gui      [APSSH_WITH_GUI]
#   ithaca_apssh_c_access   objekty C API vzdaleneho pristupu (include/apssh/apssh_access_c.h)
#   apssh_shared            sdilena knihovna `apssh`: C API knihovny + vzdaleny pristup
#   apssh                   program (CLI + `apssh gui`)
cmake_minimum_required(VERSION 3.22)

# Vzdaleny pristup (prikazy exec, shell, listen --allow-exec; apssh_access_* v C API). Potrebuje libssh
# (LGPL-2.1), ktera se linkuje dynamicky (SHARED, §6b) k programu i ke sdilene knihovne (docs/third_party.md).
option(APSSH_WITH_SSH "Vzdaleny pristup: SSH nad relaci (libssh, LGPL-2.1, SHARED)" ON)
option(APSSH_ENABLE_TEST_HOOKS "Povolit testovaci promenne prostredi a testovaci C API (nikdy v produkci)" OFF)

function(apssh_enforce_release_hooks_gate)
    if(APSSH_ENABLE_TEST_HOOKS AND DEFINED CMAKE_BUILD_TYPE AND NOT "${CMAKE_BUILD_TYPE}" STREQUAL "")
        string(TOLOWER "${CMAKE_BUILD_TYPE}" _apssh_cfg_lower)
        if(_apssh_cfg_lower STREQUAL "release" OR _apssh_cfg_lower STREQUAL "minsizerel")
            message(FATAL_ERROR "Security violation: APSSH_ENABLE_TEST_HOOKS cannot be enabled in Release/MinSizeRel builds")
        endif()
    endif()
endfunction()

apssh_enforce_release_hooks_gate()

project(apssh LANGUAGES C CXX)
option(APSSH_BUILD_TESTS "Stavet testy apssh" ${PROJECT_IS_TOP_LEVEL})

apssh_enforce_release_hooks_gate()

set(APSSH_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
set(APSSH_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib")

if(ANDROID OR IOS)
    set(_apssh_default_gui OFF)
else()
    set(_apssh_default_gui ON)
endif()
option(APSSH_WITH_GUI "Stavet desktopove GUI nad ithaca::gui" ${_apssh_default_gui})
set(ITHACA_LIB_WITH_GUI ${APSSH_WITH_GUI} CACHE BOOL "" FORCE)
# H-11 / M-01: Testovaci zachytavaci hooky v ithaca::gui (--screenshot, --frames, --hidden, ITHACA_SCREENSHOT*)
# kompilovat vyhradne tehdy, kdyz je explicitne zapnuto APSSH_ENABLE_TEST_HOOKS.
set(ITHACA_GUI_ENABLE_TEST_CAPTURE ${APSSH_ENABLE_TEST_HOOKS} CACHE BOOL "" FORCE)

# Knihovna: protokol + volitelne nativni GUI, bez zvuku, MIDI a 3D.
set(ITHACA_LIB_WITH_AP ON CACHE BOOL "" FORCE)
set(ITHACA_LIB_WITH_AUDIO OFF CACHE BOOL "")
set(ITHACA_LIB_WITH_MIDI OFF CACHE BOOL "")
set(ITHACA_LIB_WITH_VIEW3D OFF CACHE BOOL "")
set(ITHACA_LIB_BUILD_TESTS OFF CACHE BOOL "")
set(ITHACA_LIB_POSITION_INDEPENDENT_CODE ON CACHE BOOL "")
# Vse, co jde do sdilenych knihoven, musi byt -fPIC (Linux, macOS).
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
# libssh potrebuje v mbedTLS moduly navic (hlavne zamky vlaken); knihovna je prida z doplnku konfigurace.
if(APSSH_WITH_SSH)
    set(ITHACA_LIB_MBEDTLS_USER_CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/src/mbedtls/ithaca_mbedtls_ssh_config.h" CACHE FILEPATH "" FORCE)
else()
    set(ITHACA_LIB_MBEDTLS_USER_CONFIG "" CACHE FILEPATH "" FORCE)
endif()

# M-21: Hardening priznaky prekladace a linkeru pro Release / MinSizeRel buildy PRED add_subdirectory,
# aby je ziskaly i vsechny staticke cile z ithaca-lib kompilovane do apssh.
set(_apssh_hardened_cfg "$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>")
if(MSVC)
    add_compile_options($<${_apssh_hardened_cfg}:/GS> $<${_apssh_hardened_cfg}:/guard:cf>)
    add_link_options($<${_apssh_hardened_cfg}:/DYNAMICBASE> $<${_apssh_hardened_cfg}:/NXCOMPAT>
                     $<${_apssh_hardened_cfg}:/HIGHENTROPYVA> $<${_apssh_hardened_cfg}:/guard:cf>)
else()
    add_compile_options($<${_apssh_hardened_cfg}:-fstack-protector-strong>)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_compile_options($<${_apssh_hardened_cfg}:-U_FORTIFY_SOURCE> $<${_apssh_hardened_cfg}:-D_FORTIFY_SOURCE=2>)
        add_link_options($<${_apssh_hardened_cfg}:-Wl,-z,relro,-z,now> $<${_apssh_hardened_cfg}:-Wl,-z,noexecstack>)
    endif()
endif()

# EXCLUDE_FROM_ALL: stavi se jen cile, ktere apssh pouzije (ne priklady knihovny).
add_subdirectory("${APSSH_LIB_DIR}" ithaca-lib EXCLUDE_FROM_ALL)

# Relativni RPATH pro nalezeni dynamicke libssh (a libapssh) jak v build-apssh/, tak v dist/apssh/
# bez nastavovani DYLD_LIBRARY_PATH / LD_LIBRARY_PATH.
if(APPLE)
    set(_apssh_rpath "@loader_path" "@loader_path/lib")
elseif(UNIX AND NOT ANDROID)
    set(_apssh_rpath "$ORIGIN" "$ORIGIN/lib")
else()
    set(_apssh_rpath "")
endif()

function(apssh_apply_rpath target_name)
    if(_apssh_rpath)
        set_target_properties(${target_name} PROPERTIES
            MACOSX_RPATH ON
            BUILD_WITH_INSTALL_RPATH ON
            BUILD_RPATH "${_apssh_rpath}"
            INSTALL_RPATH "${_apssh_rpath}")
    endif()
endfunction()

set(_apssh_include "${CMAKE_CURRENT_SOURCE_DIR}/include")

# --- osauth: overeni hesla uctu operacniho systemu ---------------------------------------------------
# Windows: LogonUserW (advapi32). Android a iOS: vzdy verifier_none (aby pri cross-kompilaci na macOS
# nikdy nenasel hostitelske /usr/include/security/pam_appl.h). Desktop Linux/macOS: PAM, pokud je.
add_library(ithaca_osauth STATIC
    src/osauth/password_verifier.cpp)
add_library(ithaca::osauth ALIAS ithaca_osauth)
ithaca_target_defaults(ithaca_osauth)
target_compile_features(ithaca_osauth PUBLIC cxx_std_20)
target_include_directories(ithaca_osauth PUBLIC "${_apssh_include}")
target_link_libraries(ithaca_osauth PUBLIC ithaca::core ithaca::crypto)
if(WIN32)
    target_sources(ithaca_osauth PRIVATE src/osauth/verifier_windows.cpp)
    target_link_libraries(ithaca_osauth PRIVATE advapi32 secur32)
elseif(ANDROID OR IOS)
    target_sources(ithaca_osauth PRIVATE src/osauth/verifier_none.cpp)
    message(STATUS "apssh: osauth pro mobilni platformu ANDROID/IOS (verifier_none)")
else()
    find_path(ITHACA_LIB_PAM_INCLUDE_DIR security/pam_appl.h)
    find_library(ITHACA_LIB_PAM_LIBRARY pam)
    if(ITHACA_LIB_PAM_INCLUDE_DIR AND ITHACA_LIB_PAM_LIBRARY)
        target_sources(ithaca_osauth PRIVATE src/osauth/verifier_pam.cpp)
        target_include_directories(ithaca_osauth SYSTEM PRIVATE "${ITHACA_LIB_PAM_INCLUDE_DIR}")
        target_link_libraries(ithaca_osauth PRIVATE "${ITHACA_LIB_PAM_LIBRARY}")
        message(STATUS "apssh: osauth overuje heslo uctu pres PAM (${ITHACA_LIB_PAM_LIBRARY})")
    else()
        target_sources(ithaca_osauth PRIVATE src/osauth/verifier_none.cpp)
        message(STATUS "apssh: osauth BEZ PAM (chybi security/pam_appl.h nebo knihovna pam) - "
                       "heslo uctu nepujde overit; doinstaluj hlavicky PAM (napr. libpam0g-dev, pam-devel)")
    endif()
endif()

if(APSSH_WITH_SSH)
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Libssh.cmake")

    # --- apssh_ssh (L3): SSH nad relaci mezi zarizenimi -----------------------------------------
    # Klient a server SSH (dynamicka libssh) nad portem ByteStream, klic hostitele z uvodni vymeny,
    # povoleni a pocitani pokusu, `exec` pres komponentu process. Zadna verejna hlavicka libssh nevklada.
    add_library(ithaca_apssh_ssh STATIC
        src/ssh/access_control.cpp
        src/ssh/bridge.cpp
        src/ssh/byte_stream.cpp
        src/ssh/command_runner.cpp
        src/ssh/host_key.cpp
        src/ssh/ssh_events.cpp
        src/ssh/ssh_client.cpp
        src/ssh/ssh_server.cpp)
    add_library(ithaca::apssh_ssh ALIAS ithaca_apssh_ssh)
    ithaca_target_defaults(ithaca_apssh_ssh)
    target_compile_features(ithaca_apssh_ssh PUBLIC cxx_std_20)
    target_compile_definitions(ithaca_apssh_ssh PRIVATE SSH_SUPPRESS_DEPRECATED)
    target_include_directories(ithaca_apssh_ssh PUBLIC "${_apssh_include}")
    target_link_libraries(ithaca_apssh_ssh
        PUBLIC  ithaca::core ithaca::crypto ithaca::osauth ithaca::process ithaca::ap_secure
        PRIVATE ithaca::net ithaca::ap_events ithaca::ap_codec ithaca::json ithaca::3p_libssh)
    if(WIN32)
        target_link_libraries(ithaca_apssh_ssh PRIVATE shell32 ole32)
    endif()

    # --- apssh_access (L6): vzdaleny pristup nad fasadou zarizeni ------------------------------
    add_library(ithaca_apssh_access STATIC
        src/access/remote_access.cpp)
    add_library(ithaca::apssh_access ALIAS ithaca_apssh_access)
    ithaca_target_defaults(ithaca_apssh_access)
    target_compile_features(ithaca_apssh_access PUBLIC cxx_std_20)
    target_include_directories(ithaca_apssh_access PUBLIC "${_apssh_include}")
    target_link_libraries(ithaca_apssh_access
        PUBLIC  ithaca::ap_device ithaca::apssh_ssh ithaca::osauth ithaca::core
        PRIVATE ithaca::ap_events ithaca::io)
    if(APSSH_ENABLE_TEST_HOOKS)
        target_compile_definitions(ithaca_apssh_access PRIVATE APSSH_ENABLE_TEST_HOOKS=1)
    endif()
endif()

# --- apssh_gui (L6): sjednocene nativni C++20 desktopove GUI nad ithaca::gui a ithaca::view ---------
if(APSSH_WITH_GUI)
    add_library(ithaca_apssh_gui STATIC
        clients/gui/controller.cpp
        clients/gui/gui_app.cpp)
    add_library(ithaca::apssh_gui ALIAS ithaca_apssh_gui)
    ithaca_target_defaults(ithaca_apssh_gui)
    target_compile_features(ithaca_apssh_gui PUBLIC cxx_std_20)
    target_include_directories(ithaca_apssh_gui PUBLIC "${_apssh_include}")
    target_link_libraries(ithaca_apssh_gui
        PUBLIC  ithaca::core ithaca::crypto ithaca::net ithaca::gui ithaca::view ithaca::ap_device
        PRIVATE ithaca::ap_codec ithaca::ap_identity ithaca::ap_control ithaca::ap_secure)
    if(APSSH_WITH_SSH)
        target_compile_definitions(ithaca_apssh_gui PUBLIC APSSH_WITH_SSH)
        target_link_libraries(ithaca_apssh_gui PUBLIC ithaca::apssh_access ithaca::apssh_ssh ithaca::osauth)
    endif()
    if(APSSH_ENABLE_TEST_HOOKS)
        target_compile_definitions(ithaca_apssh_gui PRIVATE APSSH_ENABLE_TEST_HOOKS=1)
    endif()
endif()

# --- C API vzdaleneho pristupu a sdilena knihovna `apssh` --------------------------------------------
add_library(ithaca_apssh_c_access OBJECT src/c_api/apssh_c_access.cpp)
ithaca_target_defaults(ithaca_apssh_c_access)
set_target_properties(ithaca_apssh_c_access PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(ithaca_apssh_c_access PUBLIC "${_apssh_include}")
target_link_libraries(ithaca_apssh_c_access PUBLIC ithaca_ap_c)
if(APSSH_WITH_SSH)
    target_compile_definitions(ithaca_apssh_c_access PRIVATE APSSH_WITH_SSH)
    target_link_libraries(ithaca_apssh_c_access PUBLIC ithaca::apssh_access ithaca::apssh_ssh ithaca::osauth)
endif()
if(APSSH_ENABLE_TEST_HOOKS)
    target_compile_definitions(ithaca_apssh_c_access PRIVATE APSSH_ENABLE_TEST_HOOKS=1)
endif()

# Sdilena knihovna `apssh` aplikace (apssh.dll / libapssh.so / libapssh.dylib) pro balicek Pythonu
# apssh_app (a mobilni mosty). Exportuji se jen ap_* (C API knihovny) a apssh_* (vzdaleny pristup).
add_library(apssh_shared SHARED)
ithaca_target_defaults(apssh_shared)
target_include_directories(apssh_shared PUBLIC "${_apssh_include}" "${ITHACA_LIB_SOURCE_DIR}/include")
set_target_properties(apssh_shared PROPERTIES
    OUTPUT_NAME apssh
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"   # dll vedle programu a testu
    LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib"
    ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
apssh_apply_rpath(apssh_shared)
target_link_libraries(apssh_shared PRIVATE ithaca_ap_c ithaca_apssh_c_access)
if(APPLE)
    target_link_options(apssh_shared PRIVATE "LINKER:-exported_symbol,_ap_*" "LINKER:-exported_symbol,_apssh_*")
elseif(UNIX)
    set(_apssh_exports "${CMAKE_CURRENT_BINARY_DIR}/apssh_exports.map")
    file(WRITE "${_apssh_exports}" "{ global: ap_*; apssh_*; local: *; };\n")
    target_link_options(apssh_shared PRIVATE "LINKER:--exclude-libs,ALL" "LINKER:--version-script=${_apssh_exports}")
    set_property(TARGET apssh_shared APPEND PROPERTY LINK_DEPENDS "${_apssh_exports}")
endif()

# --- program apssh -------------------------------------------------------------------------------------
if(NOT (ANDROID OR IOS))
    ithaca_add_executable(apssh
        SOURCES clients/cli/main.cpp clients/cli/console.cpp
        DEPS ithaca::ap_device ithaca::ap_transport ithaca::crypto ithaca::process ithaca::net
        OUTPUT_DIR "${PROJECT_BINARY_DIR}")
    apssh_apply_rpath(apssh)
    if(APSSH_WITH_GUI)
        target_compile_definitions(apssh PRIVATE APSSH_WITH_GUI)
        target_link_libraries(apssh PRIVATE ithaca::apssh_gui ithaca::gui)
    endif()
    if(APSSH_WITH_SSH)
        target_compile_definitions(apssh PRIVATE APSSH_WITH_SSH)
        target_link_libraries(apssh PRIVATE ithaca::apssh_access ithaca::apssh_ssh)
        add_custom_command(TARGET apssh POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                    "${CMAKE_CURRENT_SOURCE_DIR}/3rd-party/libssh/COPYING" "$<TARGET_FILE_DIR:apssh>/LICENSE-libssh.txt"
            VERBATIM)
    endif()
    if(APSSH_ENABLE_TEST_HOOKS)
        target_compile_definitions(apssh PRIVATE APSSH_ENABLE_TEST_HOOKS=1)
    endif()
endif()

# --- testy ----------------------------------------------------------------------------------------------
if(APSSH_BUILD_TESTS)
    enable_testing()
    add_test(NAME test_apssh_cmake_release_hooks_gate
        COMMAND "${CMAKE_COMMAND}"
            "-DTEST_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DTEST_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/_test_l29_gate"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/TestReleaseHooksGate.cmake")
    set_tests_properties(test_apssh_cmake_release_hooks_gate PROPERTIES TIMEOUT 60)

    set(_lib_tests "${ITHACA_LIB_SOURCE_DIR}/tests")
    set(_apssh_fixtures "${_lib_tests}/fixtures/ap")
    set(_apssh_all ithaca::ap_identity ithaca::ap_secure ithaca::ap_events ithaca::ap_codec
                   ithaca::crypto ithaca::io)

    # osauth: skutecne heslo uctu se v testech NIKDY nepouziva.
    ithaca_add_tests(osauth "${CMAKE_CURRENT_SOURCE_DIR}/tests/osauth" ithaca::osauth)
    ithaca_add_test(test_osauth_example "${CMAKE_CURRENT_SOURCE_DIR}/tests/osauth/example_osauth.cpp" ithaca::osauth)

    # Bezokenni C++ UI testy apssh_gui nad ithaca::gui::AppHost (spec.headless = true).
    if(APSSH_WITH_GUI)
        ithaca_add_tests(apssh_gui "${CMAKE_CURRENT_SOURCE_DIR}/tests/gui"
            ithaca::apssh_gui ithaca::gui ithaca::view ithaca::ap_device ${_apssh_all})
        apssh_apply_rpath(test_apssh_gui_gui_app)
        if(APSSH_ENABLE_TEST_HOOKS)
            target_compile_definitions(test_apssh_gui_gui_app PRIVATE APSSH_ENABLE_TEST_HOOKS=1)
        endif()
    endif()

    # SSH nad proudem v pameti a okamzite odvolani relaci (REV-HIGH-11).
    if(APSSH_WITH_SSH)
        ithaca_add_tests(apssh_ssh "${CMAKE_CURRENT_SOURCE_DIR}/tests/ssh"
            ithaca::apssh_access ithaca::apssh_ssh ithaca::ap_device ithaca::osauth ithaca::process ${_apssh_all})
        file(GLOB _ssh_sources "${CMAKE_CURRENT_SOURCE_DIR}/tests/ssh/test_*.cpp")
        foreach(_source IN LISTS _ssh_sources)
            get_filename_component(_stem "${_source}" NAME_WE)
            string(REGEX REPLACE "^test_" "" _short "${_stem}")
            target_compile_definitions(test_apssh_ssh_${_short} PRIVATE AP_TEST_FIXTURE_DIR="${_apssh_fixtures}")
            if(TARGET apssh)
                target_compile_definitions(test_apssh_ssh_${_short} PRIVATE APSSH_PROGRAM_PATH="$<TARGET_FILE:apssh>")
            endif()
            if(APSSH_ENABLE_TEST_HOOKS)
                target_compile_definitions(test_apssh_ssh_${_short} PRIVATE APSSH_ENABLE_TEST_HOOKS=1)
            endif()
            target_include_directories(test_apssh_ssh_${_short} PRIVATE "${_lib_tests}/ap")
            apssh_apply_rpath(test_apssh_ssh_${_short})
            set_tests_properties(test_apssh_ssh_${_short} PROPERTIES TIMEOUT 120)
        endforeach()
        # Test mezi serveru mluvi s cilem primo pres libssh a vnitrni most (src/ssh/bridge.h).
        target_link_libraries(test_apssh_ssh_server_limits PRIVATE ithaca::3p_libssh ithaca::net)
        # Prekladany priklad ze stranky docs/apssh_ssh.md.
        ithaca_add_test(test_apssh_ssh_example "${CMAKE_CURRENT_SOURCE_DIR}/tests/ssh/example_apssh_ssh.cpp" ithaca::apssh_ssh ithaca::osauth)
        apssh_apply_rpath(test_apssh_ssh_example)
        set_tests_properties(test_apssh_ssh_example PROPERTIES TIMEOUT 120)
    endif()

    # C API vzdaleneho pristupu proti sdilene knihovne apssh.
    ithaca_add_test(test_apssh_c_access "${CMAKE_CURRENT_SOURCE_DIR}/tests/c_api/test_apssh_c_access.cpp" apssh_shared)
    apssh_apply_rpath(test_apssh_c_access)
    if(APSSH_ENABLE_TEST_HOOKS)
        target_compile_definitions(test_apssh_c_access PRIVATE APSSH_ENABLE_TEST_HOOKS=1)
    endif()
    set_tests_properties(test_apssh_c_access PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:$<TARGET_FILE_DIR:apssh_shared>")

    # Testy Pythonu (balicek apssh_app nad ithaca.ap knihovny): vzdaleny pristup, `apssh gui` a program.
    ithaca_find_python(APSSH_PYTHON)
    if(APSSH_PYTHON)
        if(APSSH_ENABLE_TEST_HOOKS AND TARGET apssh)
            add_test(NAME test_apssh_app_python
                COMMAND "${APSSH_PYTHON}" "${ITHACA_LIB_SOURCE_DIR}/python/tests/run_with_python.py" -m unittest discover -v
                        -s "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -t "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -p "test_*.py")
            set_tests_properties(test_apssh_app_python PROPERTIES
                SKIP_RETURN_CODE 77
                TIMEOUT 300
                ENVIRONMENT "ITHACA_PYTHON_REQUIRES=cffi;ITHACA_PYTHON_INSTALL=python3 -m pip install -r deps/ithaca-lib/python/ithaca/ap/requirements.txt;APSSH_LIBRARY=$<TARGET_FILE:apssh_shared>;AP_LIBRARY=$<TARGET_FILE:apssh_shared>;AP_HEADER=${ITHACA_LIB_SOURCE_DIR}/include/ithaca/ap/ap_c.h;APSSH_ACCESS_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/apssh/apssh_access_c.h;ITHACA_LIB_ROOT=${ITHACA_LIB_SOURCE_DIR};APSSH_PROGRAM=$<TARGET_FILE:apssh>;APSSH_TEST_SOFTWARE_KEYS=1"
                ENVIRONMENT_MODIFICATION "PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/python;PYTHONPATH=path_list_prepend:${ITHACA_LIB_SOURCE_DIR}/python/tests/ap_api")
        endif()
        # Hlavicky souboru a pravidla vrstev aplikace (nastroj codemap.py knihovny, docs/layers.json).
        add_test(NAME test_apssh_layers
            COMMAND "${APSSH_PYTHON}" "${ITHACA_LIB_SOURCE_DIR}/tools/codemap.py"
                    --root "${CMAKE_CURRENT_SOURCE_DIR}" --lint --layers "${CMAKE_CURRENT_SOURCE_DIR}/docs/layers.json")
        set_tests_properties(test_apssh_layers PROPERTIES TIMEOUT 120)
    else()
        message(WARNING "apssh: python3 nenalezen, testy Pythonu (test_apssh_app_python, test_apssh_layers) se nespusti.")
    endif()
endif()

message(STATUS "apssh: SSH=${APSSH_WITH_SSH} GUI=${APSSH_WITH_GUI} TESTS=${APSSH_BUILD_TESTS} TEST_HOOKS=${APSSH_ENABLE_TEST_HOOKS}")
