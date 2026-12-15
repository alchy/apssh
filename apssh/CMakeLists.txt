# apssh - aplikace nad protokolem ap (ithaca-lib): program `apssh` (radkovy program a `apssh gui`),
# vzdaleny pristup (SSH uvnitr relace mezi zarizenimi), sdilena knihovna `apssh` pro balicek Pythonu
# apssh_app a testy. Samostatny projekt nad knihovnou (stejne jako apchat/):
#
#   cmake -S apssh -B build-apssh -G Ninja -DCMAKE_BUILD_TYPE=Release
#   cmake --build build-apssh && ctest --test-dir build-apssh
#
# Knihovna ithaca-lib drzi jen protokol (kodek, udalosti, bezpecny kanal, identita, rizeni, transport,
# spojeni, profil, fasada Device, obecne mistni webove rozhrani apssh_local_web a ploche C API).
# Tady je, co patri jen aplikaci apssh (jmena cilu se pri presunu nezmenila):
#
#   ithaca::osauth          overeni hesla uctu operacniho systemu (Windows LogonUser, jinde PAM)
#   ithaca::3p_libssh       libssh 0.12 nad mbedTLS knihovny (LGPL-2.1, staticky)     [APSSH_WITH_SSH]
#   ithaca::apssh_ssh       L3: klient a server SSH nad relaci (ByteStream)            [APSSH_WITH_SSH]
#   ithaca::apssh_access    L6: sluzba cile a prikaz na jinem zarizeni                 [APSSH_WITH_SSH]
#   ithaca::apssh_local_ui  L6: sluzba a stranka `apssh gui` nad apssh_local_web
#   ithaca_apssh_c_access   objekty C API vzdaleneho pristupu (include/apssh/apssh_access_c.h)
#   apssh_shared            sdilena knihovna `apssh`: C API knihovny + vzdaleny pristup
#   apssh                   program
cmake_minimum_required(VERSION 3.22)
project(apssh LANGUAGES C CXX)

set(APSSH_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
set(APSSH_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib")

# Vzdaleny pristup (prikazy exec, shell, listen --allow-exec; apssh_access_* v C API). Potrebuje libssh
# (LGPL-2.1), ktera se linkuje staticky do programu a do sdilene knihovny a sdili s komponentou crypto
# knihovny jednu kopii mbedTLS (co z licence plyne: docs/third_party.md). Bez SSH program prikazy
# na jinem zarizeni hlasi jako nedostupne a apssh_access_* vraceji APSSH_UNSUPPORTED.
option(APSSH_WITH_SSH "Vzdaleny pristup: SSH nad relaci (libssh, LGPL-2.1, staticky)" ON)
option(APSSH_BUILD_TESTS "Stavet testy apssh" ${PROJECT_IS_TOP_LEVEL})

# Knihovna: jen protokol, bez okna, zvuku a MIDI.
set(ITHACA_LIB_WITH_APSSH ON CACHE BOOL "" FORCE)
set(ITHACA_LIB_WITH_GUI OFF CACHE BOOL "")
set(ITHACA_LIB_WITH_AUDIO OFF CACHE BOOL "")
set(ITHACA_LIB_WITH_MIDI OFF CACHE BOOL "")
set(ITHACA_LIB_WITH_VIEW3D OFF CACHE BOOL "")
set(ITHACA_LIB_BUILD_TESTS OFF CACHE BOOL "")
set(ITHACA_LIB_POSITION_INDEPENDENT_CODE ON CACHE BOOL "")
# Vse, co jde do sdilene knihovny apssh, musi byt -fPIC (Linux, macOS).
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
# libssh potrebuje v mbedTLS moduly navic (hlavne zamky vlaken); knihovna je prida z doplnku konfigurace.
if(APSSH_WITH_SSH)
    set(ITHACA_LIB_MBEDTLS_USER_CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/src/mbedtls/ithaca_mbedtls_ssh_config.h" CACHE FILEPATH "" FORCE)
else()
    set(ITHACA_LIB_MBEDTLS_USER_CONFIG "" CACHE FILEPATH "" FORCE)
endif()
# EXCLUDE_FROM_ALL: stavi se jen cile, ktere apssh pouzije (ne priklady knihovny).
add_subdirectory("${APSSH_LIB_DIR}" ithaca-lib EXCLUDE_FROM_ALL)

set(_apssh_include "${CMAKE_CURRENT_SOURCE_DIR}/include")

# --- osauth: overeni hesla uctu operacniho systemu ---------------------------------------------------
# Windows: LogonUserW (advapi32). Linux a macOS: PAM, kdyz jsou pri konfiguraci hlavicky
# (security/pam_appl.h) a knihovna pam; jinak adapter, ktery overit neumi. Viz docs/osauth.md.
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
    # Klient a server SSH (libssh) nad portem ByteStream, klic hostitele z uvodni vymeny, povoleni
    # a pocitani pokusu, `exec` pres komponentu process. Zadna verejna hlavicka libssh nevklada.
    add_library(ithaca_apssh_ssh STATIC
        src/ssh/access_control.cpp
        src/ssh/bridge.cpp
        src/ssh/byte_stream.cpp
        src/ssh/command_runner.cpp
        src/ssh/host_key.cpp
        src/ssh/ssh_client.cpp
        src/ssh/ssh_server.cpp)
    add_library(ithaca::apssh_ssh ALIAS ithaca_apssh_ssh)
    ithaca_target_defaults(ithaca_apssh_ssh)
    target_compile_features(ithaca_apssh_ssh PUBLIC cxx_std_20)
    target_include_directories(ithaca_apssh_ssh PUBLIC "${_apssh_include}")
    target_link_libraries(ithaca_apssh_ssh
        PUBLIC  ithaca::core ithaca::crypto ithaca::osauth ithaca::process ithaca::apssh_secure
        PRIVATE ithaca::net ithaca::apssh_events ithaca::apssh_codec ithaca::json ithaca::3p_libssh)

    # --- apssh_access (L6): vzdaleny pristup nad fasadou zarizeni ------------------------------
    # Sluzba cile (klic hostitele a pokusy v profilu, vlakno na prichozi relaci) a spojeni
    # volajiciho: relace "apssh" fasady + SSH nad ni.
    add_library(ithaca_apssh_access STATIC
        src/access/remote_access.cpp)
    add_library(ithaca::apssh_access ALIAS ithaca_apssh_access)
    ithaca_target_defaults(ithaca_apssh_access)
    target_compile_features(ithaca_apssh_access PUBLIC cxx_std_20)
    target_include_directories(ithaca_apssh_access PUBLIC "${_apssh_include}")
    target_link_libraries(ithaca_apssh_access
        PUBLIC  ithaca::apssh_device ithaca::apssh_ssh ithaca::osauth ithaca::core
        PRIVATE ithaca::apssh_events ithaca::io)
endif()

# --- apssh_local_ui (L6): webove rozhrani `apssh gui` ---------------------------------------------
# Sluzba nad fasadou Device (snimek stavu, akce, zkouska spojeni) za obecnym webovym rozhranim
# knihovny (apssh_local_web) a stranka vlozena do programu: index.html, app.css a app.js ze slozky
# src/local_ui/static prevadi pri prekladu cmake/ApsshLocalUiAssets.cmake knihovny na zdroj C++.
# S APSSH_WITH_SSH umi i prikazy na jinem zarizeni (apssh_access); bez nej je hlasi jako nedostupne.
set(_local_ui_static "${CMAKE_CURRENT_SOURCE_DIR}/src/local_ui/static")
set(_local_ui_assets "${CMAKE_CURRENT_BINARY_DIR}/local_ui_assets.cpp")
add_custom_command(
    OUTPUT "${_local_ui_assets}"
    COMMAND "${CMAKE_COMMAND}" "-DASSET_DIR=${_local_ui_static}" "-DOUTPUT=${_local_ui_assets}"
            -P "${ITHACA_LIB_SOURCE_DIR}/cmake/ApsshLocalUiAssets.cmake"
    DEPENDS "${_local_ui_static}/index.html" "${_local_ui_static}/app.css" "${_local_ui_static}/app.js"
            "${ITHACA_LIB_SOURCE_DIR}/cmake/ApsshLocalUiAssets.cmake"
    COMMENT "apssh_local_ui: vlozeni stranky (index.html, app.css, app.js)"
    VERBATIM)
add_library(ithaca_apssh_local_ui STATIC
    src/local_ui/apssh_page.cpp
    src/local_ui/local_service.cpp
    "${_local_ui_assets}")
add_library(ithaca::apssh_local_ui ALIAS ithaca_apssh_local_ui)
ithaca_target_defaults(ithaca_apssh_local_ui)
target_compile_features(ithaca_apssh_local_ui PUBLIC cxx_std_20)
target_include_directories(ithaca_apssh_local_ui PUBLIC "${_apssh_include}")
target_link_libraries(ithaca_apssh_local_ui
    PUBLIC  ithaca::core ithaca::apssh_device ithaca::apssh_local_web
    PRIVATE ithaca::net ithaca::crypto ithaca::apssh_codec ithaca::apssh_identity ithaca::apssh_control ithaca::json)
if(APSSH_WITH_SSH)
    target_compile_definitions(ithaca_apssh_local_ui PRIVATE ITHACA_APSSH_WITH_SSH)
    target_link_libraries(ithaca_apssh_local_ui PRIVATE ithaca::apssh_access ithaca::apssh_ssh ithaca::osauth)
endif()

# --- C API vzdaleneho pristupu a sdilena knihovna `apssh` --------------------------------------------
# Objekty C API knihovny (ithaca_apssh_c, cele apssh_* protokolu) + apssh_access_* / apssh_device_exec
# (include/apssh/apssh_access_c.h). Bez SSH funkce vzdaleneho pristupu vraceji APSSH_UNSUPPORTED.
# apssh_c_access.cpp pouziva vnitrni hlavicky C API knihovny (src/apssh/c_api: prevod chyb a JSON,
# vazba zarizeni) - zatim primo, pozdeji pres verejne apssh_c_extension.h.
add_library(ithaca_apssh_c_access OBJECT src/c_api/apssh_c_access.cpp)
ithaca_target_defaults(ithaca_apssh_c_access)
set_target_properties(ithaca_apssh_c_access PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(ithaca_apssh_c_access
    PUBLIC  "${_apssh_include}"
    PRIVATE "${ITHACA_LIB_SOURCE_DIR}/src/apssh/c_api")
target_link_libraries(ithaca_apssh_c_access PUBLIC ithaca_apssh_c)
if(APSSH_WITH_SSH)
    # libssh je staticky uvnitr knihovny `apssh`; jeji symboly (ani symboly mbedTLS) se neexportuji.
    target_compile_definitions(ithaca_apssh_c_access PRIVATE ITHACA_APSSH_WITH_SSH)
    target_link_libraries(ithaca_apssh_c_access PUBLIC ithaca::apssh_access ithaca::apssh_ssh ithaca::osauth)
endif()

# Sdilena knihovna `apssh` aplikace (apssh.dll / libapssh.so / libapssh.dylib) pro balicek Pythonu
# apssh_app (a apssh). Exportuji se jen apssh_* (stejna pravidla jako sdilena knihovna ithaca-lib).
add_library(apssh_shared SHARED)
ithaca_target_defaults(apssh_shared)
target_include_directories(apssh_shared PUBLIC "${_apssh_include}" "${ITHACA_LIB_SOURCE_DIR}/include")
set_target_properties(apssh_shared PROPERTIES
    OUTPUT_NAME apssh
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"   # dll vedle programu a testu
    LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib"
    ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
# Objekty primo pripojenych objektovych knihoven jdou do knihovny prave jednou (CMake >= 3.12).
target_link_libraries(apssh_shared PRIVATE ithaca_apssh_c ithaca_apssh_c_access)
if(APPLE)
    target_link_options(apssh_shared PRIVATE "LINKER:-exported_symbol,_apssh_*")
elseif(UNIX)
    set(_apssh_exports "${CMAKE_CURRENT_BINARY_DIR}/apssh_exports.map")
    file(WRITE "${_apssh_exports}" "{ global: apssh_*; local: *; };\n")
    target_link_options(apssh_shared PRIVATE "LINKER:--exclude-libs,ALL" "LINKER:--version-script=${_apssh_exports}")
    set_property(TARGET apssh_shared APPEND PROPERTY LINK_DEPENDS "${_apssh_exports}")
endif()

# --- program apssh -------------------------------------------------------------------------------------
# Cely prubeh zarizeni proti skutecnemu relay nad fasadou ithaca::apssh_device (profil na disku,
# registrace, pridani zarizeni, seznam, spojeni s merenim, naslouchani), `apssh gui` a s SSH prikazy
# na jinem zarizeni. Program vznikne v koreni slozky sestaveni. Pouziti: app/main.cpp, docs/program.md.
ithaca_add_executable(apssh
    SOURCES app/main.cpp app/console.cpp
    DEPS ithaca::apssh_device ithaca::apssh_local_ui ithaca::apssh_transport ithaca::net
    OUTPUT_DIR "${PROJECT_BINARY_DIR}")
if(WIN32)
    target_link_libraries(apssh PRIVATE shell32)   # ShellExecuteW (otevreni prohlizece)
endif()
if(APSSH_WITH_SSH)
    # Prikazy exec, shell a listen --allow-exec (SSH nad relaci). libssh je staticky uvnitr programu
    # (jeden soubor, zadna dalsi knihovna vedle nej).
    target_compile_definitions(apssh PRIVATE ITHACA_APSSH_WITH_SSH)
    target_link_libraries(apssh PRIVATE ithaca::apssh_access ithaca::apssh_ssh)
    # Text licence libssh (LGPL-2.1) vedle programu - siri se spolu s nim (docs/third_party.md).
    add_custom_command(TARGET apssh POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "${CMAKE_CURRENT_SOURCE_DIR}/3rd-party/libssh/COPYING" "$<TARGET_FILE_DIR:apssh>/LICENSE-libssh.txt"
        VERBATIM)
endif()

# --- testy ----------------------------------------------------------------------------------------------
# C++ testy (doctest) maji stejna jmena jako driv v knihovne; pomocne hlavicky testu (apssh_test_util.h,
# io_test_dir.h) a zlate vektory (tests/fixtures/apssh) bere ze slozky tests/ knihovny (jen cteni).
if(APSSH_BUILD_TESTS)
    enable_testing()
    set(_lib_tests "${ITHACA_LIB_SOURCE_DIR}/tests")
    set(_apssh_fixtures "${_lib_tests}/fixtures/apssh")
    set(_apssh_all ithaca::apssh_identity ithaca::apssh_secure ithaca::apssh_events ithaca::apssh_codec
                   ithaca::crypto ithaca::io)

    # osauth: skutecne heslo uctu se v testech NIKDY nepouziva a adapter systemu se s heslem nevola
    # (kazdy pokus by se pocital do zamykani uctu): zkousi se jen ucet procesu, prazdne heslo
    # a testovaci overovac.
    ithaca_add_tests(osauth "${CMAKE_CURRENT_SOURCE_DIR}/tests/osauth" ithaca::osauth)
    ithaca_add_test(test_osauth_example "${CMAKE_CURRENT_SOURCE_DIR}/tests/osauth/example_osauth.cpp" ithaca::osauth)

    # Sluzba a stranka `apssh gui` bez relay (LocalService, apsshPage); obecnou cast weboveho rozhrani
    # zkousi knihovna. Pise jen do docasnych slozek.
    ithaca_add_tests(apssh_local_ui "${CMAKE_CURRENT_SOURCE_DIR}/tests/local_ui"
        ithaca::apssh_local_ui ithaca::apssh_device ithaca::net ${_apssh_all})
    target_include_directories(test_apssh_local_ui_local_service PRIVATE "${_lib_tests}")

    # SSH nad proudem v pameti: klient i server v jednom procesu, heslo overuje testovaci overovac.
    if(APSSH_WITH_SSH)
        ithaca_add_tests(apssh_ssh "${CMAKE_CURRENT_SOURCE_DIR}/tests/ssh"
            ithaca::apssh_ssh ithaca::osauth ithaca::process ${_apssh_all})
        file(GLOB _ssh_sources "${CMAKE_CURRENT_SOURCE_DIR}/tests/ssh/test_*.cpp")
        foreach(_source IN LISTS _ssh_sources)
            get_filename_component(_stem "${_source}" NAME_WE)
            string(REGEX REPLACE "^test_" "" _short "${_stem}")
            target_compile_definitions(test_apssh_ssh_${_short} PRIVATE APSSH_TEST_FIXTURE_DIR="${_apssh_fixtures}")
            target_include_directories(test_apssh_ssh_${_short} PRIVATE "${_lib_tests}/apssh")
            set_tests_properties(test_apssh_ssh_${_short} PROPERTIES TIMEOUT 120)
        endforeach()
        # Test mezi serveru mluvi s cilem primo pres libssh a vnitrni most (src/ssh/bridge.h).
        target_link_libraries(test_apssh_ssh_server_limits PRIVATE ithaca::3p_libssh ithaca::net)
        # Prekladany priklad ze stranky docs/apssh_ssh.md.
        ithaca_add_test(test_apssh_ssh_example "${CMAKE_CURRENT_SOURCE_DIR}/tests/ssh/example_apssh_ssh.cpp" ithaca::apssh_ssh ithaca::osauth)
        set_tests_properties(test_apssh_ssh_example PROPERTIES TIMEOUT 120)
    endif()

    # C API vzdaleneho pristupu proti sdilene knihovne apssh (dll vedle testu, pro jistotu i v PATH).
    ithaca_add_test(test_apssh_c_access "${CMAKE_CURRENT_SOURCE_DIR}/tests/c_api/test_apssh_c_access.cpp" apssh_shared)
    set_tests_properties(test_apssh_c_access PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:$<TARGET_FILE_DIR:apssh_shared>")

    # Testy Pythonu (balicek apssh_app nad apssh knihovny): vzdaleny pristup, `apssh gui` a program.
    # Bez balicku cffi se test preskoci (kod 77). Pomocny relay a testovaci server jsou v testech
    # Pythonu knihovny (python/tests/apssh_api; jen cteni).
    ithaca_find_python(APSSH_PYTHON)
    if(APSSH_PYTHON)
        add_test(NAME test_apssh_app_python
            COMMAND "${APSSH_PYTHON}" "${ITHACA_LIB_SOURCE_DIR}/python/tests/run_with_python.py" -m unittest discover -v
                    -s "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -t "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -p "test_*.py")
        set_tests_properties(test_apssh_app_python PROPERTIES
            SKIP_RETURN_CODE 77
            TIMEOUT 300
            ENVIRONMENT "ITHACA_PYTHON_REQUIRES=cffi;ITHACA_PYTHON_INSTALL=python3 -m pip install -r deps/ithaca-lib/python/apssh/requirements.txt;APSSH_LIBRARY=$<TARGET_FILE:apssh_shared>;APSSH_HEADER=${ITHACA_LIB_SOURCE_DIR}/include/ithaca/apssh/apssh_c.h;APSSH_ACCESS_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/apssh/apssh_access_c.h;ITHACA_LIB_ROOT=${ITHACA_LIB_SOURCE_DIR};APSSH_PROGRAM=$<TARGET_FILE:apssh>"
            ENVIRONMENT_MODIFICATION "PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/python;PYTHONPATH=path_list_prepend:${ITHACA_LIB_SOURCE_DIR}/python/tests/apssh_api")
        # Hlavicky souboru a pravidla vrstev aplikace (nastroj codemap.py knihovny, docs/layers.json).
        add_test(NAME test_apssh_layers
            COMMAND "${APSSH_PYTHON}" "${ITHACA_LIB_SOURCE_DIR}/tools/codemap.py"
                    --root "${CMAKE_CURRENT_SOURCE_DIR}" --lint --layers "${CMAKE_CURRENT_SOURCE_DIR}/docs/layers.json")
        set_tests_properties(test_apssh_layers PROPERTIES TIMEOUT 120)
    else()
        message(WARNING "apssh: python3 nenalezen, testy Pythonu (test_apssh_app_python, test_apssh_layers) se nespusti.")
    endif()
endif()

message(STATUS "apssh: SSH=${APSSH_WITH_SSH} TESTS=${APSSH_BUILD_TESTS}")
