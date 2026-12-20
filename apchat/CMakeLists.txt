# apchat - chat nad protokolem ap (ithaca-lib). Samostatna aplikace: knihovna chatu, sdilena knihovna
# `apchat` (C API apchat_* + cele C API protokolu ap_*), program `apchat` s oknem a testy.
#
#   cmake -S apchat -B build-apchat -G Ninja -DCMAKE_BUILD_TYPE=Release
#   cmake --build build-apchat && ctest --test-dir build-apchat
#
# apchat nelinkuje nic z SSH (to je jen v aplikaci apssh/): webove rozhrani bere z komponenty
# ap_local_web, C API z objektove knihovny ithaca_ap_c.
cmake_minimum_required(VERSION 3.22)
project(apchat VERSION 0.1.0 LANGUAGES C CXX)

# Knihovna: protokol ap + volitelne desktopove GUI (vypnute na Android NDK a iOS).
if(ANDROID OR IOS)
    set(_apchat_default_gui OFF)
else()
    set(_apchat_default_gui ON)
endif()
option(APCHAT_WITH_GUI "Stavet desktopove GUI nad ithaca::gui" ${_apchat_default_gui})
option(APCHAT_ENABLE_TEST_HOOKS "Enable test capture/hooks (forbidden in Release)" OFF)
if(APCHAT_ENABLE_TEST_HOOKS)
    if(CMAKE_BUILD_TYPE MATCHES "^(Release|MinSizeRel)$")
        message(FATAL_ERROR "APCHAT_ENABLE_TEST_HOOKS=ON is strictly forbidden in Release/MinSizeRel builds!")
    endif()
    add_compile_options($<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:__APCHAT_TEST_HOOKS_FORBIDDEN_IN_RELEASE__>)
endif()

# Hardening priznaky prekladace a linkeru pro Release buildy (MUSI byt pred add_subdirectory(ithaca-lib), M-21).
if(MSVC)
    add_compile_options($<$<CONFIG:Release>:/GS> $<$<CONFIG:Release>:/guard:cf>)
    add_link_options($<$<CONFIG:Release>:/DYNAMICBASE> $<$<CONFIG:Release>:/NXCOMPAT>
                     $<$<CONFIG:Release>:/HIGHENTROPYVA> $<$<CONFIG:Release>:/guard:cf>)
else()
    add_compile_options($<$<CONFIG:Release>:-fstack-protector-strong>)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_compile_options($<$<CONFIG:Release>:-U_FORTIFY_SOURCE> $<$<CONFIG:Release>:-D_FORTIFY_SOURCE=2>)
        add_link_options($<$<CONFIG:Release>:-Wl,-z,relro,-z,now> $<$<CONFIG:Release>:-Wl,-z,noexecstack>)
    endif()
endif()

set(ITHACA_LIB_WITH_GUI ${APCHAT_WITH_GUI} CACHE BOOL "" FORCE)
set(ITHACA_GUI_ENABLE_TEST_CAPTURE ${APCHAT_ENABLE_TEST_HOOKS} CACHE BOOL "" FORCE)
set(ITHACA_LIB_WITH_AP ON CACHE BOOL "" FORCE)
set(ITHACA_LIB_WITH_AUDIO OFF CACHE BOOL "")
set(ITHACA_LIB_WITH_MIDI OFF CACHE BOOL "")
set(ITHACA_LIB_WITH_VIEW3D OFF CACHE BOOL "")
set(ITHACA_LIB_BUILD_TESTS OFF CACHE BOOL "")
set(ITHACA_LIB_POSITION_INDEPENDENT_CODE ON CACHE BOOL "")
# Vse, co jde do sdilene knihovny apchat (apchat_core i cile knihovny), musi byt -fPIC (Linux, macOS).
# Volba knihovny plati jen v jejim adresari, proto i tady pro cele apchat.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
# EXCLUDE_FROM_ALL: stavi se jen cile, ktere apchat pouzije (ne priklady knihovny).
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib" ithaca-lib EXCLUDE_FROM_ALL)

option(APCHAT_BUILD_TESTS "Stavet testy apchat" ${PROJECT_IS_TOP_LEVEL})

# --- apchat_protocol_v2: 100 % sans-I/O protokol v2 a MediaGuard -----------------------------------
add_library(apchat_protocol_v2 STATIC
    src/v2/frames.cpp
    src/v2/media_guard.cpp)
ithaca_target_defaults(apchat_protocol_v2)
set_target_properties(apchat_protocol_v2 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(apchat_protocol_v2 PUBLIC cxx_std_20)
target_include_directories(apchat_protocol_v2 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(apchat_protocol_v2
    PUBLIC  ithaca::core ithaca::crypto ithaca::ap_secure
    PRIVATE ithaca::ap_codec)

# --- SQLite 3 (budouci vendored 3rd-party/sqlite3/sqlite3.c, Android NDK amalgamation nebo systemovy SQLite3) ---
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/3rd-party/sqlite3/sqlite3.c")
    add_library(apchat_sqlite3 STATIC "${CMAKE_CURRENT_SOURCE_DIR}/3rd-party/sqlite3/sqlite3.c")
    set_target_properties(apchat_sqlite3 PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(apchat_sqlite3 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/3rd-party/sqlite3")
    target_compile_definitions(apchat_sqlite3 PRIVATE SQLITE_THREADSAFE=1 SQLITE_OMIT_LOAD_EXTENSION=1)
    set(APCHAT_SQLITE3_TARGET apchat_sqlite3)
elseif(ANDROID AND APCHAT_SQLITE3_DIR AND EXISTS "${APCHAT_SQLITE3_DIR}/sqlite3.c")
    add_library(apchat_sqlite3 STATIC "${APCHAT_SQLITE3_DIR}/sqlite3.c")
    set_target_properties(apchat_sqlite3 PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(apchat_sqlite3 PUBLIC "${APCHAT_SQLITE3_DIR}")
    target_compile_definitions(apchat_sqlite3 PRIVATE SQLITE_THREADSAFE=1 SQLITE_OMIT_LOAD_EXTENSION=1)
    if(NOT TARGET SQLite::SQLite3)
        add_library(SQLite::SQLite3 ALIAS apchat_sqlite3)
    endif()
    set(APCHAT_SQLITE3_TARGET SQLite::SQLite3)
else()
    find_package(SQLite3 REQUIRED)
    if(TARGET SQLite3::SQLite3)
        set(APCHAT_SQLITE3_TARGET SQLite3::SQLite3)
    else()
        set(APCHAT_SQLITE3_TARGET SQLite::SQLite3)
    endif()
endif()

# --- apchat_modules: 100 % sans-I/O funkcni moduly (scratchpad.1, group_roster.1, invite, reminder.1, call.1) ---
add_library(apchat_modules STATIC
    src/v2/scratchpad.cpp
    src/v2/group_roster.cpp
    src/v2/invite.cpp
    src/v2/reminder.cpp
    src/v2/call.cpp)
ithaca_target_defaults(apchat_modules)
set_target_properties(apchat_modules PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(apchat_modules PUBLIC cxx_std_20)
target_include_directories(apchat_modules PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(apchat_modules
    PUBLIC  apchat_protocol_v2 ithaca::ap_codec ithaca::ap_identity)

# --- apchat_store_v2: sifrovane uloziste (SQLite 3 AES-256-GCM VFS + BlobStoreV2) ------------------
add_library(apchat_store_v2 STATIC
    src/v2/vfs_aead.cpp
    src/v2/store.cpp)
ithaca_target_defaults(apchat_store_v2)
set_target_properties(apchat_store_v2 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(apchat_store_v2 PUBLIC cxx_std_20)
target_include_directories(apchat_store_v2 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(apchat_store_v2
    PUBLIC  apchat_protocol_v2 apchat_modules ithaca::core ithaca::crypto ithaca::io ithaca::ap_secure
    PRIVATE ithaca::ap_codec ${APCHAT_SQLITE3_TARGET})

# Staticka pojistka izolace apchat_store_v2 (nikdy apchat_totp ani net/ap_device).
get_target_property(_store_v2_links apchat_store_v2 LINK_LIBRARIES)
foreach(_forbidden IN ITEMS apchat_totp apchat_totp_shared ithaca::net ithaca_net ithaca::ap_device ithaca_ap_device)
    if(_forbidden IN_LIST _store_v2_links)
        message(FATAL_ERROR "Bezpecnostni poruseni: apchat_store_v2 nesmi linkovat ${_forbidden}!")
    endif()
endforeach()

# --- apchat_service_v2: Single-Actor jadro v2 (Core Worker, QoS P0..P4, token-bucket, EWMA ETA) ----
add_library(apchat_service_v2 STATIC
    src/v2/service.cpp
    src/v2/migration.cpp)
ithaca_target_defaults(apchat_service_v2)
set_target_properties(apchat_service_v2 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(apchat_service_v2 PUBLIC cxx_std_20)
target_include_directories(apchat_service_v2 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(apchat_service_v2
    PUBLIC  apchat_store_v2 apchat_modules apchat_protocol_v2 ithaca::core ithaca::crypto ithaca::ap_secure
    PRIVATE ithaca::ap_codec)

# --- apchat_transport_v2: adapter ChatServiceV2 <-> ithaca::ap::device::Device + UDP datagramy ----
add_library(apchat_transport_v2 STATIC
    src/v2/ithaca_transport.cpp)
ithaca_target_defaults(apchat_transport_v2)
set_target_properties(apchat_transport_v2 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(apchat_transport_v2 PUBLIC cxx_std_20)
target_include_directories(apchat_transport_v2 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(apchat_transport_v2
    PUBLIC  apchat_service_v2 ithaca::ap_device ithaca::ap_transport ithaca::net
    PRIVATE ithaca::ap_codec)

# --- apchat_v2_shared: stabilni sdilene C ABI v2 (libapchat_v2) ------------------------------------
add_library(apchat_v2_shared SHARED
    src/v2/apchat_c_v2.cpp)
ithaca_target_defaults(apchat_v2_shared)
target_compile_definitions(apchat_v2_shared PRIVATE APCHAT_V2_BUILDING_SHARED)
target_compile_features(apchat_v2_shared PUBLIC cxx_std_20)
target_include_directories(apchat_v2_shared PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
set_target_properties(apchat_v2_shared PROPERTIES
    OUTPUT_NAME apchat_v2
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib"
    ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
target_link_libraries(apchat_v2_shared
    PRIVATE apchat_transport_v2 ithaca::ap_codec ithaca::json)
if(APPLE)
    target_link_options(apchat_v2_shared PRIVATE
        "LINKER:-exported_symbol,_apchat_v2_*")
elseif(UNIX)
    set(_apchat_v2_exports "${CMAKE_CURRENT_BINARY_DIR}/apchat_v2_exports.map")
    file(WRITE "${_apchat_v2_exports}" "{ global: apchat_v2_*; local: *; };\n")
    target_link_options(apchat_v2_shared PRIVATE
        "LINKER:--exclude-libs,ALL"
        "LINKER:--version-script=${_apchat_v2_exports}")
endif()

# --- apchat_totp: fyzicky oddelena enklava TOTP (NIKDY nelinkovat do apchat_core/service_v2!) ------
add_library(apchat_totp STATIC
    src/totp/totp.cpp
    src/totp/totp_export.cpp)
ithaca_target_defaults(apchat_totp)
set_target_properties(apchat_totp PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(apchat_totp PUBLIC cxx_std_20)
target_include_directories(apchat_totp PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(apchat_totp
    PUBLIC  ithaca::core ithaca::crypto
    PRIVATE ithaca::io ithaca::3p_mbedtls)

# --- apchat_totp_shared: fyzicky oddelene C ABI pro TOTP enklavu (libapchat_totp) ------------------
add_library(apchat_totp_shared SHARED
    src/totp/totp_c.cpp)
ithaca_target_defaults(apchat_totp_shared)
target_compile_definitions(apchat_totp_shared PRIVATE APCHAT_TOTP_BUILDING_SHARED)
target_compile_features(apchat_totp_shared PUBLIC cxx_std_20)
target_include_directories(apchat_totp_shared PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
set_target_properties(apchat_totp_shared PROPERTIES
    OUTPUT_NAME apchat_totp
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib"
    ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
target_link_libraries(apchat_totp_shared
    PRIVATE apchat_totp ithaca::core ithaca::crypto ithaca::json)
if(APPLE)
    target_link_options(apchat_totp_shared PRIVATE "LINKER:-exported_symbol,_apchat_totp_*")
elseif(UNIX)
    set(_apchat_totp_exports "${CMAKE_CURRENT_BINARY_DIR}/apchat_totp_exports.map")
    file(WRITE "${_apchat_totp_exports}" "{ global: apchat_totp_*; local: *; };\n")
    target_link_options(apchat_totp_shared PRIVATE
        "LINKER:--exclude-libs,ALL"
        "LINKER:--version-script=${_apchat_totp_exports}")
endif()

# --- apchat_core: ramce, uloziste, automat relace, sluzba, log ---------------------------------------
add_library(apchat_core STATIC
    src/chat_frames.cpp
    src/chat_log.cpp
    src/chat_peer.cpp
    src/chat_service.cpp
    src/chat_store.cpp)
ithaca_target_defaults(apchat_core)
set_target_properties(apchat_core PROPERTIES POSITION_INDEPENDENT_CODE ON)   # jde do libapchat.so
target_compile_features(apchat_core PUBLIC cxx_std_20)
target_include_directories(apchat_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(apchat_core
    PUBLIC  ithaca::core ithaca::crypto ithaca::ap_secure ithaca::ap_control ithaca::ap_device ithaca::json
    PRIVATE ithaca::ap_codec ithaca::io)

# Staticke pojistky izolace enklavy apchat_totp / apchat_totp_shared.
foreach(_totp_tgt IN ITEMS apchat_totp apchat_totp_shared)
    get_target_property(_totp_links ${_totp_tgt} LINK_LIBRARIES)
    foreach(_forbidden IN ITEMS apchat_core apchat_shared apchat_service_v2 apchat_transport_v2 apchat_v2_shared
                                apchat_store_v2 apchat_protocol_v2 apchat_modules
                                apchat_sqlite3 ${APCHAT_SQLITE3_TARGET} SQLite3::SQLite3 SQLite::SQLite3
                                ithaca_ap_device ithaca::ap_device ithaca::net ithaca_net ithaca_ap_c)
        if(_forbidden IN_LIST _totp_links)
            message(FATAL_ERROR "Bezpecnostni poruseni: ${_totp_tgt} nesmi linkovat ${_forbidden}!")
        endif()
    endforeach()
endforeach()
foreach(_chat_tgt IN ITEMS apchat_core apchat_modules apchat_service_v2 apchat_transport_v2 apchat_v2_shared)
    get_target_property(_chat_links ${_chat_tgt} LINK_LIBRARIES)
    foreach(_forbidden IN ITEMS apchat_totp apchat_totp_c apchat_totp_shared)
        if(_forbidden IN_LIST _chat_links)
            message(FATAL_ERROR "Bezpecnostni poruseni: ${_chat_tgt} nesmi linkovat ${_forbidden}!")
        endif()
    endforeach()
endforeach()

# --- sdilena knihovna apchat ------------------------------------------------------------------------
# Objekty C API knihovny + apchat_c.cpp; exportuje ap_* a apchat_*.
add_library(apchat_shared SHARED src/apchat_c.cpp)
ithaca_target_defaults(apchat_shared)
target_compile_definitions(apchat_shared PRIVATE APCHAT_BUILDING_SHARED)
set_target_properties(apchat_shared PROPERTIES
    OUTPUT_NAME apchat
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"   # dll vedle programu a testu
    LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib"
    ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
target_link_libraries(apchat_shared PRIVATE ithaca_ap_c apchat_core ithaca::ap_codec)
if(APPLE)
    target_link_options(apchat_shared PRIVATE "LINKER:-exported_symbol,_ap_*" "LINKER:-exported_symbol,_apchat_*")
elseif(UNIX)
    set(_apchat_exports "${CMAKE_CURRENT_BINARY_DIR}/apchat_exports.map")
    file(WRITE "${_apchat_exports}" "{ global: ap_*; apchat_*; local: *; };\n")
    target_link_options(apchat_shared PRIVATE "LINKER:--exclude-libs,ALL" "LINKER:--version-script=${_apchat_exports}")
endif()

# Rekurzivni sber vsech primych i tranzitivnich linkovanych knihoven pro staticke bezpecnostni pojistky.
function(_apchat_collect_transitive_links _out_var _root_target)
    set(_visited "")
    set(_queue "${_root_target}")
    while(_queue)
        list(POP_FRONT _queue _cur)
        if(_cur IN_LIST _visited)
            continue()
        endif()
        list(APPEND _visited "${_cur}")
        if(TARGET "${_cur}")
            get_target_property(_type "${_cur}" TYPE)
            if(_type STREQUAL "ALIAS")
                get_target_property(_aliased "${_cur}" ALIASED_TARGET)
                if(_aliased AND NOT _aliased IN_LIST _visited)
                    list(APPEND _queue "${_aliased}")
                endif()
            else()
                foreach(_prop IN ITEMS LINK_LIBRARIES INTERFACE_LINK_LIBRARIES)
                    get_target_property(_deps "${_cur}" ${_prop})
                    if(_deps)
                        foreach(_dep IN LISTS _deps)
                            string(REGEX REPLACE "^\\$<LINK_ONLY:(.+)>$" "\\1" _clean_dep "${_dep}")
                            if( NOT _clean_dep MATCHES "^\\$<" AND NOT _clean_dep IN_LIST _visited)
                                list(APPEND _queue "${_clean_dep}")
                            endif()
                        endforeach()
                    endif()
                endforeach()
            endif()
        endif()
    endwhile()
    list(REMOVE_ITEM _visited "${_root_target}")
    set(${_out_var} "${_visited}" PARENT_SCOPE)
endfunction()

# --- desktopove programy apchat a apchat-totp-helper (staticke linkovani bez externich .so/.dylib) ---
if(NOT ANDROID AND NOT IOS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/app/main.cpp")
    if(APCHAT_WITH_GUI)
        ithaca_add_executable(apchat
            SOURCES app/main.cpp app/chat_gui_app.cpp
            DEPS apchat_transport_v2 ithaca::gui ithaca::view ithaca::process
                 ithaca::ap_device ithaca::ap_codec ithaca::crypto ithaca::json ithaca::core
            OUTPUT_DIR "${PROJECT_BINARY_DIR}")
        target_compile_definitions(apchat PRIVATE APCHAT_HAS_GUI=1)
        target_include_directories(apchat PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/app")
        set_target_properties(apchat PROPERTIES
            C_VISIBILITY_PRESET hidden
            CXX_VISIBILITY_PRESET hidden
            VISIBILITY_INLINES_HIDDEN ON
            ENABLE_EXPORTS OFF)
        if(APCHAT_ENABLE_TEST_HOOKS)
            target_compile_definitions(apchat PRIVATE APCHAT_ENABLE_TEST_HOOKS=1)
        endif()

        ithaca_add_executable(apchat-totp-helper
            SOURCES app/totp_helper_main.cpp app/totp_helper_app.cpp
            DEPS apchat_totp ithaca::gui ithaca::view ithaca::io ithaca::json ithaca::core
            OUTPUT_DIR "${PROJECT_BINARY_DIR}")
        target_include_directories(apchat-totp-helper PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/app")
        set_target_properties(apchat-totp-helper PROPERTIES
            C_VISIBILITY_PRESET hidden
            CXX_VISIBILITY_PRESET hidden
            VISIBILITY_INLINES_HIDDEN ON
            ENABLE_EXPORTS OFF)
        if(APCHAT_ENABLE_TEST_HOOKS)
            target_compile_definitions(apchat-totp-helper PRIVATE APCHAT_ENABLE_TEST_HOOKS=1)
        endif()

        # Staticka pojistka izolace apchat-totp-helper: NULA SQLite, NULA chat/v2, NULA site!
        _apchat_collect_transitive_links(_totp_helper_all_links apchat-totp-helper)
        foreach(_forbidden IN ITEMS apchat_totp_shared apchat_core apchat_shared
                                    apchat_protocol_v2 apchat_modules apchat_store_v2
                                    apchat_service_v2 apchat_transport_v2 apchat_v2_shared
                                    apchat_sqlite3 ${APCHAT_SQLITE3_TARGET} SQLite3::SQLite3 SQLite::SQLite3
                                    ithaca::net ithaca_net ithaca::ap_device ithaca_ap_device
                                    ithaca::ap_transport ithaca_ap_transport ithaca_ap_c)
            if(_forbidden IN_LIST _totp_helper_all_links)
                message(FATAL_ERROR "Bezpecnostni poruseni: apchat-totp-helper nesmi (ani tranzitivne) linkovat ${_forbidden}!")
            endif()
        endforeach()
    else()
        ithaca_add_executable(apchat
            SOURCES app/main.cpp
            DEPS apchat_transport_v2 ithaca::ap_device ithaca::ap_codec ithaca::crypto ithaca::json ithaca::core
            OUTPUT_DIR "${PROJECT_BINARY_DIR}")
        target_compile_definitions(apchat PRIVATE APCHAT_HAS_GUI=0)
        target_include_directories(apchat PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/app")
        set_target_properties(apchat PROPERTIES
            C_VISIBILITY_PRESET hidden
            CXX_VISIBILITY_PRESET hidden
            VISIBILITY_INLINES_HIDDEN ON
            ENABLE_EXPORTS OFF)
        if(APCHAT_ENABLE_TEST_HOOKS)
            target_compile_definitions(apchat PRIVATE APCHAT_ENABLE_TEST_HOOKS=1)
        endif()
    endif()

    # Staticka pojistka izolace programu apchat: NIKDY legacy v1 apchat_core, NIKDY apchat_totp* ani sdilene apchat_v2_shared/apchat_shared (M-48)!
    _apchat_collect_transitive_links(_apchat_exe_all_links apchat)
    foreach(_forbidden IN ITEMS apchat_core apchat_totp apchat_totp_c apchat_totp_shared apchat_v2_shared apchat_shared)
        if(_forbidden IN_LIST _apchat_exe_all_links)
            message(FATAL_ERROR "Bezpecnostni poruseni: program apchat nesmi linkovat ${_forbidden}!")
        endif()
    endforeach()
endif()

# --- testy ------------------------------------------------------------------------------------------
if(APCHAT_BUILD_TESTS)
    enable_testing()
    ithaca_add_tests(apchat "${CMAKE_CURRENT_SOURCE_DIR}/tests" apchat_core ithaca::ap_codec ithaca::io ithaca::crypto)
    file(GLOB _apchat_tests "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_*.cpp")
    foreach(_source IN LISTS _apchat_tests)
        get_filename_component(_stem "${_source}" NAME_WE)
        string(REGEX REPLACE "^test_" "" _short "${_stem}")
        target_compile_definitions(test_apchat_${_short} PRIVATE APCHAT_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
        target_include_directories(test_apchat_${_short} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    endforeach()
    # C API proti sdilene knihovne apchat.
    if(TARGET test_apchat_c_api)
        target_link_libraries(test_apchat_c_api PRIVATE apchat_shared)
    endif()

    # Unit testy apchat v2 a izolovane enklavy apchat_totp.
    ithaca_add_test(test_apchat_v2_frames
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_frames.cpp"
        apchat_protocol_v2 ithaca::ap_codec ithaca::crypto)
    ithaca_add_test(test_apchat_v2_media_guard
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_media_guard.cpp"
        apchat_protocol_v2)
    ithaca_add_test(test_apchat_v2_scratchpad
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_scratchpad.cpp"
        apchat_modules ithaca::ap_codec)
    ithaca_add_test(test_apchat_v2_group_roster
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_group_roster.cpp"
        apchat_modules ithaca::ap_codec ithaca::crypto)
    ithaca_add_test(test_apchat_v2_invite
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_invite.cpp"
        apchat_modules ithaca::ap_codec ithaca::crypto)
    ithaca_add_test(test_apchat_v2_reminder
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_reminder.cpp"
        apchat_modules ithaca::ap_codec)
    ithaca_add_test(test_apchat_v2_call
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_call.cpp"
        apchat_modules ithaca::ap_codec ithaca::crypto)
    ithaca_add_test(test_apchat_v2_store
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_store.cpp"
        apchat_store_v2 ithaca::ap_codec ithaca::crypto ithaca::io)
    ithaca_add_test(test_apchat_v2_service
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_service.cpp"
        apchat_service_v2 ithaca::ap_codec ithaca::crypto ithaca::io)
    ithaca_add_test(test_apchat_v2_inbound_and_transport
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_inbound_and_transport.cpp"
        apchat_transport_v2 ithaca::ap_codec ithaca::crypto ithaca::io ithaca::ap_connection)
    ithaca_add_test(test_apchat_v2_c_api
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_c_api.cpp"
        apchat_v2_shared ithaca::crypto ithaca::json)
    target_include_directories(test_apchat_v2_c_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/include")
    ithaca_add_test(test_apchat_v2_persistence_and_migration
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/v2/test_v2_persistence_and_migration.cpp"
        apchat_transport_v2 apchat_v2_shared ithaca::ap_codec ithaca::ap_identity ithaca::crypto ithaca::io ithaca::json)
    target_include_directories(test_apchat_v2_persistence_and_migration PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/include")
    ithaca_add_test(test_apchat_totp
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/totp/test_totp.cpp"
        apchat_totp ithaca::io)
    ithaca_add_test(test_apchat_totp_export
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/totp/test_totp_export.cpp"
        apchat_totp ithaca::io)
    ithaca_add_test(test_apchat_totp_c_api
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/totp/test_totp_c_api.cpp"
        apchat_totp_shared ithaca::json)
    target_include_directories(test_apchat_totp_c_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/include")
    # Overeni, ze apchat_totp testy nelinkuji apchat_core, apchat_service_v2 ani ithaca_ap_device.
    foreach(_totp_test IN ITEMS test_apchat_totp test_apchat_totp_export test_apchat_totp_c_api)
        get_target_property(_totp_test_links ${_totp_test} LINK_LIBRARIES)
        foreach(_forbidden IN ITEMS apchat_core apchat_shared apchat_service_v2 apchat_v2_shared
                                    ithaca_ap_device ithaca::ap_device)
            if(_forbidden IN_LIST _totp_test_links)
                message(FATAL_ERROR "${_totp_test} nesmi linkovat ${_forbidden}!")
            endif()
        endforeach()
    endforeach()
    # Overeni, ze apchat_shared nelinkuje apchat_totp ani apchat_totp_shared.
    get_target_property(_shared_links apchat_shared LINK_LIBRARIES)
    foreach(_forbidden IN ITEMS apchat_totp apchat_totp_shared)
        if(_forbidden IN_LIST _shared_links)
            message(FATAL_ERROR "Bezpecnostni poruseni: apchat_shared nesmi linkovat ${_forbidden}!")
        endif()
    endforeach()
    if(APCHAT_WITH_GUI)
        ithaca_add_test(test_apchat_gui
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/gui/test_apchat_gui.cpp"
            apchat_transport_v2 apchat_totp ithaca::gui ithaca::view ithaca::process ithaca::io ithaca::json ithaca::core)
        target_sources(test_apchat_gui PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/app/chat_gui_app.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/app/totp_helper_app.cpp")
        target_compile_definitions(test_apchat_gui PRIVATE APCHAT_BUILDING_GUI_TESTS=1)
        target_include_directories(test_apchat_gui PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/app"
            "${CMAKE_CURRENT_SOURCE_DIR}/include")
    endif()

    set(_apchat_release_hooks_gate "${CMAKE_CURRENT_BINARY_DIR}/TestReleaseHooksGate.cmake")
    file(WRITE "${_apchat_release_hooks_gate}" [=[
file(REMOVE_RECURSE "${TEST_BINARY_DIR}")
execute_process(
    COMMAND "${CMAKE_COMMAND}" -S "${TEST_SOURCE_DIR}" -B "${TEST_BINARY_DIR}"
            -DCMAKE_BUILD_TYPE=Release -DAPCHAT_ENABLE_TEST_HOOKS=ON
    RESULT_VARIABLE _rc
    OUTPUT_VARIABLE _out
    ERROR_VARIABLE  _err)
file(REMOVE_RECURSE "${TEST_BINARY_DIR}")
if(_rc EQUAL 0)
    message(FATAL_ERROR "Expected CMake configure to fail for Release + APCHAT_ENABLE_TEST_HOOKS=ON, but it succeeded!")
endif()
]=])
    add_test(NAME test_apchat_cmake_release_hooks_gate
        COMMAND "${CMAKE_COMMAND}"
                "-DTEST_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
                "-DTEST_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/_test_l29_gate"
                -P "${_apchat_release_hooks_gate}")
    set_tests_properties(test_apchat_cmake_release_hooks_gate PROPERTIES TIMEOUT 60)

    ithaca_find_python(APCHAT_PYTHON)
    if(APCHAT_PYTHON)
        add_test(NAME test_apchat_fixture_generated
            COMMAND "${APCHAT_PYTHON}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_chat_fixture.py" --check)
        add_test(NAME test_apchat_layers
            COMMAND "${APCHAT_PYTHON}" "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/tools/codemap.py"
                    --root "${CMAKE_CURRENT_SOURCE_DIR}" --lint
                    --layers "${CMAKE_CURRENT_SOURCE_DIR}/docs/layers.json"
                    --exclude "3rd-party,vendor,2refactor,.git,.venv,logs,orchestrator_data,node_modules,__pycache__,docs,proposal-eye,proposal-asset-models,.claude,CAPChatTotp,CAPChatV2")
    endif()
    if(APCHAT_PYTHON AND TARGET apchat)
        set(_apchat_py_env
            "APCHAT_LIBRARY=$<TARGET_FILE:apchat_shared>"
            "AP_LIBRARY=$<TARGET_FILE:apchat_shared>"
            "APCHAT_V2_LIBRARY=$<TARGET_FILE:apchat_v2_shared>"
            "APCHAT_TOTP_LIBRARY=$<TARGET_FILE:apchat_totp_shared>"
            "APCHAT_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/apchat/apchat_c.h"
            "APCHAT_V2_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/apchat/v2/apchat_c_v2.h"
            "APCHAT_TOTP_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/apchat/totp/totp_c.h"
            "AP_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/include/ithaca/ap/ap_c.h"
            "ITHACA_LIB_ROOT=${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib"
            "APCHAT_PROGRAM=$<TARGET_FILE:apchat>"
            "APCHAT_TEST_HOOKS_ENABLED=$<BOOL:${APCHAT_ENABLE_TEST_HOOKS}>")
        if(TARGET apchat-totp-helper)
            list(APPEND _apchat_py_env "APCHAT_TOTP_HELPER_PROGRAM=$<TARGET_FILE:apchat-totp-helper>")
        endif()
        add_test(NAME test_apchat_python
            COMMAND "${APCHAT_PYTHON}" -m unittest discover -s "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -t "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -v)
        set_tests_properties(test_apchat_python PROPERTIES TIMEOUT 900
            ENVIRONMENT "${_apchat_py_env}"
            ENVIRONMENT_MODIFICATION "PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/python;PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/python;PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/python/tests/ap_api")
    endif()
endif()
