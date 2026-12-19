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

# Knihovna: jen protokol, bez okna, zvuku a MIDI.
set(ITHACA_LIB_WITH_AP ON CACHE BOOL "" FORCE)
set(ITHACA_LIB_WITH_GUI OFF CACHE BOOL "")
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

# Hardening priznaky prekladace a linkeru pro Release buildy.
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

option(APCHAT_BUILD_TESTS "Stavet testy apchat" ${PROJECT_IS_TOP_LEVEL})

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

# --- program apchat ---------------------------------------------------------------------------------
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/app/main.cpp")
    set(_ui_static "${CMAKE_CURRENT_SOURCE_DIR}/ui")
    set(_ui_assets "${CMAKE_CURRENT_BINARY_DIR}/apchat_ui_assets.cpp")
    add_custom_command(
        OUTPUT "${_ui_assets}"
        COMMAND "${CMAKE_COMMAND}" "-DASSET_DIR=${_ui_static}" "-DOUTPUT=${_ui_assets}" "-DNAMESPACE=apchat::ui"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/cmake/ApLocalUiAssets.cmake"
        DEPENDS "${_ui_static}/index.html" "${_ui_static}/app.css" "${_ui_static}/app.js"
                "${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/cmake/ApLocalUiAssets.cmake"
        COMMENT "apchat: vlozeni stranky okna"
        VERBATIM)
    ithaca_add_executable(apchat
        SOURCES app/main.cpp app/chat_backend.cpp "${_ui_assets}"
        DEPS apchat_core ithaca::ap_local_web ithaca::ap_device ithaca::ap_codec ithaca::crypto ithaca::json
        OUTPUT_DIR "${PROJECT_BINARY_DIR}")
    target_include_directories(apchat PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/app")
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
    ithaca_find_python(APCHAT_PYTHON)
    if(APCHAT_PYTHON)
        add_test(NAME test_apchat_fixture_generated
            COMMAND "${APCHAT_PYTHON}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_chat_fixture.py" --check)
    endif()
    if(APCHAT_PYTHON AND TARGET apchat)
        add_test(NAME test_apchat_python
            COMMAND "${APCHAT_PYTHON}" -m unittest discover -s "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -t "${CMAKE_CURRENT_SOURCE_DIR}/python/tests" -v)
        set_tests_properties(test_apchat_python PROPERTIES TIMEOUT 900
            ENVIRONMENT "APCHAT_LIBRARY=$<TARGET_FILE:apchat_shared>;AP_LIBRARY=$<TARGET_FILE:apchat_shared>;APCHAT_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/apchat/apchat_c.h;AP_HEADER=${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/include/ithaca/ap/ap_c.h;ITHACA_LIB_ROOT=${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib;APCHAT_PROGRAM=$<TARGET_FILE:apchat>"
            ENVIRONMENT_MODIFICATION "PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/python;PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/python;PYTHONPATH=path_list_prepend:${CMAKE_CURRENT_SOURCE_DIR}/../deps/ithaca-lib/python/tests/ap_api")
    endif()
endif()
