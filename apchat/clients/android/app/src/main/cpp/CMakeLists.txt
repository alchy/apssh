cmake_minimum_required(VERSION 3.22.1)
project(apchat_android_jni LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Napojeni na nadrazeny apchat/CMakeLists.txt (6 urovni vyse z app/src/main/cpp).
set(APCHAT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../../../../.." "${CMAKE_CURRENT_BINARY_DIR}/apchat_core_build" EXCLUDE_FROM_ALL)

find_library(ANDROID_LOG_LIB log)

# ---------------------------------------------------------------------------
# 1. libapchat_jni.so — hlavni proces APChat (linkuje POUZE apchat_v2_shared)
# ---------------------------------------------------------------------------
add_library(apchat_jni SHARED
    apchat_jni.cpp)

target_compile_features(apchat_jni PRIVATE cxx_std_20)
target_include_directories(apchat_jni PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../include"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../../deps/ithaca-lib/include")

target_link_libraries(apchat_jni
    PRIVATE apchat_v2_shared ${ANDROID_LOG_LIB})

set_target_properties(apchat_jni PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

# ---------------------------------------------------------------------------
# 2. libapchat_totp_jni.so — izolovany proces :totp (linkuje POUZE apchat_totp_shared)
# ---------------------------------------------------------------------------
add_library(apchat_totp_jni SHARED
    apchat_totp_jni.cpp)

target_compile_features(apchat_totp_jni PRIVATE cxx_std_20)
target_include_directories(apchat_totp_jni PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../include"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../../deps/ithaca-lib/include")

target_link_libraries(apchat_totp_jni
    PRIVATE apchat_totp_shared ${ANDROID_LOG_LIB})

set_target_properties(apchat_totp_jni PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

# ---------------------------------------------------------------------------
# Staticke pojistky fyzicke izolace: krizove linkovani je zakazano!
# ---------------------------------------------------------------------------
get_target_property(_apchat_jni_links apchat_jni LINK_LIBRARIES)
foreach(_forbidden IN ITEMS apchat_totp apchat_totp_shared apchat_totp_c apchat_totp_jni)
    if(_forbidden IN_LIST _apchat_jni_links)
        message(FATAL_ERROR "Bezpecnostni poruseni: apchat_jni nesmi linkovat ${_forbidden}!")
    endif()
endforeach()

get_target_property(_totp_jni_links apchat_totp_jni LINK_LIBRARIES)
foreach(_forbidden IN ITEMS apchat_v2_shared apchat_service_v2 apchat_store_v2
                            apchat_protocol_v2 apchat_modules apchat_core apchat_shared apchat_jni)
    if(_forbidden IN_LIST _totp_jni_links)
        message(FATAL_ERROR "Bezpecnostni poruseni: apchat_totp_jni nesmi linkovat ${_forbidden}!")
    endif()
endforeach()
