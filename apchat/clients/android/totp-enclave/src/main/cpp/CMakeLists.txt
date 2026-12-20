cmake_minimum_required(VERSION 3.22.1)
project(apchat_totp_enclave_jni LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Connect to apchat/CMakeLists.txt with EXCLUDE_FROM_ALL so ONLY apchat_totp_shared is built here!
set(APCHAT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../.."
    "${CMAKE_CURRENT_BINARY_DIR}/apchat_totp_build"
    EXCLUDE_FROM_ALL)

find_library(ANDROID_LOG_LIB log)

# ---------------------------------------------------------------------------
# libapchat_totp_jni.so — isolated :totp process ONLY (links ONLY apchat_totp_shared)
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

# Static isolation guard: cross-linking any chat/network target is a fatal build error!
get_target_property(_totp_jni_links apchat_totp_jni LINK_LIBRARIES)
foreach(_forbidden IN ITEMS apchat_v2_shared apchat_service_v2 apchat_store_v2
                            apchat_protocol_v2 apchat_modules apchat_core apchat_shared
                            apchat_jni apchat_v2_jni ap)
    if(_forbidden IN_LIST _totp_jni_links)
        message(FATAL_ERROR "Security violation: apchat_totp_jni must NEVER link ${_forbidden}!")
    endif()
endforeach()
