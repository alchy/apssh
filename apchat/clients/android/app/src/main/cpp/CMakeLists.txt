cmake_minimum_required(VERSION 3.22.1)
project(apchat_v2_android_jni LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Connect to apchat/CMakeLists.txt with EXCLUDE_FROM_ALL so ONLY apchat_v2_shared is built in :app!
set(APCHAT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../.."
    "${CMAKE_CURRENT_BINARY_DIR}/apchat_core_build"
    EXCLUDE_FROM_ALL)

find_library(ANDROID_LOG_LIB log)

# ---------------------------------------------------------------------------
# libapchat_v2_jni.so — main APChat process (:app) ONLY (links ONLY apchat_v2_shared)
# ---------------------------------------------------------------------------
add_library(apchat_v2_jni SHARED
    apchat_jni.cpp)

target_compile_features(apchat_v2_jni PRIVATE cxx_std_20)
target_include_directories(apchat_v2_jni PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../include"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../../deps/ithaca-lib/include")

target_link_libraries(apchat_v2_jni
    PRIVATE apchat_v2_shared ${ANDROID_LOG_LIB})

set_target_properties(apchat_v2_jni PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

# Static isolation guard: :app must NEVER link any TOTP target!
get_target_property(_apchat_jni_links apchat_v2_jni LINK_LIBRARIES)
foreach(_forbidden IN ITEMS apchat_totp apchat_totp_shared apchat_totp_c apchat_totp_jni)
    if(_forbidden IN_LIST _apchat_jni_links)
        message(FATAL_ERROR "Security violation: apchat_v2_jni must NEVER link ${_forbidden}!")
    endif()
endforeach()
