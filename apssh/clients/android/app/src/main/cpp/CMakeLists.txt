cmake_minimum_required(VERSION 3.22.1)
project(apssh_android_jni LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Napojeni na nadrazeny apssh/CMakeLists.txt (6 urovni vyse z app/src/main/cpp).
set(APSSH_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(APSSH_WITH_GUI OFF CACHE BOOL "" FORCE)
set(APSSH_WITH_SSH ON CACHE BOOL "" FORCE)
set(APSSH_ENABLE_TEST_HOOKS OFF CACHE BOOL "" FORCE)
add_subdirectory(
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../.."
    "${CMAKE_CURRENT_BINARY_DIR}/apssh_core_build"
    EXCLUDE_FROM_ALL)

find_library(ANDROID_LOG_LIB log)

add_library(apssh_jni SHARED
    apssh_jni.cpp)

target_compile_features(apssh_jni PRIVATE cxx_std_20)
target_include_directories(apssh_jni PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../include"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../../deps/ithaca-lib/include")

target_link_libraries(apssh_jni
    PRIVATE apssh_shared ${ANDROID_LOG_LIB})

set_target_properties(apssh_jni PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
