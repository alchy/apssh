# Overeni L-29: APSSH_ENABLE_TEST_HOOKS=ON musi v Release / MinSizeRel sestaveni okamzite selhat
# pri konfiguraci CMake (bez rozliseni velikosti pismen).
if(NOT DEFINED TEST_SOURCE_DIR OR NOT DEFINED TEST_BINARY_DIR)
    message(FATAL_ERROR "TestReleaseHooksGate.cmake vyzaduje TEST_SOURCE_DIR a TEST_BINARY_DIR")
endif()

foreach(_cfg IN ITEMS "Release" "MinSizeRel" "release" "minsizerel")
    set(_sub_bin "${TEST_BINARY_DIR}/${_cfg}")
    file(REMOVE_RECURSE "${_sub_bin}")
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            -S "${TEST_SOURCE_DIR}"
            -B "${_sub_bin}"
            "-DCMAKE_BUILD_TYPE=${_cfg}"
            -DAPSSH_ENABLE_TEST_HOOKS=ON
        RESULT_VARIABLE _res
        OUTPUT_VARIABLE _out
        ERROR_VARIABLE _err)
    file(REMOVE_RECURSE "${_sub_bin}")
    if(_res EQUAL 0)
        message(FATAL_ERROR "L-29 selhalo: konfigurace s CMAKE_BUILD_TYPE=${_cfg} a APSSH_ENABLE_TEST_HOOKS=ON uspela, ale mela selhat!")
    endif()
    string(REGEX REPLACE "[ \t\r\n]+" " " _err_norm "${_err}")
    if(NOT _err_norm MATCHES "Security violation: APSSH_ENABLE_TEST_HOOKS cannot be enabled in Release/MinSizeRel builds")
        message(FATAL_ERROR "L-29 selhalo: neocekavana chybova hlaska pro CMAKE_BUILD_TYPE=${_cfg}:\n${_err}")
    endif()
endforeach()
