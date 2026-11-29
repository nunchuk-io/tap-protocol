cmake_minimum_required(VERSION 3.16)

project(tap-protocol LANGUAGES CXX)

set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(BUILD_TESTING "Build unit tests" OFF)
option(BUILD_SHARED_LIB_TAPPROTOCOL "Build as shared library" ON)
option(LIB_TAPPROTOCOL_USE_BITCOIN_RANDOM "Use the parent Bitcoin Core bitcoin_util RNG" OFF)

set(${PROJECT_NAME}_HEADERS
        include/tap_protocol/cktapcard.h
        include/tap_protocol/transport.h
        include/tap_protocol/tap_protocol.h
        include/tap_protocol/utils.h
        include/tap_protocol/secp256k1_utils.h
        include/tap_protocol/hash_utils.h
        include/tap_protocol/hwi_tapsigner.h
        )

set(${PROJECT_NAME}_SOURCES 
        src/utils.cpp
        src/secp256k1_utils.cpp
        src/cktapcard.cpp
        src/tapsigner.cpp
        src/satscard.cpp
        src/transport.cpp
        src/hash_utils.cpp
        src/hwi_tapsigner.cpp
        )

if (${BUILD_SHARED_LIB_TAPPROTOCOL}) 
  add_library(${PROJECT_NAME} SHARED ${${PROJECT_NAME}_HEADERS} ${${PROJECT_NAME}_SOURCES})
else()
  add_library(${PROJECT_NAME} STATIC ${${PROJECT_NAME}_HEADERS} ${${PROJECT_NAME}_SOURCES})
endif()

if (UNIX AND ${BUILD_SHARED_LIB_TAPPROTOCOL})
  add_compile_options(-fPIC)
endif()

add_subdirectory(contrib/bitcoin-core)

function(configure_tap_target target)
    target_link_libraries(${target} PRIVATE bitcoin-core)
    target_include_directories(${target} PUBLIC ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/contrib/include)
    target_compile_definitions(${target} PRIVATE TAPPROTOCOL_LIBRARY)
    if(LIB_TAPPROTOCOL_USE_BITCOIN_RANDOM)
        if(NOT TARGET bitcoin_util)
            message(FATAL_ERROR "LIB_TAPPROTOCOL_USE_BITCOIN_RANDOM requires the Bitcoin Core bitcoin_util target")
        endif()
        target_link_libraries(${target} PRIVATE bitcoin_util)
        target_compile_definitions(${target} PRIVATE LIB_TAPPROTOCOL_USE_BITCOIN_RANDOM=1)
    elseif(WIN32)
        target_link_libraries(${target} PRIVATE bcrypt)
    endif()
endfunction()

configure_tap_target(${PROJECT_NAME})

target_compile_options(${PROJECT_NAME} PRIVATE 
       $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra -Wpedantic>
        #-fsanitize=undefined -fsanitize=address -fsanitize-address-use-after-scope
       )
target_precompile_headers(${PROJECT_NAME}
        PRIVATE ${PROJECT_SOURCE_DIR}/contrib/include/nlohmann/json.hpp)

set(CPACK_PROJECT_NAME ${PROJECT_NAME})
set(CPACK_PROJECT_VERSION ${PROJECT_VERSION})
include(CPack)

if (BUILD_TESTING)
    find_package(Boost 1.47.0 REQUIRED system)
    enable_testing()
    add_library(test_main OBJECT tests/unit.cpp)

    target_include_directories(test_main
            PUBLIC ${PROJECT_SOURCE_DIR}/tests/contrib/doctest
            PUBLIC ${Boost_INCLUDE_DIRS}
            )
    target_link_libraries(test_main ${Boost_LIBRARIES})

    # The emulator uses its own factory root. Keep its trust rule in the test binary.
    add_library(tap-protocol-emulator STATIC ${${PROJECT_NAME}_SOURCES})
    configure_tap_target(tap-protocol-emulator)
    target_compile_definitions(tap-protocol-emulator PRIVATE TAPPROTOCOL_EMULATOR_TEST)

    set(files
            tests/transport_test.cpp
            tests/connection_test.cpp
            tests/secp256k1_test.cpp
            tests/tapsigner_test.cpp
            tests/hwi_tapsigner_test.cpp
            tests/satscard_test.cpp
            )
    foreach (file ${files})
        get_filename_component(testcase ${file} NAME_WE)
        add_executable(${testcase} ${file})
        target_link_libraries(${testcase} test_main)
        if(testcase MATCHES "^(connection|tapsigner|hwi_tapsigner|satscard)_test$")
            target_link_libraries(${testcase} tap-protocol-emulator)
        else()
            target_link_libraries(${testcase} ${PROJECT_NAME})
        endif()
        target_include_directories(${testcase} PUBLIC
                "${PROJECT_SOURCE_DIR}/tests/contrib/doctest"
                "${PROJECT_SOURCE_DIR}/include"
                )

        add_test(NAME ${testcase} COMMAND ${testcase})
    endforeach ()
endif ()
