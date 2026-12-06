cmake_minimum_required(VERSION 3.25)
project(icd_poc VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ICD_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(ICD_ENABLE_FUZZING "Enable Clang LibFuzzer targets" OFF)

find_program(UV_EXECUTABLE uv REQUIRED)

set(ICD_YAML_FILE "${CMAKE_SOURCE_DIR}/icd/device_protocol.yaml")
set(ICD_GEN_CPP_HEADER "${CMAKE_SOURCE_DIR}/generated/include/icd/messages.hpp")
set(ICD_GEN_DOC_MD "${CMAKE_SOURCE_DIR}/docs/generated/icd_spec.md")
set(ICD_GEN_LUA_DISSECTOR "${CMAKE_SOURCE_DIR}/generated/wireshark/device_protocol.lua")

file(GLOB_RECURSE ICD_GEN_PY_FILES CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/tools/icd_gen/src/*.py"
    "${CMAKE_SOURCE_DIR}/tools/icd_gen/src/*.j2"
)

add_custom_command(
    OUTPUT
        "${ICD_GEN_CPP_HEADER}"
        "${ICD_GEN_DOC_MD}"
        "${ICD_GEN_LUA_DISSECTOR}"
    COMMAND "${CMAKE_COMMAND}" -E env "PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/icd_gen/src"
        "${UV_EXECUTABLE}" run --no-sync python -m icd_gen.cli generate
        --icd "${ICD_YAML_FILE}"
        --cpp-out "${ICD_GEN_CPP_HEADER}"
        --doc-out "${ICD_GEN_DOC_MD}"
        --lua-out "${ICD_GEN_LUA_DISSECTOR}"
    DEPENDS
        "${ICD_YAML_FILE}"
        ${ICD_GEN_PY_FILES}
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    COMMENT "Generating C++20 codec, Zensical Markdown spec, and Wireshark Lua dissector from ICD YAML"
    VERBATIM
)

add_custom_target(icd_generate ALL
    DEPENDS
        "${ICD_GEN_CPP_HEADER}"
        "${ICD_GEN_DOC_MD}"
        "${ICD_GEN_LUA_DISSECTOR}"
)

add_library(icd_comm STATIC
    src/protocol/stream_framer.cpp
    src/protocol/telemetry_tracker.cpp
    src/protocol/device_engine.cpp
    src/protocol/controller_engine.cpp
    src/transport/posix_socket.cpp
    src/transport/event_loop.cpp
    src/transport/node_endpoint.cpp
)

add_dependencies(icd_comm icd_generate)

target_include_directories(icd_comm
    PUBLIC
        "${CMAKE_SOURCE_DIR}/include"
        "${CMAKE_SOURCE_DIR}/generated/include"
)

target_compile_options(icd_comm
    PUBLIC
        -fno-exceptions
        -fno-rtti
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

if(ICD_ENABLE_SANITIZERS)
    target_compile_options(icd_comm PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(icd_comm PUBLIC -fsanitize=address,undefined)
endif()

add_library(icd_test_support STATIC
    tests/support/pcap_writer.cpp
    tests/support/fault_proxy.cpp
)
target_link_libraries(icd_test_support PUBLIC icd_comm)

enable_testing()

if(ICD_ENABLE_FUZZING)
    add_executable(fuzz_codec tests/fuzz/fuzz_codec.cpp)
    target_link_libraries(fuzz_codec PRIVATE icd_comm)
    target_compile_options(fuzz_codec PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_codec PRIVATE -fsanitize=fuzzer)

    add_executable(fuzz_framer tests/fuzz/fuzz_framer.cpp)
    target_link_libraries(fuzz_framer PRIVATE icd_comm)
    target_compile_options(fuzz_framer PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_framer PRIVATE -fsanitize=fuzzer)

    add_test(
        NAME fuzz_codec_smoke
        COMMAND fuzz_codec -runs=25000 -max_len=512
    )
    add_test(
        NAME fuzz_framer_smoke
        COMMAND fuzz_framer -runs=25000 -max_len=1024
    )
else()
    find_package(GTest REQUIRED)

    add_executable(test_codec tests/unit/test_codec.cpp)
    target_link_libraries(test_codec PRIVATE icd_comm GTest::gtest_main)
    add_test(NAME test_codec COMMAND test_codec)

    add_executable(test_cross_lang tests/unit/test_cross_lang.cpp)
    target_link_libraries(test_cross_lang PRIVATE icd_comm GTest::gtest_main)
    target_compile_definitions(test_cross_lang PRIVATE
        ICD_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
        ICD_UV_EXECUTABLE="${UV_EXECUTABLE}"
    )
    add_test(NAME test_cross_lang COMMAND test_cross_lang)

    add_executable(test_sans_io tests/unit/test_sans_io.cpp)
    target_link_libraries(test_sans_io PRIVATE icd_comm GTest::gtest_main)
    add_test(NAME test_sans_io COMMAND test_sans_io)

    set(TEST_PCAP_FILE "${CMAKE_CURRENT_BINARY_DIR}/posix_comm_capture.pcap")

    add_executable(test_posix_comm tests/integration/test_posix_comm.cpp)
    target_link_libraries(test_posix_comm PRIVATE icd_test_support GTest::gtest_main)
    target_compile_definitions(test_posix_comm PRIVATE
        ICD_TEST_PCAP_PATH="${TEST_PCAP_FILE}"
    )
    add_test(NAME test_posix_comm COMMAND test_posix_comm)

    add_executable(test_fault_inject tests/integration/test_fault_inject.cpp)
    target_link_libraries(test_fault_inject PRIVATE icd_test_support GTest::gtest_main)
    add_test(NAME test_fault_inject COMMAND test_fault_inject)

    add_test(
        NAME test_python_icd_gen
        COMMAND "${CMAKE_COMMAND}" -E env "PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/icd_gen/src"
            "${UV_EXECUTABLE}" run --no-sync pytest
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    find_program(TSHARK_EXECUTABLE tshark)
    if(TSHARK_EXECUTABLE)
        add_test(
            NAME verify_dissector
            COMMAND "${CMAKE_COMMAND}" -E env "PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/icd_gen/src"
                "${UV_EXECUTABLE}" run --no-sync python
                "${CMAKE_SOURCE_DIR}/tests/integration/verify_dissector.py"
                --pcap "${TEST_PCAP_FILE}"
                --lua "${ICD_GEN_LUA_DISSECTOR}"
                --icd "${ICD_YAML_FILE}"
                --tshark "${TSHARK_EXECUTABLE}"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
        set_tests_properties(verify_dissector PROPERTIES DEPENDS test_posix_comm)
    endif()

    add_test(
        NAME verify_docs_build
        COMMAND "${UV_EXECUTABLE}" run --no-sync zensical build --clean
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )
endif()
