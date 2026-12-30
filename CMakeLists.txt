cmake_minimum_required(VERSION 3.16)
project(negam C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(NEGAM_BUILD_TESTS "Build unit and pipeline tests" ON)
option(NEGAM_ENABLE_EBPF "Enable Linux eBPF CO-RE collector (requires libbpf)" OFF)

if(MSVC)
    add_compile_options(/W4 /WX- /D_CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

set(NEGAM_CORE_SOURCES
    src/core/hash.c
    src/core/ringbuf.c
    src/core/sink.c
    src/core/proc_table.c
    src/core/sketch.c
    src/core/detect.c
    src/core/config.c
    src/os/collector_replay.c
)

if(WIN32)
    list(APPEND NEGAM_CORE_SOURCES
        src/os/platform_win.c
        src/os/collector_win_etw.c
    )
elseif(UNIX)
    list(APPEND NEGAM_CORE_SOURCES
        src/os/platform_linux.c
        src/os/collector_linux_ebpf.c
    )
endif()

add_library(negam_core STATIC ${NEGAM_CORE_SOURCES})
target_include_directories(negam_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(WIN32)
    target_link_libraries(negam_core PUBLIC advapi32 tdh ws2_32)
elseif(UNIX)
    find_package(Threads REQUIRED)
    target_link_libraries(negam_core PUBLIC Threads::Threads m)
    if(NEGAM_ENABLE_EBPF)
        find_package(PkgConfig REQUIRED)
        pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)
        target_compile_definitions(negam_core PUBLIC NEGAM_HAVE_LIBBPF=1)
        target_link_libraries(negam_core PUBLIC PkgConfig::LIBBPF)
    endif()
endif()

add_executable(negam src/core/main.c)
target_link_libraries(negam PRIVATE negam_core)

add_executable(negam_bench tools/negam_bench.c)
target_link_libraries(negam_bench PRIVATE negam_core)

if(NEGAM_BUILD_TESTS)
    enable_testing()

    add_executable(test_hash tests/test_hash.c)
    target_link_libraries(test_hash PRIVATE negam_core)
    add_test(NAME test_hash COMMAND test_hash)

    add_executable(test_ringbuf tests/test_ringbuf.c)
    target_link_libraries(test_ringbuf PRIVATE negam_core)
    add_test(NAME test_ringbuf COMMAND test_ringbuf)

    add_executable(test_pipeline tests/test_pipeline.c)
    target_link_libraries(test_pipeline PRIVATE negam_core)
    add_test(NAME test_pipeline COMMAND test_pipeline)

    add_executable(test_detect tests/test_detect.c)
    target_link_libraries(test_detect PRIVATE negam_core)
    add_test(NAME test_detect COMMAND test_detect)

    add_executable(test_sketch tests/test_sketch.c)
    target_link_libraries(test_sketch PRIVATE negam_core)
    add_test(NAME test_sketch COMMAND test_sketch)

    add_executable(test_config tests/test_config.c)
    target_link_libraries(test_config PRIVATE negam_core)
    add_test(NAME test_config COMMAND test_config)

    add_test(NAME negam_bench_check COMMAND negam_bench --iters 100000)
endif()
