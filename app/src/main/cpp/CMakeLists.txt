cmake_minimum_required(VERSION 3.22.1)
project(hbprobe C CXX ASM)

if(ANDROID AND NOT ANDROID_STL STREQUAL "none")
    message(FATAL_ERROR "Ty infinity native-core requires -DANDROID_STL=none to guarantee zero libc++/__cxa_atexit self-pollution (got ANDROID_STL=${ANDROID_STL})")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(NATIVE_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../native-core")

set(HB_CORE_SOURCES
    "${NATIVE_CORE_DIR}/src/hb_snapshot.cpp"
    "${NATIVE_CORE_DIR}/src/hb_engine.cpp"
    "${NATIVE_CORE_DIR}/src/hb_ksu.cpp"
    "${NATIVE_CORE_DIR}/src/hb_zygisk.cpp"
    "${NATIVE_CORE_DIR}/src/hb_b2_appzygote.cpp"
    "${NATIVE_CORE_DIR}/src/hb_keystore_binder.cpp"
    "${NATIVE_CORE_DIR}/src/hb_json.cpp"
)

if(ANDROID_ABI STREQUAL "armeabi-v7a" OR CMAKE_SYSTEM_PROCESSOR MATCHES "^arm")
    list(APPEND HB_CORE_SOURCES "${NATIVE_CORE_DIR}/src/hb_syscall_arm32.S")
endif()

set(HB_COMMON_COMPILE_OPTS
    -O2
    -Wall
    -Wextra
    -Wno-unused-parameter
    -fvisibility=hidden
    -D_FILE_OFFSET_BITS=64
    $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
    $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
    $<$<COMPILE_LANGUAGE:CXX>:-fno-use-cxa-atexit>
    $<$<COMPILE_LANGUAGE:CXX>:-fno-threadsafe-statics>
    $<$<COMPILE_LANGUAGE:C>:-fno-use-cxa-atexit>
)

# Android 15/16/17/18 16KB ELF page-size alignment compliance on 64-bit ABIs
set(HB_PAGE_LINK_OPTS "")
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    list(APPEND HB_PAGE_LINK_OPTS -Wl,-z,max-page-size=16384)
endif()

add_library(hbprobe SHARED
    jni_bridge.cpp
    ${HB_CORE_SOURCES}
)

target_include_directories(hbprobe PRIVATE
    "${NATIVE_CORE_DIR}/include"
    "${NATIVE_CORE_DIR}/src"
)

target_compile_options(hbprobe PRIVATE ${HB_COMMON_COMPILE_OPTS})
if(HB_PAGE_LINK_OPTS)
    target_link_options(hbprobe PRIVATE ${HB_PAGE_LINK_OPTS})
endif()

target_link_libraries(hbprobe
    log
    dl
)

# Batch 2: Pure-C zero-atexit 16KB-aligned canary libraries for B2 LinkerBlockAllocator LIFO test.
# Intentionally kept pure C with zero constructors/destructors and zero STL.
foreach(CANARY hb_dummy_a hb_dummy_b)
    add_library(${CANARY} SHARED ${CANARY}.c)
    target_compile_options(${CANARY} PRIVATE
        -O2 -Wall -Wextra -fvisibility=hidden -fno-use-cxa-atexit -D_FILE_OFFSET_BITS=64
    )
    if(HB_PAGE_LINK_OPTS)
        target_link_options(${CANARY} PRIVATE ${HB_PAGE_LINK_OPTS})
    endif()
endforeach()

# B15: Minimal early task_io_accounting + Binder ioctl zero-delta library (zero-STL C++20)
set(HB_IO_EARLY_SOURCES hb_io_early.cpp)
if(ANDROID_ABI STREQUAL "armeabi-v7a" OR CMAKE_SYSTEM_PROCESSOR MATCHES "^arm")
    list(APPEND HB_IO_EARLY_SOURCES "${NATIVE_CORE_DIR}/src/hb_syscall_arm32.S")
endif()

add_library(hb_io_early SHARED ${HB_IO_EARLY_SOURCES})
target_include_directories(hb_io_early PRIVATE
    "${NATIVE_CORE_DIR}/src"
)
target_compile_options(hb_io_early PRIVATE ${HB_COMMON_COMPILE_OPTS})
if(HB_PAGE_LINK_OPTS)
    target_link_options(hb_io_early PRIVATE ${HB_PAGE_LINK_OPTS})
endif()
target_link_libraries(hb_io_early dl)

# Ty infinity: Native C++ self-integrity & anti-tamper guard (zero-STL, 16KB-aligned)
add_library(tyguard SHARED ty_guard.cpp)
target_compile_options(tyguard PRIVATE ${HB_COMMON_COMPILE_OPTS})
if(HB_PAGE_LINK_OPTS)
    target_link_options(tyguard PRIVATE ${HB_PAGE_LINK_OPTS})
endif()

# Optional standalone CLI & native unit-test binaries (built when HB_BUILD_NATIVE_TOOLS=ON)
option(HB_BUILD_NATIVE_TOOLS "Build standalone hb_cli and hb_unit_tests binaries" OFF)
if(HB_BUILD_NATIVE_TOOLS)
    add_executable(hb_cli
        "${NATIVE_CORE_DIR}/cli/main.cpp"
        ${HB_CORE_SOURCES}
    )
    target_include_directories(hb_cli PRIVATE
        "${NATIVE_CORE_DIR}/include"
        "${NATIVE_CORE_DIR}/src"
    )
    target_compile_options(hb_cli PRIVATE ${HB_COMMON_COMPILE_OPTS})
    if(HB_PAGE_LINK_OPTS)
        target_link_options(hb_cli PRIVATE ${HB_PAGE_LINK_OPTS})
    endif()
    target_link_libraries(hb_cli dl)

    add_executable(hb_unit_tests
        "${NATIVE_CORE_DIR}/tests/hb_unit_tests.cpp"
        ${HB_CORE_SOURCES}
    )
    target_include_directories(hb_unit_tests PRIVATE
        "${NATIVE_CORE_DIR}/include"
        "${NATIVE_CORE_DIR}/src"
    )
    target_compile_options(hb_unit_tests PRIVATE ${HB_COMMON_COMPILE_OPTS})
    if(HB_PAGE_LINK_OPTS)
        target_link_options(hb_unit_tests PRIVATE ${HB_PAGE_LINK_OPTS})
    endif()
    target_link_libraries(hb_unit_tests dl)
endif()
