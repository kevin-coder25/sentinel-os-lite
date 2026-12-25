cmake_minimum_required(VERSION 3.20)
project(sentinel_core VERSION 1.5.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Use $ORIGIN so binaries never embed the absolute path of the build machine
set(CMAKE_BUILD_RPATH_USE_ORIGIN ON)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_compile_options(
    -Wall
    -Wextra
    -Werror
    -O2
    -fstack-protector-strong
    -fstack-clash-protection
    -U_FORTIFY_SOURCE
    -D_FORTIFY_SOURCE=3
    -fno-omit-frame-pointer
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    add_compile_options(-fcf-protection=full)
endif()

add_link_options(-Wl,-z,relro,-z,now)

add_library(sentinel_core SHARED
    src/proc_monitor.cpp
    src/zombie_detector.cpp
    src/fim_engine.cpp
    src/syscall_demo.cpp
    src/hardware_info.cpp
    src/sentinel_c_api.cpp
)

target_include_directories(sentinel_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(sentinel_core
    PRIVATE
        OpenSSL::Crypto
        Threads::Threads
)

set_target_properties(sentinel_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    VERSION ${PROJECT_VERSION}
    SOVERSION 1
    OUTPUT_NAME "sentinel_core"
)

add_executable(sentinel-core-cli
    src/cli_main.cpp
)
target_include_directories(sentinel-core-cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(sentinel-core-cli PRIVATE sentinel_core Threads::Threads)
set_target_properties(sentinel-core-cli PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_options(sentinel-core-cli PRIVATE -pie)

add_executable(test_sentinel_core
    tests/test_sentinel_core.cpp
)
target_include_directories(test_sentinel_core PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_sentinel_core PRIVATE sentinel_core OpenSSL::Crypto Threads::Threads)
set_target_properties(test_sentinel_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_options(test_sentinel_core PRIVATE -pie)
