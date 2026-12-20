cmake_minimum_required(VERSION 3.16)
project(benc VERSION 1.11.1 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wpedantic")
endif()

option(BUILD_SHARED_LIBS "Build shared libraries" OFF)
option(BUILD_CLI "Build benc CLI" ON)
option(BUILD_TESTS "Build tests" OFF)

include(GNUInstallDirs)

set(LIBBENC_VERSION_MAJOR 1)
set(LIBBENC_VERSION_MINOR 11)
set(LIBBENC_VERSION_PATCH 1)

add_library(benc_static STATIC
    libbenc/src/benc.c
    libbenc/src/benc_api.c
    libbenc/src/benc_crypto.c
    libbenc/src/benc_codecs.c
    libbenc/src/benc_tar.c
    libbenc/src/benc_kem.c
    libbenc/vendor/kyber/kem.c
    libbenc/vendor/kyber/indcpa.c
    libbenc/vendor/kyber/polyvec.c
    libbenc/vendor/kyber/poly.c
    libbenc/vendor/kyber/ntt.c
    libbenc/vendor/kyber/reduce.c
    libbenc/vendor/kyber/cbd.c
    libbenc/vendor/kyber/verify.c
    libbenc/vendor/kyber/fips202.c
    libbenc/vendor/kyber/symmetric-shake.c
    libbenc/vendor/kyber/randombytes.c
)

target_include_directories(benc_static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/benc>
)
target_include_directories(benc_static PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/libbenc/src
    ${CMAKE_CURRENT_SOURCE_DIR}/libbenc/vendor/kyber
)

target_compile_definitions(benc_static PRIVATE
    _POSIX_C_SOURCE=200809L
)
set_target_properties(benc_static PROPERTIES OUTPUT_NAME benc)

if(BUILD_SHARED_LIBS)
    add_library(benc_shared SHARED
        libbenc/src/benc.c
        libbenc/src/benc_api.c
        libbenc/src/benc_crypto.c
        libbenc/src/benc_codecs.c
        libbenc/src/benc_tar.c
        libbenc/src/benc_kem.c
        libbenc/vendor/kyber/kem.c
        libbenc/vendor/kyber/indcpa.c
        libbenc/vendor/kyber/polyvec.c
        libbenc/vendor/kyber/poly.c
        libbenc/vendor/kyber/ntt.c
        libbenc/vendor/kyber/reduce.c
        libbenc/vendor/kyber/cbd.c
        libbenc/vendor/kyber/verify.c
        libbenc/vendor/kyber/fips202.c
        libbenc/vendor/kyber/symmetric-shake.c
        libbenc/vendor/kyber/randombytes.c
    )
    target_include_directories(benc_shared PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/benc>
    )
    target_include_directories(benc_shared PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/libbenc/src
        ${CMAKE_CURRENT_SOURCE_DIR}/libbenc/vendor/kyber
    )
    target_compile_definitions(benc_shared PRIVATE
        _POSIX_C_SOURCE=200809L
        BENC_BUILDING_DLL
    )
    set_target_properties(benc_shared PROPERTIES
        OUTPUT_NAME benc
        VERSION ${PROJECT_VERSION}
        SOVERSION ${LIBBENC_VERSION_MAJOR}
        PUBLIC_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc.h;${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc_codecs.h;${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc_kem.h;${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc_tar.h;${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc_export.h;${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc_platform.h;${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc_version.h;${CMAKE_CURRENT_SOURCE_DIR}/libbenc/include/benc/benc_crypto.h"
    )
    add_library(benc ALIAS benc_shared)
else()
    add_library(benc ALIAS benc_static)
endif()

if(BUILD_CLI)
    add_executable(benc_cli cli/src/main.c)
    target_link_libraries(benc_cli PRIVATE benc)
    set_target_properties(benc_cli PROPERTIES
        OUTPUT_NAME benc
    )
endif()

install(DIRECTORY libbenc/include/benc/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/benc
    FILES_MATCHING PATTERN "*.h"
)

install(TARGETS benc_static
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

if(BUILD_SHARED_LIBS)
    install(TARGETS benc_shared
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/benc
    )
endif()

if(BUILD_CLI)
    install(TARGETS benc_cli
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endif()

include(CMakePackageConfigHelpers)

set(CONFIG_VARIABLES BUILD_SHARED_LIBS)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/benc-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/benc-config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/benc
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/benc-config-version.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/benc-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/benc-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/benc
)

if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()