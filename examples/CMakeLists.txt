cmake_minimum_required(VERSION 3.16)
project(benc_examples LANGUAGES C CXX)

set(BENC_INSTALL_PREFIX "/tmp/benc_install2/usr/local" CACHE PATH "benc install prefix")

find_path(BENC_INCLUDE_DIR benc/benc.h PATHS ${BENC_INSTALL_PREFIX}/include NO_DEFAULT_PATH)
find_library(BENC_LIBRARY benc PATHS ${BENC_INSTALL_PREFIX}/lib NO_DEFAULT_PATH)

if(NOT BENC_INCLUDE_DIR OR NOT BENC_LIBRARY)
    message(FATAL_ERROR "benc not found in ${BENC_INSTALL_PREFIX}")
endif()

add_executable(basic_c_example basic_c_example.c)
target_include_directories(basic_c_example PRIVATE ${BENC_INCLUDE_DIR})
target_link_libraries(basic_c_example PRIVATE ${BENC_LIBRARY})

add_executable(basic_cpp_example basic_cpp_example.cpp)
target_include_directories(basic_cpp_example PRIVATE ${BENC_INCLUDE_DIR})
target_link_libraries(basic_cpp_example PRIVATE ${BENC_LIBRARY})