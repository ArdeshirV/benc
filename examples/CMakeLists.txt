cmake_minimum_required(VERSION 3.16)
project(benc_examples LANGUAGES C CXX)

# Uses the installed benc CMake package (find_package(benc)).
# Configure with e.g. -DCMAKE_PREFIX_PATH=/usr/local
find_package(benc 2.0 REQUIRED)

add_executable(basic_c_example basic_c_example.c)
target_link_libraries(basic_c_example PRIVATE benc::benc)

add_executable(basic_cpp_example basic_cpp_example.cpp)
target_link_libraries(basic_cpp_example PRIVATE benc::benc)

add_executable(mlkem_example mlkem_example.c)
target_link_libraries(mlkem_example PRIVATE benc::benc)

add_executable(stream_example stream_example.c)
target_link_libraries(stream_example PRIVATE benc::benc)
