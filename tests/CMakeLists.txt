# Focused library / public API tests integrated with CTest.

add_executable(benc_api_tests api_tests.c)
target_link_libraries(benc_api_tests PRIVATE benc)
target_include_directories(benc_api_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME benc_api COMMAND benc_api_tests)

# CLI end-to-end suite (existing shell harness) when a CLI was built.
if(TARGET benc_cli)
    add_test(NAME benc_cli_suite
        COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run_tests.sh $<TARGET_FILE:benc_cli>)
endif()
