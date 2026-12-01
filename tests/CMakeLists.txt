add_executable(aegis_tests
    hmac_tests.cpp
    protocol_tests.cpp
    thread_safe_queue_tests.cpp
)

target_link_libraries(aegis_tests
    PRIVATE
        aegis::common
        GTest::gtest_main
        project_warnings
)

include(GoogleTest)
gtest_discover_tests(aegis_tests)
