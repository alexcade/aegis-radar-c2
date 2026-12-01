cmake_minimum_required(VERSION 3.20)

project(AegisRadarC2
    VERSION 0.1.0
    DESCRIPTION "Distributed Air Surveillance Radar & Command and Control (C2) Console"
    LANGUAGES CXX
)

# --- Global C++20 configuration ---
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# --- Project options ---
option(BUILD_TESTS "Build GoogleTest unit test suite" ON)

# --- Strict compiler warnings isolated to our own targets ---
add_library(project_warnings INTERFACE)
if(MSVC)
    target_compile_options(project_warnings INTERFACE
        /W4
        /permissive-
        /Zc:__cplusplus
    )
    target_compile_definitions(project_warnings INTERFACE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )
else()
    target_compile_options(project_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
    )
endif()

# --- External dependencies via FetchContent ---
include(FetchContent)

# Prefer static libraries so Windows builds do not require copying DLLs
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

# SFML 3.0 (used by c2-console; audio and network modules disabled for faster builds)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/c2-console/CMakeLists.txt")
    set(SFML_BUILD_AUDIO OFF CACHE BOOL "" FORCE)
    set(SFML_BUILD_NETWORK OFF CACHE BOOL "" FORCE)
    set(SFML_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(SFML_BUILD_DOC OFF CACHE BOOL "" FORCE)

    FetchContent_Declare(
        SFML
        GIT_REPOSITORY https://github.com/SFML/SFML.git
        GIT_TAG        3.0.0
        GIT_SHALLOW    TRUE
    )
    FetchContent_MakeAvailable(SFML)
endif()

if(BUILD_TESTS)
    # Prevent /MD vs /MT runtime mismatch on MSVC
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG        v1.15.2
        GIT_SHALLOW    TRUE
    )
    FetchContent_MakeAvailable(googletest)
    enable_testing()
endif()

# --- Project modules ---
add_subdirectory(common)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/radar-sensor/CMakeLists.txt")
    add_subdirectory(radar-sensor)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/c2-console/CMakeLists.txt")
    add_subdirectory(c2-console)
endif()

if(BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
    add_subdirectory(tests)
endif()
