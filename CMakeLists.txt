cmake_minimum_required(VERSION 3.16)
project(CloudGuardCpp VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(CLOUDGUARD_BUILD_TESTS "Build CloudGuard-Cpp unit tests" ON)

add_library(cloudguard_core
    src/json/Json.cpp
    src/json/JsonParser.cpp
    src/core/ConfigIngestor.cpp
    src/core/Normalizer.cpp
    src/core/AssetInventory.cpp
    src/core/RuleCatalog.cpp
    src/core/RiskScorer.cpp
    src/core/JsonReportWriter.cpp
    src/core/ConfigValidator.cpp
    src/core/ReachabilityAnalyzer.cpp
    src/detectors/ExposureDetectors.cpp
    src/detectors/NetworkDetectors.cpp
)

target_include_directories(cloudguard_core PUBLIC include)

if(MSVC)
    set(CLOUDGUARD_WARNINGS /W4 /WX /permissive-)
else()
    set(CLOUDGUARD_WARNINGS -Wall -Wextra -Wpedantic -Werror)
endif()

target_compile_options(cloudguard_core PRIVATE ${CLOUDGUARD_WARNINGS})

add_executable(cloudguard src/app/main.cpp)
target_link_libraries(cloudguard PRIVATE cloudguard_core)
target_compile_options(cloudguard PRIVATE ${CLOUDGUARD_WARNINGS})

include(CTest)
if(CLOUDGUARD_BUILD_TESTS)
    add_executable(cloudguard_tests tests/cloudguard_tests.cpp)
    target_link_libraries(cloudguard_tests PRIVATE cloudguard_core)
    target_compile_options(cloudguard_tests PRIVATE ${CLOUDGUARD_WARNINGS})
    add_test(NAME cloudguard_tests COMMAND cloudguard_tests)
endif()
