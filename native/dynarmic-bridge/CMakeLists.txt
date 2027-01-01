cmake_minimum_required(VERSION 3.16)
project(hyperbridge-dynarmic-bridge LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Fork pinado (ver third_party/README.md). CMake 3.31 + Boost headers:
#   cmake -S native/dynarmic-bridge -B native/dynarmic-bridge/build -G Ninja \
#     -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++ \
#     -DBoost_INCLUDE_DIR=<boost_1_86_0>
set(DYNARMIC_FRONTENDS "A64" CACHE STRING "Selects which frontends to enable")
set(DYNARMIC_TESTS OFF CACHE BOOL "" FORCE)
set(DYNARMIC_USE_PRECOMPILED_HEADERS OFF CACHE BOOL "" FORCE)
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/dynarmic" dynarmic-build)

add_library(hyperbridge_dynarmic_bridge STATIC bridge.cpp)
target_include_directories(hyperbridge_dynarmic_bridge
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/dynarmic/src")
target_link_libraries(hyperbridge_dynarmic_bridge PUBLIC dynarmic)

add_executable(hb_dynarmic_spike spike_main.cpp)
target_link_libraries(hb_dynarmic_spike PRIVATE hyperbridge_dynarmic_bridge)
