cmake_minimum_required(VERSION 4.0)
project(dumpster)

set(CMAKE_CXX_STANDARD 20)

find_package(spdlog)

add_executable(dumpster main.cpp
        UserParser.cpp
        UserParser.h
        TargetParser.cpp
        TargetParser.h
        Scanner.cpp
        Scanner.h
        config.h
)

target_link_libraries(
        dumpster
        spdlog
        fmt
        crypt
)