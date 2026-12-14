cmake_minimum_required(VERSION 3.16)
project(OldiOSAndroid LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(macho-inspect
    src/main.cpp
    src/macho/parser.cpp
)
target_include_directories(macho-inspect PRIVATE include)
target_compile_options(macho-inspect PRIVATE -Wall -Wextra -Wpedantic)
