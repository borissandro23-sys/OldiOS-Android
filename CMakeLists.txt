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

add_library(ikernel6_core STATIC
    src/ikernel6/trap.cpp
    src/ikernel6/image.cpp
)
target_include_directories(ikernel6_core PUBLIC include)
target_compile_options(ikernel6_core PRIVATE -Wall -Wextra -Wpedantic)

enable_testing()
add_executable(ikernel6-trap-test src/ikernel6/trap_test.cpp)
target_link_libraries(ikernel6-trap-test PRIVATE ikernel6_core)
target_compile_options(ikernel6-trap-test PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME ikernel6-trap-test COMMAND ikernel6-trap-test)

add_executable(ikernel6-image-test src/ikernel6/image_test.cpp)
target_link_libraries(ikernel6-image-test PRIVATE ikernel6_core)
target_compile_options(ikernel6-image-test PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME ikernel6-image-test COMMAND ikernel6-image-test)
