cmake_minimum_required(VERSION 3.16)
project(OldiOSAndroid LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

enable_testing()

add_executable(macho-inspect
    src/main.cpp
    src/macho/parser.cpp
)
target_include_directories(macho-inspect PRIVATE include)
target_compile_options(macho-inspect PRIVATE -Wall -Wextra -Wpedantic)

add_library(hfsplus_reader STATIC
    src/hfsplus/volume.cpp
    src/hfsplus/catalog.cpp
)
target_include_directories(hfsplus_reader PUBLIC include)
target_compile_options(hfsplus_reader PRIVATE -Wall -Wextra -Wpedantic)

add_executable(hfsplus-volume-test src/hfsplus/volume_test.cpp)
target_link_libraries(hfsplus-volume-test PRIVATE hfsplus_reader)
target_compile_options(hfsplus-volume-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
add_test(NAME hfsplus-volume-test COMMAND hfsplus-volume-test)

add_executable(hfsplus-catalog-test src/hfsplus/catalog_test.cpp)
target_link_libraries(hfsplus-catalog-test PRIVATE hfsplus_reader)
target_compile_options(hfsplus-catalog-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
add_test(NAME hfsplus-catalog-test COMMAND hfsplus-catalog-test)

add_library(ikernel6_core STATIC
    src/ikernel6/trap.cpp
    src/ikernel6/image.cpp
    src/ikernel6/vfs.cpp
    src/ikernel6/dylib_resolver.cpp
    src/ikernel6/dylib_loader.cpp
)
target_include_directories(ikernel6_core PUBLIC include)
target_compile_options(ikernel6_core PRIVATE -Wall -Wextra -Wpedantic)
set_target_properties(ikernel6_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

if(ANDROID)
    add_library(ikernel6_jni SHARED src/ikernel6/jni_bridge.cpp)
    target_link_libraries(ikernel6_jni PRIVATE ikernel6_core)
    target_compile_options(ikernel6_jni PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(ikernel6-trap-test src/ikernel6/trap_test.cpp)
target_link_libraries(ikernel6-trap-test PRIVATE ikernel6_core)
target_compile_options(ikernel6-trap-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
add_test(NAME ikernel6-trap-test COMMAND ikernel6-trap-test)

add_executable(ikernel6-image-test src/ikernel6/image_test.cpp)
target_link_libraries(ikernel6-image-test PRIVATE ikernel6_core)
target_compile_options(ikernel6-image-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
add_test(NAME ikernel6-image-test COMMAND ikernel6-image-test)

add_executable(ikernel6-dylib-resolver-test src/ikernel6/dylib_resolver_test.cpp)
target_link_libraries(ikernel6-dylib-resolver-test PRIVATE ikernel6_core)
target_compile_options(ikernel6-dylib-resolver-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
add_test(NAME ikernel6-dylib-resolver-test COMMAND ikernel6-dylib-resolver-test)

add_executable(ikernel6-dylib-loader-test src/ikernel6/dylib_loader_test.cpp)
target_link_libraries(ikernel6-dylib-loader-test PRIVATE ikernel6_core)
target_compile_options(ikernel6-dylib-loader-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
add_test(NAME ikernel6-dylib-loader-test COMMAND ikernel6-dylib-loader-test)

add_executable(ikernel6-vfs-test src/ikernel6/vfs_test.cpp)
target_link_libraries(ikernel6-vfs-test PRIVATE ikernel6_core)
target_compile_options(ikernel6-vfs-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
add_test(NAME ikernel6-vfs-test COMMAND ikernel6-vfs-test)

# Optional desktop CPU execution layer. CI remains buildable without Unicorn.
# UNICORN_ROOT should contain include/unicorn/unicorn.h and lib/libunicorn.
find_path(UNICORN_INCLUDE_DIR unicorn/unicorn.h
    HINTS ${UNICORN_ROOT}/include)
find_library(UNICORN_LIBRARY NAMES unicorn libunicorn
    HINTS ${UNICORN_ROOT}/lib)

if(UNICORN_INCLUDE_DIR AND UNICORN_LIBRARY)
    add_library(ikernel6_runner STATIC src/ikernel6/runner.cpp)
    target_include_directories(ikernel6_runner PUBLIC include ${UNICORN_INCLUDE_DIR})
    target_link_libraries(ikernel6_runner PUBLIC ikernel6_core ${UNICORN_LIBRARY})
    target_compile_options(ikernel6_runner PRIVATE -Wall -Wextra -Wpedantic)
    set_target_properties(ikernel6_runner PROPERTIES POSITION_INDEPENDENT_CODE ON)

    add_executable(ikernel6-runner-test src/ikernel6/runner_test.cpp)
    target_link_libraries(ikernel6-runner-test PRIVATE ikernel6_runner)
    target_compile_options(ikernel6-runner-test PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)
    add_test(NAME ikernel6-runner-test COMMAND ikernel6-runner-test)
else()
    message(STATUS "Unicorn not found: ARM execution layer (ikernel6_runner) is disabled")
endif()
