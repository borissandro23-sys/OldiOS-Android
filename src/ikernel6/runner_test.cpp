#include "ikernel6/runner.hpp"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

void put32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        bytes[offset + i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xffu);
    }
}

std::vector<std::uint8_t> make_image(const std::vector<std::uint32_t>& code,
                                     const char* tail, std::size_t tail_length,
                                     std::uint32_t sp = 0) {
    constexpr std::size_t header = 28;
    constexpr std::size_t segment = 56;
    constexpr std::size_t thread = 8 + 8 + 17 * 4;
    const std::size_t text_bytes = code.size() * 4 + tail_length;
    std::vector<std::uint8_t> bytes(0x1000 + text_bytes, 0);

    put32(bytes, 0, 0xfeedfaceu);
    put32(bytes, 4, 12u);
    put32(bytes, 8, 9u);
    put32(bytes, 12, 2u);
    put32(bytes, 16, 2u);
    put32(bytes, 20, static_cast<std::uint32_t>(segment + thread));

    std::size_t command = header;
    put32(bytes, command, 1u);
    put32(bytes, command + 4, static_cast<std::uint32_t>(segment));
    std::memcpy(&bytes[command + 8], "__TEXT", 6);
    put32(bytes, command + 24, 0x1000u);
    put32(bytes, command + 28, 0x1000u);
    put32(bytes, command + 32, 0x1000u);
    put32(bytes, command + 36, static_cast<std::uint32_t>(text_bytes));
    put32(bytes, command + 40, 7u);
    put32(bytes, command + 44, 5u);

    command += segment;
    put32(bytes, command, 5u);
    put32(bytes, command + 4, static_cast<std::uint32_t>(thread));
    put32(bytes, command + 8, 1u);
    put32(bytes, command + 12, 17u);
    put32(bytes, command + 16 + 13 * 4, sp);
    put32(bytes, command + 16 + 15 * 4, 0x1000u);
    put32(bytes, command + 16 + 16 * 4, 0x10u);

    for (std::size_t i = 0; i < code.size(); ++i) {
        put32(bytes, 0x1000 + i * 4, code[i]);
    }
    if (tail_length) {
        std::memcpy(&bytes[0x1000 + code.size() * 4], tail, tail_length);
    }
    return bytes;
}

ikernel6::LoadedImage load(const std::vector<std::uint8_t>& file) {
    ikernel6::LoadedImage image;
    ikernel6::ImageLoadError error;
    const bool ok = ikernel6::load_armv7_executable(file, image, error);
    if (!ok) std::cerr << error.message << "\n";
    assert(ok);
    return image;
}

} // namespace

int main() {
    using ikernel6::RunStatus;
    const char message[] = "Hello from iOS 6\n";

    {
        auto image = load(make_image({
            0xE3A00001, 0xE28F1014, 0xE3A02011, 0xE3A0C004,
            0xEF000080, 0xE3A0002A, 0xE3A0C001, 0xEF000080
        }, message, 17));
        const auto result = ikernel6::run_image(image);
        assert(result.status == RunStatus::exited);
        assert(result.exit_code == 42);
        assert(result.stdout_data == "Hello from iOS 6\n");
        assert(result.syscalls_handled == 2);
    }

    {
        auto image = load(make_image({
            0xE3A0C0C8, 0xEF000080, 0xE3A0C001, 0xEF000080
        }, nullptr, 0));
        const auto result = ikernel6::run_image(image);
        assert(result.status == RunStatus::exited);
        assert(result.exit_code == 78);
        assert(result.last_syscall == 200u);
        assert(result.syscalls_handled == 2);
    }

    {
        auto image = load(make_image({0xEAFFFFFE}, nullptr, 0));
        ikernel6::RunOptions options;
        options.max_instructions = 1000;
        const auto result = ikernel6::run_image(image, options);
        assert(result.status == RunStatus::instruction_limit);
    }

    {
        auto image = load(make_image({0xE3A01A01, 0xE5811000}, nullptr, 0));
        const auto result = ikernel6::run_image(image);
        assert(result.status == RunStatus::memory_fault);
    }

    {
        auto image = load(make_image({
            0xE3A00007, 0xE52D0004, 0xE3A00000,
            0xE49D0004, 0xE3A0C001, 0xEF000080
        }, nullptr, 0));
        const auto result = ikernel6::run_image(image);
        assert(result.status == RunStatus::exited && result.exit_code == 7);
    }

    {
        auto image = load(make_image({0xE3A0C0C8, 0xEF000080}, nullptr, 0));
        ikernel6::RunOptions options;
        options.stop_on_unimplemented_syscall = true;
        const auto result = ikernel6::run_image(image, options);
        assert(result.status == RunStatus::unimplemented_syscall);
        assert(result.last_syscall == 200u);
        assert(result.syscalls_handled == 1);
    }

    std::cout << "runner tests passed\n";
    return 0;
}
