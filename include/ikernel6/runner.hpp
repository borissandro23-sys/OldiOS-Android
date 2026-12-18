#pragma once

#include "ikernel6/image.hpp"

#include <cstdint>
#include <string>

namespace ikernel6 {

struct RunOptions {
    std::uint64_t max_instructions{10'000'000};
    std::uint32_t stack_top{0x30000000u};
    std::uint32_t stack_size{1u * 1024u * 1024u};
    bool stop_on_unimplemented_syscall{false};
};

enum class RunStatus {
    exited,
    instruction_limit,
    memory_fault,
    invalid_instruction,
    unimplemented_syscall,
    setup_failed,
};

struct RunResult {
    RunStatus status{RunStatus::setup_failed};
    std::int32_t exit_code{};
    std::string stdout_data;
    std::string stderr_data;
    std::uint32_t last_pc{};
    std::uint32_t last_syscall{};
    std::uint64_t syscalls_handled{};
    std::string message;
};

// Executes a loaded 32-bit ARM Mach-O image in Unicorn. Only exit, write
// (to captured fd 1/2), and getpid are implemented. No host files or
// processes are exposed to the guest.
RunResult run_image(const LoadedImage& image, const RunOptions& options = {});

} // namespace ikernel6
