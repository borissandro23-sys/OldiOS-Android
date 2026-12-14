#pragma once

#include "ikernel6/armv7_context.hpp"

#include <array>
#include <cstdint>

namespace ikernel6 {

constexpr std::uint32_t kDarwinSvcImmediate = 0x80;

enum class TrapKind {
    darwin_syscall,
    other_svc,
    invalid_instruction
};

struct TrapFrame {
    TrapKind kind{TrapKind::invalid_instruction};
    std::uint32_t immediate{};
    std::uint32_t syscall_number{}; // ARM Darwin syscall number from r12.
    std::array<std::uint32_t, 7> arguments{}; // r0-r6
    std::uint32_t instruction_pc{};
};

// Decodes an already-fetched ARM or Thumb SVC instruction.
// This function does not execute guest code or access guest memory.
TrapFrame decode_svc(const Armv7Context& context,
                     std::uint32_t instruction) noexcept;

// Applies a Darwin-style syscall result to the saved guest context.
// On success: r0=result and carry clear.
// On error: r0=error number and carry set.
void set_syscall_result(Armv7Context& context,
                        std::uint32_t result,
                        bool error) noexcept;

} // namespace ikernel6
