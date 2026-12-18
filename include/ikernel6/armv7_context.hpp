#pragma once

#include <array>
#include <cstdint>

namespace ikernel6 {

// General-purpose ARMv7 register snapshot captured at a guest exception.
// r13 = SP, r14 = LR, r15 = PC.
struct Armv7Context {
    std::array<std::uint32_t, 16> r{};
    std::uint32_t cpsr{};

    std::uint32_t& reg(unsigned index) { return r.at(index); }
    const std::uint32_t& reg(unsigned index) const { return r.at(index); }

    bool thumb_state() const noexcept { return (cpsr & (1u << 5)) != 0; }
    bool carry_flag() const noexcept { return (cpsr & (1u << 29)) != 0; }
    void set_carry_flag(bool value) noexcept {
        constexpr std::uint32_t mask = 1u << 29;
        cpsr = value ? (cpsr | mask) : (cpsr & ~mask);
    }
};

} // namespace ikernel6
