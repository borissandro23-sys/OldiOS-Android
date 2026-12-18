#include "ikernel6/trap.hpp"

namespace ikernel6 {

TrapFrame decode_svc(const Armv7Context& context,
                     std::uint32_t instruction) noexcept {
    TrapFrame frame{};
    frame.instruction_pc = context.reg(15);

    std::uint32_t immediate = 0;
    bool is_svc = false;

    if (context.thumb_state()) {
        // Thumb SVC: 1101 1111 imm8
        const auto halfword = static_cast<std::uint16_t>(instruction & 0xffffu);
        is_svc = (halfword & 0xff00u) == 0xdf00u;
        immediate = halfword & 0x00ffu;
    } else {
        // ARM SVC: cond 1111 imm24
        is_svc = (instruction & 0x0f000000u) == 0x0f000000u;
        immediate = instruction & 0x00ffffffu;
    }

    if (!is_svc) {
        frame.kind = TrapKind::invalid_instruction;
        return frame;
    }

    frame.immediate = immediate;
    frame.kind = immediate == kDarwinSvcImmediate
        ? TrapKind::darwin_syscall
        : TrapKind::other_svc;

    if (frame.kind == TrapKind::darwin_syscall) {
        frame.syscall_number = context.reg(12);
        for (std::size_t i = 0; i < frame.arguments.size(); ++i) {
            frame.arguments[i] = context.reg(static_cast<unsigned>(i));
        }
    }

    return frame;
}

void set_syscall_result(Armv7Context& context,
                        std::uint32_t result,
                        bool error) noexcept {
    context.reg(0) = result;
    context.set_carry_flag(error);
}

} // namespace ikernel6
