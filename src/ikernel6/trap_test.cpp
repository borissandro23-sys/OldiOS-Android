#include "ikernel6/trap.hpp"

#include <cassert>
#include <cstdint>

int main() {
    ikernel6::Armv7Context context{};
    context.reg(15) = 0x1004;
    context.reg(12) = 5;
    for (unsigned i = 0; i < 7; ++i) {
        context.reg(i) = 10 + i;
    }

    // ARM-state SVC #0x80.
    auto frame = ikernel6::decode_svc(context, 0xef000080u);
    assert(frame.kind == ikernel6::TrapKind::darwin_syscall);
    assert(frame.immediate == 0x80);
    assert(frame.syscall_number == 5);
    assert(frame.arguments[0] == 10);
    assert(frame.arguments[6] == 16);
    assert(frame.instruction_pc == 0x1004);

    ikernel6::set_syscall_result(context, 0, false);
    assert(context.reg(0) == 0);
    assert(!context.carry_flag());

    ikernel6::set_syscall_result(context, 2, true);
    assert(context.reg(0) == 2);
    assert(context.carry_flag());

    // Thumb-state SVC #0x80 is not encodable in Thumb's imm8 field,
    // so use #0x80 only in ARM state; this checks a generic Thumb SVC.
    context.cpsr |= (1u << 5);
    auto thumb = ikernel6::decode_svc(context, 0xdf42u);
    assert(thumb.kind == ikernel6::TrapKind::other_svc);
    assert(thumb.immediate == 0x42);

    auto invalid = ikernel6::decode_svc(context, 0x1234u);
    assert(invalid.kind == ikernel6::TrapKind::invalid_instruction);
    return 0;
}
