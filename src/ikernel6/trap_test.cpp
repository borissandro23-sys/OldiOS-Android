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
    auto arm = ikernel6::decode_svc(context, 0xef000080u);
    assert(arm.kind == ikernel6::TrapKind::darwin_syscall);
    assert(arm.immediate == 0x80);
    assert(arm.syscall_number == 5);
    assert(arm.arguments[0] == 10);
    assert(arm.arguments[6] == 16);
    assert(arm.instruction_pc == 0x1004);

    ikernel6::set_syscall_result(context, 0, false);
    assert(context.reg(0) == 0);
    assert(!context.carry_flag());

    ikernel6::set_syscall_result(context, 2, true);
    assert(context.reg(0) == 2);
    assert(context.carry_flag());

    // Thumb SVC has an 8-bit immediate, so #0x80 is valid here too.
    context.cpsr |= (1u << 5);
    auto thumb = ikernel6::decode_svc(context, 0xdf80u);
    assert(thumb.kind == ikernel6::TrapKind::darwin_syscall);
    assert(thumb.immediate == 0x80);
    assert(thumb.syscall_number == 5);

    auto invalid = ikernel6::decode_svc(context, 0x1234u);
    assert(invalid.kind == ikernel6::TrapKind::invalid_instruction);
    return 0;
}
