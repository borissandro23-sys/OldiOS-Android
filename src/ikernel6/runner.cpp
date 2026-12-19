#include "ikernel6/runner.hpp"
#include "ikernel6/trap.hpp"

#include <unicorn/unicorn.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>

namespace ikernel6 {
namespace {

constexpr std::uint32_t kPage = 0x1000u;
constexpr std::uint32_t kDarwinEnosys = 78u;
constexpr std::uint32_t kDarwinEbadf = 9u;
constexpr std::uint32_t kDarwinEfault = 14u;
constexpr std::size_t kMaxWriteBytes = 1u << 20;
constexpr std::uint64_t kAddressSpaceEnd = std::uint64_t{1} << 32u;

constexpr std::uint32_t kSysExit = 1u;
constexpr std::uint32_t kSysWrite = 4u;
constexpr std::uint32_t kSysGetpid = 20u;

std::uint32_t align_down(std::uint32_t value) {
    return value & ~(kPage - 1u);
}

std::uint64_t align_up(std::uint64_t value) {
    return (value + kPage - 1u) & ~std::uint64_t{kPage - 1u};
}

std::uint32_t to_uc_perms(std::uint32_t protection) {
    std::uint32_t permissions = 0;
    if (protection & kVmProtRead) permissions |= UC_PROT_READ;
    if (protection & kVmProtWrite) permissions |= UC_PROT_WRITE;
    if (protection & kVmProtExecute) permissions |= UC_PROT_EXEC;
    return permissions;
}

struct Machine {
    uc_engine* uc{};
    RunResult result;
    bool finished{};
    bool stop_on_unimplemented{};

    ~Machine() {
        if (uc) uc_close(uc);
    }

    bool load_context(Armv7Context& context) {
        static constexpr std::array<int, 16> registers = {
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
            UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
            UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
            UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
        };
        for (unsigned i = 0; i < registers.size(); ++i) {
            std::uint32_t value = 0;
            if (uc_reg_read(uc, registers[i], &value) != UC_ERR_OK) return false;
            context.reg(i) = value;
        }
        return uc_reg_read(uc, UC_ARM_REG_CPSR, &context.cpsr) == UC_ERR_OK;
    }

    void stop_with_error(RunStatus status, const std::string& message) {
        result.status = status;
        result.message = message;
        finished = true;
        uc_emu_stop(uc);
    }

    void syscall(Armv7Context& context, const TrapFrame& frame) {
        ++result.syscalls_handled;
        std::uint32_t value = 0;
        bool error = false;

        switch (frame.syscall_number) {
        case kSysExit:
            result.status = RunStatus::exited;
            result.exit_code = static_cast<std::int32_t>(frame.arguments[0]);
            finished = true;
            uc_emu_stop(uc);
            return;

        case kSysGetpid:
            value = 1;
            break;

        case kSysWrite: {
            const std::uint32_t fd = frame.arguments[0];
            const std::uint32_t address = frame.arguments[1];
            const std::size_t length =
                std::min<std::size_t>(frame.arguments[2], kMaxWriteBytes);
            if (fd != 1 && fd != 2) {
                value = kDarwinEbadf;
                error = true;
                break;
            }

            std::string buffer(length, '\0');
            if (length != 0 &&
                (static_cast<std::uint64_t>(address) + length > kAddressSpaceEnd ||
                 uc_mem_read(uc, address, buffer.data(), length) != UC_ERR_OK)) {
                value = kDarwinEfault;
                error = true;
                break;
            }
            (fd == 1 ? result.stdout_data : result.stderr_data) += buffer;
            value = static_cast<std::uint32_t>(length);
            break;
        }

        default:
            result.last_syscall = frame.syscall_number;
            value = kDarwinEnosys;
            error = true;
            if (stop_on_unimplemented) {
                stop_with_error(RunStatus::unimplemented_syscall,
                    "unimplemented syscall " + std::to_string(frame.syscall_number));
                return;
            }
            break;
        }

        set_syscall_result(context, value, error);
        const uc_err r0_error = uc_reg_write(uc, UC_ARM_REG_R0, &context.r[0]);
        const uc_err cpsr_error = uc_reg_write(uc, UC_ARM_REG_CPSR, &context.cpsr);
        if (r0_error != UC_ERR_OK || cpsr_error != UC_ERR_OK) {
            stop_with_error(RunStatus::setup_failed, "cannot write syscall result registers");
        }
    }
};

void on_interrupt(uc_engine* uc, std::uint32_t interrupt, void* user) {
    auto* machine = static_cast<Machine*>(user);
    if (interrupt != 2u) {
        machine->stop_with_error(RunStatus::invalid_instruction,
            "unexpected CPU exception " + std::to_string(interrupt));
        return;
    }

    Armv7Context context;
    if (!machine->load_context(context)) {
        machine->stop_with_error(RunStatus::setup_failed, "cannot read CPU context at SVC");
        return;
    }

    const bool thumb = context.thumb_state();
    const std::uint32_t instruction_size = thumb ? 2u : 4u;
    if (context.reg(15) < instruction_size) {
        machine->stop_with_error(RunStatus::invalid_instruction, "invalid SVC program counter");
        return;
    }
    const std::uint32_t svc_pc = context.reg(15) - instruction_size;
    std::uint32_t instruction = 0;
    if (uc_mem_read(uc, svc_pc, &instruction, instruction_size) != UC_ERR_OK) {
        machine->stop_with_error(RunStatus::memory_fault, "cannot read SVC instruction");
        return;
    }

    TrapFrame frame = decode_svc(context, instruction);
    frame.instruction_pc = svc_pc;
    machine->result.last_pc = svc_pc;

    if (frame.kind != TrapKind::darwin_syscall) {
        machine->stop_with_error(RunStatus::invalid_instruction, "non-Darwin SVC executed");
        return;
    }
    machine->syscall(context, frame);
}

} // namespace

RunResult run_image(const LoadedImage& image, const RunOptions& options) {
    Machine machine;
    machine.stop_on_unimplemented = options.stop_on_unimplemented_syscall;

    const auto fail = [&machine](const std::string& message) {
        machine.result.status = RunStatus::setup_failed;
        machine.result.message = message;
        return machine.result;
    };

    if (image.file_type != 2u) return fail("only MH_EXECUTE images can run in the process runner");
    if (!image.has_initial_context) return fail("image has no initial thread state");
    if (options.max_instructions == 0) return fail("instruction limit must be greater than zero");
    if (uc_open(UC_ARCH_ARM, UC_MODE_ARM, &machine.uc) != UC_ERR_OK) {
        return fail("uc_open failed");
    }

    for (const auto& segment : image.segments) {
        if (!segment.mapped) continue;
        if (segment.bytes.size() > segment.vm_size) {
            return fail("segment " + segment.name + " has more bytes than its virtual size");
        }

        const std::uint32_t base = align_down(segment.vm_address);
        const std::uint64_t raw_end =
            static_cast<std::uint64_t>(segment.vm_address) + segment.vm_size;
        const std::uint64_t end = align_up(raw_end);
        if (end <= base || end > kAddressSpaceEnd) {
            return fail("segment " + segment.name + " has an invalid range");
        }

        const std::size_t map_size = static_cast<std::size_t>(end - base);
        if (uc_mem_map(machine.uc, base, map_size, UC_PROT_ALL) != UC_ERR_OK) {
            return fail("cannot map segment " + segment.name + " (overlapping page or invalid range)");
        }
        if (!segment.bytes.empty() &&
            uc_mem_write(machine.uc, segment.vm_address,
                         segment.bytes.data(), segment.bytes.size()) != UC_ERR_OK) {
            return fail("cannot copy segment " + segment.name);
        }
        if (uc_mem_protect(machine.uc, base, map_size,
                           to_uc_perms(segment.initial_protection)) != UC_ERR_OK) {
            return fail("cannot protect segment " + segment.name);
        }
    }

    Armv7Context context = image.initial_context;
    if (context.reg(13) == 0) {
        if (options.stack_size < 16u || options.stack_top < options.stack_size ||
            options.stack_size == 0) {
            return fail("invalid guest stack range");
        }
        const std::uint64_t stack_size = align_up(options.stack_size);
        const std::uint64_t stack_end = align_up(options.stack_top);
        if (stack_size == 0 || stack_size > stack_end ||
            stack_end > kAddressSpaceEnd) {
            return fail("guest stack range overflows the address space");
        }
        const std::uint64_t base = stack_end - stack_size;
        if (base > std::numeric_limits<std::uint32_t>::max() ||
            uc_mem_map(machine.uc, base, static_cast<std::size_t>(stack_size),
                       UC_PROT_READ | UC_PROT_WRITE) != UC_ERR_OK) {
            return fail("cannot map guest stack");
        }
        context.reg(13) = options.stack_top - 16u;
    }

    const bool thumb = context.thumb_state() || ((context.reg(15) & 1u) != 0);
    const std::uint32_t start = context.reg(15) & ~1u;
    std::uint32_t cpsr = context.cpsr;
    cpsr = thumb ? (cpsr | (1u << 5u)) : (cpsr & ~(1u << 5u));
    if (uc_reg_write(machine.uc, UC_ARM_REG_CPSR, &cpsr) != UC_ERR_OK) {
        return fail("cannot set initial CPSR");
    }

    static constexpr std::array<int, 15> registers = {
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
        UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR
    };
    for (unsigned i = 0; i < registers.size(); ++i) {
        const std::uint32_t value = context.reg(i);
        if (uc_reg_write(machine.uc, registers[i], &value) != UC_ERR_OK) {
            return fail("cannot initialize ARM registers");
        }
    }
    if (uc_reg_write(machine.uc, UC_ARM_REG_PC, &start) != UC_ERR_OK) {
        return fail("cannot initialize ARM PC");
    }

    uc_hook hook{};
    if (uc_hook_add(machine.uc, &hook, UC_HOOK_INTR,
                    reinterpret_cast<void*>(on_interrupt), &machine, 1, 0) != UC_ERR_OK) {
        return fail("cannot install syscall hook");
    }

    machine.result.status = RunStatus::instruction_limit;
    const uc_err emulation_error =
        uc_emu_start(machine.uc, start, kAddressSpaceEnd - 1u, 0, options.max_instructions);

    std::uint32_t pc = 0;
    if (uc_reg_read(machine.uc, UC_ARM_REG_PC, &pc) == UC_ERR_OK && !machine.finished) {
        machine.result.last_pc = pc;
    }

    if (!machine.finished) {
        switch (emulation_error) {
        case UC_ERR_OK:
            machine.result.status = RunStatus::instruction_limit;
            machine.result.message = "instruction limit reached";
            break;
        case UC_ERR_READ_UNMAPPED:
        case UC_ERR_WRITE_UNMAPPED:
        case UC_ERR_FETCH_UNMAPPED:
        case UC_ERR_READ_PROT:
        case UC_ERR_WRITE_PROT:
        case UC_ERR_FETCH_PROT:
            machine.result.status = RunStatus::memory_fault;
            machine.result.message = uc_strerror(emulation_error);
            break;
        case UC_ERR_INSN_INVALID:
            machine.result.status = RunStatus::invalid_instruction;
            machine.result.message = uc_strerror(emulation_error);
            break;
        default:
            machine.result.status = RunStatus::setup_failed;
            machine.result.message = uc_strerror(emulation_error);
            break;
        }
    }
    return machine.result;
}

} // namespace ikernel6
