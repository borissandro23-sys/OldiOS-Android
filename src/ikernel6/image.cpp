#include "ikernel6/image.hpp"

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <limits>
#include <sstream>
#include <utility>

namespace ikernel6 {
namespace {

constexpr std::uint32_t kMhMagic = 0xfeedfaceu;
constexpr std::uint32_t kCpuTypeArm = 12u;
constexpr std::uint32_t kMhExecute = 2u;
constexpr std::uint32_t kMhDylib = 6u;
constexpr std::uint32_t kMhDylinker = 7u;
constexpr std::uint32_t kLcSegment = 0x1u;
constexpr std::uint32_t kLcThread = 0x4u;
constexpr std::uint32_t kLcUnixThread = 0x5u;
constexpr std::uint32_t kLcMain = 0x80000028u;
constexpr std::uint32_t kLcLoadDylib = 0xcu;
constexpr std::uint32_t kLcIdDylib = 0xdu;
constexpr std::uint32_t kLcRpath = 0x8000001cu;
constexpr std::uint32_t kLcLoadWeakDylib = 0x80000018u;
constexpr std::uint32_t kLcDyldInfo = 0x22u;
constexpr std::uint32_t kLcDyldInfoOnly = 0x80000022u;
constexpr std::uint32_t kArmThreadState = 1u;
constexpr std::uint32_t kArmThreadStateWords = 17u;
constexpr std::size_t kMachHeaderSize = 28u;
constexpr std::size_t kSegmentCommandSize = 56u;
constexpr std::size_t kSectionSize = 68u;
constexpr std::size_t kDylibCommandSize = 24u;
constexpr std::size_t kDyldInfoCommandSize = 48u;

const char* load_command_name(std::uint32_t command) noexcept {
    switch (command) {
        case 0x1u: return "LC_SEGMENT";
        case 0x2u: return "LC_SYMTAB";
        case 0x4u: return "LC_THREAD";
        case 0x5u: return "LC_UNIXTHREAD";
        case 0xcu: return "LC_LOAD_DYLIB";
        case 0xdu: return "LC_ID_DYLIB";
        case 0x8000001cu: return "LC_RPATH";
        case 0x22u: return "LC_DYLD_INFO";
        case 0x80000018u: return "LC_LOAD_WEAK_DYLIB";
        case 0x80000028u: return "LC_MAIN";
        case 0x80000022u: return "LC_DYLD_INFO_ONLY";
        default: return "UNKNOWN";
    }
}

bool range_ok(std::size_t offset, std::size_t length, std::size_t total) noexcept {
    return offset <= total && length <= total - offset;
}

std::uint32_t read_u32(const std::vector<std::uint8_t>& bytes,
                       std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 8u) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 16u) |
           (static_cast<std::uint32_t>(bytes[offset + 3]) << 24u);
}

std::uint64_t read_u64(const std::vector<std::uint8_t>& bytes,
                       std::size_t offset) noexcept {
    return static_cast<std::uint64_t>(read_u32(bytes, offset)) |
           (static_cast<std::uint64_t>(read_u32(bytes, offset + 4u)) << 32u);
}

std::string read_fixed_name(const std::vector<std::uint8_t>& bytes,
                            std::size_t offset,
                            std::size_t length) {
    std::size_t end = offset;
    const std::size_t limit = offset + length;
    while (end < limit && bytes[end] != 0) {
        ++end;
    }
    return std::string(reinterpret_cast<const char*>(bytes.data() + offset), end - offset);
}

bool fail(LoadedImage& output,
          ImageLoadError& error,
          ImageErrorCode code,
          const char* message) {
    output = {};
    error.code = code;
    error.message = message;
    return false;
}

bool supported_arm_subtype(std::uint32_t subtype, bool allow_armv6) noexcept {
    switch (subtype & 0x00ffffffu) {
        case 6u: return allow_armv6; // ARMv6, compatible with ARMv7 CPUs.
        case 9u: // ARMv7
        case 10u: // ARMv7f
        case 11u: // ARMv7s
        case 12u: // ARMv7k
            return true;
        default:
            return false;
    }
}

bool segment_contains(const LoadedSegment& segment,
                      std::uint32_t address,
                      std::size_t size) noexcept {
    if (!segment.mapped || address < segment.vm_address) {
        return false;
    }
    const std::uint64_t relative = static_cast<std::uint64_t>(address) - segment.vm_address;
    const std::uint64_t end = relative + size;
    return end >= relative && end <= segment.vm_size;
}

bool read_uleb128(const std::vector<std::uint8_t>& bytes,
                  std::size_t end,
                  std::size_t& position,
                  std::uint64_t& value) noexcept {
    value = 0;
    unsigned shift = 0;
    for (unsigned count = 0; count < 10u; ++count) {
        if (position >= end) {
            return false;
        }
        const std::uint8_t byte = bytes[position++];
        const std::uint64_t payload = byte & 0x7fu;
        if (shift == 63u && payload > 1u) {
            return false;
        }
        if (shift > 63u && payload != 0u) {
            return false;
        }
        value |= payload << shift;
        if ((byte & 0x80u) == 0) {
            return true;
        }
        shift += 7u;
    }
    return false;
}

bool decode_rebase_stream(const std::vector<std::uint8_t>& file,
                          const DyldDataRange& range,
                          const std::vector<LoadedSegment>& segments,
                          std::vector<DyldRebaseAction>& actions) {
    constexpr std::size_t kMaxRebaseActions = 1000000u;
    constexpr std::uint8_t kOpcodeMask = 0xf0u;
    constexpr std::uint8_t kImmediateMask = 0x0fu;
    constexpr std::uint8_t kDone = 0x00u;
    constexpr std::uint8_t kSetType = 0x10u;
    constexpr std::uint8_t kSetSegmentAndOffset = 0x20u;
    constexpr std::uint8_t kAddAddress = 0x30u;
    constexpr std::uint8_t kAddAddressScaled = 0x40u;
    constexpr std::uint8_t kDoRebaseImmediate = 0x50u;
    constexpr std::uint8_t kDoRebaseUleb = 0x60u;
    constexpr std::uint8_t kDoRebaseAddAddress = 0x70u;
    constexpr std::uint8_t kDoRebaseUlebSkipping = 0x80u;

    if (range.size == 0u) {
        return true;
    }
    std::size_t position = range.file_offset;
    const std::size_t end = position + range.size;
    std::uint8_t type = 0;
    std::uint64_t segment_index = 0;
    std::uint64_t segment_offset = 0;
    bool segment_is_set = false;

    const auto read_uleb = [&](std::uint64_t& value) {
        return read_uleb128(file, end, position, value);
    };
    const auto emit = [&]() {
        if (!segment_is_set || segment_index >= segments.size() ||
            type < 1u || type > 3u || actions.size() >= kMaxRebaseActions) {
            return false;
        }
        const auto& segment = segments[static_cast<std::size_t>(segment_index)];
        constexpr std::uint64_t width = 4u;
        if (segment_offset > segment.vm_size ||
            width > static_cast<std::uint64_t>(segment.vm_size) - segment_offset ||
            segment_offset > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        actions.push_back(DyldRebaseAction{
            static_cast<DyldRebaseType>(type),
            static_cast<std::uint32_t>(segment_index),
            static_cast<std::uint32_t>(segment_offset)
        });
        return true;
    };
    const auto add_offset = [&](std::uint64_t amount) {
        if (amount > std::numeric_limits<std::uint64_t>::max() - segment_offset) {
            return false;
        }
        segment_offset += amount;
        return true;
    };

    while (position < end) {
        const std::uint8_t byte = file[position++];
        const std::uint8_t opcode = byte & kOpcodeMask;
        const std::uint8_t immediate = byte & kImmediateMask;
        std::uint64_t operand = 0;
        switch (opcode) {
            case kDone:
                return true;
            case kSetType:
                if (immediate < 1u || immediate > 3u) return false;
                type = immediate;
                break;
            case kSetSegmentAndOffset:
                if (immediate >= segments.size() || !read_uleb(operand)) return false;
                segment_index = immediate;
                segment_offset = operand;
                segment_is_set = true;
                break;
            case kAddAddress:
                if (!read_uleb(operand) || !add_offset(operand)) return false;
                break;
            case kAddAddressScaled:
                if (!add_offset(static_cast<std::uint64_t>(immediate) * 4u)) return false;
                break;
            case kDoRebaseImmediate:
                for (std::uint8_t i = 0; i < immediate; ++i) {
                    if (!emit() || !add_offset(4u)) return false;
                }
                break;
            case kDoRebaseUleb:
                if (!read_uleb(operand) || operand > kMaxRebaseActions - actions.size()) return false;
                for (std::uint64_t i = 0; i < operand; ++i) {
                    if (!emit() || !add_offset(4u)) return false;
                }
                break;
            case kDoRebaseAddAddress:
                if (!emit() || !read_uleb(operand) ||
                    operand > std::numeric_limits<std::uint64_t>::max() - 4u ||
                    !add_offset(4u + operand)) return false;
                break;
            case kDoRebaseUlebSkipping: {
                std::uint64_t count = 0;
                std::uint64_t skip = 0;
                if (!read_uleb(count) || !read_uleb(skip) ||
                    count > kMaxRebaseActions - actions.size() ||
                    skip > std::numeric_limits<std::uint64_t>::max() - 4u) return false;
                for (std::uint64_t i = 0; i < count; ++i) {
                    if (!emit() || !add_offset(4u + skip)) return false;
                }
                break;
            }
            default:
                return false;
        }
    }
    return false; // A non-empty stream must terminate with REBASE_OPCODE_DONE.
}

bool read_sleb128(const std::vector<std::uint8_t>& bytes,
                  std::size_t end,
                  std::size_t& position,
                  std::int64_t& value) noexcept {
    std::uint64_t raw = 0;
    unsigned shift = 0;
    for (unsigned count = 0; count < 10u; ++count) {
        if (position >= end) {
            return false;
        }
        const std::uint8_t byte = bytes[position++];
        const std::uint64_t payload = byte & 0x7fu;
        if (shift == 63u && payload != 0u && payload != 0x7fu) {
            return false;
        }
        if (shift < 64u) {
            raw |= payload << shift;
        } else if (payload != 0u && payload != 0x7fu) {
            return false;
        }
        shift += 7u;
        if ((byte & 0x80u) == 0) {
            if (shift < 64u && (byte & 0x40u) != 0) {
                raw |= (~std::uint64_t{0}) << shift;
            }
            value = static_cast<std::int64_t>(raw);
            return true;
        }
    }
    return false;
}

bool decode_bind_stream(const std::vector<std::uint8_t>& file,
                        const DyldDataRange& range,
                        const std::vector<LoadedSegment>& segments,
                        std::vector<DyldBindAction>& actions,
                        bool lazy_stream) {
    constexpr std::size_t kMaxBindActions = 65536u;
    constexpr std::size_t kMaxSymbolNameBytes = 1024u;
    constexpr std::uint8_t kOpcodeMask = 0xf0u;
    constexpr std::uint8_t kImmediateMask = 0x0fu;
    constexpr std::uint8_t kDone = 0x00u;
    constexpr std::uint8_t kSetOrdinalImmediate = 0x10u;
    constexpr std::uint8_t kSetOrdinalUleb = 0x20u;
    constexpr std::uint8_t kSetSpecialOrdinal = 0x30u;
    constexpr std::uint8_t kSetSymbol = 0x40u;
    constexpr std::uint8_t kSetType = 0x50u;
    constexpr std::uint8_t kSetAddend = 0x60u;
    constexpr std::uint8_t kSetSegmentAndOffset = 0x70u;
    constexpr std::uint8_t kAddAddress = 0x80u;
    constexpr std::uint8_t kDoBind = 0x90u;
    constexpr std::uint8_t kDoBindAddAddress = 0xa0u;
    constexpr std::uint8_t kDoBindAddAddressScaled = 0xb0u;
    constexpr std::uint8_t kDoBindUlebSkipping = 0xc0u;

    if (range.size == 0u) {
        return true;
    }
    std::size_t position = range.file_offset;
    const std::size_t end = position + range.size;
    std::int32_t ordinal = 0;
    std::uint8_t type = 1u;
    std::uint8_t symbol_flags = 0;
    std::string symbol_name;
    std::int64_t addend = 0;
    std::uint64_t segment_index = 0;
    std::uint64_t segment_offset = 0;
    bool segment_is_set = false;
    bool symbol_is_set = false;

    const auto reset_state = [&]() {
        ordinal = 0;
        type = 1u;
        symbol_flags = 0;
        symbol_name.clear();
        addend = 0;
        segment_index = 0;
        segment_offset = 0;
        segment_is_set = false;
        symbol_is_set = false;
    };
    const auto read_uleb = [&](std::uint64_t& value) {
        return read_uleb128(file, end, position, value);
    };
    const auto emit = [&]() {
        if (!segment_is_set || !symbol_is_set || segment_index >= segments.size() ||
            type < 1u || type > 3u || actions.size() >= kMaxBindActions) {
            return false;
        }
        const auto& segment = segments[static_cast<std::size_t>(segment_index)];
        constexpr std::uint64_t width = 4u;
        if (!segment.mapped || segment_offset > segment.vm_size ||
            width > static_cast<std::uint64_t>(segment.vm_size) - segment_offset ||
            segment_offset > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        actions.push_back(DyldBindAction{
            static_cast<DyldRebaseType>(type), ordinal, symbol_flags, symbol_name,
            addend, static_cast<std::uint32_t>(segment_index),
            static_cast<std::uint32_t>(segment_offset)
        });
        return true;
    };
    const auto add_offset = [&](std::uint64_t amount) {
        if (amount > std::numeric_limits<std::uint64_t>::max() - segment_offset) {
            return false;
        }
        segment_offset += amount;
        return true;
    };

    while (position < end) {
        const std::uint8_t byte = file[position++];
        const std::uint8_t opcode = byte & kOpcodeMask;
        const std::uint8_t immediate = byte & kImmediateMask;
        std::uint64_t operand = 0;
        switch (opcode) {
            case kDone:
                if (!lazy_stream) {
                    return true;
                }
                reset_state();
                if (position == end) {
                    return true;
                }
                break;
            case kSetOrdinalImmediate:
                ordinal = immediate;
                break;
            case kSetOrdinalUleb:
                if (!read_uleb(operand) ||
                    operand > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
                    return false;
                }
                ordinal = static_cast<std::int32_t>(operand);
                break;
            case kSetSpecialOrdinal:
                ordinal = immediate == 0u
                    ? 0 : static_cast<std::int32_t>(immediate) -
                        ((immediate & 0x08u) != 0u ? 16 : 0);
                break;
            case kSetSymbol: {
                const std::size_t name_start = position;
                while (position < end && file[position] != 0u) {
                    ++position;
                }
                if (position == end || position == name_start ||
                    position - name_start > kMaxSymbolNameBytes) {
                    return false;
                }
                symbol_name.assign(
                    reinterpret_cast<const char*>(file.data() + name_start),
                    position - name_start);
                ++position; // NUL terminator
                symbol_flags = immediate;
                symbol_is_set = true;
                break;
            }
            case kSetType:
                if (immediate < 1u || immediate > 3u) return false;
                type = immediate;
                break;
            case kSetAddend:
                if (!read_sleb128(file, end, position, addend)) return false;
                break;
            case kSetSegmentAndOffset:
                if (immediate >= segments.size() || !read_uleb(operand)) return false;
                segment_index = immediate;
                segment_offset = operand;
                segment_is_set = true;
                break;
            case kAddAddress:
                if (!read_uleb(operand) || !add_offset(operand)) return false;
                break;
            case kDoBind:
                if (!emit() || !add_offset(4u)) return false;
                break;
            case kDoBindAddAddress:
                if (!emit() || !read_uleb(operand) ||
                    operand > std::numeric_limits<std::uint64_t>::max() - 4u ||
                    !add_offset(4u + operand)) return false;
                break;
            case kDoBindAddAddressScaled:
                if (!emit() ||
                    !add_offset(4u + static_cast<std::uint64_t>(immediate) * 4u)) return false;
                break;
            case kDoBindUlebSkipping: {
                std::uint64_t count = 0;
                std::uint64_t skip = 0;
                if (!read_uleb(count) || !read_uleb(skip) ||
                    count > kMaxBindActions - actions.size() ||
                    skip > std::numeric_limits<std::uint64_t>::max() - 4u) return false;
                for (std::uint64_t i = 0; i < count; ++i) {
                    if (!emit() || !add_offset(4u + skip)) return false;
                }
                break;
            }
            default:
                // Threaded binds and unknown opcodes are intentionally unsupported.
                return false;
        }
    }
    return false; // A non-empty bind stream must terminate with DONE.
}

} // namespace

bool load_armv7_executable(const std::vector<std::uint8_t>& file,
                           LoadedImage& output,
                           ImageLoadError& error,
                           const ImageLoadOptions& options) {
    output = {};
    error = {};

    if (file.size() < kMachHeaderSize) {
        return fail(output, error, ImageErrorCode::truncated_file,
                    "file is shorter than a 32-bit Mach-O header");
    }
    if (read_u32(file, 0) != kMhMagic) {
        return fail(output, error, ImageErrorCode::unsupported_magic,
                    "expected a little-endian 32-bit Mach-O image");
    }

    LoadedImage candidate{};
    candidate.cpu_type = read_u32(file, 4);
    candidate.cpu_subtype = read_u32(file, 8);
    candidate.file_type = read_u32(file, 12);
    const std::uint32_t command_count = read_u32(file, 16);
    const std::uint32_t command_bytes = read_u32(file, 20);
    candidate.flags = read_u32(file, 24);

    if (candidate.cpu_type != kCpuTypeArm ||
        !supported_arm_subtype(candidate.cpu_subtype, options.allow_armv6)) {
        return fail(output, error, ImageErrorCode::unsupported_architecture,
                    "image is not a supported ARMv6/ARMv7 Mach-O");
    }
    const bool is_dylinker = candidate.file_type == kMhDylinker;
    const bool is_dylib = candidate.file_type == kMhDylib;
    if (candidate.file_type != kMhExecute &&
        !(is_dylinker && options.allow_dylinker_inspection) &&
        !(is_dylib && options.allow_dylib_inspection)) {
        return fail(output, error, ImageErrorCode::unsupported_file_type,
                    "only MH_EXECUTE is executable; MH_DYLINKER and MH_DYLIB require inspection mode");
    }
    if (command_count > command_bytes / 8u ||
        !range_ok(kMachHeaderSize, command_bytes, file.size())) {
        return fail(output, error, ImageErrorCode::invalid_header,
                    "load-command area is outside the file or has an invalid command count");
    }

    const std::size_t commands_end = kMachHeaderSize + command_bytes;
    std::size_t position = kMachHeaderSize;
    std::size_t mapped_bytes = 0;
    std::size_t thread_command_count = 0;
    std::size_t unix_thread_command_count = 0;
    bool has_lc_main = false;
    std::uint64_t main_entryoff = 0;
    std::string thread_state_summary;
    std::ostringstream load_command_summary;

    for (std::uint32_t index = 0; index < command_count; ++index) {
        if (!range_ok(position, 8u, commands_end)) {
            return fail(output, error, ImageErrorCode::invalid_load_command,
                        "truncated load-command header");
        }

        const std::uint32_t command = read_u32(file, position);
        const std::uint32_t command_size = read_u32(file, position + 4u);
        load_command_summary << "\\n  #" << index << " " << load_command_name(command)
                             << " (0x" << std::hex << command << std::dec
                             << "), size=" << command_size;
        if (command_size < 8u || !range_ok(position, command_size, commands_end)) {
            return fail(output, error, ImageErrorCode::invalid_load_command,
                        "load-command size exceeds the command area");
        }

        if (command == kLcMain) {
            if (command_size < 24u || has_lc_main) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "LC_MAIN is too short or duplicated");
            }
            main_entryoff = read_u64(file, position + 8u);
            candidate.main_stack_size = read_u64(file, position + 16u);
            candidate.has_lc_main = true;
            candidate.main_entryoff = main_entryoff;
            has_lc_main = true;
        } else if (command == kLcSegment) {
            if (command_size < kSegmentCommandSize) {
                return fail(output, error, ImageErrorCode::invalid_segment,
                            "LC_SEGMENT is shorter than its fixed header");
            }

            const std::uint32_t vm_address = read_u32(file, position + 24u);
            const std::uint32_t vm_size = read_u32(file, position + 28u);
            const std::uint32_t file_offset = read_u32(file, position + 32u);
            const std::uint32_t file_size = read_u32(file, position + 36u);
            const std::uint32_t max_protection = read_u32(file, position + 40u);
            const std::uint32_t initial_protection = read_u32(file, position + 44u);
            const std::uint32_t section_count = read_u32(file, position + 48u);

            const std::uint64_t required_size =
                kSegmentCommandSize + static_cast<std::uint64_t>(section_count) * kSectionSize;
            const std::uint64_t vm_end =
                static_cast<std::uint64_t>(vm_address) + vm_size;

            if (required_size > command_size || file_size > vm_size ||
                vm_end > (std::uint64_t{1} << 32u) ||
                !range_ok(file_offset, file_size, file.size()) ||
                (max_protection & ~0x7u) != 0 ||
                (initial_protection & ~max_protection) != 0) {
                return fail(output, error, ImageErrorCode::invalid_segment,
                            "segment has invalid sizes, offsets, address range, or protections");
            }

            LoadedSegment segment{};
            segment.name = read_fixed_name(file, position + 8u, 16u);
            segment.vm_address = vm_address;
            segment.vm_size = vm_size;
            segment.file_offset = file_offset;
            segment.file_size = file_size;
            segment.max_protection = max_protection;
            segment.initial_protection = initial_protection;
            segment.mapped = vm_size != 0 && (initial_protection != 0 || file_size != 0);

            if (segment.mapped) {
                if (vm_size > options.max_mapped_bytes ||
                    mapped_bytes > options.max_mapped_bytes - vm_size) {
                    return fail(output, error, ImageErrorCode::memory_limit_exceeded,
                                "mapped image exceeds the configured memory limit");
                }
                mapped_bytes += vm_size;
                segment.bytes.assign(vm_size, 0u);
                if (file_size != 0) {
                    std::copy_n(file.begin() + file_offset, file_size, segment.bytes.begin());
                }
            }
            candidate.segments.push_back(std::move(segment));
        } else if (command == kLcThread || command == kLcUnixThread) {
            ++thread_command_count;
            if (command == kLcUnixThread) {
                ++unix_thread_command_count;
            }
            std::size_t state_position = position + 8u;
            const std::size_t command_end = position + command_size;
            while (state_position < command_end) {
                if (!range_ok(state_position, 8u, command_end)) {
                    return fail(output, error, ImageErrorCode::invalid_load_command,
                                "truncated thread-state descriptor");
                }
                const std::uint32_t flavor = read_u32(file, state_position);
                const std::uint32_t word_count = read_u32(file, state_position + 4u);
                if (!thread_state_summary.empty()) {
                    thread_state_summary += ", ";
                }
                thread_state_summary += (command == kLcUnixThread ? "LC_UNIXTHREAD" : "LC_THREAD");
                thread_state_summary += "(flavor=" + std::to_string(flavor) +
                    ", words=" + std::to_string(word_count) + ")";
                const std::uint64_t state_bytes = static_cast<std::uint64_t>(word_count) * 4u;
                state_position += 8u;
                if (state_bytes > command_end - state_position) {
                    return fail(output, error, ImageErrorCode::invalid_load_command,
                                "thread-state data extends beyond its load command");
                }

                ThreadStateInfo state_info{};
                state_info.command = command;
                state_info.flavor = flavor;
                state_info.word_count = word_count;
                if (flavor == kArmThreadState) {
                    if (word_count < kArmThreadStateWords || candidate.has_initial_context) {
                        return fail(output, error, ImageErrorCode::invalid_load_command,
                                    "ARM thread state is too short or duplicated");
                    }
                    for (unsigned reg = 0; reg < 16u; ++reg) {
                        candidate.initial_context.reg(reg) =
                            read_u32(file, state_position + static_cast<std::size_t>(reg) * 4u);
                    }
                    candidate.initial_context.cpsr =
                        read_u32(file, state_position + 16u * 4u);
                    candidate.entry_address = candidate.initial_context.reg(15);
                    candidate.has_initial_context = true;
                    candidate.has_entry_point = true;
                    state_info.is_arm_thread_state = true;
                }
                candidate.thread_states.push_back(state_info);
                state_position += static_cast<std::size_t>(state_bytes);
            }
        } else if (command == kLcRpath) {
            if (command_size < 12u) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "LC_RPATH is shorter than its fixed header");
            }
            const std::uint32_t path_offset = read_u32(file, position + 8u);
            if (path_offset < 12u || path_offset >= command_size) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "LC_RPATH string offset is outside its command");
            }
            const std::size_t path_start = position + path_offset;
            const std::size_t path_limit = position + command_size;
            std::size_t path_end = path_start;
            while (path_end < path_limit && file[path_end] != 0u) {
                ++path_end;
            }
            if (path_end == path_start || path_end == path_limit) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "LC_RPATH path is empty or not NUL-terminated");
            }
            candidate.rpaths.emplace_back(
                reinterpret_cast<const char*>(file.data() + path_start),
                path_end - path_start);
        } else if (command == kLcIdDylib ||
                   command == kLcLoadDylib || command == kLcLoadWeakDylib) {
            if (command_size < kDylibCommandSize) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "dylib command is shorter than its fixed header");
            }
            const std::uint32_t name_offset = read_u32(file, position + 8u);
            if (name_offset < kDylibCommandSize || name_offset >= command_size) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "dylib name offset is outside its command");
            }
            const std::size_t name_start = position + name_offset;
            const std::size_t name_limit = position + command_size;
            std::size_t name_end = name_start;
            while (name_end < name_limit && file[name_end] != 0) {
                ++name_end;
            }
            if (name_end == name_start || name_end == name_limit) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "dylib path is empty or not NUL-terminated");
            }
            const std::string install_name(
                reinterpret_cast<const char*>(file.data() + name_start), name_end - name_start);
            if (command == kLcIdDylib) {
                if (!candidate.install_name.empty()) {
                    return fail(output, error, ImageErrorCode::invalid_load_command,
                                "duplicate LC_ID_DYLIB command");
                }
                candidate.install_name = install_name;
            } else {
                candidate.dependencies.push_back(install_name);
                candidate.dylib_dependencies.push_back(DylibDependency{
                    install_name,
                    read_u32(file, position + 12u),
                    read_u32(file, position + 16u),
                    read_u32(file, position + 20u),
                    command == kLcLoadWeakDylib
                });
            }
        } else if (command == kLcDyldInfo || command == kLcDyldInfoOnly) {
            if (command_size < kDyldInfoCommandSize) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "LC_DYLD_INFO is shorter than its fixed header");
            }
            // Five offset/size pairs: rebase, bind, weak bind, lazy bind, export trie.
            DyldDataRange* ranges[] = {
                &candidate.dyld_info.rebase,
                &candidate.dyld_info.bind,
                &candidate.dyld_info.weak_bind,
                &candidate.dyld_info.lazy_bind,
                &candidate.dyld_info.export_trie
            };
            for (std::size_t field = 0; field < 5u; ++field) {
                const std::uint32_t offset = read_u32(file, position + 8u + field * 8u);
                const std::uint32_t size = read_u32(file, position + 12u + field * 8u);
                if (size != 0 && !range_ok(offset, size, file.size())) {
                    return fail(output, error, ImageErrorCode::invalid_load_command,
                                "dyld metadata range extends beyond the file");
                }
                ranges[field]->file_offset = offset;
                ranges[field]->size = size;
            }
            if (candidate.has_dyld_info) {
                return fail(output, error, ImageErrorCode::invalid_load_command,
                            "duplicate LC_DYLD_INFO command");
            }
            candidate.has_dyld_info = true;
        }

        position += command_size;
    }

    if (position != commands_end) {
        return fail(output, error, ImageErrorCode::invalid_load_command,
                    "load commands do not consume sizeofcmds exactly");
    }
    if (!decode_rebase_stream(file, candidate.dyld_info.rebase,
                              candidate.segments, candidate.rebase_actions) ||
        !decode_bind_stream(file, candidate.dyld_info.bind, candidate.segments,
                            candidate.bind_actions, false) ||
        !decode_bind_stream(file, candidate.dyld_info.weak_bind, candidate.segments,
                            candidate.weak_bind_actions, false) ||
        !decode_bind_stream(file, candidate.dyld_info.lazy_bind, candidate.segments,
                            candidate.lazy_bind_actions, true)) {
        return fail(output, error, ImageErrorCode::invalid_load_command,
                    "dyld rebase or bind opcode stream is malformed or references an invalid segment range");
    }
    candidate.thread_command_count = thread_command_count;
    candidate.unix_thread_command_count = unix_thread_command_count;
    if (!candidate.has_initial_context && has_lc_main) {
        bool translated = false;
        for (const auto& segment : candidate.segments) {
            const std::uint64_t file_end =
                static_cast<std::uint64_t>(segment.file_offset) + segment.file_size;
            if (main_entryoff >= segment.file_offset && main_entryoff < file_end) {
                const std::uint64_t address =
                    static_cast<std::uint64_t>(segment.vm_address) +
                    (main_entryoff - segment.file_offset);
                if (address <= std::numeric_limits<std::uint32_t>::max()) {
                    candidate.entry_address = static_cast<std::uint32_t>(address);
                    candidate.has_entry_point = true;
                    translated = true;
                }
                break;
            }
        }
        if (!translated) {
            return fail(output, error, ImageErrorCode::invalid_entry_point,
                        "LC_MAIN entryoff does not map to a file-backed segment");
        }
    }

    if (!candidate.has_entry_point && !is_dylinker && !is_dylib) {
        std::string message = "no ARM_THREAD_STATE or LC_MAIN entry point was found";
        message += "; LC_THREAD commands=" + std::to_string(thread_command_count);
        message += ", LC_UNIXTHREAD commands=" + std::to_string(unix_thread_command_count);
        message += "; states: ";
        message += thread_state_summary.empty() ? "none" : thread_state_summary;
        message += "; load commands:";
        message += load_command_summary.str();
        return fail(output, error, ImageErrorCode::missing_thread_state, message.c_str());
    }

    // Keep segments in LC_SEGMENT command order: dyld rebase opcodes address
    // them by that index. Sort a separate pointer list only for overlap checks.
    std::vector<const LoadedSegment*> segments_by_address;
    segments_by_address.reserve(candidate.segments.size());
    for (const auto& segment : candidate.segments) {
        segments_by_address.push_back(&segment);
    }
    std::sort(segments_by_address.begin(), segments_by_address.end(),
              [](const LoadedSegment* left, const LoadedSegment* right) {
                  return left->vm_address < right->vm_address;
              });

    const LoadedSegment* previous = nullptr;
    for (const auto* segment : segments_by_address) {
        if (!segment->mapped || segment->vm_size == 0) {
            continue;
        }
        if (previous != nullptr) {
            const std::uint64_t previous_end =
                static_cast<std::uint64_t>(previous->vm_address) + previous->vm_size;
            if (segment->vm_address < previous_end) {
                return fail(output, error, ImageErrorCode::overlapping_segments,
                            "mapped Mach-O segments overlap in virtual memory");
            }
        }
        previous = segment;
    }

    bool executable_segment_found = false;
    bool entry_is_executable = false;
    bool dylinker_entry_in_text = false;
    const std::uint32_t entry_lookup = candidate.has_initial_context &&
        candidate.initial_context.thumb_state()
        ? (candidate.entry_address & ~1u) : candidate.entry_address;
    for (const auto& segment : candidate.segments) {
        if (!segment.mapped ||
            (segment.initial_protection & kVmProtExecute) == 0) {
            continue;
        }
        executable_segment_found = true;
        if (candidate.has_entry_point &&
            segment_contains(segment, entry_lookup, 1u)) {
            entry_is_executable = true;
            if (segment.name == "__TEXT") {
                dylinker_entry_in_text = true;
            }
        }
    }
    if (is_dylinker && candidate.has_entry_point && !dylinker_entry_in_text) {
        return fail(output, error, ImageErrorCode::invalid_entry_point,
                    "MH_DYLINKER ARM PC does not point inside executable __TEXT");
    }
    if (!executable_segment_found) {
        return fail(output, error, ImageErrorCode::invalid_entry_point,
                    "image has no executable mapped segment");
    }
    if (candidate.has_entry_point && !entry_is_executable) {
        return fail(output, error, ImageErrorCode::invalid_entry_point,
                    "initial ARM PC does not point into an executable mapped segment");
    }

    candidate.requires_dyld = candidate.has_dyld_info || !candidate.dependencies.empty();
    output = std::move(candidate);
    error = {};
    return true;
}

bool read_memory(const LoadedImage& image,
                 std::uint32_t address,
                 void* destination,
                 std::size_t size) noexcept {
    if ((destination == nullptr && size != 0) ||
        static_cast<std::uint64_t>(address) + size > (std::uint64_t{1} << 32u)) {
        return false;
    }
    for (const auto& segment : image.segments) {
        if ((segment.initial_protection & kVmProtRead) == 0 ||
            !segment_contains(segment, address, size)) {
            continue;
        }
        const std::size_t offset = static_cast<std::size_t>(address - segment.vm_address);
        if (size != 0) {
            std::memcpy(destination, segment.bytes.data() + offset, size);
        }
        return true;
    }
    return size == 0;
}

bool write_memory(LoadedImage& image,
                  std::uint32_t address,
                  const void* source,
                  std::size_t size) noexcept {
    if ((source == nullptr && size != 0) ||
        static_cast<std::uint64_t>(address) + size > (std::uint64_t{1} << 32u)) {
        return false;
    }
    for (auto& segment : image.segments) {
        if ((segment.initial_protection & kVmProtWrite) == 0 ||
            !segment_contains(segment, address, size)) {
            continue;
        }
        const std::size_t offset = static_cast<std::size_t>(address - segment.vm_address);
        if (size != 0) {
            std::memcpy(segment.bytes.data() + offset, source, size);
        }
        return true;
    }
    return size == 0;
}

bool is_executable(const LoadedImage& image, std::uint32_t address) noexcept {
    for (const auto& segment : image.segments) {
        if ((segment.initial_protection & kVmProtExecute) != 0 &&
            segment_contains(segment, address, 1u)) {
            return true;
        }
    }
    return false;
}

} // namespace ikernel6
