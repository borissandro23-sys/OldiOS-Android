#include "macho/parser.hpp"

#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <vector>

namespace macho {
namespace {

constexpr std::uint32_t MH_MAGIC = 0xFEEDFACE;
constexpr std::uint32_t MH_CIGAM = 0xCEFAEDFE;
constexpr std::uint32_t CPU_TYPE_ARM = 12;
constexpr std::uint32_t LC_SEGMENT = 0x1;
constexpr std::uint32_t LC_LOAD_DYLIB = 0xC;
constexpr std::uint32_t LC_ENCRYPTION_INFO = 0x21;

bool range_ok(std::size_t offset, std::size_t length, std::size_t total) {
    return offset <= total && length <= total - offset;
}

std::uint32_t read32(const std::vector<std::uint8_t>& b,
                     std::size_t p, bool big_endian) {
    if (big_endian) {
        return (std::uint32_t(b[p]) << 24) |
               (std::uint32_t(b[p + 1]) << 16) |
               (std::uint32_t(b[p + 2]) << 8) |
               std::uint32_t(b[p + 3]);
    }
    return std::uint32_t(b[p]) |
           (std::uint32_t(b[p + 1]) << 8) |
           (std::uint32_t(b[p + 2]) << 16) |
           (std::uint32_t(b[p + 3]) << 24);
}

std::string fixed_string(const std::vector<std::uint8_t>& b,
                         std::size_t p, std::size_t n) {
    std::size_t end = p;
    while (end < p + n && b[end] != 0) ++end;
    return std::string(reinterpret_cast<const char*>(b.data() + p), end - p);
}

std::string arm_subtype(std::uint32_t subtype) {
    switch (subtype & 0x00FFFFFFu) {
        case 6: return "ARMv6";
        case 9: return "ARMv7";
        case 10: return "ARMv7f";
        case 11: return "ARMv7s";
        case 12: return "ARMv7k";
        default: return "unknown";
    }
}

} // namespace

bool inspect_file(const std::string& path, std::ostream& out, std::ostream& err) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        err << "error: cannot open file: " << path << '\n';
        return false;
    }

    std::vector<std::uint8_t> data(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>());

    if (data.size() < 28) {
        err << "error: file is shorter than a 32-bit Mach-O header\n";
        return false;
    }

    const std::uint32_t raw_magic = read32(data, 0, false);
    bool big_endian = false;
    if (raw_magic == MH_MAGIC) {
        big_endian = false;
    } else if (raw_magic == MH_CIGAM) {
        big_endian = true;
    } else {
        err << "error: unsupported magic; expected 32-bit Mach-O\n";
        return false;
    }

    const std::uint32_t cpu = read32(data, 4, big_endian);
    const std::uint32_t subtype = read32(data, 8, big_endian);
    const std::uint32_t filetype = read32(data, 12, big_endian);
    const std::uint32_t ncmds = read32(data, 16, big_endian);
    const std::uint32_t sizeofcmds = read32(data, 20, big_endian);
    const std::uint32_t flags = read32(data, 24, big_endian);

    if (!range_ok(28, sizeofcmds, data.size())) {
        err << "error: load-command area extends beyond end of file\n";
        return false;
    }

    out << "Format: 32-bit Mach-O\n"
        << "Endian: " << (big_endian ? "big" : "little") << '\n'
        << "CPU type: " << cpu;
    if (cpu == CPU_TYPE_ARM) out << " (ARM)";
    out << '\n' << "CPU subtype: " << subtype;
    if (cpu == CPU_TYPE_ARM) out << " (" << arm_subtype(subtype) << ')';
    out << '\n'
        << "File type: " << filetype << '\n'
        << "Load commands: " << ncmds << '\n'
        << "Load-command bytes: " << sizeofcmds << '\n'
        << "Flags: 0x" << std::hex << flags << std::dec << '\n';

    std::size_t pos = 28;
    const std::size_t commands_end = 28u + sizeofcmds;

    for (std::uint32_t i = 0; i < ncmds; ++i) {
        if (!range_ok(pos, 8, commands_end)) {
            err << "error: truncated load command header at index " << i << '\n';
            return false;
        }

        const std::uint32_t cmd = read32(data, pos, big_endian);
        const std::uint32_t cmdsize = read32(data, pos + 4, big_endian);
        if (cmdsize < 8 || !range_ok(pos, cmdsize, commands_end)) {
            err << "error: invalid load-command size at index " << i << '\n';
            return false;
        }

        out << "Command[" << i << "]: 0x" << std::hex << cmd
            << std::dec << ", size=" << cmdsize;

        if (cmd == LC_SEGMENT) {
            if (cmdsize < 56) {
                err << "\nerror: LC_SEGMENT is shorter than 56 bytes\n";
                return false;
            }
            const std::string name = fixed_string(data, pos + 8, 16);
            const auto vmaddr = read32(data, pos + 24, big_endian);
            const auto vmsize = read32(data, pos + 28, big_endian);
            const auto fileoff = read32(data, pos + 32, big_endian);
            const auto filesize = read32(data, pos + 36, big_endian);
            const auto nsects = read32(data, pos + 48, big_endian);
            out << " LC_SEGMENT " << name
                << " vmaddr=0x" << std::hex << vmaddr
                << " vmsize=0x" << vmsize
                << " fileoff=0x" << fileoff
                << " filesize=0x" << filesize
                << std::dec << " sections=" << nsects;
        } else if (cmd == LC_LOAD_DYLIB) {
            if (cmdsize < 24) {
                err << "\nerror: LC_LOAD_DYLIB is shorter than 24 bytes\n";
                return false;
            }
            const auto name_offset = read32(data, pos + 8, big_endian);
            if (name_offset >= cmdsize) {
                err << "\nerror: dylib name offset is outside command\n";
                return false;
            }
            out << " LC_LOAD_DYLIB "
                << fixed_string(data, pos + name_offset, cmdsize - name_offset);
        } else if (cmd == LC_ENCRYPTION_INFO) {
            if (cmdsize < 20) {
                err << "\nerror: LC_ENCRYPTION_INFO is shorter than 20 bytes\n";
                return false;
            }
            const auto cryptoff = read32(data, pos + 8, big_endian);
            const auto cryptsize = read32(data, pos + 12, big_endian);
            const auto cryptid = read32(data, pos + 16, big_endian);
            if (cryptid != 0 &&
                static_cast<std::uint64_t>(cryptoff) + cryptsize > data.size()) {
                err << "\nerror: encrypted range extends beyond end of file\n";
                return false;
            }
            out << " LC_ENCRYPTION_INFO cryptoff=" << cryptoff
                << " cryptsize=" << cryptsize
                << " cryptid=" << cryptid
                << (cryptid == 0 ? " (not marked encrypted)" : " (encrypted range declared)");
        }

        out << '\n';
        pos += cmdsize;
    }

    if (pos != commands_end) {
        err << "error: ncmds does not consume sizeofcmds exactly\n";
        return false;
    }

    return true;
}

} // namespace macho
