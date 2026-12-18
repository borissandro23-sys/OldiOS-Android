#include "macho/parser.hpp"

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <string>
#include <vector>

namespace macho {
namespace {

constexpr std::uint32_t MH_MAGIC = 0xFEEDFACEu;
constexpr std::uint32_t MH_CIGAM = 0xCEFAEDFEu;
constexpr std::uint32_t FAT_MAGIC = 0xCAFEBABEu;
constexpr std::uint32_t FAT_CIGAM = 0xBEBAFECAu;
constexpr std::uint32_t CPU_TYPE_ARM = 12u;

constexpr std::uint32_t MH_EXECUTE = 2u;
constexpr std::uint32_t MH_DYLIB = 6u;
constexpr std::uint32_t MH_DYLINKER = 7u;
constexpr std::uint32_t MH_BUNDLE = 8u;

constexpr std::uint32_t LC_SEGMENT = 0x1u;
constexpr std::uint32_t LC_UNIXTHREAD = 0x5u;
constexpr std::uint32_t LC_LOAD_DYLIB = 0xCu;
constexpr std::uint32_t LC_ID_DYLIB = 0xDu;
constexpr std::uint32_t LC_LOAD_DYLINKER = 0xEu;
constexpr std::uint32_t LC_LAZY_LOAD_DYLIB = 0x20u;
constexpr std::uint32_t LC_ENCRYPTION_INFO = 0x21u;
constexpr std::uint32_t LC_LOAD_WEAK_DYLIB = 0x80000018u;
constexpr std::uint32_t LC_REEXPORT_DYLIB = 0x8000001Fu;
constexpr std::uint32_t LC_LOAD_UPWARD_DYLIB = 0x80000023u;
constexpr std::uint32_t LC_MAIN = 0x80000028u;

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

bool command_string(const std::vector<std::uint8_t>& b, std::size_t command,
                    std::uint32_t command_size, std::uint32_t string_offset,
                    std::uint32_t minimum_offset, bool big_endian,
                    std::string& value) {
    (void)big_endian;
    if (string_offset < minimum_offset || string_offset >= command_size ||
        !range_ok(command + string_offset, command_size - string_offset, b.size())) {
        return false;
    }
    const std::size_t start = command + string_offset;
    const std::size_t limit = command + command_size;
    std::size_t end = start;
    while (end < limit && b[end] != 0) ++end;
    if (end == limit) return false;
    value.assign(reinterpret_cast<const char*>(b.data() + start), end - start);
    return true;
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

std::string filetype_name(std::uint32_t type) {
    switch (type) {
        case MH_EXECUTE: return "MH_EXECUTE";
        case MH_DYLIB: return "MH_DYLIB";
        case MH_DYLINKER: return "MH_DYLINKER";
        case MH_BUNDLE: return "MH_BUNDLE";
        default: return "other";
    }
}

struct Slice {
    std::size_t offset = 0;
    std::size_t size = 0;
    bool fat = false;
};

bool choose_slice(const std::vector<std::uint8_t>& data, Slice& selected,
                 std::ostream& err) {
    if (data.size() < 4) {
        err << "error: file is too short to contain a Mach-O magic\n";
        return false;
    }

    const std::uint32_t magic_le = read32(data, 0, false);
    if (magic_le == MH_MAGIC || magic_le == MH_CIGAM) {
        selected = {0, data.size(), false};
        return true;
    }

    bool fat_big_endian = false;
    if (magic_le == FAT_CIGAM) {
        fat_big_endian = true;
    } else if (magic_le == FAT_MAGIC) {
        fat_big_endian = false;
    } else {
        err << "error: unsupported magic; expected Mach-O or universal FAT file\n";
        return false;
    }

    if (data.size() < 8) {
        err << "error: truncated FAT header\n";
        return false;
    }

    const std::uint32_t count = read32(data, 4, fat_big_endian);
    if (count == 0 || count > (data.size() - 8) / 20) {
        err << "error: invalid FAT architecture table\n";
        return false;
    }

    const std::size_t table_end = 8u + static_cast<std::size_t>(count) * 20u;
    int best_score = 0;
    Slice best{};

    struct Range { std::size_t begin; std::size_t end; };
    std::vector<Range> ranges;
    ranges.reserve(count);

    for (std::uint32_t i = 0; i < count; ++i) {
        const std::size_t entry = 8u + static_cast<std::size_t>(i) * 20u;
        const std::uint32_t cpu = read32(data, entry, fat_big_endian);
        const std::uint32_t subtype = read32(data, entry + 4, fat_big_endian) & 0x00FFFFFFu;
        const std::uint32_t offset = read32(data, entry + 8, fat_big_endian);
        const std::uint32_t size = read32(data, entry + 12, fat_big_endian);
        const std::uint32_t align = read32(data, entry + 16, fat_big_endian);

        if (align > 31 || !range_ok(offset, size, data.size()) ||
            offset < table_end || size == 0) {
            err << "error: invalid FAT slice range or alignment at architecture " << i << '\n';
            return false;
        }

        const std::size_t end = static_cast<std::size_t>(offset) + size;
        for (const auto& prior : ranges) {
            if (static_cast<std::size_t>(offset) < prior.end && prior.begin < end) {
                err << "error: overlapping FAT architecture slices\n";
                return false;
            }
        }
        ranges.push_back({offset, end});

        int score = 0;
        if (cpu == CPU_TYPE_ARM && subtype == 9) score = 3;       // ARMv7
        else if (cpu == CPU_TYPE_ARM && subtype == 6) score = 2;  // ARMv6
        else if (cpu == CPU_TYPE_ARM && subtype == 11) score = 1; // ARMv7s fallback

        if (score > best_score) {
            best_score = score;
            best = {offset, size, true};
        }
    }

    if (best_score == 0) {
        err << "error: FAT file contains no supported ARM slice (ARMv7/ARMv6)\n";
        return false;
    }

    selected = best;
    return true;
}

bool inspect_slice(const std::vector<std::uint8_t>& data, const Slice& slice,
                   std::ostream& out, std::ostream& err) {
    if (!range_ok(slice.offset, slice.size, data.size()) || slice.size < 28) {
        err << "error: selected Mach-O slice is truncated\n";
        return false;
    }

    const std::uint32_t magic_le = read32(data, slice.offset, false);
    bool big_endian = false;
    if (magic_le == MH_MAGIC) {
        big_endian = false;
    } else if (magic_le == MH_CIGAM) {
        big_endian = true;
    } else {
        err << "error: selected FAT slice is not a 32-bit Mach-O image\n";
        return false;
    }

    const auto at = [&](std::size_t relative) { return slice.offset + relative; };
    const std::uint32_t cpu = read32(data, at(4), big_endian);
    const std::uint32_t subtype_raw = read32(data, at(8), big_endian);
    const std::uint32_t subtype = subtype_raw & 0x00FFFFFFu;
    const std::uint32_t filetype = read32(data, at(12), big_endian);
    const std::uint32_t ncmds = read32(data, at(16), big_endian);
    const std::uint32_t sizeofcmds = read32(data, at(20), big_endian);
    const std::uint32_t flags = read32(data, at(24), big_endian);

    if (cpu != CPU_TYPE_ARM) {
        err << "error: selected image header is not ARM\n";
        return false;
    }
    if (!range_ok(28, sizeofcmds, slice.size)) {
        err << "error: load-command area extends beyond selected slice\n";
        return false;
    }

    out << "Format: 32-bit Mach-O" << (slice.fat ? " (FAT slice)" : "") << '\n'
        << "Endian: " << (big_endian ? "big" : "little") << '\n'
        << "Architecture: " << arm_subtype(subtype) << " (subtype " << subtype << ")\n"
        << "File type: " << filetype_name(filetype) << " (" << filetype << ")\n"
        << "Load commands: " << ncmds << '\n'
        << "Load-command bytes: " << sizeofcmds << '\n'
        << "Flags: 0x" << std::hex << flags << std::dec << '\n';

    std::size_t pos = 28;
    const std::size_t commands_end = 28u + static_cast<std::size_t>(sizeofcmds);
    std::size_t segment_count = 0;
    std::size_t dependency_count = 0;

    for (std::uint32_t i = 0; i < ncmds; ++i) {
        if (!range_ok(pos, 8, commands_end)) {
            err << "error: truncated load-command header at index " << i << '\n';
            return false;
        }

        const std::uint32_t cmd = read32(data, at(pos), big_endian);
        const std::uint32_t cmdsize = read32(data, at(pos + 4), big_endian);
        if (cmdsize < 8 || (cmdsize & 3u) != 0 ||
            !range_ok(pos, cmdsize, commands_end)) {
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
            const std::uint32_t nsects = read32(data, at(pos + 48), big_endian);
            if (nsects > (cmdsize - 56u) / 68u) {
                err << "\nerror: LC_SEGMENT section table exceeds command size\n";
                return false;
            }

            const std::string name = fixed_string(data, at(pos + 8), 16);
            const auto vmaddr = read32(data, at(pos + 24), big_endian);
            const auto vmsize = read32(data, at(pos + 28), big_endian);
            const auto fileoff = read32(data, at(pos + 32), big_endian);
            const auto filesize = read32(data, at(pos + 36), big_endian);
            const auto maxprot = read32(data, at(pos + 40), big_endian);
            const auto initprot = read32(data, at(pos + 44), big_endian);
            if (!range_ok(fileoff, filesize, slice.size)) {
                err << "\nerror: segment file range exceeds selected slice\n";
                return false;
            }
            out << " LC_SEGMENT " << name
                << " vmaddr=0x" << std::hex << vmaddr
                << " vmsize=0x" << vmsize
                << " fileoff=0x" << fileoff
                << " filesize=0x" << filesize
                << std::dec << " maxprot=" << maxprot
                << " initprot=" << initprot
                << " sections=" << nsects;
            ++segment_count;
        } else if (cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB ||
                   cmd == LC_REEXPORT_DYLIB || cmd == LC_LAZY_LOAD_DYLIB ||
                   cmd == LC_LOAD_UPWARD_DYLIB || cmd == LC_ID_DYLIB) {
            if (cmdsize < 24) {
                err << "\nerror: dylib command is shorter than 24 bytes\n";
                return false;
            }
            const std::uint32_t name_offset = read32(data, at(pos + 8), big_endian);
            std::string name;
            if (!command_string(data, at(pos), cmdsize, name_offset, 24,
                                big_endian, name)) {
                err << "\nerror: invalid or unterminated dylib name\n";
                return false;
            }
            const char* label = (cmd == LC_ID_DYLIB) ? "LC_ID_DYLIB" : "dylib dependency";
            out << ' ' << label << ' ' << name;
            if (cmd != LC_ID_DYLIB) ++dependency_count;
        } else if (cmd == LC_LOAD_DYLINKER) {
            if (cmdsize < 12) {
                err << "\nerror: LC_LOAD_DYLINKER is shorter than 12 bytes\n";
                return false;
            }
            const auto name_offset = read32(data, at(pos + 8), big_endian);
            std::string name;
            if (!command_string(data, at(pos), cmdsize, name_offset, 12,
                                big_endian, name)) {
                err << "\nerror: invalid or unterminated dylinker name\n";
                return false;
            }
            out << " LC_LOAD_DYLINKER " << name;
        } else if (cmd == LC_ENCRYPTION_INFO) {
            if (cmdsize < 20) {
                err << "\nerror: LC_ENCRYPTION_INFO is shorter than 20 bytes\n";
                return false;
            }
            const auto cryptid = read32(data, at(pos + 16), big_endian);
            out << " LC_ENCRYPTION_INFO cryptid=" << cryptid
                << (cryptid == 0 ? " (not encrypted)" : " (encrypted)");
        } else if (cmd == LC_MAIN) {
            if (cmdsize < 24) {
                err << "\nerror: LC_MAIN is shorter than 24 bytes\n";
                return false;
            }
            const std::uint64_t entryoff =
                std::uint64_t(read32(data, at(pos + 8), big_endian)) |
                (std::uint64_t(read32(data, at(pos + 12), big_endian)) << 32);
            out << " LC_MAIN entryoff=0x" << std::hex << entryoff << std::dec;
        } else if (cmd == LC_UNIXTHREAD) {
            out << " LC_UNIXTHREAD";
            if (cmdsize >= 16) {
                const auto flavor = read32(data, at(pos + 8), big_endian);
                const auto count = read32(data, at(pos + 12), big_endian);
                if (flavor == 1 && count >= 17 && cmdsize >= 16u + 17u * 4u) {
                    const auto pc = read32(data, at(pos + 16u + 15u * 4u), big_endian);
                    out << " ARM pc=0x" << std::hex << pc << std::dec;
                }
            }
        }

        out << '\n';
        pos += cmdsize;
    }

    if (pos != commands_end) {
        err << "error: ncmds does not consume sizeofcmds exactly\n";
        return false;
    }

    out << "Segments: " << segment_count << '\n'
        << "Dylib dependencies: " << dependency_count << '\n';
    return true;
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

    Slice slice;
    if (!choose_slice(data, slice, err)) return false;
    return inspect_slice(data, slice, out, err);
}

} // namespace macho
