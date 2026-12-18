#include "hfsplus/volume.hpp"

#include <limits>

namespace hfsplus {
namespace {

bool range_ok(std::size_t size, std::uint64_t offset, std::uint64_t length) {
    return offset <= size && length <= static_cast<std::uint64_t>(size) - offset;
}

std::uint16_t be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

std::uint32_t be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

std::uint64_t be64(const std::uint8_t* p) {
    return (static_cast<std::uint64_t>(be32(p)) << 32) | be32(p + 4);
}

ForkData parse_fork(const std::uint8_t* p) {
    ForkData fork;
    fork.logical_size = be64(p);
    fork.clump_size = be32(p + 8);
    fork.total_blocks = be32(p + 12);
    for (unsigned i = 0; i < 8; ++i) {
        const auto start = be32(p + 16 + i * 8);
        const auto count = be32(p + 20 + i * 8);
        if (start == 0 && count == 0) continue;
        fork.extents.push_back({start, count});
    }
    return fork;
}

bool fork_fits(const ForkData& fork, std::uint32_t block_size,
               std::uint32_t total_blocks) {
    std::uint64_t sum = 0;
    for (const auto& extent : fork.extents) {
        const std::uint64_t end =
            static_cast<std::uint64_t>(extent.start_block) + extent.block_count;
        if (extent.start_block == 0 || extent.block_count == 0 || end > total_blocks)
            return false;
        sum += extent.block_count;
    }
    if (sum > fork.total_blocks) return false;
    if (fork.logical_size > static_cast<std::uint64_t>(fork.total_blocks) * block_size)
        return false;
    return true;
}

} // namespace

ParseResult parse_volume_header(const std::vector<std::uint8_t>& image,
                                std::uint64_t header_offset) {
    ParseResult result;
    constexpr std::uint64_t header_size = 512;
    if (!range_ok(image.size(), header_offset, header_size)) {
        result.error = "HFS+ volume header is outside the image";
        return result;
    }

    const auto* p = image.data() + static_cast<std::size_t>(header_offset);
    auto& v = result.volume;
    v.signature = be16(p);
    v.version = be16(p + 2);

    // H+ = HFS+, HX = HFSX. Both use the HFS Plus volume-header layout.
    if (v.signature != 0x482B && v.signature != 0x4858) {
        result.error = "HFS+ signature not found (expected H+ or HX)";
        return result;
    }
    if ((v.signature == 0x482B && v.version != 4) ||
        (v.signature == 0x4858 && v.version != 5)) {
        result.error = "unsupported HFS+ volume version";
        return result;
    }

    v.attributes = be32(p + 4);
    v.file_count = be32(p + 32);
    v.folder_count = be32(p + 36);
    v.block_size = be32(p + 40);
    v.total_blocks = be32(p + 44);
    v.free_blocks = be32(p + 48);

    if (v.block_size < 512 || (v.block_size & (v.block_size - 1)) != 0) {
        result.error = "invalid HFS+ allocation block size";
        return result;
    }
    if (v.total_blocks == 0 ||
        static_cast<std::uint64_t>(v.total_blocks) * v.block_size >
            std::numeric_limits<std::uint64_t>::max() / 2) {
        result.error = "invalid HFS+ volume size";
        return result;
    }
    if (v.free_blocks > v.total_blocks) {
        result.error = "free block count exceeds total block count";
        return result;
    }

    v.allocation_file = parse_fork(p + 112);
    v.extents_file = parse_fork(p + 192);
    v.catalog_file = parse_fork(p + 272);
    v.attributes_file = parse_fork(p + 352);

    if (!fork_fits(v.allocation_file, v.block_size, v.total_blocks) ||
        !fork_fits(v.extents_file, v.block_size, v.total_blocks) ||
        !fork_fits(v.catalog_file, v.block_size, v.total_blocks) ||
        !fork_fits(v.attributes_file, v.block_size, v.total_blocks)) {
        result.error = "HFS+ special-file fork contains invalid extents or sizes";
        return result;
    }

    result.ok = true;
    return result;
}

} // namespace hfsplus
