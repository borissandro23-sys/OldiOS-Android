#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace hfsplus {

struct Extent {
    std::uint32_t start_block{};
    std::uint32_t block_count{};
};

struct ForkData {
    std::uint64_t logical_size{};
    std::uint32_t clump_size{};
    std::uint32_t total_blocks{};
    std::vector<Extent> extents;
};

struct VolumeInfo {
    std::uint16_t signature{};
    std::uint16_t version{};
    std::uint32_t attributes{};
    std::uint32_t block_size{};
    std::uint32_t total_blocks{};
    std::uint32_t free_blocks{};
    std::uint32_t file_count{};
    std::uint32_t folder_count{};
    ForkData allocation_file;
    ForkData extents_file;
    ForkData catalog_file;
    ForkData attributes_file;
};

struct ParseResult {
    bool ok{};
    std::string error;
    VolumeInfo volume;
};

// Parses a 512-byte HFS+ volume header at the supplied byte offset.
// The caller must identify the partition start; for a plain HFS+ volume,
// the header normally begins 1024 bytes from that start.
ParseResult parse_volume_header(const std::vector<std::uint8_t>& image,
                                std::uint64_t header_offset);

} // namespace hfsplus
