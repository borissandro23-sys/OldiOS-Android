#pragma once

#include "hfsplus/volume.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace hfsplus {

struct CatalogRecord {
    std::uint32_t parent_id{};
    std::string name;
    std::uint16_t record_type{};
    std::vector<std::uint8_t> data;
};

struct CatalogParseResult {
    bool ok{};
    std::string error;
    std::uint16_t node_size{};
    std::vector<CatalogRecord> records;
};

// Reads the catalog fork using the volume's initial extent list and parses
// the B-tree leaf chain. volume_start is the byte offset of the HFS+ volume.
CatalogParseResult parse_catalog(const std::vector<std::uint8_t>& image,
                                 std::uint64_t volume_start,
                                 const VolumeInfo& volume);

} // namespace hfsplus
