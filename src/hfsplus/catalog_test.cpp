#include "hfsplus/catalog.hpp"

#include <cassert>
#include <cstdint>
#include <vector>

namespace {
void put16(std::vector<std::uint8_t>& b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::uint8_t>(v >> 8);
    b[o + 1] = static_cast<std::uint8_t>(v);
}
void put32(std::vector<std::uint8_t>& b, std::size_t o, std::uint32_t v) {
    b[o] = static_cast<std::uint8_t>(v >> 24);
    b[o + 1] = static_cast<std::uint8_t>(v >> 16);
    b[o + 2] = static_cast<std::uint8_t>(v >> 8);
    b[o + 3] = static_cast<std::uint8_t>(v);
}
}

int main() {
    // Two 512-byte nodes: header node followed by one leaf containing
    // a single catalog folder record named "A".
    std::vector<std::uint8_t> image(1536, 0);
    const std::size_t header = 512;
    image[header + 8] = 1; // header node kind
    put16(image, header + 14 + 18, 512); // node size
    put32(image, header + 14 + 10, 1);   // first leaf
    put32(image, header + 14 + 22, 2);   // total nodes

    const std::size_t leaf = 1024;
    image[leaf + 8] = 0xFF; // leaf node
    put16(image, leaf + 10, 1); // one record
    // Catalog key: keyLength=8, parentID=2, Unicode name length=1, 'A'.
    put16(image, leaf + 14, 8);
    put32(image, leaf + 16, 2);
    put16(image, leaf + 20, 1);
    put16(image, leaf + 22, 'A');
    put16(image, leaf + 24, 1); // kHFSFolderRecord
    put16(image, leaf + 510, 14); // offset[0]
    put16(image, leaf + 508, 26); // offset[1]

    hfsplus::VolumeInfo volume;
    volume.block_size = 512;
    volume.catalog_file.logical_size = 1024;
    volume.catalog_file.total_blocks = 2;
    volume.catalog_file.extents.push_back({1, 2});

    const auto parsed = hfsplus::parse_catalog(image, 0, volume);
    assert(parsed.ok);
    assert(parsed.node_size == 512);
    assert(parsed.records.size() == 1);
    assert(parsed.records[0].parent_id == 2);
    assert(parsed.records[0].name == "A");
    assert(parsed.records[0].record_type == 1);
    assert(parsed.records[0].data.size() == 2);

    auto broken = image;
    broken[leaf + 8] = 0;
    const auto rejected = hfsplus::parse_catalog(broken, 0, volume);
    assert(!rejected.ok);
}
