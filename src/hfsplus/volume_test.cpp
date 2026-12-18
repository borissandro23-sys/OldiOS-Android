#include "hfsplus/volume.hpp"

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
void put64(std::vector<std::uint8_t>& b, std::size_t o, std::uint64_t v) {
    put32(b, o, static_cast<std::uint32_t>(v >> 32));
    put32(b, o + 4, static_cast<std::uint32_t>(v));
}
}

int main() {
    std::vector<std::uint8_t> image(2048, 0);
    constexpr std::size_t h = 1024;
    put16(image, h, 0x482B); // H+
    put16(image, h + 2, 4);
    put32(image, h + 32, 123);
    put32(image, h + 36, 45);
    put32(image, h + 40, 4096);
    put32(image, h + 44, 1000);
    put32(image, h + 48, 100);

    // Catalog fork: 4096-byte logical file in allocation block 10.
    put64(image, h + 272, 4096);
    put32(image, h + 272 + 12, 1);
    put32(image, h + 272 + 16, 10);
    put32(image, h + 272 + 20, 1);

    auto parsed = hfsplus::parse_volume_header(image, h);
    assert(parsed.ok);
    assert(parsed.volume.block_size == 4096);
    assert(parsed.volume.file_count == 123);
    assert(parsed.volume.catalog_file.logical_size == 4096);
    assert(parsed.volume.catalog_file.extents.size() == 1);
    assert(parsed.volume.catalog_file.extents[0].start_block == 10);

    auto bad_offset = hfsplus::parse_volume_header(image, 1800);
    assert(!bad_offset.ok);

    image[h] = 0;
    auto bad_signature = hfsplus::parse_volume_header(image, h);
    assert(!bad_signature.ok);
    return 0;
}
