#include "hfsplus/rootfs.hpp"

#include <cassert>
#include <cstdint>
#include <string>
#include <utility>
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
void put_key(std::vector<std::uint8_t>& b, std::size_t o,
             std::uint32_t parent, char name) {
    put16(b, o, 8);
    put32(b, o + 2, parent);
    put16(b, o + 6, 1);
    put16(b, o + 8, static_cast<std::uint16_t>(name));
}
}

int main() {
    std::vector<std::uint8_t> image(4096, 0);
    image[512 + 8] = 1;
    put16(image, 512 + 14 + 18, 512);
    put32(image, 512 + 14 + 10, 1);
    put32(image, 512 + 14 + 22, 2);

    const std::size_t leaf = 1024;
    image[leaf + 8] = 0xFF;
    put16(image, leaf + 10, 2);

    put_key(image, leaf + 14, 2, 'A');
    put16(image, leaf + 24, 1);
    put32(image, leaf + 24 + 8, 10);
    put16(image, leaf + 24 + 42, 0040755);

    put_key(image, leaf + 112, 10, 'B');
    put16(image, leaf + 122, 2);
    put32(image, leaf + 122 + 8, 11);
    put32(image, leaf + 122 + 16, 1234);
    put16(image, leaf + 122 + 42, 0100644);
    put64(image, leaf + 122 + 88, 3);
    put32(image, leaf + 122 + 88 + 12, 1);
    put32(image, leaf + 122 + 88 + 16, 3);
    put32(image, leaf + 122 + 88 + 20, 1);

    put16(image, leaf + 510, 14);
    put16(image, leaf + 508, 112);
    put16(image, leaf + 506, 290);

    image[1536] = 'i';
    image[1537] = 'O';
    image[1538] = 'S';

    hfsplus::VolumeInfo volume;
    volume.block_size = 512;
    volume.total_blocks = 8;
    volume.catalog_file.logical_size = 1024;
    volume.catalog_file.total_blocks = 2;
    volume.catalog_file.extents.push_back({1, 2});

    std::string error;
    auto fs = hfsplus::HfsPlusRootFS::open(std::move(image), 0, volume, &error);
    assert(fs && error.empty());

    hfsplus::RootFsEntry entry;
    assert(fs->lookup("/A/B", entry, &error));
    assert(entry.type == hfsplus::RootFsNodeType::regular);
    assert(entry.size == 3);
    assert(entry.mode == 0100644);
    assert(entry.mtime == 1234);

    const auto content = fs->read("/A/B", 1, 2);
    assert(content.ok && content.bytes.size() == 2);
    assert(content.bytes[0] == 'O' && content.bytes[1] == 'S');

    std::vector<hfsplus::RootFsEntry> children;
    assert(fs->listdir("/A", children, &error));
    assert(children.size() == 1 && children[0].path == "/A/B");

    assert(!fs->lookup("/../A/B", entry, &error));
    assert(!fs->lookup("A/B", entry, &error));
    assert(!fs->listdir("/A/B", children, &error));
    return 0;
}
