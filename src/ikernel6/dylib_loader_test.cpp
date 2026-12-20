#include "ikernel6/dylib_loader.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace {

void put32(std::vector<std::uint8_t>& b, std::size_t o, std::uint32_t v) {
    b[o] = static_cast<std::uint8_t>(v);
    b[o + 1] = static_cast<std::uint8_t>(v >> 8u);
    b[o + 2] = static_cast<std::uint8_t>(v >> 16u);
    b[o + 3] = static_cast<std::uint8_t>(v >> 24u);
}

std::vector<std::uint8_t> make_dylib() {
    constexpr std::size_t header = 28u, segment = 56u;
    const char name[] = "/usr/lib/libExample.dylib";
    constexpr std::size_t name_offset = 24u;
    const std::size_t id_size =
        (name_offset + sizeof(name) + 3u) & ~std::size_t{3u};
    std::vector<std::uint8_t> b(header + segment + id_size, 0u);
    put32(b, 0u, 0xfeedfaceu);
    put32(b, 4u, 12u); // ARM
    put32(b, 8u, 9u);  // ARMv7
    put32(b, 12u, 6u); // MH_DYLIB
    put32(b, 16u, 2u);
    put32(b, 20u, static_cast<std::uint32_t>(segment + id_size));

    put32(b, header, 1u); // LC_SEGMENT
    put32(b, header + 4u, segment);
    const char seg_name[] = "__TEXT";
    for (std::size_t i = 0; i < sizeof(seg_name) - 1u; ++i)
        b[header + 8u + i] = static_cast<std::uint8_t>(seg_name[i]);
    put32(b, header + 24u, 0x1000u);
    put32(b, header + 28u, 0x1000u);
    put32(b, header + 32u, 0u);
    put32(b, header + 36u, 0u);
    put32(b, header + 40u, 5u);
    put32(b, header + 44u, 5u);

    const std::size_t id = header + segment;
    put32(b, id, 0xdu); // LC_ID_DYLIB
    put32(b, id + 4u, static_cast<std::uint32_t>(id_size));
    put32(b, id + 8u, name_offset);
    put32(b, id + 12u, 1u);
    put32(b, id + 16u, 0x10000u);
    put32(b, id + 20u, 0x10000u);
    for (std::size_t i = 0; i < sizeof(name); ++i)
        b[id + name_offset + i] = static_cast<std::uint8_t>(name[i]);
    return b;
}

} // namespace

int main() {
    ikernel6::DylibResolveContext context{};
    context.loader_path = "/System/Library/Frameworks/Foo.framework/Foo";
    context.executable_path = "/Applications/Demo.app/Demo";
    context.rpaths = {"@loader_path/Frameworks"};
    ikernel6::VfsPathResolver vfs;
    std::string symlink_error;
    assert(vfs.add_symlink("/usr/lib/libAlias.dylib",
                           "/usr/lib/libExample.dylib", &symlink_error));

    const auto dylib = make_dylib();
    std::string requested;
    ikernel6::DylibFileReader reader =
        [&](const std::string& path, std::vector<std::uint8_t>& bytes,
            std::string& error) {
            requested = path;
            if (path != "/usr/lib/libExample.dylib") {
                error = "fixture path not found";
                return false;
            }
            bytes = dylib;
            return true;
        };

    const auto loaded = ikernel6::load_dylib_from_rootfs(
        "/usr/lib/libAlias.dylib", context, vfs, reader);
    assert(loaded.ok);
    assert(requested == "/usr/lib/libExample.dylib");
    assert(loaded.resolved_path == requested);
    assert(loaded.image.file_type == 6u);
    assert(loaded.image.install_name == "/usr/lib/libExample.dylib");
    assert(!loaded.image.has_entry_point);

    const auto missing = ikernel6::load_dylib_from_rootfs(
        "/usr/lib/libMissing.dylib", context, vfs,
        [](const std::string&, std::vector<std::uint8_t>&, std::string& error) {
            error = "fixture missing";
            return false;
        });
    assert(!missing.ok);
    assert(missing.error.find("fixture missing") != std::string::npos);

    const auto no_reader = ikernel6::load_dylib_from_rootfs(
        "/usr/lib/libExample.dylib", context, vfs, {});
    assert(!no_reader.ok);
    assert(no_reader.error == "RootFS file reader is not configured");
    return 0;
}
