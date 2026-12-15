#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace hfsplus {

enum class RootFsNodeType {
    regular,
    directory,
    symlink,
    other
};

struct RootFsEntry {
    std::string path;
    RootFsNodeType type{RootFsNodeType::other};
    std::uint64_t size{};
    std::uint32_t mode{};
    std::uint32_t uid{};
    std::uint32_t gid{};
    std::uint32_t mtime{};
    std::string symlink_target;
};

struct RootFsResult {
    bool ok{};
    std::string error;
};

struct RootFsReadResult : RootFsResult {
    std::vector<std::uint8_t> bytes;
};

// Common read-only guest filesystem contract. Paths are absolute guest paths,
// always rooted at "/". Implementations must reject traversal above that root.
class RootFS {
public:
    virtual ~RootFS() = default;

    virtual bool lookup(const std::string& path, RootFsEntry& entry,
                        std::string* error = nullptr) const = 0;

    // Reads at most size bytes beginning at offset. A successful read may
    // return fewer bytes at EOF; it must never allocate the whole file.
    virtual RootFsReadResult read(const std::string& path,
                                 std::uint64_t offset,
                                 std::size_t size) const = 0;

    virtual bool listdir(const std::string& path,
                         std::vector<RootFsEntry>& entries,
                         std::string* error = nullptr) const = 0;
};

} // namespace hfsplus
