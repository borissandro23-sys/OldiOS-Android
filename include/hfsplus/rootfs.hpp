#pragma once

#include "hfsplus/catalog.hpp"
#include "hfsplus/volume.hpp"

#include <cstdint>
#include <map>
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

// Read-only HFS+ filesystem backed by a decrypted, byte-addressable image.
// The image is moved into the object; reads are bounded and do not materialize
// whole guest files. The initial implementation uses extents recorded directly
// in catalog file records; overflow extents are reported as unsupported.
class HfsPlusRootFS final : public RootFS {
public:
    static std::unique_ptr<HfsPlusRootFS> open(
        std::vector<std::uint8_t> image,
        std::uint64_t volume_start,
        const VolumeInfo& volume,
        std::string* error = nullptr);

    bool lookup(const std::string& path, RootFsEntry& entry,
                std::string* error = nullptr) const override;
    RootFsReadResult read(const std::string& path, std::uint64_t offset,
                          std::size_t size) const override;
    bool listdir(const std::string& path, std::vector<RootFsEntry>& entries,
                 std::string* error = nullptr) const override;

private:
    struct Node {
        RootFsEntry entry;
        std::uint32_t id{};
        std::uint32_t parent_id{};
        std::string name;
        ForkData data_fork;
    };

    HfsPlusRootFS(std::vector<std::uint8_t> image, std::uint64_t volume_start,
                  VolumeInfo volume);

    bool find_node(const std::string& path, const Node*& node,
                   std::string* error) const;
    bool read_fork(const ForkData& fork, std::uint64_t offset,
                   std::size_t size, std::vector<std::uint8_t>& out,
                   std::string& error) const;
    RootFsEntry public_entry(const Node& node, const std::string& path) const;

    std::vector<std::uint8_t> image_;
    std::uint64_t volume_start_{};
    VolumeInfo volume_;
    std::map<std::uint32_t, Node> nodes_;
};

} // namespace hfsplus
