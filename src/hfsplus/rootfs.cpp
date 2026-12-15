#include "hfsplus/rootfs.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace hfsplus {
namespace {

std::uint16_t be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}
std::uint32_t be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}
std::uint64_t be64(const std::uint8_t* p) {
    return (static_cast<std::uint64_t>(be32(p)) << 32) | be32(p + 4);
}
bool range_ok(std::size_t total, std::uint64_t offset, std::uint64_t length) {
    return offset <= total && length <= static_cast<std::uint64_t>(total) - offset;
}
bool valid_component(const std::string& part) {
    return !part.empty() && part != "." && part != ".." &&
           part.find('/') == std::string::npos;
}
bool parse_data_fork(const std::vector<std::uint8_t>& record, std::uint32_t block_size,
                     ForkData& fork) {
    // HFSPlusCatalogFile.dataFork starts at byte 88 in the catalog record.
    constexpr std::size_t offset = 88;
    if (record.size() < offset + 80) return false;
    const auto* p = record.data() + offset;
    fork.logical_size = be64(p);
    fork.clump_size = be32(p + 8);
    fork.total_blocks = be32(p + 12);
    std::uint64_t blocks = 0;
    for (unsigned i = 0; i < 8; ++i) {
        const auto start = be32(p + 16 + i * 8);
        const auto count = be32(p + 20 + i * 8);
        if (start == 0 && count == 0) continue;
        if (start == 0 || count == 0) return false;
        fork.extents.push_back({start, count});
        blocks += count;
    }
    return blocks <= fork.total_blocks &&
           fork.logical_size <= static_cast<std::uint64_t>(fork.total_blocks) *
                                    block_size;
}

} // namespace

HfsPlusRootFS::HfsPlusRootFS(std::vector<std::uint8_t> image,
                             std::uint64_t volume_start, VolumeInfo volume)
    : image_(std::move(image)), volume_start_(volume_start),
      volume_(std::move(volume)) {}

std::unique_ptr<HfsPlusRootFS> HfsPlusRootFS::open(
    std::vector<std::uint8_t> image, std::uint64_t volume_start,
    const VolumeInfo& volume, std::string* error) {
    auto fail = [&](const std::string& message)
        -> std::unique_ptr<HfsPlusRootFS> {
        if (error) *error = message;
        return nullptr;
    };
    if (volume.block_size < 512 || volume.total_blocks == 0)
        return fail("invalid HFS+ volume geometry");
    const auto volume_bytes = static_cast<std::uint64_t>(volume.block_size) *
                              volume.total_blocks;
    if (!range_ok(image.size(), volume_start, volume_bytes))
        return fail("HFS+ volume lies outside the supplied image");

    auto fs = std::unique_ptr<HfsPlusRootFS>(
        new HfsPlusRootFS(std::move(image), volume_start, volume));
    const auto catalog = parse_catalog(fs->image_, volume_start, volume);
    if (!catalog.ok) return fail("cannot parse HFS+ catalog: " + catalog.error);

    Node root;
    root.id = 2;
    root.parent_id = 1;
    root.name.clear();
    root.entry.type = RootFsNodeType::directory;
    root.entry.mode = 0040755;
    root.entry.path = "/";
    fs->nodes_.emplace(root.id, std::move(root));

    for (const auto& record : catalog.records) {
        if (record.record_type == 1) { // kHFSFolderRecord
            if (record.data.size() < 88) return fail("truncated HFS+ folder record");
            Node node;
            node.id = be32(record.data.data() + 8);
            node.parent_id = record.parent_id;
            node.name = record.name;
            node.entry.type = RootFsNodeType::directory;
            node.entry.uid = be32(record.data.data() + 32);
            node.entry.gid = be32(record.data.data() + 36);
            node.entry.mode = be16(record.data.data() + 42);
            node.entry.mtime = be32(record.data.data() + 16);
            if (node.id == 0 || node.name.empty() ||
                !fs->nodes_.emplace(node.id, std::move(node)).second)
                return fail("duplicate or invalid HFS+ folder ID");
        } else if (record.record_type == 2) { // kHFSFileRecord
            if (record.data.size() < 168) return fail("truncated HFS+ file record");
            Node node;
            node.id = be32(record.data.data() + 8);
            node.parent_id = record.parent_id;
            node.name = record.name;
            node.entry.uid = be32(record.data.data() + 32);
            node.entry.gid = be32(record.data.data() + 36);
            node.entry.mode = be16(record.data.data() + 42);
            node.entry.mtime = be32(record.data.data() + 16);
            if (!parse_data_fork(record.data, volume.block_size, node.data_fork))
                return fail("invalid HFS+ data fork in catalog file record");
            node.entry.size = node.data_fork.logical_size;
            const auto kind = node.entry.mode & 0170000;
            node.entry.type = kind == 0120000 ? RootFsNodeType::symlink
                               : kind == 0040000 ? RootFsNodeType::directory
                                                 : RootFsNodeType::regular;
            if (node.id == 0 || node.name.empty() ||
                !fs->nodes_.emplace(node.id, std::move(node)).second)
                return fail("duplicate or invalid HFS+ file ID");
        }
        // Thread records are metadata links, not filesystem objects.
    }

    // Validate every non-root object's parent. This prevents malformed
    // catalogs from creating unreachable or cyclic path components.
    for (const auto& item : fs->nodes_) {
        const auto& node = item.second;
        if (node.id == 2) continue;
        const auto parent = fs->nodes_.find(node.parent_id);
        if (parent == fs->nodes_.end() ||
            parent->second.entry.type != RootFsNodeType::directory)
            return fail("HFS+ catalog entry references a missing parent folder");
    }
    return fs;
}

RootFsEntry HfsPlusRootFS::public_entry(const Node& node,
                                         const std::string& path) const {
    auto entry = node.entry;
    entry.path = path;
    return entry;
}

bool HfsPlusRootFS::find_node(const std::string& path, const Node*& result,
                              std::string* error) const {
    auto fail = [&](const std::string& message) {
        if (error) *error = message;
        return false;
    };
    if (path.empty() || path.front() != '/') return fail("path must be absolute");
    if (path == "/") {
        result = &nodes_.at(2);
        return true;
    }
    std::uint32_t parent = 2;
    std::size_t pos = 1;
    while (pos < path.size()) {
        const auto end = path.find('/', pos);
        const auto part = path.substr(pos, end == std::string::npos
                                              ? std::string::npos : end - pos);
        if (!valid_component(part)) return fail("path contains an invalid component");
        const Node* found = nullptr;
        for (const auto& item : nodes_) {
            const auto& candidate = item.second;
            if (candidate.parent_id == parent && candidate.name == part) {
                found = &candidate;
                break;
            }
        }
        if (!found) return fail("path does not exist: " + path);
        if (end != std::string::npos &&
            found->entry.type != RootFsNodeType::directory)
            return fail("path component is not a directory");
        parent = found->id;
        result = found;
        if (end == std::string::npos) return true;
        pos = end + 1;
        if (pos == path.size()) return fail("path has a trailing separator");
    }
    return fail("invalid path");
}

bool HfsPlusRootFS::lookup(const std::string& path, RootFsEntry& entry,
                           std::string* error) const {
    const Node* node = nullptr;
    if (!find_node(path, node, error)) return false;
    entry = public_entry(*node, path);
    if (node->entry.type == RootFsNodeType::symlink) {
        const auto target = read(path, 0, static_cast<std::size_t>(
            std::min<std::uint64_t>(node->entry.size, 4096)));
        if (!target.ok) {
            if (error) *error = target.error;
            return false;
        }
        entry.symlink_target.assign(target.bytes.begin(), target.bytes.end());
    }
    return true;
}

bool HfsPlusRootFS::read_fork(const ForkData& fork, std::uint64_t offset,
                              std::size_t size, std::vector<std::uint8_t>& out,
                              std::string& error) const {
    out.clear();
    if (offset >= fork.logical_size || size == 0) return true;
    const auto wanted = static_cast<std::size_t>(
        std::min<std::uint64_t>(size, fork.logical_size - offset));
    out.reserve(wanted);
    const std::uint64_t block_size = volume_.block_size;
    std::uint64_t logical_base = 0;
    std::uint64_t remaining_offset = offset;
    std::size_t remaining = wanted;
    for (const auto& extent : fork.extents) {
        if (extent.start_block == 0 || extent.block_count == 0 ||
            static_cast<std::uint64_t>(extent.start_block) + extent.block_count >
                volume_.total_blocks) {
            error = "HFS+ file extent exceeds the volume bounds";
            out.clear();
            return false;
        }
        const std::uint64_t extent_bytes =
            static_cast<std::uint64_t>(extent.block_count) * block_size;
        if (remaining_offset >= extent_bytes) {
            remaining_offset -= extent_bytes;
            logical_base += extent_bytes;
            continue;
        }
        const auto within = remaining_offset;
        const auto count = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, extent_bytes - within));
        const auto physical = volume_start_ +
            static_cast<std::uint64_t>(extent.start_block) * block_size + within;
        if (!range_ok(image_.size(), physical, count)) {
            error = "HFS+ file extent lies outside the image";
            out.clear();
            return false;
        }
        out.insert(out.end(), image_.begin() + static_cast<std::size_t>(physical),
                   image_.begin() + static_cast<std::size_t>(physical + count));
        remaining -= count;
        remaining_offset = 0;
        logical_base += extent_bytes;
        if (remaining == 0) break;
    }
    if (remaining != 0) {
        error = "file data requires extents not present in the catalog record";
        out.clear();
        return false;
    }
    return true;
}

RootFsReadResult HfsPlusRootFS::read(const std::string& path,
                                     std::uint64_t offset,
                                     std::size_t size) const {
    RootFsReadResult result;
    const Node* node = nullptr;
    if (!find_node(path, node, &result.error)) return result;
    if (node->entry.type == RootFsNodeType::directory) {
        result.error = "cannot read a directory as a file";
        return result;
    }
    if (node->entry.type == RootFsNodeType::other) {
        result.error = "unsupported HFS+ object type";
        return result;
    }
    if (!read_fork(node->data_fork, offset, size, result.bytes, result.error))
        return result;
    result.ok = true;
    return result;
}

bool HfsPlusRootFS::listdir(const std::string& path,
                            std::vector<RootFsEntry>& entries,
                            std::string* error) const {
    const Node* directory = nullptr;
    if (!find_node(path, directory, error)) return false;
    if (directory->entry.type != RootFsNodeType::directory) {
        if (error) *error = "path is not a directory";
        return false;
    }
    entries.clear();
    for (const auto& item : nodes_) {
        const auto& child = item.second;
        if (child.parent_id != directory->id) continue;
        const auto child_path = path == "/" ? "/" + child.name
                                             : path + "/" + child.name;
        entries.push_back(public_entry(child, child_path));
    }
    std::sort(entries.begin(), entries.end(),
              [](const RootFsEntry& a, const RootFsEntry& b) {
                  return a.path < b.path;
              });
    return true;
}

} // namespace hfsplus
