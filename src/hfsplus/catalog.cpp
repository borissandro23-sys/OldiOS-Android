#include "hfsplus/catalog.hpp"

#include <algorithm>
#include <limits>
#include <map>

namespace hfsplus {
namespace {

bool range_ok(std::size_t size, std::uint64_t off, std::uint64_t len) {
    return off <= size && len <= static_cast<std::uint64_t>(size) - off;
}
std::uint16_t be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}
std::uint32_t be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

bool read_fork(const std::vector<std::uint8_t>& image, std::uint64_t volume_start,
               const VolumeInfo& volume, const ForkData& fork,
               std::vector<std::uint8_t>& out, std::string& error) {
    if (fork.logical_size > std::numeric_limits<std::size_t>::max()) {
        error = "catalog fork is too large for this host";
        return false;
    }
    out.assign(static_cast<std::size_t>(fork.logical_size), 0);
    std::uint64_t logical = 0;
    for (const auto& extent : fork.extents) {
        const std::uint64_t bytes = static_cast<std::uint64_t>(extent.block_count) * volume.block_size;
        const std::uint64_t physical = volume_start +
            static_cast<std::uint64_t>(extent.start_block) * volume.block_size;
        if (!range_ok(image.size(), physical, bytes)) {
            error = "catalog extent lies outside the image";
            return false;
        }
        if (logical >= fork.logical_size) break;
        const auto count = static_cast<std::size_t>(
            std::min<std::uint64_t>(bytes, fork.logical_size - logical));
        std::copy_n(image.data() + static_cast<std::size_t>(physical), count,
                    out.data() + static_cast<std::size_t>(logical));
        logical += count;
    }
    if (logical < fork.logical_size) {
        error = "catalog fork uses extents not present in the volume header";
        return false;
    }
    return true;
}

bool read_catalog_fork(const std::vector<std::uint8_t>& image,
                       std::uint64_t volume_start, const VolumeInfo& volume,
                       std::vector<std::uint8_t>& out, std::string& error) {
    ForkData expanded = volume.catalog_file;
    auto covered_blocks = [&]() -> std::uint64_t {
        std::uint64_t count = 0;
        for (const auto& e : expanded.extents) count += e.block_count;
        return count;
    };
    const std::uint64_t required_blocks =
        (expanded.logical_size + volume.block_size - 1) / volume.block_size;
    if (covered_blocks() < required_blocks) {
        std::vector<std::uint8_t> extents_tree;
        if (!read_fork(image, volume_start, volume, volume.extents_file,
                       extents_tree, error)) {
            error = "cannot read extents overflow B-tree: " + error;
            return false;
        }
        if (extents_tree.size() < 512 || extents_tree[8] != 1) {
            error = "extents overflow B-tree header node is invalid";
            return false;
        }
        const auto node_size = be16(extents_tree.data() + 14 + 18);
        const auto first_leaf = be32(extents_tree.data() + 14 + 10);
        const auto total_nodes = be32(extents_tree.data() + 14 + 22);
        if (node_size < 512 || (node_size & 1) || total_nodes == 0 ||
            first_leaf >= total_nodes ||
            static_cast<std::uint64_t>(total_nodes) * node_size > extents_tree.size()) {
            error = "extents overflow B-tree geometry is invalid";
            return false;
        }

        std::map<std::uint32_t, std::vector<Extent>> overflow;
        std::uint32_t node_number = first_leaf;
        std::uint32_t visited = 0;
        while (node_number != 0) {
            if (++visited > total_nodes) {
                error = "extents overflow leaf chain contains a cycle";
                return false;
            }
            const auto node_off = static_cast<std::uint64_t>(node_number) * node_size;
            if (!range_ok(extents_tree.size(), node_off, node_size)) {
                error = "extents overflow leaf lies outside its fork";
                return false;
            }
            const auto* node = extents_tree.data() + static_cast<std::size_t>(node_off);
            if (node[8] != 0xFF) {
                error = "extents overflow leaf chain points to a non-leaf node";
                return false;
            }
            const auto count = be16(node + 10);
            const auto table_bytes = (static_cast<std::uint64_t>(count) + 1) * 2;
            if (table_bytes + 14 > node_size) {
                error = "extents overflow offset table is invalid";
                return false;
            }
            const auto table_start = node_size - static_cast<std::size_t>(table_bytes);
            auto offset_at = [&](std::uint16_t i) {
                return be16(node + node_size - 2 * (static_cast<std::size_t>(i) + 1));
            };
            for (std::uint16_t i = 0; i < count; ++i) {
                const auto begin = offset_at(i);
                const auto end = offset_at(static_cast<std::uint16_t>(i + 1));
                if (begin < 14 || begin >= end || end > table_start) {
                    error = "extents overflow record offsets are invalid";
                    return false;
                }
                const auto* rec = node + begin;
                const auto length = static_cast<std::size_t>(end - begin);
                if (length < 12) {
                    error = "extents overflow key is truncated";
                    return false;
                }
                const auto key_length = be16(rec);
                if (key_length < 10 || 2 + key_length > length) {
                    error = "extents overflow key length is invalid";
                    return false;
                }
                const auto fork_type = rec[2];
                const auto file_id = be32(rec + 4);
                const auto start_block = be32(rec + 8);
                if (fork_type != 0 || file_id != 4) continue; // data fork, catalog file
                const auto data_off = (2 + static_cast<std::size_t>(key_length) + 1) &
                                      ~std::size_t(1);
                if (data_off + 64 > length) {
                    error = "catalog overflow extent record is truncated";
                    return false;
                }
                std::vector<Extent> entries;
                for (unsigned n = 0; n < 8; ++n) {
                    const auto start = be32(rec + data_off + n * 8);
                    const auto blocks = be32(rec + data_off + n * 8 + 4);
                    if (start == 0 && blocks == 0) continue;
                    if (start == 0 || blocks == 0 ||
                        static_cast<std::uint64_t>(start) + blocks > volume.total_blocks) {
                        error = "catalog overflow record contains an invalid extent";
                        return false;
                    }
                    entries.push_back({start, blocks});
                }
                overflow[start_block] = std::move(entries);
            }
            node_number = be32(node);
        }

        while (covered_blocks() < required_blocks) {
            const auto next = covered_blocks();
            if (next > std::numeric_limits<std::uint32_t>::max()) {
                error = "catalog extent logical block index overflows";
                return false;
            }
            const auto found = overflow.find(static_cast<std::uint32_t>(next));
            if (found == overflow.end() || found->second.empty()) {
                error = "catalog fork is missing an extents overflow record";
                return false;
            }
            for (const auto& extent : found->second) expanded.extents.push_back(extent);
            if (covered_blocks() > expanded.total_blocks) {
                error = "catalog overflow extents exceed the fork block count";
                return false;
            }
        }
    }
    return read_fork(image, volume_start, volume, expanded, out, error);
}

bool append_utf8(std::string& out, std::uint32_t cp) {
    if (cp >= 0xD800 && cp <= 0xDBFF) return false;
    if (cp >= 0xDC00 && cp <= 0xDFFF) return false;
    if (cp <= 0x7F) out.push_back(static_cast<char>(cp));
    else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    return true;
}

bool decode_name(const std::uint8_t* p, std::size_t bytes, std::string& name) {
    if (bytes < 2) return false;
    const auto units = be16(p);
    if (units > 255 || bytes < 2 + static_cast<std::size_t>(units) * 2) return false;
    name.clear();
    for (std::size_t i = 0; i < units; ++i) {
        std::uint32_t cp = be16(p + 2 + i * 2);
        if (cp >= 0xD800 && cp <= 0xDBFF) {
            if (++i >= units) return false;
            const auto low = be16(p + 2 + i * 2);
            if (low < 0xDC00 || low > 0xDFFF) return false;
            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
            // Encode the supplementary code point as four UTF-8 bytes.
            name.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            name.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            name.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            name.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (!append_utf8(name, cp)) return false;
    }
    return true;
}

} // namespace

CatalogParseResult parse_catalog(const std::vector<std::uint8_t>& image,
                                 std::uint64_t volume_start,
                                 const VolumeInfo& volume) {
    CatalogParseResult result;
    std::vector<std::uint8_t> fork;
    if (!read_catalog_fork(image, volume_start, volume, fork, result.error))
        return result;
    if (fork.size() < 512) {
        result.error = "catalog fork is too small for a B-tree header node";
        return result;
    }

    // B-tree header node descriptor is followed by a B-tree header record.
    const auto* header_node = fork.data();
    if (header_node[8] != 1) {
        result.error = "catalog B-tree header node has an invalid kind";
        return result;
    }
    const auto node_size = be16(header_node + 14 + 18);
    if (node_size < 512 || (node_size & 1) != 0 || node_size > fork.size()) {
        result.error = "catalog B-tree node size is invalid";
        return result;
    }
    result.node_size = node_size;
    const auto first_leaf = be32(header_node + 14 + 10);
    const auto total_nodes = be32(header_node + 14 + 22);
    if (total_nodes == 0 || first_leaf >= total_nodes) {
        result.error = "catalog B-tree header contains invalid node counts";
        return result;
    }

    std::uint32_t node_number = first_leaf;
    std::uint32_t visited = 0;
    while (node_number != 0) {
        if (++visited > total_nodes) {
            result.error = "catalog leaf chain contains a cycle";
            return result;
        }
        const std::uint64_t node_off = static_cast<std::uint64_t>(node_number) * node_size;
        if (!range_ok(fork.size(), node_off, node_size)) {
            result.error = "catalog leaf node lies outside the fork";
            return result;
        }
        const auto* node = fork.data() + static_cast<std::size_t>(node_off);
        if (node[8] != 0xFF) {
            result.error = "catalog leaf chain points to a non-leaf node";
            return result;
        }
        const auto record_count = be16(node + 10);
        const std::uint64_t table_bytes = (static_cast<std::uint64_t>(record_count) + 1) * 2;
        if (table_bytes + 14 > node_size) {
            result.error = "catalog leaf offset table is invalid";
            return result;
        }
        const auto table_start = node_size - static_cast<std::size_t>(table_bytes);
        auto record_offset = [&](std::uint16_t index) -> std::uint16_t {
            return be16(node + node_size - 2 * (static_cast<std::size_t>(index) + 1));
        };
        for (std::uint16_t i = 0; i < record_count; ++i) {
            const auto begin = record_offset(i);
            const auto end = record_offset(static_cast<std::uint16_t>(i + 1));
            if (begin < 14 || begin >= end || end > table_start) {
                result.error = "catalog leaf record offsets are invalid";
                return result;
            }
            const auto* rec = node + begin;
            const auto rec_len = static_cast<std::size_t>(end - begin);
            if (rec_len < 8) {
                result.error = "catalog leaf record is truncated";
                return result;
            }
            const auto key_len = be16(rec);
            const std::size_t key_bytes = 2 + static_cast<std::size_t>(key_len);
            if (key_len < 6 || key_bytes > rec_len) {
                result.error = "catalog key length is invalid";
                return result;
            }
            const auto parent_id = be32(rec + 2);
            std::string name;
            if (!decode_name(rec + 6, key_bytes - 6, name)) {
                result.error = "catalog key contains an invalid UTF-16 name";
                return result;
            }
            const std::size_t data_off = (key_bytes + 1) & ~std::size_t(1);
            if (data_off + 2 > rec_len) {
                result.error = "catalog record payload is truncated";
                return result;
            }
            CatalogRecord entry;
            entry.parent_id = parent_id;
            entry.name = std::move(name);
            entry.record_type = be16(rec + data_off);
            entry.data.assign(rec + data_off, rec + rec_len);
            result.records.push_back(std::move(entry));
        }
        node_number = be32(node); // forward link in the node descriptor
    }
    result.ok = true;
    return result;
}

} // namespace hfsplus
