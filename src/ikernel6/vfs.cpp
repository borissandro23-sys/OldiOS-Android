#include "ikernel6/vfs.hpp"

#include <deque>
#include <utility>
#include <vector>

namespace ikernel6 {
namespace {

bool split_absolute(const std::string& path, std::vector<std::string>& parts,
                    std::string& error) {
    if (path.empty() || path.front() != '/') {
        error = "guest path must be absolute";
        return false;
    }
    std::size_t pos = 1;
    while (pos <= path.size()) {
        const std::size_t end = path.find('/', pos);
        const std::string part = path.substr(
            pos, end == std::string::npos ? std::string::npos : end - pos);
        if (!part.empty() && part != ".") {
            if (part == "..") {
                if (parts.empty()) {
                    error = "path attempts to escape guest root";
                    return false;
                }
                parts.pop_back();
            } else {
                parts.push_back(part);
            }
        }
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    return true;
}

bool split_raw_absolute(const std::string& path, std::vector<std::string>& parts,
                        std::string& error) {
    if (path.empty() || path.front() != '/') {
        error = "guest path must be absolute";
        return false;
    }
    std::size_t pos = 1;
    while (pos <= path.size()) {
        const std::size_t end = path.find('/', pos);
        const std::string part = path.substr(
            pos, end == std::string::npos ? std::string::npos : end - pos);
        if (!part.empty()) parts.push_back(part);
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    return true;
}

std::string join(const std::vector<std::string>& parts) {
    std::string result;
    for (const auto& part : parts) {
        result += "/";
        result += part;
    }
    return result.empty() ? "/" : result;
}

} // namespace

VfsPathResolver::VfsPathResolver(std::size_t max_symlink_hops)
    : max_symlink_hops_(max_symlink_hops) {}

bool VfsPathResolver::add_symlink(const std::string& link_path,
                                  const std::string& target,
                                  std::string* error) {
    std::vector<std::string> parts;
    std::string local_error;
    if (!split_absolute(link_path, parts, local_error)) {
        if (error) *error = local_error;
        return false;
    }
    if (parts.empty()) {
        if (error) *error = "guest root cannot be a symbolic link";
        return false;
    }
    if (target.empty()) {
        if (error) *error = "symbolic link target is empty";
        return false;
    }

    symlinks_[join(parts)] = target;
    if (error) error->clear();
    return true;
}

VfsResolveResult VfsPathResolver::resolve(const std::string& path) const {
    VfsResolveResult result;
    std::vector<std::string> initial;
    if (!split_raw_absolute(path, initial, result.error)) return result;

    // Re-process components in order so links in parent directories are followed too.
    std::deque<std::string> pending(initial.begin(), initial.end());
    std::vector<std::string> resolved;
    std::size_t hops = 0;

    while (!pending.empty()) {
        std::string part = std::move(pending.front());
        pending.pop_front();

        if (part.empty() || part == ".") continue;
        if (part == "..") {
            if (resolved.empty()) {
                result.error = "symbolic link target escapes guest root";
                return result;
            }
            resolved.pop_back();
            continue;
        }

        resolved.push_back(part);
        const auto link = symlinks_.find(join(resolved));
        if (link == symlinks_.end()) continue;

        if (++hops > max_symlink_hops_) {
            result.error = "too many symbolic link expansions (possible cycle)";
            return result;
        }

        resolved.pop_back();
        const std::string& target = link->second;
        if (target.front() == '/') resolved.clear();

        std::vector<std::string> target_parts;
        std::string target_error;
        if (target.front() == '/') {
            if (!split_absolute(target, target_parts, target_error)) {
                result.error = "invalid absolute symbolic link target: " + target_error;
                return result;
            }
            resolved.clear();
        } else {
            // Relative targets are interpreted from the symlink's containing directory.
            std::size_t pos = 0;
            while (pos <= target.size()) {
                const std::size_t end = target.find('/', pos);
                const std::string item = target.substr(
                    pos, end == std::string::npos ? std::string::npos : end - pos);
                if (!item.empty()) target_parts.push_back(item);
                if (end == std::string::npos) break;
                pos = end + 1;
            }
        }

        for (auto it = target_parts.rbegin(); it != target_parts.rend(); ++it)
            pending.push_front(*it);
    }

    result.ok = true;
    result.path = join(resolved);
    return result;
}

std::size_t VfsPathResolver::symlink_count() const noexcept {
    return symlinks_.size();
}

} // namespace ikernel6
