#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>

namespace ikernel6 {

struct VfsResolveResult {
    bool ok{};
    std::string path;
    std::string error;
};

// Resolves guest-visible POSIX paths without creating host filesystem symlinks.
// All paths are rooted at the guest iOS "/" directory.
class VfsPathResolver {
public:
    explicit VfsPathResolver(std::size_t max_symlink_hops = 40);

    bool add_symlink(const std::string& link_path,
                     const std::string& target,
                     std::string* error = nullptr);

    VfsResolveResult resolve(const std::string& path) const;

    std::size_t symlink_count() const noexcept;

private:
    std::size_t max_symlink_hops_;
    std::unordered_map<std::string, std::string> symlinks_;
};

} // namespace ikernel6
