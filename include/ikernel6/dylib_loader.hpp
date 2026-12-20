#pragma once

#include "ikernel6/dylib_resolver.hpp"
#include "ikernel6/image.hpp"
#include "ikernel6/vfs.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ikernel6 {

using DylibFileReader = std::function<bool(
    const std::string& guest_path,
    std::vector<std::uint8_t>& bytes,
    std::string& error)>;

struct DylibLoadResult {
    bool ok{};
    std::string resolved_path;
    LoadedImage image;
    std::string error;
};

// Resolves and parses the first readable MH_DYLIB candidate from a guest RootFS.
// The reader owns host-storage access; this class never constructs host paths.
// Parsing remains inspection-only: no mapping, rebasing, binding or execution.
DylibLoadResult load_dylib_from_rootfs(
    const std::string& install_name,
    const DylibResolveContext& context,
    const VfsPathResolver& vfs,
    const DylibFileReader& reader,
    const ImageLoadOptions& options = {});

} // namespace ikernel6
