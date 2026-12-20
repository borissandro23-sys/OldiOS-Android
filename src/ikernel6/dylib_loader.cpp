#include "ikernel6/dylib_loader.hpp"

#include <utility>

namespace ikernel6 {

DylibLoadResult load_dylib_from_rootfs(
    const std::string& install_name,
    const DylibResolveContext& context,
    const VfsPathResolver& vfs,
    const DylibFileReader& reader,
    const ImageLoadOptions& options) {
    DylibLoadResult result{};
    if (!reader) {
        result.error = "RootFS file reader is not configured";
        return result;
    }

    const DylibPathResult paths =
        make_dylib_path_candidates(install_name, context);
    if (!paths.ok) {
        result.error = paths.error;
        return result;
    }

    std::string last_error = "no dylib candidate could be loaded";
    for (const auto& candidate : paths.candidates) {
        const VfsResolveResult resolved = vfs.resolve(candidate);
        if (!resolved.ok) {
            last_error = "VFS path resolution failed for " + candidate +
                         ": " + resolved.error;
            continue;
        }

        std::vector<std::uint8_t> bytes;
        std::string read_error;
        if (!reader(resolved.path, bytes, read_error)) {
            last_error = read_error.empty()
                ? "RootFS file not found: " + resolved.path
                : "cannot read " + resolved.path + ": " + read_error;
            continue;
        }

        ImageLoadOptions inspect_options = options;
        inspect_options.allow_dylib_inspection = true;
        LoadedImage image{};
        ImageLoadError image_error{};
        if (!load_armv7_executable(bytes, image, image_error,
                                   inspect_options)) {
            last_error = "invalid dylib at " + resolved.path + ": " +
                         image_error.message;
            continue;
        }
        if (image.file_type != 6u) { // MH_DYLIB
            last_error = "candidate is not an MH_DYLIB image: " + resolved.path;
            continue;
        }

        result.ok = true;
        result.resolved_path = resolved.path;
        result.image = std::move(image);
        return result;
    }

    result.error = std::move(last_error);
    return result;
}

} // namespace ikernel6
