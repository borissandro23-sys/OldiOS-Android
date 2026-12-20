#pragma once

#include <string>
#include <vector>

namespace ikernel6 {

struct DylibResolveContext {
    // Guest-visible path of the image that owns the dependency command.
    std::string loader_path;
    // Guest-visible path of the main executable.
    std::string executable_path;
    // LC_RPATH entries in their original load-command order.
    std::vector<std::string> rpaths;
};

struct DylibPathResult {
    bool ok{};
    std::vector<std::string> candidates;
    std::string error;
};

// Expands a Mach-O install name into normalized guest RootFS paths.
// This only produces candidates; callers must still check that a file exists
// and validate the candidate Mach-O before mapping it.
DylibPathResult make_dylib_path_candidates(
    const std::string& install_name,
    const DylibResolveContext& context);

} // namespace ikernel6
