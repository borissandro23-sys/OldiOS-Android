#include "ikernel6/dylib_resolver.hpp"

#include <algorithm>
#include <vector>

namespace ikernel6 {
namespace {

bool normalize_absolute(const std::string& path, std::string& output) {
    if (path.empty() || path.front() != '/' ||
        path.find('\0') != std::string::npos) {
        return false;
    }

    std::vector<std::string> components;
    std::size_t position = 1u;
    while (position <= path.size()) {
        const std::size_t slash = path.find('/', position);
        const std::size_t end = slash == std::string::npos ? path.size() : slash;
        const std::string component = path.substr(position, end - position);
        if (!component.empty() && component != ".") {
            if (component == "..") {
                if (components.empty()) {
                    return false; // Never allow a path to escape the guest root.
                }
                components.pop_back();
            } else {
                components.push_back(component);
            }
        }
        if (slash == std::string::npos) {
            break;
        }
        position = slash + 1u;
    }

    output = "/";
    for (std::size_t i = 0; i < components.size(); ++i) {
        if (i != 0u) output += '/';
        output += components[i];
    }
    return true;
}

bool parent_directory(const std::string& path, std::string& output) {
    std::string normalized;
    if (!normalize_absolute(path, normalized) || normalized == "/") {
        return false;
    }
    const std::size_t slash = normalized.find_last_of('/');
    output = slash == 0u ? "/" : normalized.substr(0u, slash);
    return true;
}

bool join_normalized(const std::string& base,
                     const std::string& suffix,
                     std::string& output) {
    if (base.empty() || base.front() != '/' || suffix.empty() ||
        suffix.front() == '/' || suffix.find('\0') != std::string::npos) {
        return false;
    }
    return normalize_absolute(base + "/" + suffix, output);
}

bool expand_anchor(const std::string& value,
                   const DylibResolveContext& context,
                   std::string& output) {
    constexpr char loader_token[] = "@loader_path";
    constexpr char executable_token[] = "@executable_path";
    const std::string loader_prefix(loader_token);
    const std::string executable_prefix(executable_token);

    const std::string* image_path = nullptr;
    std::size_t token_size = 0;
    if (value.compare(0u, loader_prefix.size(), loader_prefix) == 0) {
        image_path = &context.loader_path;
        token_size = loader_prefix.size();
    } else if (value.compare(0u, executable_prefix.size(), executable_prefix) == 0) {
        image_path = &context.executable_path;
        token_size = executable_prefix.size();
    } else {
        return false;
    }

    if (value.size() > token_size && value[token_size] != '/') {
        return false; // Reject token lookalikes such as @loader_path_extra.
    }
    std::string directory;
    if (image_path == nullptr || !parent_directory(*image_path, directory)) {
        return false;
    }
    if (value.size() == token_size) {
        output = directory;
        return true;
    }
    return join_normalized(directory, value.substr(token_size + 1u), output);
}

bool expand_rpath_base(const std::string& rpath,
                       const DylibResolveContext& context,
                       std::string& output) {
    if (!rpath.empty() && rpath.front() == '/') {
        return normalize_absolute(rpath, output);
    }
    return expand_anchor(rpath, context, output);
}

void append_unique(std::vector<std::string>& values, const std::string& value) {
    if (std::find(values.begin(), values.end(), value) == values.end()) {
        values.push_back(value);
    }
}

} // namespace

DylibPathResult make_dylib_path_candidates(
    const std::string& install_name,
    const DylibResolveContext& context) {
    DylibPathResult result{};
    if (install_name.empty() || install_name.find('\0') != std::string::npos) {
        result.error = "dylib install name is empty or contains NUL";
        return result;
    }

    std::string candidate;
    if (install_name.front() == '/') {
        if (!normalize_absolute(install_name, candidate)) {
            result.error = "absolute dylib install name escapes the guest root";
            return result;
        }
        result.candidates.push_back(candidate);
    } else if (install_name.compare(0u, 12u, "@loader_path") == 0 ||
               install_name.compare(0u, 16u, "@executable_path") == 0) {
        if (!expand_anchor(install_name, context, candidate)) {
            result.error = "cannot expand dylib install name without a valid image path";
            return result;
        }
        result.candidates.push_back(candidate);
    } else if (install_name.compare(0u, 7u, "@rpath/") == 0) {
        const std::string suffix = install_name.substr(7u);
        if (suffix.empty() || suffix.front() == '/') {
            result.error = "invalid @rpath install name";
            return result;
        }
        for (const auto& rpath : context.rpaths) {
            std::string base;
            if (expand_rpath_base(rpath, context, base) &&
                join_normalized(base, suffix, candidate)) {
                append_unique(result.candidates, candidate);
            }
        }
        if (result.candidates.empty()) {
            result.error = context.rpaths.empty()
                ? "install name uses @rpath but the image has no LC_RPATH entries"
                : "no LC_RPATH entry could be expanded safely";
            return result;
        }
    } else {
        result.error = "unsupported relative dylib install name";
        return result;
    }

    result.ok = true;
    return result;
}

} // namespace ikernel6
