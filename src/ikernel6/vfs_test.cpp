#include "ikernel6/vfs.hpp"

#include <cassert>
#include <string>

int main() {
    ikernel6::VfsPathResolver vfs;

    assert(vfs.add_symlink("/var", "/private/var"));
    assert(vfs.add_symlink("/private/var/mobile/Library", "../LibraryData"));
    assert(vfs.resolve("/var/mobile").path == "/private/var/mobile");
    assert(vfs.resolve("/var/mobile/Library").path ==
           "/private/var/LibraryData");

    assert(vfs.add_symlink("/System/Library/Logs", "../../var/log"));
    assert(vfs.resolve("/System/Library/Logs/install.log").path ==
           "/private/var/log/install.log");

    std::string error;
    assert(!vfs.add_symlink("relative/link", "/target", &error));
    assert(!error.empty());
    assert(!vfs.add_symlink("/", "/target", &error));

    assert(vfs.add_symlink("/loop-a", "/loop-b"));
    assert(vfs.add_symlink("/loop-b", "/loop-a"));
    const auto loop = vfs.resolve("/loop-a");
    assert(!loop.ok);
    assert(loop.error.find("too many") != std::string::npos);

    const auto escape = vfs.resolve("/../../outside");
    assert(!escape.ok);

    const auto relative_escape = vfs.resolve("/safe/../../outside");
    assert(!relative_escape.ok);

    assert(vfs.resolve("/a/./b/../c").path == "/a/c");
    assert(vfs.resolve("/").path == "/");
    return 0;
}
