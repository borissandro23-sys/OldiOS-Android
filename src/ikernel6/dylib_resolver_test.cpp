#include "ikernel6/dylib_resolver.hpp"

#include <cassert>
#include <string>

int main() {
    ikernel6::DylibResolveContext context{};
    context.loader_path = "/System/Library/Frameworks/Foo.framework/Foo";
    context.executable_path = "/Applications/Demo.app/Demo";
    context.rpaths = {
        "@loader_path/Frameworks",
        "@executable_path/Frameworks",
        "/usr/lib"
    };

    auto absolute = ikernel6::make_dylib_path_candidates(
        "/usr/lib/../lib/libSystem.B.dylib", context);
    assert(absolute.ok);
    assert(absolute.candidates.size() == 1u);
    assert(absolute.candidates[0] == "/usr/lib/libSystem.B.dylib");

    auto loader = ikernel6::make_dylib_path_candidates(
        "@loader_path/Frameworks/libWidget.dylib", context);
    assert(loader.ok);
    assert(loader.candidates[0] ==
           "/System/Library/Frameworks/Foo.framework/Frameworks/libWidget.dylib");

    auto executable = ikernel6::make_dylib_path_candidates(
        "@executable_path/Frameworks/libApp.dylib", context);
    assert(executable.ok);
    assert(executable.candidates[0] ==
           "/Applications/Demo.app/Frameworks/libApp.dylib");

    auto rpath = ikernel6::make_dylib_path_candidates("@rpath/libExample.dylib", context);
    assert(rpath.ok);
    assert(rpath.candidates.size() == 3u);
    assert(rpath.candidates[0] ==
           "/System/Library/Frameworks/Foo.framework/Frameworks/libExample.dylib");
    assert(rpath.candidates[1] ==
           "/Applications/Demo.app/Frameworks/libExample.dylib");
    assert(rpath.candidates[2] == "/usr/lib/libExample.dylib");

    auto no_rpaths = context;
    no_rpaths.rpaths.clear();
    auto missing_rpath = ikernel6::make_dylib_path_candidates(
        "@rpath/libMissing.dylib", no_rpaths);
    assert(!missing_rpath.ok);
    assert(missing_rpath.candidates.empty());

    auto traversal = ikernel6::make_dylib_path_candidates(
        "/../../outside.dylib", context);
    assert(!traversal.ok);

    auto unknown_relative = ikernel6::make_dylib_path_candidates(
        "Frameworks/libRelative.dylib", context);
    assert(!unknown_relative.ok);

    auto token_lookalike = ikernel6::make_dylib_path_candidates(
        "@loader_path_extra/libBad.dylib", context);
    assert(!token_lookalike.ok);

    return 0;
}
