#include "ikernel6/image.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

void put32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xffu);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8u) & 0xffu);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 16u) & 0xffu);
    bytes[offset + 3] = static_cast<std::uint8_t>((value >> 24u) & 0xffu);
}

std::vector<std::uint8_t> make_test_image() {
    constexpr std::size_t header_size = 28;
    constexpr std::size_t segment_size = 56;
    constexpr std::size_t thread_size = 8 + 8 + 17 * 4;
    constexpr std::size_t command_bytes = segment_size * 2 + thread_size;

    std::vector<std::uint8_t> bytes(0x1004, 0);
    put32(bytes, 0, 0xfeedfaceu); // MH_MAGIC
    put32(bytes, 4, 12u);         // CPU_TYPE_ARM
    put32(bytes, 8, 9u);          // CPU_SUBTYPE_ARM_V7
    put32(bytes, 12, 2u);         // MH_EXECUTE
    put32(bytes, 16, 3u);         // ncmds
    put32(bytes, 20, static_cast<std::uint32_t>(command_bytes));
    put32(bytes, 24, 0u);

    std::size_t command = header_size;
    // __TEXT, read + execute, backed by four bytes at file offset 0x1000.
    put32(bytes, command, 1u);
    put32(bytes, command + 4, static_cast<std::uint32_t>(segment_size));
    const char text_name[] = "__TEXT";
    for (std::size_t i = 0; i < sizeof(text_name) - 1; ++i) {
        bytes[command + 8 + i] = static_cast<std::uint8_t>(text_name[i]);
    }
    put32(bytes, command + 24, 0x1000u); // vmaddr
    put32(bytes, command + 28, 0x1000u); // vmsize
    put32(bytes, command + 32, 0x1000u); // fileoff
    put32(bytes, command + 36, 4u);      // filesize
    put32(bytes, command + 40, 7u);      // maxprot
    put32(bytes, command + 44, 5u);      // initprot: read | execute
    put32(bytes, command + 48, 0u);      // nsects
    command += segment_size;

    // __DATA, read + write, zero-filled.
    put32(bytes, command, 1u);
    put32(bytes, command + 4, static_cast<std::uint32_t>(segment_size));
    const char data_name[] = "__DATA";
    for (std::size_t i = 0; i < sizeof(data_name) - 1; ++i) {
        bytes[command + 8 + i] = static_cast<std::uint8_t>(data_name[i]);
    }
    put32(bytes, command + 24, 0x3000u);
    put32(bytes, command + 28, 0x1000u);
    put32(bytes, command + 32, 0u);
    put32(bytes, command + 36, 0u);
    put32(bytes, command + 40, 3u);
    put32(bytes, command + 44, 3u);
    put32(bytes, command + 48, 0u);
    command += segment_size;

    // LC_UNIXTHREAD / ARM_THREAD_STATE: r0-r12, sp, lr, pc, cpsr.
    put32(bytes, command, 5u);
    put32(bytes, command + 4, static_cast<std::uint32_t>(thread_size));
    put32(bytes, command + 8, 1u);  // ARM_THREAD_STATE
    put32(bytes, command + 12, 17u);
    for (std::uint32_t i = 0; i < 13u; ++i) {
        put32(bytes, command + 16 + i * 4u, i + 1u);
    }
    put32(bytes, command + 16 + 13u * 4u, 0x3ffcu); // sp
    put32(bytes, command + 16 + 14u * 4u, 0x1002u); // lr
    put32(bytes, command + 16 + 15u * 4u, 0x1000u); // pc
    put32(bytes, command + 16 + 16u * 4u, 0x10u);   // cpsr, ARM state

    bytes[0x1000] = 0xaa;
    bytes[0x1001] = 0xbb;
    bytes[0x1002] = 0xcc;
    bytes[0x1003] = 0xdd;
    return bytes;
}

} // namespace

int main() {
    auto file = make_test_image();
    ikernel6::LoadedImage image{};
    ikernel6::ImageLoadError error{};

    assert(ikernel6::load_armv7_executable(file, image, error));
    assert(error.code == ikernel6::ImageErrorCode::none);
    assert(image.cpu_type == 12u);
    assert(image.cpu_subtype == 9u);
    assert(image.segments.size() == 2u);
    assert(image.has_initial_context);
    assert(image.entry_address == 0x1000u);
    assert(image.initial_context.reg(0) == 1u);
    assert(image.initial_context.reg(13) == 0x3ffcu);
    assert(image.thread_command_count == 1u);
    assert(image.unix_thread_command_count == 1u);
    assert(image.thread_states.size() == 1u);
    assert(image.thread_states[0].command == 5u);
    assert(image.thread_states[0].flavor == 1u);
    assert(image.thread_states[0].word_count == 17u);
    assert(image.thread_states[0].is_arm_thread_state);

    // LC_THREAD uses the same ARM thread-state descriptor format.
    auto lc_thread = file;
    put32(lc_thread, 28u + 56u + 56u, 4u);
    assert(ikernel6::load_armv7_executable(lc_thread, image, error));
    assert(image.has_initial_context && image.entry_address == 0x1000u);
    assert(image.thread_command_count == 1u);
    assert(image.unix_thread_command_count == 0u);
    assert(image.thread_states.size() == 1u);
    assert(image.thread_states[0].command == 4u);

    // LC_MAIN stores a file offset, not an ARM register context.
    auto lc_main = file;
    constexpr std::size_t main_command = 28u + 56u + 56u;
    put32(lc_main, 16u, 3u);
    put32(lc_main, 20u, 56u + 56u + 24u);
    put32(lc_main, main_command, 0x80000028u);
    put32(lc_main, main_command + 4u, 24u);
    put32(lc_main, main_command + 8u, 0x1000u);
    put32(lc_main, main_command + 12u, 0u);
    put32(lc_main, main_command + 16u, 0x4000u);
    put32(lc_main, main_command + 20u, 0u);
    assert(ikernel6::load_armv7_executable(lc_main, image, error));
    assert(image.has_entry_point && !image.has_initial_context);
    assert(image.entry_address == 0x1000u);
    assert(image.main_stack_size == 0x4000u);
    assert(image.has_lc_main);
    assert(image.main_entryoff == 0x1000u);
    assert(image.thread_states.empty());

    // MH_DYLIB is inspection-only and exposes its LC_ID_DYLIB identity.
    auto standalone_dylib = file;
    constexpr std::size_t id_command_offset = 28u + 56u * 2u;
    const char dylib_id[] = "/usr/lib/libSystem.B.dylib";
    constexpr std::size_t id_name_offset = 24u;
    const std::size_t id_command_size =
        (id_name_offset + sizeof(dylib_id) + 3u) & ~std::size_t{3u};
    standalone_dylib.insert(
        standalone_dylib.begin() + static_cast<std::ptrdiff_t>(id_command_offset),
        id_command_size, 0u);
    put32(standalone_dylib, 12u, 6u); // MH_DYLIB
    put32(standalone_dylib, 16u, 3u);
    put32(standalone_dylib, 20u,
          static_cast<std::uint32_t>(56u * 2u + id_command_size));
    put32(standalone_dylib, id_command_offset, 0xdu); // LC_ID_DYLIB
    put32(standalone_dylib, id_command_offset + 4u,
          static_cast<std::uint32_t>(id_command_size));
    put32(standalone_dylib, id_command_offset + 8u, id_name_offset);
    put32(standalone_dylib, id_command_offset + 12u, 123u);
    put32(standalone_dylib, id_command_offset + 16u, 0x00010002u);
    put32(standalone_dylib, id_command_offset + 20u, 0x00010000u);
    for (std::size_t i = 0; i < sizeof(dylib_id); ++i) {
        standalone_dylib[id_command_offset + id_name_offset + i] =
            static_cast<std::uint8_t>(dylib_id[i]);
    }
    assert(!ikernel6::load_armv7_executable(standalone_dylib, image, error));
    assert(error.code == ikernel6::ImageErrorCode::unsupported_file_type);
    ikernel6::ImageLoadOptions dylib_options{};
    dylib_options.allow_dylib_inspection = true;
    assert(ikernel6::load_armv7_executable(
        standalone_dylib, image, error, dylib_options));
    assert(image.file_type == 6u);
    assert(image.install_name == dylib_id);
    assert(!image.has_entry_point && !image.has_initial_context);
    assert(image.segments.size() == 2u);

    // LC_RPATH is retained for later @rpath expansion by the dependency resolver.
    auto with_rpath = file;
    const char rpath_value[] = "@loader_path/Frameworks";
    constexpr std::size_t rpath_string_offset = 12u;
    const std::size_t rpath_command_size =
        (rpath_string_offset + sizeof(rpath_value) + 3u) & ~std::size_t{3u};
    constexpr std::size_t rpath_command_offset = 28u + 56u * 2u + 8u + 8u + 17u * 4u;
    with_rpath.insert(
        with_rpath.begin() + static_cast<std::ptrdiff_t>(rpath_command_offset),
        rpath_command_size, 0u);
    put32(with_rpath, 16u, 4u);
    put32(with_rpath, 20u,
          static_cast<std::uint32_t>(56u * 2u + 8u + 8u + 17u * 4u +
                                     rpath_command_size));
    put32(with_rpath, 28u + 32u, 0x1000u +
          static_cast<std::uint32_t>(rpath_command_size)); // shifted __TEXT fileoff
    put32(with_rpath, rpath_command_offset, 0x8000001cu); // LC_RPATH
    put32(with_rpath, rpath_command_offset + 4u,
          static_cast<std::uint32_t>(rpath_command_size));
    put32(with_rpath, rpath_command_offset + 8u, rpath_string_offset);
    for (std::size_t i = 0; i < sizeof(rpath_value); ++i) {
        with_rpath[rpath_command_offset + rpath_string_offset + i] =
            static_cast<std::uint8_t>(rpath_value[i]);
    }
    assert(ikernel6::load_armv7_executable(with_rpath, image, error));
    assert(image.rpaths.size() == 1u);
    assert(image.rpaths[0] == rpath_value);

    // Dylib load commands retain install names, versions and weak-link metadata.
    auto with_dylib = file;
    constexpr std::size_t command_bytes = 56u * 2u + 8u + 8u + 17u * 4u;
    const char dylib_name[] = "/usr/lib/libSystem.B.dylib";
    constexpr std::size_t dylib_command = 28u + command_bytes;
    constexpr std::size_t dylib_name_offset = 24u;
    const std::size_t dylib_command_size =
        (dylib_name_offset + sizeof(dylib_name) + 3u) & ~std::size_t{3u};
    with_dylib.insert(with_dylib.begin() + static_cast<std::ptrdiff_t>(dylib_command),
                      dylib_command_size, 0u);
    put32(with_dylib, 16u, 4u);
    put32(with_dylib, 20u,
          static_cast<std::uint32_t>(command_bytes + dylib_command_size));
    put32(with_dylib, dylib_command, 0x80000018u); // LC_LOAD_WEAK_DYLIB
    put32(with_dylib, dylib_command + 4u,
          static_cast<std::uint32_t>(dylib_command_size));
    put32(with_dylib, dylib_command + 8u, dylib_name_offset);
    put32(with_dylib, dylib_command + 12u, 123u);
    put32(with_dylib, dylib_command + 16u, 0x00010002u);
    put32(with_dylib, dylib_command + 20u, 0x00010000u);
    for (std::size_t i = 0; i < sizeof(dylib_name); ++i) {
        with_dylib[dylib_command + dylib_name_offset + i] =
            static_cast<std::uint8_t>(dylib_name[i]);
    }
    assert(ikernel6::load_armv7_executable(with_dylib, image, error));
    assert(image.dependencies.size() == 1u);
    assert(image.dylib_dependencies.size() == 1u);
    assert(image.dylib_dependencies[0].install_name == "/usr/lib/libSystem.B.dylib");
    assert(image.dylib_dependencies[0].weak);
    assert(image.dylib_dependencies[0].timestamp == 123u);
    assert(image.dylib_dependencies[0].current_version == 0x00010002u);
    assert(image.dylib_dependencies[0].compatibility_version == 0x00010000u);

    // LC_DYLD_INFO records all five bounded metadata ranges without applying them.
    auto with_dyld_info = file;
    constexpr std::size_t dyld_command = 28u + 56u + 56u + 8u + 8u + 17u * 4u;
    constexpr std::size_t dyld_command_size = 48u;
    with_dyld_info.insert(
        with_dyld_info.begin() + static_cast<std::ptrdiff_t>(dyld_command),
        dyld_command_size, 0u);
    put32(with_dyld_info, 16u, 4u);
    put32(with_dyld_info, 20u,
          static_cast<std::uint32_t>(56u + 56u + 8u + 8u + 17u * 4u + dyld_command_size));
    put32(with_dyld_info, dyld_command, 0x80000022u); // LC_DYLD_INFO_ONLY
    put32(with_dyld_info, dyld_command + 4u, dyld_command_size);
    for (std::size_t field = 0; field < 5u; ++field) {
        put32(with_dyld_info, dyld_command + 8u + field * 8u, 0x1000u);
        put32(with_dyld_info, dyld_command + 12u + field * 8u, field == 0u ? 5u : 0u);
    }
    // SET_TYPE(pointer), SET_SEGMENT_AND_OFFSET(0, 0), DO_REBASE(1), DONE.
    with_dyld_info[0x1000u] = 0x11u;
    with_dyld_info[0x1001u] = 0x20u;
    with_dyld_info[0x1002u] = 0x00u;
    with_dyld_info[0x1003u] = 0x51u;
    with_dyld_info[0x1004u] = 0x00u;
    assert(ikernel6::load_armv7_executable(with_dyld_info, image, error));
    assert(image.has_dyld_info);
    assert(image.dyld_info.rebase.file_offset == 0x1000u);
    assert(image.dyld_info.rebase.size == 5u);
    assert(image.dyld_info.bind.file_offset == 0x1000u);
    assert(image.dyld_info.bind.size == 0u);
    assert(image.dyld_info.weak_bind.size == 0u);
    assert(image.dyld_info.lazy_bind.size == 0u);
    assert(image.dyld_info.export_trie.size == 0u);
    assert(image.rebase_actions.size() == 1u);
    assert(image.rebase_actions[0].type == ikernel6::DyldRebaseType::pointer);
    assert(image.rebase_actions[0].segment_index == 0u);
    assert(image.rebase_actions[0].segment_offset == 0u);

    // Exercise the remaining classic rebase stepping forms on file-backed targets.
    auto all_rebase_forms = with_dyld_info;
    all_rebase_forms.resize(0x1020u, 0u);
    put32(all_rebase_forms, 28u + 36u, 0x20u); // __TEXT filesize
    const std::uint8_t rebase_program[] = {
        0x11u,             // SET_TYPE(pointer)
        0x20u, 0x00u,      // SET_SEGMENT_AND_OFFSET(0, 0)
        0x51u,             // DO_REBASE_IMM_TIMES(1) -> 0
        0x31u, 0x00u,      // ADD_ADDR_ULEB(0)
        0x61u, 0x01u,      // DO_REBASE_ULEB_TIMES(1) -> 4
        0x41u,             // ADD_ADDR_IMM_SCALED(1) -> 12
        0x70u, 0x00u,      // DO_REBASE_ADD_ADDR_ULEB(0) -> 12
        0x81u, 0x01u, 0x00u, // DO_REBASE_ULEB_TIMES_SKIPPING_ULEB(1, 0) -> 16
        0x00u              // DONE
    };
    constexpr std::size_t rebase_program_size = sizeof(rebase_program);
    for (std::size_t i = 0; i < rebase_program_size; ++i) {
        all_rebase_forms[0x1000u + i] = rebase_program[i];
    }
    put32(all_rebase_forms, dyld_command + 12u,
          static_cast<std::uint32_t>(rebase_program_size));
    assert(ikernel6::load_armv7_executable(all_rebase_forms, image, error));
    assert(image.rebase_actions.size() == 4u);
    assert(image.rebase_actions[0].segment_offset == 0u);
    assert(image.rebase_actions[1].segment_offset == 4u);
    assert(image.rebase_actions[2].segment_offset == 12u);
    assert(image.rebase_actions[3].segment_offset == 16u);

    // Decode normal, weak and lazy dyld bind streams without resolving symbols.
    auto with_bind_streams = with_dyld_info;
    with_bind_streams.resize(0x1080u, 0u);
    put32(with_bind_streams, 28u + 36u, 0x80u); // __TEXT filesize
    put32(with_bind_streams, dyld_command + 12u, 0u); // no rebase stream
    const std::uint8_t bind_program[] = {
        0x41u, 'f', 'o', 'o', 0x00u, // SET_SYMBOL(foo, weak-import flag)
        0x51u,                       // SET_TYPE(pointer)
        0x11u,                       // SET_DYLIB_ORDINAL_IMM(1)
        0x61u, 0x7fu,                // SET_ADDEND(-1), SLEB128
        0x70u, 0x00u,                // SET_SEGMENT_AND_OFFSET(0, 0)
        0x90u,                       // DO_BIND -> 0
        0x80u, 0x04u,                // ADD_ADDR_ULEB(4) -> 8
        0xa0u, 0x04u,                // DO_BIND_ADD_ADDR_ULEB(4) -> 8
        0xb1u,                       // DO_BIND_ADD_ADDR_IMM_SCALED(1) -> 16
        0xc0u, 0x02u, 0x00u,         // DO_BIND_ULEB_TIMES_SKIPPING_ULEB(2, 0)
        0x00u                        // DONE
    };
    constexpr std::size_t bind_offset = 0x1020u;
    for (std::size_t i = 0; i < sizeof(bind_program); ++i) {
        with_bind_streams[bind_offset + i] = bind_program[i];
    }
    const std::uint8_t weak_bind_program[] = {
        0x4fu, 'b', 'a', 'r', 0x00u, // SET_SYMBOL(bar)
        0x3fu,                       // SET_DYLIB_SPECIAL_IMM(-1)
        0x70u, 0x00u,                // SET_SEGMENT_AND_OFFSET(0, 0)
        0x90u, 0x00u                 // DO_BIND, DONE
    };
    constexpr std::size_t weak_bind_offset = 0x1040u;
    for (std::size_t i = 0; i < sizeof(weak_bind_program); ++i) {
        with_bind_streams[weak_bind_offset + i] = weak_bind_program[i];
    }
    const std::uint8_t lazy_bind_program[] = {
        0x40u, 'b', 'a', 'z', 0x00u, // first lazy entry
        0x70u, 0x00u, 0x90u, 0x00u,
        0x40u, 'q', 'u', 'x', 0x00u, // second lazy entry after DONE reset
        0x70u, 0x04u, 0x90u, 0x00u
    };
    constexpr std::size_t lazy_bind_offset = 0x1060u;
    for (std::size_t i = 0; i < sizeof(lazy_bind_program); ++i) {
        with_bind_streams[lazy_bind_offset + i] = lazy_bind_program[i];
    }
    put32(with_bind_streams, dyld_command + 16u, bind_offset);
    put32(with_bind_streams, dyld_command + 20u, sizeof(bind_program));
    put32(with_bind_streams, dyld_command + 24u, weak_bind_offset);
    put32(with_bind_streams, dyld_command + 28u, sizeof(weak_bind_program));
    put32(with_bind_streams, dyld_command + 32u, lazy_bind_offset);
    put32(with_bind_streams, dyld_command + 36u, sizeof(lazy_bind_program));
    assert(ikernel6::load_armv7_executable(with_bind_streams, image, error));
    assert(image.bind_actions.size() == 5u);
    assert(image.bind_actions[0].symbol_name == "foo");
    assert(image.bind_actions[0].symbol_flags == 1u);
    assert(image.bind_actions[0].dylib_ordinal == 1);
    assert(image.bind_actions[0].addend == -1);
    assert(image.bind_actions[0].segment_offset == 0u);
    assert(image.bind_actions[1].segment_offset == 8u);
    assert(image.bind_actions[2].segment_offset == 16u);
    assert(image.bind_actions[3].segment_offset == 24u);
    assert(image.bind_actions[4].segment_offset == 28u);
    assert(image.weak_bind_actions.size() == 1u);
    assert(image.weak_bind_actions[0].symbol_name == "bar");
    assert(image.weak_bind_actions[0].dylib_ordinal == -1);
    assert(image.lazy_bind_actions.size() == 2u);
    assert(image.lazy_bind_actions[0].symbol_name == "baz");
    assert(image.lazy_bind_actions[0].segment_offset == 0u);
    assert(image.lazy_bind_actions[1].symbol_name == "qux");
    assert(image.lazy_bind_actions[1].segment_offset == 4u);

    auto truncated_bind_addend = with_bind_streams;
    truncated_bind_addend[bind_offset + 8u] = 0x80u; // SLEB128 continuation without a next byte.
    put32(truncated_bind_addend, dyld_command + 20u, 9u);
    assert(!ikernel6::load_armv7_executable(truncated_bind_addend, image, error));
    assert(error.code == ikernel6::ImageErrorCode::invalid_load_command);

    auto unsupported_threaded_bind = with_bind_streams;
    unsupported_threaded_bind[bind_offset] = 0xd0u;
    put32(unsupported_threaded_bind, dyld_command + 20u, 1u);
    assert(!ikernel6::load_armv7_executable(unsupported_threaded_bind, image, error));
    assert(error.code == ikernel6::ImageErrorCode::invalid_load_command);

    // dyld segment indices follow LC_SEGMENT command order, not VM-address order.
    // Move __TEXT above __DATA so address sorting would otherwise reverse them.
    auto reordered_segments = with_dyld_info;
    put32(reordered_segments, 28u + 24u, 0x4000u); // __TEXT vmaddr
    put32(reordered_segments, 28u + 56u + 24u, 0x1000u); // __DATA vmaddr
    constexpr std::size_t thread_pc_offset = 28u + 56u + 56u + 8u + 8u + 15u * 4u;
    put32(reordered_segments, thread_pc_offset, 0x4000u);
    assert(ikernel6::load_armv7_executable(reordered_segments, image, error));
    assert(image.segments.size() == 2u);
    assert(image.segments[0].name == "__TEXT");
    assert(image.segments[1].name == "__DATA");
    assert(image.rebase_actions.size() == 1u);
    assert(image.rebase_actions[0].segment_index == 0u);
    assert(image.rebase_actions[0].segment_offset == 0u);

    // Truncated ULEB128 and a target outside __TEXT are rejected.
    auto bad_rebase_uleb = with_dyld_info;
    bad_rebase_uleb[0x1000u] = 0x20u;
    bad_rebase_uleb[0x1001u] = 0x80u;
    put32(bad_rebase_uleb, dyld_command + 12u, 2u);
    assert(!ikernel6::load_armv7_executable(bad_rebase_uleb, image, error));
    assert(error.code == ikernel6::ImageErrorCode::invalid_load_command);

    auto bad_rebase_target = with_dyld_info;
    bad_rebase_target[0x1000u] = 0x11u;
    bad_rebase_target[0x1001u] = 0x20u;
    bad_rebase_target[0x1002u] = 0x80u;
    bad_rebase_target[0x1003u] = 0x20u; // ULEB128 0x1000, exactly past __TEXT.
    bad_rebase_target[0x1004u] = 0x51u;
    bad_rebase_target[0x1005u] = 0x00u;
    put32(bad_rebase_target, dyld_command + 12u, 6u);
    assert(!ikernel6::load_armv7_executable(bad_rebase_target, image, error));
    assert(error.code == ikernel6::ImageErrorCode::invalid_load_command);

    // MH_DYLINKER is rejected by default and accepted only for structural inspection.
    auto dyld = file;
    put32(dyld, 12u, 7u); // MH_DYLINKER
    put32(dyld, 16u, 2u); // two segment commands; no thread state
    put32(dyld, 20u, 56u + 56u);
    assert(!ikernel6::load_armv7_executable(dyld, image, error));
    assert(error.code == ikernel6::ImageErrorCode::unsupported_file_type);
    ikernel6::ImageLoadOptions inspect_options{};
    inspect_options.allow_dylinker_inspection = true;
    assert(ikernel6::load_armv7_executable(dyld, image, error, inspect_options));
    assert(image.file_type == 7u);
    assert(!image.has_initial_context && !image.has_entry_point);
    assert(image.segments.size() == 2u);
    assert(image.thread_command_count == 0u);
    assert(image.unix_thread_command_count == 0u);

    // MH_DYLINKER with ARM_THREAD_STATE must point into executable __TEXT.
    auto dyld_with_state = file;
    put32(dyld_with_state, 12u, 7u);
    assert(ikernel6::load_armv7_executable(
        dyld_with_state, image, error, inspect_options));
    assert(image.has_initial_context && image.has_entry_point);
    assert(image.initial_context.reg(15) == 0x1000u);
    assert(image.entry_address == image.initial_context.reg(15));
    assert(image.thread_states.size() == 1u);
    assert(image.thread_states[0].is_arm_thread_state);

    auto dyld_bad_pc = dyld_with_state;
    constexpr std::size_t dyld_thread_command = 28u + 56u + 56u;
    put32(dyld_bad_pc, dyld_thread_command + 16u + 15u * 4u, 0x3000u);
    assert(!ikernel6::load_armv7_executable(
        dyld_bad_pc, image, error, inspect_options));
    assert(error.code == ikernel6::ImageErrorCode::invalid_entry_point);
    assert(error.message.find("__TEXT") != std::string::npos);

    // Unsupported thread-state flavors must be reported, not accepted as an entry point.
    auto unsupported_state = file;
    put32(unsupported_state, 28u + 56u + 56u + 8u, 7u);
    assert(!ikernel6::load_armv7_executable(unsupported_state, image, error));
    assert(error.code == ikernel6::ImageErrorCode::missing_thread_state);
    assert(error.message.find("flavor=7") != std::string::npos);

    // A rejected image clears the output; reload the valid fixture before memory checks.
    assert(ikernel6::load_armv7_executable(file, image, error));
    assert(ikernel6::is_executable(image, 0x1000u));
    assert(!ikernel6::is_executable(image, 0x3000u));

    std::uint8_t code[4]{};
    assert(ikernel6::read_memory(image, 0x1000u, code, sizeof(code)));
    assert(code[0] == 0xaa && code[1] == 0xbb && code[2] == 0xcc && code[3] == 0xdd);

    std::uint32_t zero_fill = 1;
    assert(ikernel6::read_memory(image, 0x1004u, &zero_fill, sizeof(zero_fill)));
    assert(zero_fill == 0u);

    const std::uint32_t stored = 0x12345678u;
    std::uint32_t loaded = 0;
    assert(ikernel6::write_memory(image, 0x3000u, &stored, sizeof(stored)));
    assert(ikernel6::read_memory(image, 0x3000u, &loaded, sizeof(loaded)));
    assert(loaded == stored);
    assert(!ikernel6::write_memory(image, 0x1000u, &stored, sizeof(stored)));
    assert(!ikernel6::read_memory(image, 0x2fffu, &loaded, sizeof(loaded)));

    // An overlapping __DATA mapping must be rejected.
    auto overlapping = file;
    put32(overlapping, 28u + 56u + 24u, 0x1800u);
    assert(!ikernel6::load_armv7_executable(overlapping, image, error));
    assert(error.code == ikernel6::ImageErrorCode::overlapping_segments);

    // A truncated input and a wrong CPU are rejected without partial output.
    std::vector<std::uint8_t> short_file{0xce, 0xfa, 0xed};
    assert(!ikernel6::load_armv7_executable(short_file, image, error));
    assert(error.code == ikernel6::ImageErrorCode::truncated_file);
    assert(image.segments.empty());

    auto wrong_cpu = file;
    put32(wrong_cpu, 4u, 7u);
    assert(!ikernel6::load_armv7_executable(wrong_cpu, image, error));
    assert(error.code == ikernel6::ImageErrorCode::unsupported_architecture);

    return 0;
}
