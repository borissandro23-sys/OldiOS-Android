#pragma once

#include "ikernel6/armv7_context.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ikernel6 {

// Mach VM protection bits used by 32-bit Darwin images.
constexpr std::uint32_t kVmProtRead = 0x1;
constexpr std::uint32_t kVmProtWrite = 0x2;
constexpr std::uint32_t kVmProtExecute = 0x4;

struct ImageLoadOptions {
    // Refuse an image whose mapped segments would allocate more than this amount.
    std::size_t max_mapped_bytes{256u * 1024u * 1024u};
    // ARMv6 apps can run on ARMv7 hardware, but their instruction set needs
    // separate runtime checks. Keep this explicit instead of silently accepting it.
    bool allow_armv6{true};
    // Permit MH_DYLINKER for structural inspection only.
    bool allow_dylinker_inspection{false};
    // Permit MH_DYLIB for structural inspection only; this does not resolve or map dependencies.
    bool allow_dylib_inspection{false};
};

enum class ImageErrorCode {
    none,
    truncated_file,
    unsupported_magic,
    unsupported_architecture,
    unsupported_file_type,
    invalid_header,
    invalid_load_command,
    invalid_segment,
    overlapping_segments,
    memory_limit_exceeded,
    missing_thread_state,
    invalid_entry_point
};

struct ImageLoadError {
    ImageErrorCode code{ImageErrorCode::none};
    std::string message;
};

struct LoadedSegment {
    std::string name;
    std::uint32_t vm_address{};
    std::uint32_t vm_size{};
    std::uint32_t file_offset{};
    std::uint32_t file_size{};
    std::uint32_t max_protection{};
    std::uint32_t initial_protection{};
    // Memory image of this segment. Bytes beyond file_size are zero-filled.
    // A segment with no initial protection and no file data is left unmapped.
    std::vector<std::uint8_t> bytes;
    bool mapped{};
};

struct ThreadStateInfo {
    std::uint32_t command{};
    std::uint32_t flavor{};
    std::uint32_t word_count{};
    bool is_arm_thread_state{};
};

struct DylibDependency {
    std::string install_name;
    std::uint32_t timestamp{};
    std::uint32_t current_version{};
    std::uint32_t compatibility_version{};
    bool weak{};
};

struct DyldDataRange {
    std::uint32_t file_offset{};
    std::uint32_t size{};
};

enum class DyldRebaseType : std::uint8_t {
    pointer = 1,
    text_absolute32 = 2,
    text_pcrel32 = 3
};

struct DyldRebaseAction {
    DyldRebaseType type{DyldRebaseType::pointer};
    std::uint32_t segment_index{};
    std::uint32_t segment_offset{};
};

struct DyldBindAction {
    DyldRebaseType type{DyldRebaseType::pointer};
    std::int32_t dylib_ordinal{};
    std::uint8_t symbol_flags{};
    std::string symbol_name;
    std::int64_t addend{};
    std::uint32_t segment_index{};
    std::uint32_t segment_offset{};
};

struct DyldInfoRanges {
    DyldDataRange rebase;
    DyldDataRange bind;
    DyldDataRange weak_bind;
    DyldDataRange lazy_bind;
    DyldDataRange export_trie;
};

struct LoadedImage {
    std::size_t thread_command_count{};
    std::size_t unix_thread_command_count{};
    bool has_lc_main{};
    std::uint64_t main_entryoff{};
    std::vector<ThreadStateInfo> thread_states;
    std::uint32_t cpu_type{};
    std::uint32_t cpu_subtype{};
    std::uint32_t file_type{};
    std::uint32_t flags{};
    std::vector<LoadedSegment> segments;
    std::string install_name; // LC_ID_DYLIB identity for MH_DYLIB images.
    std::vector<std::string> rpaths; // LC_RPATH entries used to expand @rpath dependencies.
    std::vector<std::string> dependencies; // Compatibility list of install names.
    std::vector<DylibDependency> dylib_dependencies;
    Armv7Context initial_context{};
    std::uint32_t entry_address{};
    bool has_initial_context{};
    bool has_entry_point{};
    std::uint64_t main_stack_size{};
    bool has_dyld_info{};
    DyldInfoRanges dyld_info{};
    // Validated rebase locations. The parser records actions but does not patch memory.
    std::vector<DyldRebaseAction> rebase_actions;
    // Bind records are inspection-only; no symbols are resolved or patched.
    std::vector<DyldBindAction> bind_actions;
    std::vector<DyldBindAction> weak_bind_actions;
    std::vector<DyldBindAction> lazy_bind_actions;
    bool requires_dyld{};
};

// Parses a 32-bit little-endian ARM Mach-O image and builds a validated
// segment map. MH_DYLINKER and MH_DYLIB are opt-in inspection-only types.
// This does not resolve dependencies, apply dyld rebases/binds, or execute code.
bool load_armv7_executable(const std::vector<std::uint8_t>& file,
                           LoadedImage& output,
                           ImageLoadError& error,
                           const ImageLoadOptions& options = {});

// Access guest bytes only through segment bounds and Mach VM protections.
bool read_memory(const LoadedImage& image,
                 std::uint32_t address,
                 void* destination,
                 std::size_t size) noexcept;

bool write_memory(LoadedImage& image,
                  std::uint32_t address,
                  const void* source,
                  std::size_t size) noexcept;

bool is_executable(const LoadedImage& image, std::uint32_t address) noexcept;

} // namespace ikernel6
