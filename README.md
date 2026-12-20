# OldiOS-Android

Experimental Android application and compatibility-runtime research for legacy iOS software, currently focused on iOS 6.1.3 (iPhone4,1 / iPhone 4S, build 10B329).

## Android application

The app currently provides:
- IPSW catalog lookup by device identifier using firmware metadata.
- Firmware downloads restricted to Apple CDN hosts.
- File-size and SHA-1 verification when firmware metadata provides those values.
- ZIP extraction into app-private storage with path-traversal and extraction-size checks.
- Legacy VFDecrypt v1 root-filesystem DMG decryption for iPhone4,1 / iOS 6.1.3 / build 10B329.
- UDIF/BLKX inspection and read-only HFSX/HFS+ Catalog and data-fork extraction.
- RootFS inspection, focused ARM Mach-O audits for launchd, dyld, SpringBoard and core system libraries, legacy iOS 6 dyld shared-cache image-table validation, symbolic-link classification against cached image paths, HFSX Catalog-to-extracted critical Data Fork/extent comparison with SHA-256, and diagnostic report copying.
- A best-effort GitHub Releases update check.

The app does not flash or modify a physical iPhone. Firmware processing takes place in the app's private storage.

## Runtime architecture roadmap

A research plan comparing PortQuarry's ARMv7/Darwin runtime architecture with the current iOS 6.1.3 work is available in [docs/portquarry-runtime-roadmap.md](docs/portquarry-runtime-roadmap.md). This is a roadmap only; dyld execution, Darwin process services, and SpringBoard launch are not yet implemented.

## iOS 6.1.3 RootFS extraction

The current extraction work targets the decrypted root filesystem image `048-2613-005.decrypted.dmg`.

Implemented in the HFSX extraction path:
- UDIF trailer and BLKX run validation.
- HFSX volume-header and allocation geometry checks.
- Extents Overflow, Catalog, and read-only Attributes B-tree parsing.
- Catalog folder/file records and data-fork extent resolution.
- Data-fork extraction with size and path-boundary checks.
- Per-file SHA-256 verification: hash source bytes during extraction, read each staged file back, compare hashes, and write `.oldios-integrity.tsv`.
- Critical-file Catalog sidecar `.oldios-critical-forks.tsv` with CNID, parent CNID, logical size, total blocks, inline/resolved extents; RootFS Inspector compares these values with extracted file sizes and SHA-256.
- HFS symbolic-link target collection in a sidecar manifest.
- Catalog audits for selected symbolic-link targets, basename matches elsewhere in the Catalog, component-by-component tracing of missing target paths by parent CNID, and raw Catalog record samples.
- HFS+ hard-link diagnostics that inspect the root metadata directory, its direct child records, `iNode[reference]` entries, and Finder `hlnk` / `hfs+` signatures.
- Grouped reporting of file `fileMode`, Finder type/creator, and `special` values.
- Parsing and grouped auditing of folder BSD metadata (`ownerID`, `groupID`, flags, `fileMode`, and `special`).
- Cross-checking Catalog record types against BSD `fileMode`, with grouped `ownerID`/`groupID` distributions and `special` values reported separately for folders, regular files, and symbolic links.
- RootFS structure auditing for CNID uniqueness, root-folder identity, parent references, resolved Catalog paths, duplicate sibling names, and symbolic-link manifest coverage.

The current extractor has known limits:
- Extended attributes and Finder metadata are not restored. The three critical Resource Fork payloads (`launchd`, `dyld`, `SpringBoard`) are now extracted separately and audited by byte length, SHA-256, header bytes, and extent coverage. A conservative `decmpfs` type-4 decoder now probes the Resource Manager data area, validates chunk tables and Zlib/raw chunks, and publishes output only after size, SHA-256, and 32-bit ARM Mach-O header checks pass. Version 0.4.22 fixed unsigned 32-bit Mach-O magic parsing. Version 0.4.23 adds diagnostic details when the iKernel-6 loader cannot find an ARM thread state: it reports the `LC_THREAD` / `LC_UNIXTHREAD` command counts and each parsed state flavor and word count. Version 0.4.24 keeps that audit data on successful loads too, so the Android report always shows `LC_THREAD`, `LC_UNIXTHREAD`, `LC_MAIN`, every thread-state flavor/word count, and ARM PC/SP when an ARM thread state is present. The existing **Скопировать отчёт** button copies the expanded report. The `MH_EXECUTE` process loader still requires a valid ARM thread state or a validated `LC_MAIN` entry point. The iKernel-6 inspector now accepts ARM `MH_DYLINKER` (dyld) only in explicit inspection mode: it validates mapped segments and load-command metadata without inventing a thread context or entry point. The ordinary process runner continues to reject non-`MH_EXECUTE` images, so this is not yet dyld execution support. The device report confirmed the decoded headers: `CE FA ED FE` is the little-endian 32-bit Mach-O magic, CPU type 12 (ARM), subtype 9 (ARMv7), with `MH_EXECUTE` for launchd/SpringBoard and `MH_DYLINKER` for dyld. The previous probe rejected these valid headers because Java sign-extended the 32-bit magic when converting it to `long`. The decoder now converts it with `Integer.toUnsignedLong()` before comparing. Successful header validation still does not prove that the complete executable or its dependencies are valid.
- Extended attributes and Finder metadata are not restored.
- Original owner/group IDs and POSIX permissions are not applied to extracted Android files.
- HFS symbolic links are recorded and resolved virtually by the inspector; native filesystem symlinks are not created.
- Hard-link auditing is diagnostic. It does not yet materialize hard links or prove that every hard-link target is valid.
- A file's presence in the extracted tree does not prove that it is a valid executable or compatible with Android.

The RootFS extraction and audit work is experimental. A successful extraction means the parsed data forks were written with the expected lengths; it does not mean that iOS can boot or that SpringBoard can run.

### Compact HFSX extraction reports

The extraction screen now returns a short summary by default: extracted file and folder counts, SHA-256 read-back result, bytes written, and the full-report filename. The detailed HFSX Catalog, Attributes B-tree, symlink, metadata, and hard-link audits are saved to `.oldios-full-extraction-report.txt` inside the extracted RootFS directory. Use **Copy full HFSX report** only when detailed diagnostics are needed. Re-running the full extraction is not required just to retrieve the report.

### Stage 4.4.2 — critical Resource Fork extraction

The HFSX extractor writes the Resource Forks for `launchd` (CNID 52564), `dyld` (CNID 51721), and `SpringBoard` (CNID 45110) to the app external media directory:

```text
Android/media/sys.borissandro23.oldios/ResourceForks/
```

The audit is saved under `Android/media/sys.borissandro23.oldios/Reports/oldios-resource-fork-report.txt`. It records the actual output path, byte length, SHA-256, first 32 bytes, resolved extents, and save verification. If Android does not provide a writable app media directory, the app falls back to its private files directory and reports that actual path. The RootFS itself remains in app-private storage.

The extractor preserves raw Resource Fork bytes. In 0.4.20, use **Check and decode decmpfs Type 4** on the firmware screen. The decoder reads the three existing `.resource` files without repeating HFSX extraction, validates the Resource Manager header and expected chunk count (3 / 3 / 43), tries bounded chunk-offset interpretations, and validates each Zlib or marked raw chunk. Version 0.4.21 adds the first 64 decoded bytes and parsed Mach-O header fields to the report; it also checks the expected file type separately for launchd/SpringBoard (`MH_EXECUTE`) and dyld (`MH_DYLINKER`). Output is written only after full validation to `Android/media/sys.borissandro23.oldios/Recovered/`; the short report is saved to `Android/media/sys.borissandro23.oldios/Reports/oldios-decmpfs-type4-report.txt`. If the app is using its private fallback directory, `Recovered` and `Reports` are created beside `ResourceForks`. A failed layout probe leaves no recovered executable. Successful decoding still does not mean the binary can run on Android; SpringBoard launch is not yet supported.

### Stage 4.4.3 — decmpfs Type 4 decoding\n\nThe decoder works from the previously extracted Resource Fork files and does not repeat IPSW, DMG, or HFSX extraction. It validates the Resource Manager header, bounded resource-data item, expected number of 64 KiB output chunks, chunk ranges, decompression completion, total uncompressed length, SHA-256 read-back, and 32-bit ARM `MH_EXECUTE` header. Candidate chunk-offset bases are accepted only when every chunk validates. If no candidate passes, the report records the failure and no output executable is published. This is an experimental parser and must be checked against the actual device output before treating recovered binaries as authoritative.\n\n### Stage 4.4.1 — HFSX Attributes B-tree audit

The extractor reads the Attributes Fork (special file CNID 8), resolves its extents through the Extents Overflow file, and audits attribute records for `launchd` (CNID 52564), `dyld` (CNID 51721), and `SpringBoard` (CNID 45110). The `com.apple.decmpfs` header's numeric fields are decoded as little-endian values. The audit also reads each target's Resource Fork descriptor from its Catalog File record and resolves its extents through the Extents Overflow file. It reports Resource Fork sizes and extents but does not yet extract or decompress the payload.

### Stage 4.4 — focused Mach-O audit

The Android RootFS inspector checks the extracted `launchd`, `dyld`, `SpringBoard`, `IOKit`, `System`, `libSystem.B.dylib`, `CoreFoundation`, `UIKit`, and `QuartzCore` binaries. For each target it reports whether the path resolves, file size, Mach-O magic, CPU architecture, file type, and `LC_ENCRYPTION_INFO` / `cryptid` when present. FAT/FAT64 files are inspected through a supported ARM slice (ARMv7 preferred, ARMv6 and ARMv7s as fallbacks).

The inspector also checks the legacy iOS 6 cache at `System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7`. It validates the `dyld_v1` ARMv7 magic, mapping table bounds, image table bounds, and each image path offset. It reports cache size, mapping/image counts, and SHA-256. Framework lookup accepts both the public framework symlink path and its `Versions/A`, `Versions/B`, or `Versions/Current` binary path; it avoids appending a second `Versions/A` segment when the requested path is already versioned. A missing filesystem path is classified as `IN_SHARED_CACHE` only when its matching image path appears in the parsed cache image table. Directory and utility targets remain ordinary filesystem checks.

The firmware screen now includes **Извлечь dyld Shared Cache**. It reads the app-private cache at `files/firmware/rootfs-extracted/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7` and writes reconstructed images under `Android/media/sys.borissandro23.oldios/SharedCache/Extracted/`, preserving each image's guest path. It writes `manifest.json` (index, guest path, load address, output size, SHA-256) and `errors.log` beside `Extracted`. The original cache is read-only and remains in app-private storage. The existing `Libraries/` exporter is unchanged.

The extractor rebuilds 32-bit ARM Mach-O segment file offsets and selected legacy `__LINKEDIT` data, validates cache tables and output paths, and publishes each image through a temporary file. It is an experimental iOS 6 legacy-cache parser. Images that use unsupported or unexpected link-edit layouts are recorded in `errors.log`; a successful write is not a guarantee that every relocation or symbol reference is independently executable. Extracted images are inspection inputs only; no guest code is run.

This cache audit inventories image paths and validates their headers/load-command structure. Extraction reconstructs standalone files from cache mappings; it does not apply rebases/binds, resolve symbols, or execute cached Mach-O images.

This is a read-only file-format audit. A valid Mach-O header does not prove that the binary's dependencies resolve, that all required resources were extracted, or that the binary can execute in the Android environment. Stage 4.5 dependency resolution remains a separate check.

## Project roadmap: 9 stages

The project is organized into nine stages. The planned final milestone is **Stage 9**, followed by the stable **1.0.0** release.

1. **Project foundation** — Android app structure, native build, diagnostics, and development workflow.
2. **Firmware acquisition** — device/firmware selection, Apple CDN download, and archive verification.
3. **Firmware image processing** — VFDecrypt, UDIF/BLKX inspection, and HFSX volume access.
4. **RootFS integrity** — Catalog validation, symbolic links, hard links/CNID, metadata checks, and final extraction integrity.
5. **ARM/Mach-O loading** — image validation, segment mapping, relocations, and dependency inventory.
6. **ARM execution runtime** — CPU execution, trap handling, memory model, and controlled syscall dispatch.
7. **Darwin system services** — process basics, file operations, IPC foundations, and required kernel-facing interfaces.
8. **iOS user-space compatibility** — dyld and the required Objective-C/Foundation/UIKit-related runtime layers.
9. **System UI and release readiness** — SpringBoard research/integration, end-to-end testing, documentation, and stable 1.0.0 release assessment.

Stages describe project milestones, not guaranteed compatibility. Each stage must pass its own tests before being marked complete. The order and scope may be refined as technical findings emerge.

### Versioning

- Current development version: **0.4.23**.
- All development builds before the stable release use the **0.x.y** version series and are marked **Pre-release**.
- Stage 4 development continues with patch releases such as 0.4.12 and later.
- **1.0.0** is reserved for the stable release after Stage 9 acceptance criteria and end-to-end tests are met.

## Build the Android APK

GitHub Actions builds a debug APK on pushes and pull requests. Open the repository's Actions tab and download the `oldios-android-apk` artifact. Non-PR builds also publish a GitHub Pre-release.

The APK is signed with a test debug key and is intended for development and testing. A production release should use a separately managed signing key.

## Native Mach-O inspector

The C++ component is a read-only 32-bit Mach-O inspector. It parses metadata and selected load commands; it does not execute Mach-O code or emulate iOS APIs.

### Build in Termux

```sh
pkg install clang cmake
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
./build/macho-inspect path/to/binary
```

Supported initial parsing:
- 32-bit Mach-O headers (`MH_MAGIC`, `MH_CIGAM`)
- ARM CPU type and subtype reporting
- Load-command bounds validation
- `LC_SEGMENT`, `LC_LOAD_DYLIB`, and `LC_ENCRYPTION_INFO`

The parser decodes file bytes explicitly rather than casting untrusted bytes to C++ structs.

## Experimental ikernel-6 core

The target is the 32-bit Darwin user-space ABI used by iOS 6.1.3 on ARMv7 devices. The core is being built as separate, testable layers.

### Implemented

**ARM/Thumb trap decoding**
- Stores all 16 ARM general-purpose registers and CPSR.
- Recognizes ARM and Thumb SVC instructions.
- Identifies Darwin's SVC immediate `0x80`.
- Extracts the syscall number from `r12` and arguments from `r0-r6`.
- Applies the Darwin carry-flag error convention to a saved context.

**ARM Mach-O image mapping stage**
- Accepts little-endian 32-bit ARM `MH_EXECUTE` images, including ARMv6 app binaries that can run on ARMv7 hardware.
- Validates load-command sizes, segment file ranges, virtual-address overflow, segment protections, and overlapping mappings.
- Creates a bounded in-memory image for each mapped segment and zero-fills the part beyond the file-backed bytes.
- Reads the initial ARM register state from `LC_UNIXTHREAD` / `LC_THREAD`.
- Records loaded dylib names and validates `LC_DYLD_INFO` metadata ranges.
- Enforces a default 256 MiB mapped-image limit.

### CPU execution layer (experimental, optional)

`ikernel6_runner` uses [Unicorn Engine](https://www.unicorn-engine.org/) when a compatible library is supplied through `UNICORN_ROOT`. It maps a validated ARM Mach-O image into an emulated 32-bit ARM CPU and dispatches Darwin `svc #0x80` through the existing trap decoder.

Implemented calls:
- `exit`
- `write` to fd 1/2, captured in memory without host file access
- `getpid`
- Other calls return Darwin `ENOSYS`, or stop when configured to do so

Execution has an instruction limit, a bounded default guest stack, and memory-protection checks. The runner is currently a separate native/desktop component. It is not linked into the Android JNI library, and it does not provide dyld, Mach IPC, Objective-C, Foundation, UIKit, IOKit, or a complete iOS process environment. It does not boot iOS.

### Build with Unicorn

```sh
cmake -S . -B build -DUNICORN_ROOT=/path/to/unicorn/prefix
cmake --build build
ctest --test-dir build --output-on-failure
```

If Unicorn is not found, CMake disables `ikernel6_runner` and continues building the inspector, core, and existing tests.
