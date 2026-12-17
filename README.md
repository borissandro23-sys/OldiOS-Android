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
- RootFS inspection, Mach-O inventory, symbolic-link manifest checks, and diagnostic report copying.
- A best-effort GitHub Releases update check.

The app does not flash or modify a physical iPhone. Firmware processing takes place in the app's private storage.

## iOS 6.1.3 RootFS extraction

The current extraction work targets the decrypted root filesystem image `048-2613-005.decrypted.dmg`.

Implemented in the HFSX extraction path:
- UDIF trailer and BLKX run validation.
- HFSX volume-header and allocation geometry checks.
- Extents Overflow and Catalog B-tree parsing.
- Catalog folder/file records and data-fork extent resolution.
- Data-fork extraction with size and path-boundary checks.
- HFS symbolic-link target collection in a sidecar manifest.
- Catalog audits for selected symbolic-link targets and raw Catalog record samples.
- Preliminary HFS+ hard-link metadata auditing using the root metadata directory name, `iNode[reference]` entries, and Finder `hlnk` / `hfs+` signatures.

The current extractor has known limits:
- Resource forks are not extracted.
- Extended attributes and Finder metadata are not restored.
- Original owner/group IDs and POSIX permissions are not applied to extracted Android files.
- HFS symbolic links are recorded and resolved virtually by the inspector; native filesystem symlinks are not created.
- Hard-link auditing is diagnostic. It does not yet materialize hard links or prove that every hard-link target is valid.
- A file's presence in the extracted tree does not prove that it is a valid executable or compatible with Android.

The RootFS extraction and audit work is experimental. A successful extraction means the parsed data forks were written with the expected lengths; it does not mean that iOS can boot or that SpringBoard can run.

## Stage 4: RootFS integrity work

Stage 4 is in progress. Its current work areas are:
1. HFSX Catalog B-tree validation.
2. Symbolic-link inventory and virtual resolution.
3. Missing symbolic-link target checks against the source Catalog.
4. HFS+ hard-link and CNID relationship checks.
5. Owner, group, mode, Finder information, and special-field validation.
6. RootFS metadata and link restoration.
7. Final RootFS integrity checks.

The audit distinguishes observed Catalog data from conclusions. In particular, a nonzero `special` field alone is not treated as proof of a hard link.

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
