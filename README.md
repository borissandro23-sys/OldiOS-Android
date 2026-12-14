# OldiOS-Android

Experimental Android application and compatibility-runtime research for legacy iOS software.

## Android app

The initial Android app includes:
- IPSW catalog lookup by device identifier using firmware metadata.
- Download of firmware files only from Apple CDN hosts.
- File-size and SHA-1 verification when metadata provides those values.
- ZIP extraction into the app's private storage with path traversal and extraction-size checks.
- Legacy VFDecrypt v1 root-filesystem DMG decryption for iPhone4,1 / iOS 6.1.3 / build 10B329, using the published 36-byte AES-128 + HMAC-SHA1 key material.
- A best-effort GitHub Releases update check.

The app does not flash a physical device. The firmware screen can extract the IPSW ZIP and decrypt the matching legacy rootfs DMG for iPhone4,1 / build 10B329. Decryption produces a DMG image; mounting/parsing its HFS+ filesystem and extracting `/Applications`, Frameworks, and dyld caches are separate stages and are not implemented yet. AEA and APFS support are also not implemented.

## Build the Android APK

GitHub Actions builds a debug APK on pushes and pull requests. Open the repository's Actions tab and download the build artifact.

The workflow currently publishes a debug-signed APK for testing. A production release should use a separately managed signing key.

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
