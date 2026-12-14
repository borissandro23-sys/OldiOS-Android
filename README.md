# OldiOS-Android

Experimental compatibility runtime research for legacy 32-bit iOS software.

## Current stage

The first component is a read-only 32-bit Mach-O inspector for ARM binaries. It parses file metadata and load commands; it does not execute Mach-O code, decrypt binaries, or emulate iOS APIs.

## Build (Termux)

```sh
pkg install clang cmake
cmake -S . -B build
cmake --build build
./build/macho-inspect path/to/binary
```

## Initial scope

- 32-bit Mach-O headers (`MH_MAGIC`, `MH_CIGAM`)
- ARM CPU type and subtype reporting
- Load-command bounds validation
- `LC_SEGMENT`, `LC_LOAD_DYLIB`, and `LC_ENCRYPTION_INFO`

The parser uses explicit byte decoding rather than casting untrusted file bytes to C++ structs.
