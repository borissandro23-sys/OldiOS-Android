# OldiOS-Android

Experimental Android application and compatibility-runtime research for legacy iOS software.

## Android app

The initial Android app includes:
- IPSW catalog lookup by device identifier using firmware metadata.
- Download of firmware files only from Apple CDN hosts.
- File-size and SHA-1 verification when metadata provides those values.
- ZIP extraction into the app's private storage with path traversal and extraction-size checks.
- A best-effort GitHub Releases update check.

The app does not flash a physical device. IPSW ZIP extraction does not yet unpack or interpret inner DMG, AEA, APFS, kernelcache, or dyld formats. Those need dedicated parsers and extractors.

## Build the Android APK

GitHub Actions builds a debug APK on pushes and pull requests. Open the repository's Actions tab and download the `oldios-android-debug-apk` artifact.

To publish an APK from a specific branch, tag, or commit:
1. Open Actions.
2. Select **Android release APK**.
3. Choose **Run workflow**.
4. Enter the Git ref or commit SHA and a new release tag such as `v0.1.0`.

The workflow currently publishes a debug-signed APK for testing. A production release should use a separately managed signing key.

## Native Mach-O inspector

The C++ component is a read-only 32-bit Mach-O inspector. It parses metadata and selected load commands; it does not execute Mach-O code or emulate iOS APIs.

### Build in Termux

```sh
pkg install clang cmake
cmake -S . -B build
cmake --build build
./build/macho-inspect path/to/binary
```

Supported initial parsing:
- 32-bit Mach-O headers (`MH_MAGIC`, `MH_CIGAM`)
- ARM CPU type and subtype reporting
- Load-command bounds validation
- `LC_SEGMENT`, `LC_LOAD_DYLIB`, and `LC_ENCRYPTION_INFO`

The parser decodes file bytes explicitly rather than casting untrusted bytes to C++ structs.
