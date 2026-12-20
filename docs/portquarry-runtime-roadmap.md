# PortQuarry architecture study for OldiOS-Android

Status: research and implementation plan. This document does not claim that the features below are implemented.

## Target

OldiOS-Android targets iPhone4,1 / iOS 6.1.3 / build 10B329 (ARMv7). PortQuarry's inspected firmware loader currently accepts iOS 5.0 (9A334) and iOS 6.0 (10A403). Its runtime is a reference for architecture, not a drop-in binary or firmware compatibility layer.

## Existing OldiOS-Android state

- The Android app decrypts and extracts the iOS 6.1.3 root filesystem.
- `ikernel6_core` parses 32-bit little-endian ARM Mach-O images and validates load commands, segments, dependencies, and ARM thread-state metadata.
- `MH_DYLINKER` is accepted only in inspection mode.
- The ordinary process runner remains `MH_EXECUTE`-only and is optional desktop code using Unicorn; it is not part of the Android runtime.
- JNI currently exposes inspection functionality. It does not execute launchd, dyld, or SpringBoard.
- HFSX extraction and shared-cache audits provide input data, but do not implement dyld mapping, rebasing, binding, or Darwin process services.

## Current dyld inspection milestone

The Mach-O inspector now:
- preserves dylib install names, compatibility/current versions, and weak-load metadata;
- accepts MH_DYLIB in inspection mode and records its LC_ID_DYLIB identity;
- parses LC_RPATH and expands @rpath, @loader_path, and @executable_path into normalized guest RootFS path candidates;
- validates all five `LC_DYLD_INFO` data ranges;
- decodes classic rebase, bind, weak-bind, and lazy-bind opcode streams into bounded action records;
- validates ULEB128/SLEB128 operands, segment indexes, symbol termination, and target ranges;
- keeps segment indexes aligned with original `LC_SEGMENT` load-command order;
- reports the number of decoded rebase and bind actions through the JNI inspection report.

These records are inspection results. A RootFS dylib loader now tries the generated candidates through a caller-supplied file reader, resolves guest symbolic links with `VfsPathResolver`, and parses the first valid `MH_DYLIB`. A separate Java `DyldSharedCacheBackedReader` now reads guest virtual-address ranges directly through the legacy cache mapping table and inspects image headers/load-command boundaries without exporting standalone dylib files. This is a read-only cache-backed view, not a mapped guest process image. It does not recursively load dependencies, map images into a shared address space, apply relocations, resolve symbols, or execute dyld. Threaded bind opcodes are not supported yet.

## Direct Shared Cache access milestone\n\nThe Android UI has a read-only probe for an image stored in the original `dyld_shared_cache_armv7`. The reader validates the legacy ARMv7 cache header, mapping and image tables, translates virtual addresses to backing-file offsets, and reads across adjacent mappings. It checks the Mach-O header and load-command boundaries for the selected image. It does not reconstruct standalone Mach-O files, apply slide/rebase/bind operations, resolve symbols, or execute code.\n\n## Rootless environment architecture notes

The iDroid rootless-jailbreak design is useful as a separation-of-concerns reference. For OldiOS-Android, keep any future package/bootstrap environment inside the app's private storage and model it as a guest filesystem overlay. Keep package metadata, package installation, tweak injection, and SpringBoard lifecycle as separate subsystems. Do not treat Android root access as a requirement or attempt to modify Android system partitions. This is a future architecture direction only; no jailbreak bootstrap, package manager, tweak loader, or SpringBoard integration is implemented by this change.

## PortQuarry concepts worth studying

1. **Firmware model and path resolution** — keep the guest root read-only and resolve HFS symbolic links consistently. Adapt version/build validation for 10B329 rather than copying PortQuarry's 10A403 assumptions.
2. **Mach-O process construction** — map executable segments with their guest VM protections, construct a Darwin-compatible stack and auxiliary vectors, and start the dynamic linker when `LC_LOAD_DYLINKER` is present.
3. **dyld and shared cache** — implement image mapping, slide handling, rebases, binds, initializers, and the iOS 6 ARMv7 shared-cache layout. The current inspector is a validator, not a dyld implementation.
4. **Darwin syscall boundary** — create an explicit syscall dispatcher with documented implemented/unsupported calls, safe guest-memory validation, and tests. Do not copy syscall numbers or structures from another Darwin version without checking iOS 6 ARMv7 ABI.
5. **Mach IPC and services** — model ports, message validation, send/receive semantics, and only then add the bootstrap services required by launchd and SpringBoard.
6. **Display and input** — connect a guest window-server/UIKit rendering path to Android surfaces after the process and IPC foundations work.

## Proposed stages

### P0 — baseline and compatibility inventory
- Pin the PortQuarry revision used for each comparison.
- Inventory its module boundaries and license headers before considering code reuse.
- Compare its supported build assumptions with the 10B329 root filesystem.
- Add a small compatibility matrix for binaries and required frameworks.

### P1 — execution foundation
- Define a runtime interface separate from the current inspection API.
- Add a bounded ARMv7 execution backend suitable for Android (not the optional desktop-only Unicorn target).
- Validate segment mapping, guest memory permissions, stack setup, signals/exceptions, and thread context with synthetic tests.
- Keep `MH_DYLINKER` inspection-only until the runtime can safely start it.

### P2 — dynamic linker
- Parse the exact iOS 6 dyld load commands and shared-cache metadata found in 10B329.
- Implement bounded image mapping and relocation/binding in small independently tested pieces.
- Resolve dependencies against the extracted firmware tree and shared cache.
- Report missing images/symbols explicitly; do not silently substitute host libraries.

### P3 — Darwin process and IPC services
- Add the minimal BSD syscall set discovered from launchd/dyld traces.
- Add Mach port and message primitives with strict bounds and ABI tests.
- Implement bootstrap/service registration only as required by observed launch dependencies.

### P4 — launch chain
- Establish a minimal process start test, then dyld, then launchd, then required daemons, and only then SpringBoard.
- Capture a compact diagnostic report at each boundary, including the first unsupported syscall or Mach message.
- Do not label SpringBoard as supported until it renders and accepts input on the target Android device.

## Reuse and licensing

PortQuarry is GPL-3.0-or-later according to its repository license. Before copying source code, review the exact file's license headers and assess whether GPL obligations are compatible with OldiOS-Android's distribution. Prefer an independent implementation from documented behavior when compatibility is the goal. This document records architectural observations only; it copies no PortQuarry source code.

## Immediate next task

Connect the new `DylibFileReader` to the Android app's extracted RootFS directory through a bounded, read-only JNI bridge. Then add recursive dependency-graph discovery with cycle detection and a compact report of found/missing images. Keep image mapping, rebasing, binding, and execution as separate later milestones.
