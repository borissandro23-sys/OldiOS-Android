# OldiOS fwprep (Rust)

This crate is the first isolated Rust stage for firmware preparation.

## Stage 1: encrcdsa v2

```rust
use oldios_fwprep::decrypt_encrcdsa_v2;
use std::path::Path;

decrypt_encrcdsa_v2(
    Path::new("048-2613-005.dmg"),
    Path::new("048-2613-005.decrypted.dmg"),
    &firmware_key_36_bytes,
    None,
)?;
```

The decryptor accepts a standalone encrypted DMG and the 36-byte firmware key
material (AES-128 + HMAC-SHA1). It streams data in 1 MiB I/O buffers, validates
the encrcdsa header and key-table ranges, and checks the resulting UDIF
`koly` trailer. Partial output is deleted after an error.

## Next stages

1. UDIF/BLKX virtual-disk reader with bounded decompression cache.
2. HFSX catalog/extents/resource-fork extraction.
3. JNI bridge and Android progress/report integration.

The crate is not wired into the APK yet. Java remains the active implementation
until Rust parity tests and Android ABI builds pass.
