//! Rust firmware preparation primitives for OldiOS-Android.
//!
//! The first stage implements the iPhone4,1 firmware encrcdsa v2 path.
//! UDIF/BLKX and HFSX extraction are intentionally separate follow-up stages.

mod decrypt;

pub use decrypt::{decrypt_encrcdsa_v2, DecryptProgress};
