use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

type HmacSha1 = Hmac<Sha1>;

const HEADER_MIN: usize = 0x4c;
const MAX_BLOCK_SIZE: u64 = 1024 * 1024;
const IO_BUFFER_SIZE: usize = 1024 * 1024;

/// Progress callback values are encrypted payload bytes processed and total bytes.
pub type DecryptProgress<'a> = Option<&'a mut dyn FnMut(u64, u64)>;

/// Decrypts a standalone encrcdsa v2 DMG using the 36-byte firmware key material
/// (16-byte AES key followed by 20-byte HMAC-SHA1 key).
///
/// The payload is streamed in bounded chunks. No full-size intermediate plaintext
/// buffer is created. On any failure, a partial output file is removed.
pub fn decrypt_encrcdsa_v2(
    input: &Path,
    output: &Path,
    key_material: &[u8],
    mut progress: DecryptProgress<'_>,
) -> io::Result<()> {
    let result = decrypt_inner(input, output, key_material, &mut progress);
    if result.is_err() {
        let _ = fs::remove_file(output);
    }
    result
}

fn decrypt_inner(
    input: &Path,
    output: &Path,
    key_material: &[u8],
    progress: &mut DecryptProgress<'_>,
) -> io::Result<()> {
    if key_material.len() != 36 {
        return Err(invalid("firmware key must contain 36 bytes (AES-128 + HMAC-SHA1)"));
    }
    if input == output || (output.exists() && fs::canonicalize(input).ok() == fs::canonicalize(output).ok()) {
        return Err(invalid("input and output must be different files"));
    }

    let mut source = File::open(input)?;
    let input_len = source.metadata()?.len();
    if input_len < HEADER_MIN as u64 {
        return Err(invalid("file is shorter than the encrcdsa v2 header"));
    }

    let mut header = [0u8; HEADER_MIN];
    source.read_exact(&mut header)?;
    if &header[..8] != b"encrcdsa" {
        return Err(invalid("encrcdsa signature not found"));
    }

    let version = be_u32(&header, 0x08)?;
    let iv_size = be_u32(&header, 0x0c)?;
    let mode = be_u32(&header, 0x10)?;
    let algorithm = be_u32(&header, 0x14)?;
    let key_bits = be_u32(&header, 0x18)?;
    let iv_key_algorithm = be_u32(&header, 0x1c)?;
    let iv_key_bits = be_u32(&header, 0x20)?;
    let block_size = be_u32(&header, 0x34)? as u64;
    let data_size = be_u64(&header, 0x38)?;
    let data_offset = be_u64(&header, 0x40)?;
    let key_count = be_u32(&header, 0x48)?;

    if (version, iv_size, mode, algorithm, key_bits, iv_key_algorithm, iv_key_bits)
        != (2, 16, 5, 0x8000_0001, 128, 0x5b, 160)
    {
        return Err(invalid("unsupported encrcdsa v2 encryption parameters"));
    }
    if block_size < 16 || block_size > MAX_BLOCK_SIZE || block_size % 16 != 0 {
        return Err(invalid("invalid encrcdsa payload block size"));
    }
    if key_count == 0 || key_count > 64
        || (HEADER_MIN as u64).checked_add(u64::from(key_count) * 20).is_none()
        || HEADER_MIN as u64 + u64::from(key_count) * 20 > input_len
    {
        return Err(invalid("invalid encrcdsa key table"));
    }

    for index in 0..key_count as usize {
        source.seek(SeekFrom::Start(HEADER_MIN as u64 + index as u64 * 20))?;
        let mut entry = [0u8; 20];
        source.read_exact(&mut entry)?;
        let record_offset = be_u64(&entry, 4)?;
        let record_size = be_u64(&entry, 12)?;
        if record_offset > input_len || record_size > input_len - record_offset {
            return Err(invalid("encrcdsa key-table record is outside the input file"));
        }
    }

    let key_table_end = HEADER_MIN as u64 + u64::from(key_count) * 20;
    if data_size == 0 || data_offset < key_table_end || data_offset > input_len {
        return Err(invalid("invalid encrcdsa encrypted data range"));
    }
    let block_count = (data_size - 1) / block_size + 1;
    if block_count > u64::from(u32::MAX) + 1 {
        return Err(invalid("encrcdsa block counter exceeds the supported 32-bit range"));
    }
    let encrypted_len = block_count.checked_mul(block_size)
        .ok_or_else(|| invalid("encrypted payload length overflow"))?;
    if encrypted_len > input_len - data_offset {
        return Err(invalid("last encrypted block extends beyond the input file"));
    }

    let aes = Aes128::new_from_slice(&key_material[..16])
        .map_err(|_| invalid("invalid AES key"))?;
    let mut mac = <HmacSha1 as Mac>::new_from_slice(&key_material[16..])
        .map_err(|_| invalid("invalid HMAC key"))?;

    source.seek(SeekFrom::Start(data_offset))?;
    let mut reader = BufReader::with_capacity(IO_BUFFER_SIZE, source);
    let output_file = File::create(output)?;
    let mut writer = BufWriter::with_capacity(IO_BUFFER_SIZE, output_file);
    let mut encrypted = vec![0u8; block_size as usize];
    let mut plain = vec![0u8; block_size as usize];
    let mut counter = [0u8; 4];

    for block_index in 0..block_count {
        reader.read_exact(&mut encrypted)?;
        counter.copy_from_slice(&(block_index as u32).to_be_bytes());
        mac.update(&counter);
        let digest = mac.finalize_reset().into_bytes();
        let mut previous = [0u8; 16];
        previous.copy_from_slice(&digest[..16]);

        for offset in (0..encrypted.len()).step_by(16) {
            let cipher_block = &encrypted[offset..offset + 16];
            let mut block = Block::<Aes128>::clone_from_slice(cipher_block);
            aes.decrypt_block(&mut block);
            for i in 0..16 {
                plain[offset + i] = block[i] ^ previous[i];
            }
            previous.copy_from_slice(cipher_block);
        }

        let plain_len = (data_size - block_index * block_size).min(block_size) as usize;
        writer.write_all(&plain[..plain_len])?;

        if let Some(callback) = progress.as_deref_mut() {
            callback(((block_index + 1) * block_size).min(encrypted_len), encrypted_len);
        }
    }
    writer.flush()?;
    drop(writer);

    let output_len = data_size;
    if output_len < 512 {
        return Err(invalid("decrypted image is too short to contain a UDIF trailer"));
    }
    let mut check = File::open(output)?;
    check.seek(SeekFrom::End(-512))?;
    let mut trailer_magic = [0u8; 4];
    check.read_exact(&mut trailer_magic)?;
    if &trailer_magic != b"koly" {
        return Err(invalid("decrypted output has no UDIF koly trailer; key may be incorrect"));
    }
    Ok(())
}

fn be_u32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    let slice = bytes.get(offset..offset + 4)
        .ok_or_else(|| invalid("truncated big-endian u32"))?;
    Ok(u32::from_be_bytes(slice.try_into().unwrap()))
}

fn be_u64(bytes: &[u8], offset: usize) -> io::Result<u64> {
    let slice = bytes.get(offset..offset + 8)
        .ok_or_else(|| invalid("truncated big-endian u64"))?;
    let value = u64::from_be_bytes(slice.try_into().unwrap());
    if value > i64::MAX as u64 {
        return Err(invalid("integer exceeds supported file offset range"));
    }
    Ok(value)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_file(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "oldios-fwprep-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    #[test]
    fn decrypts_encrcdsa_v2_payload_and_checks_koly() {
        let input = temp_file("input");
        let output = temp_file("output");
        let mut key = [0u8; 36];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
        }

        let mut plain = vec![0u8; 512];
        plain[508..512].copy_from_slice(b"koly");
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&key[16..]).unwrap();
        mac.update(&0u32.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let mut previous = [0u8; 16];
        previous.copy_from_slice(&digest[..16]);
        let aes = Aes128::new_from_slice(&key[..16]).unwrap();
        let mut encrypted = vec![0u8; plain.len()];
        for offset in (0..plain.len()).step_by(16) {
            let mut block = Block::<Aes128>::clone_from_slice(&plain[offset..offset + 16]);
            for i in 0..16 { block[i] ^= previous[i]; }
            aes.encrypt_block(&mut block);
            encrypted[offset..offset + 16].copy_from_slice(&block);
            previous.copy_from_slice(&block);
        }

        let mut container = vec![0u8; HEADER_MIN + 20];
        container[..8].copy_from_slice(b"encrcdsa");
        put_u32(&mut container, 0x08, 2);
        put_u32(&mut container, 0x0c, 16);
        put_u32(&mut container, 0x10, 5);
        put_u32(&mut container, 0x14, 0x8000_0001);
        put_u32(&mut container, 0x18, 128);
        put_u32(&mut container, 0x1c, 0x5b);
        put_u32(&mut container, 0x20, 160);
        put_u32(&mut container, 0x34, 512);
        put_u64(&mut container, 0x38, 512);
        put_u64(&mut container, 0x40, (HEADER_MIN + 20) as u64);
        put_u32(&mut container, 0x48, 1);
        container.extend_from_slice(&encrypted);
        fs::write(&input, container).unwrap();

        decrypt_encrcdsa_v2(&input, &output, &key, None).unwrap();
        assert_eq!(fs::read(&output).unwrap(), plain);
        let _ = fs::remove_file(input);
        let _ = fs::remove_file(output);
    }

    #[test]
    fn rejects_wrong_signature_and_removes_partial_output() {
        let input = temp_file("bad-input");
        let output = temp_file("bad-output");
        fs::write(&input, [0u8; HEADER_MIN]).unwrap();
        let error = decrypt_encrcdsa_v2(&input, &output, &[0u8; 36], None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!output.exists());
        let _ = fs::remove_file(input);
    }
}
