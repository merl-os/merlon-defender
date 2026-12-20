use anyhow::{Context, Result};
use std::fs::File;
use std::io::Read;
use zeroize::Zeroizing;

/// Generates a 256-bit cryptographically random key from `/dev/urandom` encoded as URL-safe base64 (43 chars).
pub fn generate_vault_key() -> Result<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    let mut f = File::open("/dev/urandom").context("open /dev/urandom")?;
    f.read_exact(&mut *bytes).context("read 32 random bytes")?;
    Ok(base64url_encode(&*bytes))
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}
