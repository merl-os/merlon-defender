//! Signature at the end of a compressed kernel module, without unpacking the rest.
//!
//! `xz` splits large files into blocks that can be read on their own and lists them at the end.
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// Enough for any signature. They take less than 2 KiB.
const TAIL: u64 = 16 * 1024;
/// Limits what a damaged file can ask for.
const MAX_INDEX: u64 = 1024 * 1024;
const MAX_BLOCKS: u64 = 64 * 1024 * 1024;

const MAGIC: &[u8] = b"~Module signature appended~\n";
const PKCS7: u8 = 2;
const XZ_HEADER: u64 = 12;
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

const INTEGER: u8 = 0x02;
const OBJECT_ID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const CONTENT: u8 = 0xa0;

fn crc32(bytes: &[u8]) -> [u8; 4] {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    (!crc).to_le_bytes()
}

/// Numbers of the index: seven bits in each byte, and the top one tells that there are more.
fn take_number(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..63).step_by(7) {
        let (&byte, rest) = data.split_first()?;
        *data = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn push_number(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Sizes of each block: in the file, without padding, and unpacked.
fn blocks(index: &[u8]) -> Option<Vec<(u64, u64)>> {
    let (index, sum) = index.split_last_chunk()?;
    if crc32(index) != *sum {
        return None;
    }
    let mut data = index.strip_prefix(&[0])?;
    let count = take_number(&mut data)?;
    (0..count)
        .map(|_| Some((take_number(&mut data)?, take_number(&mut data)?)))
        .collect()
}

/// A complete `xz` file with only the last blocks of another one, and its unpacked size. `None`
/// if there is just one block, because then nothing can be left out.
fn last_blocks(file: &File) -> Option<(Vec<u8>, u64)> {
    let read = |from: u64, len: u64| {
        let mut bytes = vec![0; usize::try_from(len).ok()?];
        file.read_exact_at(&mut bytes, from).ok()?;
        Some(bytes)
    };
    let size = file.metadata().ok()?.len();
    let mut out = read(0, XZ_HEADER)?;
    let footer = read(size.checked_sub(12)?, 12)?;
    if !out.starts_with(b"\xfd7zXZ\0")
        || !footer.ends_with(b"YZ")
        || footer[..4] != crc32(&footer[4..10])
    {
        return None;
    }
    let index_len = (u64::from(u32::from_le_bytes(footer[4..8].try_into().ok()?)) + 1) * 4;
    let index_at = size.checked_sub(12 + index_len)?;
    let blocks = blocks(&read(
        index_at,
        Some(index_len).filter(|n| *n <= MAX_INDEX)?,
    )?)?;

    let mut first = blocks.len();
    let (mut packed, mut unpacked) = (0u64, 0u64);
    while first > 0 && unpacked < TAIL {
        first -= 1;
        packed = packed.checked_add(blocks[first].0.checked_next_multiple_of(4)?)?;
        unpacked = unpacked.checked_add(blocks[first].1)?;
    }
    if first == 0 || packed > MAX_BLOCKS || unpacked > MAX_BLOCKS {
        return None;
    }
    out.extend(read(index_at.checked_sub(packed)?, packed)?);

    let mut index = vec![0];
    push_number(&mut index, (blocks.len() - first) as u64);
    for (in_file, plain) in &blocks[first..] {
        push_number(&mut index, *in_file);
        push_number(&mut index, *plain);
    }
    index.resize(index.len().next_multiple_of(4), 0);
    index.extend(crc32(&index));
    let mut end = (u32::try_from(index.len()).ok()? / 4 - 1)
        .to_le_bytes()
        .to_vec();
    end.extend(&footer[8..10]);
    out.extend(index);
    out.extend(crc32(&end));
    out.extend(end);
    out.extend(b"YZ");
    Some((out, unpacked))
}

fn unpack(packed: Vec<u8>) -> Option<Vec<u8>> {
    let mut child = Command::new("xz")
        .args(["--decompress", "--stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut input = child.stdin.take()?;
    // On its own thread, because `xz` stops reading while nobody takes what it writes.
    let writer = std::thread::spawn(move || input.write_all(&packed));
    let mut plain = Vec::new();
    let read = child.stdout.take()?.read_to_end(&mut plain);
    let written = writer.join().ok()?;
    let status = child.wait().ok()?;
    (status.success() && read.is_ok() && written.is_ok()).then_some(plain)
}

/// Takes the next DER value if it is of the given kind.
fn take<'a>(data: &mut &'a [u8], kind: u8) -> Option<&'a [u8]> {
    let (&tag, rest) = data.split_first()?;
    let (&short, mut rest) = rest.split_first()?;
    let len = if short < 0x80 {
        usize::from(short)
    } else {
        let size = usize::from(short & 0x7f);
        let bytes = rest.get(..size).filter(|b| (1..=4).contains(&b.len()))?;
        rest = &rest[size..];
        bytes.iter().fold(0, |len, b| len << 8 | usize::from(*b))
    };
    let value = rest.get(..len).filter(|_| tag == kind)?;
    *data = &rest[len..];
    Some(value)
}

/// Common name of the issuer and serial number of the certificate that signed.
fn signer(pkcs7: &[u8]) -> Option<(String, String)> {
    let mut data = pkcs7;
    let mut content = take(&mut data, SEQUENCE)?;
    take(&mut content, OBJECT_ID)?;
    let mut signed = take(&mut content, CONTENT)?;
    let mut signed = take(&mut signed, SEQUENCE)?;
    take(&mut signed, INTEGER)?;
    take(&mut signed, SET)?;
    take(&mut signed, SEQUENCE)?;
    // The certificates are optional and modules do not carry them.
    let _ = take(&mut signed, CONTENT);
    let mut signers = take(&mut signed, SET)?;
    let mut info = take(&mut signers, SEQUENCE)?;
    take(&mut info, INTEGER)?;
    let mut certificate = take(&mut info, SEQUENCE)?;
    let mut issuer = take(&mut certificate, SEQUENCE)?;
    let serial = take(&mut certificate, INTEGER)?;

    let mut name = None;
    while name.is_none() && !issuer.is_empty() {
        let mut attribute = take(&mut issuer, SET)?;
        let mut attribute = take(&mut attribute, SEQUENCE)?;
        if take(&mut attribute, OBJECT_ID)? == COMMON_NAME {
            let kind = *attribute.first()?;
            name = Some(String::from_utf8(take(&mut attribute, kind)?.to_vec()).ok()?);
        }
    }
    let serial = &serial[serial.iter().take_while(|b| **b == 0).count()..];
    let serial: Vec<_> = serial.iter().map(|b| format!("{b:02X}")).collect();
    Some((name?, serial.join(":")))
}

fn appended(module: &[u8]) -> Option<(String, String)> {
    let module = module.strip_suffix(MAGIC)?;
    let (module, info) = module.split_at_checked(module.len().checked_sub(12)?)?;
    let len = u32::from_be_bytes(info[8..].try_into().ok()?);
    let start = module.len().checked_sub(usize::try_from(len).ok()?)?;
    signer(&module[start..]).filter(|_| info[2] == PKCS7)
}

/// Signer and key of a module, as `modinfo` writes them. `None` if there is nothing to gain or
/// the file is not as expected, and then `modinfo` has to read it.
pub(super) fn read(path: &Path) -> Option<(String, String)> {
    if path.extension()? != "xz" {
        return None;
    }
    let (packed, size) = last_blocks(&File::open(path).ok()?)?;
    let plain = unpack(packed).filter(|plain| plain.len() as u64 == size)?;
    appended(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
        let value = parts.concat();
        let mut out = vec![kind];
        match value.len() {
            len @ 0..0x80 => out.push(len as u8),
            len => out.extend([0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend(value);
        out
    }

    fn signature(common_name: &str) -> Vec<u8> {
        let attribute = |id: &[u8], text: &str| {
            let pair = der(
                SEQUENCE,
                &[&der(OBJECT_ID, &[id]), &der(0x0c, &[text.as_bytes()])],
            );
            der(SET, &[&pair])
        };
        let issuer = der(
            SEQUENCE,
            &[
                &attribute(&[0x55, 0x04, 0x0a], "Org"),
                &attribute(COMMON_NAME, common_name),
            ],
        );
        let serial = der(INTEGER, &[&[0, 0x91, 0x0d]]);
        let version = der(INTEGER, &[&[1]]);
        let certificate = der(SEQUENCE, &[&issuer, &serial]);
        let info = der(
            SEQUENCE,
            &[&version, &certificate, &der(0x04, &[&[7; 300]])],
        );
        let signed = der(
            SEQUENCE,
            &[
                &version,
                &der(SET, &[]),
                &der(SEQUENCE, &[]),
                &der(SET, &[&info]),
            ],
        );
        let content = der(CONTENT, &[&signed]);
        der(SEQUENCE, &[&der(OBJECT_ID, &[&[42]]), &content])
    }

    fn module(size: usize, common_name: &str) -> Vec<u8> {
        let signature = signature(common_name);
        // It does not compress, so that damage in the file reaches the last block.
        let mut state = 1u32;
        let mut out: Vec<u8> = std::iter::repeat_with(|| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .take(size)
        .collect();
        out.extend(&signature);
        out.extend([0, 0, PKCS7, 0, 0, 0, 0, 0]);
        out.extend((signature.len() as u32).to_be_bytes());
        out.extend(MAGIC);
        out
    }

    /// `None` where `xz` is not installed.
    fn compress(module: &[u8], block: &str) -> Option<(tempfile::TempDir, std::path::PathBuf)> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.ko");
        std::fs::write(&path, module).unwrap();
        Command::new("xz")
            .args(["--check=crc32", &format!("--block-size={block}")])
            .arg(&path)
            .status()
            .ok()?;
        Some((dir, path.with_extension("ko.xz")))
    }

    #[test]
    fn the_signature_is_read_from_the_last_blocks() {
        let expected = Some(("Test key".to_owned(), "91:0D".to_owned()));
        let module = module(100_000, "Test key");
        assert_eq!(appended(&module), expected);
        // With small blocks, the signature needs several of them.
        for block in ["32KiB", "100"] {
            let Some((_dir, path)) = compress(&module, block) else {
                return;
            };
            assert_eq!(read(&path), expected, "{block}");
        }
    }

    #[test]
    fn what_is_not_as_expected_is_left_to_modinfo() {
        let module = module(100_000, "Test key");
        let Some((_dir, single)) = compress(&module, "1MiB") else {
            return;
        };
        assert_eq!(read(&single), None);
        let (_dir, unsigned) = compress(&module[..100_000], "32KiB").unwrap();
        assert_eq!(read(&unsigned), None);
        let (_dir, damaged) = compress(&module, "32KiB").unwrap();
        let good = std::fs::read(&damaged).unwrap();
        for at in [
            good.len() - 6,
            good.len() - 20,
            good.len() - 200,
            good.len() - 5000,
        ] {
            let mut bad = good.clone();
            bad[at] ^= 0x55;
            std::fs::write(&damaged, bad).unwrap();
            assert_eq!(read(&damaged), None, "{at}");
        }
        std::fs::write(&damaged, &good[..good.len() / 2]).unwrap();
        assert_eq!(read(&damaged), None);
    }

    #[test]
    fn a_cut_signature_never_gives_a_name() {
        let whole = signature("Test key");
        assert!(signer(&whole).is_some());
        for len in 0..whole.len() {
            assert_eq!(signer(&whole[..len]), None, "{len}");
        }
    }
}
