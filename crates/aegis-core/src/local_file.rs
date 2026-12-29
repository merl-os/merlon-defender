use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically writes `bytes` to `path` (`0o600`) via a unique temporary file on the same filesystem.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("{}-{nanos}-{seq}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = file
        .write_all(bytes)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// Whether both are files with the same bytes. What cannot be read is not the same.
pub(crate) fn same_content(one: &Path, other: &Path) -> bool {
    let compare = || -> io::Result<bool> {
        let (one, other) = (File::open(one)?, File::open(other)?);
        let (first, second) = (one.metadata()?, other.metadata()?);
        if !first.is_file() || !second.is_file() || first.len() != second.len() {
            return Ok(false);
        }
        let mut left = first.len();
        let (mut one, mut other) = (BufReader::new(one), BufReader::new(other));
        let (mut a, mut b) = ([0; 65536], [0; 65536]);
        while left > 0 {
            let size = left.min(a.len() as u64) as usize;
            one.read_exact(&mut a[..size])?;
            other.read_exact(&mut b[..size])?;
            if a[..size] != b[..size] {
                return Ok(false);
            }
            left -= size as u64;
        }
        Ok(true)
    };
    compare().unwrap_or(false)
}
