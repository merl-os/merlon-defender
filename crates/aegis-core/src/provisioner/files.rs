use crate::env::SystemEnv;
use anyhow::Result;
use std::path::Path;

pub(super) fn write_managed(
    env: &dyn SystemEnv,
    path: &Path,
    content: &str,
    mode: u32,
    dry_run: bool,
) -> Result<bool> {
    let existing = env.read_file(path).ok();
    if existing.as_deref() == Some(content) {
        return Ok(false);
    }
    if !dry_run {
        env.write_file(path, content, mode)?;
    }
    Ok(true)
}

pub(super) fn write_if_missing(
    env: &dyn SystemEnv,
    path: &Path,
    content: &str,
    mode: u32,
    dry_run: bool,
) -> Result<bool> {
    if env.path_exists(path) {
        return Ok(false);
    }
    if !dry_run {
        env.write_file(path, content, mode)?;
    }
    Ok(true)
}
