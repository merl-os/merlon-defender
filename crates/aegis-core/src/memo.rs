//! Results of slow commands, kept while the files that they depend on stay the same.
//!
//! The watchdog asks the same questions every minute and the answer is almost always the same.
use crate::env::SystemEnv;
use crate::sys::CmdOutput;
use anyhow::Result;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Limits the error if something changes without touching the files.
const MAX_AGE: Duration = Duration::from_secs(600);

/// Identity, size and dates of a file. `None` if it does not exist.
pub(crate) type Stamp = Option<(u64, u64, u64, i64, i64, i64, i64)>;

pub(crate) fn stamp(path: &Path) -> Stamp {
    let m = std::fs::metadata(path).ok()?;
    Some((
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

struct Entry {
    files: Vec<Stamp>,
    at: Instant,
    output: CmdOutput,
}

static KNOWN: Mutex<BTreeMap<String, Entry>> = Mutex::new(BTreeMap::new());

fn run(
    env: &dyn SystemEnv,
    program: &str,
    args: &[&str],
    files: &[PathBuf],
    age: Duration,
) -> Result<CmdOutput> {
    // Simulated systems share this process but not their files.
    if !env.is_live_desktop() {
        return env.run_cmd(program, args);
    }
    let key = format!("{program}\0{}", args.join("\0"));
    // Taken before running, so a change in the meantime is not lost.
    let files: Vec<_> = files.iter().map(|path| stamp(path)).collect();
    let known = || KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(entry) = known().get(&key)
        && entry.files == files
        && entry.at.elapsed() < age
    {
        return Ok(entry.output.clone());
    }
    let output = env.run_cmd(program, args)?;
    if output.success {
        let entry = Entry {
            files,
            at: Instant::now(),
            output: output.clone(),
        };
        known().insert(key, entry);
    } else {
        known().remove(&key);
    }
    Ok(output)
}

/// `flatpak list`. Flatpak touches `.changed` whenever it installs, updates or removes something.
pub fn flatpak_list(env: &dyn SystemEnv, options: &[&str]) -> Result<CmdOutput> {
    let args: Vec<&str> = std::iter::once("list")
        .chain(options.iter().copied())
        .collect();
    let files = [
        env.home_dir().join(".local/share/flatpak/.changed"),
        "/var/lib/flatpak/.changed".into(),
    ];
    run(env, "flatpak", &args, &files, MAX_AGE)
}

/// `systemctl list-unit-files`, for which systemd reads every unit file. `folders` are the ones
/// that hold them.
pub(crate) fn unit_files(
    env: &dyn SystemEnv,
    args: &[&str],
    folders: &[PathBuf],
) -> Result<CmdOutput> {
    run(env, "systemctl", args, folders, MAX_AGE)
}

/// Permissions that one application has, with what has been changed for it or for all of them.
pub(crate) fn flatpak_permissions(env: &dyn SystemEnv, id: &str) -> Result<CmdOutput> {
    let installations = [
        env.home_dir().join(".local/share/flatpak"),
        "/var/lib/flatpak".into(),
    ];
    let files: Vec<_> = installations
        .iter()
        .flat_map(|dir| {
            [".changed", "overrides/global", &format!("overrides/{id}")].map(|f| dir.join(f))
        })
        .collect();
    let args = ["info", "--show-permissions", id];
    run(env, "flatpak", &args, &files, MAX_AGE)
}

/// The deployment that waits for the next boot, if there is one.
pub const STAGED_DEPLOYMENT: &str = "/run/ostree/staged-deployment";

/// Asks `rpm-ostree` about the next boot. Its service ends after a minute without use, so asking
/// more often than that would keep it running for ever.
pub fn rpm_ostree(env: &dyn SystemEnv, args: &[&str]) -> Result<CmdOutput> {
    let files = [STAGED_DEPLOYMENT.into()];
    run(env, "rpm-ostree", args, &files, Duration::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::RealEnv;

    #[test]
    fn a_command_runs_again_when_its_file_changes_or_time_passes() {
        let dir = tempfile::tempdir().unwrap();
        let (log, file) = (dir.path().join("log"), dir.path().join("file"));
        let script = format!("echo x >> {0}; wc -l < {0}", log.display());
        let ask = |age| {
            let files = [file.clone()];
            let out = run(&RealEnv, "sh", &["-c", &script], &files, age).unwrap();
            out.stdout.trim().parse::<u32>().unwrap()
        };
        assert_eq!((ask(Duration::MAX), ask(Duration::MAX)), (1, 1));
        std::fs::write(&file, "a").unwrap();
        assert_eq!((ask(Duration::MAX), ask(Duration::MAX)), (2, 2));
        std::fs::write(&file, "ab").unwrap();
        assert_eq!(ask(Duration::MAX), 3);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(ask(Duration::MAX), 4);
        assert_eq!(ask(Duration::ZERO), 5);
    }

    #[test]
    fn failures_are_not_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let script = format!("echo x >> {}; exit 1", log.display());
        for _ in 0..2 {
            let out = run(&RealEnv, "sh", &["-c", &script], &[], Duration::MAX).unwrap();
            assert!(!out.success);
        }
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "x\nx\n");
    }
}
