//! Recent lines of a system service.
//!
//! `journalctl` opens every file of the journal, also with `--since`. If they are not in memory,
//! as after login, that reads over 1 GB from the disk to show a few lines. Naming the files avoids it.
use crate::env::SystemEnv;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Files of the system journal with the date of their last entry, the newest first.
fn files(env: &dyn SystemEnv) -> Vec<(SystemTime, PathBuf)> {
    let Some(machine) = env.read_file_trimmed(Path::new("/etc/machine-id")) else {
        return Vec::new();
    };
    let mut found: Vec<_> = ["/var/log/journal", "/run/log/journal"]
        .into_iter()
        .flat_map(|dir| {
            env.list_dir(&Path::new(dir).join(&machine))
                .unwrap_or_default()
        })
        .filter(|path| {
            path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n == "system.journal" || (n.starts_with("system@") && n.ends_with(".journal"))
            })
        })
        .filter_map(|path| {
            let modified = std::fs::metadata(env.resolve_path(&path))
                .and_then(|meta| meta.modified())
                .ok()?;
            Some((modified, path))
        })
        .collect();
    found.sort_by(|a, b| b.cmp(a));
    found
}

fn show(env: &dyn SystemEnv, files: &[(SystemTime, PathBuf)], args: &[&str]) -> Option<String> {
    let paths = files.iter().filter_map(|(_, path)| path.to_str());
    // Without files, journalctl decides where to look.
    let mut all: Vec<&str> = paths.flat_map(|path| ["--file", path]).collect();
    all.extend(args);
    env.run_cmd("journalctl", &all)
        .ok()
        .filter(|out| out.success)
        .map(|out| out.stdout)
}

/// The last lines of a service, in the given `journalctl` format. It looks in the file in use and
/// in the one before it, because the journal may have just started a new one.
pub fn recent(env: &dyn SystemEnv, unit: &str, lines: usize, format: &str) -> Option<String> {
    let files = files(env);
    let lines = lines.to_string();
    let args = ["-u", unit, "-n", &lines, "--no-pager", "-o", format];
    show(env, &files[..files.len().min(2)], &args)
}

/// Like [`recent`], with what the service said since the computer started.
pub(crate) fn since_boot(
    env: &dyn SystemEnv,
    unit: &str,
    lines: usize,
    format: &str,
) -> Option<String> {
    let mut files = files(env);
    let started = env
        .read_file(Path::new("/proc/stat"))
        .ok()
        .and_then(|stat| {
            let line = stat.lines().find_map(|line| line.strip_prefix("btime "))?;
            line.trim().parse().ok()
        })
        .and_then(|secs| SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs)));
    if let Some(started) = started {
        files.retain(|(modified, _)| *modified >= started);
    }
    let lines = lines.to_string();
    let args = ["-u", unit, "-b", "-n", &lines, "--no-pager", "-o", format];
    show(env, &files, &args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;

    #[test]
    fn only_the_system_journal_is_listed_and_the_newest_goes_first() {
        let root = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(root.path().to_path_buf(), true, Some("tester"));
        assert!(files(&env).is_empty());
        let dir = root.path().join("var/log/journal/abc");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        std::fs::write(root.path().join("etc/machine-id"), "abc\n").unwrap();
        for (name, age) in [
            ("system@1.journal", 300),
            ("system.journal", 0),
            ("system@2.journal", 200),
            ("user-1000.journal", 0),
            ("system@3.journal~", 1),
        ] {
            let file = std::fs::File::create(dir.join(name)).unwrap();
            let date = SystemTime::now() - std::time::Duration::from_secs(age);
            file.set_modified(date).unwrap();
        }
        let names: Vec<_> = files(&env)
            .iter()
            .map(|(_, path)| path.file_name().unwrap().to_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            names,
            ["system.journal", "system@2.journal", "system@1.journal"]
        );
    }
}
