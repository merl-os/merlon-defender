//! What is left of the memory of a program that crashes. It can hold passwords and what was open
//! from an encrypted vault, so it is not saved to the disk.

use crate::env::SystemEnv;
use crate::model::{ActionOutcome, CheckResult};
use crate::system::Plan;
use crate::{l10n::tr, trf};
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const ACTION: &str = "disable-coredumps";
pub const CONF_PATH: &str = "/etc/systemd/coredump.conf.d/99-aegis-coredump.conf";
/// systemd sets it to 2 in `50-coredump.conf`, which is read before this one.
pub const SYSCTL_PATH: &str = "/etc/sysctl.d/99-aegis-coredump.conf";

pub const CONF: &str = "# Managed by Aegis Security Center\n\
     # The crash is still written in the journal, without the memory of the program.\n\
     [Coredump]\n\
     Storage=none\n\
     ProcessSizeMax=0\n";
pub const SYSCTL_CONF: &str = "# Managed by Aegis Security Center\n\
     # Programs that change their privileges leave no memory dump.\n\
     fs.suid_dumpable = 0\n";

/// The one that the setup of the system used to write, with the same in it.
const OLD_CONF_PATH: &str = "/etc/systemd/coredump.conf.d/10-disable.conf";
const OLD_CONF: &str = "[Coredump]\nStorage=none\nProcessSizeMax=0\n";

/// Takes it away, unless somebody has written something else in it.
pub(crate) fn drop_old_conf(plan: &mut Plan) -> Result<()> {
    plan.drop_if(OLD_CONF_PATH, |text| text == OLD_CONF)
}

/// Where systemd looks for its configuration. What is in the last ones replaces the first ones.
const FOLDERS: [&str; 4] = [
    "/usr/lib/systemd",
    "/usr/local/lib/systemd",
    "/run/systemd",
    "/etc/systemd",
];

fn storage_in(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(key, _)| key.trim() == "Storage")
        .map(|(_, value)| value.trim().to_lowercase())
        .next_back()
}

/// Where systemd keeps the memory of what crashes, after reading all of its files as it does.
fn storage(env: &dyn SystemEnv) -> String {
    let main = FOLDERS
        .iter()
        .rev()
        .find_map(|folder| env.read_file(&Path::new(folder).join("coredump.conf")).ok());
    let mut dropins: BTreeMap<_, PathBuf> = BTreeMap::new();
    for folder in FOLDERS {
        let files = env.list_dir(&Path::new(folder).join("coredump.conf.d"));
        for path in files.unwrap_or_default() {
            if path.extension().is_some_and(|end| end == "conf")
                && let Some(name) = path.file_name()
            {
                dropins.insert(name.to_owned(), path);
            }
        }
    }
    main.into_iter()
        .chain(dropins.values().filter_map(|path| env.read_file(path).ok()))
        .filter_map(|text| storage_in(&text))
        .next_back()
        .unwrap_or_else(|| "external".into())
}

fn suid_dumpable(env: &dyn SystemEnv) -> Option<String> {
    let current = env.read_sysctl("fs.suid_dumpable");
    if !env.is_container_mode() || current.as_deref() == Some("0") {
        return current;
    }
    // Nobody loads there what has been written.
    let text = env.read_file(Path::new(SYSCTL_PATH)).ok()?;
    crate::hardening::parse_sysctl_file(&text).remove("fs.suid_dumpable")
}

pub(crate) fn check(env: &dyn SystemEnv) -> CheckResult {
    let id = "coredumps-disabled";
    let title = "Memory Coredump Protection";
    let storage = storage(env);
    let suid = suid_dumpable(env).unwrap_or_else(|| "?".into());
    let detail = format!("systemd-coredump Storage={storage}, fs.suid_dumpable={suid}");
    if storage == "none" && suid == "0" {
        CheckResult::ok(id, title, detail, 20)
    } else {
        CheckResult::warn(
            id,
            title,
            detail,
            format!("Turn them off with `aegisctl action {ACTION}`"),
            20,
        )
    }
}

pub(crate) fn disable(prefer_pkexec: bool, env: &dyn SystemEnv) -> ActionOutcome {
    let result = crate::system::Request::Coredumps.submit(prefer_pkexec, env);
    let error = match &result {
        Ok(out) if out.success => None,
        Ok(out) => Some(out.stderr.trim().to_owned()),
        Err(error) => Some(error.to_string()),
    };
    ActionOutcome {
        action_id: ACTION.into(),
        success: error.is_none(),
        message: match error {
            None => tr("The memory of the programs that crash is no longer saved.").into(),
            Some(error) => trf!("The memory dumps could not be turned off: {error}", error),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;
    use crate::model::Severity;

    fn system() -> (tempfile::TempDir, ChrootFsEnv) {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().to_path_buf(), true, Some("tester"));
        env.write_file(Path::new("/proc/sys/fs/suid_dumpable"), "2\n", 0o644)
            .unwrap();
        (dir, env)
    }

    #[test]
    fn the_button_turns_them_off() {
        let (_dir, env) = system();
        // As Fedora brings it: with everything commented.
        let vendor = Path::new("/usr/lib/systemd/coredump.conf");
        env.write_file(vendor, "[Coredump]\n#Storage=external\n", 0o644)
            .unwrap();
        assert_eq!(check(&env).status, Severity::Warn);
        let done = disable(true, &env);
        assert!(done.success, "{}", done.message);
        assert_eq!(check(&env).status, Severity::Ok);
        // Only what the button says.
        assert!(!env.path_exists(Path::new(crate::hardening::HARDENING_SYSCTL_PATH)));
    }

    #[test]
    fn the_last_file_decides() {
        let (_dir, env) = system();
        let write = |path: &str, storage: &str| {
            let text = format!("[Coredump]\nStorage={storage}\n");
            env.write_file(Path::new(path), &text, 0o644).unwrap();
        };
        assert_eq!(storage(&env), "external");
        write("/etc/systemd/coredump.conf", "journal");
        assert_eq!(storage(&env), "journal");
        write("/usr/lib/systemd/coredump.conf.d/50-vendor.conf", "none");
        assert_eq!(storage(&env), "none");
        write("/etc/systemd/coredump.conf.d/50-vendor.conf", "external");
        assert_eq!(storage(&env), "external");
        write("/etc/systemd/coredump.conf.d/60-mine.conf", "none");
        assert_eq!(storage(&env), "none");
        write("/etc/systemd/coredump.conf.d/70-mine.conf.bak", "external");
        assert_eq!(storage(&env), "none");
    }
}
