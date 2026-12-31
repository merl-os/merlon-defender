//! The files of a person that run something by themselves: when a terminal is opened, or when the
//! session starts. It is where a program hides to come back.
use crate::env::SystemEnv;
use std::path::PathBuf;

const SHELL: &[&str] = &[
    ".bash_login",
    ".bash_logout",
    ".bash_profile",
    ".bashrc",
    ".config/fish/config.fish",
    ".profile",
    ".zlogin",
    ".zprofile",
    ".zshenv",
    ".zshrc",
];
/// Everything in them is read. Fedora brings `.bashrc.d` in its `.bashrc`.
const SHELL_FOLDERS: &[&str] = &[
    ".bashrc.d",
    ".config/environment.d",
    ".config/fish/conf.d",
    ".config/plasma-workspace/env",
];
/// The entries of the session, the services, and what changes them.
const UNIT_FOLDERS: &[&str] = &[
    ".config/autostart",
    ".config/containers/systemd",
    ".config/systemd/user",
    ".local/share/systemd/user",
];
/// Changing one of the lists above changes this, so that what it adds is not taken for new files.
pub const VERSION: u32 = 1;

fn files_in(env: &dyn SystemEnv, folder: &str) -> Vec<PathBuf> {
    let list = env.list_dir(&env.home_dir().join(folder));
    list.unwrap_or_default()
}

/// What a shell or the session reads as commands or variables.
pub fn shell_files(env: &dyn SystemEnv) -> Vec<PathBuf> {
    let home = env.home_dir();
    let mut files: Vec<_> = SHELL.iter().map(|name| home.join(name)).collect();
    files.extend(SHELL_FOLDERS.iter().flat_map(|dir| files_in(env, dir)));
    files.retain(|path| !env.is_dir(path) && env.path_exists(path));
    files
}

/// Startup entries and services, with the folders that change one (`name.service.d`).
pub fn unit_files(env: &dyn SystemEnv) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for path in UNIT_FOLDERS.iter().flat_map(|dir| files_in(env, dir)) {
        if !env.is_dir(&path) {
            files.push(path);
        } else if path.extension().is_some_and(|extension| extension == "d") {
            let inside = env.list_dir(&path).unwrap_or_default();
            files.extend(inside.into_iter().filter(|path| !env.is_dir(path)));
        }
    }
    files.retain(|path| env.path_exists(path));
    files
}

/// Where the audit of the kernel looks, inside the personal folder.
pub(super) fn places() -> impl Iterator<Item = &'static str> {
    let lists = [SHELL, SHELL_FOLDERS, UNIT_FOLDERS];
    lists.into_iter().flatten().copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edr::scan_live_heuristics_with_env;
    use crate::env::ChrootFsEnv;
    use std::path::Path;

    /// The same bad thing in every place where it would run by itself.
    #[test]
    fn nothing_that_runs_by_itself_is_overlooked() {
        let folder = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(folder.path().to_owned(), true, Some("tester"));
        let shell = "alias sudo='/tmp/x'\n";
        let unit = "[Service]\nExecStartPre=/tmp/x\n";
        let places = [
            (".bashrc", shell),
            (".bashrc.d/x", shell),
            (".zshenv", shell),
            (".zprofile", shell),
            (".bash_login", shell),
            (".config/fish/conf.d/x.fish", shell),
            (".config/plasma-workspace/env/x.sh", shell),
            (".config/environment.d/x.conf", "LD_PRELOAD=/tmp/x.so\n"),
            (
                ".config/autostart/x.desktop",
                "[Desktop Entry]\nExec=/tmp/x\n",
            ),
            (".config/systemd/user/a.service", unit),
            (".config/systemd/user/b.service.d/x.conf", unit),
            (".config/systemd/user/c.service.d/x.conf", unit),
            (".local/share/systemd/user/d.service", unit),
            (
                ".config/containers/systemd/e.container",
                "[Container]\nExec=sh /tmp/x\n",
            ),
        ];
        for (path, content) in places {
            let path = env.home_dir().join(path);
            env.write_file(&path, content, 0o644).unwrap();
        }
        let alerts = scan_live_heuristics_with_env(&env);
        for (path, _) in places {
            let path = env.home_dir().join(path);
            assert!(
                alerts
                    .iter()
                    .any(|alert| Path::new(&alert.target_path) == path),
                "{path:?}"
            );
        }
        assert_eq!(alerts.len(), places.len());
    }
}
