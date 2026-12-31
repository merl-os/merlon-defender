//! Single source of truth for Aegis EDR allowlists and low-sensitivity exclusions.
//!
//! Shared across kernel Tetragon policy rendering (`templates.rs`), Tetragon JSONL
//! parsing (`events.rs`), and live `/proc` heuristics (`access.rs`) so kernel and
//! user-space rules never drift out of sync.
use crate::env::SystemEnv;
use std::path::Path;

/// Low-sensitivity SSH metadata/public files routinely opened read-only by tools
/// linked against `libssh`/`libgit2` (e.g., `curl` even on pure HTTPS requests).
/// Private keys (`id_*`), `config`, and `authorized_keys` remain strictly protected.
pub const LOW_SENSITIVITY_SSH_SUFFIXES: &[&str] = &["/known_hosts", "/known_hosts.old", ".pub"];

/// The programs of Security that read the wallet or the events of the sensor.
const OWN_PROGRAMS: &[&str] = &["aegisctl", "aegis-ui", "aegis-watchd"];

/// Where they are. Any program of the account can write in `~/.local/bin`, so what is there is only
/// believed if Security is installed there and not in the system.
pub fn own_programs(env: &dyn SystemEnv, home: &Path) -> Vec<String> {
    let inside = |folder: &Path| -> Vec<String> {
        OWN_PROGRAMS
            .iter()
            .map(|name| folder.join(name).to_string_lossy().into_owned())
            .collect()
    };
    let system: Vec<_> = ["/usr/bin", "/usr/local/bin"]
        .iter()
        .flat_map(|folder| inside(Path::new(folder)))
        .collect();
    if system.iter().any(|path| env.path_exists(Path::new(path))) {
        return system;
    }
    let account = inside(&home.join(".local/bin"));
    system.into_iter().chain(account).collect()
}

/// System binaries allowed by the Tetragon eBPF policy to open protected `~/.ssh/` files.
pub const TETRAGON_SSH_ALLOWED_BINARIES: &[&str] = &[
    "/usr/bin/ssh",
    "/usr/bin/ssh-agent",
    "/usr/bin/ssh-add",
    "/usr/bin/ssh-keygen",
    "/usr/bin/sftp",
    "/usr/bin/scp",
    "/usr/bin/git",
    "/usr/bin/rsync",
];

/// System binaries allowed by the Tetragon eBPF policy to open `~/.aws/` credentials.
pub const TETRAGON_AWS_ALLOWED_BINARIES: &[&str] = &[
    "/usr/bin/aws",
    "/usr/local/bin/aws",
    "/usr/bin/kubectl",
    "/usr/bin/helm",
    "/usr/bin/k9s",
    "/usr/bin/terraform",
    "/usr/bin/tofu",
    "/usr/bin/oc",
    "/usr/bin/podman",
    "/usr/bin/docker",
];

/// The programs that may read each thing, by the name of their file. `programs.rs` tells whether a
/// process is really one of them.
pub const VAULT_PROGRAMS: &[&str] = &[
    "aegis-run",
    "aegis-ui",
    "aegis-watchd",
    "aegisctl",
    "bwrap",
    "flatpak-bwrap",
    "flatpak-dbus-proxy",
    "fuser",
    "fusermount",
    "fusermount3",
    "gocryptfs",
    "kded6",
    "lsof",
    "plasmashell",
    "xdg-dbus-proxy",
    "xdg-document-portal",
];

pub const SSH_PROGRAMS: &[&str] = &[
    "ssh",
    "ssh-agent",
    "ssh-add",
    "ssh-keygen",
    "sftp",
    "scp",
    "rsync",
    "git",
    "git-remote-*",
    "ksshaskpass",
    "gnome-keyring-daemon",
];

pub const CLOUD_PROGRAMS: &[&str] = &[
    "aws",
    "kubectl",
    "helm",
    "k9s",
    "terraform",
    "tofu",
    "oc",
    "podman",
    "docker",
];

pub const GIT_PROGRAMS: &[&str] = &["git", "git-remote-*", "git-credential-*", "gh", "glab"];
pub const CARGO_PROGRAMS: &[&str] = &["cargo", "rustup"];
pub const PYPI_PROGRAMS: &[&str] = &["twine", "poetry", "uv", "flit"];
pub const NPM_PROGRAMS: &[&str] = &["npm", "npx", "pnpm", "yarn"];

/// Whether `program` is in one of these lists.
pub fn is_listed(list: &[&str], program: &str) -> bool {
    list.iter().any(|known| match known.strip_suffix('*') {
        Some(start) => program.starts_with(start),
        None => program == *known,
    })
}

/// Returns `true` when `path` (already known to live under `~/.ssh/`) is public/low-sensitivity.
pub fn is_low_sensitivity_ssh_suffix(path: &str) -> bool {
    LOW_SENSITIVITY_SSH_SUFFIXES
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

/// Returns `true` for passive (`!killed`) Tetragon events on low-sensitivity SSH metadata.
/// Never suppresses private keys or any event where the kernel issued `SIGKILL`.
pub fn is_benign_tetragon_event(func: &str, target_path: &str, killed: bool) -> bool {
    !killed
        && func == "security_file_open"
        && target_path.contains("/.ssh/")
        && is_low_sensitivity_ssh_suffix(target_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;

    #[test]
    fn what_an_account_can_write_is_not_believed_if_the_system_has_its_own() {
        let folder = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(folder.path().to_owned(), true, Some("tester"));
        let home = env.home_dir();
        let of_the_account = |list: &[String]| {
            let inside = list
                .iter()
                .filter(|path| Path::new(path).starts_with(&home));
            inside.count()
        };
        assert_eq!(of_the_account(&own_programs(&env, &home)), 3);
        env.write_file(Path::new("/usr/bin/aegisctl"), "", 0o755)
            .unwrap();
        let system = own_programs(&env, &home);
        assert_eq!(of_the_account(&system), 0);
        assert!(system.contains(&"/usr/bin/aegis-watchd".to_owned()));
    }

    #[test]
    fn only_the_families_of_programs_are_known_by_their_start() {
        assert!(is_listed(SSH_PROGRAMS, "git"));
        assert!(is_listed(SSH_PROGRAMS, "git-remote-https"));
        assert!(!is_listed(SSH_PROGRAMS, "gitlab-steal"));
        assert!(!is_listed(VAULT_PROGRAMS, "fuser2"));
    }
}
