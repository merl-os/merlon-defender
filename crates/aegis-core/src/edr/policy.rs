//! Single source of truth for Aegis EDR allowlists and low-sensitivity exclusions.
//!
//! Shared across kernel Tetragon policy rendering (`templates.rs`), Tetragon JSONL
//! parsing (`events.rs`), and live `/proc` heuristics (`access.rs`) so kernel and
//! user-space rules never drift out of sync.

/// Low-sensitivity SSH metadata/public files routinely opened read-only by tools
/// linked against `libssh`/`libgit2` (e.g., `curl` even on pure HTTPS requests).
/// Private keys (`id_*`), `config`, and `authorized_keys` remain strictly protected.
pub const LOW_SENSITIVITY_SSH_SUFFIXES: &[&str] = &["/known_hosts", "/known_hosts.old", ".pub"];

/// Aegis binaries (relative to `$HOME`) allowed to read `~/.local/share/aegis/keyrings`.
pub const TETRAGON_KEYRING_ALLOWED_REL_BINARIES: &[&str] = &[
    ".local/bin/aegisctl",
    ".local/bin/aegis-ui",
    ".local/bin/aegis-gtk",
    ".local/bin/aegis-vaults",
    ".local/bin/aegis-watchd",
    ".local/bin/lanzar-con-boveda",
];

/// Root-owned system Aegis binaries also allowed to read `~/.local/share/aegis/keyrings`.
pub const TETRAGON_KEYRING_ALLOWED_SYS_BINARIES: &[&str] = &[
    "/usr/bin/aegisctl",
    "/usr/bin/aegis-gtk",
    "/usr/bin/aegis-watchd",
    "/usr/local/bin/aegisctl",
];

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

/// Trusted helper/system process names allowed to touch vaults or keyrings legitimately.
pub const TRUSTED_VAULT_PROCESSES: &[&str] = &[
    "gocryptfs",
    "fusermount",
    "fusermount3",
    "bwrap",
    "xdg-dbus-proxy",
    "xdg-document-po",
    "vault-autolockd",
    "lanzar-con-bove",
    "aegisctl",
    "aegis-ui",
    "aegis-gtk",
    "aegis-vaults",
    "aegis-watchd",
    "kded6",
    "plasmashell",
    "lsof",
    "fuser",
];

pub const SSH_ALLOWED_PROCESSES: &[&str] = &[
    "ssh",
    "ssh-agent",
    "ssh-add",
    "ssh-keygen",
    "sftp",
    "scp",
    "rsync",
    "git",
    "git-remote-",
    "ksshaskpass",
    "gnome-keyring-d",
];

pub const CLOUD_ALLOWED_PROCESSES: &[&str] = &[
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

pub const GIT_ALLOWED_PROCESSES: &[&str] = &["git", "git-credential-", "gh", "glab"];
pub const CARGO_ALLOWED_PROCESSES: &[&str] = &["cargo", "rustup"];
pub const PYPI_ALLOWED_PROCESSES: &[&str] = &["twine", "poetry", "uv", "flit"];
pub const NPM_ALLOWED_PROCESSES: &[&str] = &["npm", "pnpm", "yarn"];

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
