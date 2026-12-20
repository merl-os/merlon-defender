//! Native Linux Landlock LSM sandbox (`ABI v1..v5`) with zero external crate dependencies.
//!
//! Uses direct Linux kernel syscalls (`landlock_create_ruleset`, `landlock_add_rule`,
//! `landlock_restrict_self`, `prctl(PR_SET_NO_NEW_PRIVS)`) to enforce irreversible,
//! inheritable allowlist filesystem + TCP network policies on child processes without root.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_arch = "x86_64")]
const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
#[cfg(target_arch = "x86_64")]
const SYS_LANDLOCK_ADD_RULE: i64 = 445;
#[cfg(target_arch = "x86_64")]
const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;

#[cfg(target_arch = "aarch64")]
const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
#[cfg(target_arch = "aarch64")]
const SYS_LANDLOCK_ADD_RULE: i64 = 445;
#[cfg(target_arch = "aarch64")]
const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

// Filesystem access rights across Landlock ABI v1..v5
const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
const ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3
const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5

// Network TCP access rights (ABI v4+)
const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const PR_SET_NO_NEW_PRIVS: i32 = 38;
const O_PATH: i32 = 0o10000000;
const O_CLOEXEC: i32 = 0o2000000;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn syscall(num: i64, ...) -> i64;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
}

/// Built-in zero-friction sandbox profiles for `aegis-run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxProfile {
    /// Strictest profile: system binaries/libs RO + current working dir RW + shared /tmp (noexec); NO $HOME, NO TCP.
    Strict,
    /// Developer CLI profile: system RO + CWD & language caches (.cargo/.rustup/.npm/.cache) RW; NO ~/.ssh, ~/.aws, ~/.bashrc, ~/.var/app; TCP 443 only.
    Dev,
    /// Media/Document profile: system RO + explicit RO/RW paths only; NO $HOME, NO TCP.
    Media,
}

impl SandboxProfile {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "strict" | "default" => Some(SandboxProfile::Strict),
            "dev" | "build" => Some(SandboxProfile::Dev),
            "media" | "viewer" => Some(SandboxProfile::Media),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SandboxProfile::Strict => "strict (no $HOME, no TCP)",
            SandboxProfile::Dev => "dev (CWD + build caches, TCP 443 only, no SSH/vaults/dotfiles)",
            SandboxProfile::Media => "media (explicit files only, no $HOME, no TCP)",
        }
    }
}

/// Concrete Landlock policy resolved for a single `aegis-run` invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub profile: SandboxProfile,
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
    /// When `true`, Landlock restricts TCP connections/binds to `allowed_tcp_ports` only (empty = all TCP denied).
    pub restrict_tcp: bool,
    pub allowed_tcp_ports: Vec<u16>,
    pub allow_exec_in_rw: bool,
}

fn is_sensitive_root_dir(cwd: &Path, home: &Path) -> bool {
    let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let home_canon = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    cwd_canon == home_canon
        || cwd_canon == Path::new("/")
        || cwd_canon == Path::new("/home")
        || cwd_canon == Path::new("/var/home")
}

impl SandboxPolicy {
    /// Builds a default policy for `profile` anchored at `cwd` and `home`.
    pub fn for_profile(profile: SandboxProfile, cwd: &Path, home: &Path) -> Self {
        let mut ro_paths: Vec<PathBuf> = [
            "/usr",
            "/lib",
            "/lib64",
            "/bin",
            "/sbin",
            "/etc",
            "/proc/self",
            "/sys/devices/system/cpu",
            "/dev/null",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
            "/dev/tty",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();

        let mut rw_paths = vec![PathBuf::from("/tmp")];
        let restrict_tcp = true;
        let mut allowed_tcp_ports = Vec::new();
        let mut allow_exec_in_rw = false;

        match profile {
            SandboxProfile::Strict => {
                if !is_sensitive_root_dir(cwd, home) {
                    rw_paths.push(cwd.to_path_buf());
                }
                allow_exec_in_rw = true;
            }
            SandboxProfile::Dev => {
                if !is_sensitive_root_dir(cwd, home) {
                    rw_paths.push(cwd.to_path_buf());
                }
                allow_exec_in_rw = true;
                for rel in [".cargo", ".rustup", ".npm", ".cache"] {
                    let p = home.join(rel);
                    if p.exists() {
                        rw_paths.push(p);
                    }
                }
                // Allow HTTPS registry downloads on TCP 443 only
                allowed_tcp_ports.push(443);
            }
            SandboxProfile::Media => {
                // Expose only specific display/audio sockets — NEVER all of $XDG_RUNTIME_DIR
                // (which holds D-Bus, systemd/private, ssh-agent, and gnupg sockets).
                if let Ok(xdg_rt) = std::env::var("XDG_RUNTIME_DIR")
                    && !xdg_rt.is_empty()
                {
                    let wayland = std::env::var("WAYLAND_DISPLAY").ok();
                    rw_paths.extend(media_runtime_sockets(
                        Path::new(&xdg_rt),
                        wayland.as_deref(),
                    ));
                }
                rw_paths.push(PathBuf::from("/dev/shm"));
                ro_paths.push(PathBuf::from("/dev/dri"));
                ro_paths.push(PathBuf::from("/var/cache/fontconfig"));
            }
        }

        // Keep only paths that actually exist on this host (plus explicit additions later)
        ro_paths.retain(|p| p.exists());
        rw_paths.retain(|p| p.exists());

        Self {
            profile,
            ro_paths,
            rw_paths,
            restrict_tcp,
            allowed_tcp_ports,
            allow_exec_in_rw,
        }
    }

    pub fn add_ro(&mut self, path: PathBuf) {
        if !self.ro_paths.contains(&path) {
            self.ro_paths.push(path);
        }
    }

    pub fn add_rw(&mut self, path: PathBuf) {
        if !self.rw_paths.contains(&path) {
            self.rw_paths.push(path);
        }
    }

    pub fn allow_tcp_port(&mut self, port: u16) {
        if !self.allowed_tcp_ports.contains(&port) {
            self.allowed_tcp_ports.push(port);
        }
    }

    pub fn allow_all_network(&mut self) {
        self.restrict_tcp = false;
    }
}

/// Queries the running Linux kernel's Landlock ABI version (returns `Ok(0)` if unsupported).
pub fn landlock_abi_version() -> Result<i32> {
    #[cfg(target_os = "linux")]
    unsafe {
        let ret = syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        );
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(38) || err.raw_os_error() == Some(95) {
                return Ok(0);
            }
            return Err(err).context("landlock_create_ruleset(VERSION) failed");
        }
        Ok(ret as i32)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(0)
    }
}

fn handled_fs_for_abi(abi: i32) -> u64 {
    let mut fs = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        fs |= ACCESS_FS_REFER;
    }
    if abi >= 3 {
        fs |= ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        fs |= ACCESS_FS_IOCTL_DEV;
    }
    fs
}

fn read_access_for_path(path: &Path, handled_fs: u64) -> u64 {
    let is_dir = path.is_dir();
    let mut mask = ACCESS_FS_READ_FILE | ACCESS_FS_EXECUTE;
    if is_dir {
        mask |= ACCESS_FS_READ_DIR;
    }
    if path.starts_with("/dev") {
        mask |= ACCESS_FS_IOCTL_DEV;
    }
    mask & handled_fs
}

fn write_access_for_path(path: &Path, handled_fs: u64, allow_exec: bool) -> u64 {
    let is_dir = path.is_dir();
    let mut mask = ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE | ACCESS_FS_TRUNCATE;
    if allow_exec {
        mask |= ACCESS_FS_EXECUTE;
    }
    if is_dir {
        mask |= ACCESS_FS_READ_DIR
            | ACCESS_FS_REMOVE_DIR
            | ACCESS_FS_REMOVE_FILE
            | ACCESS_FS_MAKE_DIR
            | ACCESS_FS_MAKE_REG
            | ACCESS_FS_MAKE_SOCK
            | ACCESS_FS_MAKE_FIFO
            | ACCESS_FS_MAKE_SYM
            | ACCESS_FS_REFER;
    }
    if path.starts_with("/dev") {
        mask |= ACCESS_FS_IOCTL_DEV;
    }
    mask & handled_fs
}

/// Applies `policy` irreversibly to the CURRENT process using Linux Landlock.
/// Once applied, neither this process nor any child can escape the allowlist.
pub fn enforce_landlock_self(policy: &SandboxPolicy) -> Result<i32> {
    let abi = landlock_abi_version()?;
    if abi <= 0 {
        bail!("Linux Landlock LSM is not enabled in the running kernel");
    }

    let handled_fs = handled_fs_for_abi(abi);
    if policy.restrict_tcp && abi < 4 {
        bail!(
            "Linux Landlock ABI v{abi} does not support TCP network restriction (requires ABI v4 / Linux 6.7+); pass --allow-net to run without network confinement"
        );
    }
    let handled_net = if policy.restrict_tcp {
        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
    } else {
        0
    };

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
    };

    // Struct size matches ABI (v1-v3 only had 8-byte handled_access_fs; v4+ has 16 bytes)
    let attr_size = if abi >= 4 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `attr` is valid for `attr_size` bytes matching the kernel's Landlock ABI.
        let ruleset_fd_raw = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0u32,
            )
        };
        if ruleset_fd_raw < 0 {
            return Err(std::io::Error::last_os_error()).context("landlock_create_ruleset failed");
        }
        // SAFETY: `ruleset_fd_raw` is a newly created valid FD owned exclusively by this scope.
        let ruleset_fd = unsafe { OwnedFd::from_raw_fd(ruleset_fd_raw as i32) };

        let add_path_rule = |path: &Path, access: u64| -> Result<()> {
            if access == 0 || !path.exists() {
                return Ok(());
            }
            let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(O_PATH | O_CLOEXEC)
                .open(path)
            else {
                return Ok(());
            };
            let rule = LandlockPathBeneathAttr {
                allowed_access: access,
                parent_fd: file.as_raw_fd(),
            };
            // SAFETY: `ruleset_fd` and `file` stay alive across the syscall; `rule` is initialized.
            let ret = unsafe {
                syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd.as_raw_fd(),
                    LANDLOCK_RULE_PATH_BENEATH,
                    &rule as *const LandlockPathBeneathAttr,
                    0u32,
                )
            };
            if ret < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("landlock_add_rule failed for `{}`", path.display()));
            }
            Ok(())
        };

        for p in &policy.ro_paths {
            let acc = read_access_for_path(p, handled_fs);
            add_path_rule(p, acc)?;
        }
        for p in &policy.rw_paths {
            let allow_exec = policy.allow_exec_in_rw && p != Path::new("/tmp");
            let acc = write_access_for_path(p, handled_fs, allow_exec);
            add_path_rule(p, acc)?;
        }

        if handled_net != 0 {
            for &port in &policy.allowed_tcp_ports {
                let net_rule = LandlockNetPortAttr {
                    allowed_access: ACCESS_NET_CONNECT_TCP,
                    port: port as u64,
                };
                // SAFETY: `ruleset_fd` is valid and `net_rule` is initialized.
                let ret = unsafe {
                    syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd.as_raw_fd(),
                        LANDLOCK_RULE_NET_PORT,
                        &net_rule as *const LandlockNetPortAttr,
                        0u32,
                    )
                };
                if ret < 0 {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("landlock net rule failed for port {port}"));
                }
            }
        }

        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` has no pointer arguments.
        if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("prctl(PR_SET_NO_NEW_PRIVS) failed");
        }

        // SAFETY: `ruleset_fd` is a valid Landlock ruleset descriptor.
        let res = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd.as_raw_fd(), 0u32) };
        if res < 0 {
            return Err(std::io::Error::last_os_error()).context("landlock_restrict_self failed");
        }
    }

    Ok(abi)
}

fn media_runtime_sockets(xdg_rt: &Path, wayland_display: Option<&str>) -> Vec<PathBuf> {
    let wl = wayland_display
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."))
        .unwrap_or("wayland-0");
    vec![
        xdg_rt.join(wl),
        xdg_rt.join("pipewire-0"),
        xdg_rt.join("pulse"),
    ]
}

/// Applies `policy` irreversibly to the current process and replaces it (`execvp`) with `program`.
pub fn exec_sandboxed(program: &str, args: &[String], policy: &SandboxPolicy) -> Result<()> {
    enforce_landlock_self(policy)?;
    let err = Command::new(program).args(args).exec();
    Err(err).with_context(|| format!("failed to exec `{program}` inside Landlock sandbox"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_runtime_sockets_never_expose_dbus_or_runtime_root() {
        let rt = Path::new("/run/user/1000");
        let sockets = media_runtime_sockets(rt, Some("wayland-1"));
        assert!(!sockets.contains(&rt.to_path_buf()));
        assert!(!sockets.contains(&rt.join("bus")));
        assert!(!sockets.contains(&rt.join("systemd")));
        assert!(sockets.contains(&rt.join("wayland-1")));
        assert!(sockets.contains(&rt.join("pipewire-0")));
        assert!(sockets.contains(&rt.join("pulse")));

        // Path traversal in WAYLAND_DISPLAY falls back safely to wayland-0
        let safe = media_runtime_sockets(rt, Some("../bus"));
        assert!(safe.contains(&rt.join("wayland-0")));
        assert!(!safe.contains(&rt.join("../bus")));
    }
}
