use crate::sys::{self, CmdOutput};
use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The device and the number of a file in it.
pub type FileId = (u64, u64);

/// The file of the program that a process runs, and whose it is.
#[derive(Debug, Clone, Copy)]
pub struct Running {
    pub id: FileId,
    pub uid: u32,
}

/// Abstraction over filesystem, process execution, and service inspection so
/// `aegis-core` can run against the live host (`RealEnv`), a sysroot or ephemeral
/// container (`ChrootFsEnv`), or an isolated integration-test simulation (`SimLinuxEnv`).
pub trait SystemEnv: Send + Sync {
    fn root(&self) -> &Path;
    fn home_dir(&self) -> PathBuf;
    fn uid(&self) -> u32;

    /// Only the host may use its desktop keyring.
    fn is_live_desktop(&self) -> bool {
        false
    }

    fn is_container_mode(&self) -> bool {
        false
    }

    fn env_var(&self, key: &str) -> Option<String>;

    fn resolve_path(&self, path: &Path) -> PathBuf {
        let root = self.root();
        if root == Path::new("/") || path.starts_with(root) {
            path.to_path_buf()
        } else {
            let rel = path.strip_prefix("/").unwrap_or(path);
            root.join(rel)
        }
    }

    fn path_exists(&self, path: &Path) -> bool {
        let p = self.resolve_path(path);
        p.exists() || p.symlink_metadata().is_ok()
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.resolve_path(path).is_dir()
    }

    fn is_symlink(&self, path: &Path) -> bool {
        self.resolve_path(path)
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }

    fn read_link(&self, path: &Path) -> Result<PathBuf> {
        let p = self.resolve_path(path);
        fs::read_link(&p).with_context(|| format!("read_link {}", p.display()))
    }

    fn read_file(&self, path: &Path) -> Result<String> {
        let p = self.resolve_path(path);
        fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))
    }

    fn read_file_trimmed(&self, path: &Path) -> Option<String> {
        self.read_file(path).ok().map(|s| s.trim().to_string())
    }

    fn read_sysctl(&self, key: &str) -> Option<String> {
        let rel = key.replace('.', "/");
        self.read_file_trimmed(Path::new(&format!("/proc/sys/{rel}")))
    }

    fn write_file(&self, path: &Path, content: &str, mode: u32) -> Result<()> {
        let p = self.resolve_path(path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create_dir_all {}", parent.display()))?;
        }
        fs::write(&p, content).with_context(|| format!("write {}", p.display()))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {mode:o} {}", p.display()))?;
        Ok(())
    }

    /// Bytes that an unprivileged process can still write to the filesystem of `path`.
    fn free_space(&self, path: &Path) -> Result<u64> {
        let stat = rustix::fs::statvfs(self.resolve_path(path))?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }

    fn remove_path(&self, path: &Path) -> Result<()> {
        let p = self.resolve_path(path);
        match fs::symlink_metadata(&p) {
            Ok(meta) => {
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&p)
                        .with_context(|| format!("remove_dir_all {}", p.display()))?;
                } else {
                    fs::remove_file(&p).with_context(|| format!("remove_file {}", p.display()))?;
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("metadata {}", p.display())),
        }
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<PathBuf>> {
        let p = self.resolve_path(path);
        let mut items = Vec::new();
        for entry in fs::read_dir(&p).with_context(|| format!("read_dir {}", p.display()))? {
            let entry = entry?;
            let full = entry.path();
            let root = self.root();
            if root != Path::new("/")
                && let Ok(rel) = full.strip_prefix(root)
            {
                items.push(Path::new("/").join(rel));
                continue;
            }
            items.push(full);
        }
        Ok(items)
    }

    fn create_symlink(&self, target: &Path, link: &Path) -> Result<()> {
        let link_p = self.resolve_path(link);
        if let Some(parent) = link_p.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create_dir_all {}", parent.display()))?;
        }
        if fs::symlink_metadata(&link_p).is_ok() {
            let meta = fs::symlink_metadata(&link_p)?;
            if meta.file_type().is_dir() {
                fs::remove_dir_all(&link_p)?;
            } else {
                fs::remove_file(&link_p)?;
            }
        }
        std::os::unix::fs::symlink(target, &link_p)
            .with_context(|| format!("symlink {} -> {}", target.display(), link_p.display()))
    }

    /// Which file it is, wherever it is seen from.
    fn file_id(&self, path: &Path) -> Option<FileId> {
        let meta = fs::metadata(self.resolve_path(path)).ok()?;
        Some((meta.dev(), meta.ino()))
    }

    /// Whether only the administrator can change it, or what is on the way to it.
    fn is_protected(&self, path: &Path) -> bool {
        self.path_exists(path)
    }

    /// The file that a process runs, given its folder in `/proc`.
    fn running_program(&self, proc_dir: &Path) -> Option<Running> {
        let path = self.read_link(&proc_dir.join("exe")).ok()?;
        Some(Running {
            id: self.file_id(&path)?,
            uid: 0,
        })
    }

    fn command_exists(&self, program: &str) -> bool;
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput>;
    fn run_cmd_with_stdin(
        &self,
        program: &str,
        args: &[&str],
        _stdin_data: &str,
    ) -> Result<CmdOutput> {
        self.run_cmd(program, args)
    }
    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        prefer_pkexec: bool,
    ) -> Result<CmdOutput>;
    fn service_is_active(&self, unit: &str, user: bool) -> bool;
    fn http_request(&self, addr: &str, method: &str, path: &str) -> Result<(u16, String)>;

    /// Whether some process has `text` in its command line.
    fn process_runs(&self, text: &str) -> bool {
        self.run_cmd("pgrep", &["-f", text])
            .is_ok_and(|out| out.success)
    }

    /// What `mokutil --sb-state` says.
    fn secure_boot_state(&self) -> Result<String> {
        self.run_cmd("mokutil", &["--sb-state"])
            .map(|out| out.stdout)
    }
}

/// Live host environment delegating directly to `/` and OS tools.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealEnv;

impl SystemEnv for RealEnv {
    fn is_live_desktop(&self) -> bool {
        true
    }

    fn root(&self) -> &Path {
        Path::new("/")
    }

    fn home_dir(&self) -> PathBuf {
        PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/root".into()))
    }

    fn uid(&self) -> u32 {
        sys::current_uid()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn is_protected(&self, path: &Path) -> bool {
        sys::is_protected(path)
    }

    fn running_program(&self, proc_dir: &Path) -> Option<Running> {
        // The link leads to the file itself, also when its path means another thing here.
        let meta = fs::metadata(proc_dir.join("exe")).ok()?;
        Some(Running {
            id: (meta.dev(), meta.ino()),
            uid: meta.uid(),
        })
    }

    fn command_exists(&self, program: &str) -> bool {
        sys::command_exists(program)
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        sys::run_cmd(program, args)
    }

    fn run_cmd_with_stdin(
        &self,
        program: &str,
        args: &[&str],
        stdin_data: &str,
    ) -> Result<CmdOutput> {
        sys::run_cmd_with_stdin(program, args, stdin_data)
    }

    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        sys::run_privileged(program, args, prefer_pkexec)
    }

    fn service_is_active(&self, unit: &str, user: bool) -> bool {
        sys::systemctl_is_active(unit, user)
    }

    fn http_request(&self, addr: &str, method: &str, path: &str) -> Result<(u16, String)> {
        sys::http_local_request(addr, method, path)
    }

    fn process_runs(&self, text: &str) -> bool {
        sys::process_runs(text)
    }

    /// `mokutil` walks through every variable of the firmware, and the kernel makes who reads many
    /// of them wait. The usual answers only need two. The others are left to it.
    fn secure_boot_state(&self) -> Result<String> {
        match crate::boot_trust::usual_secure_boot() {
            Some(true) => Ok("SecureBoot enabled\n".into()),
            Some(false) => Ok("SecureBoot disabled\n".into()),
            None => Ok(self.run_cmd("mokutil", &["--sb-state"])?.stdout),
        }
    }
}

/// Filesystem-backed environment for `--root <sysroot>` and `--container-mode` provisioning/audits.
pub struct ChrootFsEnv {
    root: PathBuf,
    home: PathBuf,
    uid: u32,
    container_mode: bool,
    executed_cmds: Mutex<Vec<String>>,
}

impl ChrootFsEnv {
    pub fn new(root: PathBuf, container_mode: bool, target_user: Option<&str>) -> Self {
        let user = target_user
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                std::env::var("SUDO_USER")
                    .ok()
                    .filter(|u| !u.is_empty() && u != "root")
            })
            .or_else(|| std::env::var("USER").ok().filter(|u| !u.is_empty()))
            .unwrap_or_else(|| "root".into());

        let home = if user == "root" {
            if root == Path::new("/") {
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/root".into()))
            } else {
                PathBuf::from("/root")
            }
        } else {
            let var_home = root.join("var/home").join(&user);
            let ostree_booted = root.join("run/ostree-booted").exists();
            if var_home.exists() || ostree_booted {
                PathBuf::from(format!("/var/home/{user}"))
            } else {
                PathBuf::from(format!("/home/{user}"))
            }
        };

        let uid = if user == "root" {
            0
        } else if root == Path::new("/") {
            std::env::var("SUDO_UID")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&u| u != 0)
                .or_else(|| {
                    sys::run_cmd("id", &["-u", &user])
                        .ok()
                        .filter(|o| o.success)
                        .and_then(|o| o.stdout.trim().parse::<u32>().ok())
                })
                .unwrap_or_else(sys::current_uid)
        } else {
            1000
        };

        Self {
            root,
            home,
            uid,
            container_mode,
            executed_cmds: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_commands(&self) -> Vec<String> {
        self.executed_cmds.lock().unwrap().clone()
    }
}

impl SystemEnv for ChrootFsEnv {
    fn root(&self) -> &Path {
        &self.root
    }

    fn home_dir(&self) -> PathBuf {
        self.home.clone()
    }

    fn uid(&self) -> u32 {
        self.uid
    }

    fn is_container_mode(&self) -> bool {
        self.container_mode
    }

    fn env_var(&self, key: &str) -> Option<String> {
        match key {
            "HOME" => Some(self.home.to_string_lossy().to_string()),
            "XDG_RUNTIME_DIR" => Some(format!("/run/user/{}", self.uid)),
            _ if self.root == Path::new("/") => std::env::var(key).ok(),
            _ => None,
        }
    }

    fn command_exists(&self, program: &str) -> bool {
        if self.root == Path::new("/") {
            return sys::command_exists(program);
        }
        if program.contains('/') {
            return self.resolve_path(Path::new(program)).exists();
        }
        for dir in [
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ] {
            if self.resolve_path(&Path::new(dir).join(program)).is_file() {
                return true;
            }
        }
        false
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        if !self.container_mode && self.root == Path::new("/") {
            return sys::run_cmd(program, args);
        }
        let line = if args.is_empty() {
            program.to_string()
        } else {
            format!("{program} {}", args.join(" "))
        };
        self.executed_cmds.lock().unwrap().push(line.clone());
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout: format!("[container-mode] {line}\n"),
            stderr: String::new(),
        })
    }

    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        if !self.container_mode && self.root == Path::new("/") {
            return sys::run_privileged(program, args, prefer_pkexec);
        }
        self.run_cmd(program, args)
    }

    fn service_is_active(&self, unit: &str, user: bool) -> bool {
        if !self.container_mode && self.root == Path::new("/") {
            return sys::systemctl_is_active(unit, user);
        }
        false
    }

    fn http_request(&self, addr: &str, method: &str, path: &str) -> Result<(u16, String)> {
        if !self.container_mode && self.root == Path::new("/") {
            return sys::http_local_request(addr, method, path);
        }
        anyhow::bail!("container-mode: live HTTP request to {addr} {method} {path} skipped")
    }
}
