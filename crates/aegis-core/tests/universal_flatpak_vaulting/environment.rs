use aegis_core::env::SystemEnv;
use aegis_core::sys::CmdOutput;
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) struct MockVaultEnv {
    root: PathBuf,
    pub(super) home: PathBuf,
    state: Mutex<MockState>,
}

struct MockState {
    installed_flatpaks: Vec<(String, String, String, String)>, // (id, name, ver, install)
    ps_failed: bool,
    kill: Option<Kill>,
    free_space: u64,
    copy_fault: Option<CopyFault>,
    running_flatpaks: HashSet<String>,
    /// Active simulated FUSE mounts: mount_point -> enc_dir
    mounts: HashMap<PathBuf, PathBuf>,
    /// Simulated encrypted passwords per enc_dir
    passwords: HashMap<PathBuf, String>,
    /// Optional forced failure on Nth gocryptfs mount call (1-indexed)
    fail_on_mount_call: Option<usize>,
    mount_call_count: usize,
    /// Recorded `flatpak override` invocations
    flatpak_overrides: Vec<Vec<String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CopyFault {
    StartApp,
    NewData,
    Corrupt,
    RefuseCleanup,
}

/// Points at which the process disappears without running any cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kill {
    /// Half of the profile is in the vault.
    Copying,
    /// The copy is complete and is being opened again to verify it.
    Verifying,
    /// The original has just been replaced by an empty folder.
    Switched,
    /// Half of the original has been removed.
    Cleaning,
}

impl MockVaultEnv {
    pub(super) fn kill_at(&self, point: Kill) {
        self.state.lock().unwrap().kill = Some(point);
    }

    /// Panics once, outside the lock, as if the process had been killed there.
    fn die_at(&self, point: Kill) {
        let reached = self.state.lock().unwrap().kill.take_if(|k| *k == point);
        if reached.is_some() {
            std::panic::panic_any(point);
        }
    }

    /// Drops every mount, keeping what already reached the encrypted folder.
    pub(super) fn reboot(&self) {
        let mounts: Vec<PathBuf> = self.state.lock().unwrap().mounts.keys().cloned().collect();
        for mount in mounts {
            self.run_cmd("fusermount3", &["-u", mount.to_str().unwrap()])
                .unwrap();
        }
    }

    pub(super) fn set_free_space(&self, bytes: u64) {
        self.state.lock().unwrap().free_space = bytes;
    }

    fn backup_folder(&self) -> Option<PathBuf> {
        fs::read_dir(self.home.join(".var/app"))
            .ok()?
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.to_string_lossy().contains(".aegis-backup-"))
    }

    pub(super) fn set_fault(&self, fault: CopyFault) {
        self.state.lock().unwrap().copy_fault = Some(fault);
    }

    pub(super) fn clear_fault(&self) {
        self.state.lock().unwrap().copy_fault = None;
    }

    pub(super) fn fail_mount_on_call(&self, call: usize) {
        self.state.lock().unwrap().fail_on_mount_call = Some(call);
    }

    pub(super) fn flatpak_overrides(&self) -> Vec<Vec<String>> {
        self.state.lock().unwrap().flatpak_overrides.clone()
    }

    pub(super) fn new(name: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("aegis-ufv-{name}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home/tester");
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        fs::write(root.join("proc/mounts"), "").unwrap();

        fs::write(
            home.join(".local/bin/lanzar-con-boveda"),
            "#!/usr/bin/env bash\n",
        )
        .unwrap();

        Self {
            root,
            home,
            state: Mutex::new(MockState {
                installed_flatpaks: Vec::new(),
                ps_failed: false,
                kill: None,
                free_space: u64::MAX,
                copy_fault: None,
                running_flatpaks: HashSet::new(),
                mounts: HashMap::new(),
                passwords: HashMap::new(),
                fail_on_mount_call: None,
                mount_call_count: 0,
                flatpak_overrides: Vec::new(),
            }),
        }
    }

    pub(super) fn add_flatpak(&self, app_id: &str, name: &str, version: &str) {
        self.state.lock().unwrap().installed_flatpaks.push((
            app_id.into(),
            name.into(),
            version.into(),
            "system".into(),
        ));
        let desktop_dir = self.root.join("var/lib/flatpak/exports/share/applications");
        fs::create_dir_all(&desktop_dir).unwrap();
        fs::write(
            desktop_dir.join(format!("{app_id}.desktop")),
            format!(
                "[Desktop Entry]\nName={name}\nType=Application\nDBusActivatable=true\nExec=/usr/bin/flatpak run --branch=stable {app_id} @@u %U @@\n"
            ),
        )
        .unwrap();
    }

    pub(super) fn fail_ps(&self) {
        self.state.lock().unwrap().ps_failed = true;
    }

    pub(super) fn set_running(&self, app_id: &str, running: bool) {
        let mut st = self.state.lock().unwrap();
        if running {
            st.running_flatpaks.insert(app_id.into());
        } else {
            st.running_flatpaks.remove(app_id);
        }
    }

    pub(super) fn simulate_mounted_vault(&self, vault_name: &str) -> PathBuf {
        let mp = self.home.join("Vaults").join(vault_name);
        let enc = self
            .home
            .join(".local/share/plasma-vault")
            .join(format!("{vault_name}.enc"));
        fs::create_dir_all(&mp).unwrap();
        fs::create_dir_all(&enc).unwrap();
        let mut st = self.state.lock().unwrap();
        st.mounts.insert(mp.clone(), enc);
        self.update_proc_mounts_locked(&st);
        mp
    }

    fn update_proc_mounts_locked(&self, st: &MockState) {
        let mut content = String::new();
        for (mp, enc) in &st.mounts {
            content.push_str(&format!(
                "{} {} fuse.gocryptfs rw,nosuid,nodev 0 0\n",
                enc.display(),
                mp.display()
            ));
        }
        let _ = fs::write(self.root.join("proc/mounts"), content);
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if ty.is_symlink() {
                let target = fs::read_link(&from)?;
                if to.exists() || to.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&to);
                }
                std::os::unix::fs::symlink(target, &to)?;
            } else if ty.is_dir() {
                Self::copy_dir_recursive(&from, &to)?;
            } else {
                fs::copy(&from, &to)?;
            }
        }
        Ok(())
    }

    fn clear_dir(dir: &Path) {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.symlink_metadata().map(|m| m.is_dir()).unwrap_or(false) {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
}

impl Drop for MockVaultEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn ok(stdout: impl Into<String>) -> Result<CmdOutput> {
    Ok(CmdOutput {
        success: true,
        code: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    })
}

fn err(stderr: impl Into<String>) -> Result<CmdOutput> {
    Ok(CmdOutput {
        success: false,
        code: 1,
        stdout: String::new(),
        stderr: stderr.into(),
    })
}

impl SystemEnv for MockVaultEnv {
    fn root(&self) -> &Path {
        &self.root
    }

    fn home_dir(&self) -> PathBuf {
        self.home.clone()
    }

    fn uid(&self) -> u32 {
        1000
    }

    fn env_var(&self, _key: &str) -> Option<String> {
        None
    }

    fn command_exists(&self, program: &str) -> bool {
        matches!(
            program,
            "flatpak" | "gocryptfs" | "fusermount3" | "cp" | "mountpoint" | "busctl"
        )
    }

    fn free_space(&self, _path: &Path) -> Result<u64> {
        Ok(self.state.lock().unwrap().free_space)
    }

    fn remove_path(&self, path: &Path) -> Result<()> {
        if path.to_string_lossy().contains(".aegis-backup-")
            && self.state.lock().unwrap().kill == Some(Kill::Cleaning)
        {
            let half = fs::read_dir(path)?.next().unwrap()?.path();
            Self::copy_dir_recursive(path, &self.root.join("before-cleaning"))?;
            if half.is_dir() {
                fs::remove_dir_all(half)?;
            } else {
                fs::remove_file(half)?;
            }
            self.die_at(Kill::Cleaning);
        }
        if self.state.lock().unwrap().copy_fault == Some(CopyFault::RefuseCleanup) {
            anyhow::bail!("simulated cleanup failure");
        }
        let target = self.resolve_path(path);
        if target.is_dir() {
            fs::remove_dir_all(target)?;
        } else if target.exists() {
            fs::remove_file(target)?;
        }
        Ok(())
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        if args.first() == Some(&"ps")
            && self
                .backup_folder()
                .is_some_and(|dir| fs::read_dir(dir).unwrap().next().is_some())
        {
            self.die_at(Kill::Switched);
        }
        match program {
            "flatpak" => {
                let mut st = self.state.lock().unwrap();
                match args.first().copied() {
                    Some("list") => {
                        let mut lines = Vec::new();
                        for (id, name, ver, inst) in &st.installed_flatpaks {
                            lines.push(format!("{id}\t{name}\t{ver}\t{inst}"));
                        }
                        ok(lines.join("\n"))
                    }
                    Some("info") => {
                        let id = args.get(1).copied().unwrap_or("");
                        if st.installed_flatpaks.iter().any(|(i, _, _, _)| i == id) {
                            ok(format!("ID: {id}\n"))
                        } else {
                            err("not installed")
                        }
                    }
                    Some("ps") if st.ps_failed => err("unavailable"),
                    Some("ps") => {
                        let out: Vec<String> = st.running_flatpaks.iter().cloned().collect();
                        ok(out.join("\n"))
                    }
                    Some("override") => {
                        st.flatpak_overrides
                            .push(args.iter().map(|s| s.to_string()).collect());
                        ok("")
                    }
                    _ => ok(""),
                }
            }
            "cp" => {
                if args.len() >= 3 && args[0] == "-a" {
                    let src_raw = args[1].trim_end_matches("/.");
                    let dst_raw = args[2];
                    let src = self.resolve_path(Path::new(src_raw));
                    let dst = self.resolve_path(Path::new(dst_raw));
                    if self.state.lock().unwrap().kill == Some(Kill::Copying) {
                        let first = fs::read_dir(&src)?.next().unwrap()?;
                        if first.path().is_dir() {
                            Self::copy_dir_recursive(&first.path(), &dst.join(first.file_name()))?;
                        }
                        self.die_at(Kill::Copying);
                    }
                    if src.is_dir() {
                        if let Err(e) = Self::copy_dir_recursive(&src, &dst) {
                            return err(e.to_string());
                        }
                    } else if let Err(e) = fs::copy(&src, &dst) {
                        return err(e.to_string());
                    }
                    let mut state = self.state.lock().unwrap();
                    match state.copy_fault {
                        Some(CopyFault::StartApp) => {
                            state.running_flatpaks.insert("org.example.Test".to_owned());
                        }
                        Some(CopyFault::NewData) => fs::write(src.join("late"), "new")?,
                        Some(CopyFault::Corrupt) => fs::write(dst.join("profile"), "wrong")?,
                        _ => {}
                    }
                    return ok("");
                }
                err("unsupported cp invocation")
            }
            "fusermount3" | "fusermount" => {
                if args.len() >= 2 && args[0] == "-u" {
                    let mp = self.resolve_path(Path::new(args[1]));
                    let mut st = self.state.lock().unwrap();
                    if let Some(enc) = st.mounts.remove(&mp) {
                        let cipher_store = enc.join(".sim_cipher_store");
                        let _ = fs::remove_dir_all(&cipher_store);
                        let _ = Self::copy_dir_recursive(&mp, &cipher_store);
                        Self::clear_dir(&mp);
                        self.update_proc_mounts_locked(&st);
                        return ok("");
                    }
                    return err("not mounted");
                }
                err("invalid fusermount3 args")
            }
            "mountpoint" => {
                if args.len() >= 2 && args[0] == "-q" {
                    let mp = self.resolve_path(Path::new(args[1]));
                    let st = self.state.lock().unwrap();
                    return if st.mounts.contains_key(&mp) {
                        ok("")
                    } else {
                        err("not a mountpoint")
                    };
                }
                err("invalid mountpoint args")
            }
            "busctl" | "update-desktop-database" | "kbuildsycoca6" => ok(""),
            _ => err(format!("unexpected cmd {program}")),
        }
    }

    fn run_cmd_with_stdin(
        &self,
        program: &str,
        args: &[&str],
        stdin_data: &str,
    ) -> Result<CmdOutput> {
        if program != "gocryptfs" {
            return self.run_cmd(program, args);
        }

        if args.len() >= 3 && args[0] == "-init" {
            let enc = self.resolve_path(Path::new(args[2]));
            let pw = stdin_data.lines().next().unwrap_or("").to_string();
            fs::create_dir_all(enc.join(".sim_cipher_store"))?;
            fs::write(enc.join("gocryptfs.conf"), "{\"Version\": 2}\n")?;
            self.state.lock().unwrap().passwords.insert(enc, pw);
            return ok("");
        }

        if args.len() >= 3 && args[0] == "-q" {
            let positional: Vec<&str> = args
                .iter()
                .copied()
                .filter(|a| !a.starts_with('-'))
                .collect();
            if positional.len() < 2 {
                return err("missing gocryptfs mount paths");
            }
            let enc = self.resolve_path(Path::new(positional[0]));
            let mp = self.resolve_path(Path::new(positional[1]));
            let pw = stdin_data.lines().next().unwrap_or("");
            if self.state.lock().unwrap().mount_call_count == 1 {
                self.die_at(Kill::Verifying);
            }
            let mut st = self.state.lock().unwrap();
            st.mount_call_count += 1;
            if st.fail_on_mount_call == Some(st.mount_call_count) {
                return err("simulated gocryptfs mount error");
            }
            if let Some(expected_pw) = st.passwords.get(&enc)
                && expected_pw != pw
            {
                return err("Password incorrect.");
            }
            if !enc.join("gocryptfs.conf").exists() {
                return err("gocryptfs.conf missing");
            }
            fs::create_dir_all(&mp)?;
            let cipher_store = enc.join(".sim_cipher_store");
            if cipher_store.is_dir() {
                let _ = Self::copy_dir_recursive(&cipher_store, &mp);
            }
            st.mounts.insert(mp, enc);
            self.update_proc_mounts_locked(&st);
            return ok("");
        }

        err("unsupported gocryptfs args")
    }

    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        _prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        self.run_cmd(program, args)
    }

    fn service_is_active(&self, _unit: &str, _user: bool) -> bool {
        true
    }

    fn http_request(&self, _addr: &str, _method: &str, _path: &str) -> Result<(u16, String)> {
        Ok((200, String::new()))
    }
}
