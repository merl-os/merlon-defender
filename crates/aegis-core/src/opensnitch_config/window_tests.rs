use super::*;
use crate::sys::CmdOutput;
use anyhow::bail;
use std::fs;

const ENTRY: &str = "[Desktop Entry]\nName=OpenSnitch\nExec=opensnitch-ui\nHidden=false\n\n[Desktop Action x]\nExec=x\n";
const SYSTEM: &str = "/etc/xdg/autostart/opensnitch_ui.desktop";
const OWN: &str = "/home/tester/.config/autostart/opensnitch_ui.desktop";

struct Computer {
    root: tempfile::TempDir,
    monitor: bool,
    firewall: bool,
    /// Whether the window ends when it is told to.
    obeys: bool,
}

impl Computer {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let computer = Self {
            root,
            monitor: true,
            firewall: false,
            obeys: true,
        };
        computer.runs(7, 1000, &["/usr/bin/python3", "/usr/bin/opensnitch-ui"]);
        computer.runs(8, 1000, &["vim", "opensnitch-ui"]);
        computer.runs(9, 1001, &["python3", "-u", "/usr/bin/opensnitch-ui"]);
        computer.write(SYSTEM, ENTRY);
        computer.write(
            "/etc/xdg/autostart/other.desktop",
            "[Desktop Entry]\nExec=other\n",
        );
        computer
    }

    fn write(&self, path: &str, content: &str) {
        self.write_file(Path::new(path), content, 0o644).unwrap();
    }

    fn runs(&self, id: u32, user: u32, words: &[&str]) {
        self.write(&format!("/proc/{id}/cmdline"), &(words.join("\0") + "\0"));
        let status = format!("Name:\tx\nUid:\t{user}\t{user}\t{user}\t{user}\n");
        self.write(&format!("/proc/{id}/status"), &status);
    }

    fn ask(&self) -> Result<&'static str> {
        ask_in_security_within(Duration::from_millis(150), self)
    }
}

impl SystemEnv for Computer {
    fn root(&self) -> &Path {
        self.root.path()
    }
    fn home_dir(&self) -> PathBuf {
        "/home/tester".into()
    }
    fn uid(&self) -> u32 {
        1000
    }
    fn env_var(&self, key: &str) -> Option<String> {
        (key == "XDG_RUNTIME_DIR").then(|| "/run/user/1000".into())
    }
    fn command_exists(&self, _: &str) -> bool {
        true
    }
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        let stdout = match program {
            "kill" => {
                if self.obeys {
                    fs::remove_dir_all(self.root().join("proc").join(args[0]))?;
                }
                String::new()
            }
            "systemctl" => "WAYLAND_DISPLAY=wayland-0\nXDG_CURRENT_DESKTOP=KDE\n".into(),
            _ => bail!("unexpected: {program}"),
        };
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout,
            stderr: String::new(),
        })
    }
    fn service_is_active(&self, unit: &str, user: bool) -> bool {
        match unit {
            "aegis-watchd.service" => user && self.monitor,
            _ => !user && self.firewall,
        }
    }
    fn http_request(&self, _: &str, _: &str, _: &str) -> Result<(u16, String)> {
        bail!("unused")
    }
}

#[test]
fn it_is_closed_and_does_not_open_at_login() {
    let computer = Computer::new();
    assert_eq!(processes(&computer), ["7"]); // not the editor, nor that of somebody else
    assert!(opens_at_login(&computer));
    computer.ask().unwrap();
    assert!(processes(&computer).is_empty());
    assert!(!opens_at_login(&computer));
    assert!(
        computer.path_exists(Path::new("/proc/8")) && computer.path_exists(Path::new("/proc/9"))
    );

    let own = computer.read_file(Path::new(OWN)).unwrap();
    assert_eq!(
        own,
        ENTRY
            .replace("Hidden=false\n", "")
            .replacen("]\n", "]\nHidden=true\n", 1)
    );
    assert_eq!(computer.read_file(Path::new(SYSTEM)).unwrap(), ENTRY);
    let entries = computer.list_dir(Path::new("/home/tester/.config/autostart"));
    assert_eq!(entries.unwrap(), [Path::new(OWN)]);

    // Its own settings can bring it back.
    computer.remove_path(Path::new(OWN)).unwrap();
    assert!(opens_at_login(&computer));
}

#[test]
fn it_only_says_that_security_asks_when_it_does() {
    let mut computer = Computer::new();
    let off = computer.ask().unwrap(); // there is nothing to wait for
    computer.firewall = true;
    let not_yet = computer.ask().unwrap();
    computer.write("/proc/42/comm", "aegis-watchd\n");
    computer.write(
        "/run/user/1000/aegis/firewall.json",
        r#"{"monitor": 42, "rules": []}"#,
    );
    let asks = computer.ask().unwrap();
    assert!(asks != not_yet && asks == off);
}

#[test]
fn nothing_changes_if_nobody_would_ask() {
    let mut computer = Computer::new();
    computer.monitor = false;
    assert!(computer.ask().is_err());
    assert_eq!(processes(&computer), ["7"]);
    assert!(opens_at_login(&computer));
}

#[test]
fn it_is_told_if_the_window_does_not_close() {
    let mut computer = Computer::new();
    computer.obeys = false;
    assert!(
        computer
            .ask()
            .unwrap_err()
            .to_string()
            .contains("still open")
    );
}
