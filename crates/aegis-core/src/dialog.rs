//! Questions that wait for the user. KWin leaves behind the others a window that does not come from a click
//! on it, such as that of an application opened by a link of another one, and nobody sees what is asked.
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread::{self, JoinHandle},
};

/// Whether the last window told that something failed, or was cancelled.
static KNOWN: AtomicBool = AtomicBool::new(false);

/// Whether the user already knows why it did not go on, so that it is not told twice.
pub fn user_knows() -> bool {
    KNOWN.load(Ordering::Relaxed)
}

pub(crate) fn is_dialog(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .is_some_and(|name| name == "kdialog")
}

/// Shows a window of KDialog above the others and waits for the answer.
pub(crate) fn run(command: &mut Command) -> io::Result<Output> {
    let notice = command
        .get_args()
        .any(|arg| arg == "--sorry" || arg == "--error");
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let front = Front::new(child.id(), false);
    let output = child.wait_with_output()?;
    drop(front);
    KNOWN.store(notice || !output.status.success(), Ordering::Relaxed);
    Ok(output)
}

/// Brings the window that waits for an answer about this application, if there is one. It takes the keyboard,
/// because the user has just asked for the same again.
pub(crate) fn recall(id: &str) -> bool {
    let Some(pid) = waiting(id) else {
        return false;
    };
    drop(Front::new(pid, true));
    KNOWN.store(true, Ordering::Relaxed);
    true
}

fn waiting(id: &str) -> Option<u32> {
    let own = fs::metadata("/proc/self").ok()?.uid();
    fs::read_dir("/proc").ok()?.flatten().find_map(|entry| {
        let pid = entry.file_name().to_str()?.parse().ok()?;
        let path = entry.path();
        let mine = entry.metadata().ok()?.uid() == own;
        let dialog = fs::read_link(path.join("exe")).is_ok_and(|exe| exe.ends_with("kdialog"));
        (mine && dialog && mentions(&fs::read(path.join("cmdline")).ok()?, id)).then_some(pid)
    })
}

fn mentions(cmdline: &[u8], id: &str) -> bool {
    String::from_utf8_lossy(cmdline)
        .split(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
        .any(|word| word.trim_end_matches('.') == id)
}

/// The script that KWin runs for the window of a process, also if it appears later.
/// Without a click it does not take the keyboard from whoever is writing in another window.
fn script(pid: u32, activate: bool) -> String {
    let attention = if activate {
        "workspace.activeWindow = w;"
    } else {
        "if (!w.active) w.demandsAttention = true;"
    };
    format!(
        "const front = w => {{\n\
         if (!w || w.pid !== {pid}) return;\n\
         workspace.windowAdded.disconnect(front);\n\
         w.minimized = false;\n\
         w.desktops = [workspace.currentDesktop];\n\
         w.keepAbove = true;\n\
         workspace.raiseWindow(w);\n\
         {attention}\n\
         }};\n\
         workspace.windowAdded.connect(front);\n\
         workspace.windowList().forEach(front);\n"
    )
}

/// While it exists, KWin has the script. Where there is no KWin nothing happens.
struct Front {
    name: String,
    file: PathBuf,
    loading: Option<JoinHandle<()>>,
}

impl Front {
    fn new(pid: u32, activate: bool) -> Self {
        let name = format!("aegis-dialog-{pid}-{}", std::process::id());
        let folder =
            std::env::var_os("XDG_RUNTIME_DIR").map_or_else(std::env::temp_dir, Into::into);
        let file = folder.join(format!("{name}.js"));
        let loading = {
            let (name, file) = (name.clone(), file.clone());
            // Apart, so that a KWin that does not answer never delays the window.
            thread::spawn(move || {
                let _ = load(&name, &file, &script(pid, activate));
            })
        };
        Self {
            name,
            file,
            loading: Some(loading),
        }
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        if let Some(loading) = self.loading.take() {
            let _ = loading.join();
        }
        if fs::remove_file(&self.file).is_ok() {
            let _ = kwin(
                "/Scripting",
                "Scripting",
                &["unloadScript", "s", &self.name],
            );
        }
    }
}

fn load(name: &str, file: &Path, script: &str) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)?
        .write_all(script.as_bytes())?;
    let path = file.to_string_lossy();
    let number = kwin(
        "/Scripting",
        "Scripting",
        &["loadScript", "ss", &path, name],
    )?;
    let number = number
        .strip_prefix("i ")
        .and_then(|n| n.trim().parse::<u32>().ok())
        .ok_or_else(|| io::Error::other("KWin did not take the script"))?;
    kwin(&format!("/Scripting/Script{number}"), "Script", &["run"]).map(drop)
}

fn kwin(object: &str, interface: &str, call: &[&str]) -> io::Result<String> {
    let out = Command::new("/usr/bin/busctl")
        .args(["--user", "--auto-start=no", "--timeout=2", "call"])
        .args(["org.kde.KWin", object])
        .arg(format!("org.kde.kwin.{interface}"))
        .args(call)
        .stdin(Stdio::null())
        .output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other("KWin did not answer"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_is_found_by_its_application() {
        let line = b"kdialog\0--menu\0org.x.App has files outside the vault\0cancel\0";
        assert!(mentions(line, "org.x.App"));
        assert!(mentions(
            b"kdialog\0--password\0Master key to open org.x.App.\0",
            "org.x.App"
        ));
        assert!(!mentions(line, "org.x.Ap"));
        assert!(!mentions(b"kdialog\0org.x.App.Beta\0", "org.x.App"));
        assert_eq!(waiting("org.x.NobodyAsksAboutThis"), None);
    }

    #[test]
    fn it_only_takes_the_keyboard_after_a_click() {
        assert!(!script(7, false).contains("activeWindow"));
        assert!(script(7, true).contains("activeWindow"));
        assert!(script(7, true).contains("w.pid !== 7"));
    }

    #[test]
    fn a_cancelled_question_or_a_notice_is_already_known() {
        let run = |program: &str, args: &[&str]| run(Command::new(program).args(args)).unwrap();
        run("/usr/bin/true", &[]);
        assert!(!user_knows());
        run("/usr/bin/false", &[]);
        assert!(user_knows());
        run("/usr/bin/true", &[]);
        assert!(!user_knows());
        run("/usr/bin/true", &["--sorry", "text"]);
        assert!(user_knows());
        assert!(is_dialog("/usr/bin/kdialog") && is_dialog("kdialog") && !is_dialog("zenity"));
    }
}
