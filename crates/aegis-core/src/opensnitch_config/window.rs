//! The window of OpenSnitch, `opensnitch-ui`. The daemon only talks to one interface, and this one
//! takes the place of Security whenever it opens, which its package makes it do at each login.
use super::{Attended, desktop_of_session, detect_opensnitch_unit, waits_for_setup};
use crate::env::{RealEnv, SystemEnv};
use crate::l10n::tr;
use crate::model::ActionOutcome;
use crate::trf;
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const PROGRAM: &str = "opensnitch-ui";
const SYSTEM_ENTRIES: &[&str] = &["/usr/etc/xdg/autostart", "/etc/xdg/autostart"];
/// The monitor looks every five seconds whether the place is free, and then the daemon connects.
const PATIENCE: Duration = Duration::from_secs(15);

/// Closes the window of OpenSnitch and keeps it from opening by itself, so that Security asks.
pub fn ask_in_security() -> ActionOutcome {
    let result = ask_in_security_within(PATIENCE, &RealEnv);
    ActionOutcome {
        action_id: "opensnitch-ask".into(),
        success: result.is_ok(),
        message: result.map_or_else(|error| error.to_string(), Into::into),
    }
}

fn ask_in_security_within(patience: Duration, env: &dyn SystemEnv) -> Result<&'static str> {
    ensure!(
        env.service_is_active("aegis-watchd.service", true),
        tr("The monitor of Security is off, so nobody would ask. Turn it on first.")
    );
    // Before closing it: if this fails, everything stays as it was.
    keep_closed(env)?;
    for process in processes(env) {
        env.run_cmd("kill", &[&process])?;
    }
    let until = Instant::now() + patience;
    ensure!(
        wait(until, || processes(env).is_empty()),
        tr("OpenSnitch is still open. Quit it from its icon in the system tray.")
    );
    let expected = env.service_is_active(&detect_opensnitch_unit(env), false)
        && desktop_of_session(env).is_some_and(|desktop| !waits_for_setup(env, &desktop));
    if expected && !wait(until, || Attended::load(env).is_some()) {
        return Ok(tr(
            "OpenSnitch is closed and will not open by itself. Security starts asking when the firewall connects to it.",
        ));
    }
    Ok(tr(
        "Security asks from now on. OpenSnitch will not open by itself.",
    ))
}

fn wait(until: Instant, done: impl Fn() -> bool) -> bool {
    while !done() {
        if Instant::now() >= until {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
    true
}

pub(super) fn opens_at_login(env: &dyn SystemEnv) -> bool {
    !entries(env).is_empty()
}

fn own_entries(env: &dyn SystemEnv) -> PathBuf {
    env.env_var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|folder| folder.is_absolute())
        .unwrap_or_else(|| env.home_dir().join(".config"))
        .join("autostart")
}

/// The login entries that open it, by their name. One of the person replaces that of the system
/// with the same name.
fn entries(env: &dyn SystemEnv) -> BTreeMap<OsString, String> {
    let mut entries = BTreeMap::new();
    let own = own_entries(env);
    for folder in SYSTEM_ENTRIES.iter().map(Path::new).chain([own.as_path()]) {
        for path in env.list_dir(folder).unwrap_or_default() {
            if path.extension().is_some_and(|ext| ext == "desktop")
                && let Some(name) = path.file_name()
                && let Ok(content) = env.read_file(&path)
            {
                entries.insert(name.to_owned(), content);
            }
        }
    }
    entries.retain(|_, content| {
        let hidden = value(content, "Hidden").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        !hidden && value(content, "Exec").is_some_and(|v| is_window(v.split_whitespace()))
    });
    entries
}

/// A value of the main group of a `.desktop` file.
fn value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    let mut group = content
        .lines()
        .skip_while(|line| line.trim() != "[Desktop Entry]")
        .skip(1)
        .take_while(|line| !line.starts_with('['));
    group.find_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name.trim() == key).then(|| value.trim())
    })
}

/// The same that its own settings do, which can undo it.
fn keep_closed(env: &dyn SystemEnv) -> Result<()> {
    for (name, content) in entries(env) {
        let mut hidden = String::with_capacity(content.len() + 16);
        for line in content.lines() {
            if line.split('=').next().is_some_and(|k| k.trim() == "Hidden") {
                continue;
            }
            hidden.push_str(line);
            hidden.push('\n');
            if line.trim() == "[Desktop Entry]" {
                hidden.push_str("Hidden=true\n");
            }
        }
        let path = env.resolve_path(&own_entries(env).join(name));
        crate::local_file::replace(&path, hidden.as_bytes()).with_context(|| {
            trf!(
                "{path} could not be written, so OpenSnitch would open again at login",
                path = path.display()
            )
        })?;
    }
    Ok(())
}

/// It is a program in Python, so its name can be the second word: `python3 /usr/bin/opensnitch-ui`.
fn is_window<'a>(words: impl Iterator<Item = &'a str>) -> bool {
    let name = |word: &'a str| {
        word.trim_matches('"')
            .rsplit('/')
            .next()
            .unwrap_or_default()
    };
    let mut names = words.map(name).filter(|name| !name.starts_with('-'));
    match names.next() {
        Some(first) if first.starts_with("python") => names.next() == Some(PROGRAM),
        first => first == Some(PROGRAM),
    }
}

/// Those of this person.
fn processes(env: &dyn SystemEnv) -> Vec<String> {
    let is_own = |folder: &Path| {
        let status = env.read_file(&folder.join("status")).unwrap_or_default();
        let mut lines = status.lines();
        let user = lines.find_map(|line| line.strip_prefix("Uid:")?.split_whitespace().next());
        user.is_some_and(|user| user == env.uid().to_string())
    };
    let mut found = Vec::new();
    for folder in env.list_dir(Path::new("/proc")).unwrap_or_default() {
        if let Some(id) = folder.file_name().and_then(|name| name.to_str())
            && id.bytes().all(|b| b.is_ascii_digit())
            && let Ok(line) = env.read_file(&folder.join("cmdline"))
            && is_window(line.split('\0').filter(|word| !word.is_empty()))
            && is_own(&folder)
        {
            found.push(id.to_owned());
        }
    }
    found
}

#[cfg(test)]
#[path = "window_tests.rs"]
mod tests;
