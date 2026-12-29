//! Clears the clipboard a while after something has been copied, whatever it is: a text, an image,
//! some files or the password of a password manager, which Klipper does not keep in its history.
use aegis_core::privacy;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// How often the settings are looked at.
const PACE: Duration = Duration::from_secs(5);

/// What `wl-paste` runs with each thing that is copied.
const TELL: &str = r#"some=$(head -c 1 | wc -c)
if [ "$CLIPBOARD_STATE" = data ] && [ "$some" -eq 0 ]; then echo nil; else echo "$CLIPBOARD_STATE"; fi
exec cat >/dev/null"#;

/// Since when there is something in the clipboard.
#[derive(Default)]
struct Held {
    since: Option<Instant>,
    /// Of what was there, when it can only be asked for.
    hash: u64,
}

impl Held {
    /// With the state that `wl-paste --watch` gives. The same thing copied again counts from then.
    fn noticed(&mut self, state: &str, now: Instant) {
        self.since = (!matches!(state, "nil" | "clear")).then_some(now);
    }

    fn asked(&mut self, hash: u64, now: Instant) {
        if hash == 0 {
            self.since = None;
        } else if hash != self.hash || self.since.is_none() {
            self.since = Some(now);
        }
        self.hash = hash;
    }

    /// What is left until it has to be cleared.
    fn left(&self, limit: Duration, now: Instant) -> Option<Duration> {
        Some(limit.saturating_sub(now.duration_since(self.since?)))
    }
}

/// `wl-paste`, which says when the clipboard changes. Ended when it is no longer needed.
struct Watcher {
    child: Child,
    states: Receiver<String>,
}

impl Watcher {
    fn start() -> Option<Self> {
        // What was copied goes through its input: it is read, because some programs do not expect
        // that nobody wants it, and thrown away.
        // Empty it is not a copy: that is how the widget of the taskbar clears it.
        let mut child = Command::new("wl-paste")
            .args(["--watch", "sh", "-c"])
            .arg(TELL)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let lines = BufReader::new(child.stdout.take()?).lines();
        let (sender, states) = mpsc::channel();
        thread::spawn(move || {
            for state in lines.map_while(Result::ok) {
                if sender.send(state).is_err() {
                    break;
                }
            }
        });
        Some(Self { child, states })
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Without a limit it starts no program and only looks at the settings.
pub(super) fn watch() {
    let mut watcher = None;
    let mut held = Held::default();
    loop {
        let limit = Duration::from_secs(privacy::load_privacy_config().clipboard_autoclear_secs);
        if limit.is_zero() {
            watcher = None;
            held = Held::default();
            thread::sleep(PACE);
            continue;
        }
        if watcher.is_none() {
            watcher = Watcher::start();
        }
        let pause = held.left(limit, Instant::now()).unwrap_or(PACE).min(PACE);
        match watcher.as_ref().map(|w| w.states.recv_timeout(pause)) {
            Some(Ok(state)) => held.noticed(&state, Instant::now()),
            Some(Err(RecvTimeoutError::Timeout)) => {}
            // It is not there, or this session is not of Wayland.
            Some(Err(RecvTimeoutError::Disconnected)) | None => {
                watcher = None;
                thread::sleep(pause);
                held.asked(privacy::current_clipboard_hash(), Instant::now());
            }
        }
        let now = Instant::now();
        if held.left(limit, now).is_some_and(|left| left.is_zero()) {
            // If it could not be done, it is tried again later.
            held.since = (!privacy::clear_clipboard_now().success).then_some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(30);

    fn after(seconds: u64, start: Instant) -> Instant {
        start + Duration::from_secs(seconds)
    }

    #[test]
    fn everything_that_is_copied_counts_from_then() {
        let start = Instant::now();
        for state in ["data", "sensitive", ""] {
            let mut held = Held::default();
            assert_eq!(held.left(LIMIT, start), None);
            held.noticed(state, start);
            assert_eq!(
                held.left(LIMIT, after(10, start)),
                Some(Duration::from_secs(20))
            );
            held.noticed(state, after(10, start));
            assert_eq!(held.left(LIMIT, after(10, start)), Some(LIMIT));
            assert_eq!(held.left(LIMIT, after(99, start)), Some(Duration::ZERO));
        }
    }

    #[test]
    fn an_empty_clipboard_is_not_cleared() {
        let start = Instant::now();
        for state in ["nil", "clear"] {
            let mut held = Held::default();
            held.noticed("data", start);
            held.noticed(state, after(1, start));
            assert_eq!(held.left(LIMIT, after(99, start)), None);
        }
    }

    #[test]
    fn what_is_told_of_each_copy() {
        for (state, content, told) in [
            ("data", "text", "data"),
            ("data", "", "nil"),
            ("sensitive", "", "sensitive"),
            ("clear", "", "clear"),
        ] {
            let script = format!("printf '%s' \"$1\" | sh -c '{TELL}'");
            let output = Command::new("sh")
                .args(["-c", &script, "sh", content])
                .env("CLIPBOARD_STATE", state)
                .output()
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), told);
        }
    }

    #[test]
    fn another_limit_counts_for_what_was_already_there() {
        let start = Instant::now();
        let mut held = Held::default();
        held.noticed("data", start);
        let longer = Duration::from_secs(300);
        assert_eq!(
            held.left(longer, after(60, start)),
            Some(Duration::from_secs(240))
        );
    }

    #[test]
    fn asking_only_counts_again_when_it_changes() {
        let start = Instant::now();
        let mut held = Held::default();
        held.asked(7, start);
        held.asked(7, after(20, start));
        assert_eq!(
            held.left(LIMIT, after(20, start)),
            Some(Duration::from_secs(10))
        );
        held.asked(8, after(20, start));
        assert_eq!(held.left(LIMIT, after(20, start)), Some(LIMIT));
        held.asked(0, after(21, start));
        assert_eq!(held.left(LIMIT, after(99, start)), None);
    }
}
