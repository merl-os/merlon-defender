//! Desktop notifications with buttons.
//!
//! `notify-send -A` stays connected to the session bus until someone closes the notification. The
//! bus of the user runs out of descriptors with some 500 connections and takes the whole session
//! with it, so only the newest notifications keep their program waiting for an answer.
use aegis_core::l10n::tr;
use aegis_core::sys::spawn_reading;
use std::collections::VecDeque;
use std::io::Read;
use std::process::Child;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;

const MAX_WAITING: usize = 8;

static WAITING: Waiting = Waiting::new();

/// The programs that wait for an answer, the oldest first.
struct Waiting(Mutex<(u64, VecDeque<(u64, Child)>)>);

impl Waiting {
    const fn new() -> Self {
        Self(Mutex::new((0, VecDeque::new())))
    }

    fn lock(&self) -> MutexGuard<'_, (u64, VecDeque<(u64, Child)>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes room for one more. The notification of a program that is ended stays on the screen and
    /// in the log: only its buttons stop working.
    fn add(&self, child: Child) -> u64 {
        let mut guard = self.lock();
        let (next, list) = &mut *guard;
        while list.len() >= MAX_WAITING {
            if let Some((_, oldest)) = list.pop_front() {
                end(oldest);
            }
        }
        *next += 1;
        list.push_back((*next, child));
        *next
    }

    fn remove(&self, id: u64) {
        let found = {
            let mut guard = self.lock();
            let place = guard.1.iter().position(|(other, _)| *other == id);
            place.and_then(|place| guard.1.remove(place))
        };
        if let Some((_, child)) = found {
            end(child);
        }
    }

    /// Runs the program and returns what it wrote, or nothing if a newer one took its place.
    fn answer(&self, program: &str, args: &[&str]) -> Option<String> {
        let mut child = spawn_reading(program, args).ok()?;
        let mut out = child.stdout.take()?;
        let id = self.add(child);
        let mut text = String::new();
        let read = out.read_to_string(&mut text);
        self.remove(id);
        read.ok()?;
        Some(text)
    }
}

/// It has closed its output or it is no longer needed. Without the wait it would remain as a zombie.
fn end(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Shows a notification and calls `chosen` with the button that is pressed. It does not wait.
pub(super) fn ask(
    urgency: &str,
    icon: &str,
    title: &str,
    body: &str,
    buttons: &[(&str, &str)],
    chosen: impl FnOnce(&str) + Send + 'static,
) {
    let mut args: Vec<String> = ["-a", tr("Security"), "-u", urgency, "-i", icon]
        .map(String::from)
        .into();
    for (id, label) in buttons {
        args.extend(["-A".into(), format!("{id}={label}")]);
    }
    args.extend(["--".into(), title.into(), body.into()]);
    thread::spawn(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if let Some(answer) = WAITING.answer("notify-send", &args) {
            chosen(answer.trim());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn the_answer_arrives_and_nothing_is_left_waiting() {
        let waiting = Waiting::new();
        let answer = waiting.answer("sh", &["-c", "echo open"]);
        assert_eq!(answer.as_deref(), Some("open\n"));
        assert!(waiting.lock().1.is_empty());
        assert_eq!(waiting.answer("/nonexistent/program", &[]), None);
        assert!(waiting.lock().1.is_empty());
    }

    #[test]
    fn only_the_newest_ones_wait() {
        let waiting = Arc::new(Waiting::new());
        let mut threads = Vec::new();
        let mut pids = Vec::new();
        for n in 1..=MAX_WAITING + 3 {
            let other = waiting.clone();
            threads.push(thread::spawn(move || other.answer("sleep", &["60"])));
            let limit = Instant::now() + Duration::from_secs(10);
            while waiting.lock().0 < n as u64 {
                assert!(Instant::now() < limit, "the program {n} did not start");
                thread::sleep(Duration::from_millis(5));
            }
            let guard = waiting.lock();
            assert!(guard.1.len() <= MAX_WAITING);
            pids.push(guard.1.back().unwrap().1.id());
        }
        let left: Vec<u32> = waiting.lock().1.iter().map(|(_, c)| c.id()).collect();
        assert_eq!(left, pids[3..]);

        // The threads of those that were ended have finished too.
        for thread in threads.drain(..3) {
            assert_eq!(thread.join().unwrap().as_deref(), Some(""));
        }
        let ids: Vec<u64> = waiting.lock().1.iter().map(|(id, _)| *id).collect();
        ids.into_iter().for_each(|id| waiting.remove(id));
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(waiting.lock().1.is_empty());
    }
}
