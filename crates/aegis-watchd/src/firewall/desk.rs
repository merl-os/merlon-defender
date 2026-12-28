//! Shows the questions one by one, and takes each answer to the daemon.
//!
//! The daemon only asks one thing at a time, and until it has an answer it applies the default
//! action to the rest, also to the other connections that the same program opens. So it gets an
//! answer at once: a rule that blocks that program there for a short while. Linux tries to connect
//! again by itself, so what the user answers arrives in time as another rule. If nobody answers,
//! the default action is applied, and the question stays on the screen.
use super::protocol::{Connection, Rule};
use super::question::{self, Answer, Question, Scope, Subject};
use super::{Ask, Daemon};
use aegis_core::env::SystemEnv;
use serde::Deserialize;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration as Time, Instant};

/// Enough to read it and answer without the program noticing. The rule of `Answer::Wait` lasts the
/// same. Linux tries to connect again after 1, 2, 3, 4, 5, 7, 11, 19 and 35 seconds.
const HOLD: Time = Time::from_secs(18);
/// More than these are not read by anybody.
const MOST: usize = 8;
/// The programs that connect tend to do it several times in a row, and opening the window again
/// takes longer than showing another question.
const KEEP_WINDOW: Time = Time::from_secs(60);
/// A window that ends sooner has not been able to open.
const TOO_SOON: Time = Time::from_secs(3);
const GIVE_UP: Time = Time::from_secs(120);

pub enum Event {
    Ask(Connection, Box<dyn Ask>),
    /// The daemon has gone, or another program asks now.
    Gone,
    Answered(u32, Reply),
    Closed(u32),
}

/// A line of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct Reply {
    id: u64,
    #[serde(flatten)]
    answer: Answer,
}

struct Pending {
    question: Question,
    subject: Subject,
    /// What stops the connection meanwhile, and until when.
    wait: Rule,
    until: Instant,
}

struct Window {
    number: u32,
    child: Child,
    input: ChildStdin,
    since: Instant,
}

pub struct Desk {
    daemon: Arc<Daemon>,
    env: Box<dyn SystemEnv + Send>,
    /// Opens the window: with its standard input and output, and nobody else in between.
    open: Box<dyn Fn() -> Vec<Command> + Send>,
    events: Sender<Event>,
    pending: Vec<Pending>,
    window: Option<Window>,
    windows: u32,
    next: u64,
    idle_since: Instant,
    /// It could not be opened, so nobody is asked for a while.
    unable_until: Option<Instant>,
}

impl Desk {
    pub fn new(
        daemon: Arc<Daemon>,
        env: Box<dyn SystemEnv + Send>,
        open: Box<dyn Fn() -> Vec<Command> + Send>,
        events: Sender<Event>,
    ) -> Self {
        Self {
            daemon,
            env,
            open,
            events,
            pending: Vec::new(),
            window: None,
            windows: 0,
            next: 0,
            idle_since: Instant::now(),
            unable_until: None,
        }
    }

    pub fn run(mut self, received: &Receiver<Event>) {
        loop {
            let event = match self.next_deadline() {
                Some(at) => received.recv_timeout(at.saturating_duration_since(Instant::now())),
                None => received.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match event {
                Ok(event) => self.handle(event),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.check(Instant::now());
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        (self.window.is_some() && self.pending.is_empty()).then(|| self.idle_since + KEEP_WINDOW)
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Ask(connection, call) => self.ask(&connection, &*call),
            Event::Gone => {
                self.pending.clear();
                self.show();
            }
            Event::Answered(window, reply) => {
                if self.window.as_ref().is_some_and(|w| w.number == window) {
                    self.answered(reply);
                }
            }
            Event::Closed(window) => {
                if let Some(mut closed) = self.window.take_if(|w| w.number == window) {
                    let _ = closed.child.wait();
                    if closed.since.elapsed() < TOO_SOON {
                        self.unable();
                    } else {
                        self.show();
                    }
                }
            }
        }
    }

    /// What happens just because the time passes.
    fn check(&mut self, now: Instant) {
        if self.pending.is_empty() && now >= self.idle_since + KEEP_WINDOW {
            self.close();
        }
    }

    fn ask(&mut self, connection: &Connection, call: &dyn Ask) {
        let cgroup = question::cgroup(connection, &*self.env);
        let now = chrono::Utc::now().timestamp();
        if let Some(rule) = question::of_service(connection, &cgroup, now) {
            call.answer(&rule);
            return self.daemon.remember(&rule);
        }
        if self
            .unable_until
            .is_some_and(|until| Instant::now() < until)
        {
            return call.pass();
        }
        let subject = Subject::new(connection);
        let wait = self.daemon.rule(&subject, Answer::Wait);
        let same = self.pending.iter().find(|p| p.subject == subject);
        if same.is_some() || self.pending.len() >= MOST {
            // While there is somebody answering, it waits for its turn.
            let mut asked = same.map_or(&self.pending[..], std::slice::from_ref).iter();
            return if asked.any(|p| Instant::now() < p.until) {
                call.answer(&Rule {
                    duration: "once".into(),
                    ..wait
                });
            } else {
                call.pass();
            };
        }
        call.answer(&wait);
        self.next += 1;
        self.pending.push(Pending {
            question: Question::new(self.next, connection, &cgroup, &*self.env),
            subject,
            wait,
            until: Instant::now() + HOLD,
        });
        self.show();
    }

    fn answered(&mut self, reply: Reply) {
        let Some(at) = self.pending.iter().position(|p| p.question.id == reply.id) else {
            return;
        };
        let answered = self.pending.remove(at);
        let scope = match reply.answer {
            Answer::Allow { scope, .. } | Answer::Block { scope, .. } => scope,
            Answer::Later | Answer::Wait => Scope::Program,
        };
        self.daemon
            .add(&self.daemon.rule(&answered.subject, reply.answer));
        // This may also be the answer for others of the same program.
        let same = |p: &mut Pending| p.subject.is_within(&answered.subject, scope);
        let solved: Vec<Pending> = self.pending.extract_if(.., same).collect();
        let waits = solved.into_iter().map(|p| p.wait);
        self.daemon
            .remove(std::iter::once(answered.wait).chain(waits).collect());
        self.show();
    }

    /// Opens the window if there is something to ask, and tells it what to show.
    fn show(&mut self) {
        self.idle_since = Instant::now();
        if self.pending.is_empty() && self.window.is_none() {
            return;
        }
        let state = serde_json::json!({
            "question": self.pending.first().map(|p| &p.question),
            "default": self.daemon.default_action(),
            "more": self.pending.len().saturating_sub(1),
        });
        if self.window.is_none() {
            self.window = self.open_window();
        }
        let Some(window) = &mut self.window else {
            return self.unable();
        };
        // If it is not there any more, `Closed` arrives.
        let _ = writeln!(window.input, "{state}");
    }

    fn open_window(&mut self) -> Option<Window> {
        let commands = (self.open)();
        let mut child = commands.into_iter().find_map(|mut command| {
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()
        })?;
        let (input, output) = (child.stdin.take()?, child.stdout.take()?);
        self.windows += 1;
        let (number, events) = (self.windows, self.events.clone());
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                match serde_json::from_str(&line) {
                    Ok(reply) => _ = events.send(Event::Answered(number, reply)),
                    Err(e) => eprintln!("aegis-watchd: the window of the firewall: {e}"),
                }
            }
            let _ = events.send(Event::Closed(number));
        });
        Some(Window {
            number,
            child,
            input,
            since: Instant::now(),
        })
    }

    fn close(&mut self) {
        if let Some(Window {
            input, mut child, ..
        }) = self.window.take()
        {
            drop(input); // it ends by itself
            thread::spawn(move || child.wait());
        }
    }

    fn unable(&mut self) {
        eprintln!("aegis-watchd: the window that asks about the connections could not be opened");
        self.daemon
            .remove(self.pending.drain(..).map(|p| p.wait).collect());
        self.unable_until = Some(Instant::now() + GIVE_UP);
    }
}

#[cfg(test)]
#[path = "desk_tests.rs"]
mod tests;
