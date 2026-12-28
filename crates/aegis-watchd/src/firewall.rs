//! Security asks about the connections that the firewall does not know, instead of the program of
//! OpenSnitch.
//!
//! The daemon of OpenSnitch runs as root and connects to the socket of whoever asks. It does what
//! it is told without a password, so this only listens to root, and only the window that this
//! opens can answer. If `opensnitch-ui` is running, it is the one that asks.
mod desk;
mod http2;
mod protocol;
mod question;
mod record;

use crate::tray;
use aegis_core::env::RealEnv;
use aegis_core::opensnitch_config::{
    Attended, KnownRule, OPENSNITCH_CONFIG_PATH, desktop_of_session, waits_for_setup,
};
use desk::{Desk, Event};
use http2::{Call, Service, serve};
use prost::Message;
use protocol::{
    Alert, CHANGE_RULE, Client, Connection, DELETE_RULE, Notification, NotificationReply, Ping,
    Rule,
};
use question::{Answer, Subject};
use record::Record;
use std::fs;
use std::io;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// How often it looks whether the socket is still its own.
const LOOK: Duration = Duration::from_secs(3);
const WAIT: Duration = Duration::from_secs(5);
/// Without the firewall there is nothing to do until somebody installs it.
const NOT_INSTALLED: Duration = Duration::from_secs(60);

/// Who waits for an answer.
pub trait Ask: Send {
    fn answer(&self, rule: &Rule);
    /// Leaves it to the default action.
    fn pass(&self);
}

impl Ask for Call {
    fn answer(&self, rule: &Rule) {
        self.finish(&rule.encode_to_vec());
    }

    fn pass(&self) {
        const UNAVAILABLE: u8 = 14;
        self.fail(UNAVAILABLE, "Nobody to ask");
    }
}

/// The channel through which the daemon receives orders.
trait Orders: Send {
    fn order(&self, order: &Notification) -> bool;
}

impl Orders for Call {
    fn order(&self, order: &Notification) -> bool {
        self.send(&order.encode_to_vec())
    }
}

#[derive(Default)]
struct State {
    /// Number of the connection that it belongs to. The daemon opens another one when it restarts.
    connection: u64,
    channel: Option<Box<dyn Orders>>,
    default_action: String,
    rules: Vec<KnownRule>,
    orders: u64,
}

/// What is known of the daemon while it is connected.
#[derive(Default)]
pub struct Daemon(Mutex<State>, Mutex<Record>);

impl Daemon {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, change: impl FnOnce(&mut Record)) {
        let mut record = self.1.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut record);
        record.save(&RealEnv, Instant::now());
    }

    fn default_action(&self) -> String {
        match self.state().default_action.as_str() {
            "" => "deny".into(),
            action => action.into(),
        }
    }

    fn rule(&self, subject: &Subject, answer: Answer) -> Rule {
        let now = chrono::Utc::now().timestamp();
        question::rule(
            subject,
            answer,
            &self.default_action(),
            now,
            &self.state().rules,
        )
    }

    fn order(&self, action: i32, rules: Vec<Rule>) {
        let mut state = self.state();
        state.orders += 1;
        let order = Notification {
            id: state.orders,
            action,
            rules,
        };
        if !state.channel.as_ref().is_some_and(|c| c.order(&order)) {
            eprintln!("aegis-watchd: the firewall is not listening");
        }
    }

    fn remove(&self, rules: Vec<Rule>) {
        if !rules.is_empty() {
            self.order(DELETE_RULE, rules);
        }
    }

    fn add(&self, rule: &Rule) {
        self.order(CHANGE_RULE, vec![rule.clone()]);
        self.remember(rule);
    }

    fn remember(&self, rule: &Rule) {
        if !["always", "until restart"].contains(&rule.duration.as_str()) {
            return; // it removes the others by itself
        }
        let mut state = self.state();
        state.rules.retain(|known| known.name != rule.name);
        state.rules.push(question::summary(rule));
        Self::write(&state);
    }

    /// For the window of Security and for its checks.
    fn write(state: &State) {
        let attended = Attended {
            monitor: std::process::id(),
            rules: state.rules.clone(),
        };
        if let Err(e) = attended.save(&RealEnv) {
            eprintln!("aegis-watchd: the rules of the firewall: {e}");
        }
    }
}

/// One connection of the daemon.
struct Session {
    number: u64,
    daemon: Arc<Daemon>,
    events: Mutex<Sender<Event>>,
}

impl Session {
    fn subscribe(&self, client: Client, call: &Call) {
        let config = serde_json::from_str::<serde_json::Value>(&client.config).unwrap_or_default();
        {
            let mut state = self.daemon.state();
            state.default_action = config["DefaultAction"].as_str().unwrap_or("deny").into();
            state.rules = client.rules.iter().map(question::summary).collect();
            Daemon::write(&state);
        }
        // From this configuration it takes the default action to have while it is connected.
        call.finish(
            &Client {
                rules: Vec::new(),
                ..client
            }
            .encode_to_vec(),
        );
    }

    fn event(&self, event: Event) {
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = events.send(event);
    }

    fn attend(&self, method: &str, message: &[u8], call: Call) -> Result<(), prost::DecodeError> {
        match method {
            "Ping" => {
                let Ping { id, statistics } = Ping::decode(message)?;
                let reply = Ping {
                    id,
                    statistics: None,
                };
                call.finish(&reply.encode_to_vec()); // it waits for it to go on
                let events = statistics.unwrap_or_default().events;
                self.daemon.record(|record| record.add(&events, &RealEnv));
            }
            "Subscribe" => self.subscribe(Client::decode(message)?, &call),
            "Notifications" => {
                let reply = NotificationReply::decode(message)?;
                if reply.id == 0 {
                    call.open();
                    self.daemon.state().channel = Some(Box::new(call));
                } else if reply.code != 0 {
                    eprintln!("aegis-watchd: the firewall rejects a rule: {}", reply.data);
                }
            }
            "AskRule" => self.event(Event::Ask(Connection::decode(message)?, Box::new(call))),
            "PostAlert" => {
                let alert = Alert::decode(message)?;
                if !alert.text.is_empty() {
                    eprintln!("aegis-watchd: the firewall says: {}", alert.text);
                }
                let now = chrono::Utc::now().timestamp();
                self.daemon.record(|record| record.tell(&alert, now));
                let reply = Ping {
                    id: alert.id,
                    statistics: None,
                };
                call.finish(&reply.encode_to_vec());
            }
            _ => {
                const UNIMPLEMENTED: u8 = 12;
                call.fail(UNIMPLEMENTED, "Unknown method");
            }
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut state = self.daemon.state();
        if state.connection == self.number {
            state.channel = None;
            state.rules.clear();
            Attended::forget(&RealEnv);
            drop(state);
            self.daemon.record(Record::end);
            self.event(Event::Gone);
        }
    }
}

impl Service for Session {
    fn call(&self, method: &str, message: &[u8], call: Call) {
        if let Err(e) = self.attend(method, message, call.clone()) {
            const INVALID: u8 = 3;
            call.fail(INVALID, &e.to_string());
        }
    }
}

/// Where the daemon looks for who asks, if it is a socket of this computer.
fn address_of(config: &str) -> Option<PathBuf> {
    let config: serde_json::Value = serde_json::from_str(config).ok()?;
    let path = config["Server"]["Address"]
        .as_str()?
        .strip_prefix("unix:")?;
    let path = format!("/{}", path.trim_start_matches('/'));
    (path.len() > 1).then(|| path.into())
}

/// Whether some program is listening there, as `/proc/net/unix` tells it.
fn is_attended(sockets: &str, path: &Path) -> bool {
    const LISTENING: u32 = 0x1_0000;
    sockets.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let flags = fields.nth(3).and_then(|f| u32::from_str_radix(f, 16).ok());
        flags.is_some_and(|flags| flags & LISTENING != 0)
            && fields.nth(3).is_some_and(|own| Path::new(own) == path)
    })
}

/// Takes the place of whoever asked before, if it has left.
fn claim(path: &Path) -> io::Result<UnixListener> {
    if let Ok(file) = fs::symlink_metadata(path) {
        if !file.file_type().is_socket() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?; // root can always
    Ok(listener)
}

fn identity(path: &Path) -> Option<(u64, u64)> {
    let file = fs::symlink_metadata(path).ok()?;
    Some((file.dev(), file.ino()))
}

/// Attends the daemon until another program takes the socket.
fn attend(listener: UnixListener, path: &Path, daemon: &Arc<Daemon>, events: &Sender<Event>) {
    let own = identity(path);
    // This also limits how long it waits for a connection.
    let listener = UnixStream::from(OwnedFd::from(listener));
    let _ = listener.set_read_timeout(Some(LOOK));
    let listener = UnixListener::from(OwnedFd::from(listener));
    let mut last: Option<UnixStream> = None;
    while own.is_some() && identity(path) == own {
        let Ok((socket, _)) = listener.accept() else {
            continue;
        };
        let peer = rustix::net::sockopt::socket_peercred(&socket);
        if !peer.is_ok_and(|peer| peer.uid.is_root()) {
            continue;
        }
        last = socket.try_clone().ok();
        let number = {
            let mut state = daemon.state();
            state.connection += 1;
            state.connection
        };
        let session = Session {
            number,
            daemon: Arc::clone(daemon),
            events: Mutex::new(events.clone()),
        };
        thread::spawn(move || {
            if let Err(e) = serve(socket, &session) {
                eprintln!("aegis-watchd: the connection with the firewall: {e}");
            }
        });
    }
    if let Some(socket) = last {
        let _ = socket.shutdown(Shutdown::Both);
    }
}

/// The window needs a desktop. The monitor can start before it, and stay after it.
fn can_ask() -> bool {
    desktop_of_session(&RealEnv).is_some_and(|desktop| !waits_for_setup(&RealEnv, &desktop))
}

pub(super) fn watch() {
    let daemon = Arc::new(Daemon(Mutex::default(), Mutex::new(Record::load(&RealEnv))));
    let (events, received) = channel();
    let desk = Desk::new(
        Arc::clone(&daemon),
        Box::new(RealEnv),
        Box::new(|| tray::firewall_window().into()),
        events.clone(),
    );
    thread::spawn(move || desk.run(&received));
    Attended::forget(&RealEnv); // that of the last time
    let mut said = String::new();
    loop {
        let config = fs::read_to_string(OPENSNITCH_CONFIG_PATH).unwrap_or_default();
        let Some(path) = address_of(&config) else {
            thread::sleep(NOT_INSTALLED);
            continue;
        };
        let sockets = fs::read_to_string("/proc/net/unix").unwrap_or_default();
        if !is_attended(&sockets, &path) && can_ask() {
            match claim(&path) {
                Ok(listener) => attend(listener, &path, &daemon, &events),
                Err(e) => {
                    // Such as when it was left there by another person, whom it belongs to.
                    let problem = format!("aegis-watchd: {}: {e}", path.display());
                    if problem != said {
                        eprintln!("{problem}");
                        said = problem;
                    }
                }
            }
        }
        thread::sleep(WAIT);
    }
}

#[cfg(test)]
mod tests;
