//! Who asks about the new connections. The daemon only talks to one interface at a time.
use crate::env::SystemEnv;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Asker {
    /// The monitor of Security.
    Security,
    /// The program of OpenSnitch itself, `opensnitch-ui`.
    OpenSnitch,
}

/// What a rule says. Only root can read its file, but the daemon tells it to who asks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownRule {
    pub name: String,
    pub enabled: bool,
    /// `allow`, `deny` or `reject`.
    pub action: String,
    pub duration: String,
    /// The program it is about. Without it, all of them.
    pub path: Option<String>,
    pub flatpak: Option<String>,
    /// Where it connects to: a name, an address or a network. Without it, everywhere.
    pub address: Option<String>,
    /// Security added it for a service of the system, without asking.
    #[serde(default)]
    pub service: bool,
    /// It has other conditions too.
    pub more: bool,
}

/// What the monitor leaves written while the daemon is connected to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attended {
    /// Process of the monitor, which could not take this away if it was killed.
    pub monitor: u32,
    pub rules: Vec<KnownRule>,
}

impl Attended {
    fn path(env: &dyn SystemEnv) -> Option<PathBuf> {
        env.env_var("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("aegis/firewall.json"))
    }

    pub fn save(&self, env: &dyn SystemEnv) -> io::Result<()> {
        let path = Self::path(env).ok_or(io::ErrorKind::NotFound)?;
        crate::local_file::replace(&path, &serde_json::to_vec(self)?)
    }

    pub fn forget(env: &dyn SystemEnv) {
        if let Some(path) = Self::path(env) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// `None` if Security is not the one that asks.
    pub fn load(env: &dyn SystemEnv) -> Option<Self> {
        let attended: Self = serde_json::from_str(&env.read_file(&Self::path(env)?).ok()?).ok()?;
        let name = PathBuf::from(format!("/proc/{}/comm", attended.monitor));
        let running = env
            .read_file(&name)
            .is_ok_and(|n| n.trim() == "aegis-watchd");
        running.then_some(attended)
    }
}

pub fn who_asks(env: &dyn SystemEnv) -> Option<Asker> {
    if env.process_runs("opensnitch-ui") {
        Some(Asker::OpenSnitch)
    } else {
        Attended::load(env).map(|_| Asker::Security)
    }
}
