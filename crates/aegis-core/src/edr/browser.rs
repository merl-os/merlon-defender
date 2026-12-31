//! Optional, independent Tetragon enforcement. The main EDR keeps observing opens.
use super::templates::BROWSER_FILES;
use crate::{
    env::{RealEnv, SystemEnv},
    model::ActionOutcome,
};
use crate::{
    l10n::{mark, tr},
    trf,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

pub const POLICY: &str = "/etc/aegis/tetragon/aegis-browser-shield.yaml";
pub const NAME: &str = "aegis-browser-shield";
pub struct Browser {
    pub id: &'static str,
    pub label: &'static str,
    pub dirs: &'static [&'static str],
    pub example: &'static str,
    /// Where the distributions and its developer install it, when it is not a Flatpak.
    pub installed: &'static [&'static str],
}
pub const BROWSERS: &[Browser] = &[
    Browser {
        id: "firefox",
        label: "Firefox",
        dirs: &[
            ".mozilla",
            ".config/mozilla",
            ".var/app/org.mozilla.firefox",
        ],
        example: "/app/lib/firefox/firefox-bin",
        installed: &[
            "/usr/lib64/firefox/firefox",
            "/usr/lib/firefox/firefox",
            "/usr/lib/firefox-esr/firefox-esr",
        ],
    },
    Browser {
        id: "chromium",
        label: "Chromium",
        dirs: &[".config/chromium", ".var/app/org.chromium.Chromium"],
        example: "/app/chromium/chrome",
        installed: &[
            "/usr/lib64/chromium-browser/chromium-browser",
            "/usr/lib/chromium/chromium",
        ],
    },
    Browser {
        id: "chrome",
        label: "Google Chrome",
        dirs: &[".config/google-chrome", ".var/app/com.google.Chrome"],
        example: "/opt/google/chrome/chrome",
        installed: &["/opt/google/chrome/chrome"],
    },
    Browser {
        id: "brave",
        label: "Brave",
        dirs: &[".config/BraveSoftware", ".var/app/com.brave.Browser"],
        example: "/opt/brave.com/brave/brave",
        installed: &["/opt/brave.com/brave/brave", "/opt/brave-bin/brave"],
    },
    Browser {
        id: "librewolf",
        label: "LibreWolf",
        dirs: &[".librewolf", ".var/app/io.gitlab.librewolf-community"],
        example: "/usr/lib/librewolf/librewolf",
        installed: &[
            "/usr/share/librewolf/librewolf",
            "/usr/lib64/librewolf/librewolf",
            "/usr/lib/librewolf/librewolf",
        ],
    },
];

#[derive(Default, Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Monitor,
    Protect,
    Strict,
}
impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Monitor => tr("Monitor"),
            Self::Protect => tr("Protect"),
            Self::Strict => tr("Strict"),
        }
    }
}
#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shield {
    pub mode: Mode,
    pub readers: BTreeMap<String, Vec<String>>,
}

/// A policy may also authorize backup tools. Only the browser itself is a
/// routine reader, and only under the profile roots assigned to that browser.
pub(super) struct ProfileOwners {
    uid: u32,
    roots: Vec<(String, PathBuf)>,
}

impl ProfileOwners {
    pub fn from_env(env: &dyn SystemEnv) -> Self {
        let home = env.home_dir();
        let mut roots = Vec::new();
        if let Some(shield) = Shield::configured(env) {
            for browser in BROWSERS {
                if shield
                    .readers
                    .get(browser.id)
                    .is_some_and(|paths| paths.iter().any(|p| p == browser.example))
                {
                    for dir in browser.dirs {
                        roots.push((browser.example.to_owned(), home.join(dir)));
                    }
                }
            }
        }
        // With its own profile there is nothing to set up: it is known by where it is installed.
        for browser in BROWSERS {
            for path in browser.installed.iter().map(Path::new) {
                if !env.is_protected(path) {
                    continue;
                }
                let real = env.resolve_path(path).canonicalize().ok();
                let real = real.filter(|_| env.root() == Path::new("/"));
                for path in std::iter::once(path.to_owned()).chain(real) {
                    let dirs = browser.dirs.iter().filter(|dir| !dir.starts_with(".var/"));
                    roots.extend(
                        dirs.map(|dir| (path.to_string_lossy().into_owned(), home.join(dir))),
                    );
                }
            }
        }
        Self {
            uid: env.uid(),
            roots,
        }
    }

    pub fn owns(&self, exe: &str, path: &Path, uid: Option<u64>) -> bool {
        self.uid != 0
            && uid == Some(u64::from(self.uid))
            && !path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            && self
                .roots
                .iter()
                .any(|(binary, root)| exe == binary && path.starts_with(root))
    }
}

fn valid_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b))
        && s[1..].split('/').all(|c| !matches!(c, "" | "." | ".."))
}

impl Shield {
    pub fn validate(&self) -> Result<(), String> {
        if self.mode == Mode::Monitor {
            return if self.readers.is_empty() {
                Ok(())
            } else {
                Err(tr("Monitoring requires no exceptions").into())
            };
        }
        if self.readers.is_empty() {
            return Err(tr("Give at least one browser and its authorized executable").into());
        }
        for (id, paths) in &self.readers {
            if !BROWSERS.iter().any(|b| b.id == id) {
                return Err(tr("Unknown browser").into());
            }
            if paths.is_empty() || paths.len() > 8 || paths.iter().any(|p| !valid_path(p)) {
                return Err(trf!(
                    "{id} · give 1 to 8 absolute paths without spaces or wildcards",
                    id
                ));
            }
        }
        Ok(())
    }

    /// The empty result means removal of the extra policy, never a catch-all.
    pub fn render(&self, home: &Path) -> Result<String, String> {
        self.validate()?;
        if self.mode == Mode::Monitor {
            return Ok(String::new());
        }
        let h = home
            .to_str()
            .filter(|s| valid_path(s))
            .ok_or(tr("Invalid personal path"))?;
        let mut probes = serde_json::json!({
            "call":"security_file_open", "syscall":false,
            "args":[{"index":0,"type":"file"}]
        });
        if self.mode == Mode::Protect {
            probes["data"] = serde_json::json!([{"index":0,"type":"int","source":"current_task","resolve":"cred.euid.val"}]);
        }
        let suffixes = BROWSER_FILES
            .iter()
            .map(|name| format!("/{name}"))
            .collect::<Vec<_>>();
        let mut selectors = Vec::new();
        for browser in BROWSERS {
            let Some(paths) = self.readers.get(browser.id) else {
                continue;
            };
            let prefixes = browser
                .dirs
                .iter()
                .map(|dir| format!("{h}/{dir}/"))
                .collect::<Vec<_>>();
            let mut selector = serde_json::json!({
                "matchArgs":[{"index":0,"operator":"Prefix","values":prefixes},
                             {"index":0,"operator":"Postfix","values":suffixes}],
                "matchBinaries":[{"operator":"NotIn","values":paths}],
                "matchActions":[{"action":"Sigkill"}]
            });
            if self.mode == Mode::Protect {
                selector["matchData"] =
                    serde_json::json!([{"index":0,"operator":"NotEqual","values":["0"]}]);
            }
            selectors.push(selector);
        }
        probes["selectors"] = serde_json::Value::Array(selectors);
        let policy = serde_json::json!({
            "apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicy",
            "metadata":{"name":NAME,"annotations":{"aegis.local/config":serde_json::to_string(self).unwrap()}},
            "spec":{"kprobes":[probes]}
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&policy).unwrap()
        ))
    }

    fn parse(text: &str, home: &Path) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(text).ok()?;
        let cfg: Self =
            serde_json::from_str(value["metadata"]["annotations"]["aegis.local/config"].as_str()?)
                .ok()?;
        (cfg.render(home).ok()?.trim() == text.trim()).then_some(cfg)
    }

    pub(super) fn configured(env: &dyn SystemEnv) -> Option<Self> {
        let path = Path::new(POLICY);
        match env.resolve_path(path).try_exists() {
            Ok(false) => Some(Self::default()),
            Ok(true) => Self::parse(&env.read_file(path).ok()?, &env.home_dir()),
            Err(_) => None,
        }
    }

    pub fn installed() -> Result<Self, String> {
        match std::fs::read_to_string(POLICY) {
            Ok(raw) => Self::parse(&raw, &RealEnv.home_dir()).ok_or_else(|| {
                tr("Custom policy, or one of another user. Review the file before changing it.")
                    .into()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn apply(&self, pkexec: bool) -> ActionOutcome {
        let result = (|| -> Result<String, String> {
            let current = Self::installed()?;
            let old = current.render(&RealEnv.home_dir())?;
            let policy = self.render(&RealEnv.home_dir())?;
            let out = crate::sys::run_privileged(
                "/usr/bin/bash",
                &[
                    "-c",
                    include_str!("browser_apply.sh"),
                    "aegis-browser",
                    &old,
                    &policy,
                ],
                pkexec,
            )
            .map_err(|e| e.to_string())?;
            if !out.success {
                return Err(trf!(
                    "The shield could not be applied. {error}",
                    error = translated(&out.stderr)
                ));
            }
            Ok(trf!(
                "Credential shield · {mode}. Sensor verified.",
                mode = self.mode.label()
            ))
        })();
        ActionOutcome {
            action_id: "edr-browser-shield".into(),
            success: result.is_ok(),
            message: result.unwrap_or_else(|e| e),
        }
    }
}

/// What `browser_apply.sh` can say.
const MESSAGES: [&str; 6] = [
    mark("Another change is in progress."),
    mark("The policy changed. Open Security again."),
    mark("Start the Security sensor first."),
    mark("This version of Tetragon has not been validated."),
    mark("The previous policy was restored."),
    mark("The recovery could not be verified. Check aegis-tetragon."),
];

fn translated(stderr: &str) -> String {
    let lines: Vec<_> = stderr
        .trim()
        .lines()
        .map(|line| match MESSAGES.iter().find(|text| **text == line) {
            Some(text) => tr(text),
            None => line,
        })
        .collect();
    lines.join("\n").chars().take(350).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example(mode: Mode) -> Shield {
        let mut cfg = Shield {
            mode,
            ..Default::default()
        };
        cfg.readers.insert(
            "firefox".into(),
            vec!["/app/lib/firefox/firefox-bin".into()],
        );
        cfg.readers.insert(
            "chromium".into(),
            vec!["/app/chromium/chrome".into(), "/opt/reader".into()],
        );
        cfg
    }
    #[test]
    fn every_message_of_the_script_is_known() {
        let script = include_str!("browser_apply.sh");
        assert!(script.contains(super::super::templates::TETRAGON_IMAGE));
        assert_eq!(script.matches("echo '").count(), MESSAGES.len());
        for text in MESSAGES {
            assert!(script.contains(&format!("echo '{text}' >&2")), "{text}");
        }
    }
    #[test]
    fn separate_lists_and_effective_uid() {
        let home = Path::new("/var/home/test");
        assert_eq!(Shield::default().render(home).unwrap(), "");
        for mode in [Mode::Protect, Mode::Strict] {
            let cfg = example(mode);
            let text = cfg.render(home).unwrap();
            let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
            let probe = &doc["spec"]["kprobes"][0];
            assert_eq!(probe["selectors"].as_array().unwrap().len(), 2);
            for (i, id) in ["firefox", "chromium"].into_iter().enumerate() {
                let sel = &probe["selectors"][i];
                assert_eq!(sel["matchBinaries"][0]["operator"], "NotIn");
                assert_eq!(
                    sel["matchBinaries"][0]["values"],
                    serde_json::json!(cfg.readers[id])
                );
                assert_eq!(sel["matchActions"][0]["action"], "Sigkill");
                assert_eq!(sel["matchArgs"][0]["operator"], "Prefix");
                assert_eq!(sel["matchArgs"][1]["operator"], "Postfix");
                if mode == Mode::Protect {
                    assert_eq!(probe["data"][0]["resolve"], "cred.euid.val");
                    assert_eq!(sel["matchData"][0]["operator"], "NotEqual");
                    assert_eq!(sel["matchData"][0]["values"][0], "0");
                } else {
                    assert!(probe.get("data").is_none() && sel.get("matchData").is_none());
                }
            }
            assert_eq!(Shield::parse(&text, home), Some(cfg));
            assert!(Shield::parse(&text.replace("Sigkill", "Post"), home).is_none());
            assert!(Shield::parse(&text, Path::new("/home/other")).is_none());
        }
    }
    #[test]
    fn never_install_an_unscoped_block() {
        let mut cfg = Shield {
            mode: Mode::Strict,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        for path in [
            "",
            "/",
            "firefox",
            "/app/*",
            "/usr/../x",
            "/usr/bin/",
            "/app//test",
            "/bin/a\nb",
        ] {
            cfg.readers.insert("firefox".into(), vec![path.into()]);
            assert!(cfg.validate().is_err());
        }
        cfg.readers
            .insert("firefox".into(), vec!["/bin/firefox".into()]);
        assert!(cfg.render(Path::new("/")).is_err());
        cfg.readers
            .insert("other".into(), vec!["/bin/firefox".into()]);
        assert!(cfg.validate().is_err());
    }
    #[test]
    fn kill_action_is_independent_of_extra_metadata() {
        let event = serde_json::json!({"process_kprobe":{"function_name":"security_file_open",
            "policy_name":NAME,"action":"KPROBE_ACTION_SIGKILL","process":{"binary":"/usr/bin/test","uid":0},
            "args":[{"file_arg":{"path":"/home/user/.mozilla/cookies.sqlite"}}]}});
        let alert = &super::super::parse_tetragon_events(&event.to_string(), 1)[0];
        assert!(alert.tetragon_killed());
        assert!(alert.detail.contains("uid=0"));
        let mut fake = alert.clone();
        fake.detail = "action=KPROBE_ACTION_POST target=a action=KPROBE_ACTION_SIGKILL ".into();
        assert!(!fake.tetragon_killed());
    }
}
