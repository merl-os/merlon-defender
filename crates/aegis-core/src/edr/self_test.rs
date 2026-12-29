//! Run the installed CLI against real processes and a private, disposable home.
//! Only the user's detection settings are copied into that home.
use super::{EdrAlert, EdrConfig, EdrSource, load_edr_config};
use crate::env::RealEnv;
use crate::model::ActionOutcome;
use crate::{
    l10n::{mark, tr},
    trf,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use tempfile::TempDir;

#[derive(Clone, Copy)]
enum Scenario {
    File(&'static str),
    Memory,
    Autostart,
    Activity,
    Cleanup,
}

pub struct Check {
    pub title: &'static str,
    pub description: &'static str,
    rule: &'static str,
    scenario: Scenario,
    passed: &'static str,
}

pub const CHECKS: [Check; 7] = [
    Check {
        title: mark("Data of another application"),
        description: mark("A program keeps a private file of another application open."),
        rule: "AEGIS-EDR-001",
        scenario: Scenario::File(".var/app/io.aegis.Test/data.txt"),
        passed: mark("Security identified which program opened the file."),
    },
    Check {
        title: mark("Password wallet"),
        description: mark("An outside program keeps a made-up wallet open."),
        rule: "AEGIS-EDR-002",
        scenario: Scenario::File(".local/share/aegis/keyrings/v1/test.keyring"),
        passed: mark("Security warned of the access to the test wallet."),
    },
    Check {
        title: mark("Program in memory"),
        description: mark("A program runs from shared memory."),
        rule: "AEGIS-EDR-003",
        scenario: Scenario::Memory,
        passed: mark("Security detected where the program ran from."),
    },
    Check {
        title: mark("Automatic startup"),
        description: mark("A suspicious startup entry is created, without running it."),
        rule: "AEGIS-EDR-005",
        scenario: Scenario::Autostart,
        passed: mark("Security pointed out the startup entry that we created."),
    },
    Check {
        title: mark("SSH data"),
        description: mark("A program keeps a made-up key to access servers open."),
        rule: "AEGIS-EDR-006",
        scenario: Scenario::File(".ssh/test_key"),
        passed: mark("Security identified the access to the test key."),
    },
    Check {
        title: mark("Activity and alerts"),
        description: mark("The alerts of the test are looked for in Activity."),
        rule: "",
        scenario: Scenario::Activity,
        passed: mark("All the detected alerts appear in Activity."),
    },
    Check {
        title: mark("Cleanup"),
        description: mark("The programs are closed and the test files are deleted."),
        rule: "",
        scenario: Scenario::Cleanup,
        passed: mark("The files were deleted and the alerts are no longer active."),
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Running,
    Passed(&'static str),
    Failed(&'static str),
    Skipped(&'static str),
}

type Result<T> = std::result::Result<T, &'static str>;

// The unified CLI feed also includes notices and uses display labels for sources.
#[derive(serde::Deserialize)]
struct FeedItem {
    source: String,
    raw: Option<String>,
}

impl FeedItem {
    fn matches(&self, rule: &str, path: &Path) -> bool {
        self.source.eq_ignore_ascii_case("edr")
            && self
                .raw
                .as_deref()
                .is_some_and(|s| s.starts_with(rule) && s.contains(path.to_string_lossy().as_ref()))
    }
}

struct Session {
    cli: PathBuf,
    config: EdrConfig,
    home: TempDir,
    memory: Option<TempDir>,
    children: Vec<Child>,
    targets: Vec<PathBuf>,
    detected: Vec<(&'static str, PathBuf)>,
}

impl Session {
    fn new() -> Result<Self> {
        let cli = std::env::current_exe()
            .map_err(|_| tr("The program could not be found."))?
            .with_file_name("aegisctl");
        Self::prepare(cli, load_edr_config())
    }

    fn prepare(cli: PathBuf, config: EdrConfig) -> Result<Self> {
        if !cli.is_file() {
            return Err(tr(
                "aegisctl is missing. Install it next to the application.",
            ));
        }
        let home = tempfile::Builder::new()
            .prefix("aegis-test-")
            .tempdir_in("/tmp")
            .map_err(|_| {
                tr("The temporary profile could not be created. Check the available space.")
            })?;
        let path = home.path().join(".config/aegis");
        let text = toml::to_string(&config).map_err(|_| tr("The rules could not be read."))?;
        fs::create_dir_all(&path)
            .and_then(|_| fs::write(path.join("edr.toml"), text))
            .map_err(|_| tr("The rules could not be copied to the temporary profile."))?;
        Ok(Self {
            cli,
            config,
            home,
            memory: None,
            children: Vec::new(),
            targets: Vec::new(),
            detected: Vec::new(),
        })
    }

    fn query<T: serde::de::DeserializeOwned>(&self, args: &[&str]) -> Result<T> {
        let out = Command::new("/usr/bin/timeout")
            .arg("-k")
            .arg("1")
            .arg("8")
            .arg(&self.cli)
            .args(args)
            .arg("--json")
            .env("HOME", self.home.path())
            .output()
            .map_err(|_| tr("The check could not be started."))?;
        if out.status.code() == Some(124) {
            return Err(tr("The answer took too long. Try again."));
        }
        if !out.status.success() {
            return Err(tr("The call to aegisctl failed. Check the installation."));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|_| tr("Invalid answer. Check that aegisctl is up to date."))
    }

    fn alerts(&self) -> Result<Vec<EdrAlert>> {
        self.query(&["edr", "alerts"])
    }

    fn simulate(&mut self, scenario: Scenario) -> Result<(PathBuf, Option<u32>)> {
        let mut command = Command::new("/usr/bin/sleep");
        let target = match scenario {
            Scenario::File(relative) => {
                let file = self.home.path().join(relative);
                fs::create_dir_all(file.parent().unwrap())
                    .and_then(|_| fs::write(&file, "Aegis test"))
                    .map_err(|_| tr("The test file could not be created."))?;
                // Keep a harmless file descriptor open for the live process scan.
                command.stdin(
                    fs::File::open(&file).map_err(|_| tr("The test file could not be opened."))?,
                );
                file
            }
            Scenario::Memory => {
                let dir = tempfile::Builder::new()
                    .prefix("aegis-test-")
                    .tempdir_in("/dev/shm")
                    .map_err(|_| tr("Shared memory is not available."))?;
                let file = dir.path().join("sleep");
                fs::copy("/usr/bin/sleep", &file)
                    .map_err(|_| tr("The program in memory could not be prepared."))?;
                self.memory = Some(dir);
                command = Command::new(&file);
                file
            }
            Scenario::Autostart => {
                let dir = self.home.path().join(".config/autostart");
                let file = dir.join("aegis-test.desktop");
                fs::create_dir_all(dir).and_then(|_| fs::write(&file,
                    "[Desktop Entry]\nType=Application\nName=Aegis test\nHidden=true\nExec=/usr/bin/true /tmp/aegis-test\n"))
                    .map_err(|_| tr("The test startup entry could not be created."))?;
                return Ok((file, None));
            }
            _ => unreachable!(),
        };
        let child = command.arg("90").spawn().map_err(|_| match scenario {
            Scenario::Memory => {
                tr("The system did not allow running the program in shared memory.")
            }
            _ => tr("The test program could not be started."),
        })?;
        let pid = child.id();
        self.children.push(child);
        Ok((target, Some(pid)))
    }

    fn check(&mut self, check: &Check) -> Result<Progress> {
        match check.scenario {
            Scenario::Activity => {
                if self.detected.is_empty() {
                    return Ok(Progress::Skipped(tr("There were no alerts to check.")));
                }
                let events: Vec<FeedItem> = self.query(&["activity", "--limit", "100"])?;
                if !self
                    .detected
                    .iter()
                    .all(|(rule, path)| events.iter().any(|e| e.matches(rule, path)))
                {
                    return Err(tr(
                        "Alerts of this test are missing in Activity. Check the history.",
                    ));
                }
            }
            Scenario::Cleanup => {
                self.stop()?;
                if let Some(dir) = self.memory.take() {
                    dir.close()
                        .map_err(|_| tr("The program could not be deleted from shared memory."))?;
                }
                for path in &self.targets {
                    if path.starts_with(self.home.path()) {
                        fs::remove_file(path)
                            .map_err(|_| tr("The test files could not be removed."))?;
                    }
                }
                if self.targets.is_empty() {
                    return Ok(Progress::Skipped(tr("No simulation was started.")));
                }
                if self.alerts()?.iter().any(|a| {
                    a.source == EdrSource::LiveHeuristic
                        && self
                            .targets
                            .iter()
                            .any(|path| Path::new(&a.target_path) == path)
                }) {
                    return Err(tr(
                        "There are still active alerts of this test after the cleanup.",
                    ));
                }
            }
            scenario => {
                if !self.config.rule_enabled(check.rule) {
                    return Ok(Progress::Skipped(tr(
                        "The detection is off in “What Security watches”.",
                    )));
                }
                let process = if matches!(scenario, Scenario::Autostart) {
                    "aegis-test.desktop"
                } else {
                    "sleep"
                };
                if self.config.is_process_ignored(process) {
                    return Ok(Progress::Skipped(tr(
                        "The test program is in “Exceptions”.",
                    )));
                }
                let (target, pid) = self.simulate(scenario)?;
                self.targets.push(target.clone());
                let matched = self.alerts()?.iter().any(|a| {
                    a.rule_id == check.rule
                        && a.source == EdrSource::LiveHeuristic
                        && a.pid == pid
                        && Path::new(&a.target_path) == target
                });
                if !matched {
                    return Err(match scenario {
                        Scenario::File(_) => tr(
                            "Security did not detect the access to the file. Check the permissions to read processes.",
                        ),
                        Scenario::Memory => tr(
                            "The program started in memory, but the expected alert was not recorded.",
                        ),
                        _ => tr("Security did not point out the suspicious startup entry."),
                    });
                }
                self.detected.push((check.rule, target));
            }
        }
        Ok(Progress::Passed(tr(check.passed)))
    }

    fn stop(&mut self) -> Result<()> {
        let mut result = Ok(());
        for mut child in self.children.drain(..) {
            let _ = child.kill();
            if child.wait().is_err() {
                result = Err(tr("The end of the test program could not be confirmed."));
            }
        }
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// What passing the tests does not prove.
const LIMIT: &str = mark(
    "They keep the files open. Without process monitoring, Security looks once a minute, and does not see a program that reads a file and closes it at once.",
);

pub fn run(update: impl FnMut(usize, Progress)) -> ActionOutcome {
    let tetragon = super::status::tetragon_active(&RealEnv);
    run_checks(Session::new(), tetragon, update)
}

fn run_checks(
    mut session: Result<Session>,
    tetragon: bool,
    mut update: impl FnMut(usize, Progress),
) -> ActionOutcome {
    let mut passed = 0;
    let mut failed = 0;
    let mut skipped = 0;
    for (i, check) in CHECKS.iter().enumerate() {
        let status = match &mut session {
            Ok(session) => {
                update(i, Progress::Running);
                session.check(check).unwrap_or_else(Progress::Failed)
            }
            Err(_) => Progress::Skipped(tr("The test could not start.")),
        };
        match status {
            Progress::Passed(_) => passed += 1,
            Progress::Failed(_) => failed += 1,
            Progress::Skipped(_) => skipped += 1,
            Progress::Running => unreachable!(),
        }
        update(i, status);
    }
    ActionOutcome {
        action_id: "edr-purple-selftest".into(),
        success: passed == CHECKS.len(),
        message: match session {
            Err(why) => why.into(),
            Ok(_) if passed == CHECKS.len() => {
                let mut message = trf!("The {n} tests passed.", n = passed);
                if !tetragon {
                    message.push(' ');
                    message.push_str(tr(LIMIT));
                }
                message
            }
            Ok(_) => trf!(
                "Passed {passed} · Failed {failed} · Skipped {skipped}",
                passed,
                failed,
                skipped
            ),
        },
    }
}

pub fn run_edr_purple_self_test() -> ActionOutcome {
    run(|_, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_requires_the_matching_rule_and_current_target() {
        let feed: Vec<FeedItem> = serde_json::from_str(
            r#"[
            {"source":"EDR","raw":"AEGIS-EDR-006 · exe=sleep -> /tmp/current/.ssh/test_key"},
            {"source":"System","raw":"AEGIS-EDR-006 · /tmp/current/.ssh/test_key"},
            {"source":"EDR","raw":null}
        ]"#,
        )
        .unwrap();
        let target = Path::new("/tmp/current/.ssh/test_key");
        assert!(feed[0].matches("AEGIS-EDR-006", target));
        assert!(!feed[0].matches("AEGIS-EDR-002", target));
        assert!(!feed[0].matches("AEGIS-EDR-006", Path::new("/tmp/other/.ssh/test_key")));
        assert!(!feed[1].matches("AEGIS-EDR-006", target));
        assert!(!feed[2].matches("AEGIS-EDR-006", target));
    }

    #[test]
    fn disabled_rules_and_exceptions_skip_instead_of_reporting_success() {
        let config = EdrConfig {
            rule_wallet_access: false,
            rule_persistence: false,
            ignored_processes: vec!["sleep".into()],
            ..Default::default()
        };
        let session = Session::prepare("/usr/bin/false".into(), config).unwrap();
        let home = session.home.path().to_owned();
        let mut results = Vec::new();
        let outcome = run_checks(Ok(session), true, |_, state| {
            if state != Progress::Running {
                results.push(state);
            }
        });
        assert!(!outcome.success);
        assert_eq!(results.len(), CHECKS.len());
        assert!(results.iter().all(|s| matches!(s, Progress::Skipped(_))));
        assert_ne!(results[0], results[1]);
        assert!(!home.exists());
    }

    #[test]
    fn failed_query_still_stops_the_process_and_removes_the_profile() {
        let mut session = Session::prepare("/usr/bin/false".into(), EdrConfig::default()).unwrap();
        let home = session.home.path().to_owned();
        assert!(session.check(&CHECKS[0]).is_err());
        let pid = session.children[0].id();
        drop(session);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert!(!home.exists());
    }

    #[test]
    fn missing_cli_has_an_actionable_summary_and_no_passes() {
        let result = run_checks(Err("aegisctl is missing"), true, |_, status| {
            assert!(matches!(status, Progress::Skipped(_)));
        });
        assert!(!result.success);
        assert_eq!(result.message, "aegisctl is missing");
    }
}
