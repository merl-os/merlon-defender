//! Run the installed CLI against real processes and a private, disposable home.
//! Only the user's detection settings are copied into that home.
use super::{EdrAlert, EdrConfig, EdrSource, load_edr_config};
use crate::model::ActionOutcome;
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
        title: "Datos de otra aplicación",
        description: "Un programa abre un archivo privado de otra aplicación.",
        rule: "AEGIS-EDR-001",
        scenario: Scenario::File(".var/app/io.aegis.Test/data.txt"),
        passed: "Aegis identificó qué programa abrió el archivo ajeno.",
    },
    Check {
        title: "Cartera de contraseñas",
        description: "Un programa ajeno a Aegis abre una cartera ficticia.",
        rule: "AEGIS-EDR-002",
        scenario: Scenario::File(".local/share/aegis/keyrings/v1/test.keyring"),
        passed: "Aegis avisó del acceso a la cartera de prueba.",
    },
    Check {
        title: "Programa en memoria",
        description: "Un programa se ejecuta desde la memoria compartida.",
        rule: "AEGIS-EDR-003",
        scenario: Scenario::Memory,
        passed: "Aegis detectó desde dónde se ejecutó el programa.",
    },
    Check {
        title: "Inicio automático",
        description: "Se crea una entrada de inicio sospechosa sin ejecutarla.",
        rule: "AEGIS-EDR-005",
        scenario: Scenario::Autostart,
        passed: "Aegis señaló la entrada de inicio que creamos.",
    },
    Check {
        title: "Datos SSH",
        description: "Un programa abre una clave ficticia para acceder a servidores.",
        rule: "AEGIS-EDR-006",
        scenario: Scenario::File(".ssh/test_key"),
        passed: "Aegis identificó el acceso a la clave de prueba.",
    },
    Check {
        title: "Actividad y alertas",
        description: "Se buscan los avisos de la prueba en Actividad.",
        rule: "",
        scenario: Scenario::Activity,
        passed: "Todos los avisos detectados aparecen en Actividad.",
    },
    Check {
        title: "Limpieza",
        description: "Se cierran los programas y se borran los archivos de prueba.",
        rule: "",
        scenario: Scenario::Cleanup,
        passed: "Se borraron los archivos y los avisos dejaron de estar activos.",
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
            .map_err(|_| "No se pudo localizar Aegis.")?
            .with_file_name("aegisctl");
        Self::prepare(cli, load_edr_config())
    }

    fn prepare(cli: PathBuf, config: EdrConfig) -> Result<Self> {
        if !cli.is_file() {
            return Err("Falta aegisctl. Instálalo junto a la interfaz de Aegis.");
        }
        let home = tempfile::Builder::new()
            .prefix("aegis-test-")
            .tempdir_in("/tmp")
            .map_err(|_| "No se pudo crear el perfil temporal. Revisa el espacio disponible.")?;
        let path = home.path().join(".config/aegis");
        let text = toml::to_string(&config).map_err(|_| "No se pudieron leer las reglas.")?;
        fs::create_dir_all(&path)
            .and_then(|_| fs::write(path.join("edr.toml"), text))
            .map_err(|_| "No se pudieron copiar las reglas al perfil temporal.")?;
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
            .map_err(|_| "No se pudo iniciar la consulta de Aegis.")?;
        if out.status.code() == Some(124) {
            return Err("Aegis tardó demasiado en responder. Vuelve a intentarlo.");
        }
        if !out.status.success() {
            return Err("Falló la consulta a aegisctl. Comprueba la instalación.");
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|_| "Respuesta no válida. Comprueba que aegisctl esté actualizado.")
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
                    .map_err(|_| "No se pudo crear el archivo de prueba.")?;
                // Keep a harmless file descriptor open for the live process scan.
                command.stdin(
                    fs::File::open(&file).map_err(|_| "No se pudo abrir el archivo de prueba.")?,
                );
                file
            }
            Scenario::Memory => {
                let dir = tempfile::Builder::new()
                    .prefix("aegis-test-")
                    .tempdir_in("/dev/shm")
                    .map_err(|_| "La memoria compartida no está disponible.")?;
                let file = dir.path().join("sleep");
                fs::copy("/usr/bin/sleep", &file)
                    .map_err(|_| "No se pudo preparar el programa en memoria.")?;
                self.memory = Some(dir);
                command = Command::new(&file);
                file
            }
            Scenario::Autostart => {
                let dir = self.home.path().join(".config/autostart");
                let file = dir.join("aegis-test.desktop");
                fs::create_dir_all(dir).and_then(|_| fs::write(&file,
                    "[Desktop Entry]\nType=Application\nName=Aegis test\nHidden=true\nExec=/usr/bin/true /tmp/aegis-test\n"))
                    .map_err(|_| "No se pudo crear la entrada de inicio de prueba.")?;
                return Ok((file, None));
            }
            _ => unreachable!(),
        };
        let child = command.arg("90").spawn().map_err(|_| match scenario {
            Scenario::Memory => {
                "El sistema no permitió ejecutar el programa en memoria compartida."
            }
            _ => "No se pudo iniciar el programa de prueba.",
        })?;
        let pid = child.id();
        self.children.push(child);
        Ok((target, Some(pid)))
    }

    fn check(&mut self, check: &Check) -> Result<Progress> {
        match check.scenario {
            Scenario::Activity => {
                if self.detected.is_empty() {
                    return Ok(Progress::Skipped("No se generaron avisos que comprobar."));
                }
                let events: Vec<FeedItem> = self.query(&["activity", "--limit", "100"])?;
                if !self
                    .detected
                    .iter()
                    .all(|(rule, path)| events.iter().any(|e| e.matches(rule, path)))
                {
                    return Err("Faltan avisos de esta prueba en Actividad. Revisa el historial.");
                }
            }
            Scenario::Cleanup => {
                self.stop()?;
                if let Some(dir) = self.memory.take() {
                    dir.close()
                        .map_err(|_| "No se pudo borrar el programa de la memoria compartida.")?;
                }
                for path in &self.targets {
                    if path.starts_with(self.home.path()) {
                        fs::remove_file(path)
                            .map_err(|_| "No se pudieron retirar los archivos de prueba.")?;
                    }
                }
                if self.targets.is_empty() {
                    return Ok(Progress::Skipped(
                        "No se llegó a iniciar ninguna simulación.",
                    ));
                }
                if self.alerts()?.iter().any(|a| {
                    a.source == EdrSource::LiveHeuristic
                        && self
                            .targets
                            .iter()
                            .any(|path| Path::new(&a.target_path) == path)
                }) {
                    return Err("Aún hay alertas activas de esta prueba tras la limpieza.");
                }
            }
            scenario => {
                if !self.config.rule_enabled(check.rule) {
                    return Ok(Progress::Skipped(
                        "La detección está desactivada en «Qué vigila Aegis».",
                    ));
                }
                let process = if matches!(scenario, Scenario::Autostart) {
                    "aegis-test.desktop"
                } else {
                    "sleep"
                };
                if self.config.is_process_ignored(process) {
                    return Ok(Progress::Skipped(
                        "El programa de prueba figura en «Excepciones».",
                    ));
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
                        Scenario::File(_) => {
                            "Aegis no detectó el acceso al archivo. Revisa los permisos de lectura de procesos."
                        }
                        Scenario::Memory => {
                            "El programa arrancó en memoria, pero no se registró el aviso esperado."
                        }
                        _ => "Aegis no señaló la entrada de inicio sospechosa.",
                    });
                }
                self.detected.push((check.rule, target));
            }
        }
        Ok(Progress::Passed(check.passed))
    }

    fn stop(&mut self) -> Result<()> {
        let mut result = Ok(());
        for mut child in self.children.drain(..) {
            let _ = child.kill();
            if child.wait().is_err() {
                result = Err("No se pudo confirmar el cierre del programa de prueba.");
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

pub fn run(update: impl FnMut(usize, Progress)) -> ActionOutcome {
    run_checks(Session::new(), update)
}

fn run_checks(
    mut session: Result<Session>,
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
            Err(_) => Progress::Skipped("La prueba no pudo iniciarse."),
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
            Ok(_) if passed == CHECKS.len() => format!("Se superaron las {passed} pruebas."),
            Ok(_) => format!("Superadas {passed} · Fallidas {failed} · Omitidas {skipped}"),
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
        let outcome = run_checks(Ok(session), |_, state| {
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
        let result = run_checks(Err("Falta aegisctl"), |_, status| {
            assert!(matches!(status, Progress::Skipped(_)));
        });
        assert!(!result.success);
        assert_eq!(result.message, "Falta aegisctl");
    }
}
