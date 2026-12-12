use super::AegisConfig;
use crate::env::SystemEnv;
use serde::Serialize;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
pub struct ConfigDiagnostic {
    pub path: PathBuf,
    pub message: String,
}

impl std::fmt::Display for ConfigDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

/// Diagnostics and paths can be displayed without exposing configuration values.
#[derive(Debug, Default, Serialize)]
pub struct ConfigReport {
    #[serde(skip)]
    pub config: AegisConfig,
    pub applied: Vec<PathBuf>,
    pub diagnostics: Vec<ConfigDiagnostic>,
}

impl AegisConfig {
    pub fn load_report(env: &dyn SystemEnv) -> ConfigReport {
        let mut report = ConfigReport::default();
        for path in Self::config_paths_with_env(env) {
            match env.read_file(&path) {
                Ok(content) => report.apply(&path, &content),
                Err(err) => {
                    let kind = err.downcast_ref::<std::io::Error>().map(|e| e.kind());
                    if kind == Some(ErrorKind::NotFound) && !env.is_symlink(&path) {
                        continue;
                    }
                    report.issue(
                        &path,
                        "No se pudo leer el archivo. Se conserva la configuración anterior.",
                    );
                }
            }
        }
        report
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.refresh_interval_secs == 0 {
            return Err("refresh_interval_secs debe ser mayor que cero");
        }
        if self.warp_endpoint_port == 0 {
            return Err("warp_endpoint_port debe estar entre 1 y 65535");
        }
        if self.distro_name.trim().is_empty() {
            return Err("distro_name no puede estar vacío");
        }
        if self.warp_interface.trim().is_empty() {
            return Err("warp_interface no puede estar vacío");
        }
        if self
            .vault_monitor_json
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err("vault_monitor_json no puede estar vacío");
        }
        Ok(())
    }
}

impl ConfigReport {
    fn issue(&mut self, path: &Path, message: impl Into<String>) {
        self.diagnostics.push(ConfigDiagnostic {
            path: path.into(),
            message: message.into(),
        });
    }

    fn apply(&mut self, path: &Path, content: &str) {
        let layer = match toml::from_str::<toml::Table>(content) {
            Ok(layer) => layer,
            Err(err) => {
                let location = err
                    .span()
                    .map(|span| {
                        let line = content.as_bytes()[..span.start]
                            .iter()
                            .filter(|&&b| b == b'\n')
                            .count()
                            + 1;
                        format!(" en la línea {line}")
                    })
                    .unwrap_or_default();
                self.issue(
                    path,
                    format!("TOML inválido{location}. Se omite el archivo."),
                );
                return;
            }
        };

        // This schema is flat. Arrays replace the previous value, including empty arrays.
        let mut merged = match toml::Table::try_from(&self.config) {
            Ok(table) => table,
            Err(_) => {
                self.issue(path, "No se pudo combinar la configuración.");
                return;
            }
        };
        for (key, value) in layer {
            // Serde omits None when serializing optional fields to TOML.
            if !merged.contains_key(&key) && key != "vault_monitor_json" {
                self.issue(
                    path,
                    format!("Clave desconocida {key:?}. Se ignora la clave."),
                );
                continue;
            }
            merged.insert(key, value);
        }
        let candidate: AegisConfig = match merged.clone().try_into() {
            Ok(config) => config,
            Err(_) => {
                // Diagnose individual fields only on failure. TOML error strings can include values.
                for (key, value) in merged {
                    let mut field = toml::Table::new();
                    field.insert(key.clone(), value);
                    let parsed: Result<AegisConfig, _> = field.try_into();
                    if parsed.is_err() {
                        self.issue(
                            path,
                            format!("Tipo o rango incorrecto para {key}. Se omite el archivo."),
                        );
                        return;
                    }
                }
                self.issue(path, "No se pudo interpretar la configuración.");
                return;
            }
        };
        if let Err(message) = candidate.validate() {
            self.issue(path, format!("{message}. Se omite el archivo."));
            return;
        }
        self.config = candidate;
        self.applied.push(path.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;
    use std::fs;

    #[test]
    fn file_layers_preserve_unspecified_fields_and_replace_arrays() {
        let root = std::env::temp_dir().join(format!(
            "aegis-config-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let env = ChrootFsEnv::new(root.clone(), true, Some("root"));
        let empty = AegisConfig::load_report(&env);
        assert!(empty.diagnostics.is_empty() && empty.applied.is_empty());
        let paths = AegisConfig::config_paths_with_env(&env);
        env.write_file(
            &paths[0],
            r#"
            distro_name = "Profile"
            refresh_interval_secs = 45
            expected_kargs = ["one"]
            vault_monitor_json = "/tmp/example.json"
        "#,
            0o600,
        )
        .unwrap();
        env.write_file(
            &paths[1],
            "refresh_interval_secs = 10\nexpected_kargs = []",
            0o600,
        )
        .unwrap();
        let report = AegisConfig::load_report(&env);
        assert!(report.diagnostics.is_empty());
        assert_eq!(report.applied, paths);
        assert_eq!(report.config.distro_name, "Profile");
        assert_eq!(report.config.refresh_interval_secs, 10);
        assert!(report.config.expected_kargs.is_empty());
        assert_eq!(
            report.config.vault_monitor_json.as_deref(),
            Some("/tmp/example.json")
        );
        fs::write(env.resolve_path(&paths[1]), [0xff]).unwrap();
        let invalid = AegisConfig::load_report(&env);
        assert_eq!(invalid.diagnostics.len(), 1);
        assert_eq!(invalid.config.refresh_interval_secs, 45);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_layer_is_atomic_and_diagnostics_omit_values() {
        for input in [
            "refresh_interval_secs = 0",
            "warp_endpoint_port = 65536",
            "warp_endpoint_port = 0",
            "distro_name = '  '",
            "vault_monitor_json = ''",
            "warp_interface = ''",
            "expected_kargs = ['private-value', 1]",
            "refresh_interval_secs = 'private-value'",
            "invalid = ['private-value'",
        ] {
            let mut report = ConfigReport::default();
            report.apply(Path::new("system"), "bypass_slice = 'previous.slice'");
            report.apply(
                Path::new("user"),
                &format!("bypass_slice = 'private-value'\n{input}"),
            );
            assert_eq!(report.config.bypass_slice, "previous.slice");
            assert_eq!(report.applied.len(), 1);
            assert_eq!(report.diagnostics.len(), 1);
            assert!(
                !serde_json::to_string(&report)
                    .unwrap()
                    .contains("private-value")
            );
        }
    }

    #[test]
    fn unknown_field_is_reported_without_discarding_known_settings() {
        let mut report = ConfigReport::default();
        report.apply(
            Path::new("test"),
            "distro_name = 'Test'\nextra_key = 'private-value'",
        );
        assert_eq!(report.config.distro_name, "Test");
        assert_eq!(report.diagnostics.len(), 1);
        assert!(report.diagnostics[0].message.contains("extra_key"));
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("private-value")
        );
    }

    #[test]
    fn shipped_example_is_valid() {
        let mut report = ConfigReport::default();
        report.apply(
            Path::new("example"),
            include_str!("../../../../aegis.toml.example"),
        );
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert_eq!(report.config.refresh_interval_secs, 5);
    }
}
