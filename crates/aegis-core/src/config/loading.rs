use super::{AegisConfig, MAX_MOUNT_ARTIFACT_MAX_BYTES, VaultMountIgnoreRule};
use crate::env::SystemEnv;
use crate::{l10n::tr, trf};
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
        Self::load_paths(env, Self::config_paths_with_env(env))
    }

    /// Privileged bootstrap must not consume any per-user settings.
    pub fn load_system_report(env: &dyn SystemEnv) -> ConfigReport {
        Self::load_paths(env, vec![PathBuf::from("/etc/aegis/aegis.toml")])
    }

    fn load_paths(env: &dyn SystemEnv, paths: Vec<PathBuf>) -> ConfigReport {
        let mut report = ConfigReport::default();
        for path in paths {
            match env.read_file(&path) {
                Ok(content) => report.apply(&path, &content),
                Err(err) => {
                    let kind = err.downcast_ref::<std::io::Error>().map(|e| e.kind());
                    if kind == Some(ErrorKind::NotFound) && !env.is_symlink(&path) {
                        continue;
                    }
                    report.issue(
                        &path,
                        tr("The file could not be read. The previous configuration is kept."),
                    );
                }
            }
        }
        report
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.refresh_interval_secs == 0 {
            return Err(tr("refresh_interval_secs must be greater than zero"));
        }
        if self.warp_endpoint_port == 0 {
            return Err(tr("warp_endpoint_port must be between 1 and 65535"));
        }
        if self.distro_name.trim().is_empty() || self.distro_name.chars().any(|c| c.is_control()) {
            return Err(tr("distro_name is not valid"));
        }
        if self
            .blocky_api_addr
            .parse::<std::net::SocketAddr>()
            .is_err()
        {
            return Err(tr("blocky_api_addr must have a valid IP:port format"));
        }
        if self
            .blocky_dns_server
            .parse::<std::net::SocketAddr>()
            .is_err()
        {
            return Err(tr("blocky_dns_server must have a valid IP:port format"));
        }
        if self.warp_endpoint_ip.parse::<std::net::IpAddr>().is_err() {
            return Err(tr("warp_endpoint_ip must be a valid IP address"));
        }
        if !is_valid_ifname(&self.warp_interface) {
            return Err(tr(
                "warp_interface must be a valid interface name (1-15 ASCII characters)",
            ));
        }
        if !is_valid_slice_name(&self.bypass_slice) {
            return Err(tr("bypass_slice must be a valid .slice unit name"));
        }
        if !is_valid_token(&self.expected_firewall_zone) {
            return Err(tr("expected_firewall_zone is not valid"));
        }
        if !matches!(self.expected_opensnitch_default.as_str(), "deny" | "allow") {
            return Err(tr("expected_opensnitch_default must be 'deny' or 'allow'"));
        }
        if self
            .vault_monitor_json
            .as_deref()
            .is_some_and(|s| s.trim().is_empty() || s.chars().any(|c| c.is_control()))
        {
            return Err(tr(
                "vault_monitor_json cannot be empty or contain control characters",
            ));
        }
        for rule in &self.vault_mount_ignore_rules {
            validate_mount_ignore_rule(rule)?;
        }
        Ok(())
    }
}

fn validate_mount_ignore_rule(rule: &VaultMountIgnoreRule) -> Result<(), &'static str> {
    if rule.name.len() > 64 || rule.name.chars().any(char::is_control) {
        return Err(tr("vault_mount_ignore_rules.name is not valid"));
    }
    if rule.app_ids.is_empty() {
        return Err(tr("vault_mount_ignore_rules.app_ids cannot be empty"));
    }
    for id in &rule.app_ids {
        if id != "*" && crate::vault_manager::validate_flatpak_id(id).is_err() {
            return Err(tr(
                "vault_mount_ignore_rules.app_ids contains a Flatpak ID that is not valid",
            ));
        }
    }
    if !is_valid_relative_file_path(&rule.relative_path) {
        return Err(tr(
            "vault_mount_ignore_rules.relative_path must be a safe relative path",
        ));
    }
    if rule.content_markers.len() > 16
        || rule
            .content_markers
            .iter()
            .any(|m| m.is_empty() || m.len() > 256 || m.chars().any(char::is_control))
    {
        return Err(tr("vault_mount_ignore_rules.content_markers is not valid"));
    }
    if rule.max_bytes == 0 || rule.max_bytes > MAX_MOUNT_ARTIFACT_MAX_BYTES {
        return Err(tr(
            "vault_mount_ignore_rules.max_bytes must be between 1 and 1048576",
        ));
    }
    Ok(())
}

fn is_valid_relative_file_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 256
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn is_valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_valid_slice_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".slice") else {
        return false;
    };
    !stem.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && !stem.starts_with('-')
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_token(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 64
        && !val.starts_with('-')
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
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
                        trf!(" on line {line}", line)
                    })
                    .unwrap_or_default();
                self.issue(
                    path,
                    trf!("Invalid TOML{location}. The file is skipped.", location),
                );
                return;
            }
        };

        // This schema is flat. Arrays replace the previous value, including empty arrays.
        let mut merged = match toml::Table::try_from(&self.config) {
            Ok(table) => table,
            Err(_) => {
                self.issue(path, tr("The configuration could not be combined."));
                return;
            }
        };
        for (key, value) in layer {
            // Serde omits None when serializing optional fields to TOML.
            if !merged.contains_key(&key) && key != "vault_monitor_json" {
                self.issue(
                    path,
                    trf!(
                        "Unknown key {key}. The key is ignored.",
                        key = format_args!("{key:?}")
                    ),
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
                            trf!("Wrong type or range for {key}. The file is skipped.", key),
                        );
                        return;
                    }
                }
                self.issue(path, tr("The configuration could not be read."));
                return;
            }
        };
        if let Err(message) = candidate.validate() {
            self.issue(path, trf!("{message}. The file is skipped.", message));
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
            "warp_interface = \"warp\\nExecStart=/bin/sh\"",
            "blocky_dns_server = \"127.0.0.1:5354\\nAEGIS_BLOCKY_EOF\\nid\"",
            "blocky_api_addr = 'not-a-socket'",
            "warp_endpoint_ip = 'not-an-ip'",
            "bypass_slice = '../escape.slice'",
            "expected_opensnitch_default = 'allow-all'",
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

    #[test]
    fn mount_ignore_rules_parse_validate_and_roundtrip() {
        let mut report = ConfigReport::default();
        report.apply(
            Path::new("user"),
            r#"
            vault_mount_clean_builtin = false

            [[vault_mount_ignore_rules]]
            name = "custom-integrator"
            app_ids = ["com.brave.Browser"]
            relative_path = "config/BraveSoftware/Brave-Browser/NativeMessagingHosts/org.kde.plasma.browser_integration.json"
            content_markers = ["org.kde.plasma.browser_integration"]
            max_bytes = 8192
            "#,
        );
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert!(!report.config.vault_mount_clean_builtin);
        assert_eq!(report.config.vault_mount_ignore_rules.len(), 1);
        let rule = &report.config.vault_mount_ignore_rules[0];
        assert!(rule.applies_to("com.brave.Browser"));
        assert!(!rule.applies_to("org.mozilla.firefox"));
        assert_eq!(rule.max_bytes, 8192);

        let serialized = toml::to_string_pretty(&report.config).expect("serialize toml");
        let mut reparsed = ConfigReport::default();
        reparsed.apply(Path::new("roundtrip"), &serialized);
        assert!(
            reparsed.diagnostics.is_empty(),
            "{:?}",
            reparsed.diagnostics
        );
        assert_eq!(
            reparsed.config.vault_mount_ignore_rules,
            report.config.vault_mount_ignore_rules
        );
    }

    #[test]
    fn invalid_mount_ignore_rules_are_rejected_atomically() {
        for bad in [
            "[[vault_mount_ignore_rules]]\napp_ids = []\nrelative_path = 'a'",
            "[[vault_mount_ignore_rules]]\napp_ids = ['../bad']\nrelative_path = 'a'",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = '../escape'",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = '/abs/path'",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = 'dir/'",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = 'a//b'",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = 'a'\ncontent_markers = ['']",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = 'a'\nmax_bytes = 0",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = 'a'\nmax_bytes = 2000000",
            "[[vault_mount_ignore_rules]]\napp_ids = ['org.mozilla.firefox']\nrelative_path = 'a'\ncontent_marker = ['typo']",
        ] {
            let mut report = ConfigReport::default();
            report.apply(Path::new("user"), bad);
            assert_eq!(report.diagnostics.len(), 1, "expected failure for: {bad}");
            assert!(report.config.vault_mount_ignore_rules.is_empty());
        }
    }
}
