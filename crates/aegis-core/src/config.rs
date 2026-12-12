use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Layered configuration for Aegis.
/// Resolution order:
///   1. Built-in defaults
///   2. Distro profile: `/etc/aegis/aegis.toml`
///   3. User override:  `~/.config/aegis/aegis.toml`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AegisConfig {
    pub distro_name: String,
    pub refresh_interval_secs: u64,
    pub blocky_api_addr: String,
    pub blocky_dns_server: String,
    pub warp_interface: String,
    pub warp_endpoint_ip: String,
    pub warp_endpoint_port: u16,
    pub bypass_slice: String,
    pub expected_firewall_zone: String,
    pub expected_trusted_sources: Vec<String>,
    pub expected_opensnitch_default: String,
    pub hardened_browser_flatpaks: Vec<String>,
    pub hardened_app_flatpaks: Vec<String>,
    pub recommended_vault_flatpaks: Vec<String>,
    pub expected_kargs: Vec<String>,
    pub vault_monitor_json: Option<String>,
}

impl Default for AegisConfig {
    fn default() -> Self {
        Self {
            distro_name: "Aegis Security Center".into(),
            refresh_interval_secs: 30,
            blocky_api_addr: "127.0.0.1:4000".into(),
            blocky_dns_server: "127.0.0.1:5354".into(),
            warp_interface: "warp".into(),
            warp_endpoint_ip: "162.159.192.1".into(),
            warp_endpoint_port: 2408,
            bypass_slice: "vpnbypass.slice".into(),
            expected_firewall_zone: "drop".into(),
            expected_trusted_sources: vec!["10.88.0.0/16".into()],
            expected_opensnitch_default: "deny".into(),
            hardened_browser_flatpaks: vec![
                "org.mozilla.firefox".into(),
                "org.chromium.Chromium".into(),
            ],
            hardened_app_flatpaks: vec!["org.qbittorrent.qBittorrent".into()],
            recommended_vault_flatpaks: vec![
                // Browsers (cookies, sessions, saved logins)
                "org.mozilla.firefox".into(),
                "org.chromium.Chromium".into(),
                "com.brave.Browser".into(),
                "io.gitlab.librewolf-community".into(),
                "com.google.Chrome".into(),
                // Messaging & email
                "org.telegram.desktop".into(),
                "com.rtosta.zapzap".into(),
                "org.signal.Signal".into(),
                "com.discordapp.Discord".into(),
                "im.riot.Riot".into(),
                "org.mozilla.Thunderbird".into(),
                // Password managers, personal notes & accounts
                "org.keepassxc.KeePassXC".into(),
                "com.bitwarden.desktop".into(),
                "md.obsidian.Obsidian".into(),
                "com.valvesoftware.Steam".into(),
            ],
            expected_kargs: vec!["init_on_alloc=1".into(), "slab_nomerge".into()],
            vault_monitor_json: None,
        }
    }
}

impl AegisConfig {
    pub fn load() -> Self {
        Self::load_with_env(&crate::env::RealEnv)
    }

    pub fn load_with_env(env: &dyn crate::env::SystemEnv) -> Self {
        let mut cfg = Self::default();

        for path in Self::config_paths_with_env(env) {
            if let Ok(content) = env.read_file(&path) {
                if let Ok(parsed) = toml::from_str::<AegisConfig>(&content) {
                    cfg = parsed;
                }
            }
        }
        cfg
    }

    pub fn config_paths() -> Vec<PathBuf> {
        Self::config_paths_with_env(&crate::env::RealEnv)
    }

    pub fn config_paths_with_env(env: &dyn crate::env::SystemEnv) -> Vec<PathBuf> {
        let mut paths = vec![PathBuf::from("/etc/aegis/aegis.toml")];
        paths.push(env.home_dir().join(".config/aegis/aegis.toml"));
        paths
    }

    pub fn vault_state_path(&self) -> PathBuf {
        self.vault_state_path_with_env(&crate::env::RealEnv)
    }

    pub fn vault_state_path_with_env(&self, env: &dyn crate::env::SystemEnv) -> PathBuf {
        if let Some(ref custom) = self.vault_monitor_json {
            return PathBuf::from(custom);
        }
        if let Some(runtime) = env.env_var("XDG_RUNTIME_DIR") {
            return PathBuf::from(runtime).join("vault-monitor.json");
        }
        let uid = env.uid();
        PathBuf::from(format!("/run/user/{uid}/vault-monitor.json"))
    }
}
