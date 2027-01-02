use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::model::{ActionOutcome, ActionSpec, CheckResult, PlatformInfo, ShieldReport};
use crate::shields::Shield;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

pub struct IsolationShield;

/// Nothing if Flatpak does not answer, so that no application is taken for granted.
pub(crate) fn installed_apps(env: &dyn SystemEnv) -> Option<BTreeSet<String>> {
    let out = crate::memo::flatpak_list(env, &["--app", "--columns=application"]).ok()?;
    out.success
        .then(|| out.stdout.lines().map(|id| id.trim().to_owned()).collect())
}

/// What an application can reach and does not need, as the options that take it away: the whole
/// personal folder and, if `windows`, what the other ones that use X11 show and receive. Nothing if
/// Flatpak does not say what it has.
pub(crate) fn too_much(env: &dyn SystemEnv, id: &str, windows: bool) -> Option<Vec<String>> {
    let out = crate::memo::flatpak_permissions(env, id).ok()?;
    out.success
        .then(|| broad(&out.stdout, &env.real_home(), windows))
}

fn broad(permissions: &str, home: &Path, windows: bool) -> Vec<String> {
    let list = |key: &str| -> Vec<&str> {
        let mut context = false;
        let values = permissions.lines().filter_map(|line| {
            if line.starts_with('[') {
                context = line == "[Context]";
            }
            line.strip_prefix(key)?
                .strip_prefix('=')
                .filter(|_| context)
        });
        values
            .flat_map(|value| value.split(';'))
            .filter(|item| !item.is_empty() && !item.starts_with('!'))
            .collect()
    };
    let mut broad = Vec::new();
    let sockets = list("sockets");
    let has = |socket| sockets.contains(&socket);
    // With `fallback-x11`, X11 is only for where there is no Wayland.
    if windows && (has("x11") || has("fallback-x11")) && !(has("fallback-x11") && has("wayland")) {
        broad.extend(["--nosocket=x11", "--nosocket=fallback-x11"].map(String::from));
    }
    for item in list("filesystems") {
        let place = [":ro", ":rw", ":create"]
            .iter()
            .find_map(|mode| item.strip_suffix(mode))
            .unwrap_or(item);
        // In the image systems `/home` is a link to `/var/home`.
        let has_home = |place: &str| home.starts_with(place);
        let whole = matches!(place, "home" | "host" | "host-root" | "~" | "~/")
            || place.starts_with('/') && (has_home(place) || has_home(&format!("/var{place}")));
        if whole {
            broad.push(format!("--nofilesystem={place}"));
        }
    }
    broad
}

fn listed(options: &[String]) -> String {
    let names = options.iter().filter_map(|option| option.split_once('='));
    names.map(|(_, name)| name).collect::<Vec<_>>().join(", ")
}

impl Shield for IsolationShield {
    fn id(&self) -> &'static str {
        "isolation"
    }

    fn name(&self) -> &'static str {
        "App Isolation"
    }

    fn tagline(&self) -> &'static str {
        "Hardened Flatpak browsers & apps, Wayland-only isolation, WebRTC leak guards, and game sandbox"
    }

    fn inspect_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> ShieldReport {
        let mut checks = Vec::new();

        if !platform.has_flatpak {
            checks.push(CheckResult::na(
                "flatpak-browsers",
                "Hardened Flatpak Browsers",
                "Flatpak not installed on this platform",
            ));
        } else {
            // What is not installed cannot open anything.
            let installed = installed_apps(env);
            let is_installed =
                |id: &&String| installed.as_ref().is_none_or(|ids| ids.contains(*id));

            // 1. Browsers that see neither the personal folder nor the other windows
            let mut ok_browsers = Vec::new();
            let mut weak_browsers = Vec::new();

            for app_id in cfg.hardened_browser_flatpaks.iter().filter(is_installed) {
                match too_much(env, app_id, true) {
                    Some(broad) if broad.is_empty() => ok_browsers.push(app_id.clone()),
                    Some(broad) => {
                        weak_browsers.push(format!("{app_id} ({})", listed(&broad)));
                    }
                    None => weak_browsers.push(format!("{app_id} (unknown permissions)")),
                }
            }

            if weak_browsers.is_empty() && ok_browsers.is_empty() {
                checks.push(CheckResult::na(
                    "flatpak-browsers",
                    "Hardened Flatpak Browsers",
                    "No Flatpak browser is installed",
                ));
            } else if weak_browsers.is_empty() {
                checks.push(CheckResult::ok(
                    "flatpak-browsers",
                    "Hardened Flatpak Browsers",
                    format!(
                        "Wayland-only & sandboxed from /home: {}",
                        ok_browsers.join(", ")
                    ),
                    35,
                ));
            } else {
                checks.push(CheckResult::warn(
                    "flatpak-browsers",
                    "Hardened Flatpak Browsers",
                    format!("Needs hardening: {}", weak_browsers.join("; ")),
                    "Apply `--nosocket=x11 --nofilesystem=home --nofilesystem=host` via Flatseal or `flatpak override`",
                    35,
                ));
            }

            // 2. Hardened non-browser Flatpaks (e.g. qBittorrent)
            let mut ok_apps = Vec::new();
            let mut weak_apps = Vec::new();
            for app_id in cfg.hardened_app_flatpaks.iter().filter(is_installed) {
                match too_much(env, app_id, false) {
                    Some(broad) if broad.is_empty() => ok_apps.push(app_id.clone()),
                    _ => weak_apps.push(app_id.clone()),
                }
            }

            if weak_apps.is_empty() && !ok_apps.is_empty() {
                checks.push(CheckResult::ok(
                    "flatpak-apps",
                    "Hardened Flatpak Apps",
                    format!("Host filesystem revoked for: {}", ok_apps.join(", ")),
                    25,
                ));
            } else if !weak_apps.is_empty() {
                checks.push(CheckResult::warn(
                    "flatpak-apps",
                    "Hardened Flatpak Apps",
                    format!("Broad host access on: {}", weak_apps.join(", ")),
                    "Restrict filesystem permissions using Flatseal",
                    25,
                ));
            }
        }

        // 3. Hardened qBittorrent rootless Podman Quadlet (if provisioned)
        let home = env.home_dir();
        let qbt_quadlet = home.join(".config/containers/systemd/qbittorrent.container");
        if env.path_exists(&qbt_quadlet) {
            let content = env.read_file(&qbt_quadlet).unwrap_or_default();
            let mut issues = Vec::new();
            if !content.contains("UserNS=keep-id") {
                issues.push("missing UserNS=keep-id");
            }
            if !content.contains("ReadOnly=true") {
                issues.push("missing ReadOnly=true");
            }
            if !content.contains("DropCapability=ALL") {
                issues.push("missing DropCapability=ALL");
            }
            if !content.contains("NoNewPrivileges=true") {
                issues.push("missing NoNewPrivileges=true");
            }
            let expected_slice = format!("Slice={}", cfg.bypass_slice);
            if !content.contains(&expected_slice) {
                issues.push("missing VPN bypass Slice");
            }
            if !content.contains("PublishPort=127.0.0.1:") {
                issues.push("WebUI not bound to 127.0.0.1");
            }
            if !env.service_is_active("qbittorrent.service", true) {
                issues.push("qbittorrent.service inactive");
            }

            if issues.is_empty() {
                checks.push(CheckResult::ok(
                    "qbittorrent-quadlet",
                    "qBittorrent Rootless Quadlet",
                    format!(
                        "Hardened rootless Quadlet active in {} (localhost WebUI, read-only rootfs, no capabilities)",
                        cfg.bypass_slice
                    ),
                    25,
                ));
            } else {
                checks.push(CheckResult::warn(
                    "qbittorrent-quadlet",
                    "qBittorrent Rootless Quadlet",
                    format!("Quadlet needs attention: {}", issues.join(", ")),
                    "Harden ~/.config/containers/systemd/qbittorrent.container and start `systemctl --user start qbittorrent.service`",
                    25,
                ));
            }
        }

        // 4. WebRTC anti-leak configs
        let chromium_flags = home.join(".var/app/org.chromium.Chromium/config/chromium-flags.conf");
        let chromium_policy = Path::new("/etc/chromium/policies/managed/10-privacy-webrtc.json");
        let firefox_policy = Path::new("/etc/firefox/policies/policies.json");

        let has_chromium_guard =
            env.path_exists(&chromium_flags) || env.path_exists(chromium_policy);
        let has_firefox_guard = env.path_exists(firefox_policy);

        if has_chromium_guard && has_firefox_guard {
            checks.push(CheckResult::ok(
                "webrtc-guards",
                "Browser WebRTC Anti-Leak Policies",
                "WebRTC IP handling & privacy policies configured for Chromium and Firefox",
                20,
            ));
        } else {
            checks.push(CheckResult::warn(
                "webrtc-guards",
                "Browser WebRTC Anti-Leak Policies",
                format!("Chromium guard: {has_chromium_guard}, Firefox guard: {has_firefox_guard}"),
                "Apply Step 6 browser privacy policies and Chromium Flatpak flags",
                20,
            ));
        }

        // 4. Game / binary Bubblewrap sandbox helper (`juego-aislado`)
        let sandbox_bin = home.join(".local/bin/juego-aislado");
        let system_sandbox_bin = Path::new("/usr/bin/juego-aislado");
        if env.path_exists(&sandbox_bin)
            || env.path_exists(system_sandbox_bin)
            || env.command_exists("juego-aislado")
        {
            let found = if env.path_exists(&sandbox_bin) {
                "~/.local/bin/juego-aislado"
            } else {
                "/usr/bin/juego-aislado"
            };
            checks.push(CheckResult::ok(
                "game-sandbox",
                "Game / Binary Bubblewrap Sandbox",
                format!("Helper `{found}` ready (isolated HOME + optional --offline)"),
                20,
            ));
        } else {
            checks.push(CheckResult::warn(
                "game-sandbox",
                "Game / Binary Bubblewrap Sandbox",
                "`~/.local/bin/juego-aislado` not found",
                "Install bwrap game isolation wrapper for Proton/Wine and custom binaries",
                20,
            ));
        }

        ShieldReport::from_checks(
            self.id(),
            self.name(),
            self.tagline(),
            checks,
            self.actions_with_env(cfg, platform, env),
        )
    }

    fn actions_with_env(
        &self,
        _cfg: &AegisConfig,
        platform: &PlatformInfo,
        _env: &dyn SystemEnv,
    ) -> Vec<ActionSpec> {
        if !platform.has_flatpak {
            return vec![];
        }
        vec![ActionSpec {
            id: "open-flatseal".into(),
            shield_id: self.id().into(),
            label: "Open Flatseal".into(),
            description: "Launch Flatseal to inspect or adjust Flatpak sandbox permissions".into(),
            requires_root: false,
        }]
    }

    fn execute_action_with_env(
        &self,
        action_id: &str,
        _cfg: &AegisConfig,
        _prefer_pkexec: bool,
        _env: &dyn SystemEnv,
    ) -> Option<ActionOutcome> {
        match action_id {
            "open-flatseal" => {
                let res = Command::new("flatpak")
                    .args(["run", "com.github.tchx84.Flatseal"])
                    .spawn();
                Some(match res {
                    Ok(_) => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: "Launched Flatseal.".into(),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to launch Flatseal: {e}"),
                    },
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_counts_is_what_an_application_can_reach() {
        let reach = |sockets: &str, files: &str| {
            // As Flatpak 1.18 writes it.
            let text = format!(
                "[Context]\nshared=network;\nsockets={sockets}\nfilesystems={files}\n\n\
                 [Session Bus Policy]\nfilesystems=host\n"
            );
            listed(&broad(&text, Path::new("/var/home/ana"), true))
        };
        assert_eq!(reach("fallback-x11;wayland;x11;", "xdg-download;"), "");
        assert_eq!(reach("wayland;", "~/Games;/run/media;/var/home/ana/x;"), "");
        assert_eq!(reach("wayland;!x11;", "!home;!host;"), "");
        assert_eq!(reach("wayland;x11;", ""), "x11, fallback-x11");
        assert_eq!(reach("fallback-x11;", ""), "x11, fallback-x11");
        assert_eq!(reach("", "home:ro;host;"), "home, host");
        assert_eq!(reach("", "/home;/var:rw;"), "/home, /var");
        assert!(broad("sockets=x11;", Path::new("/home/ana"), true).is_empty());
        assert!(broad("[Context]\nsockets=x11;", Path::new("/home/ana"), false).is_empty());
    }
}
