//! Native KDE Plasma / freedesktop System Tray icon (`org.kde.StatusNotifierItem` +
//! `com.canonical.dbusmenu`) implemented directly in Rust over D-Bus (`zbus`).
//!
//! Features:
//! - Shield of the application, in amber or red when something needs attention.
//! - Live tooltip showing pending checks, status, and active EDR alert count.
//! - Left-click (`Activate`) opens `aegis-ui` directly on `edr` (if critical alerts) or `overview`.
//! - Right-click native KDE menu with 1-click jumps to every Aegis section + privacy actions.
//! - Automatic re-registration if `plasmashell` / `StatusNotifierWatcher` restarts.

mod connection;
mod notifier;
mod snapshot;
use aegis_core::icons;
use aegis_core::privacy;
use aegis_core::vault_monitor;
use aegis_core::{l10n::tr, trf, trn};
pub use connection::spawn_tray;
pub use snapshot::TraySnapshot;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use zbus::interface;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedVariant, Variant};

fn resolve_bin(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return sibling;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = PathBuf::from(home).join(".local/bin").join(name);
        if local.is_file() {
            return local;
        }
    }
    PathBuf::from(name)
}

/// Resolves the default `aegis-ui` UI binary next to `aegis-watchd`, then `~/.local/bin`, then `$PATH`.
pub fn resolve_aegis_ui_bin() -> PathBuf {
    resolve_bin("aegis-ui")
}

/// Through the systemd of the user, like the menu of Plasma does. The monitor may have started before
/// the desktop: its environment says neither that this is Plasma, so the window would not have the
/// theme of the user, nor which display to use. It also gives the window its own unit, so that it
/// stays open when the monitor restarts.
fn systemd_run(bin: &Path, args: &[&str], activation_token: Option<&str>) -> Command {
    static OPENED: AtomicU32 = AtomicU32::new(0);
    let unit = format!(
        "--unit=app-io.aegis.ControlCenter@{}_{}.service",
        std::process::id(),
        OPENED.fetch_add(1, Ordering::Relaxed)
    );
    let mut cmd = Command::new("systemd-run");
    cmd.args(["--user", "--quiet", "--collect", "--slice=app.slice"])
        .args(["--property=Type=exec", "--property=ExitType=cgroup"])
        .arg(unit);
    if let Some(token) = activation_token.filter(|token| !token.is_empty()) {
        cmd.arg(format!("--setenv=XDG_ACTIVATION_TOKEN={token}"));
    }
    cmd.arg("--").arg(bin).args(args);
    cmd
}

/// The window that asks about the connections of the firewall. It only talks to who opens it, through
/// its standard input and output.
pub fn firewall_window() -> [Command; 2] {
    let bin = resolve_aegis_ui_bin();
    let mut through_systemd = Command::new("systemd-run");
    let inner = systemd_run(&bin, &["--ask-connections"], None);
    through_systemd.arg("--pipe").args(inner.get_args());
    let mut direct = Command::new(bin);
    direct.arg("--ask-connections");
    [through_systemd, direct]
}

fn spawn_gui_bin(bin: PathBuf, args: &[&str], activation_token: Option<&str>) {
    let mut through_systemd = systemd_run(&bin, args, activation_token);
    let mut direct = Command::new(bin);
    direct.args(args);
    if let Some(token) = activation_token.filter(|token| !token.is_empty()) {
        direct.env("XDG_ACTIVATION_TOKEN", token);
    }
    thread::spawn(move || {
        for cmd in [&mut through_systemd, &mut direct] {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if cmd.status().is_ok_and(|status| status.success()) {
                break;
            }
        }
    });
}

pub fn open_summary(activation_token: Option<&str>) {
    spawn_gui_bin(
        resolve_aegis_ui_bin(),
        &["--page", "overview"],
        activation_token,
    );
}

pub fn open_notice(time: i64, _page: &str) {
    spawn_gui_bin(
        resolve_aegis_ui_bin(),
        &["--page", "activity", "--notice", &time.to_string()],
        None,
    );
}

/// Spawns `aegis-ui --page <page>` detached in the background (reuses open window via D-Bus single-instance).
pub fn open_aegis_page(page: &str) {
    spawn_gui_bin(resolve_aegis_ui_bin(), &["--page", page], None);
}

/// Handle held by the `aegis-watchd` main loop to push live status updates to the KDE tray icon.
#[derive(Clone)]
pub struct TrayHandle {
    state: Arc<Mutex<TraySnapshot>>,
    revision: Arc<AtomicU32>,
}

impl TrayHandle {
    pub fn update(&self, next: TraySnapshot) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = next;
        }
        self.revision.fetch_add(1, Ordering::SeqCst);
    }

    pub fn update_vaults(&self, open_vault_names: Vec<String>, autolock_enabled: bool) {
        let mut changed = false;
        if let Ok(mut guard) = self.state.lock()
            && (guard.open_vault_names != open_vault_names
                || guard.vault_autolock_enabled != autolock_enabled)
        {
            guard.open_vault_names = open_vault_names;
            guard.vault_autolock_enabled = autolock_enabled;
            changed = true;
        }
        if changed {
            self.revision.fetch_add(1, Ordering::SeqCst);
        }
    }
}

type MenuItemTuple = (i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>);

fn str_val(s: &str) -> OwnedVariant {
    OwnedVariant::try_from(Variant::from(s)).expect("string to OwnedVariant")
}

fn bool_val(b: bool) -> OwnedVariant {
    OwnedVariant::from(b)
}

fn menu_item(id: i32, label: &str, icon: Option<&str>, enabled: bool) -> OwnedVariant {
    let mut props: HashMap<String, OwnedVariant> = HashMap::new();
    props.insert("label".into(), str_val(label));
    props.insert("enabled".into(), bool_val(enabled));
    props.insert("visible".into(), bool_val(true));
    if let Some(ic) = icon {
        props.insert("icon-name".into(), str_val(ic));
    }
    let tuple: MenuItemTuple = (id, props, Vec::new());
    OwnedVariant::try_from(Variant::from(tuple)).expect("menu item to OwnedVariant")
}

fn menu_separator(id: i32) -> OwnedVariant {
    let mut props: HashMap<String, OwnedVariant> = HashMap::new();
    props.insert("type".into(), str_val("separator"));
    props.insert("visible".into(), bool_val(true));
    let tuple: MenuItemTuple = (id, props, Vec::new());
    OwnedVariant::try_from(Variant::from(tuple)).expect("separator to OwnedVariant")
}

struct AegisDBusMenu {
    state: Arc<Mutex<TraySnapshot>>,
    revision: Arc<AtomicU32>,
}

impl AegisDBusMenu {
    fn build_root_layout(&self) -> MenuItemTuple {
        let snap = self.state.lock().map(|s| s.clone()).unwrap_or_default();

        let clip_label = if snap.clipboard_autoclear_secs > 0 {
            trf!(
                "Clear the clipboard now (auto {seconds}s)",
                seconds = snap.clipboard_autoclear_secs
            )
        } else {
            tr("Clear the clipboard now").into()
        };

        let vaults_label = if snap.open_vault_names.is_empty() {
            tr("Encrypted vaults (all closed)").to_string()
        } else {
            trn!(
                snap.open_vault_names.len(),
                "Encrypted vaults (1 open)",
                "Encrypted vaults ({n} open)"
            )
        };
        let autolock_label = if snap.vault_autolock_enabled {
            tr("Automatic closing of vaults: on (pause)")
        } else {
            tr("Automatic closing of vaults: paused (turn on)")
        };

        let mut children = vec![
            menu_item(1, &snap.header_label(), Some(snap.icon_name()), false),
            menu_separator(2),
            menu_item(10, tr("Open Security"), Some(icons::OK), true),
            menu_item(11, tr("Real-time protection"), Some("security-high"), true),
            menu_item(12, tr("Activity and alerts"), Some("view-history"), true),
            menu_separator(19),
            menu_item(13, tr("DNS and filtering"), Some("network-server"), true),
            menu_item(14, tr("VPN and exceptions"), Some("network-vpn"), true),
            menu_item(
                15,
                tr("OpenSnitch firewall"),
                Some("preferences-system-firewall"),
                true,
            ),
            menu_item(16, &vaults_label, Some("folder-locked"), true),
            menu_item(
                17,
                tr("System · Services"),
                Some("preferences-system-services"),
                true,
            ),
            menu_item(18, tr("System · Firmware and BIOS"), Some("computer"), true),
            menu_separator(20),
            menu_item(24, autolock_label, Some("object-locked"), true),
        ];

        if !snap.open_vault_names.is_empty() {
            children.push(menu_item(
                25,
                tr("Close all vaults now"),
                Some("system-lock-screen"),
                true,
            ));
        }

        children.push(menu_item(21, &clip_label, Some("edit-clear"), true));

        if snap.bluetooth_available {
            let bt_label = if snap.bluetooth_powered {
                tr("Turn Bluetooth off")
            } else {
                tr("Turn Bluetooth on")
            };
            children.push(menu_item(22, bt_label, Some("network-bluetooth"), true));
        }

        let mut root_props: HashMap<String, OwnedVariant> = HashMap::new();
        root_props.insert("children-display".into(), str_val("submenu"));
        (0, root_props, children)
    }

    fn handle_click(&self, id: i32) {
        match id {
            10 => open_aegis_page("overview"),
            11 => open_aegis_page("edr"),
            12 => open_aegis_page("activity"),
            13 => open_aegis_page("dns"),
            14 => open_aegis_page("vpn"),
            15 => open_aegis_page("opensnitch"),
            16 => open_aegis_page("vaults"),
            17 => open_aegis_page("services"),
            18 => open_aegis_page("firmware"),
            21 => {
                thread::spawn(|| {
                    let _ = privacy::clear_clipboard_now();
                });
            }
            22 => {
                let target_on = self
                    .state
                    .lock()
                    .map(|s| !s.bluetooth_powered)
                    .unwrap_or(false);
                let st = Arc::clone(&self.state);
                let rev = Arc::clone(&self.revision);
                thread::spawn(move || {
                    let res = privacy::set_bluetooth_power(target_on);
                    if res.success {
                        if let Ok(mut g) = st.lock() {
                            g.bluetooth_powered = target_on;
                        }
                        rev.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
            24 => {
                let st = Arc::clone(&self.state);
                let rev = Arc::clone(&self.revision);
                thread::spawn(move || {
                    let out = vault_monitor::toggle_autolock();
                    if out.success {
                        let cfg = vault_monitor::load_autolock_config();
                        if let Ok(mut g) = st.lock() {
                            g.vault_autolock_enabled = cfg.autolock_enabled;
                        }
                        rev.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
            25 => {
                let st = Arc::clone(&self.state);
                let rev = Arc::clone(&self.revision);
                thread::spawn(move || {
                    let out = vault_monitor::close_all_open_vaults();
                    let next_open: Vec<String> = if out.success {
                        Vec::new()
                    } else {
                        aegis_core::shields::vaults::load_vault_state(
                            &aegis_core::config::AegisConfig::load(),
                        )
                        .map(|v| {
                            v.vaults
                                .into_iter()
                                .filter(|e| e.open)
                                .map(|e| e.name)
                                .collect()
                        })
                        .unwrap_or_default()
                    };
                    if let Ok(mut g) = st.lock() {
                        g.open_vault_names = next_open;
                    }
                    rev.fetch_add(1, Ordering::SeqCst);
                });
            }
            _ => {}
        }
    }
}

#[interface(name = "com.canonical.dbusmenu")]
impl AegisDBusMenu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> &'static str {
        "ltr"
    }

    #[zbus(property)]
    fn status(&self) -> &'static str {
        "normal"
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    fn get_layout(
        &self,
        parent_id: i32,
        _recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> (u32, MenuItemTuple) {
        let rev = self.revision.load(Ordering::SeqCst);
        if parent_id == 0 {
            (rev, self.build_root_layout())
        } else {
            (rev, (parent_id, HashMap::new(), Vec::new()))
        }
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        _property_names: Vec<String>,
    ) -> Vec<(i32, HashMap<String, OwnedVariant>)> {
        ids.into_iter().map(|id| (id, HashMap::new())).collect()
    }

    fn get_property(&self, _id: i32, _name: String) -> OwnedVariant {
        str_val("")
    }

    fn event(&self, id: i32, event_id: String, _data: OwnedVariant, _timestamp: u32) {
        if event_id == "clicked" {
            self.handle_click(id);
        }
    }

    fn event_group(&self, events: Vec<(i32, String, OwnedVariant, u32)>) -> Vec<i32> {
        for (id, ev, data, ts) in events {
            self.event(id, ev, data, ts);
        }
        Vec::new()
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::model::Severity;

    #[test]
    fn tray_snapshot_maps_severity_and_edr_alerts() {
        let mut snap = TraySnapshot::default();
        assert_eq!(snap.icon_name(), icons::WARNING);
        assert!(!snap.header_label().contains("protected"));
        snap.status = Severity::Ok;
        assert_eq!(snap.icon_name(), icons::OK);
        assert_eq!(snap.sni_status(), "Active");

        snap.status = Severity::Warn;
        assert_eq!(snap.icon_name(), icons::WARNING);

        snap.edr_alert_count = 2;
        snap.last_alert_summary = Some("[AEGIS-EDR-001] cross-vault".into());
        assert_eq!(snap.icon_name(), icons::ALERT);
        assert_eq!(snap.sni_status(), "NeedsAttention");
        assert!(snap.tooltip_subtitle().contains("2 active EDR alerts"));
    }

    #[test]
    fn the_window_opens_with_the_environment_of_the_session() {
        let line = |token| {
            let cmd = systemd_run(Path::new("/opt/aegis-ui"), &["--page", "edr"], token);
            assert_eq!(cmd.get_program(), "systemd-run");
            assert_eq!(cmd.get_envs().count(), 0);
            let args = cmd.get_args().map(|arg| arg.to_string_lossy());
            args.collect::<Vec<_>>().join(" ")
        };
        let plain = line(None);
        assert!(plain.starts_with("--user "), "{plain}");
        assert!(plain.ends_with(" -- /opt/aegis-ui --page edr"), "{plain}");
        assert!(!plain.contains("--setenv"));
        assert!(!line(Some("")).contains("--setenv"));
        assert!(line(Some("abc")).contains(" --setenv=XDG_ACTIVATION_TOKEN=abc -- "));
        assert_ne!(plain, line(None)); // two windows need two units
    }

    #[test]
    fn dbus_menu_root_layout_builds_valid_variants() {
        let state = Arc::new(Mutex::new(TraySnapshot {
            reviews: Default::default(),
            status: Severity::Ok,
            edr_alert_count: 0,
            last_alert_summary: None,
            open_vault_names: vec!["Chromium".into()],
            vault_autolock_enabled: true,
            transient_status: None,
            bluetooth_available: true,
            bluetooth_powered: true,
            clipboard_autoclear_secs: 30,
        }));
        let menu = AegisDBusMenu {
            state,
            revision: Arc::new(AtomicU32::new(1)),
        };
        let (root_id, props, children) = menu.build_root_layout();
        assert_eq!(root_id, 0);
        assert!(props.contains_key("children-display"));
        assert!(children.len() >= 14);
    }
}
