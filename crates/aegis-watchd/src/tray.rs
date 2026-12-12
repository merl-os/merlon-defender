//! Native KDE Plasma / freedesktop System Tray icon (`org.kde.StatusNotifierItem` +
//! `com.canonical.dbusmenu`) implemented directly in Rust over D-Bus (`zbus 5`).
//!
//! Features:
//! - Dynamic Breeze/Adwaita shield icon (`security-high` / `security-medium` / `security-low`).
//! - Live tooltip showing overall Aegis score, status, and active EDR alert count.
//! - Left-click (`Activate`) opens `aegis-ui` directly on `edr` (if critical alerts) or `overview`.
//! - Right-click native KDE menu with 1-click jumps to every Aegis section + privacy actions.
//! - Automatic re-registration if `plasmashell` / `StatusNotifierWatcher` restarts.

use aegis_core::model::Severity;
use aegis_core::privacy;
use aegis_core::vault_monitor;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use zbus::connection::Builder;
use zbus::interface;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

#[derive(Debug, Clone)]
pub struct TraySnapshot {
    pub score: Option<u8>,
    pub status: Severity,
    pub edr_alert_count: usize,
    pub last_alert_summary: Option<String>,
    pub open_vault_names: Vec<String>,
    pub vault_autolock_enabled: bool,
    pub transient_status: Option<String>,
    pub bluetooth_available: bool,
    pub bluetooth_powered: bool,
    pub clipboard_autoclear_secs: u64,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            score: None,
            status: Severity::Unknown,
            edr_alert_count: 0,
            last_alert_summary: None,
            open_vault_names: Vec::new(),
            vault_autolock_enabled: true,
            transient_status: None,
            bluetooth_available: false,
            bluetooth_powered: false,
            clipboard_autoclear_secs: 0,
        }
    }
}

impl TraySnapshot {
    pub fn icon_name(&self) -> &'static str {
        if self.edr_alert_count > 0 {
            "security-low"
        } else if self.transient_status.is_some() {
            "security-high"
        } else if self.status == Severity::Critical {
            "security-low"
        } else if self.status != Severity::Ok {
            "security-medium"
        } else {
            "security-high"
        }
    }

    pub fn sni_status(&self) -> &'static str {
        if self.edr_alert_count > 0
            || (self.transient_status.is_none() && self.status == Severity::Critical)
        {
            "NeedsAttention"
        } else {
            "Active"
        }
    }

    pub fn default_click_page(&self) -> &'static str {
        if self.edr_alert_count > 0 {
            "edr"
        } else {
            "overview"
        }
    }

    pub fn tooltip_title(&self) -> String {
        format!(
            "Aegis Security Center · {}",
            aegis_core::model::score_label(self.score)
        )
    }

    pub fn tooltip_subtitle(&self) -> String {
        let vault_note = if self.open_vault_names.is_empty() {
            "Bóvedas cerradas".to_string()
        } else {
            format!(
                "{} bóveda(s) abierta(s): {}",
                self.open_vault_names.len(),
                self.open_vault_names.join(", ")
            )
        };
        if self.edr_alert_count > 0 {
            if let Some(ref last) = self.last_alert_summary {
                format!(
                    "⚠ {} alerta(s) EDR activa(s): {} · {vault_note}",
                    self.edr_alert_count, last
                )
            } else {
                format!(
                    "⚠ {} alerta(s) EDR activa(s) · {vault_note}",
                    self.edr_alert_count
                )
            }
        } else if let Some(ref trans) = self.transient_status {
            format!("{trans} · {vault_note}")
        } else {
            match self.status {
                Severity::Critical => format!("Atención crítica requerida · {vault_note}"),
                Severity::Warn => format!("Avisos pendientes · {vault_note}"),
                Severity::Unknown | Severity::Error | Severity::NotApplicable => {
                    format!("Auditoría incompleta · {vault_note}")
                }
                Severity::Ok => {
                    format!("Sistema protegido · {vault_note}")
                }
            }
        }
    }

    pub fn header_label(&self) -> String {
        if self.edr_alert_count > 0 {
            format!(
                "Aegis · {} · ⚠ {} alerta(s) EDR",
                aegis_core::model::score_label(self.score),
                self.edr_alert_count
            )
        } else if let Some(ref trans) = self.transient_status {
            format!("Aegis · {trans}")
        } else {
            let tag = match self.status {
                Severity::Critical => "Crítico",
                Severity::Warn => "Con avisos",
                Severity::Unknown | Severity::Error | Severity::NotApplicable => {
                    "Sin evaluación completa"
                }
                Severity::Ok => "Protegido",
            };
            format!(
                "Aegis · {} · {tag}",
                aegis_core::model::score_label(self.score)
            )
        }
    }
}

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

/// Resolves the `aegis-ui` binary next to the current `aegis-watchd` binary, then `~/.local/bin`, then `$PATH`.
pub fn resolve_aegis_ui_bin() -> PathBuf {
    resolve_bin("aegis-ui")
}

fn spawn_gui_bin(bin: PathBuf, args: &[&str], activation_token: Option<&str>) {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    if let Some(tok) = activation_token
        && !tok.is_empty()
    {
        cmd.env("XDG_ACTIVATION_TOKEN", tok);
    }

    // Ensure WAYLAND_DISPLAY is present even if `aegis-watchd` started early in graphical-session boot
    if std::env::var("WAYLAND_DISPLAY")
        .unwrap_or_default()
        .is_empty()
        && let Ok(rt) = std::env::var("XDG_RUNTIME_DIR")
    {
        for cand in ["wayland-0", "wayland-1"] {
            if PathBuf::from(&rt).join(cand).exists() {
                cmd.env("WAYLAND_DISPLAY", cand);
                break;
            }
        }
    }

    let _ = cmd.spawn();
}

/// Toggles `aegis-ui` minimize/restore if already open, or launches it on `page`.
pub fn toggle_aegis_window(page: &str, activation_token: Option<&str>) {
    spawn_gui_bin(
        resolve_aegis_ui_bin(),
        &["--toggle", "--page", page],
        activation_token,
    );
}

/// Spawns `aegis-ui --page <page>` detached in the background (reuses open window via single-instance IPC).
pub fn open_aegis_page(page: &str) {
    spawn_gui_bin(resolve_aegis_ui_bin(), &["--page", page], None);
}

/// Spawns `aegis-gtk --page <page>` if installed (native GTK4/Libadwaita single-instance app).
pub fn open_aegis_gtk_page(page: &str) {
    let bin = resolve_bin("aegis-gtk");
    spawn_gui_bin(bin, &["--page", page], None);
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

struct AegisStatusNotifier {
    state: Arc<Mutex<TraySnapshot>>,
    activation_token: Mutex<Option<String>>,
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl AegisStatusNotifier {
    #[zbus(property)]
    fn category(&self) -> &'static str {
        "SystemServices"
    }

    #[zbus(property)]
    fn id(&self) -> &'static str {
        "aegis-security-center"
    }

    #[zbus(property)]
    fn title(&self) -> &'static str {
        "Aegis Security Center"
    }

    #[zbus(property)]
    fn status(&self) -> String {
        self.state
            .lock()
            .map(|s| s.sni_status().to_string())
            .unwrap_or_else(|_| "Active".into())
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        self.state
            .lock()
            .map(|s| s.icon_name().to_string())
            .unwrap_or_else(|_| "security-high".into())
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
        Vec::new()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> &'static str {
        ""
    }

    #[zbus(property)]
    fn overlay_icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property)]
    fn overlay_icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
        Vec::new()
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> &'static str {
        "security-low"
    }

    #[zbus(property)]
    fn attention_icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
        Vec::new()
    }

    #[zbus(property)]
    fn attention_movie_name(&self) -> &'static str {
        ""
    }

    #[zbus(property)]
    fn menu(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from("/MenuBar").expect("valid object path")
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn tool_tip(&self) -> TrayTooltip {
        let snap = self.state.lock().map(|s| s.clone()).unwrap_or_default();
        (
            snap.icon_name().to_string(),
            Vec::new(),
            snap.tooltip_title(),
            snap.tooltip_subtitle(),
        )
    }

    fn provide_xdg_activation_token(&self, token: String) {
        if let Ok(mut guard) = self.activation_token.lock() {
            *guard = if token.is_empty() { None } else { Some(token) };
        }
    }

    fn activate(&self, _x: i32, _y: i32) {
        let token = self.activation_token.lock().ok().and_then(|mut g| g.take());
        let page = self
            .state
            .lock()
            .map(|s| s.default_click_page())
            .unwrap_or("overview");
        toggle_aegis_window(page, token.as_deref());
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {
        open_aegis_page("activity");
    }

    fn context_menu(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: &str) {}

    #[zbus(signal)]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

type TrayTooltip = (String, Vec<(i32, i32, Vec<u8>)>, String, String);
type MenuItemTuple = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

fn str_val(s: &str) -> OwnedValue {
    OwnedValue::try_from(Value::from(s)).expect("string to OwnedValue")
}

fn bool_val(b: bool) -> OwnedValue {
    OwnedValue::from(b)
}

fn menu_item(id: i32, label: &str, icon: Option<&str>, enabled: bool) -> OwnedValue {
    let mut props: HashMap<String, OwnedValue> = HashMap::new();
    props.insert("label".into(), str_val(label));
    props.insert("enabled".into(), bool_val(enabled));
    props.insert("visible".into(), bool_val(true));
    if let Some(ic) = icon {
        props.insert("icon-name".into(), str_val(ic));
    }
    let tuple: MenuItemTuple = (id, props, Vec::new());
    OwnedValue::try_from(Value::from(tuple)).expect("menu item to OwnedValue")
}

fn menu_separator(id: i32) -> OwnedValue {
    let mut props: HashMap<String, OwnedValue> = HashMap::new();
    props.insert("type".into(), str_val("separator"));
    props.insert("visible".into(), bool_val(true));
    let tuple: MenuItemTuple = (id, props, Vec::new());
    OwnedValue::try_from(Value::from(tuple)).expect("separator to OwnedValue")
}

struct AegisDBusMenu {
    state: Arc<Mutex<TraySnapshot>>,
    revision: Arc<AtomicU32>,
}

impl AegisDBusMenu {
    fn build_root_layout(&self) -> MenuItemTuple {
        let snap = self.state.lock().map(|s| s.clone()).unwrap_or_default();

        let clip_label = if snap.clipboard_autoclear_secs > 0 {
            format!(
                "Limpiar portapapeles ahora (auto {}s)",
                snap.clipboard_autoclear_secs
            )
        } else {
            "Limpiar portapapeles ahora".into()
        };

        let vaults_label = if snap.open_vault_names.is_empty() {
            "Bóvedas Cifradas (todas cerradas)".to_string()
        } else {
            format!(
                "Bóvedas Cifradas ({} abierta(s))",
                snap.open_vault_names.len()
            )
        };
        let autolock_label = if snap.vault_autolock_enabled {
            "Autocierre de bóvedas: Activado (pausar)"
        } else {
            "Autocierre de bóvedas: Pausado (activar)"
        };

        let mut children = vec![
            menu_item(1, &snap.header_label(), Some(snap.icon_name()), false),
            menu_separator(2),
            menu_item(
                10,
                "Abrir Aegis Security Center",
                Some("security-high"),
                true,
            ),
            menu_item(11, "Monitor EDR y Amenazas", Some("security-low"), true),
            menu_item(12, "Actividad en Vivo", Some("view-history"), true),
            menu_separator(19),
            menu_item(13, "DNS y Blocky", Some("network-server"), true),
            menu_item(14, "VPN y Exclusiones", Some("network-vpn"), true),
            menu_item(
                15,
                "Firewall OpenSnitch",
                Some("preferences-system-firewall"),
                true,
            ),
            menu_item(16, &vaults_label, Some("folder-locked"), true),
            menu_item(
                17,
                "Servicios y Daemons",
                Some("preferences-system-services"),
                true,
            ),
            menu_item(18, "Firmware y BIOS", Some("computer"), true),
            menu_separator(20),
            menu_item(24, autolock_label, Some("object-locked"), true),
        ];

        if !snap.open_vault_names.is_empty() {
            children.push(menu_item(
                25,
                "Cerrar todas las bóvedas ahora",
                Some("system-lock-screen"),
                true,
            ));
        }

        children.push(menu_item(21, &clip_label, Some("edit-clear"), true));

        if snap.bluetooth_available {
            let bt_label = if snap.bluetooth_powered {
                "Apagar Bluetooth"
            } else {
                "Encender Bluetooth"
            };
            children.push(menu_item(22, bt_label, Some("network-bluetooth"), true));
        }

        if resolve_bin("aegis-gtk").is_file() {
            children.push(menu_item(
                23,
                "Abrir versión GTK4 / Libadwaita",
                Some("security-high"),
                true,
            ));
        }

        let mut root_props: HashMap<String, OwnedValue> = HashMap::new();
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
            23 => open_aegis_gtk_page("overview"),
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
                    let _ = vault_monitor::close_all_open_vaults();
                    if let Ok(mut g) = st.lock() {
                        g.open_vault_names.clear();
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
    ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
        ids.into_iter().map(|id| (id, HashMap::new())).collect()
    }

    fn get_property(&self, _id: i32, _name: String) -> OwnedValue {
        str_val("")
    }

    fn event(&self, id: i32, event_id: String, _data: OwnedValue, _timestamp: u32) {
        if event_id == "clicked" {
            self.handle_click(id);
        }
    }

    fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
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

async fn register_with_watcher(conn: &zbus::Connection, service_name: &str) -> bool {
    let res = conn
        .call_method(
            Some("org.kde.StatusNotifierWatcher"),
            "/StatusNotifierWatcher",
            Some("org.kde.StatusNotifierWatcher"),
            "RegisterStatusNotifierItem",
            &(service_name,),
        )
        .await;
    res.is_ok()
}

/// Spawns the KDE System Tray background thread and returns a `TrayHandle` for live updates.
pub fn spawn_tray() -> TrayHandle {
    let state = Arc::new(Mutex::new(TraySnapshot::default()));
    let revision = Arc::new(AtomicU32::new(1));
    let handle = TrayHandle {
        state: Arc::clone(&state),
        revision: Arc::clone(&revision),
    };

    thread::spawn(move || {
        futures_lite::future::block_on(async move {
            let service_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
            let sni = AegisStatusNotifier {
                state: Arc::clone(&state),
                activation_token: Mutex::new(None),
            };
            let menu = AegisDBusMenu {
                state: Arc::clone(&state),
                revision: Arc::clone(&revision),
            };

            let Ok(builder) = Builder::session() else {
                return;
            };
            let Ok(builder) = builder.name(service_name.as_str()) else {
                return;
            };
            let Ok(builder) = builder.serve_at("/StatusNotifierItem", sni) else {
                return;
            };
            let Ok(builder) = builder.serve_at("/MenuBar", menu) else {
                return;
            };
            let Ok(conn) = builder.build().await else {
                return;
            };

            // Register with KDE StatusNotifierWatcher (retry while Plasma finishes starting)
            let mut registered = false;
            for _ in 0..10 {
                if register_with_watcher(&conn, &service_name).await {
                    registered = true;
                    break;
                }
                thread::sleep(Duration::from_secs(2));
            }

            let mut last_rev = revision.load(Ordering::SeqCst);
            let mut ticks_since_reregister = 0u32;

            loop {
                thread::sleep(Duration::from_secs(2));
                ticks_since_reregister = ticks_since_reregister.saturating_add(1);

                // Periodically ensure registration if Plasma Shell restarted
                if !registered || ticks_since_reregister >= 30 {
                    registered = register_with_watcher(&conn, &service_name).await;
                    ticks_since_reregister = 0;
                }

                let cur_rev = revision.load(Ordering::SeqCst);
                if cur_rev != last_rev {
                    last_rev = cur_rev;
                    let status_str = state
                        .lock()
                        .map(|s| s.sni_status().to_string())
                        .unwrap_or_else(|_| "Active".into());

                    if let Ok(iface_ref) = conn
                        .object_server()
                        .interface::<_, AegisStatusNotifier>("/StatusNotifierItem")
                        .await
                    {
                        let emitter = iface_ref.signal_emitter();
                        let _ = AegisStatusNotifier::new_icon(emitter).await;
                        let _ = AegisStatusNotifier::new_tool_tip(emitter).await;
                        let _ = AegisStatusNotifier::new_status(emitter, &status_str).await;
                    }
                    if let Ok(menu_ref) = conn
                        .object_server()
                        .interface::<_, AegisDBusMenu>("/MenuBar")
                        .await
                    {
                        let _ =
                            AegisDBusMenu::layout_updated(menu_ref.signal_emitter(), cur_rev, 0)
                                .await;
                    }
                }
            }
        });
    });

    handle
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_snapshot_maps_severity_and_edr_alerts() {
        let mut snap = TraySnapshot::default();
        assert_eq!(snap.icon_name(), "security-medium");
        assert!(!snap.header_label().contains("Protegido"));
        snap.status = Severity::Ok;
        assert_eq!(snap.icon_name(), "security-high");
        assert_eq!(snap.sni_status(), "Active");
        assert_eq!(snap.default_click_page(), "overview");

        snap.status = Severity::Warn;
        assert_eq!(snap.icon_name(), "security-medium");

        snap.edr_alert_count = 2;
        snap.last_alert_summary = Some("[AEGIS-EDR-001] cross-vault".into());
        assert_eq!(snap.icon_name(), "security-low");
        assert_eq!(snap.sni_status(), "NeedsAttention");
        assert_eq!(snap.default_click_page(), "edr");
        assert!(snap.tooltip_subtitle().contains("2 alerta(s) EDR"));
    }

    #[test]
    fn dbus_menu_root_layout_builds_valid_variants() {
        let state = Arc::new(Mutex::new(TraySnapshot {
            score: Some(94),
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
