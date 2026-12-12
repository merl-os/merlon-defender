use super::{TraySnapshot, open_aegis_page, toggle_aegis_window};
use std::sync::{Arc, Mutex};
use zbus::{interface, object_server::SignalEmitter, zvariant::OwnedObjectPath};

pub(super) struct AegisStatusNotifier {
    pub(super) state: Arc<Mutex<TraySnapshot>>,
    pub(super) activation_token: Mutex<Option<String>>,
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
    pub(super) async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    pub(super) async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    pub(super) async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

type TrayTooltip = (String, Vec<(i32, i32, Vec<u8>)>, String, String);
