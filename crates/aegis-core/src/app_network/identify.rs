use crate::env::SystemEnv;
use crate::vpn_config::desktop_entry;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    Flatpak,
    Desktop,
    UserService,
    SystemService,
    /// Started from a terminal or a transient unit, so only the process gives it a name.
    Program,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AppKey {
    pub kind: AppKind,
    pub id: String,
}

/// systemd writes the characters that a unit name cannot hold as `\x2d`.
pub(crate) fn unescape(unit: &str) -> String {
    let mut out = Vec::with_capacity(unit.len());
    let mut rest = unit.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let hex = tail
            .strip_prefix(b"x")
            .and_then(|t| t.get(..2))
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (byte, hex) {
            (b'\\', Some(value)) => {
                out.push(value);
                rest = &tail[3..];
            }
            _ => {
                out.push(byte);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn without_instance(name: &str) -> &str {
    match name.rsplit_once('-') {
        Some((id, n)) if !id.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => id,
        _ => name,
    }
}

/// `None` if the unit only names a terminal tab, a login session or a transient command.
pub(super) fn from_cgroup(cgroup: &str) -> Option<AppKey> {
    let unit = cgroup.rsplit('/').find(|part| {
        (part.ends_with(".service") || part.ends_with(".scope"))
            && !part.starts_with("libpod-")
            && !part.starts_with("user@")
    })?;
    let (stem, suffix) = unit.rsplit_once('.')?;
    if stem.starts_with("tab(")
        || stem.starts_with("session-")
        || stem.starts_with("run-")
        || stem.contains("-spawn-")
    {
        return None;
    }
    let key = |kind, id: &str| {
        (!id.is_empty()).then(|| AppKey {
            kind,
            id: unescape(id),
        })
    };
    if let Some(id) = stem.strip_prefix("app-flatpak-") {
        return key(AppKind::Flatpak, without_instance(id));
    }
    if let Some(id) = stem.strip_prefix("app-") {
        let id = id.strip_prefix("gnome-").unwrap_or(id);
        let id = match id.split_once('@') {
            Some((id, _)) => id,
            None => without_instance(id),
        };
        return key(AppKind::Desktop, id);
    }
    if suffix != "service" {
        return None;
    }
    if cgroup.starts_with("/user.slice/") {
        key(AppKind::UserService, stem)
    } else {
        key(AppKind::SystemService, stem)
    }
}

/// Name and icon that the desktop shows for the application.
pub(super) fn describe(key: &AppKey, home: &Path, env: &dyn SystemEnv) -> (String, Option<String>) {
    let plain_id = !key.id.is_empty() && !key.id.contains('/');
    if matches!(key.kind, AppKind::Flatpak | AppKind::Desktop) && plain_id {
        let file = format!("{}.desktop", key.id);
        for dir in [
            home.join(".local/share/applications"),
            home.join(".local/share/flatpak/exports/share/applications"),
            "/var/lib/flatpak/exports/share/applications".into(),
            "/usr/share/applications".into(),
            "/etc/xdg/autostart".into(),
        ] {
            if let Ok(content) = env.read_file(&dir.join(&file))
                && let Some(name) = desktop_entry(&content, "Name")
            {
                return (name, desktop_entry(&content, "Icon"));
            }
        }
    }
    (key.id.clone(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "/user.slice/user-1000.slice/user@1000.service";

    fn id(cgroup: &str) -> Option<(AppKind, String)> {
        from_cgroup(cgroup).map(|k| (k.kind, k.id))
    }

    #[test]
    fn units_name_their_application() {
        use AppKind::*;
        for (path, kind, name) in [
            (
                format!("{USER}/app.slice/app-flatpak-org.chromium.Chromium-197209469.scope"),
                Flatpak,
                "org.chromium.Chromium",
            ),
            (
                format!("{USER}/app.slice/app-org.kde.discover@bc08277d.service"),
                Desktop,
                "org.kde.discover",
            ),
            (
                format!("{USER}/app.slice/app-geoclue\\x2ddemo\\x2dagent@autostart.service"),
                Desktop,
                "geoclue-demo-agent",
            ),
            (
                format!("{USER}/app.slice/radicle-node.service"),
                UserService,
                "radicle-node",
            ),
            (
                format!("{USER}/vpnbypass.slice/qbittorrent.service/runtime"),
                UserService,
                "qbittorrent",
            ),
            (
                "/system.slice/blocky.service/libpod-payload-52370c".into(),
                SystemService,
                "blocky",
            ),
            (
                "/system.slice/system-wg.slice/wg-quick@warp.service".into(),
                SystemService,
                "wg-quick@warp",
            ),
        ] {
            assert_eq!(id(&path), Some((kind, name.into())), "{path}");
        }
    }

    #[test]
    fn terminals_and_transient_units_need_the_process() {
        for unit in [
            "app.slice/app-org.kde.konsole-5866.scope/tab(74765).scope",
            "app.slice/run-p1234-i5678.scope",
            "app.slice/vte-spawn-0a1b.scope",
            "app.slice",
        ] {
            assert_eq!(id(&format!("{USER}/{unit}")), None, "{unit}");
        }
        assert_eq!(id("/user.slice/user-1000.slice/session-2.scope"), None);
        assert_eq!(id("/"), None);
    }

    #[test]
    fn unfinished_escapes_are_left_alone() {
        assert_eq!(unescape(r"a\x2db"), "a-b");
        assert_eq!(unescape(r"a\x2"), r"a\x2");
        assert_eq!(unescape(r"a\"), r"a\");
        assert_eq!(unescape(r"a\xzzb"), r"a\xzzb");
    }
}
