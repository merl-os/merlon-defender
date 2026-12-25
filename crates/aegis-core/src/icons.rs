//! Icons of the application. The state is told by the color and by the mark on the shield.

use crate::env::SystemEnv;
use std::path::PathBuf;

pub const OK: &str = "merlon-security";
pub const WARNING: &str = "merlon-security-warning";
pub const ALERT: &str = "merlon-security-alert";

/// Name and contents of each icon, installed under [`DIR`] of a data directory.
pub const FILES: &[(&str, &str)] = &[
    (OK, include_str!("../icons/merlon-security.svg")),
    (
        WARNING,
        include_str!("../icons/merlon-security-warning.svg"),
    ),
    (ALERT, include_str!("../icons/merlon-security-alert.svg")),
];

pub const DIR: &str = "icons/hicolor/scalable/apps";

/// The file of each icon in an installation for a single user, with its contents.
pub fn user_files(env: &dyn SystemEnv) -> impl Iterator<Item = (PathBuf, &'static str)> {
    let dir = env.home_dir().join(".local/share").join(DIR);
    FILES
        .iter()
        .map(move |(name, svg)| (dir.join(format!("{name}.svg")), *svg))
}
