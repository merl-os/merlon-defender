use crate::config::AegisConfig;
use std::path::{Path, PathBuf};

pub fn flatpak_slice_dropin_dir(home: &Path, app_id: &str) -> PathBuf {
    home.join(format!(
        ".config/systemd/user/app-flatpak-{app_id}-.scope.d"
    ))
}

pub fn flatpak_slice_dropin_path(home: &Path, app_id: &str) -> PathBuf {
    flatpak_slice_dropin_dir(home, app_id).join("10-slice.conf")
}

pub fn vpnbypass_slice_path(home: &Path, cfg: &AegisConfig) -> PathBuf {
    home.join(format!(".config/systemd/user/{}", cfg.bypass_slice))
}

pub fn sin_warp_path(home: &Path) -> PathBuf {
    home.join(".local/bin/sin-warp")
}
