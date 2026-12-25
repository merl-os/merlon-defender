//! One Flatpak process snapshot per inventory or monitor tick.
//! Mutating operations must obtain a fresh snapshot and propagate errors.
use super::{PlasmaVaultRecord, validate_flatpak_id};
use crate::env::SystemEnv;
use crate::l10n::tr;
use std::{collections::HashSet, path::Path};

pub(crate) fn app_id<'a>(home: &Path, record: &'a PlasmaVaultRecord) -> Option<&'a str> {
    let mount = Path::new(&record.mount_point);
    let id = mount.file_name()?.to_str()?;
    (mount.parent() == Some(home.join(".var/app").as_path()) && validate_flatpak_id(id).is_ok())
        .then_some(id)
}

pub(crate) struct RunningApps(HashSet<String>);

impl RunningApps {
    pub(crate) fn query(env: &dyn SystemEnv) -> Result<Self, String> {
        let program = if env.is_live_desktop() {
            "/usr/bin/flatpak"
        } else {
            "flatpak"
        };
        let out = env
            .run_cmd(program, &["ps", "--columns=application"])
            .ok()
            .filter(|o| o.success)
            .ok_or(tr(
                "It could not be checked whether Flatpak is still running.",
            ))?;
        Self::parse(&out.stdout)
    }

    fn parse(text: &str) -> Result<Self, String> {
        let mut ids = HashSet::new();
        for id in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
            validate_flatpak_id(id).map_err(|_| tr("Unexpected answer from flatpak ps."))?;
            ids.insert(id.to_owned());
        }
        Ok(Self(ids))
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.0.contains(id)
    }
}

pub(super) fn stopped(env: &dyn SystemEnv, id: &str) -> Result<bool, String> {
    Ok(!RunningApps::query(env)?.contains(id))
}

pub(super) fn require_stopped(
    env: &dyn SystemEnv,
    id: &str,
    busy: impl FnOnce() -> String,
) -> Result<(), String> {
    if stopped(env, id)? {
        Ok(())
    } else {
        Err(busy())
    }
}

#[test]
fn distinguish_empty_output_from_invalid_snapshot() {
    assert!(!RunningApps::parse("").unwrap().contains("org.example.Test"));
    assert!(RunningApps::parse("org.example.Test\ninvalid response").is_err());
    let apps = RunningApps::parse(" org.example.Test \norg.example.Test\n").unwrap();
    assert!(apps.contains("org.example.Test"));
    assert!(!apps.contains("org.example.Test2"));
}
