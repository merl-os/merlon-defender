//! Read-only host measurements. Local snapshots are evidence, not attestation.
mod review;
pub mod secure_boot;
use crate::{l10n::tr, trf};
pub use review::Review;
pub(crate) use secure_boot::usual as usual_secure_boot;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Command,
};

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub fields: BTreeMap<String, String>,
    pub modules: BTreeMap<String, String>,
}
// The references that are already saved hold these values, so they do not follow the language.
// `shown` translates them.
const UNKNOWN: &str = "sin verificar";
const UNSIGNED: &str = "sin firmante declarado";
/// Kernel options without the ones that change with each system version.
const OPTIONS: &str = "Opciones de arranque";
/// The firewall for each application, by the name of its service in this system.
const FIREWALL: &str = "OpenSnitch";
/// It was always asked for with this name, so where it has another one it was saved as stopped.
const OLD_FIREWALL: &str = "opensnitchd";

/// Whether the reference comes from an older version and cannot be compared in this.
fn only_in_one_version(key: &str, old: &Inventory) -> bool {
    key == OLD_FIREWALL || [OPTIONS, FIREWALL].contains(&key) && !old.fields.contains_key(key)
}

/// A saved name or value, or the lack of one, as it is shown.
fn shown(value: Option<&str>) -> &str {
    match value {
        None => tr("absent"),
        Some(UNKNOWN) => tr("not verified"),
        Some(UNSIGNED) => tr("no declared signer"),
        Some(OPTIONS) => tr("Boot options"),
        Some(value) => value,
    }
}

fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = crate::sys::ask(Command::new(program).args(args).env("LC_ALL", "C")).ok()?;
    out.success.then(|| out.stdout.trim().to_owned())
}
fn digest(path: &str) -> String {
    run("sha256sum", &[path])
        .and_then(|v| v.split_whitespace().next().map(str::to_owned))
        .unwrap_or_else(|| UNKNOWN.into())
}
fn boot_options(cmdline: &str) -> String {
    cmdline
        .split_whitespace()
        .filter(|option| {
            !["BOOT_IMAGE=", "ostree=", "initrd="]
                .iter()
                .any(|prefix| option.starts_with(prefix))
        })
        .collect::<Vec<_>>()
        .join(" ")
}
impl Inventory {
    pub fn collect() -> Self {
        let mut result = Self::default();
        let data = &mut result.fields;
        let release = crate::distro::OsRelease::load(&crate::env::RealEnv);
        data.insert("OS".into(), release.pretty_name);
        data.insert("IMAGE_ID".into(), release.image_id);
        for (key, path) in [
            ("Kernel", "/proc/sys/kernel/osrelease"),
            ("Lockdown", "/sys/kernel/security/lockdown"),
            ("LSM", "/sys/kernel/security/lsm"),
            ("SELinux enforce", "/sys/fs/selinux/enforce"),
            ("Taint", "/proc/sys/kernel/tainted"),
        ] {
            data.insert(
                key.into(),
                fs::read_to_string(path)
                    .map(|s| s.trim().into())
                    .unwrap_or_else(|_| UNKNOWN.into()),
            );
        }
        data.insert("cmdline SHA256".into(), digest("/proc/cmdline"));
        data.insert(
            OPTIONS.into(),
            fs::read_to_string("/proc/cmdline")
                .map(|s| boot_options(&s))
                .unwrap_or_else(|_| UNKNOWN.into()),
        );
        data.insert(
            "Secure Boot".into(),
            run("mokutil", &["--sb-state"]).unwrap_or_else(|| UNKNOWN.into()),
        );
        for store in secure_boot::STORES {
            data.insert(store.field(), digest(&store.path()));
        }
        let mok = run("mokutil", &["--list-enrolled"]).unwrap_or_default();
        let subjects = mok
            .lines()
            .map(str::trim)
            .filter(|s| s.starts_with("Subject:") || s.contains("Fingerprint:"))
            .collect::<Vec<_>>()
            .join("\n");
        data.insert(
            "MOK".into(),
            if subjects.is_empty() {
                UNKNOWN.into()
            } else {
                subjects
            },
        );
        let firewall = crate::opensnitch_config::detect_opensnitch_unit(&crate::env::RealEnv);
        for (name, unit) in [
            ("auditd", "auditd"),
            ("aegis-tetragon", "aegis-tetragon"),
            (FIREWALL, firewall.as_str()),
            ("firewalld", "firewalld"),
        ] {
            data.insert(
                name.into(),
                run(
                    "systemctl",
                    &["show", "--property=ActiveState", "--value", unit],
                )
                .unwrap_or_else(|| UNKNOWN.into()),
            );
        }
        let deployment = run("rpm-ostree", &["status", "--json"])
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| {
                v["deployments"]
                    .as_array()?
                    .iter()
                    .find(|d| d["booted"] == true)
                    .cloned()
            });
        if let Some(d) = deployment {
            for key in [
                "origin",
                "checksum",
                "container-image-reference",
                "container-image-digest",
                "gpg-enabled",
                "requested-packages",
                "requested-local-packages",
                "requested-base-removals",
            ] {
                if let Some(value) = d.get(key) {
                    data.insert(key.into(), value.to_string());
                }
            }
        } else {
            let image = run("bootc", &["status", "--json"])
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v.pointer("/status/booted/image").map(ToString::to_string));
            data.insert("bootc".into(), image.unwrap_or_else(|| UNKNOWN.into()));
        }
        if let Ok(list) = fs::read_to_string("/proc/modules") {
            for name in list
                .lines()
                .filter_map(|line| line.split_whitespace().next())
            {
                let value = crate::kernel_modules::info(&crate::env::RealEnv, name)
                    .map(|module| match module.signer.as_str() {
                        "" => UNSIGNED.into(),
                        signer => format!("{signer} [{}]", module.sig_key),
                    })
                    .unwrap_or_else(|| UNKNOWN.into());
                result.modules.insert(name.into(), value);
            }
        } else {
            data.insert("/proc/modules".into(), UNKNOWN.into());
        }
        result
    }
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.sync_all()
    }
    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }
    pub fn changes(&self, old: &Self) -> Vec<String> {
        let mut changes = vec![];
        for (modules, before, after) in [
            (false, &old.fields, &self.fields),
            (true, &old.modules, &self.modules),
        ] {
            for key in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
                let missing = !modules && only_in_one_version(key, old);
                if before.get(key) != after.get(key) && !missing {
                    let name = shown(Some(key));
                    let before = shown(before.get(key).map(String::as_str));
                    let after = shown(after.get(key).map(String::as_str));
                    changes.push(if modules {
                        trf!("Module {name} · {before} → {after}", name, before, after)
                    } else {
                        format!("{name} · {before} → {after}")
                    });
                }
            }
        }
        changes
    }
}
