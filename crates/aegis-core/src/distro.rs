use crate::env::SystemEnv;
use crate::model::{DistroKind, InboundFirewall, MacSystem, PlatformInfo};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct OsRelease {
    pub id: String,
    pub id_like: String,
    pub variant_id: String,
    pub image_id: String,
    pub name: String,
    pub pretty_name: String,
}

impl OsRelease {
    pub fn load(env: &dyn SystemEnv) -> Self {
        let content = env
            .read_file(Path::new("/etc/os-release"))
            .unwrap_or_default();
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Self {
        let mut out = Self::default();
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "ID" => out.id = val.to_lowercase(),
                "ID_LIKE" => out.id_like = val.to_lowercase(),
                "VARIANT_ID" => out.variant_id = val.to_lowercase(),
                "IMAGE_ID" => out.image_id = val.to_lowercase(),
                "NAME" => out.name = val,
                "PRETTY_NAME" => out.pretty_name = val,
                _ => {}
            }
        }
        out
    }
}

pub fn classify_distro(
    os: &OsRelease,
    is_ostree: bool,
    has_bootc: bool,
    has_rpm_ostree: bool,
) -> DistroKind {
    let pretty_lower = os.pretty_name.to_lowercase();
    let name_lower = os.name.to_lowercase();

    let identity = format!(
        "{} {} {} {} {}",
        os.id, os.variant_id, os.image_id, pretty_lower, name_lower
    )
    .to_lowercase();
    if identity.contains("bluefin")
        && !identity.contains("dakota")
        && (identity.contains("classic") || (has_rpm_ostree && (is_ostree || os.id == "fedora")))
    {
        return DistroKind::BluefinClassic;
    }
    // New Bluefin (Dakota: bootc + composefs / GNOME OS base) or Bluefin images
    if os.id == "bluefin"
        || os.variant_id == "dakota"
        || os.image_id.contains("bluefin")
        || pretty_lower.contains("bluefin")
        || name_lower.contains("bluefin")
        || (has_bootc
            && !has_rpm_ostree
            && os.id != "fedora"
            && os.id != "ubuntu"
            && os.id != "cachyos")
    {
        return DistroKind::Bluefin;
    }

    if os.id == "fedora" {
        if is_ostree || os.variant_id == "kinoite" || pretty_lower.contains("kinoite") {
            return DistroKind::FedoraKinoite;
        }
        return DistroKind::FedoraWorkstation;
    }

    if os.id == "ubuntu" || os.id_like.split_whitespace().any(|t| t == "ubuntu") {
        return DistroKind::Ubuntu;
    }

    if os.id == "cachyos" || pretty_lower.contains("cachyos") || name_lower.contains("cachyos") {
        return DistroKind::CachyOs;
    }

    DistroKind::Unknown
}

pub fn detect_inbound_firewall(distro: DistroKind, env: &dyn SystemEnv) -> InboundFirewall {
    match distro {
        DistroKind::BluefinClassic | DistroKind::FedoraKinoite | DistroKind::FedoraWorkstation => {
            InboundFirewall::Firewalld
        }
        DistroKind::Ubuntu | DistroKind::CachyOs => {
            if env.command_exists("firewall-cmd") && !env.command_exists("ufw") {
                InboundFirewall::Firewalld
            } else {
                InboundFirewall::Ufw
            }
        }
        DistroKind::Bluefin => {
            if env.command_exists("firewall-cmd") {
                InboundFirewall::Firewalld
            } else if env.command_exists("ufw") {
                InboundFirewall::Ufw
            } else {
                InboundFirewall::Nftables
            }
        }
        DistroKind::Unknown => {
            if env.command_exists("firewall-cmd") {
                InboundFirewall::Firewalld
            } else if env.command_exists("ufw") {
                InboundFirewall::Ufw
            } else if env.command_exists("nft") {
                InboundFirewall::Nftables
            } else {
                InboundFirewall::None
            }
        }
    }
}

pub fn detect_mac_system(distro: DistroKind, env: &dyn SystemEnv) -> MacSystem {
    let lsm = env
        .read_file_trimmed(Path::new("/sys/kernel/security/lsm"))
        .unwrap_or_default()
        .to_lowercase();
    let apparmor_enabled = env
        .read_file_trimmed(Path::new("/sys/module/apparmor/parameters/enabled"))
        .map(|v| v.eq_ignore_ascii_case("y") || v == "1")
        .unwrap_or(false);
    let selinux_fs = env.path_exists(Path::new("/sys/fs/selinux/enforce"));

    match distro {
        DistroKind::BluefinClassic | DistroKind::FedoraKinoite | DistroKind::FedoraWorkstation => {
            MacSystem::Selinux
        }
        DistroKind::Ubuntu => MacSystem::AppArmor,
        DistroKind::CachyOs => {
            if apparmor_enabled || lsm.contains("apparmor") {
                MacSystem::AppArmor
            } else if selinux_fs || lsm.contains("selinux") {
                MacSystem::Selinux
            } else {
                MacSystem::None
            }
        }
        DistroKind::Bluefin | DistroKind::Unknown => {
            if selinux_fs || lsm.contains("selinux") {
                MacSystem::Selinux
            } else if apparmor_enabled || lsm.contains("apparmor") {
                MacSystem::AppArmor
            } else {
                MacSystem::None
            }
        }
    }
}

/// Distro-specific operational profile used by shields and the provisioner.
#[derive(Debug, Clone)]
pub struct DistroProfile {
    pub kind: DistroKind,
    pub inbound_firewall: InboundFirewall,
    pub mac_system: MacSystem,
    pub is_ostree: bool,
    pub is_bootc: bool,
}

impl DistroProfile {
    pub fn for_platform(platform: &PlatformInfo) -> Self {
        Self {
            kind: platform.distro_kind,
            inbound_firewall: platform.inbound_firewall,
            mac_system: platform.mac_system,
            is_ostree: platform.is_ostree,
            is_bootc: platform.is_bootc,
        }
    }

    pub fn chrony_conf_path(&self) -> &'static str {
        match self.kind {
            DistroKind::Ubuntu => "/etc/chrony/chrony.conf",
            _ => "/etc/chrony.conf",
        }
    }

    pub fn chrony_service_name(&self) -> &'static str {
        match self.kind {
            DistroKind::Ubuntu => "chrony.service",
            _ => "chronyd.service",
        }
    }

    pub fn uses_selinux_volume_label(&self) -> bool {
        self.mac_system == MacSystem::Selinux
    }

    /// Returns candidate systemd timer names for OS unattended updates (any one active satisfies the check).
    /// Empty means unattended full-OS upgrades are intentionally omitted (e.g. rolling Arch/CachyOS).
    pub fn expected_os_update_timers(&self) -> &'static [&'static str] {
        match self.kind {
            DistroKind::FedoraKinoite => &["rpm-ostreed-automatic.timer"],
            DistroKind::FedoraWorkstation => &["dnf5-automatic.timer", "dnf-automatic.timer"],
            DistroKind::Ubuntu => &["apt-daily-upgrade.timer"],
            DistroKind::BluefinClassic | DistroKind::Bluefin => {
                &["bootc-fetch-apply-updates.timer", "uupd.timer"]
            }
            DistroKind::CachyOs | DistroKind::Unknown => &[],
        }
    }

    pub fn default_user_home(&self, user: &str) -> String {
        if user == "root" {
            return "/root".into();
        }
        match self.kind {
            DistroKind::BluefinClassic | DistroKind::FedoraKinoite | DistroKind::Bluefin => {
                format!("/var/home/{user}")
            }
            _ => format!("/home/{user}"),
        }
    }
}
