use crate::distro::{
    OsRelease, classify_distro, detect_inbound_firewall, detect_mac_system,
};
use crate::env::{RealEnv, SystemEnv};
use crate::model::{DistroKind, PlatformInfo};
use std::path::Path;

pub fn detect_platform() -> PlatformInfo {
    detect_platform_with_env(&RealEnv)
}

pub fn detect_platform_with_env(env: &dyn SystemEnv) -> PlatformInfo {
    let hostname = env
        .read_file_trimmed(Path::new("/etc/hostname"))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env.run_cmd("hostname", &[])
                .ok()
                .map(|o| o.stdout.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "linux".into());

    let os = OsRelease::load(env);
    let os_pretty = if os.pretty_name.is_empty() {
        "Linux".into()
    } else {
        os.pretty_name.clone()
    };

    let kernel = env
        .read_file_trimmed(Path::new("/proc/sys/kernel/osrelease"))
        .unwrap_or_else(|| "unknown".into());

    let is_ostree = env.path_exists(Path::new("/run/ostree-booted"));
    let has_bootc_bin = env.path_exists(Path::new("/run/bootc")) || env.command_exists("bootc");
    let has_rpm_ostree = env.command_exists("rpm-ostree");

    let distro_kind = classify_distro(&os, is_ostree, has_bootc_bin, has_rpm_ostree);
    let is_bootc = env.path_exists(Path::new("/run/bootc"))
        || distro_kind == DistroKind::Bluefin
        || (has_bootc_bin && !is_ostree && !has_rpm_ostree);

    let has_systemd = env.path_exists(Path::new("/run/systemd/system"));
    let has_flatpak = env.command_exists("flatpak");
    let has_firmware_attributes = env
        .list_dir(Path::new("/sys/class/firmware-attributes"))
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    let gpu_vendor = detect_gpu_vendor_with_env(env);
    let inbound_firewall = detect_inbound_firewall(distro_kind, env);
    let mac_system = detect_mac_system(distro_kind, env);

    PlatformInfo {
        hostname,
        os_pretty,
        kernel,
        is_ostree,
        has_systemd,
        has_flatpak,
        has_firmware_attributes,
        gpu_vendor,
        distro_kind,
        is_bootc,
        inbound_firewall,
        mac_system,
    }
}

fn detect_gpu_vendor_with_env(env: &dyn SystemEnv) -> String {
    if env.path_exists(Path::new("/sys/module/nvidia")) {
        return "nvidia".into();
    }
    if env.path_exists(Path::new("/sys/module/amdgpu")) {
        return "amd".into();
    }
    if env.path_exists(Path::new("/sys/module/i915")) || env.path_exists(Path::new("/sys/module/xe")) {
        return "intel".into();
    }
    if !env.is_container_mode() && env.command_exists("lspci") {
        if let Ok(out) = env.run_cmd("lspci", &[]) {
            let lower = out.stdout.to_lowercase();
            if lower.contains("nvidia") {
                return "nvidia".into();
            }
            if lower.contains("amd") || lower.contains("radeon") {
                return "amd".into();
            }
            if lower.contains("intel") {
                return "intel".into();
            }
        }
    }
    "unknown".into()
}
