use crate::env::{RealEnv, SystemEnv};
use crate::model::{BiosReport, FirmwareAttribute, HsiItem, Severity};
use crate::repair;
use crate::sys::{read_file_trimmed, run_cmd};
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Inspects DMI board info, Secure Boot state, `/sys/class/firmware-attributes/` (HP/Dell/Lenovo/ASUS),
/// and `fwupdmgr security` Host Security ID (HSI) attributes.
pub fn inspect_bios() -> BiosReport {
    let board_vendor =
        read_file_trimmed("/sys/class/dmi/id/board_vendor").unwrap_or_else(|| "Unknown".into());
    let board_name =
        read_file_trimmed("/sys/class/dmi/id/board_name").unwrap_or_else(|| "Unknown".into());
    let bios_vendor =
        read_file_trimmed("/sys/class/dmi/id/bios_vendor").unwrap_or_else(|| "Unknown".into());
    let bios_version =
        read_file_trimmed("/sys/class/dmi/id/bios_version").unwrap_or_else(|| "Unknown".into());
    let bios_date =
        read_file_trimmed("/sys/class/dmi/id/bios_date").unwrap_or_else(|| "Unknown".into());

    let sb_out = RealEnv
        .secure_boot_state()
        .unwrap_or_default()
        .to_lowercase();
    let secure_boot_enabled = sb_out.contains("secureboot enabled");
    let setup_mode = sb_out.contains("setup mode");

    let firmware_attributes = read_firmware_attributes();
    let firmware_attributes_supported = !firmware_attributes.is_empty();

    let (hsi_summary, hsi_items) = read_fwupd_hsi();

    BiosReport {
        board_vendor,
        board_name,
        bios_vendor,
        bios_version,
        bios_date,
        secure_boot_enabled,
        setup_mode,
        firmware_attributes_supported,
        firmware_attributes,
        hsi_summary,
        hsi_items,
    }
}

fn read_firmware_attributes() -> Vec<FirmwareAttribute> {
    let base = Path::new("/sys/class/firmware-attributes");
    let Ok(drivers) = fs::read_dir(base) else {
        return Vec::new();
    };

    let mut attrs = Vec::new();
    for drv_entry in drivers.flatten() {
        let driver = drv_entry.file_name().to_string_lossy().to_string();
        let attr_dir = drv_entry.path().join("attributes");
        let Ok(entries) = fs::read_dir(attr_dir) else {
            continue;
        };
        for item in entries.flatten() {
            let p = item.path();
            if !p.is_dir() {
                continue;
            }
            let name = item.file_name().to_string_lossy().to_string();
            let current_value =
                read_file_trimmed(p.join("current_value")).unwrap_or_else(|| "-".into());
            let possible_values = read_file_trimmed(p.join("possible_values"));
            attrs.push(FirmwareAttribute {
                driver: driver.clone(),
                name,
                current_value,
                possible_values,
            });
            if attrs.len() >= 100 {
                break;
            }
        }
    }
    attrs.sort_by(|a, b| a.name.cmp(&b.name));
    attrs
}

fn read_fwupd_hsi() -> (Option<String>, Vec<HsiItem>) {
    let Ok(out) = run_cmd("fwupdmgr", &["security", "--json"]) else {
        return (None, Vec::new());
    };
    if out.stdout.trim().is_empty() {
        return (None, Vec::new());
    }
    let Ok(val) = serde_json::from_str::<Value>(&out.stdout) else {
        return (None, Vec::new());
    };

    parse_hsi(&val)
}

fn parse_hsi(val: &Value) -> (Option<String>, Vec<HsiItem>) {
    let mut items = Vec::new();
    let mut max_hsi = 0u64;

    if let Some(arr) = val.get("HostSecurityAttributes").and_then(|v| v.as_array()) {
        for attr in arr {
            let title = attr
                .get("Name")
                .or_else(|| attr.get("AppstreamId"))
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown attribute")
                .to_string();
            let result = attr
                .get("HsiResult")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let hsi_level = attr.get("HsiLevel").and_then(|v| v.as_u64()).unwrap_or(0);
            let has = |flag: &str| {
                let mut flags = attr["Flags"].as_array().into_iter().flatten();
                flags.any(|other| other == flag)
            };
            // The good result of some of them is a “not”, such as a kernel that is not tainted.
            let is_success = has("success")
                || match attr["HsiResultSuccess"].as_str() {
                    Some(good) => good == result,
                    None => matches!(
                        result.as_str(),
                        "enabled" | "locked" | "valid" | "encrypted" | "found" | "supported"
                    ),
                };
            if is_success && hsi_level > max_hsi {
                max_hsi = hsi_level;
            }

            let status = if is_success {
                Severity::Ok
            } else if hsi_level <= 1 {
                Severity::Warn
            } else {
                Severity::NotApplicable
            };

            let fix = match attr["AppstreamId"].as_str() {
                _ if is_success => None,
                Some(id) if has("can-fix") => repair::firmware_action(id),
                _ if has("action-config-fw") => Some(repair::OPEN_FIRMWARE.into()),
                _ => None,
            };

            items.push(HsiItem {
                title,
                status,
                detail: format!("HSI:{hsi_level} · {result}"),
                fix,
            });
        }
    }

    let summary = if items.is_empty() {
        None
    } else {
        Some(format!(
            "fwupd HSI checks loaded ({} attributes, up to HSI:{max_hsi})",
            items.len()
        ))
    };
    (summary, items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_fwupd_can_fix_or_the_board_can_change_has_its_action() {
        let (_, items) = parse_hsi(&json!({ "HostSecurityAttributes": [
            { "AppstreamId": "org.fwupd.hsi.Iommu", "Name": "IOMMU", "HsiLevel": 2,
              "HsiResult": "not-found", "HsiResultSuccess": "enabled",
              "Flags": ["action-config-fw", "can-fix"] },
            { "AppstreamId": "org.fwupd.hsi.Uefi.SecureBoot", "Name": "Secure Boot", "HsiLevel": 1,
              "HsiResult": "not-enabled", "HsiResultSuccess": "enabled",
              "Flags": ["action-config-fw"] },
            { "AppstreamId": "org.fwupd.hsi.Tpm", "Name": "TPM", "HsiLevel": 1,
              "HsiResult": "not-found", "Flags": ["action-contact-oem"] },
            { "AppstreamId": "org.fwupd.hsi.Kernel.Tainted", "Name": "Kernel", "HsiLevel": 0,
              "HsiResult": "not-tainted", "HsiResultSuccess": "not-tainted", "Flags": ["success"] },
            { "AppstreamId": "x; id", "Name": "Other", "HsiResult": "not-valid", "Flags": ["can-fix"] },
        ] }));
        let fixes: Vec<_> = items.iter().map(|item| item.fix.as_deref()).collect();
        assert_eq!(
            fixes,
            [
                Some("repair-firmware-org.fwupd.hsi.Iommu"),
                Some("reboot-firmware"),
                None,
                None,
                None
            ]
        );
        assert_eq!(items[3].status, Severity::Ok);
        assert_eq!(items[2].status, Severity::Warn);
    }
}
