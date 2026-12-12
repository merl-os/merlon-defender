use crate::model::{BiosReport, SystemSnapshot};
use std::fmt::Write;

pub fn to_markdown(snapshot: &SystemSnapshot, bios: Option<&BiosReport>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {} — Security Audit Report", snapshot.distro_name);
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Generated:** {}", snapshot.timestamp.to_rfc3339());
    let _ = writeln!(
        out,
        "- **Host:** `{}` ({})",
        snapshot.platform.hostname, snapshot.platform.os_pretty
    );
    let _ = writeln!(
        out,
        "- **Kernel:** `{}` (ostree: {}, GPU: {})",
        snapshot.platform.kernel, snapshot.platform.is_ostree, snapshot.platform.gpu_vendor
    );
    let _ = writeln!(
        out,
        "- **Overall Score:** **{}** (`{}`)",
        crate::model::score_label(snapshot.overall_score),
        snapshot.overall_status.label()
    );
    let _ = writeln!(out);

    let c = &snapshot.coverage;
    let _ = writeln!(
        out,
        "Coverage: {}/{} checks ({} unknown, {} errors, {} N/A)\n",
        c.evaluated,
        c.applicable(),
        c.unknown,
        c.errors,
        c.not_applicable
    );
    for shield in &snapshot.shields {
        let _ = writeln!(
            out,
            "## {} — {} (`{}`)",
            shield.name,
            crate::model::score_label(shield.score),
            shield.status.label()
        );
        let _ = writeln!(out, "_{}_", shield.tagline);
        let _ = writeln!(out);
        for c in &shield.checks {
            let icon = match c.status {
                crate::model::Severity::Ok => "[OK]",
                crate::model::Severity::Warn => "[WARN]",
                crate::model::Severity::Critical => "[CRIT]",
                crate::model::Severity::Unknown => "[UNKNOWN]",
                crate::model::Severity::Error => "[ERROR]",
                crate::model::Severity::NotApplicable => "[N/A]",
            };
            let _ = writeln!(out, "- **{} {}:** {}", icon, c.title, c.detail);
            if let Some(ref rem) = c.remediation {
                let _ = writeln!(out, "  - *Remediation:* {}", rem);
            }
        }
        let _ = writeln!(out);
    }

    if let Some(b) = bios {
        let _ = writeln!(out, "## Hardware & UEFI / BIOS Summary");
        let _ = writeln!(out, "- **Board:** {} {}", b.board_vendor, b.board_name);
        let _ = writeln!(
            out,
            "- **BIOS:** {} {} ({})",
            b.bios_vendor, b.bios_version, b.bios_date
        );
        let _ = writeln!(
            out,
            "- **Secure Boot:** {} (Setup Mode: {})",
            b.secure_boot_enabled, b.setup_mode
        );
        let _ = writeln!(
            out,
            "- **OS-to-BIOS firmware-attributes:** {}",
            if b.firmware_attributes_supported {
                format!("Supported ({} attributes)", b.firmware_attributes.len())
            } else {
                "Not exposed by motherboard firmware".into()
            }
        );
        if let Some(ref hsi) = b.hsi_summary {
            let _ = writeln!(out, "- **fwupd HSI:** {}", hsi);
        }
        let _ = writeln!(out);
    }

    out
}
