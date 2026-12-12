use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::model::{ActionOutcome, ActionSpec, CheckResult, PlatformInfo, ShieldReport};
use crate::shields::Shield;
use std::path::Path;

pub struct HardwareFirmwareShield;

impl Shield for HardwareFirmwareShield {
    fn id(&self) -> &'static str {
        "hardware-firmware"
    }

    fn name(&self) -> &'static str {
        "Hardware & Firmware"
    }

    fn tagline(&self) -> &'static str {
        "UEFI Secure Boot, signed kernel drivers, kernel lockdown, and firmware attributes"
    }

    fn inspect_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> ShieldReport {
        let mut checks = Vec::new();

        // 1. UEFI Secure Boot + User Mode
        let sb_out = env
            .run_cmd("mokutil", &["--sb-state"])
            .ok()
            .map(|o| o.stdout)
            .unwrap_or_default();
        let sb_enabled = sb_out.to_lowercase().contains("secureboot enabled");
        let setup_mode = sb_out.to_lowercase().contains("setup mode");

        if sb_enabled && !setup_mode {
            checks.push(CheckResult::ok(
                "secure-boot",
                "UEFI Secure Boot",
                "Secure Boot is ENABLED in User Mode",
                35,
            ));
        } else if sb_enabled {
            checks.push(CheckResult::warn(
                "secure-boot",
                "UEFI Secure Boot",
                "Secure Boot reports enabled, but platform appears in Setup Mode",
                "Verify PK/KEK/db enrollment with `sbctl status`",
                35,
            ));
        } else {
            checks.push(CheckResult::critical(
                "secure-boot",
                "UEFI Secure Boot",
                "Secure Boot is DISABLED",
                "Enroll keys with `sbctl` / MOK and enable Secure Boot in UEFI setup",
                35,
            ));
        }

        // 2. Kernel Lockdown
        let lockdown = env
            .read_file_trimmed(Path::new("/sys/kernel/security/lockdown"))
            .unwrap_or_default();
        if lockdown.contains("[integrity]") || lockdown.contains("[confidentiality]") {
            checks.push(CheckResult::ok(
                "kernel-lockdown",
                "Linux Kernel Lockdown",
                format!("Active: {lockdown}"),
                25,
            ));
        } else {
            checks.push(CheckResult::warn(
                "kernel-lockdown",
                "Linux Kernel Lockdown",
                format!("Lockdown not active ({lockdown})"),
                "Enable Secure Boot or pass `lockdown=integrity` kernel parameter",
                25,
            ));
        }

        // 3. NVIDIA signed kernel module (only if NVIDIA GPU present)
        if platform.gpu_vendor == "nvidia" {
            let signer = env
                .run_cmd("modinfo", &["-F", "signer", "nvidia"])
                .ok()
                .filter(|o| o.success)
                .map(|o| o.stdout.trim().to_string())
                .unwrap_or_default();
            let version = env
                .run_cmd("modinfo", &["-F", "version", "nvidia"])
                .ok()
                .filter(|o| o.success)
                .map(|o| o.stdout.trim().to_string())
                .unwrap_or_else(|| "?".into());

            if !signer.is_empty() {
                checks.push(CheckResult::ok(
                    "nvidia-signing",
                    "Signed NVIDIA Kernel Module",
                    format!("nvidia.ko v{version} signed by `{signer}`"),
                    20,
                ));
            } else {
                checks.push(CheckResult::warn(
                    "nvidia-signing",
                    "Signed NVIDIA Kernel Module",
                    "NVIDIA module is not signed (or modinfo unavailable)",
                    "Sign akmod-nvidia with your enrolled MOK key",
                    20,
                ));
            }

            // 3b. Verify Flatpak GL.nvidia runtime matches host NVIDIA driver version
            if platform.has_flatpak {
                let host_ver = env
                    .read_file_trimmed(Path::new("/sys/module/nvidia/version"))
                    .unwrap_or_else(|| version.clone());
                let expected_rt = format!(
                    "org.freedesktop.Platform.GL.nvidia-{}",
                    host_ver.replace('.', "-")
                );
                let flatpak_rts = env
                    .run_cmd("flatpak", &["list", "--runtime", "--columns=application"])
                    .ok()
                    .map(|o| o.stdout)
                    .unwrap_or_default();

                if flatpak_rts.lines().any(|l| l.trim() == expected_rt) {
                    checks.push(CheckResult::ok(
                        "nvidia-flatpak-gl",
                        "NVIDIA Flatpak GL Runtime Match",
                        format!("Installed `{expected_rt}` matches host driver {host_ver}"),
                        15,
                    ));
                } else {
                    checks.push(CheckResult::warn(
                        "nvidia-flatpak-gl",
                        "NVIDIA Flatpak GL Runtime Match",
                        format!("Host driver is {host_ver}, but `{expected_rt}` is missing — Flatpak apps may fall back to software rendering"),
                        "Run `flatpak update` and restart open Flatpak browsers/games",
                        15,
                    ));
                }
            }
        } else {
            checks.push(CheckResult::na(
                "nvidia-signing",
                "Signed NVIDIA Kernel Module",
                format!(
                    "GPU vendor is `{}`, no out-of-tree NVIDIA signing required",
                    platform.gpu_vendor
                ),
            ));
        }

        // 4. OS-to-BIOS firmware-attributes interface (supported on HP/Dell/Lenovo enterprise boards)
        let board_name = env
            .read_file_trimmed(Path::new("/sys/class/dmi/id/board_name"))
            .unwrap_or_else(|| "Unknown board".into());
        let bios_ver = env
            .read_file_trimmed(Path::new("/sys/class/dmi/id/bios_version"))
            .unwrap_or_else(|| "?".into());
        if platform.has_firmware_attributes {
            checks.push(CheckResult::ok(
                "firmware-attributes",
                "OS-to-BIOS Management (/sys/class/firmware-attributes)",
                format!("{board_name} (BIOS {bios_ver}) supports live BIOS setting management"),
                15,
            ));
        } else {
            checks.push(CheckResult::na(
                "firmware-attributes",
                "OS-to-BIOS Management (/sys/class/firmware-attributes)",
                format!("{board_name} (BIOS {bios_ver}) does not expose firmware-attributes (read-only HSI mode)"),
            ));
        }

        ShieldReport::from_checks(
            self.id(),
            self.name(),
            self.tagline(),
            checks,
            self.actions_with_env(cfg, platform, env),
        )
    }

    fn actions_with_env(
        &self,
        _cfg: &AegisConfig,
        _platform: &PlatformInfo,
        _env: &dyn SystemEnv,
    ) -> Vec<ActionSpec> {
        vec![ActionSpec {
            id: "reboot-firmware".into(),
            shield_id: self.id().into(),
            label: "Reboot to UEFI/BIOS".into(),
            description: "Restart the machine directly into UEFI firmware setup".into(),
            requires_root: true,
        }]
    }

    fn execute_action_with_env(
        &self,
        action_id: &str,
        _cfg: &AegisConfig,
        prefer_pkexec: bool,
        env: &dyn SystemEnv,
    ) -> Option<ActionOutcome> {
        match action_id {
            "reboot-firmware" => {
                let res =
                    env.run_privileged("systemctl", &["reboot", "--firmware-setup"], prefer_pkexec);
                Some(match res {
                    Ok(out) if out.success => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: "Rebooting to UEFI firmware setup...".into(),
                    },
                    Ok(out) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Reboot failed: {}", out.stderr.trim()),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to reboot to UEFI: {e}"),
                    },
                })
            }
            _ => None,
        }
    }
}
