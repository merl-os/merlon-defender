use crate::config::AegisConfig;
use crate::coredumps;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::{ActionOutcome, ActionSpec, CheckResult, MacSystem, PlatformInfo, ShieldReport};
use crate::shields::Shield;
use crate::{l10n::tr, trf};
use std::collections::HashMap;
use std::path::Path;

pub struct SystemUpdatesShield;

fn parse_sysctl_conf(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn check_staged_kargs(
    expected_kargs: &[String],
    platform: &PlatformInfo,
    env: &dyn SystemEnv,
) -> bool {
    let mut staged_sources = Vec::new();

    if platform.is_ostree
        && let Ok(o) = crate::memo::rpm_ostree(env, &["kargs"])
        && o.success
    {
        staged_sources.push(o.stdout);
    }

    for path in [
        "/etc/default/grub.d/99-aegis-hardening.cfg",
        "/etc/default/grub",
        "/etc/sdboot-manage.conf",
        "/etc/default/limine",
        "/etc/kernel/cmdline.d/10-aegis-hardening.conf",
        "/etc/aegis/bootc/10-aegis-kargs.toml",
    ] {
        if let Some(txt) = env.read_file_trimmed(Path::new(path)) {
            staged_sources.push(txt);
        }
    }

    let combined = staged_sources.join("\n");
    !combined.is_empty() && expected_kargs.iter().all(|k| combined.contains(k.as_str()))
}

impl Shield for SystemUpdatesShield {
    fn id(&self) -> &'static str {
        "system-updates"
    }

    fn name(&self) -> &'static str {
        "System & Updates"
    }

    fn tagline(&self) -> &'static str {
        "SELinux/AppArmor MAC enforcement, kernel sysctl/boot hardening, and unattended security updates"
    }

    fn inspect_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> ShieldReport {
        let mut checks = Vec::new();
        let profile = DistroProfile::for_platform(platform);

        // 1. Mandatory Access Control (SELinux / AppArmor / None)
        match platform.mac_system {
            MacSystem::Selinux if !env.command_exists("getenforce") => {
                checks.push(CheckResult {
                    status: crate::model::Severity::Unknown,
                    ..CheckResult::na(
                        "selinux",
                        "SELinux Mandatory Access Control",
                        "getenforce is unavailable",
                    )
                });
            }
            MacSystem::Selinux => match env.run_cmd("getenforce", &[]) {
                Ok(out) if out.success => {
                    let mode = out.stdout.trim();
                    if mode.is_empty() {
                        checks.push(CheckResult {
                            status: crate::model::Severity::Unknown,
                            ..CheckResult::na(
                                "selinux",
                                "SELinux Mandatory Access Control",
                                "getenforce returned no mode",
                            )
                        });
                    } else if mode.eq_ignore_ascii_case("Enforcing") {
                        checks.push(CheckResult::ok(
                            "selinux",
                            "SELinux Mandatory Access Control",
                            "SELinux is in Enforcing mode",
                            30,
                        ));
                    } else {
                        checks.push(CheckResult::critical(
                            "selinux",
                            "SELinux Mandatory Access Control",
                            format!("SELinux is in `{mode}` mode (expected Enforcing)"),
                            "Enable Enforcing mode in `/etc/selinux/config` and run `sudo setenforce 1`",
                            30,
                        ));
                    }
                }
                _ => checks.push(CheckResult {
                    status: crate::model::Severity::Error,
                    ..CheckResult::na(
                        "selinux",
                        "SELinux Mandatory Access Control",
                        "Could not read the SELinux mode with getenforce",
                    )
                }),
            },
            MacSystem::AppArmor => {
                let param_enabled = env
                    .read_file_trimmed(Path::new("/sys/module/apparmor/parameters/enabled"))
                    .map(|v| v.eq_ignore_ascii_case("y") || v == "1")
                    .unwrap_or(false);
                let lsm_enabled = env
                    .read_file_trimmed(Path::new("/sys/kernel/security/lsm"))
                    .map(|v| v.to_lowercase().contains("apparmor"))
                    .unwrap_or(false);
                let aa_cli = env
                    .run_cmd("aa-status", &["--enabled"])
                    .map(|o| o.success)
                    .unwrap_or(false);

                if param_enabled || lsm_enabled || aa_cli {
                    checks.push(CheckResult::ok(
                        "selinux",
                        "AppArmor Mandatory Access Control",
                        "AppArmor LSM is active and enforcing profiles",
                        30,
                    ));
                } else {
                    checks.push(CheckResult::critical(
                        "selinux",
                        "AppArmor Mandatory Access Control",
                        "AppArmor is inactive or disabled",
                        "Enable AppArmor in kernel/systemd (`sudo systemctl enable --now apparmor`)",
                        30,
                    ));
                }
            }
            MacSystem::None => checks.push(CheckResult::na(
                "selinux",
                "Mandatory Access Control (MAC)",
                "No SELinux/AppArmor LSM active on this distro profile",
            )),
        }

        // 2. Kernel sysctl hardening
        let conf_map = if env.is_container_mode() {
            env.read_file_trimmed(Path::new("/etc/sysctl.d/99-hardening.conf"))
                .map(|c| parse_sysctl_conf(&c))
                .unwrap_or_default()
        } else {
            HashMap::new()
        };

        let read_key = |k: &str| -> String {
            if env.is_container_mode()
                && let Some(v) = conf_map.get(k)
            {
                return v.clone();
            }
            env.read_sysctl(k).unwrap_or_default()
        };

        let ptrace = read_key("kernel.yama.ptrace_scope");
        let kptr = read_key("kernel.kptr_restrict");
        let dmesg = read_key("kernel.dmesg_restrict");
        let redirects = read_key("net.ipv4.conf.all.accept_redirects");

        let ptrace_ok = ptrace.parse::<i32>().unwrap_or(0) >= 1;
        let kptr_ok = kptr.parse::<i32>().unwrap_or(0) >= 2;
        let dmesg_ok = dmesg.parse::<i32>().unwrap_or(0) >= 1;
        let redirects_ok = redirects == "0";

        if ptrace_ok && kptr_ok && dmesg_ok && redirects_ok {
            checks.push(CheckResult::ok(
                "sysctl-hardening",
                "Kernel Sysctl Hardening",
                format!("ptrace_scope={ptrace}, kptr_restrict={kptr}, dmesg_restrict={dmesg}, accept_redirects={redirects}"),
                25,
            ));
        } else {
            checks.push(CheckResult::warn(
                "sysctl-hardening",
                "Kernel Sysctl Hardening",
                format!("ptrace_scope={ptrace}, kptr_restrict={kptr}, dmesg_restrict={dmesg}, accept_redirects={redirects}"),
                "Apply `/etc/sysctl.d/99-hardening.conf` and run `sudo sysctl --system`",
                25,
            ));
        }

        // Not in the vaults: it is a setting of the system, and protects any program.
        checks.push(coredumps::check(env));

        // 3. Boot kargs (init_on_alloc=1, slab_nomerge)
        let cmdline = env
            .read_file_trimmed(Path::new("/proc/cmdline"))
            .unwrap_or_default();
        let missing_active: Vec<&String> = cfg
            .expected_kargs
            .iter()
            .filter(|k| !cmdline.contains(k.as_str()))
            .collect();

        if missing_active.is_empty() {
            checks.push(CheckResult::ok(
                "kernel-kargs",
                "Kernel Boot Hardening (kargs)",
                format!("Active in /proc/cmdline: {}", cfg.expected_kargs.join(", ")),
                20,
            ));
        } else if check_staged_kargs(&cfg.expected_kargs, platform, env) {
            checks.push(CheckResult::warn(
                "kernel-kargs",
                "Kernel Boot Hardening (kargs)",
                format!(
                    "Staged for next boot ({}) — pending reboot",
                    cfg.expected_kargs.join(", ")
                ),
                "Reboot when convenient to activate staged kernel hardening parameters",
                20,
            ));
        } else {
            checks.push(CheckResult::warn(
                "kernel-kargs",
                "Kernel Boot Hardening (kargs)",
                format!(
                    "Missing kargs: {}",
                    missing_active
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                "Stage `init_on_alloc=1` and `slab_nomerge` in your distro bootloader config",
                20,
            ));
        }

        // 4. Automatic security updates (distro OS timer + flatpak)
        let mut active_timers: Vec<String> = Vec::new();
        let mut inactive_timers: Vec<String> = Vec::new();

        let os_timers = profile.expected_os_update_timers();
        if !os_timers.is_empty() {
            if let Some(found) = os_timers.iter().find(|t| env.service_is_active(t, false)) {
                active_timers.push((*found).to_string());
            } else {
                inactive_timers.push(os_timers.join(" | "));
            }
        }

        if platform.has_flatpak {
            if env.service_is_active("flatpak-auto-update.timer", true) {
                active_timers.push("flatpak".into());
            } else {
                inactive_timers.push("flatpak-auto-update.timer (user)".into());
            }
        }

        if inactive_timers.is_empty() {
            checks.push(CheckResult::ok(
                "auto-updates",
                tr("Automatic security updates"),
                trf!("Active timers · {names}", names = active_timers.join(", ")),
                25,
            ));
        } else {
            checks.push(CheckResult::warn(
                "auto-updates",
                tr("Automatic security updates"),
                trf!(
                    "Inactive timers · {names}",
                    names = inactive_timers.join(", ")
                ),
                tr("Turn on the pending systemd update timers."),
                25,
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
        vec![
            ActionSpec {
                id: "check-fwupd".into(),
                shield_id: self.id().into(),
                label: "Check Firmware Updates".into(),
                description: "Query fwupdmgr for pending UEFI / NVMe firmware updates".into(),
                requires_root: false,
            },
            ActionSpec {
                id: coredumps::ACTION.into(),
                shield_id: self.id().into(),
                label: "Disable Memory Dumps".into(),
                description: "Stop saving the memory of the programs that crash".into(),
                requires_root: true,
            },
        ]
    }

    fn execute_action_with_env(
        &self,
        action_id: &str,
        _cfg: &AegisConfig,
        prefer_pkexec: bool,
        env: &dyn SystemEnv,
    ) -> Option<ActionOutcome> {
        match action_id {
            coredumps::ACTION => Some(coredumps::disable(prefer_pkexec, env)),
            "check-fwupd" => {
                let res = env.run_cmd("fwupdmgr", &["get-updates"]);
                Some(match res {
                    Ok(out) => {
                        let msg = if out.stdout.trim().is_empty() {
                            out.stderr.trim().to_string()
                        } else {
                            out.stdout.lines().take(6).collect::<Vec<_>>().join(" | ")
                        };
                        ActionOutcome {
                            action_id: action_id.into(),
                            success: true,
                            message: if msg.is_empty() {
                                "No firmware updates available.".into()
                            } else {
                                msg
                            },
                        }
                    }
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("fwupdmgr failed: {e}"),
                    },
                })
            }
            _ => None,
        }
    }
}
