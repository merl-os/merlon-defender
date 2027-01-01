use super::files::{write_if_missing, write_managed};
use super::{Commands, ExecutedStep, ProvisionOptions};
use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::model::DistroKind;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_opensnitch(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let mut commands = Commands::new(env);

    // 1) Baseline allow rules
    changed |= write_if_missing(
        env,
        Path::new("/etc/opensnitchd/rules/000-allow-localhost.json"),
        OPENSNITCH_ALLOW_LOCALHOST4,
        0o600,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        Path::new("/etc/opensnitchd/rules/000-allow-localhost6.json"),
        OPENSNITCH_ALLOW_LOCALHOST6,
        0o600,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        Path::new("/etc/opensnitchd/rules/010-allow-chrony.json"),
        &opensnitch_allow_path_rule(
            "allow-chrony",
            &format!(
                "/usr/sbin/{}",
                profile.chrony_service_name().trim_end_matches(".service")
            ),
        ),
        0o600,
        opts.dry_run,
    )?;

    // 2) CRITICAL: Write/patch system-fw.json with localhost + WARP outer UDP exclusion BEFORE setting DefaultAction=deny!
    let fw_path = Path::new("/etc/opensnitchd/system-fw.json");
    let patched_fw = build_or_patch_system_fw(
        env.read_file(fw_path).ok().as_deref(),
        &cfg.warp_endpoint_ip,
        cfg.warp_endpoint_port,
    )?;
    changed |= write_managed(env, fw_path, &patched_fw, 0o644, opts.dry_run)?;

    // 3) NOW set DefaultAction=deny in default-config.json
    let def_path = Path::new("/etc/opensnitchd/default-config.json");
    let patched_def = build_or_patch_default_config(
        env.read_file(def_path).ok().as_deref(),
        &cfg.expected_opensnitch_default,
    )?;
    changed |= write_managed(env, def_path, &patched_def, 0o644, opts.dry_run)?;

    let installed = opts.container_mode || env.command_exists("opensnitchd");
    if !opts.dry_run && installed {
        commands.run("systemctl", &["enable", "--now", "opensnitch.service"]);
        commands.run("systemctl", &["restart", "opensnitch.service"]);
    }

    Ok(ExecutedStep {
        id: "opensnitch".into(),
        module: "firewalls".into(),
        description: "Configure OpenSnitch WARP outer-UDP exclusion in system-fw.json BEFORE enabling deny mode".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: (!installed).then(|| {
            if profile.kind == DistroKind::Bluefin {
                "Configs staged in /etc/opensnitchd; opensnitch.service activates after bootc image rebuild".into()
            } else {
                tr("OpenSnitch is not installed. Its configuration is ready for when it is.").into()
            }
        }),
        failures: commands.failures,
    })
}

fn build_or_patch_default_config(existing: Option<&str>, desired_action: &str) -> Result<String> {
    let mut val: serde_json::Value = match existing {
        Some(raw) => serde_json::from_str(raw)
            .unwrap_or_else(|_| serde_json::from_str(OPENSNITCH_DEFAULT_CONFIG).unwrap()),
        None => serde_json::from_str(OPENSNITCH_DEFAULT_CONFIG)?,
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "DefaultAction".into(),
            serde_json::Value::String(desired_action.to_string()),
        );
    }
    Ok(format!("{}\n", serde_json::to_string_pretty(&val)?))
}

pub(crate) fn build_or_patch_system_fw(
    existing: Option<&str>,
    warp_ip: &str,
    warp_port: u16,
) -> Result<String> {
    patch_system_fw(existing, Some((warp_ip, warp_port)))
}

pub(crate) fn enable_localhost_in_system_fw(existing: &str) -> Result<String> {
    patch_system_fw(Some(existing), None)
}

fn patch_system_fw(existing: Option<&str>, warp: Option<(&str, u16)>) -> Result<String> {
    let mut val: serde_json::Value = match existing {
        Some(raw) => serde_json::from_str(raw)
            .unwrap_or_else(|_| serde_json::from_str(OPENSNITCH_BASE_SYSTEM_FW).unwrap()),
        None => serde_json::from_str(OPENSNITCH_BASE_SYSTEM_FW)?,
    };

    let localhost_rule = serde_json::json!({
        "Enabled": true,
        "Position": "0",
        "Description": "allow localhost connections",
        "Parameters": "",
        "Expressions": [
            {
                "Statement": {
                    "Op": "==",
                    "Name": "ip",
                    "Values": [{"Key": "daddr", "Value": "127.0.0.0-127.255.255.255"}]
                }
            }
        ],
        "Target": "accept",
        "TargetParameters": ""
    });

    let warp_rule = warp.map(|(warp_ip, warp_port)| {
        serde_json::json!({
            "Enabled": true,
            "Position": "0",
            "Description": format!("Exclude Cloudflare WARP WireGuard outer tunnel ({warp_ip}:{warp_port})"),
            "Parameters": "",
            "Expressions": [
                {
                    "Statement": {
                        "Op": "==",
                        "Name": "ip",
                        "Values": [{"Key": "daddr", "Value": warp_ip}]
                    }
                },
                {
                    "Statement": {
                        "Op": "",
                        "Name": "udp",
                        "Values": [{"Key": "dport", "Value": warp_port.to_string()}]
                    }
                }
            ],
            "Target": "accept",
            "TargetParameters": ""
        })
    });

    if let Some(sys_rules) = val.get_mut("SystemRules").and_then(|v| v.as_array_mut()) {
        for sr in sys_rules {
            let Some(chains) = sr.get_mut("Chains").and_then(|v| v.as_array_mut()) else {
                continue;
            };
            for chain in chains {
                if chain.get("Name").and_then(|n| n.as_str()) != Some("mangle_output") {
                    continue;
                }
                let Some(rules) = chain.get_mut("Rules").and_then(|v| v.as_array_mut()) else {
                    continue;
                };
                let mut has_localhost = false;
                let mut updated_wg = false;
                for rule in rules.iter_mut() {
                    let desc = rule
                        .get("Description")
                        .and_then(|d| d.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if desc.contains("localhost")
                        && let Some(obj) = rule.as_object_mut()
                    {
                        obj.insert("Enabled".into(), serde_json::Value::Bool(true));
                        has_localhost = true;
                    }
                    if let Some(warp_rule) = &warp_rule
                        && (desc.contains("wireguard") || desc.contains("warp"))
                    {
                        *rule = warp_rule.clone();
                        updated_wg = true;
                    }
                }
                if !has_localhost {
                    rules.insert(0, localhost_rule.clone());
                }
                if let Some(warp_rule) = &warp_rule
                    && !updated_wg
                {
                    rules.push(warp_rule.clone());
                }
            }
        }
    }

    Ok(format!("{}\n", serde_json::to_string_pretty(&val)?))
}

fn opensnitch_allow_path_rule(name: &str, proc_path: &str) -> String {
    format!(
        "{{\n  \"name\": \"{name}\",\n  \"enabled\": true,\n  \"precedence\": false,\n  \"action\": \"allow\",\n  \"duration\": \"always\",\n  \"operator\": {{\n    \"type\": \"simple\",\n    \"sensitive\": false,\n    \"operand\": \"process.path\",\n    \"data\": \"{proc_path}\"\n  }}\n}}\n"
    )
}

const OPENSNITCH_DEFAULT_CONFIG: &str = r#"{
  "Server": {
    "Address": "unix:///tmp/osui.sock",
    "LogFile": "/var/log/opensnitchd.log"
  },
  "DefaultAction": "deny",
  "DefaultDuration": "once",
  "InterceptUnknown": false,
  "ProcMonitorMethod": "ebpf",
  "LogLevel": 2,
  "LogUTC": true,
  "Firewall": "nftables",
  "FwOptions": {
    "ConfigPath": "/etc/opensnitchd/system-fw.json",
    "MonitorInterval": "15s",
    "QueueBypass": true
  },
  "Rules": {
    "Path": "/etc/opensnitchd/rules/",
    "EnableChecksums": false
  }
}
"#;

const OPENSNITCH_BASE_SYSTEM_FW: &str = r#"{
  "Enabled": true,
  "Version": 1,
  "SystemRules": [
    {
      "Chains": [
        {
          "Name": "mangle_output",
          "Table": "opensnitch",
          "Family": "inet",
          "Priority": "",
          "Type": "mangle",
          "Hook": "output",
          "Policy": "accept",
          "Rules": [
            {
              "Enabled": true,
              "Position": "0",
              "Description": "allow localhost connections",
              "Parameters": "",
              "Expressions": [
                {
                  "Statement": {
                    "Op": "==",
                    "Name": "ip",
                    "Values": [{"Key": "daddr", "Value": "127.0.0.0-127.255.255.255"}]
                  }
                }
              ],
              "Target": "accept",
              "TargetParameters": ""
            },
            {
              "Enabled": true,
              "Position": "0",
              "Description": "Exclude Cloudflare WARP WireGuard outer tunnel (162.159.192.1:2408)",
              "Parameters": "",
              "Expressions": [
                {
                  "Statement": {
                    "Op": "==",
                    "Name": "ip",
                    "Values": [{"Key": "daddr", "Value": "162.159.192.1"}]
                  }
                },
                {
                  "Statement": {
                    "Op": "",
                    "Name": "udp",
                    "Values": [{"Key": "dport", "Value": "2408"}]
                  }
                }
              ],
              "Target": "accept",
              "TargetParameters": ""
            }
          ]
        }
      ]
    }
  ]
}
"#;

const OPENSNITCH_ALLOW_LOCALHOST4: &str = r#"{
  "name": "000-allow-localhost",
  "enabled": true,
  "precedence": true,
  "action": "allow",
  "duration": "always",
  "operator": {
    "type": "simple",
    "operand": "dest.network",
    "data": "127.0.0.0/8"
  }
}
"#;

const OPENSNITCH_ALLOW_LOCALHOST6: &str = r#"{
  "name": "000-allow-localhost6",
  "enabled": true,
  "precedence": true,
  "action": "allow",
  "duration": "always",
  "operator": {
    "type": "simple",
    "operand": "dest.ip",
    "data": "::1"
  }
}
"#;
