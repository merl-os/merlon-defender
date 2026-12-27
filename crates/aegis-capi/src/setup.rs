//! What is chosen the first time that somebody uses the computer.
use crate::{Answer, flag, text, to_json};
use aegis_core::AegisEngine;
use aegis_core::env::{RealEnv, SystemEnv};
use aegis_core::history::{self, Origin};
use aegis_core::setup::{self, Choices};
use aegis_core::vpn_config::{
    ImportedProfile, VpnSource, WARP_TERMS_URL, WireGuardProfile, register_warp, warp_available,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// `None` when it is not something of the first use.
pub fn dispatch(engine: &AegisEngine, method: &str, args: &Value) -> Option<Answer> {
    Some(match method {
        "setup-choices" => Ok(offered(engine)),
        "read-vpn-file" => text(args, "path")
            .and_then(read_file)
            .map(|read| shown(&read, args)),
        "setup" => set_up(engine, args),
        "setup-seen" => seen(&config_folder()),
        _ => return None,
    })
}

/// What can be chosen, and what there is already.
fn offered(engine: &AegisEngine) -> Value {
    let (dns, vpn, sensors) = (engine.dns_state(), engine.vpn_state(), engine.edr_status());
    json!({
        "warp": warp_available(&RealEnv),
        "warp_terms": WARP_TERMS_URL,
        // Without the administration package every change would be rejected.
        "read_only": aegis_core::system::unavailable_reason(),
        "dns": dns.settings.resolution.mode,
        "vpn": vpn.active,
        "vpn_source": vpn.tunnel.map(|tunnel| tunnel.source),
        "audit": sensors.auditd_active && sensors.auditd_rules_installed,
        "sensor": sensors.tetragon_active && sensors.tetragon_policy_installed,
    })
}

fn config_folder() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|folder| folder.is_absolute())
        .unwrap_or_else(|| RealEnv.home_dir().join(".config"))
}

/// The entry that opens it with the first session (packaging/io.aegis.Setup.desktop) looks here.
fn seen(config: &Path) -> Answer {
    std::fs::create_dir_all(config)
        .and_then(|()| std::fs::write(config.join("aegis-setuprc"), "[General]\nPending=false\n"))
        .map_err(|error| error.to_string())?;
    Ok(Value::Null)
}

fn read_file(path: &str) -> Result<ImportedProfile, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    WireGuardProfile::parse(&text)
}

/// What is asked about before connecting. The keys stay here.
fn shown(read: &ImportedProfile, args: &Value) -> Value {
    json!({
        "path": args["path"],
        "server": read.profile.endpoint(),
        "covers_ipv6": read.profile.covers_ipv6(),
        "had_commands": read.had_commands(),
    })
}

/// `dns` is "filtered", "encrypted" or null, and `vpn` is "warp", "file" or null.
fn choices(engine: &AegisEngine, args: &Value) -> Result<Choices, String> {
    let dns = match args["dns"].as_str() {
        None => None,
        Some("filtered") => Some(setup::filtered_dns()),
        Some("encrypted") => Some(setup::encrypted_dns()),
        Some(other) => return Err(format!("Unknown DNS `{other}`")),
    };
    let (audit, sensor) = (flag(args, "audit")?, flag(args, "sensor")?);
    // The last one, as it is the only one that already does something.
    let vpn = match args["vpn"].as_str() {
        None => None,
        Some("warp") => {
            let accepted = flag(args, "accepted_terms")?;
            let profile = register_warp(accepted, &engine.config, &RealEnv)?;
            Some((VpnSource::Warp, profile))
        }
        Some("file") => Some((VpnSource::File, read_file(text(args, "path")?)?.profile)),
        Some(other) => return Err(format!("Unknown VPN `{other}`")),
    };
    Ok(Choices {
        dns,
        vpn,
        audit,
        sensor,
    })
}

fn set_up(engine: &AegisEngine, args: &Value) -> Answer {
    let results = setup::apply(choices(engine, args)?, &engine.config, true)?;
    for result in &results {
        history::record_outcome(Origin::Window, &result.outcome());
    }
    to_json(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_chosen_unless_it_is_said() {
        let engine = AegisEngine::default();
        let none = json!({ "dns": null, "vpn": null, "audit": false, "sensor": false });
        let read = choices(&engine, &none).unwrap();
        assert!(read.dns.is_none() && read.vpn.is_none() && !read.audit && !read.sensor);
        assert!(choices(&engine, &json!({})).is_err());
        let unknown = json!({ "dns": "other", "vpn": null, "audit": false, "sensor": false });
        assert!(choices(&engine, &unknown).is_err());
    }

    #[test]
    fn it_is_only_shown_the_first_time() {
        let folder = std::env::temp_dir().join(format!("aegis-setup-{}", std::process::id()));
        seen(&folder.join("config")).unwrap();
        let written = std::fs::read_to_string(folder.join("config/aegis-setuprc")).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        let entry = include_str!("../../../packaging/io.aegis.Setup.desktop");
        assert!(entry.contains("\nX-KDE-autostart-condition=aegis-setuprc:General:Pending:true\n"));
        assert_eq!(written, "[General]\nPending=false\n");
    }

    #[test]
    fn warp_is_not_registered_without_accepting_its_terms() {
        let args = json!({
            "dns": null, "vpn": "warp", "audit": false, "sensor": false, "accepted_terms": false,
        });
        let error = choices(&AegisEngine::default(), &args).unwrap_err();
        assert!(error.contains(WARP_TERMS_URL));
    }

    #[test]
    fn the_keys_of_a_file_do_not_go_to_the_window() {
        let key = format!("{}=", "A".repeat(43));
        let file = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.2.0.2/32\nPostUp = id\n\
             [Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n"
        );
        let shown = shown(
            &WireGuardProfile::parse(&file).unwrap(),
            &json!({ "path": "a" }),
        );
        assert_eq!(shown["path"], "a");
        assert_eq!(shown["had_commands"], true);
        assert_eq!(shown["server"], "198.51.100.7:51820");
        assert!(!shown.to_string().contains(&key));
    }
}
