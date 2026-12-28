//! What is chosen the first time that somebody uses the computer.
use crate::{Answer, flag, text, to_json};
use aegis_core::AegisEngine;
use aegis_core::choices::{self, Protection};
use aegis_core::env::{RealEnv, SystemEnv};
use aegis_core::history::{self, Origin};
use aegis_core::opensnitch_config::{OpenSnitchAction, OpenSnitchLiveState};
use aegis_core::setup::{self, Choices};
use aegis_core::vpn_config::{
    ImportedProfile, VpnSource, WARP_TERMS_URL, WireGuardProfile, register_warp, warp_available,
};
use serde_json::{Value, json};

/// `None` when it is not something of the first use.
pub fn dispatch(engine: &AegisEngine, method: &str, args: &Value) -> Option<Answer> {
    Some(match method {
        "setup-choices" => Ok(offered(engine)),
        "read-vpn-file" => text(args, "path")
            .and_then(read_file)
            .map(|read| shown(&read, args)),
        "setup" => set_up(engine, args),
        "setup-seen" => left_out(args).and_then(|protections| {
            choices::leave_out(&protections, &engine.config, &RealEnv);
            setup::mark_seen(&RealEnv)
                .map(|()| Value::Null)
                .map_err(|error| error.to_string())
        }),
        _ => return None,
    })
}

/// What was not chosen, if the assistant got to the end. Closing it before decides nothing.
fn left_out(args: &Value) -> Result<Vec<Protection>, String> {
    match args.get("left_out") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(names) => serde_json::from_value(names.clone()).map_err(|error| error.to_string()),
    }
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
        "firewall": RealEnv.command_exists("opensnitchd").then(|| firewall(&engine.opensnitch_state())),
    })
}

/// "open" lets through what nobody answers, or does not start with the computer.
fn firewall(state: &OpenSnitchLiveState) -> &'static str {
    if !state.daemon_active {
        "off"
    } else if state.enabled_at_boot && state.settings.default_action != OpenSnitchAction::Allow {
        "on"
    } else {
        "open"
    }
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

/// `dns` is "filtered", "encrypted" or null, `vpn` is "warp", "file" or null, and `firewall` is
/// whether to turn it on, or null to leave it as it is.
fn chosen(engine: &AegisEngine, args: &Value) -> Result<Choices, String> {
    let dns = match args["dns"].as_str() {
        None => None,
        Some("filtered") => Some(setup::filtered_dns()),
        Some("encrypted") => Some(setup::encrypted_dns()),
        Some(other) => return Err(format!("Unknown DNS `{other}`")),
    };
    let (audit, sensor) = (flag(args, "audit")?, flag(args, "sensor")?);
    let firewall = match args.get("firewall") {
        None | Some(Value::Null) => None,
        Some(_) => Some(flag(args, "firewall")?),
    };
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
        firewall,
        audit,
        sensor,
    })
}

fn set_up(engine: &AegisEngine, args: &Value) -> Answer {
    let results = setup::apply(chosen(engine, args)?, &engine.config, true)?;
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
        let read = chosen(&engine, &none).unwrap();
        assert!(read.dns.is_none() && read.vpn.is_none() && !read.audit && !read.sensor);
        assert!(read.firewall.is_none());
        assert!(chosen(&engine, &json!({})).is_err());
        let unknown = json!({ "dns": "other", "vpn": null, "audit": false, "sensor": false });
        assert!(chosen(&engine, &unknown).is_err());
        let firewall = |on: Value| {
            let args = json!({ "audit": false, "sensor": false, "firewall": on });
            chosen(&engine, &args).map(|read| read.firewall)
        };
        assert_eq!(firewall(json!(false)), Ok(Some(false)));
        assert_eq!(firewall(json!(true)), Ok(Some(true)));
        assert!(firewall(json!("on")).is_err());
    }

    #[test]
    fn only_the_end_of_the_assistant_decides_what_is_left_out() {
        assert_eq!(left_out(&json!({})), Ok(vec![]));
        let ended = json!({ "left_out": ["dns", "vpn", "firewall", "audit"] });
        let all = [
            Protection::Dns,
            Protection::Vpn,
            Protection::Firewall,
            Protection::Audit,
        ];
        assert_eq!(left_out(&ended).unwrap(), all);
        assert!(left_out(&json!({ "left_out": ["nothing"] })).is_err());
    }

    #[test]
    fn warp_is_not_registered_without_accepting_its_terms() {
        let args = json!({
            "dns": null, "vpn": "warp", "audit": false, "sensor": false, "accepted_terms": false,
        });
        let error = chosen(&AegisEngine::default(), &args).unwrap_err();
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
