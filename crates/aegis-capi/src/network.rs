//! VPN, connections, DNS and firewall.
use crate::{Answer, done, flag, text, to_json, with_changes};
use aegis_core::AegisEngine;
use aegis_core::choices::{self, Protection};
use aegis_core::dns_config::{
    self, CuratedDnsProvider, DnsFilteringSettings, FilterProvider, validate_domain_entry,
    validate_public_https_url,
};
use aegis_core::env::RealEnv;
use aegis_core::model::ActionOutcome;
use aegis_core::opensnitch_config::FirewallLog;
use aegis_core::vpn_config::{self, VpnMode};
use aegis_core::{app_network, opensnitch_config, system};
use serde::Serialize;
use serde_json::{Value, json};

/// `None` when it is not something of the network.
pub fn dispatch(engine: &AegisEngine, method: &str, args: &Value) -> Option<Answer> {
    Some(match method {
        "vpn" => with_choice(engine, Protection::Vpn, engine.vpn_state()),
        "connect-vpn" => flag(args, "on")
            .and_then(|on| done(vpn_config::set_vpn_active(on, &engine.config, true))),
        "start-vpn-at-boot" => flag(args, "on").and_then(|on| {
            // Taking it out of the start leaves it as it is now.
            let mode = if on {
                VpnMode::GlobalAlwaysOn
            } else {
                VpnMode::OnDemand
            };
            done(vpn_config::apply_vpn_mode(mode, &engine.config, true))
        }),
        "leave-out-of-vpn" => leave_out(engine, args),
        "connections" => to_json(app_network::inspect(&engine.config)),
        "dns" => dns(engine),
        "dns-choices" => Ok(dns_choices()),
        "set-dns" => set_dns(engine, args),
        "set-dns-filter" => set_filter(engine, args),
        "change-dns-list" => change_list(engine, args),
        "allow-domain" => text(args, "name")
            .and_then(|name| done(dns_config::allow_domain(name, &engine.config, true))),
        "firewall" => with_choice(engine, Protection::Firewall, engine.opensnitch_state()),
        "control-firewall" => text(args, "verb")
            .and_then(|verb| done(opensnitch_config::control_opensnitch_service(verb, true))),
        "open-firewall" => done(opensnitch_config::launch_opensnitch_ui()),
        "ask-in-security" => done(opensnitch_config::ask_in_security()),
        "set-firewall" => {
            with_changes(&engine.opensnitch_state().settings, args).and_then(|settings| {
                done(opensnitch_config::apply_opensnitch_settings(
                    &settings, true,
                ))
            })
        }
        "remove-firewall-rule" => text(args, "file")
            .and_then(|file| done(opensnitch_config::delete_opensnitch_rule(file, true))),
        "change-firewall-rule" => serde_json::from_value(args.clone())
            .map_err(|error| error.to_string())
            .and_then(|change| done(opensnitch_config::change_opensnitch_rule(&change, true))),
        "firewall-log" => to_json(FirewallLog::load(&RealEnv)),
        _ => return None,
    })
}

/// `left_out` is whether it is off because the person wants it so.
fn with_choice(engine: &AegisEngine, protection: Protection, state: impl Serialize) -> Answer {
    let mut json = to_json(state)?;
    json["left_out"] = choices::is_left_out(protection, &engine.config, &RealEnv).into();
    Ok(json)
}

/// `kind` is what `id` names: a Flatpak application, a launcher or an address.
fn leave_out(engine: &AegisEngine, args: &Value) -> Answer {
    let config = &engine.config;
    let (id, on) = (text(args, "id")?, flag(args, "on")?);
    let outcome: ActionOutcome = match text(args, "kind")? {
        "flatpak" => vpn_config::set_flatpak_vpn_bypass(id, on, config),
        "launcher" => vpn_config::set_desktop_vpn_bypass(id, on, config),
        "address" if on => {
            let label = args["label"].as_str().unwrap_or_default();
            vpn_config::add_cidr_vpn_bypass(id, label, config, true)
        }
        "address" => vpn_config::remove_cidr_vpn_bypass(id, config, true),
        other => return Err(format!("Unknown kind `{other}`")),
    };
    done(outcome)
}

fn dns(engine: &AegisEngine) -> Answer {
    let state = engine.dns_state();
    let mut json = with_choice(engine, Protection::Dns, &state)?;
    json["server"] = state.settings.resolution.upstream.summary_label().into();
    json["lists"] = state.settings.filtering.summary_label().into();
    json["has_lists"] = state.settings.filtering.has_active_sources().into();
    json["provider"] = to_json(state.settings.filtering.provider())?;
    // Without the administration package every change would be rejected.
    json["read_only"] = system::unavailable_reason().into();
    Ok(json)
}

fn dns_choices() -> Value {
    json!({
        "servers": CuratedDnsProvider::ALL.iter().map(|server| json!({
            "value": server,
            "text": format!("{} · {}", server.label(), server.filter_badge()),
            "detail": server.description(),
        })).collect::<Vec<_>>(),
        "providers": FilterProvider::ALL.iter().map(|provider| json!({
            "value": provider,
            "text": provider.label(),
            "detail": provider.description(),
            "standard": provider.default_list(),
            "levels": provider.lists().iter().map(|list| json!({
                "value": list,
                "text": list.level_label(),
                "detail": list.description(),
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

fn set_dns(engine: &AegisEngine, args: &Value) -> Answer {
    let changed = with_changes(&engine.dns_state().settings.resolution, args)?;
    done(dns_config::apply_dns_resolution(
        &changed,
        &engine.config,
        true,
    ))
}

fn set_filter(engine: &AegisEngine, args: &Value) -> Answer {
    let changed = with_changes(&engine.dns_state().settings.filtering, args)?;
    done(dns_config::apply_dns_filtering(
        &changed,
        &engine.config,
        true,
    ))
}

fn with_entry(filter: &DnsFilteringSettings, args: &Value) -> Result<DnsFilteringSettings, String> {
    let mut filter = filter.clone();
    let (entry, on) = (text(args, "entry")?, flag(args, "on")?);
    let (list, valid) = match text(args, "list")? {
        "custom_lists" => (
            &mut filter.custom_lists,
            validate_public_https_url as fn(&str) -> Result<String, String>,
        ),
        "allowlist" => (&mut filter.allowlist, validate_domain_entry as _),
        "manual_denylist" => (&mut filter.manual_denylist, validate_domain_entry as _),
        other => return Err(format!("Unknown list `{other}`")),
    };
    if on {
        let entry = valid(entry)?;
        if !list.contains(&entry) {
            list.push(entry);
        }
    } else {
        list.retain(|other| other != entry);
    }
    Ok(filter)
}

fn change_list(engine: &AegisEngine, args: &Value) -> Answer {
    let changed = with_entry(&engine.dns_state().settings.filtering, args)?;
    done(dns_config::apply_dns_filtering(
        &changed,
        &engine.config,
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_only_takes_what_is_valid_and_only_once() {
        let filter = DnsFilteringSettings::disabled();
        let change = |filter: &DnsFilteringSettings, list: &str, entry: &str, on: bool| {
            with_entry(filter, &json!({ "list": list, "entry": entry, "on": on }))
        };
        let once = change(&filter, "allowlist", "Example.org", true).unwrap();
        assert_eq!(once.allowlist, ["example.org"]);
        let twice = change(&once, "allowlist", "example.org", true).unwrap();
        assert_eq!(twice, once);
        let none = change(&once, "allowlist", "example.org", false).unwrap();
        assert!(none.allowlist.is_empty());
        assert!(change(&filter, "custom_lists", "http://example.org/list", true).is_err());
        assert!(change(&filter, "nothing", "example.org", true).is_err());
    }

    #[test]
    fn the_choices_are_what_the_settings_hold() {
        let choices = dns_choices();
        for server in choices["servers"].as_array().unwrap() {
            let changes = json!({ "upstream": { "kind": "curated", "primary": server["value"], "secondary": null } });
            assert!(with_changes(&dns_config::DnsResolutionSettings::default(), &changes).is_ok());
        }
        for provider in choices["providers"].as_array().unwrap() {
            let changes = json!({ "curated": provider["standard"] });
            let changed = with_changes(&DnsFilteringSettings::default(), &changes).unwrap();
            assert_eq!(to_json(changed.provider()).unwrap(), provider["value"]);
        }
    }
}
