//! Whether OpenSnitch lets the VPN itself out. Without it, blocking what is new would cut it.

/// Whether a rule accepts what goes to this server. Each of its conditions has to hold, and one of
/// them has to be about the server: whatever is not understood does not count as an exception.
fn lets_out(rule: &serde_json::Value, ip: &str, port: &str) -> bool {
    let Some(expressions) = rule["Expressions"].as_array() else {
        return false;
    };
    let mut about_it = false;
    let all = expressions.iter().all(|expression| {
        let statement = &expression["Statement"];
        let same = matches!(statement["Op"].as_str(), None | Some("" | "=="));
        let values = statement["Values"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        same && values.iter().all(|value| {
            let wanted = match (statement["Name"].as_str(), value["Key"].as_str()) {
                (Some("ip" | "ip6"), Some("daddr")) => ip,
                (Some("udp"), Some("dport")) => port,
                (Some("meta"), Some("l4proto")) => "udp",
                _ => return false,
            };
            about_it |= wanted != "udp";
            value["Value"].as_str() == Some(wanted)
        })
    });
    rule["Target"].as_str() == Some("accept") && all && about_it
}

pub fn check_opensnitch_warp_exclusion(
    json_str: &str,
    expected_ip: &str,
    expected_port: &str,
) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return false;
    };
    let Some(sys_rules) = val.get("SystemRules").and_then(|v| v.as_array()) else {
        return false;
    };
    for sr in sys_rules {
        let Some(chains) = sr.get("Chains").and_then(|v| v.as_array()) else {
            continue;
        };
        for chain in chains {
            if chain.get("Name").and_then(|n| n.as_str()) != Some("mangle_output") {
                continue;
            }
            let Some(rules) = chain.get("Rules").and_then(|v| v.as_array()) else {
                continue;
            };
            for r in rules {
                if r.get("Enabled").and_then(|b| b.as_bool()) != Some(true) {
                    continue;
                }
                if lets_out(r, expected_ip, expected_port) {
                    return true;
                }
            }
        }
    }
    false
}

#[test]
fn only_a_rule_for_the_server_lets_the_vpn_out() {
    let rule = |target: &str, statements: &[(&str, &str, &str, &str)]| {
        let expressions: Vec<_> = statements
            .iter()
            .map(|(op, name, key, value)| {
                serde_json::json!({"Statement": {
                    "Op": op, "Name": name, "Values": [{"Key": key, "Value": value}]
                }})
            })
            .collect();
        let rule = serde_json::json!({
            "Enabled": true, "Description": "WARP 162.159.192.1:2408", "Target": target,
            "Expressions": expressions
        });
        let all = serde_json::json!({"SystemRules": [{"Chains": [{
            "Name": "mangle_output", "Rules": [rule]
        }]}]});
        check_opensnitch_warp_exclusion(&all.to_string(), "162.159.192.1", "2408")
    };
    let (ip, port) = (
        ("==", "ip", "daddr", "162.159.192.1"),
        ("", "udp", "dport", "2408"),
    );
    assert!(rule("accept", &[ip, port]));
    assert!(rule("accept", &[port]));
    for (target, statements) in [
        ("drop", &[ip, port][..]),
        // Its description is not what it does.
        ("accept", &[]),
        ("accept", &[("==", "ip", "daddr", "162.159.192.10"), port]),
        ("accept", &[ip, ("", "udp", "dport", "24080")]),
        ("accept", &[("!=", "ip", "daddr", "162.159.192.1"), port]),
        ("accept", &[ip, port, ("==", "ip", "saddr", "10.0.0.1")]),
        ("accept", &[("", "meta", "l4proto", "udp")]),
    ] {
        assert!(!rule(target, statements), "{target} {statements:?}");
    }
}
