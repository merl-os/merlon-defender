//! What the person decides not to use is left out, and only that: every combination of the assistant
//! and every state of each protection, over a system in a folder whose services are simulated.
use aegis_core::AegisEngine;
use aegis_core::choices::{Protection, is_left_out, leave_out};
use aegis_core::config::AegisConfig;
use aegis_core::dns_config::{DnsMode, DnsResolutionSettings, apply_dns_resolution_with_env};
use aegis_core::edr::{install_auditd_rules_with_env, uninstall_auditd_rules_with_env};
use aegis_core::env::{ChrootFsEnv, SystemEnv};
use aegis_core::model::{ProvisionStatus, ReviewCounts, Severity, SystemSnapshot};
use aegis_core::opensnitch_config::{
    OpenSnitchAction, apply_opensnitch_settings_with_env, control_opensnitch_service_with_env,
    parse_opensnitch_settings,
};
use aegis_core::services::{ServiceAction, ServiceScope, control_service_with_env};
use aegis_core::setup::{self, Choices, apply_with_env};
use aegis_core::sys::CmdOutput;
use aegis_core::vpn_config::{
    VpnMode, VpnSource, WireGuardProfile, apply_vpn_mode_with_env, set_vpn_active_with_env,
};
use anyhow::Result;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const VPN: &str = "wg-quick@warp.service";
const FIREWALL: &str = "opensnitch.service";
const BLOCKY: &str = "blocky.service";
const RESOLVED: &str = "systemd-resolved.service";
const AUDIT_RULES: &str = "/etc/audit/rules.d/99-aegis-edr.rules";
const AUDIT_ACCOUNTS: &str = "/etc/aegis/audit-accounts";
const FIREWALL_CONFIG: &str = "/etc/opensnitchd/default-config.json";
const DECLINED: &str = ".config/aegis/declined.json";

#[path = "choices/machine.rs"]
mod machine;
use machine::Machine;

use Protection::{Audit, Blocking, Dns, Firewall, Vpn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Off,
    Working,
    /// Set up and with the computer, but stopped.
    Broken,
}

#[derive(Debug, Clone, Copy)]
enum Decision {
    /// Nobody has said anything.
    None,
    No,
    Yes,
}

#[derive(Debug, Clone, Copy)]
struct Wanted {
    dns: bool,
    vpn: bool,
    firewall: bool,
    audit: bool,
    sensor: bool,
}

impl Wanted {
    /// The 32 ways of ending the assistant.
    fn all() -> impl Iterator<Item = Self> {
        (0..32u8).map(|bits| Self {
            dns: bits & 1 != 0,
            vpn: bits & 2 != 0,
            firewall: bits & 4 != 0,
            audit: bits & 8 != 0,
            sensor: bits & 16 != 0,
        })
    }

    fn choices(self) -> Choices {
        Choices {
            dns: self.dns.then(setup::filtered_dns),
            vpn: self.vpn.then(|| (VpnSource::File, profile())),
            warp_terms_accepted: false,
            firewall: self.firewall.then_some(true),
            audit: self.audit,
            sensor: self.sensor,
        }
    }

    /// What the window sends when it ends.
    fn left_out(self) -> Vec<Protection> {
        [
            (self.dns, Dns),
            (self.vpn, Vpn),
            (self.firewall, Firewall),
            (self.audit, Audit),
        ]
        .into_iter()
        .filter_map(|(wanted, protection)| (!wanted).then_some(protection))
        .collect()
    }

    fn has(self, protection: Protection) -> bool {
        match protection {
            Dns => self.dns,
            Vpn => self.vpn,
            Firewall | Blocking => self.firewall,
            Audit => self.audit,
            _ => false,
        }
    }
}

fn profile() -> WireGuardProfile {
    let key = format!("{}=", "A".repeat(43));
    let text = format!(
        "[Interface]\nPrivateKey = {key}\nAddress = 10.2.0.2/32\n\
         [Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n"
    );
    WireGuardProfile::parse(&text).unwrap().profile
}

/// The checks of each part of the assistant that has any, and its step of the plan.
const PARTS: [(Protection, &[&str], &str); 3] = [
    (Dns, &["blocky-status", "dns-leaks"], "prov-blocky"),
    (Vpn, &["warp-tunnel"], "prov-warp"),
    (
        Firewall,
        &["opensnitch-daemon", "opensnitch-policy"],
        "prov-opensnitch",
    ),
];

fn status(snapshot: &SystemSnapshot, check: &str) -> Severity {
    let mut checks = snapshot.shields.iter().flat_map(|shield| &shield.checks);
    let found = checks.find(|found| found.id == check);
    found.unwrap_or_else(|| panic!("{check} is missing")).status
}

fn needs_review(status: Severity) -> bool {
    matches!(status, Severity::Warn | Severity::Critical)
}

/// Runs the whole assistant.
fn finish(machine: &Machine, wanted: Wanted) {
    let cfg = AegisConfig::default();
    let results = apply_with_env(wanted.choices(), &cfg, true, machine).unwrap();
    assert!(
        results.iter().all(|result| result.error.is_none()),
        "{results:?}"
    );
    machine.settle(wanted);
    leave_out(&wanted.left_out(), &cfg, machine);
}

#[test]
fn every_way_of_ending_the_assistant_only_watches_what_was_chosen() {
    let cfg = AegisConfig::default();
    for wanted in Wanted::all() {
        let machine = Machine::new();
        let new = machine.inspect();
        let before = ReviewCounts::from_reports(&new.shields);
        finish(&machine, wanted);

        let snapshot = machine.inspect();
        let plan = AegisEngine::new(cfg.clone()).provision_plan(&snapshot);
        for (part, checks, step) in PARTS {
            let expected = if wanted.has(part) {
                Severity::Ok
            } else {
                Severity::NotApplicable
            };
            for check in checks {
                assert_eq!(status(&snapshot, check), expected, "{check} · {wanted:?}");
            }
            assert_eq!(is_left_out(part, &cfg, &machine), !wanted.has(part));
            let step = plan.iter().find(|found| found.id == step).unwrap();
            assert_eq!(step.status, ProvisionStatus::Applied, "{wanted:?}");
        }
        assert!(!needs_review(status(&snapshot, "opensnitch-warp-excl")));
        assert_eq!(is_left_out(Audit, &cfg, &machine), !wanted.audit);
        assert_eq!(
            machine.path_exists(Path::new(AUDIT_RULES)),
            wanted.audit,
            "{wanted:?}"
        );

        // The rest is still checked as before: only those of the assistant are settled.
        let after = ReviewCounts::from_reports(&snapshot.shields);
        let settled = PARTS
            .iter()
            .flat_map(|(_, checks, _)| *checks)
            .filter(|check| needs_review(status(&new, check)))
            .count();
        assert_eq!(after.pending(), before.pending() - settled, "{wanted:?}");
    }
}

#[test]
fn what_was_chosen_and_fails_is_told_whatever_else_was_left_out() {
    for wanted in Wanted::all() {
        for (part, checks, _) in PARTS.iter().filter(|(part, ..)| wanted.has(*part)) {
            let machine = Machine::new();
            finish(&machine, wanted);
            machine.put_in(*part, State::Broken);
            let snapshot = machine.inspect();
            assert!(
                needs_review(status(&snapshot, checks[0])),
                "{part:?} · {wanted:?}"
            );
            for (other, checks, _) in PARTS.iter().filter(|(other, ..)| other != part) {
                assert!(
                    !needs_review(status(&snapshot, checks[0])),
                    "{other:?} because of {part:?} · {wanted:?}"
                );
            }
            // Turned off from outside, without anybody deciding it here.
            machine.put_in(*part, State::Off);
            assert!(needs_review(machine.status(checks[0])), "{part:?}");
        }
    }
}

#[test]
fn each_decision_with_each_state() {
    let cfg = AegisConfig::default();
    for (part, checks, _) in PARTS {
        for decision in [Decision::None, Decision::No, Decision::Yes] {
            for state in [State::Off, State::Working, State::Broken] {
                let machine = Machine::new();
                match decision {
                    Decision::None => {}
                    Decision::No => leave_out(&[part], &cfg, &machine),
                    Decision::Yes => {
                        let wanted = Wanted {
                            dns: part == Dns,
                            vpn: part == Vpn,
                            firewall: part == Firewall,
                            audit: false,
                            sensor: false,
                        };
                        apply_with_env(wanted.choices(), &cfg, true, &machine).unwrap();
                    }
                }
                machine.put_in(part, state);
                let found = machine.status(checks[0]);
                let case = format!("{part:?} · {decision:?} · {state:?}: {found:?}");
                match (decision, state) {
                    (_, State::Working) => assert_eq!(found, Severity::Ok, "{case}"),
                    (Decision::No, State::Off) => {
                        assert_eq!(found, Severity::NotApplicable, "{case}");
                    }
                    _ => assert!(needs_review(found), "{case}"),
                }
            }
        }
    }
}

#[test]
fn leaving_as_it_is_what_is_already_on_is_not_saying_no() {
    let cfg = AegisConfig::default();
    for (part, checks, _) in PARTS {
        let machine = Machine::new();
        machine.put_in(part, State::Working);
        leave_out(&[Dns, Vpn, Firewall, Audit], &cfg, &machine);
        machine.put_in(part, State::Off);
        assert!(needs_review(machine.status(checks[0])), "{part:?}");
    }
}

#[test]
fn what_is_left_out_costs_no_points() {
    let machine = Machine::new();
    let score = || {
        let shields = machine.inspect().shields;
        let firewalls = shields.iter().find(|shield| shield.id == "firewalls");
        firewalls.unwrap().score
    };
    assert!(score() < Some(100));
    leave_out(&[Firewall], &AegisConfig::default(), &machine);
    assert_eq!(score(), Some(100)); // that of what comes from outside is right
}

/// Each way of turning something off or on in its page, in Services or in the terminal.
#[test]
fn the_pages_decide_too() {
    type Change = fn(&Machine) -> bool;
    let changes: [(&str, Protection, Change, bool); 13] = [
        ("vpn off", Vpn, |m| mode(m, VpnMode::Disabled), true),
        ("vpn on", Vpn, |m| mode(m, VpnMode::GlobalAlwaysOn), false),
        // It comes back with the computer: it is only a pause.
        ("vpn paused", Vpn, |m| connect(m, false), false),
        (
            "vpn by hand",
            Vpn,
            |m| mode(m, VpnMode::OnDemand) && connect(m, false),
            true,
        ),
        ("vpn in Services", Vpn, |m| service(m, VPN), true),
        (
            "firewall off",
            Firewall,
            |m| firewall(m, "disable-now"),
            true,
        ),
        ("firewall on", Firewall, |m| firewall(m, "enable"), false),
        ("firewall paused", Firewall, |m| firewall(m, "stop"), false),
        (
            "firewall by hand",
            Firewall,
            |m| firewall(m, "disable") && firewall(m, "stop"),
            true,
        ),
        (
            "firewall in Services",
            Firewall,
            |m| service(m, FIREWALL),
            true,
        ),
        (
            "dns of the network",
            Dns,
            |m| dns(m, DnsMode::SystemDhcp),
            true,
        ),
        ("dns encrypted", Dns, |m| dns(m, DnsMode::DirectDot), false),
        (
            "another service",
            Vpn,
            |m| service(m, "other.service"),
            false,
        ),
    ];
    let cfg = AegisConfig::default();
    for (name, part, change, left_out) in changes {
        let machine = Machine::new();
        machine.put_in(part, State::Working);
        assert!(change(&machine), "{name}");
        assert_eq!(is_left_out(part, &cfg, &machine), left_out, "{name}");

        // Without the password nothing changes, and nothing is decided.
        if !matches!(part, Dns) {
            let machine = Machine::new();
            machine.put_in(part, State::Working);
            machine.services.lock().unwrap().refuses = true;
            assert!(!change(&machine), "{name}");
            assert!(!machine.path_exists(&machine.home_dir().join(DECLINED)));
        }
    }
}

fn mode(machine: &Machine, mode: VpnMode) -> bool {
    apply_vpn_mode_with_env(mode, &AegisConfig::default(), true, machine).success
}

fn connect(machine: &Machine, on: bool) -> bool {
    set_vpn_active_with_env(on, &AegisConfig::default(), true, machine).success
}

fn firewall(machine: &Machine, verb: &str) -> bool {
    control_opensnitch_service_with_env(verb, true, machine).success
}

fn service(machine: &Machine, unit: &str) -> bool {
    let (scope, action) = (ServiceScope::System, ServiceAction::DisableNow);
    control_service_with_env(unit, scope, action, true, machine).success
}

fn dns(machine: &Machine, mode: DnsMode) -> bool {
    let settings = DnsResolutionSettings {
        mode,
        ..Default::default()
    };
    let cfg = AegisConfig::default();
    let done = apply_dns_resolution_with_env(&settings, &cfg, true, machine).success;
    machine.set(BLOCKY, mode == DnsMode::Blocky, mode == DnsMode::Blocky);
    done
}

#[test]
fn turning_it_on_again_watches_it_again() {
    let machine = Machine::new();
    let cfg = AegisConfig::default();
    leave_out(&[Dns, Vpn, Firewall, Audit], &cfg, &machine);
    assert!(mode(&machine, VpnMode::GlobalAlwaysOn));
    assert!(firewall(&machine, "enable"));
    assert!(dns(&machine, DnsMode::DirectDot));
    for (part, checks, _) in PARTS {
        machine.put_in(part, State::Off);
        assert!(needs_review(machine.status(checks[0])), "{part:?}");
    }
}

#[test]
fn letting_through_what_nobody_answers_can_be_chosen() {
    let machine = Machine::new();
    machine.put_in(Firewall, State::Working);
    let read =
        || parse_opensnitch_settings(&machine.read_file(Path::new(FIREWALL_CONFIG)).unwrap());
    let answer = |action| {
        let mut settings = read();
        settings.default_action = action;
        assert!(apply_opensnitch_settings_with_env(&settings, true, &machine).success);
        machine.status("opensnitch-policy")
    };
    // That of its package is not a decision of anybody, even if something else is changed.
    assert_eq!(answer(OpenSnitchAction::Allow), Severity::Warn);
    assert_eq!(answer(OpenSnitchAction::Deny), Severity::Ok);
    assert_eq!(answer(OpenSnitchAction::Allow), Severity::NotApplicable);
    // The firewall itself is still watched.
    assert_eq!(machine.status("opensnitch-daemon"), Severity::Ok);
    machine.put_in(Firewall, State::Broken);
    assert_eq!(machine.status("opensnitch-daemon"), Severity::Critical);
}

#[test]
fn the_rules_of_auditd_can_be_removed() {
    let (machine, cfg) = (Machine::new(), AegisConfig::default());
    assert!(!is_left_out(Audit, &cfg, &machine));
    assert!(install_auditd_rules_with_env(true, &machine).success);
    assert!(uninstall_auditd_rules_with_env(true, &machine).success);
    assert!(is_left_out(Audit, &cfg, &machine));
    assert!(install_auditd_rules_with_env(true, &machine).success);
    for file in [AUDIT_RULES, AUDIT_ACCOUNTS] {
        machine.remove_path(Path::new(file)).unwrap();
    }
    assert!(!is_left_out(Audit, &cfg, &machine));
}

#[test]
fn what_is_stopped_is_not_said_to_protect() {
    let machine = Machine::new();
    machine.put_in(Firewall, State::Working);
    assert_eq!(machine.status("opensnitch-policy"), Severity::Warn);
    machine.put(FIREWALL_CONFIG, r#"{"DefaultAction":"deny"}"#);
    assert_eq!(machine.status("opensnitch-policy"), Severity::Ok);
    machine.put_in(Firewall, State::Broken);
    machine.put(FIREWALL_CONFIG, r#"{"DefaultAction":"deny"}"#);
    assert_eq!(machine.status("opensnitch-daemon"), Severity::Critical);
    assert_eq!(machine.status("opensnitch-policy"), Severity::NotApplicable);
}

#[test]
fn turning_off_the_automatic_closing_of_vaults_is_a_choice() {
    let machine = Machine::new();
    machine.set("aegis-watchd.service", true, true);
    let state = |on: bool| {
        let json =
            format!(r#"{{"autolock_enabled":{on},"open_count":0,"total_apps":0,"vaults":[]}}"#);
        machine.put("/run/user/1000/vault-monitor.json", &json);
        machine.status("vault-autolock")
    };
    assert_eq!(state(true), Severity::Ok);
    assert_eq!(state(false), Severity::NotApplicable);
    // That the monitor itself stops is another thing.
    machine.set("aegis-watchd.service", false, true);
    assert_eq!(state(false), Severity::Warn);
}

#[test]
fn a_damaged_file_hides_nothing() {
    let machine = Machine::new();
    for text in ["", "{", r#"["vpn","nothing"]"#, r#"{"vpn":true}"#] {
        machine
            .write_file(&machine.home_dir().join(DECLINED), text, 0o600)
            .unwrap();
        assert!(needs_review(machine.status("warp-tunnel")), "{text}");
    }
}
