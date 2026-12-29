use aegis_core::config::AegisConfig;
use aegis_core::dns_config::{
    BlockyStatus, CuratedBlocklist, CuratedDnsProvider, CustomUpstream, DnsFilteringSettings,
    DnsMode, DnsProtocol, DnsResolutionSettings, DnsSettings, DnsUpstream, allow_domain_with_env,
    apply_dns_filtering_with_env, apply_dns_resolution_with_env, apply_dns_settings_with_env,
    inspect_dns_state_with_env, render_blocky_config, render_resolved_dropin,
};
use aegis_core::env::SystemEnv;
use aegis_core::model::Severity;
use aegis_core::platform::detect_platform_with_env;
use aegis_core::shields::{Shield, network_dns::NetworkDnsShield};
use aegis_core::sys::CmdOutput;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct MockDnsEnv {
    root: PathBuf,
    blocky_active: AtomicBool,
    resolved_active: AtomicBool,
    blocking_enabled: AtomicBool,
    auto_enable_secs: AtomicU64,
    resolvectl_out: Mutex<String>,
    journal_out: Mutex<String>,
}

impl MockDnsEnv {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("aegis-dns-test-{name}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create test sysroot");
        Self {
            root,
            blocky_active: AtomicBool::new(false),
            resolved_active: AtomicBool::new(true),
            blocking_enabled: AtomicBool::new(true),
            auto_enable_secs: AtomicU64::new(0),
            resolvectl_out: Mutex::new("Global: 127.0.0.1:5354\nLink 2 (enp7s0):\n".into()),
            journal_out: Mutex::new(String::new()),
        }
    }

    fn set_blocky_active(&self, active: bool) {
        self.blocky_active.store(active, Ordering::Relaxed);
    }

    fn set_blocking_enabled(&self, enabled: bool) {
        self.blocking_enabled.store(enabled, Ordering::Relaxed);
    }

    fn set_auto_enable_secs(&self, secs: u64) {
        self.auto_enable_secs.store(secs, Ordering::Relaxed);
    }

    fn set_resolvectl(&self, text: &str) {
        *self.resolvectl_out.lock().unwrap() = text.to_string();
    }

    fn set_journal(&self, text: &str) {
        *self.journal_out.lock().unwrap() = text.to_string();
    }
}

impl Drop for MockDnsEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl SystemEnv for MockDnsEnv {
    fn root(&self) -> &Path {
        &self.root
    }

    fn home_dir(&self) -> PathBuf {
        self.root.join("home/tester")
    }

    fn uid(&self) -> u32 {
        1000
    }

    fn env_var(&self, _key: &str) -> Option<String> {
        None
    }

    fn command_exists(&self, _program: &str) -> bool {
        true
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        let stdout = match (program, args.first().copied()) {
            ("resolvectl", Some("dns")) => self.resolvectl_out.lock().unwrap().clone(),
            ("journalctl", _) => self.journal_out.lock().unwrap().clone(),
            _ => String::new(),
        };
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout,
            stderr: String::new(),
        })
    }

    fn run_privileged(
        &self,
        _program: &str,
        _args: &[&str],
        _prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn service_is_active(&self, unit: &str, _user: bool) -> bool {
        match unit {
            "blocky.service" => self.blocky_active.load(Ordering::Relaxed),
            "systemd-resolved.service" => self.resolved_active.load(Ordering::Relaxed),
            _ => false,
        }
    }

    fn http_request(&self, _addr: &str, method: &str, path: &str) -> Result<(u16, String)> {
        if !self.blocky_active.load(Ordering::Relaxed) {
            anyhow::bail!("mock blocky inactive");
        }
        if method == "GET" && path == "/api/blocking/status" {
            let enabled = self.blocking_enabled.load(Ordering::Relaxed);
            let secs = self.auto_enable_secs.load(Ordering::Relaxed);
            return Ok((
                200,
                format!(r#"{{"enabled":{enabled},"autoEnableInSec":{secs},"disabledGroups":[]}}"#),
            ));
        }
        if method == "POST" && path == "/api/lists/refresh" {
            return Ok((200, "OK".into()));
        }
        anyhow::bail!("mock http endpoint unavailable")
    }
}

#[test]
fn render_blocky_config_covers_providers_filtering_and_custom_lists() {
    let cfg = AegisConfig::default();

    // 1. Default Quad9 + DNS4EU, DoH+DoT, HaGeZi Pro++ + TIF
    let s1 = DnsSettings::default();
    let y1 = render_blocky_config(&s1, &cfg);
    assert!(y1.contains("ports:\n  dns: 5354\n  http: 127.0.0.1:4000"));
    assert!(y1.contains("connectIPVersion: v4"));
    assert!(y1.contains("https://dns.quad9.net/dns-query"));
    assert!(y1.contains("tcp-tls:dns.quad9.net:853"));
    assert!(y1.contains("https://protective.joindns4.eu/dns-query"));
    assert!(y1.contains("tcp-tls:protective.joindns4.eu:853"));
    assert!(y1.contains("wildcard/pro.plus.txt"));
    assert!(y1.contains("wildcard/tif.txt"));
    assert!(
        !y1.contains("onlydomains"),
        "it would let the subdomains through"
    );
    assert!(y1.contains("/app/allowlist.txt"));
    assert!(y1.contains("privacy: false"));

    // 2. OISD Big without HaGeZi TIF + custom HTTPS list + manual denylist
    let s2 = DnsSettings {
        resolution: DnsResolutionSettings {
            mode: DnsMode::Blocky,
            protocol: DnsProtocol::DohOnly,
            upstream: DnsUpstream::single(CuratedDnsProvider::CloudflareSecurity),
            log_privacy: true,
            ede_enabled: false,
        },
        filtering: DnsFilteringSettings {
            enabled: true,
            curated: Some(CuratedBlocklist::OisdBig),
            threat_intel: false,
            custom_lists: vec!["https://example.org/custom-list.txt".into()],
            allowlist: vec!["ok.example.org".into()],
            manual_denylist: vec!["ads.bad.org".into()],
        },
    };
    let y2 = render_blocky_config(&s2, &cfg);
    let upstreams_only = y2.split("bootstrapDns:").next().unwrap();
    assert!(upstreams_only.contains("https://security.cloudflare-dns.com/dns-query"));
    assert!(!upstreams_only.contains("tcp-tls:"));
    assert!(y2.contains("https://big.oisd.nl/domainswild\n"));
    assert!(!y2.contains("wildcard/tif.txt"));
    assert!(y2.contains("https://example.org/custom-list.txt"));
    assert!(y2.contains("    manual:\n      - |\n        *.ads.bad.org\n"));
    assert!(y2.contains("enable: false"));
    assert!(y2.contains("privacy: true"));

    // 3. Filtering disabled (remembers curated in metadata, but emits no denylists!)
    let mut s3 = s2.clone();
    s3.filtering.enabled = false;
    let y3 = render_blocky_config(&s3, &cfg);
    assert!(!y3.contains("denylists:"));
    assert!(!y3.contains("clientGroupsBlock:"));
}

#[test]
fn render_resolved_dropin_handles_all_three_modes_and_custom_dot() {
    let cfg = AegisConfig::default();

    let blocky = DnsSettings::default();
    let r_blocky = render_resolved_dropin(&blocky, &cfg).expect("blocky dropin");
    assert!(r_blocky.contains("DNS=127.0.0.1:5354"));
    assert!(r_blocky.contains("DNSSEC=no"));
    assert!(!r_blocky.contains("DNSOverTLS=yes"));

    let direct_custom = DnsSettings {
        resolution: DnsResolutionSettings {
            mode: DnsMode::DirectDot,
            upstream: DnsUpstream::Custom(CustomUpstream {
                doh_url: Some("https://dns.custom.org/dns-query".into()),
                dot_hostname: Some("dns.custom.org".into()),
                ipv4_addrs: vec!["9.9.9.11".into()],
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let r_direct = render_resolved_dropin(&direct_custom, &cfg).expect("direct-dot dropin");
    assert!(r_direct.contains("DNSOverTLS=yes"));
    assert!(r_direct.contains("9.9.9.11#dns.custom.org"));

    let mut dhcp = DnsSettings::default();
    dhcp.resolution.mode = DnsMode::SystemDhcp;
    assert!(render_resolved_dropin(&dhcp, &cfg).is_none());
}

#[test]
fn separate_resolution_and_filtering_updates_preserve_each_other() {
    let cfg = AegisConfig::default();
    let env = MockDnsEnv::new("separate");

    // Initial full apply: Blocky + Quad9 + OISD Big + custom list + allowlist + manual denylist
    let initial = DnsSettings {
        resolution: DnsResolutionSettings {
            mode: DnsMode::Blocky,
            protocol: DnsProtocol::DohAndDot,
            upstream: DnsUpstream::pair(
                CuratedDnsProvider::Quad9,
                CuratedDnsProvider::ControlDUnfiltered,
            ),
            log_privacy: false,
            ede_enabled: true,
        },
        filtering: DnsFilteringSettings {
            enabled: true,
            curated: Some(CuratedBlocklist::OisdBig),
            threat_intel: true,
            custom_lists: vec!["https://lists.example.org/block.txt".into()],
            allowlist: vec!["safe.example.org".into()],
            manual_denylist: vec!["telemetry.example.org".into()],
        },
    };
    let res = apply_dns_settings_with_env(&initial, &cfg, false, &env);
    assert!(res.success, "initial apply failed: {}", res.message);
    env.set_blocky_active(true);

    let st = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(st.settings, initial);

    // Update ONLY resolution (switch to DirectDot + Cloudflare Security) -> filtering MUST remain intact!
    let new_res = DnsResolutionSettings {
        mode: DnsMode::DirectDot,
        protocol: DnsProtocol::DotOnly,
        upstream: DnsUpstream::single(CuratedDnsProvider::CloudflareSecurity),
        log_privacy: true,
        ede_enabled: true,
    };
    let out = apply_dns_resolution_with_env(&new_res, &cfg, false, &env);
    assert!(out.success, "resolution apply failed: {}", out.message);
    env.set_blocky_active(false);
    env.set_resolvectl("Global: 1.1.1.2#security.cloudflare-dns.com\nLink 2 (enp7s0):\n");

    let st = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(st.settings.resolution.mode, DnsMode::DirectDot);
    assert_eq!(
        st.settings.resolution.upstream,
        DnsUpstream::single(CuratedDnsProvider::CloudflareSecurity)
    );
    assert_eq!(st.settings.filtering, initial.filtering);

    // Switch back to Blocky and update ONLY filtering: disable filtering while preserving preferences!
    let back_to_blocky = DnsResolutionSettings {
        mode: DnsMode::Blocky,
        protocol: DnsProtocol::DohOnly,
        upstream: DnsUpstream::single(CuratedDnsProvider::DigitaleGesellschaft),
        log_privacy: false,
        ede_enabled: true,
    };
    assert!(apply_dns_resolution_with_env(&back_to_blocky, &cfg, false, &env).success);
    env.set_blocky_active(true);
    env.set_resolvectl("Global: 127.0.0.1:5354\nLink 2 (enp7s0):\n");

    let mut disabled_flt = initial.filtering.clone();
    disabled_flt.enabled = false;
    disabled_flt.curated = Some(CuratedBlocklist::OneHostsLite);
    let out = apply_dns_filtering_with_env(&disabled_flt, &cfg, false, &env);
    assert!(out.success, "filtering apply failed: {}", out.message);

    let st = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(st.settings.resolution, back_to_blocky);
    assert!(!st.settings.filtering.enabled);
    assert_eq!(
        st.settings.filtering.curated,
        Some(CuratedBlocklist::OneHostsLite)
    );
    assert_eq!(
        st.settings.filtering.custom_lists,
        initial.filtering.custom_lists
    );
    assert_eq!(st.blocky_status(), BlockyStatus::Disabled);

    // 1-click allow_domain adds domain to allowlist.txt without altering resolution or other filtering fields
    let out = allow_domain_with_env("cdn.needed.org", &cfg, false, &env);
    assert!(out.success, "allow_domain failed: {}", out.message);
    let st = inspect_dns_state_with_env(&cfg, &env);
    assert!(
        st.settings
            .filtering
            .allowlist
            .contains(&"cdn.needed.org".to_string())
    );
    assert!(
        st.settings
            .filtering
            .allowlist
            .contains(&"safe.example.org".to_string())
    );
}

#[test]
fn shield_adapts_to_filtering_off_direct_dot_and_dhcp() {
    let cfg = AegisConfig::default();
    let shield = NetworkDnsShield;
    let env = MockDnsEnv::new("adaptive-shield");
    let platform = detect_platform_with_env(&env);

    // 1. Blocky active with filtering intentionally disabled => OK
    let mut no_filter = DnsSettings::default();
    no_filter.filtering.enabled = false;
    assert!(apply_dns_settings_with_env(&no_filter, &cfg, false, &env).success);
    env.set_blocky_active(true);
    env.set_resolvectl("Global: 127.0.0.1:5354\nLink 2 (enp7s0):\n");

    let report = shield.inspect_with_env(&cfg, &platform, &env);
    let blocky_chk = report
        .checks
        .iter()
        .find(|c| c.id == "blocky-status")
        .unwrap();
    let leaks_chk = report.checks.iter().find(|c| c.id == "dns-leaks").unwrap();
    assert_eq!(blocky_chk.status, Severity::Ok);
    assert!(blocky_chk.detail.contains("local filtering disabled"));
    assert_eq!(leaks_chk.status, Severity::Ok);

    // 2. Direct DoT active without leaks => OK (NOT Critical!)
    let direct = DnsResolutionSettings {
        mode: DnsMode::DirectDot,
        upstream: DnsUpstream::single(CuratedDnsProvider::Quad9),
        ..Default::default()
    };
    assert!(apply_dns_resolution_with_env(&direct, &cfg, false, &env).success);
    env.set_blocky_active(false);
    env.set_resolvectl(
        "Global: 9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net\nLink 2 (enp7s0):\n",
    );

    let report = shield.inspect_with_env(&cfg, &platform, &env);
    let blocky_chk = report
        .checks
        .iter()
        .find(|c| c.id == "blocky-status")
        .unwrap();
    let leaks_chk = report.checks.iter().find(|c| c.id == "dns-leaks").unwrap();
    assert_eq!(blocky_chk.status, Severity::Ok);
    assert_eq!(leaks_chk.status, Severity::Ok);

    // 3. Direct DoT with per-link ISP DNS leak => CRITICAL on dns-leaks
    env.set_resolvectl("Global: 9.9.9.9#dns.quad9.net\nLink 2 (enp7s0): 192.168.1.1\n");
    let report = shield.inspect_with_env(&cfg, &platform, &env);
    let leaks_chk = report.checks.iter().find(|c| c.id == "dns-leaks").unwrap();
    assert_eq!(leaks_chk.status, Severity::Critical);

    // 4. System DHCP => WARN (not Critical)
    let dhcp = DnsResolutionSettings {
        mode: DnsMode::SystemDhcp,
        ..Default::default()
    };
    assert!(apply_dns_resolution_with_env(&dhcp, &cfg, false, &env).success);
    let report = shield.inspect_with_env(&cfg, &platform, &env);
    let blocky_chk = report
        .checks
        .iter()
        .find(|c| c.id == "blocky-status")
        .unwrap();
    let leaks_chk = report.checks.iter().find(|c| c.id == "dns-leaks").unwrap();
    assert_eq!(blocky_chk.status, Severity::Warn);
    assert_eq!(leaks_chk.status, Severity::Warn);
}

#[test]
fn inspect_parses_pause_timer_recent_blocks_and_legacy_yaml() {
    let cfg = AegisConfig::default();
    let env = MockDnsEnv::new("legacy-and-runtime");

    // Legacy /etc/blocky/config.yml (without aegis-dns-meta)
    let legacy_yaml = r#"# Managed by Aegis DNS Manager (provider=cloudflare-security protocol=doh filter=pro)
ports:
  dns: 5354
  http: 4000
upstreams:
  groups:
    default:
      - https://security.cloudflare-dns.com/dns-query
bootstrapDns:
  - upstream: tcp-tls:security.cloudflare-dns.com:853
    ips:
      - 1.1.1.2
blocking:
  denylists:
    strict:
      - https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt
    security:
      - https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt
log:
  privacy: false
"#;
    env.write_file(Path::new("/etc/blocky/config.yml"), legacy_yaml, 0o644)
        .unwrap();
    env.write_file(
        Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"),
        "[Resolve]\nDNS=127.0.0.1:5354\n",
        0o644,
    )
    .unwrap();
    env.set_blocky_active(true);
    env.set_blocking_enabled(false);
    env.set_auto_enable_secs(240);
    env.set_journal(
        "2026-12-22T18:01:02+0100 host blocky[42]: question_name=tracker.example.org. response_reason=BLOCKED (curated: tracker.example.org)\n",
    );

    let st = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(st.settings.resolution.mode, DnsMode::Blocky);
    assert_eq!(st.settings.resolution.protocol, DnsProtocol::DohOnly);
    assert_eq!(
        st.settings.resolution.upstream,
        DnsUpstream::single(CuratedDnsProvider::CloudflareSecurity)
    );
    assert!(st.settings.filtering.enabled);
    assert_eq!(
        st.settings.filtering.curated,
        Some(CuratedBlocklist::HageziPro)
    );
    assert!(st.settings.filtering.threat_intel);
    assert_eq!(st.blocky_status(), BlockyStatus::Paused);
    assert_eq!(
        st.blocky_runtime
            .as_ref()
            .and_then(|r| r.auto_enable_in_secs),
        Some(240)
    );
    assert_eq!(st.recent_blocked.len(), 1);
    assert_eq!(st.recent_blocked[0].domain, "tracker.example.org");
    assert_eq!(st.recent_blocked[0].group.as_deref(), Some("curated"));
}
