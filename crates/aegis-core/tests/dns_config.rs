use aegis_core::config::AegisConfig;
use aegis_core::dns_config::{
    DnsMode, DnsProtocol, DnsProvider, DnsSettings, FilterLevel, apply_dns_settings_with_env,
    inspect_dns_state_with_env, render_blocky_config, render_resolved_dropin,
};
use aegis_core::env::SystemEnv;
use aegis_core::sys::CmdOutput;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct MockDnsEnv {
    root: PathBuf,
    blocky_active: AtomicBool,
    resolved_active: AtomicBool,
    blocking_enabled: AtomicBool,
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
        }
    }

    fn set_blocky_active(&self, active: bool) {
        self.blocky_active.store(active, Ordering::Relaxed);
    }

    fn set_blocking_enabled(&self, enabled: bool) {
        self.blocking_enabled.store(enabled, Ordering::Relaxed);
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

    fn run_cmd(&self, _program: &str, _args: &[&str]) -> Result<CmdOutput> {
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout: String::new(),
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

    fn http_request(&self, _addr: &str, _method: &str, path: &str) -> Result<(u16, String)> {
        if path == "/api/blocking/status" && self.blocky_active.load(Ordering::Relaxed) {
            let enabled = self.blocking_enabled.load(Ordering::Relaxed);
            return Ok((200, format!(r#"{{"enabled":{enabled}}}"#)));
        }
        anyhow::bail!("mock http endpoint unavailable")
    }
}

#[test]
fn render_blocky_config_covers_protocols_providers_and_filter_levels() {
    let cfg = AegisConfig::default();

    // 1. Default Quad9 + DNS4EU, DoH+DoT, ProPlus
    let s1 = DnsSettings {
        mode: DnsMode::Blocky,
        protocol: DnsProtocol::DohAndDot,
        provider: DnsProvider::Quad9AndDns4Eu,
        filter_level: FilterLevel::ProPlus,
        log_privacy: false,
        ede_enabled: true,
    };
    let y1 = render_blocky_config(&s1, &cfg);
    assert!(y1.contains("ports:\n  dns: 5354\n  http: 4000"));
    assert!(y1.contains("connectIPVersion: v4"));
    assert!(y1.contains("upstreams:\n  init:\n    strategy: fast\n  strategy: parallel_best"));
    assert!(y1.contains("  groups:\n    default:\n      - https://dns.quad9.net/dns-query"));
    assert!(y1.contains("caching:\n  minTime: 5m"));
    assert!(y1.contains("ede:\n  enable: true"));
    assert!(
        y1.contains("log:\n  level: info\n  format: text\n  timestamp: true\n  privacy: false")
    );
    assert!(y1.contains("https://dns.quad9.net/dns-query"));
    assert!(y1.contains("tcp-tls:dns.quad9.net:853"));
    assert!(y1.contains("https://protective.joindns4.eu/dns-query"));
    assert!(y1.contains("tcp-tls:protective.joindns4.eu:853"));
    assert!(y1.contains("pro.plus-onlydomains.txt"));
    assert!(y1.contains("tif-onlydomains.txt"));
    assert!(y1.contains("/app/allowlist.txt"));
    assert!(y1.contains("privacy: false"));

    // 2. DoH only + Cloudflare Security + SecurityOnly + privacy=true
    let s2 = DnsSettings {
        mode: DnsMode::Blocky,
        protocol: DnsProtocol::DohOnly,
        provider: DnsProvider::CloudflareSecurity,
        filter_level: FilterLevel::SecurityOnly,
        log_privacy: true,
        ede_enabled: true,
    };
    let y2 = render_blocky_config(&s2, &cfg);
    let upstreams_only = y2.split("bootstrapDns:").next().unwrap();
    assert!(upstreams_only.contains("https://security.cloudflare-dns.com/dns-query"));
    assert!(!upstreams_only.contains("tcp-tls:"));
    assert!(y2.contains("tif-onlydomains.txt"));
    assert!(!y2.contains("pro.plus-onlydomains.txt"));
    assert!(y2.contains("privacy: true"));

    // 3. DoT only + Digitale Gesellschaft + Off (no blocking denylists)
    let s3 = DnsSettings {
        mode: DnsMode::Blocky,
        protocol: DnsProtocol::DotOnly,
        provider: DnsProvider::DigitaleGesellschaft,
        filter_level: FilterLevel::Off,
        log_privacy: false,
        ede_enabled: true,
    };
    let y3 = render_blocky_config(&s3, &cfg);
    let upstreams_only = y3.split("bootstrapDns:").next().unwrap();
    assert!(!upstreams_only.contains("https://"));
    assert!(upstreams_only.contains("tcp-tls:dns.digitale-gesellschaft.ch:853"));
    assert!(!y3.contains("onlydomains.txt"));
    assert!(!y3.contains("denylists:"));

    // 4. AdGuard + Ultimate
    let s4 = DnsSettings {
        mode: DnsMode::Blocky,
        protocol: DnsProtocol::DohAndDot,
        provider: DnsProvider::AdGuardDns,
        filter_level: FilterLevel::Ultimate,
        log_privacy: true,
        ede_enabled: true,
    };
    let y4 = render_blocky_config(&s4, &cfg);
    assert!(y4.contains("https://dns.adguard-dns.com/dns-query"));
    assert!(y4.contains("ultimate-onlydomains.txt"));
    assert!(y4.contains("tif-onlydomains.txt"));
}

#[test]
fn render_resolved_dropin_handles_all_three_modes() {
    let cfg = AegisConfig::default();

    let blocky = DnsSettings {
        mode: DnsMode::Blocky,
        ..DnsSettings::default()
    };
    let r_blocky = render_resolved_dropin(&blocky, &cfg).expect("blocky dropin");
    assert!(r_blocky.contains("DNS=127.0.0.1:5354"));
    assert!(r_blocky.contains("DNSSEC=no"));
    assert!(!r_blocky.contains("DNSOverTLS=yes"));

    let direct = DnsSettings {
        mode: DnsMode::DirectDot,
        provider: DnsProvider::CloudflareSecurity,
        ..DnsSettings::default()
    };
    let r_direct = render_resolved_dropin(&direct, &cfg).expect("direct-dot dropin");
    assert!(r_direct.contains("DNSOverTLS=yes"));
    assert!(r_direct.contains("1.1.1.2#security.cloudflare-dns.com"));
    assert!(r_direct.contains("1.0.0.2#security.cloudflare-dns.com"));

    let dhcp = DnsSettings {
        mode: DnsMode::SystemDhcp,
        ..DnsSettings::default()
    };
    assert!(render_resolved_dropin(&dhcp, &cfg).is_none());
}

#[test]
fn apply_and_inspect_roundtrip_across_all_modes_and_filter_levels() {
    let cfg = AegisConfig::default();
    let env = MockDnsEnv::new("roundtrip");

    // Step 1: Apply Blocky with DoH-only, Quad9, Normal filter, log_privacy=true
    let target_blocky = DnsSettings {
        mode: DnsMode::Blocky,
        protocol: DnsProtocol::DohOnly,
        provider: DnsProvider::Quad9,
        filter_level: FilterLevel::Normal,
        log_privacy: true,
        ede_enabled: true,
    };
    let outcome = apply_dns_settings_with_env(&target_blocky, &cfg, false, &env);
    assert!(outcome.success, "apply blocky failed: {}", outcome.message);
    env.set_blocky_active(true);
    env.set_blocking_enabled(true);

    let state = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(state.settings.mode, DnsMode::Blocky);
    assert_eq!(state.settings.protocol, DnsProtocol::DohOnly);
    assert_eq!(state.settings.provider, DnsProvider::Quad9);
    assert_eq!(state.settings.filter_level, FilterLevel::Normal);
    assert!(state.settings.log_privacy);
    assert!(state.blocky_service_active);
    assert_eq!(state.blocky_blocking_enabled, Some(true));
    assert_eq!(state.active_resolved_dns, "127.0.0.1:5354");
    assert!(env.path_exists(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf")));

    // Step 2: Transition cleanly to Direct DoT (Blocky disabled, Cloudflare Security)
    let target_direct = DnsSettings {
        mode: DnsMode::DirectDot,
        protocol: DnsProtocol::DotOnly,
        provider: DnsProvider::CloudflareSecurity,
        filter_level: FilterLevel::Light,
        log_privacy: false,
        ede_enabled: true,
    };
    let outcome = apply_dns_settings_with_env(&target_direct, &cfg, false, &env);
    assert!(
        outcome.success,
        "apply direct-dot failed: {}",
        outcome.message
    );
    env.set_blocky_active(false);

    let state = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(state.settings.mode, DnsMode::DirectDot);
    assert_eq!(state.settings.provider, DnsProvider::CloudflareSecurity);
    assert!(!state.blocky_service_active);
    assert_eq!(state.blocky_blocking_enabled, None);
    assert!(
        state
            .active_resolved_dns
            .contains("1.1.1.2#security.cloudflare-dns.com")
    );

    // Step 3: Transition to System DHCP (drop-ins removed so router/ISP DNS takes over)
    let target_dhcp = DnsSettings {
        mode: DnsMode::SystemDhcp,
        protocol: DnsProtocol::DohAndDot,
        provider: DnsProvider::Quad9AndDns4Eu,
        filter_level: FilterLevel::Off,
        log_privacy: false,
        ede_enabled: true,
    };
    let outcome = apply_dns_settings_with_env(&target_dhcp, &cfg, false, &env);
    assert!(outcome.success, "apply dhcp failed: {}", outcome.message);

    assert!(!env.path_exists(Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf")));
    assert!(!env.path_exists(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf")));

    let state = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(state.settings.mode, DnsMode::SystemDhcp);
    assert_eq!(state.active_resolved_dns, "DHCP / Automatic");

    // Step 4: Re-enable Blocky with Pro filter + Digitale Gesellschaft + DoT only
    let target_re_enable = DnsSettings {
        mode: DnsMode::Blocky,
        protocol: DnsProtocol::DotOnly,
        provider: DnsProvider::DigitaleGesellschaft,
        filter_level: FilterLevel::Pro,
        log_privacy: false,
        ede_enabled: true,
    };
    let outcome = apply_dns_settings_with_env(&target_re_enable, &cfg, false, &env);
    assert!(outcome.success);
    env.set_blocky_active(true);
    env.set_blocking_enabled(false); // simulate paused state

    let state = inspect_dns_state_with_env(&cfg, &env);
    assert_eq!(state.settings.mode, DnsMode::Blocky);
    assert_eq!(state.settings.protocol, DnsProtocol::DotOnly);
    assert_eq!(state.settings.provider, DnsProvider::DigitaleGesellschaft);
    assert_eq!(state.settings.filter_level, FilterLevel::Pro);
    assert_eq!(state.blocky_blocking_enabled, Some(false));
}
