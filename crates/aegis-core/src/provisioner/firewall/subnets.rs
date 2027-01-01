//! Dynamic discovery of the container bridge subnet(s) used by Blocky / rootful Podman,
//! and firewall trust helpers so forwarded DNS traffic is never rejected.
use crate::distro::DistroProfile;
use crate::dns_config::pause::BLOCKY_QUADLET;
use crate::env::SystemEnv;
use crate::model::InboundFirewall;
use crate::system::checked;
use anyhow::Result;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Discovers the bridge subnet(s) used by rootful Podman (and Blocky) without hardcoding ranges.
/// Falls back to `fallback` only if neither Podman nor the bridge interface reports any subnet.
pub(crate) fn container_subnets(env: &dyn SystemEnv, fallback: &[String]) -> Vec<String> {
    let Some(network) = blocky_network_name(env) else {
        return Vec::new();
    };
    let mut iface = String::from("podman0");
    let config_path = format!("/etc/containers/networks/{network}.json");
    if let Ok(raw) = env.read_file(Path::new(&config_path)) {
        let (subnets, found_iface) = parse_podman_network_json(&raw);
        if let Some(name) = found_iface {
            iface = name;
        }
        if !subnets.is_empty() {
            return subnets;
        }
    }
    if env.uid() == 0
        && let Ok(out) = env.run_cmd("podman", &["network", "inspect", &network])
        && out.success
    {
        let (subnets, found_iface) = parse_podman_network_json(&out.stdout);
        if let Some(name) = found_iface {
            iface = name;
        }
        if !subnets.is_empty() {
            return subnets;
        }
    }
    if is_safe_iface(&iface)
        && let Ok(out) = env.run_cmd("ip", &["-o", "addr", "show", "dev", &iface])
        && out.success
    {
        let subnets = parse_ip_addr_subnets(&out.stdout);
        if !subnets.is_empty() {
            return subnets;
        }
    }
    fallback
        .iter()
        .filter_map(|cidr| normalize_container_cidr(cidr))
        .collect()
}

/// Ensures Podman's dynamically discovered container subnet(s) are allowed to forward through the
/// active inbound firewall (both immediately and across reboots) so Blocky keeps upstream DNS egress.
pub(crate) fn trust_container_subnets(env: &dyn SystemEnv, fallback: &[String]) -> Result<()> {
    let subnets = container_subnets(env, fallback);
    if subnets.is_empty() {
        return Ok(());
    }
    let platform = crate::platform::detect_platform_with_env(env);
    match DistroProfile::for_platform(&platform).inbound_firewall {
        InboundFirewall::Firewalld if env.service_is_active("firewalld.service", false) => {
            for src in &subnets {
                trust_firewalld_source(env, src, false)?;
                trust_firewalld_source(env, src, true)?;
            }
        }
        InboundFirewall::Ufw if env.service_is_active("ufw.service", false) => {
            for src in &subnets {
                checked(env, "ufw", &["allow", "from", src])?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn trust_firewalld_source(env: &dyn SystemEnv, src: &str, permanent: bool) -> Result<()> {
    let list_args: &[&str] = if permanent {
        &["--permanent", "--zone=trusted", "--list-sources"]
    } else {
        &["--zone=trusted", "--list-sources"]
    };
    if env
        .run_cmd("firewall-cmd", list_args)
        .is_ok_and(|out| out.success && out.stdout.split_whitespace().any(|s| s == src))
    {
        return Ok(());
    }
    let add = format!("--add-source={src}");
    let add_args: &[&str] = if permanent {
        &["--permanent", "--zone=trusted", &add]
    } else {
        &["--zone=trusted", &add]
    };
    let out = env.run_cmd("firewall-cmd", add_args)?;
    if out.success {
        return Ok(());
    }
    if out.stderr.contains("ZONE_CONFLICT") {
        let change = format!("--change-source={src}");
        let change_args: &[&str] = if permanent {
            &["--permanent", "--zone=trusted", &change]
        } else {
            &["--zone=trusted", &change]
        };
        return checked(env, "firewall-cmd", change_args);
    }
    checked(env, "firewall-cmd", add_args)
}

fn blocky_network_name(env: &dyn SystemEnv) -> Option<String> {
    let Ok(unit) = env.read_file(Path::new(BLOCKY_QUADLET)) else {
        return Some("podman".into());
    };
    let mut in_container = false;
    for raw in unit.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_container = line == "[Container]";
            continue;
        }
        if !in_container {
            continue;
        }
        if let Some(value) = line.strip_prefix("Network=") {
            let name = value.trim().split(':').next().unwrap_or("").trim();
            if name.is_empty() || name == "bridge" {
                return Some("podman".into());
            }
            if matches!(name, "host" | "none" | "private")
                || name.starts_with("slirp4netns")
                || name.starts_with("pasta")
                || name.starts_with("container")
                || name.starts_with("ns")
            {
                return None;
            }
            if is_safe_iface(name) {
                return Some(name.into());
            }
        }
    }
    Some("podman".into())
}

fn is_safe_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_podman_network_json(raw: &str) -> (Vec<String>, Option<String>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (Vec::new(), None);
    };
    let items: &[serde_json::Value] = match &val {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(_) => std::slice::from_ref(&val),
        _ => return (Vec::new(), None),
    };
    let mut subnets = Vec::new();
    let mut iface = None;
    for item in items {
        if iface.is_none()
            && let Some(name) = item.get("network_interface").and_then(|v| v.as_str())
            && is_safe_iface(name)
        {
            iface = Some(name.to_owned());
        }
        let Some(arr) = item.get("subnets").and_then(|v| v.as_array()) else {
            continue;
        };
        for entry in arr {
            if let Some(text) = entry.get("subnet").and_then(|v| v.as_str())
                && let Some(cidr) = normalize_container_cidr(text)
                && !subnets.contains(&cidr)
            {
                subnets.push(cidr);
            }
        }
    }
    (subnets, iface)
}

fn parse_ip_addr_subnets(stdout: &str) -> Vec<String> {
    let mut subnets = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if !tokens
            .windows(2)
            .any(|pair| pair[0] == "scope" && pair[1] == "global")
        {
            continue;
        }
        for pair in tokens.windows(2) {
            if matches!(pair[0], "inet" | "inet6")
                && let Some(cidr) = normalize_container_cidr(pair[1])
                && !subnets.contains(&cidr)
            {
                subnets.push(cidr);
            }
        }
    }
    subnets
}

/// Validates and normalizes a container bridge CIDR, rejecting non-private or overly broad ranges.
fn normalize_container_cidr(text: &str) -> Option<String> {
    let (addr_str, prefix_str) = text.trim().split_once('/')?;
    let addr: IpAddr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    match addr {
        IpAddr::V4(v4) => {
            if !(8..=32).contains(&prefix) {
                return None;
            }
            let mask = !0u32 << (32 - prefix);
            let net = Ipv4Addr::from(u32::from(v4) & mask);
            let [a, b, _, _] = net.octets();
            let private = a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b));
            private.then(|| format!("{net}/{prefix}"))
        }
        IpAddr::V6(v6) => {
            if !(16..=128).contains(&prefix) {
                return None;
            }
            let mask = !0u128 << (128 - prefix);
            let net = Ipv6Addr::from(u128::from(v6) & mask);
            let ula = (net.segments()[0] & 0xfe00) == 0xfc00;
            ula.then(|| format!("{net}/{prefix}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;
    use crate::sys::CmdOutput;
    use std::path::PathBuf;
    use std::sync::Mutex;

    struct FakeNetEnv {
        inner: ChrootFsEnv,
        uid: u32,
        podman_json: Option<String>,
        ip_addr_out: Option<String>,
        firewalld_active: bool,
        firewalld_sources_run: Mutex<Vec<String>>,
        firewalld_sources_perm: Mutex<Vec<String>>,
        calls: Mutex<Vec<String>>,
    }

    impl SystemEnv for FakeNetEnv {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn home_dir(&self) -> PathBuf {
            self.inner.home_dir()
        }
        fn uid(&self) -> u32 {
            self.uid
        }
        fn env_var(&self, key: &str) -> Option<String> {
            self.inner.env_var(key)
        }
        fn command_exists(&self, program: &str) -> bool {
            self.inner.command_exists(program)
        }
        fn service_is_active(&self, unit: &str, _user: bool) -> bool {
            unit == "firewalld.service" && self.firewalld_active
        }
        fn http_request(&self, addr: &str, method: &str, path: &str) -> Result<(u16, String)> {
            self.inner.http_request(addr, method, path)
        }
        fn run_cmd(&self, cmd: &str, args: &[&str]) -> Result<CmdOutput> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{cmd} {}", args.join(" ")));
            if cmd == "podman" && args.starts_with(&["network", "inspect"]) {
                return Ok(match &self.podman_json {
                    Some(json) => CmdOutput {
                        success: true,
                        code: 0,
                        stdout: json.clone(),
                        stderr: String::new(),
                    },
                    None => CmdOutput {
                        success: false,
                        code: 1,
                        stdout: String::new(),
                        stderr: "not found".into(),
                    },
                });
            }
            if cmd == "ip" && args.starts_with(&["-o", "addr", "show"]) {
                return Ok(match &self.ip_addr_out {
                    Some(out) => CmdOutput {
                        success: true,
                        code: 0,
                        stdout: out.clone(),
                        stderr: String::new(),
                    },
                    None => CmdOutput {
                        success: false,
                        code: 1,
                        stdout: String::new(),
                        stderr: "does not exist".into(),
                    },
                });
            }
            if cmd == "firewall-cmd" {
                let target = if args.contains(&"--permanent") {
                    &self.firewalld_sources_perm
                } else {
                    &self.firewalld_sources_run
                };
                if args.contains(&"--list-sources") {
                    return Ok(CmdOutput {
                        success: true,
                        code: 0,
                        stdout: target.lock().unwrap().join(" "),
                        stderr: String::new(),
                    });
                }
                for a in args {
                    if let Some(src) = a.strip_prefix("--add-source=") {
                        target.lock().unwrap().push(src.into());
                    }
                }
                return Ok(CmdOutput {
                    success: true,
                    code: 0,
                    stdout: "success\n".into(),
                    stderr: String::new(),
                });
            }
            self.inner.run_cmd(cmd, args)
        }
    }

    #[test]
    fn discovers_podman_subnets_dynamically_and_trusts_them_in_firewalld() {
        let dir = tempfile::tempdir().unwrap();
        let inner = ChrootFsEnv::new(dir.path().into(), true, None);
        inner
            .write_file(
                Path::new("/etc/os-release"),
                "ID=fedora\nVARIANT_ID=kinoite\nVERSION_ID=45\n",
                0o644,
            )
            .unwrap();
        let env = FakeNetEnv {
            inner,
            uid: 0,
            podman_json: Some(
                r#"[{"network_interface":"podman0","subnets":[{"subnet":"10.99.0.0/16","gateway":"10.99.0.1"},{"subnet":"fd42:1234::/64"}]}]"#
                    .into(),
            ),
            ip_addr_out: None,
            firewalld_active: true,
            firewalld_sources_run: Mutex::new(Vec::new()),
            firewalld_sources_perm: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        };
        let fallback = vec!["10.88.0.0/16".into()];
        assert_eq!(
            container_subnets(&env, &fallback),
            vec!["10.99.0.0/16", "fd42:1234::/64"]
        );
        trust_container_subnets(&env, &fallback).unwrap();
        let calls = env.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .any(|c| c == "firewall-cmd --zone=trusted --add-source=10.99.0.0/16")
        );
        assert!(
            calls
                .iter()
                .any(|c| c == "firewall-cmd --permanent --zone=trusted --add-source=10.99.0.0/16")
        );
        assert!(
            calls
                .iter()
                .any(|c| c == "firewall-cmd --zone=trusted --add-source=fd42:1234::/64")
        );
    }

    #[test]
    fn non_root_reads_live_bridge_and_masks_host_bits() {
        let dir = tempfile::tempdir().unwrap();
        let env = FakeNetEnv {
            inner: ChrootFsEnv::new(dir.path().into(), true, None),
            uid: 1000,
            podman_json: Some(r#"[{"subnets":[{"subnet":"10.77.0.0/16"}]}]"#.into()),
            ip_addr_out: Some(
                "5: podman0    inet 172.24.0.1/16 brd 172.24.255.255 scope global podman0\n\
                 5: podman0    inet6 fe80::1/64 scope link\n\
                 5: podman0    inet6 fd12:3456::1/64 scope global\n"
                    .into(),
            ),
            firewalld_active: false,
            firewalld_sources_run: Mutex::new(Vec::new()),
            firewalld_sources_perm: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        };
        assert_eq!(
            container_subnets(&env, &["10.88.0.0/16".into()]),
            vec!["172.24.0.0/16", "fd12:3456::/64"]
        );
    }

    #[test]
    fn reads_custom_network_from_blocky_quadlet_and_network_json() {
        let dir = tempfile::tempdir().unwrap();
        let inner = ChrootFsEnv::new(dir.path().into(), true, None);
        inner
            .write_file(
                Path::new(BLOCKY_QUADLET),
                "[Container]\nImage=ghcr.io/0xerr0r/blocky:v0.29.0\nNetwork=dns-net\n",
                0o644,
            )
            .unwrap();
        inner
            .write_file(
                Path::new("/etc/containers/networks/dns-net.json"),
                r#"{"network_interface":"podman1","subnets":[{"subnet":"10.120.0.0/24"}]}"#,
                0o644,
            )
            .unwrap();
        let env = FakeNetEnv {
            inner,
            uid: 1000,
            podman_json: None,
            ip_addr_out: None,
            firewalld_active: false,
            firewalld_sources_run: Mutex::new(Vec::new()),
            firewalld_sources_perm: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        };
        assert_eq!(
            container_subnets(&env, &["10.88.0.0/16".into()]),
            vec!["10.120.0.0/24"]
        );
    }

    #[test]
    fn rejects_public_or_broad_cidrs() {
        assert_eq!(normalize_container_cidr("0.0.0.0/0"), None);
        assert_eq!(normalize_container_cidr("8.8.8.0/24"), None);
        assert_eq!(normalize_container_cidr("127.0.0.1/8"), None);
        assert_eq!(
            normalize_container_cidr("10.88.0.1/16"),
            Some("10.88.0.0/16".into())
        );
        assert_eq!(
            normalize_container_cidr("fd00:1::5/64"),
            Some("fd00:1::/64".into())
        );
    }
}
