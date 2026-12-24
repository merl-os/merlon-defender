use super::identify::{AppKey, AppKind, from_cgroup};
use super::{Connection, Route};
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::vpn_config::{VPN_CIDRS_CONF_PATH, parse_cidr_exceptions};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

/// Reads the open sockets. It keeps the program names already found, because asking for them
/// makes `ss` walk every process.
pub struct Sampler {
    interface: String,
    bypass_slice: String,
    programs: HashMap<String, String>,
    vpn_was_off: bool,
    /// Sockets opened before the VPN started. They keep the address of the local network.
    before_vpn: HashSet<String>,
}

struct Socket<'a> {
    local: IpAddr,
    peer: IpAddr,
    cgroup: &'a str,
    program: Option<&'a str>,
    /// Both ends and the unit, to recognize the same socket in another listing.
    id: String,
}

fn address(endpoint: &str) -> Option<IpAddr> {
    let (host, _) = endpoint.rsplit_once(':')?;
    let host = host.split('%').next()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Whether the address is on the internet and not on this computer or its local networks.
fn is_remote(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let carrier = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || carrier)
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast())
        }
    }
}

fn parse_socket(line: &str) -> Option<Socket<'_>> {
    let mut fields = line.split_whitespace().skip(4);
    let (local, peer) = (fields.next()?, fields.next()?);
    let cgroup = line.split_once(" cgroup:")?.1.split_whitespace().next()?;
    let program = line
        .split_once("users:((\"")
        .and_then(|(_, rest)| rest.split_once("\",pid="))
        .map(|(name, _)| name);
    Some(Socket {
        local: address(local)?,
        peer: address(peer).filter(|ip| is_remote(*ip))?,
        cgroup,
        program,
        id: format!("{cgroup} {local} {peer}"),
    })
}

fn contains(cidr: &str, ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip else { return false };
    let (net, bits) = cidr.split_once('/').unwrap_or((cidr, "32"));
    let (Ok(net), Ok(bits)) = (net.parse::<Ipv4Addr>(), bits.parse::<u32>()) else {
        return false;
    };
    let mask = u32::MAX.checked_shl(32 - bits.min(32)).unwrap_or(0);
    u32::from(net) & mask == u32::from(ip) & mask
}

impl Sampler {
    pub fn new(cfg: &AegisConfig) -> Self {
        Self {
            interface: cfg.warp_interface.clone(),
            bypass_slice: cfg.bypass_slice.clone(),
            programs: HashMap::new(),
            vpn_was_off: false,
            before_vpn: HashSet::new(),
        }
    }

    /// Addresses of the VPN interface. Empty while it is down.
    fn vpn_addresses(&self, env: &dyn SystemEnv) -> BTreeSet<IpAddr> {
        env.run_cmd("ip", &["-o", "addr", "show", "dev", &self.interface])
            .ok()
            .filter(|out| out.success)
            .map(|out| {
                out.stdout
                    .lines()
                    .filter_map(|line| {
                        let mut words = line.split_whitespace();
                        words.find(|w| *w == "inet" || *w == "inet6")?;
                        words.next()?.split('/').next()?.parse().ok()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `None` if the sockets could not be read.
    pub fn sample(&mut self, env: &dyn SystemEnv, now: i64) -> Option<Vec<Connection>> {
        let list = |options: &str| {
            env.run_cmd("ss", &[options, "--cgroup"])
                .ok()
                .filter(|out| out.success)
                .map(|out| out.stdout)
        };
        let text = list("-Htun")?;
        let sockets: Vec<_> = text.lines().filter_map(parse_socket).collect();

        let unnamed: BTreeSet<&str> = sockets
            .iter()
            .filter(|s| from_cgroup(s.cgroup).is_none())
            .map(|s| s.id.as_str())
            .collect();
        self.programs.retain(|id, _| unnamed.contains(id.as_str()));
        if unnamed.iter().any(|id| !self.programs.contains_key(*id)) {
            let detailed = list("-Htunp").unwrap_or_default();
            for socket in detailed.lines().filter_map(parse_socket) {
                if let Some(program) = socket.program
                    && unnamed.contains(socket.id.as_str())
                {
                    self.programs.insert(socket.id, program.into());
                }
            }
            // Processes of other users have no name here. Do not ask again for them.
            for id in &unnamed {
                self.programs.entry((*id).into()).or_default();
            }
        }

        let vpn = self.vpn_addresses(env);
        let open: HashSet<&str> = sockets.iter().map(|s| s.id.as_str()).collect();
        // The VPN may have started at any moment since the last sample.
        if vpn.is_empty() || self.vpn_was_off {
            self.before_vpn = open.iter().map(|id| (*id).to_string()).collect();
        } else {
            self.before_vpn.retain(|id| open.contains(id.as_str()));
        }
        self.vpn_was_off = vpn.is_empty();
        let cidrs = env
            .read_file(Path::new(VPN_CIDRS_CONF_PATH))
            .map(|text| parse_cidr_exceptions(&text))
            .unwrap_or_default();
        let connections = sockets
            .iter()
            .map(|socket| {
                let excluded = || {
                    socket.cgroup.split('/').any(|p| p == self.bypass_slice)
                        || cidrs.iter().any(|c| contains(&c.cidr, socket.peer))
                };
                Connection {
                    app: from_cgroup(socket.cgroup).unwrap_or_else(|| AppKey {
                        kind: AppKind::Program,
                        id: self.programs.get(&socket.id).cloned().unwrap_or_default(),
                    }),
                    peer: socket.peer,
                    route: if vpn.is_empty() {
                        Route::NoVpn
                    } else if excluded() {
                        // The firewall reroutes these, so the socket still shows the VPN address.
                        Route::Excluded
                    } else if vpn.contains(&socket.local) {
                        Route::Vpn
                    } else if self.before_vpn.contains(&socket.id) {
                        Route::NoVpn
                    } else {
                        Route::Outside
                    },
                    first: now,
                    last: now,
                }
            })
            .collect();
        Some(connections)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use std::path::PathBuf;
    use std::sync::Mutex;

    const APPS: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice";
    const TAB: &str = "app-org.kde.konsole-5866.scope/tab(74765).scope";

    struct Fake {
        vpn: bool,
        cidrs: &'static str,
        calls: Mutex<Vec<String>>,
    }

    impl SystemEnv for Fake {
        fn root(&self) -> &Path {
            Path::new("/")
        }
        fn home_dir(&self) -> PathBuf {
            "/home/u".into()
        }
        fn uid(&self) -> u32 {
            1000
        }
        fn env_var(&self, _: &str) -> Option<String> {
            None
        }
        fn read_file(&self, _: &Path) -> anyhow::Result<String> {
            Ok(self.cidrs.into())
        }
        fn command_exists(&self, _: &str) -> bool {
            true
        }
        fn run_privileged(&self, _: &str, _: &[&str], _: bool) -> anyhow::Result<CmdOutput> {
            unreachable!("reading sockets needs no privileges")
        }
        fn service_is_active(&self, _: &str, _: bool) -> bool {
            true
        }
        fn http_request(&self, _: &str, _: &str, _: &str) -> anyhow::Result<(u16, String)> {
            unreachable!("reading sockets needs no network")
        }
        fn run_cmd(&self, program: &str, args: &[&str]) -> anyhow::Result<CmdOutput> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{program} {}", args[0]));
            let users = if args[0].contains('p') {
                r#"users:(("claude",pid=74831,fd=20)) "#
            } else {
                ""
            };
            let stdout = match program {
                "ip" => {
                    "8: warp    inet 172.16.0.2/32 scope global warp\\  valid_lft forever\n".into()
                }
                _ => format!(
                    "tcp ESTAB 0 0 172.16.0.2:5000 192.0.2.10:443 {users}cgroup:{APPS}/{TAB}\n\
                     udp ESTAB 0 0 [::ffff:192.168.1.40]:7000 [::ffff:192.0.2.20]:443 cgroup:{APPS}/app-flatpak-org.test.App-1.scope\n\
                     tcp SYN-SENT 0 1 172.16.0.2:5001 192.0.2.30:443 cgroup:/user.slice/user-1000.slice/user@1000.service/vpnbypass.slice/qbittorrent.service/runtime\n\
                     udp ESTAB 0 0 192.168.1.40%enp7s0:68 192.168.1.1:67 cgroup:/system.slice/NetworkManager.service\n\
                     tcp UNCONN 0 0 127.0.0.1:5354 0.0.0.0:* cgroup:/system.slice/blocky.service\n\
                     tcp TIME-WAIT 0 0 172.16.0.2:5002 192.0.2.40:443\n"
                ),
            };
            Ok(CmdOutput {
                success: program != "ip" || self.vpn,
                code: 0,
                stdout,
                stderr: String::new(),
            })
        }
    }

    fn fake(vpn: bool, cidrs: &'static str) -> Fake {
        Fake {
            vpn,
            cidrs,
            calls: Mutex::default(),
        }
    }

    fn routes(env: &Fake) -> Vec<(String, Route)> {
        Sampler::new(&AegisConfig::default())
            .sample(env, 1)
            .unwrap()
            .into_iter()
            .map(|c| (c.app.id, c.route))
            .collect()
    }

    #[test]
    fn each_connection_gets_its_application_and_route() {
        assert_eq!(
            routes(&fake(true, "")),
            [
                ("claude".into(), Route::Vpn),
                ("org.test.App".into(), Route::Outside),
                ("qbittorrent".into(), Route::Excluded),
            ]
        );
        assert!(
            routes(&fake(false, ""))
                .iter()
                .all(|(_, route)| *route == Route::NoVpn)
        );
        // An address that the user excluded is not a leak.
        assert_eq!(routes(&fake(true, "192.0.2.20/30\n"))[1].1, Route::Excluded);
    }

    #[test]
    fn connections_from_before_the_vpn_are_not_a_leak() {
        let mut sampler = Sampler::new(&AegisConfig::default());
        let mut route = |vpn| sampler.sample(&fake(vpn, ""), 1).unwrap()[1].route;
        // Without an earlier sample, nothing says that the connection is older.
        assert_eq!(route(true), Route::Outside);
        assert_eq!(route(false), Route::NoVpn);
        assert_eq!(route(true), Route::NoVpn);
        assert_eq!(route(true), Route::NoVpn);
    }

    #[test]
    fn processes_are_listed_only_for_new_unnamed_sockets() {
        let env = fake(true, "");
        let mut sampler = Sampler::new(&AegisConfig::default());
        for now in 1..4 {
            assert_eq!(sampler.sample(&env, now).unwrap()[0].app.id, "claude");
        }
        let calls = env.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|c| *c == "ss -Htunp").count(), 1);
        assert_eq!(calls.iter().filter(|c| *c == "ss -Htun").count(), 3);
    }

    #[test]
    fn local_networks_are_left_out() {
        for ip in [
            "10.0.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "fe80::1",
            "fd00::1",
            "::1",
        ] {
            assert!(!is_remote(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["100.63.0.1", "100.128.0.1", "172.67.0.1", "2606:4700::1"] {
            assert!(is_remote(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn ranges_match_by_their_prefix() {
        let ip = "203.0.113.77".parse().unwrap();
        for (cidr, expected) in [
            ("203.0.113.0/24", true),
            ("203.0.113.77", true),
            ("203.0.112.0/24", false),
            ("0.0.0.0/0", true),
            ("nada", false),
        ] {
            assert_eq!(contains(cidr, ip), expected, "{cidr}");
        }
    }
}
