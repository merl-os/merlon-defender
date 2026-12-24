//! Open sockets with their control group, straight from the kernel.
//!
//! `ss` gives the same data, but it reads every control group each time it runs and, to name the
//! programs, every open file. Here both are only looked up for a socket that was not known.
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink, recv, send, socket_with,
    sockopt,
};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::DirEntryExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CGROUPS: &str = "/sys/fs/cgroup";

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// Established, connecting or closing. Without the ones that listen or have already ended.
const CONNECTED: u32 = 1 << 1 | 1 << 2 | 1 << 4 | 1 << 5 | 1 << 8 | 1 << 9 | 1 << 11;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST_DUMP: u16 = 0x301;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const INET_DIAG_CGROUP_ID: u16 = 21;
const HEADER: usize = 16;
/// Size of `inet_diag_msg`. Its attributes come after it.
const MESSAGE: usize = 72;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Socket {
    pub(super) local: SocketAddr,
    pub(super) peer: SocketAddr,
    pub(super) inode: u32,
    pub(super) cgroup: u64,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn address(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(..4)?).ok()?).into()),
        AF_INET6 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(..16)?).ok()?);
            Some(IpAddr::from(ip).to_canonical())
        }
        _ => None,
    }
}

fn parse_message(body: &[u8]) -> Option<Socket> {
    let family = *body.first()?;
    let port = |at: usize| Some(u16::from_be_bytes(body.get(at..at + 2)?.try_into().ok()?));
    let mut attributes = body.get(MESSAGE..)?;
    let cgroup = loop {
        let len = usize::from(u16_at(attributes, 0)?);
        let value = attributes.get(4..len)?;
        if u16_at(attributes, 2)? == INET_DIAG_CGROUP_ID {
            break u64::from_ne_bytes(value.get(..8)?.try_into().ok()?);
        }
        attributes = attributes.get(len.next_multiple_of(4)..)?;
    };
    Some(Socket {
        local: SocketAddr::new(address(family, body.get(8..)?)?, port(4)?),
        peer: SocketAddr::new(address(family, body.get(24..)?)?, port(6)?),
        inode: u32_at(body, 68)?,
        cgroup,
    })
}

/// Reads the messages of one datagram. Returns whether it was the last one.
fn parse_datagram(mut data: &[u8], found: &mut Vec<Socket>) -> io::Result<bool> {
    while let (Some(len), Some(kind)) = (u32_at(data, 0), u16_at(data, 4)) {
        let body = data
            .get(HEADER..len as usize)
            .ok_or(io::ErrorKind::InvalidData)?;
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = u32_at(body, 0).ok_or(io::ErrorKind::InvalidData)? as i32;
                return Err(io::Error::from_raw_os_error(-code));
            }
            _ => found.extend(parse_message(body)),
        }
        data = data
            .get((len as usize).next_multiple_of(4)..)
            .unwrap_or_default();
    }
    Ok(false)
}

fn request(family: u8, protocol: u8) -> [u8; 72] {
    let mut message = [0; 72];
    message[..4].copy_from_slice(&72u32.to_ne_bytes());
    message[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    message[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
    message[HEADER] = family;
    message[HEADER + 1] = protocol;
    message[HEADER + 4..HEADER + 8].copy_from_slice(&CONNECTED.to_ne_bytes());
    message
}

/// The TCP and UDP sockets that are connected to somewhere.
pub(super) fn read() -> io::Result<Vec<Socket>> {
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        Some(netlink::SOCK_DIAG),
    )?;
    sockopt::set_socket_timeout(&fd, sockopt::Timeout::Recv, Some(Duration::from_secs(2)))?;
    let mut found = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    for family in [AF_INET, AF_INET6] {
        for protocol in [TCP, UDP] {
            send(&fd, &request(family, protocol), SendFlags::empty())?;
            loop {
                let (len, _) = recv(&fd, &mut buffer[..], RecvFlags::empty())?;
                if len == 0 || parse_datagram(&buffer[..len], &mut found)? {
                    break;
                }
            }
        }
    }
    Ok(found)
}

/// Paths of the control groups by their identifier, which the kernel does not use again.
#[derive(Default)]
pub(super) struct Cgroups(HashMap<u64, Option<String>>);

impl Cgroups {
    #[cfg(test)]
    pub(super) fn known(paths: &[(u64, &str)]) -> Self {
        Self(
            paths
                .iter()
                .map(|(id, path)| (*id, Some((*path).into())))
                .collect(),
        )
    }

    /// Looks for the ones that are not known yet. A group that is gone stays without a path.
    pub(super) fn learn(&mut self, ids: impl Iterator<Item = u64> + Clone) {
        if ids.clone().all(|id| self.0.contains_key(&id)) {
            return;
        }
        self.0.clear();
        let root = Path::new(CGROUPS);
        let mut pending = vec![PathBuf::from(root)];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    let path = entry.path();
                    if let Ok(name) = path.strip_prefix(root) {
                        let name = format!("/{}", name.to_string_lossy());
                        self.0.insert(entry.ino(), Some(name));
                    }
                    pending.push(path);
                }
            }
        }
        for id in ids {
            self.0.entry(id).or_insert(None);
        }
    }

    pub(super) fn path(&self, id: u64) -> Option<&str> {
        self.0.get(&id)?.as_deref()
    }
}

/// Name of the process that has the socket, among the ones in its control group. The processes of
/// other users cannot be asked.
pub(super) fn program(cgroup: &str, inode: u32) -> Option<String> {
    let group = Path::new(CGROUPS).join(cgroup.trim_start_matches('/'));
    let pids = std::fs::read_to_string(group.join("cgroup.procs")).ok()?;
    let target = PathBuf::from(format!("socket:[{inode}]"));
    let process = pids
        .lines()
        .map(|pid| Path::new("/proc").join(pid))
        .find(|process| {
            let files = std::fs::read_dir(process.join("fd")).into_iter().flatten();
            files
                .flatten()
                .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|link| link == target))
        })?;
    let name = std::fs::read_to_string(process.join("comm")).ok()?;
    Some(name.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = ((HEADER + body.len()) as u32).to_ne_bytes().to_vec();
        out.extend(kind.to_ne_bytes());
        out.extend([0; 10]);
        out.extend(body);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn socket(family: u8, peer: &[u8], attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = vec![0; MESSAGE];
        body[0] = family;
        body[4..6].copy_from_slice(&5000u16.to_be_bytes());
        body[6..8].copy_from_slice(&443u16.to_be_bytes());
        body[24..24 + peer.len()].copy_from_slice(peer);
        body[68..72].copy_from_slice(&77u32.to_ne_bytes());
        for (kind, value) in attributes {
            body.extend((4 + value.len() as u16).to_ne_bytes());
            body.extend(kind.to_ne_bytes());
            body.extend(*value);
            body.resize(body.len().next_multiple_of(4), 0);
        }
        message(SOCK_DIAG_BY_FAMILY, &body)
    }

    #[test]
    fn a_datagram_gives_the_sockets_with_a_control_group() {
        let group = 1952u64.to_ne_bytes();
        let mapped = Ipv4Addr::new(192, 0, 2, 20).to_ipv6_mapped().octets();
        let mut data = socket(AF_INET, &[192, 0, 2, 10], &[(8, &[1]), (21, &group)]);
        data.extend(socket(AF_INET6, &mapped, &[(21, &group)]));
        data.extend(socket(AF_INET, &[192, 0, 2, 30], &[(8, &[1])]));
        let mut found = Vec::new();
        assert!(!parse_datagram(&data, &mut found).unwrap());
        let peers: Vec<_> = found.iter().map(|s| s.peer.to_string()).collect();
        assert_eq!(peers, ["192.0.2.10:443", "192.0.2.20:443"]);
        assert_eq!((found[0].inode, found[0].cgroup), (77, 1952));
        assert_eq!(found[0].local.port(), 5000);

        assert!(parse_datagram(&message(NLMSG_DONE, &[0; 4]), &mut found).unwrap());
    }

    #[test]
    fn errors_and_damaged_data_do_not_pass_as_an_empty_list() {
        let mut found = Vec::new();
        let denied = message(NLMSG_ERROR, &(-13i32).to_ne_bytes());
        let error = parse_datagram(&denied, &mut found).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let mut cut = socket(AF_INET, &[1, 1, 1, 1], &[]);
        cut.truncate(40);
        assert!(parse_datagram(&cut, &mut found).is_err());
        // An attribute without a length would never advance.
        assert_eq!(
            parse_message(&[[2; MESSAGE].as_slice(), &[0; 8]].concat()),
            None
        );
        assert!(found.is_empty());
    }

    #[test]
    fn the_kernel_lists_a_connection_of_this_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        // Some containers do not allow this kind of socket.
        let Ok(sockets) = read() else { return };
        let local = client.local_addr().unwrap();
        assert!(sockets.iter().any(|s| s.local == local && s.inode != 0));
    }
}
