//! Authenticated read-only Unix domain socket bridge for `/var/log/aegis/tetragon-events.json`.
//!
//! Security boundary:
//! - `/var/log/aegis/tetragon-events.json` stays `0600 root:root`.
//! - Clients connect to `/run/aegis-edr/events.sock` (systemd socket-activated).
//! - Every connection is verified in three independent layers before any log byte is read:
//!   1. Kernel `SO_PEERCRED` UID matches `allowed_uid`.
//!   2. Kernel `/proc/<pid>/exe` canonical path matches `allowed_exes`.
//!   3. Client sends `AEGIS-EDR-V1 <64-hex-token>\n` matching the 256-bit pairing secret in constant time.
use super::status::read_tail;
use super::{EventLogStatus, TETRAGON_EVENTS_LOG};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const BRIDGE_SOCKET_PATH: &str = "/run/aegis-edr/events.sock";
pub const BRIDGE_CONFIG_PATH: &str = "/etc/aegis/edr-bridge.json";
pub const BRIDGE_SOCKET_UNIT_PATH: &str = "/etc/systemd/system/aegis-edr-bridge.socket";
pub const BRIDGE_SERVICE_UNIT_PATH: &str = "/etc/systemd/system/aegis-edr-bridge.service";
pub const BRIDGE_BINARY: &str = "/usr/libexec/aegis-edr-bridge";

const PROTO_PREFIX: &str = "AEGIS-EDR-V1 ";
const MAX_REQ_BYTES: usize = 160;
const MAX_TAIL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RESP_BYTES: usize = 2 * 1024 * 1024 + 64;
const IDLE_EXIT_SECS: u64 = 30;

// Linux `SOL_SOCKET` / `SO_PEERCRED` constants (identical on x86_64 and aarch64)
const SOL_SOCKET: i32 = 1;
const SO_PEERCRED: i32 = 17;

#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

unsafe extern "C" {
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut std::ffi::c_void,
        optlen: *mut u32,
    ) -> i32;
}

pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCred> {
    let mut cred = Ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<Ucred>() as u32;
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut Ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if cred.pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid peer PID",
        ));
    }
    Ok(PeerCred {
        pid: cred.pid as u32,
        uid: cred.uid,
        gid: cred.gid,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeConfig {
    pub allowed_uid: u32,
    pub allowed_exes: Vec<String>,
    pub token: String,
    #[serde(default = "default_log_path")]
    pub log_path: String,
}

fn default_log_path() -> String {
    TETRAGON_EVENTS_LOG.to_string()
}

pub fn client_token_path(home: &Path) -> PathBuf {
    if let Some(cfg) = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return cfg.join("aegis/edr-bridge.token");
    }
    home.join(".config/aegis/edr-bridge.token")
}

/// Generates a 256-bit cryptographically random hex pairing token from `/dev/urandom`.
pub fn generate_pairing_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut bytes)?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Constant-time byte comparison to prevent timing leaks on the pairing secret.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn canonicalize_existing(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn peer_exe_allowed(pid: u32, allowed_exes: &[String]) -> bool {
    let Ok(raw_exe) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let raw_str = raw_exe.to_string_lossy();
    if raw_str.ends_with(" (deleted)") {
        return false;
    }
    let peer_canon = canonicalize_existing(&raw_exe);
    allowed_exes
        .iter()
        .any(|allowed| canonicalize_existing(Path::new(allowed)) == peer_canon)
}

pub fn handle_connection(mut stream: UnixStream, cfg: &BridgeConfig) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(2));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    // 1. Kernel SO_PEERCRED check
    let cred = match peer_credentials(&stream) {
        Ok(c) if c.uid == cfg.allowed_uid => c,
        _ => {
            let _ = stream.write_all(b"ERR unauthorized\n");
            return Ok(());
        }
    };

    // 2. Kernel /proc/<pid>/exe allowlist check
    if !peer_exe_allowed(cred.pid, &cfg.allowed_exes) {
        let _ = stream.write_all(b"ERR unauthorized\n");
        return Ok(());
    }

    // 3. Pairing token check (bounded line read + constant-time compare)
    let mut line = String::new();
    {
        let mut reader = BufReader::new((&stream).take(MAX_REQ_BYTES as u64));
        if reader.read_line(&mut line).is_err() {
            let _ = stream.write_all(b"ERR unauthorized\n");
            return Ok(());
        }
    }
    let presented = line.trim_end_matches(['\r', '\n']);
    let Some(token) = presented.strip_prefix(PROTO_PREFIX) else {
        let _ = stream.write_all(b"ERR unauthorized\n");
        return Ok(());
    };
    if !constant_time_eq(token.as_bytes(), cfg.token.trim().as_bytes()) {
        let _ = stream.write_all(b"ERR unauthorized\n");
        return Ok(());
    }

    // Authorized! Read bounded tail of Tetragon JSONL log
    match File::open(&cfg.log_path).and_then(|f| read_tail(f, MAX_TAIL_BYTES)) {
        Ok(payload) => {
            let header = format!("OK {}\n", payload.len());
            stream.write_all(header.as_bytes())?;
            stream.write_all(payload.as_bytes())?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            stream.write_all(b"MISSING\n")?;
        }
        Err(_) => {
            stream.write_all(b"ERR unreadable\n")?;
        }
    }
    Ok(())
}

fn socket_activation_fd_ready(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    my_pid: u32,
) -> bool {
    let pid_matches = listen_pid
        .and_then(|p| p.trim().parse::<u32>().ok())
        .is_some_and(|p| p == my_pid);
    let has_fd = listen_fds
        .and_then(|f| f.trim().parse::<i32>().ok())
        .is_some_and(|n| n >= 1);
    pid_matches && has_fd
}

/// Acquires the systemd socket-activated UnixListener (`LISTEN_PID=getpid()`, `LISTEN_FDS>=1`, fd 3)
/// or binds `socket_path`.
fn acquire_listener(socket_path: &Path) -> io::Result<UnixListener> {
    if socket_activation_fd_ready(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    ) {
        // SAFETY: systemd guarantees FD 3 is our inherited listening socket only when
        // LISTEN_PID == getpid() and LISTEN_FDS >= 1 (sd_listen_fds contract).
        let listener = unsafe { UnixListener::from_raw_fd(3) };
        return Ok(listener);
    }
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(socket_path);
    UnixListener::bind(socket_path)
}

/// Serves authenticated read-only EDR event log requests until idle for `IDLE_EXIT_SECS`.
pub fn serve_bridge(config_path: &Path, socket_path: &Path) -> io::Result<()> {
    let raw = fs::read_to_string(config_path)?;
    let cfg: BridgeConfig = serde_json::from_str(&raw).map_err(io::Error::other)?;
    let listener = acquire_listener(socket_path)?;
    listener.set_nonblocking(true)?;

    let mut last_activity = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                last_activity = Instant::now();
                let _ = handle_connection(stream, &cfg);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if last_activity.elapsed() >= Duration::from_secs(IDLE_EXIT_SECS) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Client call to the authenticated Unix socket bridge.
/// Returns `Some((text, status))` if the bridge socket is present and answered, or `None` if no bridge is deployed.
pub fn fetch_via_bridge(
    socket_path: &Path,
    token_path: &Path,
) -> Option<(Option<String>, EventLogStatus)> {
    if !socket_path.exists() {
        return None;
    }
    let token = match fs::read_to_string(token_path) {
        Ok(t) => t.trim().to_string(),
        Err(_) => return Some((None, EventLogStatus::Unreadable)),
    };
    if token.is_empty() {
        return Some((None, EventLogStatus::Unreadable));
    }

    let mut stream = match UnixStream::connect(socket_path) {
        Ok(s) => s,
        Err(_) => return Some((None, EventLogStatus::Unreadable)),
    };
    let timeout = Some(Duration::from_secs(2));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    if stream
        .write_all(format!("{PROTO_PREFIX}{token}\n").as_bytes())
        .is_err()
    {
        return Some((None, EventLogStatus::Unreadable));
    }

    let mut reader = BufReader::new(stream);
    let mut header = String::new();
    if reader.read_line(&mut header).is_err() {
        return Some((None, EventLogStatus::Unreadable));
    }
    let header = header.trim_end_matches(['\r', '\n']);
    if header == "MISSING" {
        return Some((None, EventLogStatus::Missing));
    }
    let Some(size_str) = header.strip_prefix("OK ") else {
        return Some((None, EventLogStatus::Unreadable));
    };
    let Ok(size) = size_str.parse::<usize>() else {
        return Some((None, EventLogStatus::Unreadable));
    };
    if size > MAX_RESP_BYTES {
        return Some((None, EventLogStatus::Unreadable));
    }

    let mut buf = vec![0u8; size];
    if reader.read_exact(&mut buf).is_err() {
        return Some((None, EventLogStatus::Unreadable));
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    Some((Some(text), EventLogStatus::Readable))
}

pub fn render_bridge_socket(allowed_gid: u32) -> String {
    format!(
        r#"[Unit]
Description=Aegis Authenticated EDR Event Bridge Socket

[Socket]
ListenStream={BRIDGE_SOCKET_PATH}
RuntimeDirectory=aegis-edr
RuntimeDirectoryMode=0755
SocketMode=0660
SocketUser=root
SocketGroup={allowed_gid}

[Install]
WantedBy=sockets.target
"#
    )
}

pub fn render_bridge_service() -> String {
    format!(
        r#"[Unit]
Description=Aegis Authenticated EDR Event Bridge (read-only)
Requires=aegis-edr-bridge.socket
After=aegis-edr-bridge.socket

[Service]
Type=simple
ExecStart={BRIDGE_BINARY}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateNetwork=yes
ReadOnlyPaths=/var/log/aegis /etc/aegis
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
SystemCallArchitectures=native
"#
    )
}

/// Builds the allowed executable paths for a given user home directory.
pub fn default_allowed_exes(home: &Path) -> Vec<String> {
    let h = home.to_string_lossy();
    let mut paths = Vec::new();
    for bin in ["aegis-watchd", "aegis-ui", "aegisctl"] {
        paths.push(format!("/usr/bin/{bin}"));
        paths.push(format!("/usr/local/bin/{bin}"));
        paths.push(format!("{h}/.local/bin/{bin}"));
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn current_uid() -> u32 {
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse().ok())
            })
            .unwrap_or(1000)
    }

    #[test]
    fn constant_time_compare_checks_content_and_length() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(!constant_time_eq(b"", b""));
    }

    #[test]
    fn authenticated_bridge_roundtrip_and_rejections() {
        let dir = std::env::temp_dir().join(format!("aegis-bridge-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sock = dir.join("events.sock");
        let log_file = dir.join("tetragon-events.json");
        let token_file = dir.join("client.token");
        let token = generate_pairing_token().unwrap();
        assert_eq!(token.len(), 64);
        fs::write(&token_file, &token).unwrap();
        fs::write(&log_file, "{\"event\":\"ok\"}\n").unwrap();

        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let uid = current_uid();

        // 1. Valid UID + valid exe + valid token -> Readable + payload
        let cfg = BridgeConfig {
            allowed_uid: uid,
            allowed_exes: vec![exe.clone()],
            token: token.clone(),
            log_path: log_file.to_string_lossy().into_owned(),
        };
        let listener = UnixListener::bind(&sock).unwrap();
        let cfg1 = cfg.clone();
        let t1 = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_connection(s, &cfg1).unwrap();
            listener
        });
        let res = fetch_via_bridge(&sock, &token_file).unwrap();
        assert_eq!(res.1, EventLogStatus::Readable);
        assert_eq!(res.0.as_deref(), Some("{\"event\":\"ok\"}\n"));
        let listener = t1.join().unwrap();

        // 2. Wrong pairing token -> Unreadable
        let bad_token_file = dir.join("bad.token");
        fs::write(&bad_token_file, "0".repeat(64)).unwrap();
        let cfg2 = cfg.clone();
        let t2 = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_connection(s, &cfg2).unwrap();
            listener
        });
        let res = fetch_via_bridge(&sock, &bad_token_file).unwrap();
        assert_eq!(res.1, EventLogStatus::Unreadable);
        assert!(res.0.is_none());
        let listener = t2.join().unwrap();

        // 3. Disallowed exe -> Unreadable even with valid token
        let mut cfg3 = cfg.clone();
        cfg3.allowed_exes = vec!["/nonexistent/aegis-watchd".into()];
        let t3 = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_connection(s, &cfg3).unwrap();
            listener
        });
        let res = fetch_via_bridge(&sock, &token_file).unwrap();
        assert_eq!(res.1, EventLogStatus::Unreadable);
        let listener = t3.join().unwrap();

        // 4. Missing log file -> Missing
        fs::remove_file(&log_file).unwrap();
        let cfg4 = cfg;
        let t4 = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_connection(s, &cfg4).unwrap();
        });
        let res = fetch_via_bridge(&sock, &token_file).unwrap();
        assert_eq!(res.1, EventLogStatus::Missing);
        t4.join().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_activation_requires_matching_listen_pid() {
        assert!(!socket_activation_fd_ready(None, Some("1"), 42));
        assert!(!socket_activation_fd_ready(Some("99"), Some("1"), 42));
        assert!(!socket_activation_fd_ready(Some("42"), Some("0"), 42));
        assert!(socket_activation_fd_ready(Some("42"), Some("1"), 42));
    }
}
