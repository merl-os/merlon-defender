//! Exercise the real launcher against disposable listeners, never the session bus.
use aegis_core::landlock_sandbox::{MIN_LANDLOCK_ABI, landlock_abi_version};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::process::Command;

#[test]
fn kernel_enforces_ipc_network_and_environment_boundaries() {
    let runner = env!("CARGO_BIN_EXE_aegis-run");
    if landlock_abi_version().unwrap_or(0) < MIN_LANDLOCK_ABI {
        let out = Command::new(runner)
            .args(["--allow-net", "--", "/bin/true"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("Landlock"));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("test-bus");
    let listener = UnixListener::bind(&socket).unwrap();
    let name = format!("aegis-test-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(&name).unwrap();
    let abstract_listener = UnixListener::bind_addr(&addr).unwrap();
    listener.set_nonblocking(true).unwrap();
    abstract_listener.set_nonblocking(true).unwrap();

    // Isolated Python mode only loads the system standard library.
    let checks = r#"
import errno, os, socket, sys
def denied(action):
    try:
        action()
    except PermissionError as err:
        assert err.errno in (errno.EACCES, errno.EPERM)
    else:
        raise AssertionError('operation unexpectedly permitted')
for key in ('SSH_AUTH_SOCK', 'DBUS_SESSION_BUS_ADDRESS', 'AEGIS_DUMMY_SECRET'):
    assert key not in os.environ, key
with open('/dev/null', 'w') as f:
    f.write('test')
for addr in (sys.argv[1], '\0' + sys.argv[2]):
    with socket.socket(socket.AF_UNIX) as s:
        denied(lambda: s.connect(addr))
# A child can communicate with a server inside its own domain.
with socket.socket(socket.AF_UNIX) as s, socket.socket(socket.AF_UNIX) as client:
    local = os.path.join(os.environ['TMPDIR'], 'inside')
    s.bind(local)
    s.listen(1)
    client.connect(local)
    s.accept()[0].close()
# Signal 0 checks permission without delivering a signal.
denied(lambda: os.kill(os.getppid(), 0))
if sys.argv[3] != 'allow-net':
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(socket.AF_INET, kind) as s:
            denied(lambda: s.bind(('127.0.0.1', 0)))
"#;
    for (profile, desktop, network) in [
        ("strict", false, "default"),
        ("dev", false, "default"),
        ("media", false, "default"),
        ("strict", true, "default"),
        ("media", true, "default"),
        ("strict", false, "allow-tcp"),
        ("strict", false, "allow-net"),
    ] {
        let mut cmd = Command::new(runner);
        cmd.current_dir(dir.path())
            .env("HOME", dir.path())
            .env("SSH_AUTH_SOCK", &socket)
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dummy")
            .env("AEGIS_DUMMY_SECRET", "must-not-be-passed")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .args(["--profile", profile, "--rw"])
            .arg(dir.path());
        if desktop {
            cmd.arg("--desktop");
        }
        if network == "allow-net" {
            cmd.arg("--allow-net");
        }
        if network == "allow-tcp" {
            cmd.args(["--allow-tcp", "443"]);
        }
        let out = cmd
            .args(["--", "/usr/bin/python3", "-IS", "-c", checks])
            .arg(&socket)
            .arg(&name)
            .arg(network)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{profile}, desktop={desktop}, {network}: {out:?}"
        );
        for server in [&listener, &abstract_listener] {
            assert_eq!(
                server.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }
}
