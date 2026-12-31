//! Per-launch isolation. Never switch to the desktop mount on failure.
use super::{is_path_mounted_with_env, session};
use crate::env::RealEnv;
use crate::l10n::tr;
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const STEAM: &str = "com.valvesoftware.Steam";

pub fn incompatible_reason(id: &str) -> Option<&'static str> {
    use crate::env::SystemEnv;
    let available = |path: &Path| {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    (id == STEAM
        && (!available(Path::new("/usr/libexec/flatpak-portal"))
            || !available(Path::new("/usr/bin/gdbus"))
            || !(available(Path::new("/usr/bin/dbus-daemon"))
                || available(&RealEnv.home_dir().join(".local/lib/aegis/dbus-daemon")))))
    .then_some(tr(
        "Steam requires dbus-daemon, gdbus and flatpak-portal to open privately.",
    ))
}

pub fn launch(id: &str) -> Result<(), String> {
    if let Some(reason) = incompatible_reason(id) {
        return Err(reason.into());
    }
    if id.starts_with('-') {
        return Err("Invalid application ID".into());
    }
    let (home, device, mount) = session::direct_paths(id)?;
    let _guard = session::lock_device(&device)?;
    let cfg = crate::config::AegisConfig::load();
    super::mount_artifacts::clean_benign_mountpoint(id, &home, &device, &mount, &cfg);
    super::recovery::offer(id, &home, &device, &mount, true)?;
    let available = || {
        session::ready(&home, &device, &mount)
            && !is_path_mounted_with_env(&mount, &RealEnv)
            && super::runtime::stopped(&RealEnv, id) == Ok(true)
    };
    if !available() {
        return Err(
            "Close the app and its desktop vault first. The mount point must be empty.".into(),
        );
    }
    let key = session::direct_key(id)?;
    if !available() {
        return Err("Vault is no longer available for private launch.".into());
    }
    run(&device, &mount, key, &[id]).map_err(|e| format!("Private launch failed: {e}"))
}

fn run(device: &Path, mount: &Path, key: String, args: &[&str]) -> std::io::Result<()> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let identity = |label: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .and_then(|line| line.split_whitespace().next())
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|v| *v != 0)
            .ok_or_else(|| std::io::Error::other("Expected an unprivileged user"))
    };
    let uid = identity("Uid:")?;
    let gid = identity("Gid:")?;
    let mode = super::access::for_mount(mount).map_err(std::io::Error::other)?;
    let mut child = Command::new("/usr/bin/unshare")
        .env("AEGIS_MOUNT_MODE", mode.label())
        .env("AEGIS_GUARD", super::access::guard_path())
        .args([
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "/bin/sh",
            "-ec",
            include_str!("private.sh"),
            "aegis-private",
        ])
        .arg(device)
        .arg(mount)
        .arg(uid.to_string())
        .arg(gid.to_string())
        .args(args)
        .stdin(Stdio::piped())
        .spawn()?;
    let written = writeln!(child.stdin.take().unwrap(), "{key}");
    drop(key);
    let status = child.wait()?;
    written?;
    if !status.success() {
        return Err(std::io::Error::other(status.to_string()));
    }
    Ok(())
}

#[test]
fn private_guard_excludes_parallel_openers() {
    let path = std::env::temp_dir().join(format!("aegis-lock-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let guard = session::lock_device(&path).unwrap();
    assert!(session::lock_device(&path).is_err());
    drop(guard);
    // A program that another test starts at that moment holds a copy of the lock until it runs.
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while session::lock_device(&path).is_err() {
        assert!(std::time::Instant::now() < end, "still locked");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    std::fs::remove_dir(path).unwrap();
}

#[test]
#[ignore = "needs unprivileged user namespaces, FUSE, Flatpak and a disposable HOME"]
fn disposable_private_flatpak() {
    use std::fs;
    let id = std::env::var("AEGIS_TEST_FLATPAK").unwrap();
    super::validate_flatpak_id(&id).unwrap();
    let home = std::env::var("HOME").unwrap();
    let home = Path::new(&home);
    assert!(home.starts_with("/tmp") && home.read_dir().unwrap().next().is_none());
    if id == STEAM && !Path::new("/usr/bin/dbus-daemon").exists() {
        let lib = home.join(".local/lib/aegis");
        fs::create_dir_all(&lib).unwrap();
        fs::copy(
            std::env::var("AEGIS_TEST_DBUS_DAEMON").unwrap(),
            lib.join("dbus-daemon"),
        )
        .unwrap();
    }
    let device = home.join("cipher");
    let mount = home.join(".var/app").join(&id);
    fs::create_dir(&device).unwrap();
    fs::create_dir_all(&mount).unwrap();
    let key = crate::wallet::generate_vault_key().unwrap();
    assert!(
        crate::sys::run_cmd_with_stdin(
            "/usr/bin/gocryptfs",
            &["-q", "-init", device.to_str().unwrap()],
            &format!("{key}\n")
        )
        .unwrap()
        .success
    );
    let probe = |cmd: &str| {
        run(
            &device,
            &mount,
            key.clone(),
            &[
                "--command=/bin/sh",
                &id,
                "-ec",
                cmd,
                "test",
                mount.to_str().unwrap(),
            ],
        )
    };
    let initial = device.read_dir().unwrap().count();
    std::thread::scope(|s| {
        let worker = s.spawn(|| {
            probe(if id == STEAM {
                r#"
echo isolated > "$1/probe"
flatpak-spawn true
flatpak-spawn grep -qx isolated "$1/probe"
flatpak-spawn --share-pids touch "$1/helper"
test -f "$1/helper"
sleep 2
"#
            } else {
                "echo isolated > \"$1/probe\"; sleep 2"
            })
        });
        let mut observed = false;
        while !worker.is_finished() {
            observed |= device.read_dir().unwrap().count() > initial;
            assert!(mount.read_dir().unwrap().next().is_none());
            assert!(!is_path_mounted_with_env(&mount, &RealEnv));
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        worker.join().unwrap().unwrap();
        assert!(observed);
    });
    probe("grep -qx isolated \"$1/probe\"").unwrap();
    fs::write(mount.join("occupied"), "keep").unwrap();
    assert!(probe("touch \"$1/should-not-run\"").is_err());
    assert!(!mount.join("should-not-run").exists());
    assert!(!mount.join("probe").exists());
}
