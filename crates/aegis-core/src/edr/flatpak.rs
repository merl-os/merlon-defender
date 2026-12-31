//! A private portal doesn't create app-flatpak scopes in the host session.
//! Corroborate the sandbox's read-only metadata with Flatpak's live instance
//! record and the matching gocryptfs mount. This is attribution, not an ACL.
use crate::env::SystemEnv;
use std::path::Path;

fn field<'a>(info: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut active = false;
    let mut result = None;
    for line in info.lines() {
        if line.starts_with('[') {
            active = line == section;
        } else if active && let Some(value) = line.strip_prefix(key) {
            if result.is_some() {
                return None;
            }
            result = Some(value);
        }
    }
    result
}

fn identity(info: &str) -> Option<(&str, &str)> {
    let id = field(info, "[Application]", "name=")?;
    crate::vault_manager::validate_flatpak_id(id).ok()?;
    let instance = field(info, "[Instance]", "instance-id=")?;
    if instance.is_empty() || !instance.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((id, instance))
}

fn has_metadata_mount(mounts: &str) -> bool {
    mounts.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.nth(4) == Some("/.flatpak-info")
            && fields
                .next()
                .is_some_and(|options| options.split(',').any(|o| o == "ro"))
            && line.contains(" - tmpfs ")
    })
}

// Only borrow unreadable metadata from the same mount namespace. A PPid
// alone says nothing about which sandbox the child currently runs in.
fn parent_info(env: &dyn SystemEnv, proc_dir: &Path) -> Option<String> {
    let status = env.read_file(&proc_dir.join("status")).ok()?;
    let ppid = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))?
        .trim()
        .parse::<u32>()
        .ok()?;
    if ppid <= 1 {
        return None;
    }
    let parent = Path::new("/proc").join(ppid.to_string());
    let namespace = env.read_link(&proc_dir.join("ns/mnt")).ok()?;
    if env.read_link(&parent.join("ns/mnt")).ok()? != namespace {
        return None;
    }
    let info = env.read_file(&parent.join("root/.flatpak-info")).ok()?;
    // The parent could have exited or switched namespaces during the read.
    (env.read_link(&parent.join("ns/mnt")).ok()? == namespace).then_some(info)
}

pub(super) fn private_owner(env: &dyn SystemEnv, proc_dir: &Path) -> Option<String> {
    let mounts = env.read_file(&proc_dir.join("mountinfo")).ok()?;
    if !has_metadata_mount(&mounts) {
        return None;
    }
    let info = env
        .read_file(&proc_dir.join("root/.flatpak-info"))
        .ok()
        .or_else(|| parent_info(env, proc_dir))?;
    let (id, instance) = identity(&info)?;
    let record = Path::new("/run/user")
        .join(env.uid().to_string())
        .join(".flatpak")
        .join(instance)
        .join("info");
    if env.read_file(&record).ok()? != info {
        return None;
    }
    let mount = env.real_home().join(".var/app").join(id);
    // The kernel tells this one as whoever mounted it wrote it.
    let device = Path::new(".local/share/plasma-vault").join(format!("flatpak-{id}.enc"));
    let devices = [env.home_dir(), env.real_home()].map(|home| home.join(&device));
    let matches = mounts.lines().any(|line| {
        let Some((pre, post)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = pre.split_whitespace();
        let mut fs = post.split_whitespace();
        fields.nth(3) == Some("/")
            && fields
                .next()
                .is_some_and(|p| Path::new(&p.replace("\\040", " ")) == mount)
            && fs
                .next()
                .is_some_and(crate::vault_manager::access::known_filesystem)
            && fs
                .next()
                .is_some_and(|p| devices.contains(&p.replace("\\040", " ").into()))
    });
    matches.then(|| id.to_string())
}

#[test]
fn metadata_must_identify_a_single_instance() {
    let valid = "[Application]\nname=com.valvesoftware.Steam\n[Instance]\ninstance-id=42\n";
    assert_eq!(identity(valid), Some(("com.valvesoftware.Steam", "42")));
    assert!(identity(&valid.replace("42", "../42")).is_none());
    assert!(identity(&format!("{valid}instance-id=43")).is_none());
    assert!(identity(&valid.replace("[Application]", "[Runtime]")).is_none());
    assert!(has_metadata_mount(
        "1 2 0:1 /x /.flatpak-info ro,nosuid - tmpfs tmpfs rw"
    ));
    assert!(!has_metadata_mount(
        "1 2 0:1 /x /.flatpak-info rw - tmpfs tmpfs rw"
    ));
}

#[test]
fn private_steam_helpers_only_own_their_confirmed_vault() {
    use super::access::{Process, evaluate_fd_access};
    use crate::env::ChrootFsEnv;
    use std::fs;
    let root = std::env::temp_dir().join(format!("aegis-instance-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let env = ChrootFsEnv::new(root.clone(), true, Some("user"));
    let proc_dir = Path::new("/proc/45");
    let proc = env.resolve_path(proc_dir);
    let record = root.join(format!("run/user/{}/.flatpak/42", env.uid()));
    fs::create_dir_all(&record).unwrap();
    fs::create_dir_all(proc.join("root")).unwrap();
    let info = "[Application]\nname=com.valvesoftware.Steam\n[Instance]\ninstance-id=42\n";
    let mounts = "1 2 0:1 /x /.flatpak-info ro,nosuid - tmpfs tmpfs rw\n3 4 0:2 / /home/user/.var/app/com.valvesoftware.Steam rw - fuse.gocryptfs /home/user/.local/share/plasma-vault/flatpak-com.valvesoftware.Steam.enc rw";
    fs::write(proc.join("mountinfo"), mounts).unwrap();
    fs::write(proc.join("root/.flatpak-info"), info).unwrap();
    fs::write(record.join("info"), info).unwrap();
    let parent = root.join("proc/44");
    fs::create_dir_all(parent.join("root")).unwrap();
    fs::write(parent.join("root/.flatpak-info"), info).unwrap();
    fs::write(proc.join("status"), "Name: helper\nPPid:\t44\n").unwrap();
    for dir in [&proc, &parent] {
        fs::create_dir_all(dir.join("ns")).unwrap();
        std::os::unix::fs::symlink("mnt:[123]", dir.join("ns/mnt")).unwrap();
    }
    assert_eq!(
        private_owner(&env, proc_dir).as_deref(),
        Some("com.valvesoftware.Steam")
    );
    fs::write(proc.join("root/.flatpak-info"), "invalid").unwrap();
    assert!(private_owner(&env, proc_dir).is_none());
    fs::remove_file(proc.join("root/.flatpak-info")).unwrap();
    let owner = private_owner(&env, proc_dir).unwrap();
    for comm in ["xalia.exe", "explorer.exe"] {
        let check = |caller: Option<&str>, path: &str| {
            let process = Process {
                pid: 45,
                comm,
                exe: "/app/wine",
                flatpak: caller,
                program: None,
            };
            evaluate_fd_access(&process, path, "/home/user").map(|a| a.rule_id)
        };
        let steam = "/home/user/.var/app/com.valvesoftware.Steam/data";
        assert_eq!(check(Some(&owner), steam), None);
        assert_eq!(check(None, steam).as_deref(), Some("AEGIS-EDR-001"));
        assert_eq!(
            check(Some(&owner), "/home/user/.var/app/org.example.Other/data").as_deref(),
            Some("AEGIS-EDR-001")
        );
        assert_eq!(
            check(Some(&owner), "/home/user/.local/share/aegis/keyrings/v1").as_deref(),
            Some("AEGIS-EDR-002")
        );
    }
    fs::write(record.join("info"), "different").unwrap();
    assert!(private_owner(&env, proc_dir).is_none());
    fs::write(record.join("info"), info).unwrap();
    fs::write(
        proc.join("mountinfo"),
        mounts.replace("Steam.enc", "Other.enc"),
    )
    .unwrap();
    assert!(private_owner(&env, proc_dir).is_none());
    fs::write(proc.join("mountinfo"), mounts).unwrap();
    fs::remove_file(parent.join("ns/mnt")).unwrap();
    std::os::unix::fs::symlink("mnt:[456]", parent.join("ns/mnt")).unwrap();
    assert!(private_owner(&env, proc_dir).is_none());
    fs::remove_dir_all(root).unwrap();
}
