use std::process::Command;

#[test]
fn desktop_uses_disposable_home_and_limits_access_to_selected_file() {
    if landlock_missing() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let selected = dir.path().join("selected file");
    let other = dir.path().join("other");
    std::fs::write(&selected, "ok").unwrap();
    std::fs::write(&other, "private").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-run"))
        .args(["--profile", "strict", "--desktop", "--ro"])
        .arg(&selected)
        .args([
            "--",
            "/bin/sh",
            "-ec",
            r#"
            test "$HOME" = "$PWD"
            echo test > /dev/null
            mkdir -p "$XDG_CACHE_HOME"
            touch "$XDG_CACHE_HOME/test"
            test "$(cat "$1")" = ok
            if cat "$2" 2>/dev/null; then exit 1; fi
            if echo bad > "$1"; then exit 1; fi
            printf %s "$HOME"
        "#,
            "probe",
        ])
        .arg(&selected)
        .arg(other)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let home = String::from_utf8(output.stdout).unwrap();
    assert!(home.starts_with("/tmp/aegis-run-"));
    assert!(!std::path::Path::new(&home).exists());
}

fn desktop(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_aegis-run"));
    cmd.args(["--profile", "strict", "--desktop"]).args(args);
    cmd
}

fn landlock_missing() -> bool {
    aegis_core::landlock_sandbox::landlock_abi_version().unwrap_or(0)
        < aegis_core::landlock_sandbox::MIN_LANDLOCK_ABI
}

#[test]
fn desktop_keeps_the_exit_code_of_the_program() {
    if landlock_missing() {
        return;
    }
    let code = |script| {
        let mut cmd = desktop(&["--", "/bin/sh", "-c", script]);
        cmd.output().unwrap().status.code()
    };
    assert_eq!(code("exit 0"), Some(0));
    assert_eq!(code("exit 7"), Some(7));
    assert_eq!(code("kill -9 $$"), Some(137));
}

#[test]
fn desktop_dry_run_shows_the_policy_that_would_be_applied() {
    let out = desktop(&["--dry-run", "--json", "--", "/bin/sh"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let policy: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let rw: Vec<&str> = policy["rw_paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert!(!rw.contains(&"/tmp"), "{rw:?}");
    assert!(rw.iter().any(|p| p.starts_with("/tmp/aegis-run-")));
}

#[test]
fn desktop_deletes_the_temporary_home_when_the_terminal_interrupts_it() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    if landlock_missing() {
        return;
    }
    for (signal, code) in [("-INT", 130), ("-HUP", 129)] {
        let mut child = desktop(&["--", "/bin/sh", "-c", "echo \"$HOME\"; exec sleep 30"])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut home = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut home)
            .unwrap();
        let home = std::path::Path::new(home.trim());
        assert!(home.is_dir());
        // A terminal signals the whole foreground group, not only the parent.
        let group = format!("-{}", child.id());
        let sent = Command::new("kill").args([signal, "--", &group]).status();
        assert!(sent.unwrap().success());
        assert_eq!(child.wait().unwrap().code(), Some(code));
        assert!(!home.exists());
    }
}

#[test]
fn media_only_lets_appimages_execute_what_they_unpack() {
    use std::os::unix::fs::PermissionsExt;
    if landlock_missing() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut shell = std::fs::read("/bin/sh").unwrap();
    let mut run = |name: &str, signature: Option<&[u8; 2]>| {
        if let Some(signature) = signature {
            shell[8..10].copy_from_slice(signature);
        }
        let program = dir.path().join(name);
        std::fs::write(&program, &shell).unwrap();
        std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
        // Print the code instead of failing: `media` reports failures in a KDE dialog.
        let script = r#"cp /bin/true "$HOME/unpacked" && "$HOME/unpacked" 2>/dev/null; echo $?"#;
        let out = Command::new(env!("CARGO_BIN_EXE_aegis-run"))
            .args(["--profile", "media", "--desktop", "--"])
            .arg(program)
            .args(["-c", script])
            .env_remove("APPIMAGE_EXTRACT_AND_RUN")
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    // The name alone must not grant execution.
    assert_eq!(run("plain.AppImage", None), "126");
    assert_eq!(run("signed", Some(b"AI")), "0");
}
