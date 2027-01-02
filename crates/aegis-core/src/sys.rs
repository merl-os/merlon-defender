use crate::{l10n::tr, trf};
use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub success: bool,
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn close_range(first: u32, last: u32, flags: u32) -> i32;
}

/// Ensures any non-stdio descriptors (e.g. `/dev/udmabuf` or GPU/Vulkan FDs opened without
/// `O_CLOEXEC` by graphics libraries) are closed automatically across `execve`, preventing
/// SELinux AVC denials and GPU/DMA descriptor inheritance in short-lived child commands.
#[inline]
pub(crate) fn mark_inherited_fds_cloexec() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    unsafe {
        const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
        if close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// How long a program can take to answer a question. Some wait for ever, such as `bluetoothctl`
/// when its service is stopped.
const ANSWER_LIMIT: Duration = Duration::from_secs(30);

/// Whether this only asks. What changes something, or waits for a person, has no limit: stopping it
/// halfway would be worse than waiting.
fn only_asks(program: &str, args: &[&str]) -> bool {
    let name = program.rsplit('/').next().unwrap_or(program);
    let word = args.iter().find(|arg| !arg.starts_with('-')).copied();
    let has = |option: &str| args.contains(&option);
    match name {
        "pgrep" | "mokutil" | "mountpoint" | "modinfo" | "lspci" | "id" | "getenforce"
        | "getent" | "aa-status" | "journalctl" | "wl-paste" => true,
        "systemctl" => word.is_some_and(|word| {
            word.starts_with("is-")
                || word.starts_with("list-")
                || matches!(word, "show" | "status" | "cat" | "show-environment")
        }),
        "bluetoothctl" => matches!(word, Some("show" | "devices" | "info")),
        "chronyc" => word != Some("makestep"),
        "firewall-cmd" => args.iter().all(|arg| {
            ["--get-", "--list-", "--query-", "--state", "--zone="]
                .iter()
                .any(|start| arg.starts_with(start))
        }),
        "flatpak" => {
            matches!(word, Some("list" | "info" | "ps"))
                || word == Some("override") && has("--show")
        }
        "fwupdmgr" => word.is_some_and(|word| word == "security" || word.starts_with("get-")),
        "ip" => !["add", "del", "delete", "set", "replace", "flush"]
            .into_iter()
            .any(has),
        "nft" => word == Some("list"),
        "podman" => matches!(word, Some("ps" | "inspect" | "images")),
        "resolvectl" => matches!(word, Some("dns" | "status" | "query")) && args.len() <= 2,
        "rpm-ostree" => word == Some("status"),
        "ufw" => word == Some("status"),
        "wg" => word == Some("show"),
        _ => false,
    }
}

pub fn run_cmd(program: &str, args: &[&str]) -> Result<CmdOutput> {
    let limit = only_asks(program, args).then_some(ANSWER_LIMIT);
    let mut command = Command::new(program);
    command.args(args);
    if crate::dialog::is_dialog(program) {
        let _ = mark_inherited_fds_cloexec();
        let output = crate::dialog::run(&mut command);
        return Ok(answer(
            &output.with_context(|| format!("failed to execute `{program}`"))?,
        ));
    }
    run_within(&mut command, limit)
}

/// For a command that only asks.
pub(crate) fn ask(command: &mut Command) -> Result<CmdOutput> {
    run_within(command, Some(ANSWER_LIMIT))
}

fn run_within(command: &mut Command, limit: Option<Duration>) -> Result<CmdOutput> {
    let _ = mark_inherited_fds_cloexec();
    let program = command.get_program().to_string_lossy().into_owned();
    let failed = || format!("failed to execute `{program}`");
    let output = match limit {
        None => command.output().with_context(failed)?,
        Some(limit) => {
            let child = command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(failed)?;
            wait_within(child, limit)
                .with_context(failed)?
                .with_context(|| {
                    trf!(
                        "{program} did not answer in {seconds} seconds",
                        program,
                        seconds = limit.as_secs()
                    )
                })?
        }
    };

    Ok(answer(&output))
}

fn answer(output: &std::process::Output) -> CmdOutput {
    CmdOutput {
        success: output.status.success(),
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

/// Nothing if it did not end in time. Then it is stopped.
fn wait_within(mut child: Child, limit: Duration) -> std::io::Result<Option<Output>> {
    let end = Instant::now() + limit;
    let (sender, texts) = mpsc::channel();
    let read = |is_error: bool, pipe: Option<Box<dyn Read + Send>>| {
        let sender = sender.clone();
        std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut text);
            }
            let _ = sender.send((is_error, text));
        });
    };
    read(false, child.stdout.take().map(|pipe| Box::new(pipe) as _));
    read(true, child.stderr.take().map(|pipe| Box::new(pipe) as _));

    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut in_time = true;
    for _ in 0..2 {
        match texts.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok((true, text)) => stderr = text,
            Ok((false, text)) => stdout = text,
            Err(_) => in_time = false,
        }
    }
    while in_time {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(Output {
                status,
                stdout,
                stderr,
            }));
        }
        in_time = Instant::now() < end;
        std::thread::sleep(Duration::from_millis(2));
    }
    let _ = child.kill();
    // One that is stuck in the kernel does not even end like this.
    std::thread::spawn(move || child.wait());
    Ok(None)
}

/// Starts a program whose output is read while it runs. The caller has to wait for it.
pub fn spawn_reading(program: &str, args: &[&str]) -> Result<Child> {
    let _ = mark_inherited_fds_cloexec();
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("failed to spawn `{program}`"))
}

pub fn run_cmd_with_stdin(program: &str, args: &[&str], stdin_data: &str) -> Result<CmdOutput> {
    run_cmd_with_stdin_streaming(program, args, stdin_data, &mut |_| {})
}

pub fn run_cmd_with_stdin_streaming(
    program: &str,
    args: &[&str],
    stdin_data: &str,
    on_line: &mut dyn FnMut(&str),
) -> Result<CmdOutput> {
    use std::io::{BufRead, BufReader};
    let _ = mark_inherited_fds_cloexec();
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn `{program}`"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_data.as_bytes());
    }

    let stderr_handle = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });

    let mut stdout = String::new();
    if let Some(pipe) = child.stdout.take() {
        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        while reader.read_line(&mut line)? > 0 {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            on_line(trimmed);
            stdout.push_str(&line);
            line.clear();
        }
    }

    let status = child
        .wait()
        .with_context(|| format!("failed waiting for `{program}`"))?;
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(CmdOutput {
        success: status.success(),
        code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

/// Resolves only protected files. Check the directory containing each symlink
/// as well as each component of the canonical destination.
pub(crate) fn trusted_system_file(
    requested: &Path,
    executable: bool,
) -> Result<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let path = requested.canonicalize().with_context(|| {
        trf!(
            "{path}, installed by the administrator, is missing",
            path = requested.display()
        )
    })?;
    for part in requested.ancestors().chain(path.ancestors()) {
        let meta = part.symlink_metadata()?;
        anyhow::ensure!(
            meta.uid() == 0 && (meta.is_symlink() || meta.mode() & 0o022 == 0),
            trf!(
                "Path not protected by the administrator in {path}",
                path = part.display()
            )
        );
    }
    let meta = path.metadata()?;
    anyhow::ensure!(
        meta.is_file() && (!executable || meta.mode() & 0o111 != 0),
        tr("The system file is not valid")
    );
    Ok(path)
}

/// Whether only the administrator can change it, or what is on the way to it.
pub(crate) fn is_protected(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(real) = path.canonicalize() else {
        return false;
    };
    path.ancestors().chain(real.ancestors()).all(|part| {
        part.symlink_metadata()
            .is_ok_and(|meta| meta.uid() == 0 && (meta.is_symlink() || meta.mode() & 0o022 == 0))
    })
}

/// Whether another process has `text` in its command line, as `pgrep -f` would tell.
pub(crate) fn process_runs(text: &str) -> bool {
    let own = std::process::id().to_string();
    let processes = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    processes
        .map(|entry| entry.file_name())
        .filter(|name| name.as_encoded_bytes()[0].is_ascii_digit() && *name != *own)
        .any(|pid| {
            std::fs::read(Path::new("/proc").join(pid).join("cmdline"))
                .is_ok_and(|line| line.windows(text.len()).any(|part| part == text.as_bytes()))
        })
}

pub fn command_exists(program: &str) -> bool {
    if program.contains('/') {
        return Path::new(program).exists();
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if Path::new(dir).join(program).is_file() {
                return true;
            }
        }
    }
    false
}

pub fn read_file_trimmed(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

pub fn read_sysctl(key: &str) -> Option<String> {
    let rel = key.replace('.', "/");
    read_file_trimmed(format!("/proc/sys/{rel}"))
}

pub fn systemctl_is_active(unit: &str, user: bool) -> bool {
    let args: Vec<&str> = if user {
        vec!["--user", "is-active", "--quiet", unit]
    } else {
        vec!["is-active", "--quiet", unit]
    };
    run_cmd("systemctl", &args)
        .map(|o| o.success)
        .unwrap_or(false)
}

pub fn current_uid() -> u32 {
    read_file_trimmed("/proc/self/status")
        .and_then(|txt| {
            txt.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u32>().ok())
        })
        .unwrap_or(1000)
}

/// Lightweight local HTTP/1.1 request over `TcpStream` (used for Blocky API at 127.0.0.1:4000).
pub fn http_local_request(addr: &str, method: &str, path: &str) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr).with_context(|| format!("connect to {addr}"))?;
    let timeout = Duration::from_secs(2);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: aegis/0.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;

    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((resp.as_str(), ""));
    let status_code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    Ok((status_code, body.trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_does_not_answer_is_stopped() {
        let ask = |script: &str, limit| {
            let limit = Some(Duration::from_millis(limit));
            run_within(Command::new("sh").args(["-c", script]), limit)
        };
        let start = Instant::now();
        assert!(ask("exec sleep 60", 100).is_err());
        // Neither does one that closes its output, or that leaves another one with it open.
        assert!(ask("exec >&- 2>&-; exec sleep 60", 100).is_err());
        assert!(ask("sleep 5 & exit 0", 100).is_err());
        assert!(start.elapsed() < Duration::from_secs(4));

        // More than what fits in a pipe, in both.
        let script = "head -c 300000 /dev/zero; head -c 300000 /dev/zero >&2; exit 3";
        let out = ask(script, 60_000).unwrap();
        assert_eq!((out.stdout.len(), out.stderr.len()), (300_000, 300_000));
        assert_eq!((out.success, out.code), (false, 3));
    }

    #[test]
    fn only_questions_have_a_limit() {
        for line in [
            "systemctl --user show aegis-watchd.service",
            "systemctl is-active x",
            "/usr/bin/flatpak list --app",
            "flatpak info --show-permissions org.example.App",
            "bluetoothctl show",
            "rpm-ostree status --json",
            "nft list table inet x",
            "ip -o addr show",
            "resolvectl dns",
            "firewall-cmd --get-default-zone",
        ] {
            let words: Vec<_> = line.split(' ').collect();
            assert!(only_asks(words[0], &words[1..]), "{line}");
        }
        for line in [
            "systemctl enable --now x",
            "systemctl reboot --firmware-setup",
            "flatpak update -y",
            "flatpak override --user --nosocket=x11 org.example.App",
            "bluetoothctl power on",
            "rpm-ostree kargs --append=x",
            "nft delete table inet x",
            "ip route replace default dev x",
            "resolvectl dns eth0 127.0.0.1",
            "firewall-cmd --permanent --zone=trusted --add-interface=x",
            "fwupdmgr security-fix x",
            "podman pull x",
            "/usr/bin/pkexec x",
            "/usr/bin/kdialog --inputbox x",
        ] {
            let words: Vec<_> = line.split(' ').collect();
            assert!(!only_asks(words[0], &words[1..]), "{line}");
        }
    }
}
