use crate::{l10n::tr, trf};
use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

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

pub fn run_cmd(program: &str, args: &[&str]) -> Result<CmdOutput> {
    let _ = mark_inherited_fds_cloexec();
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `{program}`"))?;

    Ok(CmdOutput {
        success: output.status.success(),
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    })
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

    let output = child
        .wait_with_output()
        .with_context(|| format!("failed waiting for `{program}`"))?;

    Ok(CmdOutput {
        success: output.status.success(),
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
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

pub fn run_privileged(program: &str, args: &[&str], prefer_pkexec: bool) -> Result<CmdOutput> {
    if current_uid() == 0 {
        return run_cmd(program, args);
    }

    let elevator = if prefer_pkexec && command_exists("pkexec") {
        "pkexec"
    } else if command_exists("sudo") {
        "sudo"
    } else if command_exists("pkexec") {
        "pkexec"
    } else {
        bail!("neither pkexec nor sudo is available");
    };

    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push(program);
    full_args.extend_from_slice(args);
    run_cmd(elevator, &full_args)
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
