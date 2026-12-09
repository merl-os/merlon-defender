use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub success: bool,
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_cmd(program: &str, args: &[&str]) -> Result<CmdOutput> {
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

/// Runs a privileged command using `pkexec` (for GUI / Polkit) or `sudo` (for CLI).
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
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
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
    run_cmd("systemctl", &args).map(|o| o.success).unwrap_or(false)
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

    let (head, body) = resp
        .split_once("\r\n\r\n")
        .unwrap_or((resp.as_str(), ""));
    let status_code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    Ok((status_code, body.trim().to_string()))
}
