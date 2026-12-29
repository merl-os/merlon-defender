use super::policy::{
    LOW_SENSITIVITY_SSH_SUFFIXES, TETRAGON_AWS_ALLOWED_BINARIES, TETRAGON_SSH_ALLOWED_BINARIES,
};
use std::path::Path;

fn browser_dirs() -> impl Iterator<Item = &'static str> {
    super::browser::BROWSERS
        .iter()
        .flat_map(|b| b.dirs.iter().copied())
}

/// Renders `/etc/audit/rules.d/99-aegis-edr.rules` watching sensitive vaults, keyrings,
/// SSH/Cloud/Dev credentials, user persistence paths, security configs, and what runs a program from
/// memory. Not what every application does all the time, such as writing its own data or creating a
/// `memfd`: it would push everything else out of the log.
pub fn render_auditd_rules(home: &Path, uid: u32) -> String {
    let h = home.to_string_lossy();
    let mut browser = String::new();
    for dir in browser_dirs() {
        browser.push_str(&format!(
            "-a always,exit -F arch=b64 -F dir={h}/{dir} -F perm=r -F euid=0 -k aegis-edr-browser\n"
        ));
    }
    let startup: String = super::startup_files::places()
        .map(|path| format!("-w {h}/{path} -p wa -k aegis-edr-persist\n"))
        .collect();
    format!(
        r#"# Managed by Aegis EDR — Kernel Audit Rules (Layer 1, lightweight)
# Install with: `aegisctl edr install-auditd`

# 1. Monitor Aegis oo7 Master Wallet keyring reads/writes
-w {h}/.local/share/aegis/keyrings -p rwa -k aegis-edr-wallet

# 2. Privileged browser reads, including sessions (installer skips missing directories)
{browser}
# 3. Monitor Developer & Cloud Credentials (supply-chain stealer targets)
-w {h}/.ssh -p rwa -k aegis-edr-creds
-w {h}/.aws -p rwa -k aegis-edr-creds
-w {h}/.kube -p rwa -k aegis-edr-creds
-w {h}/.git-credentials -p rwa -k aegis-edr-creds
-w {h}/.cargo/credentials.toml -p rwa -k aegis-edr-creds
-w {h}/.pypirc -p rwa -k aegis-edr-creds
-w {h}/.npmrc -p rwa -k aegis-edr-creds

# 4. Monitor User Persistence & Shell Dotfile Tampering
{startup}-w {h}/.local/bin -p wa -k aegis-edr-persist

# 5. Monitor critical Aegis/security configuration tampering
-w /etc/opensnitchd/default-config.json -p wa -k aegis-edr-tamper
-w /etc/opensnitchd/system-fw.json -p wa -k aegis-edr-tamper
-w /etc/blocky/config.yml -p wa -k aegis-edr-tamper
-w /etc/wireguard -p rwa -k aegis-edr-tamper

# 6. Monitor process memory injection & fileless execution syscalls for user UID {uid}
-a always,exit -F arch=b64 -S ptrace -S process_vm_readv -S process_vm_writev -F auid={uid} -k aegis-edr-ptrace
-a always,exit -F arch=b64 -S execveat -F auid={uid} -k aegis-edr-fileless
"#
    )
}

pub(super) const BROWSER_FILES: &[&str] = &[
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "logins.json",
    "key4.db",
    "places.sqlite",
    "Cookies",
    "Cookies-journal",
    "Login Data",
    "Local State",
    "History",
    "recovery.jsonlz4",
    "recovery.baklz4",
    "sessionstore.jsonlz4",
];

/// Renders Cilium Tetragon `TracingPolicy` YAML (Layer 2 — CrowdStrike-grade eBPF kernel sensor).
/// Covers oo7 Master Wallet, SSH/AWS credentials, and `sys_ptrace`. `own` are the programs of
/// Security (`policy::own_programs`).
pub fn render_tetragon_policy(home: &Path, own: &[String], enforce_sigkill: bool) -> String {
    render_with_browser_block(home, own, enforce_sigkill, None)
}

pub(super) fn render_with_browser_block(
    home: &Path,
    own: &[String],
    enforce_sigkill: bool,
    block: Option<&str>,
) -> String {
    let browser_suffixes = BROWSER_FILES
        .iter()
        .map(|name| format!(r#"                - "/{name}""#))
        .collect::<Vec<_>>()
        .join("\n");
    let h = home.to_string_lossy();
    let browser_prefixes = browser_dirs()
        .map(|dir| format!(r#"                - "{h}/{dir}/""#))
        .collect::<Vec<_>>()
        .join("\n");
    let browser_block = block
        .map(|exe| {
            format!(
                r#"          matchBinaries:
            - operator: "In"
              values:
                - "{exe}"
          matchActions:
            - action: Sigkill
        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
{browser_prefixes}
            - index: 0
              operator: "Postfix"
              values:
{browser_suffixes}
"#
            )
        })
        .unwrap_or_default();
    let action_block = if enforce_sigkill {
        "          matchActions:\n            - action: Sigkill\n"
    } else {
        "      # Detect-only mode (re-run with --enforce to enable kernel-level blocking)\n"
    };
    let keyring_bins = own
        .iter()
        .map(|bin| format!("                - \"{bin}\""))
        .collect::<Vec<_>>()
        .join("\n");
    let ssh_excluded_suffixes = LOW_SENSITIVITY_SSH_SUFFIXES
        .iter()
        .map(|sfx| format!("                - \"{sfx}\""))
        .collect::<Vec<_>>()
        .join("\n");
    let ssh_bins = TETRAGON_SSH_ALLOWED_BINARIES
        .iter()
        .map(|bin| format!("                - \"{bin}\""))
        .collect::<Vec<_>>()
        .join("\n");
    let aws_bins = TETRAGON_AWS_ALLOWED_BINARIES
        .iter()
        .map(|bin| format!("                - \"{bin}\""))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: aegis-vault-edr
spec:
  kprobes:
    - call: "security_file_open"
      syscall: false
      args:
        - index: 0
          type: "file"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
                - "{h}/.local/share/aegis/keyrings"
          matchBinaries:
            - operator: "NotIn"
              values:
{keyring_bins}
{action_block}        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
                - "{h}/.ssh/"
            - index: 0
              operator: "NotPostfix"
              values:
{ssh_excluded_suffixes}
          matchBinaries:
            - operator: "NotIn"
              values:
{ssh_bins}
{action_block}        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
                - "{h}/.aws/"
          matchBinaries:
            - operator: "NotIn"
              values:
{aws_bins}
{action_block}        # Browser opens are observational even when vault enforcement is enabled.
        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
{browser_prefixes}
            - index: 0
              operator: "Postfix"
              values:
{browser_suffixes}
{browser_block}    - call: "sys_ptrace"
      syscall: true
      args:
        - index: 0
          type: "int"
        - index: 1
          type: "int"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Equal"
              values:
                - "16"
                - "4"
                - "2"
"#
    )
}

/// Renders a Podman Quadlet (`/etc/containers/systemd/aegis-tetragon.container`) so Tetragon
/// runs cleanly on Fedora Kinoite / Atomic without touching `rpm-ostree`.
/// v1.8.0. By its content and not by its name, which could be given to something else: it runs with
/// every permission. `browser_apply.rs` only trusts it.
pub(super) const TETRAGON_IMAGE: &str = "quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d";

pub fn render_tetragon_quadlet() -> String {
    r#"[Unit]
Description=Aegis Layer-2 eBPF EDR Sensor (Cilium Tetragon)
After=network-online.target

[Container]
Image=@IMAGE@
ContainerName=aegis-tetragon
PodmanArgs=--privileged --pid=host --cgroupns=host
Volume=/sys/kernel/btf/vmlinux:/var/lib/tetragon/btf:ro
Volume=/sys/fs/bpf:/sys/fs/bpf
Volume=/etc/aegis/tetragon:/etc/tetragon/tetragon.tp.d:ro
Volume=/var/log/aegis:/var/log/aegis:Z
Exec=--export-allowlist='{"event_set":["PROCESS_KPROBE"]}' --export-filename=/var/log/aegis/tetragon-events.json --export-file-max-size-mb=10 --export-file-max-backups=2 --tracing-policy-dir=/etc/tetragon/tetragon.tp.d

[Service]
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
"#
    .replace("@IMAGE@", TETRAGON_IMAGE)
}
