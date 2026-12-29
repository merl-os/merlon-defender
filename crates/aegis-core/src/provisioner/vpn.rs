use super::files::write_managed;
use super::{Commands, ExecutedStep, ProvisionOptions};
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::system::Plan;
use anyhow::{Result, bail};
use std::path::Path;

/// Instead of a key, in the tunnel that used to be written here. It could never connect.
const OLD_PLACEHOLDER: &str = "PLACEHOLDER_GENERATE_WITH_WGCF_REGISTER";

pub(super) fn step_warp(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
    phase: super::Phase,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let mut commands = Commands::new(env);
    if phase.system() {
        let bypass_script = render_warp_bypass_sh(&opts.target_user, env.uid());
        changed |= write_managed(
            env,
            Path::new("/etc/wireguard/warp-bypass.sh"),
            &bypass_script,
            0o755,
            opts.dry_run,
        )?;
        changed |= write_managed(
            env,
            Path::new("/etc/NetworkManager/dispatcher.d/90-warp-bypass"),
            NM_WARP_DISPATCHER,
            0o755,
            opts.dry_run,
        )?;

        if !opts.dry_run {
            commands.run("loginctl", &["enable-linger", &opts.target_user]);
        }
    }
    if phase.user() {
        let home = env.home_dir();
        changed |= write_managed(
            env,
            &home.join(".config/systemd/user/vpnbypass.slice"),
            VPNBYPASS_SLICE,
            0o644,
            opts.dry_run,
        )?;
        changed |= write_managed(
            env,
            &home.join(".local/bin/sin-warp"),
            SIN_WARP_SCRIPT,
            0o755,
            opts.dry_run,
        )?;

        if !opts.dry_run {
            commands.run("systemctl", &["--user", "daemon-reload"]);
            commands.run(
                "systemctl",
                &["--user", "enable", "--now", &cfg.bypass_slice],
            );
        }
    }
    // The key of the tunnel comes from its provider: it is the VPN page that asks for it.
    let conf = format!("/etc/wireguard/{}.conf", cfg.warp_interface);
    let unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let mut without_tunnel = false;
    if phase.system() && !opts.dry_run {
        match env.read_file(Path::new(&conf)) {
            Ok(text) if text.contains(OLD_PLACEHOLDER) => {
                without_tunnel = true;
                commands.run("systemctl", &["disable", "--now", &unit]);
                let mut plan = Plan::new(env);
                plan.set(&conf, None, 0o600)?;
                plan.apply(|| Ok(()), || Ok(()))?;
                changed = true;
            }
            Ok(_) => {
                commands.run("systemctl", &["enable", "--now", &unit]);
            }
            Err(_) if !env.path_exists(Path::new(&conf)) => without_tunnel = true,
            Err(error) => commands.failures.push(format!("{conf} · {error:#}")),
        }
    }

    Ok(ExecutedStep {
        id: "warp".into(),
        module: "network-dns".into(),
        description: match phase {
            super::Phase::User => tr("Set up the applications that skip WARP"),
            super::Phase::System => tr("Set up the WireGuard tunnel and the WARP rules"),
            super::Phase::Both => tr("Set up WARP and the application exceptions"),
        }
        .into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: without_tunnel
            .then(|| tr("There is no tunnel yet. Set it up in the VPN page of Security.").into()),
        failures: commands.failures,
    })
}

pub(super) fn validate_posix_username(user: &str) -> Result<()> {
    let bytes = user.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !valid {
        bail!(tr("Invalid POSIX user name for warp-bypass.sh"));
    }
    Ok(())
}

pub(crate) fn render_warp_bypass_sh(target_user: &str, uid: u32) -> String {
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

ACTION="${{1:-up}}"
RULE_PRIO=100
BYPASS_USER="${{BYPASS_USER:-{target_user}}}"
BYPASS_UID="$(id -u "${{BYPASS_USER}}" 2>/dev/null || echo {uid})"
BYPASS_CGROUP="user.slice/user-${{BYPASS_UID}}.slice/user@${{BYPASS_UID}}.service/vpnbypass.slice"
BYPASS_CGROUP_FS="/sys/fs/cgroup/${{BYPASS_CGROUP}}"

clear_rules() {{
  while ip -4 rule del priority "${{RULE_PRIO}}" 2>/dev/null; do :; done
  nft delete table inet warp_mss 2>/dev/null || true
  nft delete table inet warp_bypass 2>/dev/null || true
}}

ensure_bypass_cgroup() {{
  if [[ ! -d "${{BYPASS_CGROUP_FS}}" ]]; then
    systemctl --machine="${{BYPASS_USER}}@.host" --user start vpnbypass.slice 2>/dev/null || true
  fi
}}

apply_rules() {{
  clear_rules
  while read -r iface ip_cidr; do
    case "${{iface}}" in
      ""|lo|warp|podman*|veth*|virbr*|docker*|br-*) continue ;;
    esac
    local ip_addr="${{ip_cidr%%/*}}"
    if [[ -n "${{ip_addr}}" ]]; then
      ip -4 rule add from "${{ip_addr}}/32" lookup main priority "${{RULE_PRIO}}"
      sysctl -qw "net.ipv4.conf.${{iface}}.rp_filter=2" 2>/dev/null || true
    fi
  done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{{print $2, $4}}')

  sysctl -qw net.ipv4.conf.all.rp_filter=2 2>/dev/null || true
  ensure_bypass_cgroup

  if [[ -d "${{BYPASS_CGROUP_FS}}" ]]; then
    nft -f - <<EOF
table inet warp_bypass {{
  chain forward {{
    type filter hook forward priority mangle; policy accept;
    oifname "warp" tcp flags syn tcp option maxseg size set rt mtu
  }}
  chain output {{
    type route hook output priority mangle; policy accept;
    socket cgroupv2 level 4 "${{BYPASS_CGROUP}}" ip daddr != {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} meta mark set 0xca6c
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    meta mark 0xca6c oifname != "lo" masquerade
  }}
}}
EOF
  else
    nft -f - <<EOF
table inet warp_bypass {{
  chain forward {{
    type filter hook forward priority mangle; policy accept;
    oifname "warp" tcp flags syn tcp option maxseg size set rt mtu
  }}
}}
EOF
  fi
}}

case "${{ACTION}}" in
  up) apply_rules ;;
  down) clear_rules ;;
  *) echo "Usage: $0 {{up|down}}" >&2; exit 1 ;;
esac
"#
    )
}

pub(crate) const NM_WARP_DISPATCHER: &str = r#"#!/usr/bin/env bash
IFACE="${1:-}"
STATUS="${2:-}"

case "${IFACE}" in
  ""|lo|warp|podman*|veth*|virbr*|docker*|br-*) exit 0 ;;
esac

case "${STATUS}" in
  up|dhcp4-change|down) ;;
  *) exit 0 ;;
esac

if ! systemctl is-active --quiet wg-quick@warp.service; then
  exit 0
fi

exec 9>/run/warp-dispatcher.lock
flock -w 10 9 || exit 0

if [[ "${STATUS}" == "up" || "${STATUS}" == "dhcp4-change" ]]; then
  sleep 1
  if ip -4 route show default | grep -qv 'dev warp'; then
    systemctl restart wg-quick@warp.service || true
  fi
elif [[ "${STATUS}" == "down" ]]; then
  sleep 1
  if ip -4 route show default | grep -qv 'dev warp'; then
    systemctl restart wg-quick@warp.service || true
  elif [[ -x /etc/wireguard/warp-bypass.sh ]]; then
    /etc/wireguard/warp-bypass.sh up || true
  fi
fi
"#;

const VPNBYPASS_SLICE: &str = "[Unit]\nDescription=User slice for apps bypassing Cloudflare WARP\n\n[Install]\nWantedBy=default.target\n";

const SIN_WARP_SCRIPT: &str = "#!/usr/bin/env bash\nset -euo pipefail\nexec systemd-run --user --quiet --slice=vpnbypass.slice --scope -- \"$@\"\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_username_validator_blocks_shell_injection() {
        assert!(validate_posix_username("user").is_ok());
        assert!(validate_posix_username("_svc-user_1").is_ok());
        for bad in ["", "-root", "user$(id)", "a\"b", "user;rm", "User", "a/b"] {
            assert!(
                validate_posix_username(bad).is_err(),
                "expected err for {bad}"
            );
        }
    }
}
