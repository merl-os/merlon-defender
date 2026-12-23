use super::files::{write_if_missing, write_managed};
use super::{ExecutedStep, ProvisionOptions};
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use anyhow::{Result, bail};
use std::path::Path;

pub(super) fn step_warp(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
    phase: super::Phase,
) -> Result<ExecutedStep> {
    let mut changed = false;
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

        // Preserve existing WireGuard private key if already provisioned
        let warp_conf = render_warp_conf(&cfg.warp_endpoint_ip, cfg.warp_endpoint_port);
        changed |= write_if_missing(
            env,
            Path::new("/etc/wireguard/warp.conf"),
            &warp_conf,
            0o600,
            opts.dry_run,
        )?;

        if !opts.dry_run {
            let _ = env.run_privileged("loginctl", &["enable-linger", &opts.target_user], false);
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
        let downloads_dir = resolve_downloads_dir(&home, env);
        let qbt_quadlet = render_qbittorrent_quadlet(&cfg.bypass_slice, &downloads_dir);
        changed |= write_managed(
            env,
            &home.join(".config/containers/systemd/qbittorrent.container"),
            &qbt_quadlet,
            0o644,
            opts.dry_run,
        )?;
        changed |= write_managed(
            env,
            &home.join(
                ".config/systemd/user/app-flatpak-com.valvesoftware.Steam-.scope.d/10-slice.conf",
            ),
            "[Scope]\nSlice=vpnbypass.slice\n",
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
            let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
            let _ = env.run_cmd(
                "systemctl",
                &["--user", "enable", "--now", &cfg.bypass_slice],
            );
            let _ = env.run_cmd("systemctl", &["--user", "start", "qbittorrent.service"]);
        }
    }
    if phase.system() && !opts.dry_run {
        let unit = format!("wg-quick@{}.service", cfg.warp_interface);
        let _ = env.run_privileged("systemctl", &["enable", "--now", &unit], false);
    }

    Ok(ExecutedStep {
        id: "warp".into(),
        module: "network-dns".into(),
        description: match phase {
            super::Phase::User => "Configurar las aplicaciones que omiten WARP",
            super::Phase::System => "Configurar el túnel WireGuard y las reglas de WARP",
            super::Phase::Both => "Configurar WARP y las excepciones de aplicaciones",
        }
        .into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

fn resolve_downloads_dir(home: &Path, env: &dyn SystemEnv) -> String {
    if let Ok(out) = env.run_cmd("xdg-user-dir", &["DOWNLOAD"])
        && out.success
    {
        let trimmed = out.stdout.trim();
        if trimmed.starts_with('/') {
            return trimmed.to_string();
        }
    }
    let descargas = home.join("Descargas");
    if env.path_exists(&descargas) {
        return descargas.display().to_string();
    }
    home.join("Downloads").display().to_string()
}

fn render_qbittorrent_quadlet(bypass_slice: &str, downloads_dir: &str) -> String {
    format!(
        "[Unit]
Description=qBittorrent Headless Client (WebUI)
Wants=network-online.target {bypass_slice}
After=network-online.target {bypass_slice}

[Container]
Image=docker.io/qbittorrentofficial/qbittorrent-nox@sha256:e1f616788e97894585e831da5a104aa09c6d91526fd00d5d931fff047dc3d8bf
ContainerName=qbittorrent
Timezone=local
UserNS=keep-id
SecurityLabelDisable=true
ReadOnly=true
Tmpfs=/tmp:rw,noexec,nosuid,size=64m
NoNewPrivileges=true
DropCapability=ALL
Environment=HOME=/config
Environment=QBT_LEGAL_NOTICE=confirm
Environment=QBT_WEBUI_PORT=8080
Environment=QBT_TORRENTING_PORT=18730
PublishPort=127.0.0.1:8080:8080/tcp
PublishPort=18730:18730/tcp
PublishPort=18730:18730/udp
Volume=%h/.local/share/qbittorrent:/config
Volume={downloads_dir}:{downloads_dir}

[Service]
Slice={bypass_slice}
Restart=always
RestartSec=5
TimeoutStartSec=120

[Install]
WantedBy=default.target
"
    )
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
        bail!("Nombre de usuario POSIX inválido para warp-bypass.sh");
    }
    Ok(())
}

fn render_warp_conf(endpoint_ip: &str, endpoint_port: u16) -> String {
    format!(
        "[Interface]
PrivateKey = PLACEHOLDER_GENERATE_WITH_WGCF_REGISTER
Address = 172.16.0.2/32
MTU = 1280
# No DNS= line: keep 100% of DNS routed through Blocky
PostUp = /etc/wireguard/warp-bypass.sh up
PreDown = /etc/wireguard/warp-bypass.sh down

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint_ip}:{endpoint_port}
PersistentKeepalive = 25
"
    )
}

fn render_warp_bypass_sh(target_user: &str, uid: u32) -> String {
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
  *) echo "Uso: $0 {{up|down}}" >&2; exit 1 ;;
esac
"#
    )
}

const NM_WARP_DISPATCHER: &str = r#"#!/usr/bin/env bash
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
    fn qbittorrent_quadlet_is_rootless_hardened_and_localhost_webui() {
        let rendered = render_qbittorrent_quadlet("vpnbypass.slice", "/var/home/alberto/Descargas");
        assert!(rendered.contains("UserNS=keep-id"));
        assert!(rendered.contains("SecurityLabelDisable=true"));
        assert!(rendered.contains("ReadOnly=true"));
        assert!(rendered.contains("DropCapability=ALL"));
        assert!(rendered.contains("NoNewPrivileges=true"));
        assert!(rendered.contains("PublishPort=127.0.0.1:8080:8080/tcp"));
        assert!(rendered.contains("PublishPort=18730:18730/tcp"));
        assert!(rendered.contains("PublishPort=18730:18730/udp"));
        assert!(rendered.contains("Slice=vpnbypass.slice"));
        assert!(
            rendered.contains("Volume=/var/home/alberto/Descargas:/var/home/alberto/Descargas")
        );
    }

    #[test]
    fn posix_username_validator_blocks_shell_injection() {
        assert!(validate_posix_username("alberto").is_ok());
        assert!(validate_posix_username("_svc-user_1").is_ok());
        for bad in [
            "",
            "-root",
            "alberto$(id)",
            "a\"b",
            "user;rm",
            "User",
            "a/b",
        ] {
            assert!(
                validate_posix_username(bad).is_err(),
                "expected err for {bad}"
            );
        }
    }
}
