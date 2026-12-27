//! Puts a tunnel in the system. Runs in the administration helper.
use super::{VpnSource, VpnTunnel, WireGuardProfile};
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::opensnitch_config::{OPENSNITCH_SYSTEM_FW_PATH, detect_opensnitch_unit};
use crate::provisioner::{NM_WARP_DISPATCHER, build_or_patch_system_fw, render_warp_bypass_sh};
use crate::system::{Caller, Plan, checked};
use anyhow::{Result, ensure};
use std::path::Path;
use std::time::Duration;

/// Its scripts, the exceptions and the checks know the tunnel by this name, whoever provides it.
const INTERFACE: &str = "warp";
const UNIT: &str = "wg-quick@warp.service";
const CONF_PATH: &str = "/etc/wireguard/warp.conf";
const SCRIPT_PATH: &str = "/etc/wireguard/warp-bypass.sh";
const DISPATCHER_PATH: &str = "/etc/NetworkManager/dispatcher.d/90-warp-bypass";
const OWN_DNS_PATH: &str = "/etc/systemd/resolved.conf.d/10-blocky.conf";
pub(super) const TUNNEL_PATH: &str = "/etc/aegis/vpn.json";

const HANDSHAKE_SECS: u32 = 20;

/// Replaces the tunnel that there was. If the new one does not connect, everything is left as
/// before: a VPN that does not work would leave the computer without internet.
pub(crate) fn install(
    env: &dyn SystemEnv,
    caller: &Caller,
    source: VpnSource,
    profile: &WireGuardProfile,
) -> Result<()> {
    profile.validate().map_err(anyhow::Error::msg)?;
    let own_dns = env.path_exists(Path::new(OWN_DNS_PATH));
    let tunnel = VpnTunnel {
        source,
        endpoint: profile.endpoint().into(),
        covers_ipv6: profile.covers_ipv6(),
    };
    let mut plan = Plan::new(env);
    let script = render_warp_bypass_sh(&caller.name, caller.uid);
    plan.set(SCRIPT_PATH, Some(&script), 0o755)?;
    plan.set(DISPATCHER_PATH, Some(NM_WARP_DISPATCHER), 0o755)?;
    let conf = profile.render(own_dns, SCRIPT_PATH);
    plan.set(CONF_PATH, Some(&conf), 0o600)?;
    let mut json = serde_json::to_string_pretty(&tunnel)?;
    json.push('\n');
    plan.set(TUNNEL_PATH, Some(&json), 0o644)?;

    // The outbound firewall would block the tunnel itself.
    let firewall = env.path_exists(Path::new(OPENSNITCH_SYSTEM_FW_PATH));
    if firewall && let Some(server) = profile.endpoint_v4() {
        plan.update(OPENSNITCH_SYSTEM_FW_PATH, 0o644, |previous| {
            build_or_patch_system_fw(previous, &server.ip().to_string(), server.port()).map(Some)
        })?;
    }

    let live = env.root() == Path::new("/");
    let was_active = live && env.service_is_active(UNIT, false);
    let restart_firewall = || -> Result<()> {
        let unit = detect_opensnitch_unit(env);
        if live && firewall && env.service_is_active(&unit, false) {
            checked(env, "systemctl", &["restart", &unit])?;
        }
        Ok(())
    };
    plan.apply(
        || {
            if !live {
                return Ok(());
            }
            restart_firewall()?;
            // The exceptions hang from the session of the user, which has to be there when the
            // tunnel starts with the computer.
            checked(env, "loginctl", &["enable-linger", &caller.name])?;
            let connected = checked(env, "systemctl", &["restart", UNIT])
                .and_then(|()| wait_for_handshake(env))
                .and_then(|()| checked(env, "systemctl", &["enable", UNIT]));
            if connected.is_err() {
                // With its files still in place: without them it could not be taken down.
                let _ = env.run_cmd("systemctl", &["stop", UNIT]);
            }
            connected
        },
        || {
            restart_firewall()?;
            if was_active {
                checked(env, "systemctl", &["restart", UNIT])?;
            }
            Ok(())
        },
    )
}

/// The interface comes up even if nobody answers: only the handshake shows that it works.
fn wait_for_handshake(env: &dyn SystemEnv) -> Result<()> {
    for _ in 0..HANDSHAKE_SECS {
        let out = env.run_cmd("wg", &["show", INTERFACE, "latest-handshakes"])?;
        if out.success && has_handshake(&out.stdout) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    ensure!(
        false,
        tr("The VPN server does not answer. Check the file, or try another server")
    );
    Ok(())
}

/// Lines with the key of the server and the time of the last one, which is 0 if there was none.
fn has_handshake(output: &str) -> bool {
    output.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .and_then(|time| time.parse::<u64>().ok())
            .is_some_and(|time| time > 0)
    })
}

/// `None` with a tunnel that was not set up from here.
pub(crate) fn inspect(env: &dyn SystemEnv) -> Option<VpnTunnel> {
    serde_json::from_str(&env.read_file(Path::new(TUNNEL_PATH)).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_without_handshake_is_not_connected() {
        assert!(!has_handshake(""));
        assert!(!has_handshake("key=\t0\n"));
        assert!(has_handshake("key=\t1766740000\n"));
    }
}
