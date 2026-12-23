//! Shared Spanish check presentation and UI page routing.
//!
//! Single source of truth consumed by both `aegis-gtk` and `aegis-watchd` so
//! notifications and desktop screens always show identical, plain-Spanish
//! explanations and route every check to the right section.

use crate::model::{CheckResult, Severity};

/// Maps a shield ID to its default UI section route.
pub fn shield_target_page(shield_id: &str) -> &'static str {
    match shield_id {
        "network-dns" => "dns",
        "firewalls" => "opensnitch",
        "hardware-firmware" | "system-updates" | "isolation" => "system",
        "vaults" => "vaults",
        _ => "overview",
    }
}

/// Maps any shield check ID accurately to the section that owns it.
pub fn check_target_page(shield_id: &str, check_id: &str) -> &'static str {
    match check_id {
        "blocky-status" | "dns-leaks" => "dns",
        "warp-tunnel" => "vpn",
        "chrony-nts" => "system",
        id if id.starts_with("opensnitch") || id.contains("firewall") => "opensnitch",
        id if id.starts_with("vault") || id.contains("wallet") => "vaults",
        id if id.contains("secure-boot")
            || id.starts_with("bios")
            || id.starts_with("hsi")
            || id.contains("firmware")
            || id.contains("update")
            || id.contains("selinux")
            || id.contains("apparmor") =>
        {
            "system"
        }
        _ => shield_target_page(shield_id),
    }
}

/// Short human-readable area name for notifications and summaries.
pub fn area_label_es(page: &str) -> &'static str {
    match page {
        "dns" => "DNS",
        "vpn" => "VPN",
        "opensnitch" => "Cortafuegos",
        "vaults" => "Bóvedas",
        "edr" => "EDR",
        "system" => "Sistema",
        _ => "Seguridad",
    }
}

/// Plain-Spanish title for a security check.
pub fn check_title_es<'a>(check_id: &str, fallback: &'a str) -> &'a str {
    match check_id {
        "blocky-status" => "Resolución DNS cifrada y filtrado",
        "dns-leaks" => "Protección contra fugas de DNS",
        "warp-tunnel" => "Túnel VPN (Cloudflare WARP)",
        "chrony-nts" => "Reloj autenticado (Chrony NTS)",
        "opensnitch-daemon" => "Cortafuegos saliente OpenSnitch",
        "inbound-firewall" | "firewalld-zone" => "Cortafuegos entrante del sistema",
        "secure-boot" => "Arranque seguro (Secure Boot)",
        "fwupd-hsi" => "Seguridad de hardware (fwupd HSI)",
        _ => fallback,
    }
}

/// Plain-Spanish explanation of a check's current status.
pub fn check_detail_es(check: &CheckResult) -> String {
    let d = check.detail.as_str();
    match check.id.as_str() {
        "blocky-status" if d.contains("PAUSED") => {
            "El proxy Blocky está activo, pero el filtrado de dominios está en pausa.".into()
        }
        "blocky-status" if d.contains("local filtering disabled") => {
            "Proxy Blocky activo con DNS cifrado (filtrado local desactivado intencionadamente)."
                .into()
        }
        "blocky-status" if d.contains("Direct DoT mode active") => {
            "Modo DoT directo activo con systemd-resolved (DNS cifrado sin Blocky).".into()
        }
        "blocky-status" if d.contains("System DHCP DNS mode active") => {
            "El equipo usa el DNS automático del router/ISP sin cifrar (Blocky desactivado).".into()
        }
        "blocky-status" if d.contains("systemd-resolved.service is not active") => {
            "systemd-resolved está detenido mientras el modo DoT directo está configurado.".into()
        }
        "blocky-status" if d.contains("not active") => {
            "El servicio blocky.service está detenido; el proxy DNS configurado no está activo."
                .into()
        }
        "blocky-status" if d.contains("unreachable") => {
            format!("Blocky está activo, pero su API local no responde ({d}).")
        }
        "blocky-status" if d.contains("blocking enabled") => {
            "Proxy Blocky activo con DNS cifrado y filtrado local en marcha.".into()
        }
        "dns-leaks" if d.contains("System DHCP mode active") => {
            "Modo DHCP del router activo; las consultas DNS salen sin cifrar por la red local."
                .into()
        }
        "dns-leaks" if d.contains("Per-link DNS") => {
            format!(
                "Se detectaron servidores DNS por interfaz fuera del DNS cifrado: {}",
                d.trim_start_matches("Per-link DNS detected:").trim()
            )
        }
        "dns-leaks" if d.contains("not pointing solely") => {
            "El DNS global de systemd-resolved no apunta exclusivamente al resolvedor cifrado configurado."
                .into()
        }
        "dns-leaks" if d.contains("exclusively using encrypted DoT") => {
            "DNS global cifrado por DoT directo sin fugas hacia el proveedor de internet.".into()
        }
        "dns-leaks" if d.contains("Global DNS exclusively") => {
            "DNS global dirigido exclusivamente a Blocky, sin fugas hacia el proveedor.".into()
        }
        "warp-tunnel" if check.status == Severity::Ok || d.contains("is UP") => {
            "Túnel WireGuard activo y protegido.".into()
        }
        "warp-tunnel" if d.contains("inactive") => {
            "El túnel WireGuard de Cloudflare WARP está inactivo (tu IP real queda visible).".into()
        }
        "chrony-nts" if d.contains("synchronizing") => {
            "Reloj protegido con NTS: sincronizando la hora en segundo plano (puede tardar unos minutos)."
                .into()
        }
        "chrony-nts" if d.contains("cannot reach") || d.contains("not yet locked") => {
            "Chrony NTS está configurado, pero no consigue contactar con los servidores horarios seguros."
                .into()
        }
        "chrony-nts" if d.contains("not using NTS") => {
            "La sincronización horaria segura (Chrony NTS) no está activada.".into()
        }
        "chrony-nts" if d.contains("synchronized") => {
            "Reloj sincronizado con servidores autenticados por TLS (NTS).".into()
        }
        _ => check.detail.clone(),
    }
}

/// Plain-Spanish remediation hint for non-technical users when a check has a remediation.
pub fn check_remediation_es(check: &CheckResult) -> Option<String> {
    let rem = check.remediation.as_deref().filter(|s| !s.is_empty())?;
    let d = check.detail.as_str();
    let translated = match check.id.as_str() {
        "chrony-nts" if d.contains("cannot reach") || d.contains("not yet locked") => {
            "Comprueba tu conexión a internet o si el cortafuegos bloquea la sincronización horaria."
        }
        "chrony-nts" if d.contains("not using NTS") => {
            "Activa Chrony NTS desde el plan de endurecimiento para proteger el reloj del sistema."
        }
        "blocky-status" if d.contains("PAUSED") => {
            "Reanuda el bloqueo de Blocky desde la sección DNS o con el botón rápido."
        }
        "blocky-status" if d.contains("System DHCP") => {
            "Cambia a Blocky o DoT directo en «DNS y filtrado» para cifrar las consultas."
        }
        "dns-leaks" if d.contains("System DHCP") => {
            "Elige Blocky o DoT directo en «DNS y filtrado» cuando salgas del portal cautivo."
        }
        "warp-tunnel" if check.status != Severity::Ok && d.contains("inactive") => {
            "Activa el túnel WARP desde la sección VPN o con el botón rápido."
        }
        _ => rem,
    };
    Some(translated.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_checks_consistently_across_sections() {
        assert_eq!(check_target_page("network-dns", "blocky-status"), "dns");
        assert_eq!(check_target_page("network-dns", "warp-tunnel"), "vpn");
        assert_eq!(check_target_page("network-dns", "chrony-nts"), "system");
        assert_eq!(
            check_target_page("firewalls", "opensnitch-daemon"),
            "opensnitch"
        );
        assert_eq!(check_target_page("system-updates", "selinux"), "system");
        assert_eq!(check_target_page("vaults", "vault-autolock"), "vaults");
        assert_eq!(shield_target_page("isolation"), "system");
    }

    #[test]
    fn active_warp_with_inactive_bypass_slice_is_not_reported_inactive() {
        let active = CheckResult::ok(
            "warp-tunnel",
            "Cloudflare WARP Tunnel (WireGuard)",
            "Interface `warp` is UP via wg-quick@warp.service; vpnbypass.slice inactive",
            25,
        );
        assert_eq!(
            check_detail_es(&active),
            "Túnel WireGuard activo y protegido."
        );
        assert!(check_remediation_es(&active).is_none());

        let inactive = CheckResult::warn(
            "warp-tunnel",
            "Cloudflare WARP Tunnel (WireGuard)",
            "wg-quick@warp.service is inactive or interface `warp` is down (real IP exposed)",
            "Enable tunnel",
            25,
        );
        assert!(check_detail_es(&inactive).contains("inactivo"));
        assert!(check_remediation_es(&inactive).is_some());
    }

    #[test]
    fn translates_chrony_states_without_raw_cli_commands() {
        let syncing = CheckResult::ok(
            "chrony-nts",
            "Authenticated Time Sync (Chrony NTS)",
            "chronyd.service active with NTS configured in `/etc/chrony.conf` (synchronizing with TLS-authenticated servers)",
            25,
        );
        assert!(check_detail_es(&syncing).contains("sincronizando"));
        assert!(check_remediation_es(&syncing).is_none());

        let unreachable = CheckResult::warn(
            "chrony-nts",
            "Authenticated Time Sync (Chrony NTS)",
            "chronyd.service configured with NTS in `/etc/chrony.conf` but cannot reach any NTS time server",
            "Check internet connectivity or firewall rules for NTS (TCP 4460 / UDP 123)",
            25,
        );
        assert!(check_detail_es(&unreachable).contains("no consigue contactar"));
        let rem = check_remediation_es(&unreachable).unwrap();
        assert!(rem.contains("conexión a internet"));
        assert!(!rem.contains("chronyc"));
    }
}
