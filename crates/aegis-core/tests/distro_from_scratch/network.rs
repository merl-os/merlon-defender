use super::*;

impl SimLinuxEnv {
    pub(super) fn has_dns_leak(&self, st: &SimState) -> bool {
        let nm = self
            .read_file(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"))
            .unwrap_or_default();
        let nm_ok = nm.contains("dns=none") && nm.contains("systemd-resolved=false");

        let resolved = self
            .read_file(Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"))
            .unwrap_or_default();
        let resolved_ok = resolved.contains("127.0.0.1:5354");

        let resolv_ok = self.is_symlink(Path::new("/etc/resolv.conf"))
            || self
                .read_file(Path::new("/etc/resolv.conf"))
                .map(|c| c.contains("127.0.0.53") || c.contains("127.0.0.1"))
                .unwrap_or(false);

        let reverted = st.reverted_ifaces.contains("enp7s0");

        !(nm_ok
            && resolved_ok
            && resolv_ok
            && reverted
            && st.active_sys_units.contains("systemd-resolved.service"))
    }

    pub(super) fn is_blocky_reachable(&self, st: &SimState) -> bool {
        if !st.active_sys_units.contains("blocky.service") {
            return false;
        }
        let has_selinux = matches!(
            self.distro,
            DistroKind::FedoraKinoite | DistroKind::FedoraWorkstation
        );
        if has_selinux {
            let quadlet = self
                .read_file(Path::new("/etc/containers/systemd/blocky.container"))
                .unwrap_or_default();
            if !quadlet.contains(":ro,Z") {
                return false;
            }
        }
        if st.active_sys_units.contains("firewalld.service") {
            let trusted_ok = st
                .firewalld
                .sources_run
                .get("trusted")
                .map(|s| s.contains("10.88.0.0/16"))
                .unwrap_or(false);
            if !trusted_ok {
                return false;
            }
        }
        true
    }

    pub(super) fn is_warp_allowed_by_opensnitch(&self, st: &SimState) -> bool {
        if !st.active_sys_units.contains("opensnitch.service") {
            return true;
        }
        let def_cfg = self
            .read_file(Path::new("/etc/opensnitchd/default-config.json"))
            .unwrap_or_default();
        let default_is_deny = serde_json::from_str::<serde_json::Value>(&def_cfg)
            .ok()
            .and_then(|v| {
                v.get("DefaultAction")
                    .and_then(|a| a.as_str())
                    .map(str::to_string)
            })
            .map(|a| a.eq_ignore_ascii_case("deny"))
            .unwrap_or(false);
        if !default_is_deny {
            return true;
        }
        let sys_fw = self
            .read_file(Path::new("/etc/opensnitchd/system-fw.json"))
            .unwrap_or_default();
        check_opensnitch_warp_exclusion(&sys_fw, "162.159.192.1", "2408")
    }
}
