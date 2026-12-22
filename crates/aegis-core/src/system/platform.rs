use super::{Plan, Request, checked};
use crate::{env::SystemEnv, hardening::*};
use anyhow::Result;

pub(super) fn hardening(env: &dyn SystemEnv, request: Request) -> Result<()> {
    use Request::*;
    let kernel = matches!(request, Sysctl | Harden | Unharden);
    let mac = matches!(request, MacOn | MacOff | Harden | Unharden);
    let mut plan = Plan::new(env);
    if kernel {
        let conf = render_hardening_sysctl_conf();
        plan.set(
            HARDENING_SYSCTL_PATH,
            (!matches!(request, Unharden)).then_some(conf.as_str()),
            0o644,
        )?;
    }
    if mac {
        let conf = render_mac_randomization_conf();
        plan.set(
            NM_MAC_RAND_PATH,
            (!matches!(request, MacOff | Unharden)).then_some(conf.as_str()),
            0o644,
        )?;
    }
    let reload = || {
        if env.is_container_mode() {
            return Ok(());
        }
        if kernel {
            if env.path_exists(std::path::Path::new(HARDENING_SYSCTL_PATH)) {
                checked(env, "sysctl", &["--load", HARDENING_SYSCTL_PATH])?;
            } else {
                checked(env, "sysctl", &["--system"])?;
            }
        }
        if mac && env.service_is_active("NetworkManager.service", false) {
            checked(env, "systemctl", &["reload", "NetworkManager.service"])?;
        }
        Ok(())
    };
    plan.apply(reload, reload)
}
