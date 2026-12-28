use super::{Plan, Request, checked};
use crate::{coredumps, env::SystemEnv, hardening::*};
use anyhow::Result;

/// The same as [`Request::Coredumps`], for who is already in the administration helper.
pub(crate) fn turn_off_dumps(env: &dyn SystemEnv) -> Result<()> {
    hardening(env, Request::Coredumps)
}

pub(super) fn hardening(env: &dyn SystemEnv, request: Request) -> Result<()> {
    use Request::*;
    let kernel = matches!(request, Sysctl | Harden | Unharden);
    let dumps = kernel || matches!(request, Coredumps);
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
    if dumps {
        for (path, conf) in [
            (coredumps::CONF_PATH, coredumps::CONF),
            (coredumps::SYSCTL_PATH, coredumps::SYSCTL_CONF),
        ] {
            plan.set(path, (!matches!(request, Unharden)).then_some(conf), 0o644)?;
        }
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
        let loaded: Vec<_> = [
            (kernel, HARDENING_SYSCTL_PATH),
            (dumps, coredumps::SYSCTL_PATH),
        ]
        .into_iter()
        .filter_map(|(changed, path)| changed.then_some(path))
        .collect();
        if loaded
            .iter()
            .all(|path| env.path_exists(std::path::Path::new(path)))
        {
            for path in loaded {
                checked(env, "sysctl", &["--load", path])?;
            }
        } else {
            checked(env, "sysctl", &["--system"])?;
        }
        if mac && env.service_is_active("NetworkManager.service", false) {
            checked(env, "systemctl", &["reload", "NetworkManager.service"])?;
        }
        Ok(())
    };
    plan.apply(reload, reload)
}
