use super::{Plan, Request, checked};
use crate::{coredumps, env::SystemEnv, hardening::*};
use anyhow::Result;

/// The same as [`Request::Sysctl`], for who is already in the administration helper.
pub(crate) fn harden_kernel(env: &dyn SystemEnv) -> Result<()> {
    hardening(env, Request::Sysctl)
}

/// The same as [`Request::Coredumps`], for who is already in the administration helper.
pub(crate) fn turn_off_dumps(env: &dyn SystemEnv) -> Result<()> {
    hardening(env, Request::Coredumps)
}

/// The same as [`Request::MacOn`] / [`Request::MacOff`], for who is already in the helper.
pub(crate) fn set_mac_randomization(env: &dyn SystemEnv, enable: bool) -> Result<()> {
    hardening(
        env,
        if enable {
            Request::MacOn
        } else {
            Request::MacOff
        },
    )
}

pub(super) fn hardening(env: &dyn SystemEnv, request: Request) -> Result<()> {
    use Request::*;
    let kernel = matches!(request, Sysctl | Harden | Unharden);
    let dumps = kernel || matches!(request, Coredumps);
    let mac = matches!(request, MacOn | MacOff | Harden | Unharden);
    let mut plan = Plan::new(env);
    if kernel {
        let conf = render_hardening_sysctl_conf(env);
        plan.set(
            HARDENING_SYSCTL_PATH,
            (!matches!(request, Unharden)).then_some(conf.as_str()),
            0o644,
        )?;
        drop_old_sysctls(&mut plan)?;
    }
    if dumps {
        coredumps::drop_old_conf(&mut plan)?;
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
    if matches!(request, Harden) {
        for (path, policy) in crate::provisioner::isolation::BROWSER_POLICIES {
            if !env.path_exists(std::path::Path::new(path)) {
                plan.set(path, Some(policy), 0o644)?;
            }
        }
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
                // Not all of them exist in every kernel, for example without IPv6.
                checked(env, "sysctl", &["--ignore", "--load", path])?;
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
