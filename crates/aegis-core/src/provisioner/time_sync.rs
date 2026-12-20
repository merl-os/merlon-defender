use super::files::write_managed;
use super::{ExecutedStep, ProvisionOptions};
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use anyhow::Result;
use std::path::{Path, PathBuf};

pub(super) fn step_chrony_nts(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let conf_path = Path::new(profile.chrony_conf_path());
    let bak_path = PathBuf::from(format!("{}.pre-nts.bak", profile.chrony_conf_path()));

    if !opts.dry_run
        && env.path_exists(conf_path)
        && !env.path_exists(&bak_path)
        && let Ok(orig) = env.read_file(conf_path)
    {
        env.write_file(&bak_path, &orig, 0o644)?;
    }

    let changed = write_managed(env, conf_path, CHRONY_NTS_CONF, 0o644, opts.dry_run)?;
    if !opts.dry_run {
        crate::watch_guard::begin_maintenance_window_with_env(
            60,
            "Configurando sincronización horaria (Chrony NTS)",
            env,
        );
        let _ = env.run_privileged(
            "systemctl",
            &["enable", "--now", profile.chrony_service_name()],
            false,
        );
        let _ = env.run_privileged(
            "systemctl",
            &["restart", profile.chrony_service_name()],
            false,
        );
    }

    Ok(ExecutedStep {
        id: "chrony-nts".into(),
        module: "network-dns".into(),
        description: format!(
            "Configure NTS-authenticated time sync ({})",
            profile.chrony_conf_path()
        ),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

const CHRONY_NTS_CONF: &str = r#"# NTS-authenticated time synchronization (no unauthenticated DHCP NTP)
server time.cloudflare.com iburst nts
server ptbtime1.ptb.de iburst nts
server ptbtime2.ptb.de iburst nts
server nts.netnod.se iburst nts

driftfile /var/lib/chrony/drift
makestep 1.0 3
rtcsync
ntsdumpdir /var/lib/chrony
leapseclist /usr/share/zoneinfo/leap-seconds.list
logdir /var/log/chrony
port 0
"#;
