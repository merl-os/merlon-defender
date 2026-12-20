use aegis_core::env::{ChrootFsEnv, SystemEnv};
use aegis_core::kernel_lsm::{
    KargsMethod, LsmBootState, enable_bpf_landlock_lsm_with_env, inspect_lsm_boot_status_with_env,
    plan_lsm_staging,
};
use std::path::{Path, PathBuf};

fn sysroot(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("aegis-lsm-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn write(env: &ChrootFsEnv, path: &str, content: &str) {
    env.write_file(Path::new(path), content, 0o644).unwrap();
}

fn fedora_workstation(name: &str, lsm: &str, newest_options: &str) -> ChrootFsEnv {
    let env = ChrootFsEnv::new(sysroot(name), true, Some("tester"));
    write(&env, "/usr/bin/grubby", "");
    write(&env, "/sys/kernel/security/lsm", lsm);
    write(&env, "/proc/cmdline", "BOOT_IMAGE=/vmlinuz rhgb quiet");
    write(
        &env,
        "/boot/loader/entries/abc-6.9.12-300.fc45.x86_64.conf",
        "title Fedora (6.9.12)\nversion 6.9.12-300.fc45.x86_64\noptions root=UUID=x rhgb quiet\n",
    );
    write(
        &env,
        "/boot/loader/entries/abc-6.10.1-300.fc45.x86_64.conf",
        &format!(
            "title Fedora (6.10.1)\nversion 6.10.1-300.fc45.x86_64\noptions {newest_options}\n"
        ),
    );
    env
}

#[test]
fn missing_lsms_are_reported_as_not_configured_with_a_safe_plan() {
    let env = fedora_workstation(
        "missing",
        "lockdown,capability,yama,selinux\n",
        "root=UUID=x rhgb quiet",
    );
    let st = inspect_lsm_boot_status_with_env(&env);
    assert_eq!(st.state, LsmBootState::NotConfigured);
    assert_eq!(st.method, Some(KargsMethod::Grubby));
    assert!(!st.bpf_active && !st.landlock_active);

    let plan = plan_lsm_staging(&env).unwrap();
    assert_eq!(plan.lsm_value, "lockdown,yama,selinux,bpf,landlock");
    assert!(
        plan.script
            .contains("grubby --update-kernel=ALL --args=lsm=lockdown,yama,selinux,bpf,landlock")
    );
}

#[test]
fn staged_lsm_on_newest_boot_entry_means_reboot_pending() {
    let env = fedora_workstation(
        "pending",
        "lockdown,capability,yama,selinux\n",
        "root=UUID=x rhgb quiet lsm=lockdown,yama,selinux,bpf,landlock",
    );
    let st = inspect_lsm_boot_status_with_env(&env);
    assert_eq!(st.state, LsmBootState::PendingReboot);
    assert!(st.reboot_required());
    assert!(st.bpf_next_boot && st.landlock_next_boot);

    // Re-running the action must not prompt again: it just reminds to reboot.
    let out = enable_bpf_landlock_lsm_with_env(false, &env);
    assert!(out.success);
    assert!(out.message.contains("Reinicia"));
    assert!(env.recorded_commands().is_empty());
}

#[test]
fn running_lsms_are_reported_active() {
    let env = fedora_workstation(
        "active",
        "lockdown,capability,yama,selinux,bpf,landlock\n",
        "root=UUID=x rhgb quiet",
    );
    assert_eq!(
        inspect_lsm_boot_status_with_env(&env).state,
        LsmBootState::Active
    );
}

#[test]
fn ubuntu_uses_a_grub_dropin_that_overrides_older_lsm() {
    let env = ChrootFsEnv::new(sysroot("ubuntu"), true, Some("tester"));
    write(&env, "/usr/sbin/update-grub", "");
    write(
        &env,
        "/sys/kernel/security/lsm",
        "lockdown,capability,landlock,yama,apparmor\n",
    );
    write(&env, "/proc/cmdline", "BOOT_IMAGE=/vmlinuz quiet splash");
    write(
        &env,
        "/etc/default/grub",
        "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\n",
    );
    assert_eq!(
        inspect_lsm_boot_status_with_env(&env).state,
        LsmBootState::NotConfigured
    );

    let plan = plan_lsm_staging(&env).unwrap();
    assert_eq!(plan.method, KargsMethod::GrubDropIn);
    assert_eq!(plan.lsm_value, "lockdown,landlock,yama,apparmor,bpf");
    assert!(plan.script.contains("99-aegis-lsm.cfg"));

    write(
        &env,
        "/etc/default/grub.d/99-aegis-lsm.cfg",
        "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT lsm=lockdown,landlock,yama,apparmor,bpf\"\n",
    );
    assert_eq!(
        inspect_lsm_boot_status_with_env(&env).state,
        LsmBootState::PendingReboot
    );
}

#[test]
fn unreadable_securityfs_never_stages_lsm() {
    let env = ChrootFsEnv::new(sysroot("unknown"), true, Some("tester"));
    write(&env, "/usr/bin/grubby", "");
    assert_eq!(
        inspect_lsm_boot_status_with_env(&env).state,
        LsmBootState::Unknown
    );
    assert!(plan_lsm_staging(&env).is_err());
    assert!(!enable_bpf_landlock_lsm_with_env(false, &env).success);
}

#[test]
fn unreadable_grub_config_fails_closed_instead_of_wiping_boot_args() {
    let env = ChrootFsEnv::new(sysroot("unreadable-grub"), true, Some("tester"));
    write(&env, "/usr/bin/grub-mkconfig", "");
    write(
        &env,
        "/sys/kernel/security/lsm",
        "lockdown,capability,yama,selinux\n",
    );
    write(&env, "/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=UUID=x");
    // `/etc/default/grub` is missing/unreadable; must fail closed rather than overwriting with empty content
    assert!(plan_lsm_staging(&env).is_err());
    assert!(!enable_bpf_landlock_lsm_with_env(false, &env).success);
}
