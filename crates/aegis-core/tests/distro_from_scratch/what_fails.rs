use super::*;

fn bootstrap(sim: &SimLinuxEnv) -> aegis_core::provisioner::ProvisionReport {
    AegisProvisioner::bootstrap(&default_test_config(), sim, &test_opts()).expect("bootstrap")
}

#[test]
fn a_tunnel_without_a_key_is_neither_written_nor_started() {
    let conf = Path::new("/etc/wireguard/warp.conf");
    // What it used to write.
    let old = "[Interface]\nPrivateKey = PLACEHOLDER_GENERATE_WITH_WGCF_REGISTER\n";
    for before in [None, Some(old)] {
        let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
        if let Some(text) = before {
            sim.write_file(conf, text, 0o600).unwrap();
        }
        let report = bootstrap(&sim);
        assert!(!sim.path_exists(conf));
        assert!(!sim.service_is_active("wg-quick@warp.service", false));
        let started = |command: &String| command.contains("enable --now wg-quick");
        assert!(!sim.command_log().iter().any(started));
        assert_eq!(report.failures(), Vec::<String>::new());
        let step = |id: &str| report.steps_executed.iter().find(|step| step.id == id);
        assert!(step("warp").unwrap().note.is_some());
    }
}

#[test]
fn what_could_not_be_done_is_told_and_the_rest_goes_on() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite).with_tunnel();
    let missing = ["loginctl", "sysctl"];
    for command in missing {
        sim.state.lock().unwrap().available_cmds.remove(command);
    }
    let failures = bootstrap(&sim).failures();
    assert_eq!(failures.len(), 3, "{failures:?}");
    assert!(failures[0].starts_with("warp · loginctl enable-linger tester · "));
    for error in &failures[1..] {
        assert!(
            error.starts_with("kernel-hardening · sysctl --ignore --load /etc/sysctl.d/99-aegis-")
        );
        assert!(error.ends_with("sysctl: command not found"));
    }
    assert!(sim.path_exists(Path::new("/etc/aegis/aegis.toml")));
}

#[test]
fn the_files_of_before_do_not_undo_the_new_ones() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let sysctl = Path::new("/etc/sysctl.d/99-hardening.conf");
    let dumps = Path::new("/etc/systemd/coredump.conf.d/10-disable.conf");
    let write = |path: &Path, text: &str| sim.write_file(path, text, 0o644).unwrap();
    write(
        sysctl,
        "kernel.yama.ptrace_scope = 1\nfs.suid_dumpable = 0\nnet.ipv6.conf.all.accept_redirects = 0\n",
    );
    write(dumps, "[Coredump]\nStorage=none\nProcessSizeMax=0\n");
    bootstrap(&sim);
    assert!(!sim.path_exists(sysctl));
    assert!(!sim.path_exists(dumps));
    let ptrace = sim.read_sysctl("kernel.yama.ptrace_scope");
    assert_eq!(ptrace.as_deref(), Some("2"));

    // What somebody else has written there is theirs.
    write(sysctl, "kernel.yama.ptrace_scope = 1\nvm.swappiness = 10\n");
    write(dumps, "[Coredump]\nStorage=external\n");
    bootstrap(&sim);
    assert!(sim.path_exists(sysctl));
    assert!(sim.path_exists(dumps));
}

#[test]
fn the_menu_of_the_boot_loader_is_made_again() {
    for (file, key, tool, command) in [
        (
            "/etc/default/limine",
            "KERNEL_CMDLINE[default]",
            "limine-mkinitcpio",
            "limine-mkinitcpio",
        ),
        (
            "/etc/default/grub",
            "GRUB_CMDLINE_LINUX_DEFAULT",
            "grub-mkconfig",
            "grub-mkconfig -o /boot/grub/grub.cfg",
        ),
    ] {
        let sim = SimLinuxEnv::new(DistroKind::CachyOs);
        sim.remove_path(Path::new("/etc/sdboot-manage.conf"))
            .unwrap();
        sim.write_file(Path::new(file), &format!("{key}=\"quiet\"\n"), 0o644)
            .unwrap();
        sim.state.lock().unwrap().available_cmds.insert(tool.into());
        assert_eq!(bootstrap(&sim).failures(), Vec::<String>::new());
        assert_eq!(
            sim.read_file(Path::new(file)).unwrap(),
            format!("{key}=\"quiet init_on_alloc=1 slab_nomerge\"\n")
        );
        assert!(sim.command_log().iter().any(|line| line == command));
        assert!(!sim.path_exists(Path::new("/etc/sdboot-manage.conf")));
    }
}
