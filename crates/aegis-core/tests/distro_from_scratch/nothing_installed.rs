use super::*;

#[test]
fn without_flatpaks_nor_vaults_there_is_nothing_to_review_in_them() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    sim.state.lock().unwrap().flatpak_apps.clear();
    let mut cfg = default_test_config();
    cfg.hardened_app_flatpaks = vec!["org.qbittorrent.qBittorrent".into()];
    sim.write_file(
        &cfg.vault_state_path_with_env(&sim),
        r#"{"autolock_enabled": true, "open_count": 0, "total_apps": 0, "vaults": []}"#,
        0o600,
    )
    .unwrap();
    let statuses = |snap: &SystemSnapshot| -> BTreeMap<String, Severity> {
        let checks = snap.shields.iter().flat_map(|s| &s.checks);
        checks.map(|c| (c.id.clone(), c.status)).collect()
    };

    let found = statuses(&AegisEngine::new(cfg.clone()).inspect_with_env(&sim));
    assert_eq!(found["vault-inventory"], Severity::NotApplicable);
    assert_eq!(found["flatpak-browsers"], Severity::NotApplicable);
    assert!(!found.contains_key("flatpak-apps"));

    // With one of them installed, only that one is looked at.
    sim.state
        .lock()
        .unwrap()
        .flatpak_apps
        .insert("org.mozilla.firefox".into());
    let snap = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_eq!(statuses(&snap)["flatpak-browsers"], Severity::Warn);
    let checks = snap.shields.iter().flat_map(|s| &s.checks);
    let browsers = checks
        .filter(|c| c.id == "flatpak-browsers")
        .next()
        .unwrap();
    assert!(browsers.detail.contains("firefox") && !browsers.detail.contains("Chromium"));
}
