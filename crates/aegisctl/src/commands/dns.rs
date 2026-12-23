use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use aegis_core::dns_config::{
    self, BlockyStatus, CuratedBlocklist, CuratedDnsProvider, CustomUpstream, DnsApplyScope,
    DnsMode, DnsProtocol, DnsUpstream, FilterProvider, apply_dns_filtering, apply_dns_resolution,
    apply_dns_settings_with_scope, render_allowlist_file, render_blocky_config,
    render_resolved_dropin, validate_dns_settings, validate_domain_entry,
    validate_public_https_url,
};
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum DnsCommands {
    /// Inspect live DNS resolution, leak protection, and filtering configuration
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Enable, disable (safely switching to Direct DoT), pause, resume, or refresh Blocky DNS
    Blocky {
        /// Action: on | off | pause | pause-15m | resume | refresh
        action: String,
    },
    /// Configure DNS resolution and/or filtering settings independently
    Set {
        /// Mode: blocky | direct-dot | dhcp
        #[arg(long)]
        mode: Option<String>,
        /// Upstream protocol (Blocky): doh-dot | doh | dot
        #[arg(long)]
        protocol: Option<String>,
        /// Curated provider (or pair like quad9+dns4eu): quad9 | dns4eu | cloudflare-security | cloudflare | digitale-gesellschaft | adguard | controld-p0 | controld-p1 | controld-p2
        #[arg(long)]
        provider: Option<String>,
        /// Optional redundant secondary curated provider (or 'none' to clear)
        #[arg(long)]
        secondary_provider: Option<String>,
        /// Custom public HTTPS DoH upstream URL (switches upstream to custom)
        #[arg(long)]
        custom_doh: Option<String>,
        /// Custom public DoT TLS hostname (switches upstream to custom)
        #[arg(long)]
        custom_dot: Option<String>,
        /// Custom public IPv4 address for DoT/bootstrap (repeatable, max 2)
        #[arg(long = "custom-ip")]
        custom_ips: Vec<String>,
        /// Hide queried domain names in Blocky logs (true | false)
        #[arg(long)]
        privacy_logs: Option<bool>,
        /// Enable Extended DNS Errors RFC 8914 (true | false)
        #[arg(long)]
        ede: Option<bool>,
        /// Enable or disable local Blocky filtering independently (true | false)
        #[arg(long)]
        filtering: Option<bool>,
        /// Curated filtering provider: none | hagezi | oisd | 1hosts | stevenblack | adguard
        #[arg(long)]
        filter_provider: Option<String>,
        /// Curated blocklist profile or legacy filter preset (off | security | light | normal | pro | pro-plus | ultimate | oisd-small | oisd-big | 1hosts-lite | 1hosts-xtra | stevenblack | adguard)
        #[arg(long)]
        filter: Option<String>,
        /// Independent anti-malware & phishing Threat Intelligence feed (true | false)
        #[arg(long)]
        threat_intel: Option<bool>,
        /// Preview generated Blocky, allowlist & systemd-resolved configs without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// Manage local Blocky allowlist domains (/etc/blocky/allowlist.txt)
    Allowlist {
        /// Action: list | add | remove
        action: String,
        /// Domain name (for add/remove)
        domain: Option<String>,
    },
    /// Manage manual Blocky denylist domains
    Denylist {
        /// Action: list | add | remove
        action: String,
        /// Domain name (for add/remove)
        domain: Option<String>,
    },
    /// Manage custom HTTPS blocklist URLs
    CustomLists {
        /// Action: list | add | remove
        action: String,
        /// Public HTTPS URL (for add/remove)
        url: Option<String>,
    },
}

pub(super) fn dns(engine: &AegisEngine, action: DnsCommands) -> ExitCode {
    match action {
        DnsCommands::Status { json } => cmd_status(engine, json),
        DnsCommands::Blocky { action } => cmd_blocky(engine, &action),
        DnsCommands::Set {
            mode,
            protocol,
            provider,
            secondary_provider,
            custom_doh,
            custom_dot,
            custom_ips,
            privacy_logs,
            ede,
            filtering,
            filter_provider,
            filter,
            threat_intel,
            dry_run,
        } => cmd_set(
            engine,
            SetArgs {
                mode,
                protocol,
                provider,
                secondary_provider,
                custom_doh,
                custom_dot,
                custom_ips,
                privacy_logs,
                ede,
                filtering,
                filter_provider,
                filter,
                threat_intel,
                dry_run,
            },
        ),
        DnsCommands::Allowlist { action, domain } => {
            cmd_domain_list(engine, true, &action, domain.as_deref())
        }
        DnsCommands::Denylist { action, domain } => {
            cmd_domain_list(engine, false, &action, domain.as_deref())
        }
        DnsCommands::CustomLists { action, url } => {
            cmd_custom_lists(engine, &action, url.as_deref())
        }
    }
}

fn cmd_status(engine: &AegisEngine, json: bool) -> ExitCode {
    let st = engine.dns_state();
    if json {
        println!("{}", serde_json::to_string_pretty(&st).unwrap());
        return ExitCode::SUCCESS;
    }
    let blk_badge = match st.blocky_status() {
        BlockyStatus::Filtering => "\x1b[32mACTIVO · FILTRANDO\x1b[0m",
        BlockyStatus::Disabled => "\x1b[32mACTIVO · SOLO CIFRADO\x1b[0m",
        BlockyStatus::Paused => "\x1b[33mACTIVO · EN PAUSA\x1b[0m",
        BlockyStatus::ActiveUnknown => "\x1b[33mACTIVO · API SIN RESPUESTA\x1b[0m",
        BlockyStatus::Stopped => "\x1b[90mDETENIDO\x1b[0m",
    };
    let res = &st.settings.resolution;
    let flt = &st.settings.filtering;
    let leaks = if res.mode == DnsMode::SystemDhcp {
        "Modo DHCP (sin cifrar)".to_string()
    } else if !st.resolved_runtime.leaked_links.is_empty() {
        format!(
            "Fuga detectada: {}",
            st.resolved_runtime.leaked_links.join(", ")
        )
    } else if st.resolved_runtime.nm_leak_protection {
        "Protegido (sin DNS por interfaz)".to_string()
    } else {
        "Revisar NetworkManager".to_string()
    };

    println!("{BOLD}Aegis DNS y Filtrado:{RESET}");
    println!("  {DIM}Modo:{RESET}            {}", res.mode.label());
    println!("  {DIM}Blocky:{RESET}          [{blk_badge}]");
    println!("  {DIM}Protocolo:{RESET}       {}", res.protocol.label());
    println!(
        "  {DIM}Proveedor:{RESET}       {}",
        res.upstream.summary_label()
    );
    println!("  {DIM}Resolved DNS:{RESET}    {}", st.active_resolved_dns);
    println!("  {DIM}Fugas DNS:{RESET}       {leaks}");
    println!(
        "  {DIM}Log privacy:{RESET}     {}",
        if res.log_privacy {
            "oculto (privacy: true)"
        } else {
            "visible (privacy: false)"
        }
    );
    println!("  {DIM}Filtrado local:{RESET}  {}", flt.summary_label());
    println!(
        "  {DIM}Excepciones:{RESET}     {} permitidos · {} bloqueos manuales · {} listas HTTPS",
        flt.allowlist.len(),
        flt.manual_denylist.len(),
        flt.custom_lists.len()
    );
    ExitCode::SUCCESS
}

fn finish_outcome(res: aegis_core::model::ActionOutcome) -> ExitCode {
    aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
    if res.success {
        println!("\x1b[32m[OK]\x1b[0m {}", res.message);
        ExitCode::SUCCESS
    } else {
        eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
        ExitCode::from(1)
    }
}

fn cmd_blocky(engine: &AegisEngine, action: &str) -> ExitCode {
    match action.to_lowercase().as_str() {
        "pause" => finish_outcome(engine.execute_action("blocky-pause-5m", false)),
        "pause-15m" => finish_outcome(engine.execute_action("blocky-pause-15m", false)),
        "resume" => finish_outcome(engine.execute_action("blocky-resume", false)),
        "refresh" => finish_outcome(engine.execute_action("blocky-refresh", false)),
        "on" | "enable" => {
            let mut res = engine.dns_state().settings.resolution;
            res.mode = DnsMode::Blocky;
            finish_outcome(apply_dns_resolution(&res, &engine.config, false))
        }
        "off" | "disable" => {
            let mut res = engine.dns_state().settings.resolution;
            res.mode = DnsMode::DirectDot;
            finish_outcome(apply_dns_resolution(&res, &engine.config, false))
        }
        other => {
            eprintln!(
                "\x1b[31m[ERR]\x1b[0m Acción desconocida '{other}' (válidas: on, off, pause, pause-15m, resume, refresh)."
            );
            ExitCode::from(1)
        }
    }
}

struct SetArgs {
    mode: Option<String>,
    protocol: Option<String>,
    provider: Option<String>,
    secondary_provider: Option<String>,
    custom_doh: Option<String>,
    custom_dot: Option<String>,
    custom_ips: Vec<String>,
    privacy_logs: Option<bool>,
    ede: Option<bool>,
    filtering: Option<bool>,
    filter_provider: Option<String>,
    filter: Option<String>,
    threat_intel: Option<bool>,
    dry_run: bool,
}

fn cmd_set(engine: &AegisEngine, args: SetArgs) -> ExitCode {
    let mut settings = engine.dns_state().settings;
    let mut touched_res = false;
    let mut touched_flt = false;

    if let Some(m) = args.mode {
        let Some(parsed) = DnsMode::parse(&m) else {
            eprintln!("\x1b[31m[ERR]\x1b[0m --mode no válido '{m}' (blocky, direct-dot, dhcp).");
            return ExitCode::from(1);
        };
        settings.resolution.mode = parsed;
        touched_res = true;
    }
    if let Some(p) = args.protocol {
        let Some(parsed) = DnsProtocol::parse(&p) else {
            eprintln!("\x1b[31m[ERR]\x1b[0m --protocol no válido '{p}' (doh-dot, doh, dot).");
            return ExitCode::from(1);
        };
        settings.resolution.protocol = parsed;
        touched_res = true;
    }
    if let Some(pr) = args.provider {
        let Some(parsed) = DnsUpstream::parse_preset(&pr) else {
            eprintln!("\x1b[31m[ERR]\x1b[0m --provider no válido '{pr}'.");
            return ExitCode::from(1);
        };
        settings.resolution.upstream = parsed;
        touched_res = true;
    }
    if let Some(sec) = args.secondary_provider {
        let lower = sec.trim().to_lowercase();
        let next_sec = if matches!(lower.as_str(), "none" | "off" | "ninguno") {
            None
        } else {
            let Some(p) = CuratedDnsProvider::parse(&lower) else {
                eprintln!("\x1b[31m[ERR]\x1b[0m --secondary-provider no válido '{sec}'.");
                return ExitCode::from(1);
            };
            Some(p)
        };
        match &mut settings.resolution.upstream {
            DnsUpstream::Curated { secondary, .. } => *secondary = next_sec,
            DnsUpstream::Custom(_) => {
                eprintln!(
                    "\x1b[31m[ERR]\x1b[0m --secondary-provider solo aplica a proveedores del catálogo."
                );
                return ExitCode::from(1);
            }
        }
        touched_res = true;
    }
    if args.custom_doh.is_some() || args.custom_dot.is_some() || !args.custom_ips.is_empty() {
        let mut custom = match &settings.resolution.upstream {
            DnsUpstream::Custom(c) => c.clone(),
            DnsUpstream::Curated { .. } => CustomUpstream {
                doh_url: None,
                dot_hostname: None,
                ipv4_addrs: Vec::new(),
            },
        };
        if let Some(doh) = args.custom_doh {
            custom.doh_url = (!doh.trim().is_empty()).then_some(doh.trim().to_string());
        }
        if let Some(dot) = args.custom_dot {
            custom.dot_hostname = (!dot.trim().is_empty()).then_some(dot.trim().to_string());
        }
        if !args.custom_ips.is_empty() {
            custom.ipv4_addrs = args.custom_ips;
        }
        settings.resolution.upstream = DnsUpstream::Custom(custom);
        touched_res = true;
    }
    if let Some(priv_logs) = args.privacy_logs {
        settings.resolution.log_privacy = priv_logs;
        touched_res = true;
    }
    if let Some(ede_val) = args.ede {
        settings.resolution.ede_enabled = ede_val;
        touched_res = true;
    }

    if let Some(fp) = args.filter_provider {
        let Some(prov) = FilterProvider::parse(&fp) else {
            eprintln!(
                "\x1b[31m[ERR]\x1b[0m --filter-provider no válido '{fp}' (none, hagezi, oisd, 1hosts, stevenblack, adguard)."
            );
            return ExitCode::from(1);
        };
        settings.filtering.curated = prov.default_list();
        touched_flt = true;
    }
    if let Some(f) = args.filter {
        if let Some(list) = CuratedBlocklist::parse(&f) {
            settings.filtering.enabled = true;
            settings.filtering.curated = Some(list);
            if list.provider() == FilterProvider::HaGeZi && args.threat_intel.is_none() {
                settings.filtering.threat_intel = true;
            }
        } else if !settings.filtering.apply_legacy_preset(&f) {
            eprintln!("\x1b[31m[ERR]\x1b[0m --filter no válido '{f}'.");
            return ExitCode::from(1);
        }
        touched_flt = true;
    }
    if let Some(tif) = args.threat_intel {
        settings.filtering.threat_intel = tif;
        touched_flt = true;
    }
    if let Some(en) = args.filtering {
        settings.filtering.enabled = en;
        touched_flt = true;
    }

    if let Err(msg) = validate_dns_settings(&settings) {
        eprintln!("\x1b[31m[ERR]\x1b[0m {msg}");
        return ExitCode::from(1);
    }

    if args.dry_run {
        println!("{BOLD}--- Preview /etc/blocky/config.yml ---{RESET}");
        println!("{}", render_blocky_config(&settings, &engine.config));
        println!("{BOLD}--- Preview /etc/blocky/allowlist.txt ---{RESET}");
        println!("{}", render_allowlist_file(&settings.filtering.allowlist));
        println!("{BOLD}--- Preview /etc/systemd/resolved.conf.d/10-blocky.conf ---{RESET}");
        match render_resolved_dropin(&settings, &engine.config) {
            Some(txt) => println!("{txt}"),
            None => println!("{DIM}(eliminado — se restaura DHCP del sistema){RESET}"),
        }
        return ExitCode::SUCCESS;
    }

    let scope = match (touched_res, touched_flt) {
        (false, true) => DnsApplyScope::FilteringOnly,
        (true, false) => DnsApplyScope::ResolutionOnly,
        _ => DnsApplyScope::Full,
    };
    finish_outcome(apply_dns_settings_with_scope(
        &settings,
        scope,
        &engine.config,
        false,
    ))
}

fn cmd_domain_list(
    engine: &AegisEngine,
    is_allow: bool,
    action: &str,
    domain: Option<&str>,
) -> ExitCode {
    let mut flt = engine.dns_state().settings.filtering;
    let label = if is_allow {
        "Dominios permitidos (allowlist)"
    } else {
        "Dominios bloqueados manualmente (denylist)"
    };
    match action.to_lowercase().as_str() {
        "list" => {
            let list = if is_allow {
                &flt.allowlist
            } else {
                &flt.manual_denylist
            };
            println!("{BOLD}{label} ({}):{RESET}", list.len());
            for d in list {
                println!("  - {d}");
            }
            ExitCode::SUCCESS
        }
        "add" => {
            let Some(raw) = domain else {
                eprintln!("\x1b[31m[ERR]\x1b[0m Indica un dominio.");
                return ExitCode::from(1);
            };
            if is_allow {
                return finish_outcome(dns_config::allow_domain(raw, &engine.config, false));
            }
            let norm = match validate_domain_entry(raw) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                    return ExitCode::from(1);
                }
            };
            if !flt.manual_denylist.contains(&norm) {
                flt.manual_denylist.push(norm);
            }
            finish_outcome(apply_dns_filtering(&flt, &engine.config, false))
        }
        "remove" | "rm" | "del" => {
            let Some(raw) = domain else {
                eprintln!("\x1b[31m[ERR]\x1b[0m Indica el dominio a eliminar.");
                return ExitCode::from(1);
            };
            let target = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            let list = if is_allow {
                &mut flt.allowlist
            } else {
                &mut flt.manual_denylist
            };
            let before = list.len();
            list.retain(|d| d != &target);
            if list.len() == before {
                eprintln!("\x1b[31m[ERR]\x1b[0m El dominio «{target}» no estaba en la lista.");
                return ExitCode::from(1);
            }
            let scope = if is_allow {
                DnsApplyScope::AllowlistOnly
            } else {
                DnsApplyScope::FilteringOnly
            };
            let mut full = engine.dns_state().settings;
            full.filtering = flt;
            finish_outcome(apply_dns_settings_with_scope(
                &full,
                scope,
                &engine.config,
                false,
            ))
        }
        other => {
            eprintln!("\x1b[31m[ERR]\x1b[0m Acción no válida '{other}' (list | add | remove).");
            ExitCode::from(1)
        }
    }
}

fn cmd_custom_lists(engine: &AegisEngine, action: &str, url: Option<&str>) -> ExitCode {
    let mut flt = engine.dns_state().settings.filtering;
    match action.to_lowercase().as_str() {
        "list" => {
            println!(
                "{BOLD}Listas HTTPS personalizadas ({}):{RESET}",
                flt.custom_lists.len()
            );
            for u in &flt.custom_lists {
                println!("  - {u}");
            }
            ExitCode::SUCCESS
        }
        "add" => {
            let Some(raw) = url else {
                eprintln!("\x1b[31m[ERR]\x1b[0m Indica una URL HTTPS pública.");
                return ExitCode::from(1);
            };
            let norm = match validate_public_https_url(raw) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                    return ExitCode::from(1);
                }
            };
            if !flt.custom_lists.contains(&norm) {
                flt.custom_lists.push(norm);
            }
            finish_outcome(apply_dns_filtering(&flt, &engine.config, false))
        }
        "remove" | "rm" | "del" => {
            let Some(raw) = url else {
                eprintln!("\x1b[31m[ERR]\x1b[0m Indica la URL a eliminar.");
                return ExitCode::from(1);
            };
            let target = raw.trim();
            let before = flt.custom_lists.len();
            flt.custom_lists.retain(|u| u != target);
            if flt.custom_lists.len() == before {
                eprintln!("\x1b[31m[ERR]\x1b[0m La lista «{target}» no estaba configurada.");
                return ExitCode::from(1);
            }
            finish_outcome(apply_dns_filtering(&flt, &engine.config, false))
        }
        other => {
            eprintln!("\x1b[31m[ERR]\x1b[0m Acción no válida '{other}' (list | add | remove).");
            ExitCode::from(1)
        }
    }
}
