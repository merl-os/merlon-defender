#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Route {
    pub page: &'static str,
    pub subtab: Option<&'static str>,
}

pub(crate) fn resolve_route(raw: &str) -> Route {
    match raw.trim().to_lowercase().as_str() {
        "activity" | "live" | "actividad" | "alerts" | "alertas" | "notices" => Route {
            page: "activity",
            subtab: Some("alerts"),
        },
        "activity-edr" => Route {
            page: "activity",
            subtab: Some("edr"),
        },
        "activity-unread" => Route {
            page: "activity",
            subtab: Some("unread"),
        },
        "activity-alerts" => Route {
            page: "activity",
            subtab: Some("alerts-only"),
        },
        "events" | "eventos" => Route {
            page: "activity",
            subtab: Some("events"),
        },
        "history" | "historial" => Route {
            page: "activity",
            subtab: Some("history"),
        },
        "connections" | "conexiones" => Route {
            page: "connections",
            subtab: None,
        },
        "dns" | "blocky" => Route {
            page: "dns",
            subtab: None,
        },
        "vpn" | "warp" => Route {
            page: "vpn",
            subtab: None,
        },
        "opensnitch" | "firewall" | "cortafuegos" => Route {
            page: "opensnitch",
            subtab: None,
        },
        "edr" | "amenazas" | "threats" | "sensores" => Route {
            page: "edr",
            subtab: None,
        },
        "vaults" | "vault" | "bovedas" => Route {
            page: "vaults",
            subtab: None,
        },
        "system" | "sistema" => Route {
            page: "system",
            subtab: None,
        },
        "services" | "daemons" | "servicios" => Route {
            page: "system",
            subtab: Some("services"),
        },
        "firmware" | "bios" => Route {
            page: "system",
            subtab: Some("firmware"),
        },
        "plan" | "provision" => Route {
            page: "system",
            subtab: Some("plan"),
        },
        _ => Route {
            page: "overview",
            subtab: None,
        },
    }
}

#[cfg(test)]
pub(crate) fn normalize_page_id(raw: &str) -> &'static str {
    resolve_route(raw).page
}

pub(crate) fn parse_cli_from_args(args: &[std::ffi::OsString]) -> (Option<Route>, bool) {
    let mut route = None;
    let mut toggle = false;
    let mut iter = args.iter().skip(1).peekable();
    while let Some(arg) = iter.next() {
        let s = arg.to_string_lossy();
        if s == "--toggle" {
            toggle = true;
        } else if s == "--page" {
            if let Some(next) = iter.next_if(|arg| !arg.to_string_lossy().starts_with("--")) {
                route = Some(resolve_route(&next.to_string_lossy()));
            }
        } else if let Some(rest) = s.strip_prefix("--page=") {
            route = Some(resolve_route(rest));
        }
    }
    (route, toggle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> (Option<Route>, bool) {
        let args: Vec<_> = args.iter().map(std::ffi::OsString::from).collect();
        parse_cli_from_args(&args)
    }

    #[test]
    fn tray_routes_and_plan_accept_both_page_formats() {
        for (raw, expected) in [
            (
                "overview",
                Route {
                    page: "overview",
                    subtab: None,
                },
            ),
            (
                "activity",
                Route {
                    page: "activity",
                    subtab: Some("alerts"),
                },
            ),
            (
                "activity-unread",
                Route {
                    page: "activity",
                    subtab: Some("unread"),
                },
            ),
            (
                "dns",
                Route {
                    page: "dns",
                    subtab: None,
                },
            ),
            (
                "vpn",
                Route {
                    page: "vpn",
                    subtab: None,
                },
            ),
            (
                "opensnitch",
                Route {
                    page: "opensnitch",
                    subtab: None,
                },
            ),
            (
                "edr",
                Route {
                    page: "edr",
                    subtab: None,
                },
            ),
            (
                "vaults",
                Route {
                    page: "vaults",
                    subtab: None,
                },
            ),
            (
                "services",
                Route {
                    page: "system",
                    subtab: Some("services"),
                },
            ),
            (
                "firmware",
                Route {
                    page: "system",
                    subtab: Some("firmware"),
                },
            ),
            (
                "plan",
                Route {
                    page: "system",
                    subtab: Some("plan"),
                },
            ),
        ] {
            assert_eq!(
                parse(&["aegis-gtk", "--page", raw]),
                (Some(expected), false)
            );
            assert_eq!(
                parse(&["aegis-gtk", "--toggle", &format!("--page={raw}")]),
                (Some(expected), true)
            );
        }
    }

    #[test]
    fn missing_page_does_not_consume_toggle() {
        assert_eq!(parse(&["aegis-gtk", "--page", "--toggle"]), (None, true));
        assert_eq!(parse(&["aegis-gtk", "--page"]), (None, false));
    }

    #[test]
    fn aliases_and_unknown_pages_are_normalized() {
        assert_eq!(normalize_page_id(" Amenazas "), "edr");
        assert_eq!(normalize_page_id("firewall"), "opensnitch");
        assert_eq!(normalize_page_id("bios"), "system");
        assert_eq!(normalize_page_id("conexiones"), "connections");
        assert_eq!(normalize_page_id("unknown"), "overview");
    }
}
