pub(crate) fn normalize_page_id(raw: &str) -> &'static str {
    match raw.trim().to_lowercase().as_str() {
        "activity" | "live" | "actividad" => "activity",
        "dns" | "blocky" => "dns",
        "vpn" | "warp" => "vpn",
        "opensnitch" | "firewall" => "opensnitch",
        "edr" | "amenazas" | "threats" => "edr",
        "vaults" | "vault" | "bovedas" => "vaults",
        "services" | "daemons" | "servicios" => "services",
        "firmware" | "bios" => "firmware",
        "plan" | "provision" => "plan",
        _ => "overview",
    }
}

pub(crate) fn parse_cli_from_args(args: &[std::ffi::OsString]) -> (Option<&'static str>, bool) {
    let mut page = None;
    let mut toggle = false;
    let mut iter = args.iter().skip(1).peekable();
    while let Some(arg) = iter.next() {
        let s = arg.to_string_lossy();
        if s == "--toggle" {
            toggle = true;
        } else if s == "--page" {
            if let Some(next) = iter.next_if(|arg| !arg.to_string_lossy().starts_with("--")) {
                page = Some(normalize_page_id(&next.to_string_lossy()));
            }
        } else if let Some(rest) = s.strip_prefix("--page=") {
            page = Some(normalize_page_id(rest));
        }
    }
    (page, toggle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> (Option<&'static str>, bool) {
        let args: Vec<_> = args.iter().map(std::ffi::OsString::from).collect();
        parse_cli_from_args(&args)
    }

    #[test]
    fn tray_routes_and_plan_accept_both_page_formats() {
        for page in [
            "overview",
            "activity",
            "dns",
            "vpn",
            "opensnitch",
            "edr",
            "vaults",
            "services",
            "firmware",
            "plan",
        ] {
            assert_eq!(parse(&["aegis-gtk", "--page", page]), (Some(page), false));
            assert_eq!(
                parse(&["aegis-gtk", "--toggle", &format!("--page={page}")]),
                (Some(page), true)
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
        assert_eq!(normalize_page_id("unknown"), "overview");
    }
}
