//! Registers this computer in Cloudflare WARP, without privileges, and takes the tunnel from it.
use super::WireGuardProfile;
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::{l10n::tr, trf};
use std::fs::Permissions;
use std::net::SocketAddrV4;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// Whoever uses WARP accepts them, and has to be able to read them before.
pub const WARP_TERMS_URL: &str = "https://www.cloudflare.com/application/terms/";

/// An independent program: Cloudflare neither makes it nor supports it.
const TOOL: &str = "wgcf";
const LONGEST: &str = "60";

pub fn warp_available(env: &dyn SystemEnv) -> bool {
    env.command_exists(TOOL)
}

pub fn require_warp_terms(accepted: bool) -> Result<(), String> {
    if !accepted {
        return Err(trf!(
            "To use WARP you have to accept the terms of Cloudflare: {address}",
            address = WARP_TERMS_URL
        ));
    }
    Ok(())
}

fn registration_problem(stderr: &str) -> &'static str {
    if stderr.contains("net.DNSError") || stderr.contains("no such host") {
        return tr(
            "DNS could not resolve the WARP server name. Check your connection and try the VPN again.",
        );
    }
    // wgcf can end its output with Go error types or include private registration data.
    tr("Check your connection")
}

/// Creates an anonymous account of WARP. Its name is a random one, not that of the computer, and
/// the account is not kept: the tunnel only needs its keys.
pub fn register_warp(
    accepted_terms: bool,
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> Result<WireGuardProfile, String> {
    require_warp_terms(accepted_terms)?;
    if !warp_available(env) {
        return Err(
            tr("The program that registers this computer in WARP (wgcf) is missing").into(),
        );
    }
    let endpoint: SocketAddrV4 = format!("{}:{}", cfg.warp_endpoint_ip, cfg.warp_endpoint_port)
        .parse()
        .map_err(|_| tr("The address of the WARP server in the configuration is not valid"))?;

    let failed = |error: &dyn std::fmt::Display| {
        trf!(
            "This computer could not be registered in WARP. {error}",
            error
        )
    };
    // In memory if possible: the private key goes through here.
    let parent = env
        .env_var("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = tempfile::Builder::new()
        .prefix("aegis-warp-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|error| failed(&error))?;
    let account = dir.path().join("account.toml").display().to_string();
    let file = dir.path().join("profile.conf").display().to_string();
    for step in [
        &["register", "--accept-tos"][..],
        &["generate", "--profile", &file],
    ] {
        let mut args = vec![LONGEST, TOOL, "--config", &account];
        args.extend(step);
        let out = env
            .run_cmd("timeout", &args)
            .map_err(|error| failed(&error))?;
        if !out.success {
            return Err(failed(&registration_problem(&out.stderr)));
        }
    }
    let text = std::fs::read_to_string(&file).map_err(|error| failed(&error))?;
    let read = WireGuardProfile::parse(&text)?;
    // By address, as its name could not be looked up if the DNS went through the tunnel.
    Ok(read.profile.with_endpoint(endpoint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;

    #[test]
    fn registration_errors_do_not_show_the_go_trace() {
        let error =
            registration_problem("lookup failed\nError types: (1) *url.Error (2) *net.DNSError");
        assert!(error.contains("DNS") && !error.contains("net.DNSError"));
        assert!(!registration_problem("private detail").contains("private detail"));
    }

    #[test]
    fn nothing_is_registered_without_accepting_the_terms() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
        env.write_file(std::path::Path::new("/usr/bin/wgcf"), "", 0o755)
            .unwrap();
        assert!(warp_available(&env));
        let error = register_warp(false, &AegisConfig::default(), &env).unwrap_err();
        assert!(error.contains(WARP_TERMS_URL));
        assert!(env.recorded_commands().is_empty());
    }

    #[test]
    fn says_that_the_program_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
        let error = register_warp(true, &AegisConfig::default(), &env).unwrap_err();
        assert!(error.contains("wgcf"));
        assert!(env.recorded_commands().is_empty());
    }
}
