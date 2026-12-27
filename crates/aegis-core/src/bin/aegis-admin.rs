//! A one-shot Polkit helper. No general CLI, config paths, scripts or executable names.
use aegis_core::l10n::tr;
use aegis_core::system;
use anyhow::{Result, ensure};
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let key = args.next().unwrap_or_default();
    ensure!(
        !key.is_empty() && args.next().is_none(),
        tr("Give a single operation")
    );
    if key == "--print-policy" {
        print!("{}", system::policy_xml());
        return Ok(());
    }
    let uid = std::env::var("PKEXEC_UID")
        .or_else(|_| std::env::var("SUDO_UID"))
        .ok()
        .and_then(|s| s.parse().ok());
    // The errors go to the desktop in the language of the user, which pkexec and sudo keep.
    aegis_core::l10n::init();
    // SAFETY: this is single-threaded startup, before calling any libraries
    // that can create threads. Never inherit desktop or tool configuration.
    unsafe {
        for (k, _) in std::env::vars_os() {
            std::env::remove_var(k);
        }
        std::env::set_var("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        std::env::set_var("HOME", "/root");
        std::env::set_var("USER", "root");
        std::env::set_var("LANG", "C.UTF-8");
    }
    std::env::set_current_dir("/")?;
    print!("{}", system::administer(&key, uid)?);
    Ok(())
}
