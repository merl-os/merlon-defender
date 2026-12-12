use crate::output::{BOLD, RESET};
use clap::Subcommand;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum DesktopMenusCommands {
    /// Check installation status of KDE Dolphin ServiceMenus
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Install KDE Dolphin context menus into ~/.local/share/kio/servicemenus/
    Install,
    /// Remove Aegis KDE Dolphin context menus
    Uninstall,
}

pub(super) fn desktop_menus(action: DesktopMenusCommands) -> ExitCode {
    use aegis_core::desktop_menus;
    match action {
        DesktopMenusCommands::Status { json } => {
            let st = desktop_menus::dolphin_menus_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            println!(
                "{BOLD}Menús contextuales de KDE Dolphin ({}){RESET}",
                st.directory
            );
            for e in &st.entries {
                let tag = if e.installed {
                    "\x1b[32m[INSTALADO]\x1b[0m"
                } else {
                    "\x1b[33m[FALTA]\x1b[0m"
                };
                println!("  {tag} {}", e.filename);
            }
            if st.all_installed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        DesktopMenusCommands::Install => match desktop_menus::install_dolphin_menus() {
            Ok(st) => {
                println!(
                    "\x1b[32m[OK]\x1b[0m {} menús contextuales instalados en {}",
                    st.entries.len(),
                    st.directory
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                ExitCode::from(1)
            }
        },
        DesktopMenusCommands::Uninstall => match desktop_menus::uninstall_dolphin_menus() {
            Ok(n) => {
                println!("\x1b[32m[OK]\x1b[0m Eliminados {n} menú(s) contextuales de Dolphin.");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                ExitCode::from(1)
            }
        },
    }
}

pub(super) fn open_isolated(file: PathBuf) -> ExitCode {
    use aegis_core::landlock_sandbox::{SandboxPolicy, SandboxProfile, exec_sandboxed};
    use aegis_core::sys::command_exists;

    let canonical = file.canonicalize().unwrap_or(file);
    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    let candidates: &[&str] = match ext.as_str() {
        "pdf" | "epub" | "djvu" | "ps" => &["okular", "evince", "zathura"],
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "svg" => {
            &["gwenview", "loupe", "imv", "eog"]
        }
        "mp4" | "mkv" | "webm" | "avi" | "mov" => &["mpv", "haruna", "vlc", "dragon"],
        _ => &["kwrite", "kate", "less"],
    };

    let Some(viewer) = candidates.iter().copied().find(|c| command_exists(c)) else {
        eprintln!(
            "No se encontró ningún visor local instalado para `.{ext}` (buscados: {}).",
            candidates.join(", ")
        );
        return ExitCode::from(1);
    };

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"));
    let mut policy = SandboxPolicy::for_profile(SandboxProfile::Media, &cwd, &home);
    policy.add_ro(canonical.clone());

    let args = vec![canonical.to_string_lossy().to_string()];
    if let Err(e) = exec_sandboxed(viewer, &args, &policy) {
        eprintln!("[aegis open-isolated] Error lanzando {viewer}: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
