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
    match launch_viewer(file) {
        Ok(code) => code,
        Err(e) => {
            let msg = format!("No se pudo abrir el archivo en aislamiento.\n{e:#}");
            eprintln!("{msg}");
            let _ = std::process::Command::new("/usr/bin/kdialog")
                .args(["--title", "Aegis", "--error", &msg])
                .status();
            ExitCode::FAILURE
        }
    }
}

fn launch_viewer(file: PathBuf) -> anyhow::Result<ExitCode> {
    use anyhow::{Context, ensure};
    use std::process::{Command, Stdio};
    let path = file.canonicalize()?;
    ensure!(path.is_file(), "Selecciona un archivo normal.");
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let (native, apps): (&[&str], &[&str]) = match ext.as_str() {
        "pdf" | "epub" | "djvu" | "ps" => (
            &["okular", "evince", "zathura"],
            &["org.kde.okular", "org.gnome.Evince"],
        ),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "svg" => (
            &["gwenview", "loupe", "imv", "eog"],
            &["org.kde.gwenview", "org.gnome.Loupe"],
        ),
        "mp4" | "mkv" | "webm" | "avi" | "mov" => (
            &["mpv", "haruna", "vlc", "dragon"],
            &["io.mpv.Mpv", "org.kde.haruna", "org.videolan.VLC"],
        ),
        _ => (
            &["kwrite", "kate"],
            &["org.kde.kate", "org.gnome.TextEditor"],
        ),
    };
    let flatpak = "/usr/bin/flatpak";
    if let Some(app) = apps.iter().find(|id| {
        Command::new(flatpak)
            .args(["info", **id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }) {
        let file = path.to_str().context("Ruta no compatible con Flatpak")?;
        ensure!(
            !file.contains([':', '\n', '\r', '\\']),
            "La ruta contiene caracteres incompatibles con los permisos de Flatpak."
        );
        let mut cmd = Command::new(flatpak);
        cmd.args(["run", "--sandbox", "--unshare=network", "--socket=wayland"]);
        if apps.contains(&"io.mpv.Mpv") {
            cmd.arg("--socket=pulseaudio");
        }
        let status = cmd
            .arg(format!("--filesystem={file}:ro"))
            .arg(app)
            .arg(path)
            .status()?;
        ensure!(status.success(), "El visor {app} terminó con {status}.");
        Ok(ExitCode::SUCCESS)
    } else {
        let viewer = native
            .iter()
            .map(|name| PathBuf::from("/usr/bin").join(name))
            .find(|p| p.is_file())
            .context("No se encontró un visor compatible instalado.")?;
        let runner = std::env::current_exe()?.with_file_name("aegis-run");
        let status = Command::new(runner)
            .args(["--profile", "media", "--desktop", "--ro"])
            .arg(&path)
            .arg("--")
            .arg(viewer)
            .arg(path)
            .status()?;
        // `aegis-run --desktop` already reported the failure in its own dialog.
        let code = status.code().and_then(|c| u8::try_from(c).ok());
        Ok(ExitCode::from(code.unwrap_or(1)))
    }
}
