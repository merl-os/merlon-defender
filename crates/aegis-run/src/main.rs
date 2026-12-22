use aegis_core::landlock_sandbox::{
    MIN_LANDLOCK_ABI, SandboxPolicy, SandboxProfile, exec_sandboxed, landlock_abi_version,
};
use anyhow::{Context, Result, bail};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus};

#[derive(Parser, Debug)]
#[command(
    name = "aegis-run",
    version,
    about = "Ejecuta cualquier comando o binario dentro de una sandbox nativa Linux Landlock sin root"
)]
struct Cli {
    /// Perfil de aislamiento: strict (por defecto), dev, media
    #[arg(long, short = 'p', default_value = "strict")]
    profile: String,

    /// Ruta adicional permitida en solo lectura (repetible)
    #[arg(long = "ro")]
    ro_paths: Vec<PathBuf>,

    /// Ruta adicional permitida en lectura y escritura (repetible)
    #[arg(long = "rw")]
    rw_paths: Vec<PathBuf>,

    /// Puerto TCP saliente permitido (repetible)
    #[arg(long = "allow-tcp")]
    allow_tcp: Vec<u16>,

    /// Permitir TCP y UDP sin restricciones de puerto. Se mantiene el aislamiento de sockets Unix
    #[arg(long)]
    allow_net: bool,

    /// Usar un hogar temporal que se borra al terminar y mostrar errores gráficos (Dolphin)
    #[arg(long)]
    desktop: bool,

    #[arg(long, hide = true)]
    private_tmp: bool,

    /// Imprimir la política efectiva en stderr antes de ejecutar (modo diagnóstico)
    #[arg(long)]
    audit: bool,

    /// Mostrar la política resuelta en JSON o texto sin ejecutar el comando
    #[arg(long)]
    dry_run: bool,

    /// Salida JSON (para --info o --dry-run)
    #[arg(long)]
    json: bool,

    /// Mostrar versión de Landlock ABI del kernel y perfiles disponibles
    #[arg(long)]
    info: bool,

    /// Comando y argumentos a ejecutar dentro de la sandbox (tras `--`)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();

    if cli.info {
        let abi = landlock_abi_version().unwrap_or(0);
        if cli.json {
            let info = serde_json::json!({
                "landlock_abi": abi,
                "supported": abi >= MIN_LANDLOCK_ABI,
                "minimum_abi": MIN_LANDLOCK_ABI,
                "signal_scope": abi >= 6,
                "unix_socket_filtering": abi >= 9,
                "udp_filtering": abi >= 10,
                "tcp_filtering": abi >= 4,
                "profiles": [
                    { "id": "strict", "description": SandboxProfile::Strict.label() },
                    { "id": "dev", "description": SandboxProfile::Dev.label() },
                    { "id": "media", "description": SandboxProfile::Media.label() },
                ],
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
        } else {
            println!("Aegis Landlock Sandbox (aegis-run)");
            println!(
                "  Kernel Landlock ABI : {}",
                if abi >= MIN_LANDLOCK_ABI {
                    format!("v{abi} (activo)")
                } else {
                    format!("v{abi} (insuficiente, se requiere ABI {MIN_LANDLOCK_ABI})")
                }
            );
            println!(
                "  Requisitos          : TCP, UDP, sockets Unix y señales (ABI {MIN_LANDLOCK_ABI}+)"
            );
            println!("  Perfiles integrados :");
            println!("    - strict : {}", SandboxProfile::Strict.label());
            println!("    - dev    : {}", SandboxProfile::Dev.label());
            println!("    - media  : {}", SandboxProfile::Media.label());
        }
        return Ok(ExitCode::SUCCESS);
    }

    let profile = SandboxProfile::parse(&cli.profile).with_context(|| {
        format!(
            "perfil desconocido `{}` (usa strict, dev o media)",
            cli.profile
        )
    })?;

    if cli.command.is_empty() && !cli.dry_run {
        bail!("debes indicar un comando tras `--`, p.ej.: aegis-run --profile strict -- ls -la");
    }

    if !cli.private_tmp {
        let result = run_with_tmp(&cli);
        let failure = match &result {
            Ok(status) if status.success() => return Ok(ExitCode::SUCCESS),
            Ok(status) => describe_failure(*status),
            Err(error) => format!("{error:#}"),
        };
        if cli.desktop && profile == SandboxProfile::Media && !cli.dry_run {
            let _ = std::process::Command::new("/usr/bin/kdialog")
                .args([
                    "--title",
                    "Aegis",
                    "--error",
                    &format!("Error al ejecutar en aislamiento.\n{failure}"),
                ])
                .status();
        }
        let status = result?;
        eprintln!("[aegis-run] {failure}");
        return Ok(exit_code(status));
    }

    let cwd = std::env::current_dir().context("No se pudo identificar el directorio de trabajo")?;
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"));

    let mut policy = SandboxPolicy::for_profile(profile, &cwd, &home);

    for p in cli.ro_paths {
        policy.add_ro(p);
    }
    for p in cli.rw_paths {
        policy.add_rw(p);
    }
    for port in cli.allow_tcp {
        policy.allow_tcp_port(port);
    }
    if cli.allow_net {
        policy.allow_all_network();
    }

    // If launching an explicit local binary/script by path (e.g. from Dolphin),
    // grant read+exec ONLY on that file without exposing its parent directory.
    if let Some(prog) = cli.command.first()
        && prog.contains('/')
    {
        let p = PathBuf::from(prog);
        if p.is_file() {
            policy.add_ro(p);
        }
    }

    if cli.dry_run {
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&policy)?);
        } else {
            print_policy(&policy, &cli.command, false);
        }
        return Ok(ExitCode::SUCCESS);
    }

    if cli.audit {
        print_policy(&policy, &cli.command, true);
    }

    let program = &cli.command[0];
    let args = &cli.command[1..];
    exec_sandboxed(program, args, &policy)?;
    Ok(ExitCode::SUCCESS)
}

/// Shell convention: the program's own code, or 128 + signal number.
fn exit_code(status: ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    let code = status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal));
    ExitCode::from(code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1))
}

fn describe_failure(status: ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match status.signal() {
        Some(signal) => format!("El programa se interrumpió con la señal {signal}."),
        None => format!(
            "El programa terminó con el código {}. Puede necesitar archivos adicionales o permisos incompatibles con este perfil.",
            status.code().unwrap_or(1)
        ),
    }
}

/// Survive Ctrl+C and a closed terminal long enough to delete the temporary home.
/// These are handlers rather than `SIG_IGN` because `execve` resets handlers, so the
/// sandboxed program still receives the signals with their default behaviour.
fn outlive_terminal_signals() {
    unsafe extern "C" {
        fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    }
    extern "C" fn ignore(_: i32) {}
    const SIGHUP: i32 = 1;
    const SIGINT: i32 = 2;
    const SIGQUIT: i32 = 3;
    for signum in [SIGHUP, SIGINT, SIGQUIT] {
        // SAFETY: the handler does nothing, so it is async-signal-safe.
        unsafe { signal(signum, ignore) };
    }
}

// Keep cleanup and error reporting outside the restricted process.
fn run_with_tmp(cli: &Cli) -> Result<ExitStatus> {
    use std::process::Command;
    let program = if cli.desktop {
        cli.command.first().map(resolve_program).transpose()?
    } else {
        cli.command.first().map(PathBuf::from)
    };
    outlive_terminal_signals();
    let dir = tempfile::Builder::new()
        .prefix("aegis-run-")
        .tempdir_in("/tmp")?;
    let root = dir.path();
    let mut child = Command::new(std::env::current_exe()?);
    child
        .arg("--private-tmp")
        .env("TMPDIR", root)
        .env_remove("APPIMAGE_EXTRACT_AND_RUN")
        .args(["--profile", &cli.profile, "--rw"])
        .arg(root);
    if cli.desktop {
        child.current_dir(root).env("HOME", root);
    }
    if cli.desktop && program.as_deref().is_some_and(is_appimage) {
        // Landlock denies /dev/fuse, so AppImages unpack into the temporary home and run from
        // there. `--ro` adds the execution right that `media` denies on writable paths.
        child
            .env("APPIMAGE_EXTRACT_AND_RUN", "1")
            .arg("--ro")
            .arg(root);
    }
    for path in &cli.ro_paths {
        child.arg("--ro").arg(std::path::absolute(path)?);
    }
    for path in &cli.rw_paths {
        child.arg("--rw").arg(std::path::absolute(path)?);
    }
    for port in &cli.allow_tcp {
        child.arg("--allow-tcp").arg(port.to_string());
    }
    if cli.allow_net {
        child.arg("--allow-net");
    }
    if cli.audit {
        child.arg("--audit");
    }
    if cli.dry_run {
        child.arg("--dry-run");
    }
    if cli.json {
        child.arg("--json");
    }
    if let Some(program) = program {
        child.arg("--").arg(program).args(&cli.command[1..]);
    }
    Ok(child.status()?)
}

fn resolve_program(program: &String) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let program = PathBuf::from(program)
        .canonicalize()
        .context("No se encuentra el ejecutable seleccionado")?;
    let meta = program.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        bail!("El archivo no es ejecutable. Revisa sus permisos en Propiedades de Dolphin.");
    }
    Ok(program)
}

/// Type 1 and 2 AppImages are ELF files with `AI` at offset 8, whatever their name is.
fn is_appimage(program: &Path) -> bool {
    use std::io::Read;
    let mut header = [0u8; 10];
    std::fs::File::open(program).is_ok_and(|mut file| file.read_exact(&mut header).is_ok())
        && header.starts_with(b"\x7fELF")
        && header.ends_with(b"AI")
}

fn print_policy(policy: &SandboxPolicy, cmd: &[String], to_stderr: bool) {
    let mut out = String::new();
    let abi = landlock_abi_version().unwrap_or(0);
    out.push_str(&format!(
        "[aegis-run] Landlock ABI v{abi} | perfil: {}\n",
        policy.profile.label()
    ));
    out.push_str("  Solo lectura (RO):\n");
    for p in &policy.ro_paths {
        out.push_str(&format!("    - {}\n", p.display()));
    }
    out.push_str("  Lectura/Escritura (RW):\n");
    for p in &policy.rw_paths {
        out.push_str(&format!("    - {}\n", p.display()));
    }
    out.push_str(
        "  Señales y sockets Unix externos bloqueados, excepto estos sockets de escritorio:\n",
    );
    for path in &policy.unix_sockets {
        out.push_str(&format!("    - {}\n", path.display()));
    }
    if policy.restrict_tcp {
        out.push_str("  UDP bloqueado\n");
    }
    if !policy.restrict_tcp {
        out.push_str("  Red TCP y UDP: sin restricción Landlock (--allow-net)\n");
    } else if policy.allowed_tcp_ports.is_empty() {
        out.push_str("  Red TCP: BLOQUEADA (0 puertos permitidos)\n");
    } else {
        out.push_str(&format!(
            "  Red TCP permitida: {:?}\n",
            policy.allowed_tcp_ports
        ));
    }
    if !cmd.is_empty() {
        out.push_str(&format!("  Comando: {}\n", cmd.join(" ")));
    }
    if to_stderr {
        eprint!("{out}");
    } else {
        print!("{out}");
    }
}
