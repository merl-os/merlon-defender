use aegis_core::landlock_sandbox::{
    SandboxPolicy, SandboxProfile, exec_sandboxed, landlock_abi_version,
};
use anyhow::{Context, Result, bail};
use clap::Parser;
use std::path::PathBuf;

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

    /// Puerto TCP saliente permitido (repetible; requiere Landlock ABI >= 4)
    #[arg(long = "allow-tcp")]
    allow_tcp: Vec<u16>,

    /// Permitir tráfico de red TCP sin restricción Landlock
    #[arg(long)]
    allow_net: bool,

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

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.info {
        let abi = landlock_abi_version().unwrap_or(0);
        if cli.json {
            let info = serde_json::json!({
                "landlock_abi": abi,
                "supported": abi > 0,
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
                if abi > 0 {
                    format!("v{abi} (activo)")
                } else {
                    "NO disponible".into()
                }
            );
            println!(
                "  Filtrado TCP (v4+)  : {}",
                if abi >= 4 {
                    "Soportado"
                } else {
                    "No soportado por este kernel"
                }
            );
            println!("  Perfiles integrados :");
            println!("    - strict : {}", SandboxProfile::Strict.label());
            println!("    - dev    : {}", SandboxProfile::Dev.label());
            println!("    - media  : {}", SandboxProfile::Media.label());
        }
        return Ok(());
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

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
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
        return Ok(());
    }

    if cli.audit {
        print_policy(&policy, &cli.command, true);
    }

    let program = &cli.command[0];
    let args = &cli.command[1..];
    exec_sandboxed(program, args, &policy)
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
    if !policy.restrict_tcp {
        out.push_str("  Red TCP: sin restricción Landlock (--allow-net)\n");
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
