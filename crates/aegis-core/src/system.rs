//! Privileged operations. Only the operation name goes in argv. The privileged
//! process independently parses and validates the data and rebuilds the plan.
mod network;
mod platform;
mod transaction;
use crate::{
    dns_config::{DnsApplyScope, DnsSettings},
    env::{RealEnv, SystemEnv},
    opensnitch_config::OpenSnitchSettings,
    sys::{self, CmdOutput},
    vpn_config::VpnCidrException,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
pub(crate) use transaction::Plan;

const HELPER: &str = "/usr/libexec/aegis-admin";
const POLICY: &str = "/usr/share/polkit-1/actions/io.github.catunlock.aegis.policy";
const LIMIT: usize = 256 * 1024;

macro_rules! operations {
    ($($kind:ident $( { $($arg:ident : $ty:ty),+ } )? => $key:literal, $description:literal;)+) => {
        #[derive(Serialize,Deserialize)]
        #[serde(tag="operation",deny_unknown_fields)]
        pub(crate) enum Request {
            $(#[serde(rename=$key)] $kind $( { $($arg:$ty),+ } )?,)+
        }
        impl Request {
            fn key(&self)-> &'static str {
                match self {$(Self::$kind {..} => $key,)+}
            }
        }
        const OPERATIONS: &[(&str,&str)] = &[$(($key,$description),)+];
    }
}
operations! {
    Dns { settings:DnsSettings, scope:DnsApplyScope, dns:String, api:String } => "dns", "Cambiar la configuración DNS y recargar los servicios de red";
    OpenSnitch { settings:OpenSnitchSettings } => "opensnitch", "Modificar la configuración del cortafuegos OpenSnitch";
    DeleteRule { filename:String } => "delete-rule", "Eliminar una regla de OpenSnitch";
    Cidr { entries:Vec<VpnCidrException>, interface:String } => "vpn-cidr", "Cambiar las redes que omiten la VPN y aplicar las reglas de nftables";
    Sysctl => "sysctl", "Aplicar los parámetros de protección del kernel";
    MacOn => "mac-on", "Activar la aleatorización de direcciones MAC en NetworkManager";
    MacOff => "mac-off", "Desactivar la aleatorización de direcciones MAC en NetworkManager";
    Harden => "harden", "Aplicar las protecciones del kernel y la aleatorización de direcciones MAC";
    Unharden => "unharden", "Retirar las protecciones de Aegis del kernel y de NetworkManager";
    Lsm => "lsm", "Activar BPF LSM y Landlock para el próximo arranque";
    AuditOn => "audit-on", "Instalar las reglas de auditoría de Aegis y activar auditd";
    AuditOff => "audit-off", "Retirar las reglas de auditoría de Aegis";
    Tetragon { enforce:bool, block:Option<String>, token:String } => "tetragon", "Configurar Tetragon, el bloqueo de procesos y el puente de eventos de Aegis";
    Bootstrap { skip_packages:bool } => "bootstrap", "Aprovisionar el sistema con paquetes, red, cortafuegos, servicios y ajustes de arranque de Aegis";
}

/// Operations whose authorization lasts a few minutes, for the process that obtained it.
/// They belong to settings that the user unlocks once and then changes one by one.
const RETAINED: &[&str] = &["dns"];

pub fn action_id(operation: &str) -> String {
    format!("io.github.catunlock.aegis.{operation}")
}

pub fn policy_xml() -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<policyconfig>\n  <vendor>Aegis</vendor>\n",
    );
    for (key, description) in OPERATIONS {
        let id = action_id(key);
        let active = if RETAINED.contains(key) {
            "auth_admin_keep"
        } else {
            "auth_admin"
        };
        xml.push_str(&format!(
            r#"  <action id="{id}">
    <description>{description}</description>
    <message>Aegis solicita autorización para esta operación. {description}.</message>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>{active}</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{HELPER}</annotate>
    <annotate key="org.freedesktop.policykit.exec.argv1">{key}</annotate>
  </action>
"#
        ));
    }
    xml.push_str("</policyconfig>\n");
    xml
}

pub(crate) struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub name: String,
}

impl Caller {
    fn lookup(uid: Option<u32>) -> Result<Self> {
        let uid = uid
            .filter(|n| *n != 0)
            .context("Falta la identidad del usuario que solicitó el cambio")?;
        let out = sys::run_cmd("/usr/bin/getent", &["passwd", &uid.to_string()])?;
        ensure!(
            out.success && out.stdout.lines().count() == 1,
            "Usuario no disponible"
        );
        let fields: Vec<_> = out.stdout.trim_end().split(':').collect();
        ensure!(
            fields.len() == 7 && fields[2].parse::<u32>()? == uid,
            "Identidad de usuario incorrecta"
        );
        let home = PathBuf::from(fields[5]);
        ensure!(
            home.is_absolute()
                && home.parent().is_some()
                && fields[5]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
                && !fields[5].contains(".."),
            "Directorio personal no válido"
        );
        Ok(Self {
            uid,
            gid: fields[3].parse()?,
            home,
            name: fields[0].into(),
        })
    }
}

/// Why the desktop cannot request system changes: a missing or outdated administration package.
pub fn unavailable_reason() -> Option<String> {
    preflight(true).err().map(|e| e.to_string())
}

pub(crate) fn preflight(prefer_pkexec: bool) -> Result<()> {
    sys::trusted_system_file(Path::new(HELPER), true)
        .context("Instala el paquete de administración de Aegis desde una fuente de confianza")?;
    if prefer_pkexec || !Path::new("/usr/bin/sudo").exists() {
        sys::trusted_system_file(Path::new(POLICY), false)?;
        ensure!(
            std::fs::read_to_string(POLICY)? == policy_xml(),
            "Actualiza la política de Polkit de Aegis"
        );
    }
    Ok(())
}

impl Request {
    pub(crate) fn submit(self, prefer_pkexec: bool, env: &dyn SystemEnv) -> Result<CmdOutput> {
        if env.root() != Path::new("/") {
            let caller = Caller {
                uid: env.uid(),
                gid: env.uid(),
                home: env.home_dir(),
                name: "tester".into(),
            };
            let stdout = self.execute(env, Some(&caller))?;
            return Ok(CmdOutput {
                success: true,
                code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        preflight(prefer_pkexec)?;
        let body = serde_json::to_string(&self)?;
        ensure!(
            body.len() <= LIMIT,
            "Solicitud de administración demasiado grande"
        );
        let key = self.key();
        if sys::current_uid() == 0 {
            sys::run_cmd_with_stdin(HELPER, &[key], &body)
        } else if prefer_pkexec || !Path::new("/usr/bin/sudo").exists() {
            sys::run_cmd_with_stdin(
                "/usr/bin/pkexec",
                &["--disable-internal-agent", HELPER, key],
                &body,
            )
        } else {
            sys::run_cmd_with_stdin("/usr/bin/sudo", &["--", HELPER, key], &body)
        }
    }

    fn execute(self, env: &dyn SystemEnv, caller: Option<&Caller>) -> Result<String> {
        use Request::*;
        let user = || caller.context("Esta acción requiere un usuario de escritorio identificado");
        match self {
            Dns {
                settings,
                scope,
                dns,
                api,
            } => network::dns(env, &settings, scope, &dns, &api)?,
            OpenSnitch { settings } => network::opensnitch(env, Some(&settings), None)?,
            DeleteRule { filename } => network::opensnitch(env, None, Some(&filename))?,
            Cidr { entries, interface } => network::cidr(env, &entries, &interface)?,
            Sysctl | MacOn | MacOff | Harden | Unharden => platform::hardening(env, self)?,
            Lsm => crate::kernel_lsm::apply_boot_plan(env)?,
            AuditOn | AuditOff => {
                crate::edr::integration::audit(env, user()?, matches!(self, AuditOn))?
            }
            Tetragon {
                enforce,
                block,
                token,
            } => crate::edr::integration::tetragon(env, user()?, enforce, block.as_deref(), token)?,
            Bootstrap { skip_packages } => {
                use crate::provisioner::{AegisProvisioner, ProvisionOptions};
                let options = ProvisionOptions {
                    target_user: user()?.name.clone(),
                    skip_packages,
                    ..Default::default()
                };
                let report = crate::config::AegisConfig::load_system_report(env);
                ensure!(
                    report.diagnostics.is_empty(),
                    "Revisa /etc/aegis/aegis.toml antes de continuar"
                );
                let cfg = report.config;
                return Ok(serde_json::to_string(&AegisProvisioner::bootstrap(
                    &cfg, env, &options,
                )?)?);
            }
        }
        Ok(String::new())
    }
}

fn decode(key: &str, input: &[u8]) -> Result<Request> {
    ensure!(input.len() <= LIMIT, "Solicitud demasiado grande");
    let request: Request =
        serde_json::from_slice(input).context("Solicitud de administración no válida")?;
    ensure!(
        request.key() == key,
        "La solicitud no coincide con la operación autorizada"
    );
    ensure!(
        serde_json::to_value(&request)? == serde_json::from_slice::<serde_json::Value>(input)?,
        "La solicitud contiene campos no válidos"
    );
    Ok(request)
}

/// Entry point for the one-shot administrator binary.
pub fn administer(key: &str, uid: Option<u32>) -> Result<String> {
    use std::io::Read;
    ensure!(
        sys::current_uid() == 0,
        "Se requieren permisos de administrador"
    );
    let mut buf = Vec::new();
    std::io::stdin()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut buf)?;
    let request = decode(key, &buf)?;
    let caller = if matches!(
        request,
        Request::AuditOn | Request::AuditOff | Request::Tetragon { .. } | Request::Bootstrap { .. }
    ) {
        Some(Caller::lookup(uid)?)
    } else {
        None
    };
    let lock = std::fs::File::open("/etc")?;
    lock.try_lock()
        .context("Hay otro cambio de sistema en curso")?;
    request.execute(&RealEnv, caller.as_ref())
}

pub(crate) fn checked(env: &dyn SystemEnv, command: &str, args: &[&str]) -> Result<()> {
    let output = env.run_cmd(command, args)?;
    ensure!(
        output.success,
        "{command} falló con código {}. {}",
        output.code,
        output.stderr.trim()
    );
    Ok(())
}

pub(crate) fn wait_for_blocky(env: &dyn SystemEnv, cfg: &crate::config::AegisConfig) -> Result<()> {
    for _ in 0..20 {
        if let Ok((200, body)) =
            env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status")
            && serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .is_some_and(|v| v["enabled"].is_boolean())
        {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    anyhow::bail!("La API de Blocky no respondió en {}", cfg.blocky_api_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_authorized_operation_is_accepted() {
        let valid = br#"{"operation":"mac-on"}"#;
        assert!(decode("mac-on", valid).is_ok());
        assert!(decode("mac-off", valid).is_err());
        assert!(decode("mac-on", br#"{"operation":"mac-on","extra":"data"}"#).is_err());
        assert!(decode("dns", br#"{"operation":"dns","command":"invalid"}"#).is_err());
        assert!(decode("unknown", br#"{"operation":"unknown"}"#).is_err());
        assert!(
            decode(
                "delete-rule",
                br#"{"operation":"delete-rule","filename":"x.json","script":"x"}"#
            )
            .is_err()
        );
        assert!(decode("mac-on", &vec![0; LIMIT + 1]).is_err());
        let keys: std::collections::BTreeSet<_> = OPERATIONS.iter().map(|(key, _)| key).collect();
        assert_eq!(keys.len(), OPERATIONS.len());
        assert_eq!(policy_xml().matches("exec.argv1").count(), OPERATIONS.len());
        assert_eq!(
            policy_xml().matches("auth_admin_keep").count(),
            RETAINED.len()
        );
        let dns_req = Request::Dns {
            settings: DnsSettings::default(),
            scope: DnsApplyScope::FilteringOnly,
            dns: "127.0.0.1:5354".into(),
            api: "127.0.0.1:4000".into(),
        };
        let encoded = serde_json::to_vec(&dns_req).unwrap();
        assert!(decode("dns", &encoded).is_ok());
    }
}
