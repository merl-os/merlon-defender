//! The NVIDIA driver that Flatpak applications use. It has to be of the same version as that of the
//! system, or they are left without graphics acceleration.
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::memo;
use crate::system::checked;
use anyhow::{Context, Result};
use std::path::Path;

const DRIVER: &str = "org.freedesktop.Platform.GL";
/// That of 32 bits, which Steam and Wine use.
const DRIVER_32: &str = "org.freedesktop.Platform.GL32";

/// The driver that matches this version of the one of the system.
pub fn expected(version: &str) -> String {
    format!("{DRIVER}.nvidia-{}", version.replace('.', "-"))
}

/// A runtime of `flatpak list`, and where it comes from.
struct Runtime<'a> {
    id: &'a str,
    branch: &'a str,
    origin: &'a str,
    installation: &'a str,
}

impl<'a> Runtime<'a> {
    fn read(line: &'a str) -> Option<Self> {
        let mut columns = line.split('\t').map(str::trim);
        let mut next = || columns.next().filter(|text| !text.is_empty());
        Some(Self {
            id: next()?,
            branch: next()?,
            origin: next()?,
            installation: next()?,
        })
    }

    /// To install in the same place a runtime of its family.
    fn install(&self, id: &str) -> Vec<String> {
        let place = match self.installation {
            "user" => "--user".into(),
            "system" => "--system".into(),
            other => format!("--installation={other}"),
        };
        let name = format!("runtime/{id}//{}", self.branch);
        ["install", "--noninteractive", "--assumeyes", "--or-update"]
            .map(str::to_owned)
            .into_iter()
            .chain([place, self.origin.to_owned(), name])
            .collect()
    }
}

/// Only the driver, and nothing else of Flatpak. As it was installed: from the same place and for the
/// same accounts as that of the previous version or, without one, as the driver of the rest of cards.
fn orders(list: &str, version: &str) -> Vec<Vec<String>> {
    let installed: Vec<_> = list.lines().filter_map(Runtime::read).collect();
    [DRIVER, DRIVER_32]
        .iter()
        .filter_map(|family| {
            let is = |runtime: &&Runtime, name: &str| {
                runtime
                    .id
                    .strip_prefix(family)
                    .is_some_and(|rest| rest.starts_with(name))
            };
            let nvidia = |runtime: &&Runtime| is(runtime, ".nvidia-");
            let previous = installed.iter().find(nvidia);
            // The branch of the others is that of their platform. NVIDIA only has this one.
            let other = || {
                let default = installed.iter().find(|runtime| is(runtime, ".default"))?;
                Some(Runtime {
                    branch: "1.4",
                    ..*default
                })
            };
            let id = expected(version).replacen(DRIVER, family, 1);
            match previous {
                Some(runtime) => Some(runtime.install(&id)),
                None => Some(other()?.install(&id)),
            }
        })
        .collect()
}

/// Installs the driver that matches that of the system.
pub fn install(env: &dyn SystemEnv) -> Result<()> {
    let version = env
        .read_file_trimmed(Path::new("/sys/module/nvidia/version"))
        .context(tr("The NVIDIA driver of the system is not loaded"))?;
    let columns = "--columns=application,branch,origin,installation";
    let list = memo::flatpak_list(env, &["--runtime", columns])?;
    let orders = orders(&list.stdout, &version);
    anyhow::ensure!(
        !orders.is_empty(),
        tr("No Flatpak application uses the graphics card yet")
    );
    for order in orders {
        let args: Vec<_> = order.iter().map(String::as_str).collect();
        checked(env, "flatpak", &args)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_driver_is_installed_and_where_the_other_was() {
        let list = "org.kde.Platform\t6.10\tflathub\tsystem\n\
            org.freedesktop.Platform.GL.default\t25.08\tflathub\tsystem\n\
            org.freedesktop.Platform.GL.nvidia-580-95-05\t1.4\tflathub\tuser\n\
            org.freedesktop.Platform.GL32.default\t25.08\tflathub\tsystem\n";
        let orders = orders(list, "590.44.01");
        let options = "install --noninteractive --assumeyes --or-update";
        assert_eq!(
            orders
                .iter()
                .map(|order| order.join(" "))
                .collect::<Vec<_>>(),
            [
                format!(
                    "{options} --user flathub runtime/org.freedesktop.Platform.GL.nvidia-590-44-01//1.4"
                ),
                format!(
                    "{options} --system flathub runtime/org.freedesktop.Platform.GL32.nvidia-590-44-01//1.4"
                ),
            ]
        );
    }

    #[test]
    fn nothing_is_installed_without_applications() {
        assert!(orders("", "590.44.01").is_empty());
    }
}
