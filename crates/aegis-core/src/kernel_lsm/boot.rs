use super::{KargsMethod, LSM_SECURITYFS};
use crate::env::SystemEnv;
use std::cmp::Ordering;
use std::path::Path;

pub(super) fn read_active_lsms(env: &dyn SystemEnv) -> Option<Vec<String>> {
    let raw = env.read_file_trimmed(Path::new(LSM_SECURITYFS))?;
    let list = split_lsms(&raw);
    (!list.is_empty()).then_some(list)
}

/// Splits a comma list, keeping only plain module names: the result is pasted
/// into a root shell script, so nothing else may get through.
pub(super) fn split_lsms(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|m| {
            !m.is_empty()
                && m.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
        .map(str::to_string)
        .collect()
}

/// The last `lsm=` in a kernel command line (the kernel honours the last one).
pub(super) fn lsm_arg(cmdline: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .map(|w| w.trim_matches('"'))
        .filter_map(|w| w.strip_prefix("lsm="))
        .next_back()
        .map(str::to_string)
}

pub(super) fn detect_method(env: &dyn SystemEnv) -> Option<KargsMethod> {
    let exists = |p: &str| env.path_exists(Path::new(p));
    if exists("/run/ostree-booted") && env.command_exists("rpm-ostree") {
        Some(KargsMethod::RpmOstree)
    } else if env.command_exists("grubby") {
        Some(KargsMethod::Grubby)
    } else if exists("/etc/sdboot-manage.conf") {
        Some(KargsMethod::SdbootManage)
    } else if exists("/etc/default/limine") {
        Some(KargsMethod::Limine)
    } else if exists("/etc/default/grub") && env.command_exists("update-grub") {
        Some(KargsMethod::GrubDropIn)
    } else if exists("/etc/default/grub") && env.command_exists("grub-mkconfig") {
        Some(KargsMethod::GrubDefault)
    } else if exists("/etc/kernel") {
        Some(KargsMethod::KernelCmdlineD)
    } else {
        None
    }
}

/// Kernel arguments the next boot will use, as far as the method lets us read
/// them without root. `None` means it could not be determined.
pub(super) fn next_boot_cmdline(env: &dyn SystemEnv, method: KargsMethod) -> Option<String> {
    match method {
        // Shows the pending deployment when one is staged, else the booted one.
        KargsMethod::RpmOstree => env
            .run_cmd("rpm-ostree", &["kargs"])
            .ok()
            .filter(|o| o.success)
            .map(|o| o.stdout.trim().to_string()),
        KargsMethod::Grubby => default_bls_options(env),
        KargsMethod::SdbootManage => {
            option_line_value(env, "/etc/sdboot-manage.conf", "LINUX_OPTIONS")
        }
        KargsMethod::Limine => {
            option_line_value(env, "/etc/default/limine", "KERNEL_CMDLINE[default]")
        }
        KargsMethod::GrubDropIn | KargsMethod::GrubDefault => {
            let mut files = vec![Path::new("/etc/default/grub").to_path_buf()];
            if let Ok(mut extra) = env.list_dir(Path::new("/etc/default/grub.d")) {
                extra.retain(|p| p.extension().is_some_and(|e| e == "cfg"));
                extra.sort();
                files.extend(extra);
            }
            let mut out = String::new();
            for f in files {
                let Ok(content) = env.read_file(&f) else {
                    continue;
                };
                for key in ["GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"] {
                    if let Some(v) = option_value_in(&content, key) {
                        out.push(' ');
                        out.push_str(&v);
                    }
                }
            }
            Some(out)
        }
        KargsMethod::KernelCmdlineD => {
            let mut files = env.list_dir(Path::new("/etc/kernel/cmdline.d")).ok()?;
            files.sort();
            let mut out = env
                .read_file(Path::new("/etc/kernel/cmdline"))
                .unwrap_or_default();
            for f in files {
                out.push(' ');
                out.push_str(&env.read_file(&f).unwrap_or_default());
            }
            Some(out)
        }
    }
}

/// `options` of the Boot Loader Specification entry with the newest kernel.
fn default_bls_options(env: &dyn SystemEnv) -> Option<String> {
    let entries = env.list_dir(Path::new("/boot/loader/entries")).ok()?;
    entries
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "conf"))
        .filter_map(|p| {
            let content = env.read_file(p).ok()?;
            let field = |k: &str| {
                content.lines().find_map(|l| {
                    l.strip_prefix(k)
                        .filter(|r| r.starts_with(char::is_whitespace))
                        .map(|r| r.trim().to_string())
                })
            };
            Some((field("version").unwrap_or_default(), field("options")?))
        })
        .max_by(|a, b| natural_cmp(&a.0, &b.0))
        .map(|(_, options)| options)
}

fn natural_cmp(a: &str, b: &str) -> Ordering {
    fn chunks(s: &str) -> Vec<(bool, &str)> {
        let mut out = Vec::new();
        let mut start = 0;
        let bytes = s.as_bytes();
        for i in 1..=bytes.len() {
            if i == bytes.len() || bytes[i].is_ascii_digit() != bytes[start].is_ascii_digit() {
                out.push((bytes[start].is_ascii_digit(), &s[start..i]));
                start = i;
            }
        }
        out
    }
    let (ca, cb) = (chunks(a), chunks(b));
    for (x, y) in ca.iter().zip(cb.iter()) {
        let ord = match (x, y) {
            ((true, xa), (true, ya)) => xa
                .trim_start_matches('0')
                .len()
                .cmp(&ya.trim_start_matches('0').len())
                .then_with(|| xa.trim_start_matches('0').cmp(ya.trim_start_matches('0'))),
            ((_, xa), (_, ya)) => xa.cmp(ya),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ca.len().cmp(&cb.len())
}

fn option_line_value(env: &dyn SystemEnv, path: &str, key: &str) -> Option<String> {
    let content = env.read_file(Path::new(path)).ok()?;
    Some(option_value_in(&content, key).unwrap_or_default())
}

fn option_value_in(content: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    content
        .lines()
        .filter_map(|l| l.trim().strip_prefix(prefix.as_str()))
        .next_back()
        .map(|v| v.trim().trim_matches('"').to_string())
}

/// Sets `KEY="… lsm=…"` in an options file, replacing any previous `lsm=`.
pub fn set_lsm_in_option_line(content: &str, key: &str, karg: &str) -> String {
    let prefix = format!("{key}=");
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let mut found = false;
    for line in lines.iter_mut() {
        if let Some(rest) = line.trim().strip_prefix(prefix.as_str()) {
            let mut words: Vec<&str> = rest
                .trim()
                .trim_matches('"')
                .split_whitespace()
                .filter(|w| !w.starts_with("lsm="))
                .collect();
            words.push(karg);
            *line = format!("{key}=\"{}\"", words.join(" "));
            found = true;
        }
    }
    if !found {
        lines.push(format!("{key}=\"{karg}\""));
    }
    format!("{}\n", lines.join("\n"))
}

/// Script fragment that atomically rewrites `path` with `lsm=` set on the `key` line,
/// keeping a one-time backup of the original. Fails closed if `path` cannot be read
/// so an unreadable/restricted boot config is never overwritten with an empty file.
pub(super) fn rewrite_option_line(
    env: &dyn SystemEnv,
    path: &str,
    key: &str,
    karg: &str,
) -> Result<String, String> {
    let current = env.read_file(Path::new(path)).map_err(|_| {
        format!(
            "No se pudo leer `{path}` para actualizar {key}; se aborta para no sobrescribir la configuración de arranque."
        )
    })?;
    let updated = set_lsm_in_option_line(&current, key, karg);
    if updated.contains("AEGIS_LSM_EOF") {
        return Err(format!(
            "Contenido inesperado en `{path}`; se aborta la modificación automática."
        ));
    }
    Ok(format!(
        "[ -e {path} ] && [ ! -e {path}.aegis-bak ] && cp -a {path} {path}.aegis-bak\n\
         tmp=$(mktemp {path}.aegis-tmp.XXXXXX)\n\
         cat <<'AEGIS_LSM_EOF' > \"$tmp\"\n{updated}AEGIS_LSM_EOF\n\
         chmod --reference={path} \"$tmp\" 2>/dev/null || chmod 0644 \"$tmp\"\n\
         mv -f \"$tmp\" {path}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn option_line_replaces_previous_lsm() {
        let out = set_lsm_in_option_line(
            "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet lsm=yama splash\"\n",
            "GRUB_CMDLINE_LINUX_DEFAULT",
            "lsm=yama,bpf,landlock",
        );
        assert_eq!(
            out,
            "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash lsm=yama,bpf,landlock\"\n"
        );
    }

    #[test]
    fn natural_order_picks_newest_kernel() {
        assert_eq!(natural_cmp("6.10.1-300", "6.9.12-300"), Ordering::Greater);
        assert_eq!(natural_cmp("2", "10"), Ordering::Less);
    }
}
