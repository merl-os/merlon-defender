//! What the file of a kernel module declares.
//!
//! `modinfo` unpacks the whole module to read a few lines. For the NVIDIA one that takes more
//! than half a second and 130 MB. So the signature of a large module is read from its last part,
//! and the answer is kept while the file is the same.
mod signature;

use crate::env::SystemEnv;
use crate::memo::{Stamp, stamp};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ModuleInfo {
    /// Only if `modinfo` was needed. A module in use has it in `/sys/module`.
    pub(crate) version: Option<String>,
    /// Empty if the module is not signed.
    pub(crate) signer: String,
    pub(crate) sig_key: String,
}

struct Known {
    index: Stamp,
    path: PathBuf,
    file: Stamp,
    info: ModuleInfo,
}

static KNOWN: Mutex<BTreeMap<String, Known>> = Mutex::new(BTreeMap::new());

fn parse(text: &str) -> ModuleInfo {
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    ModuleInfo {
        version: Some(field("version:")).filter(|v| !v.is_empty()),
        signer: field("signer:"),
        sig_key: field("sig_key:"),
    }
}

/// The file of a module, as `modules.dep` lists it. The name uses `_` where the file may use `-`.
fn find<'a>(index: &'a str, name: &str) -> Option<&'a str> {
    index
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(path, _)| path)
        .find(|path| {
            let file = path.rsplit('/').next().unwrap_or(path);
            file.split_once(".ko")
                .is_some_and(|(stem, _)| stem.replace('-', "_") == name)
        })
}

fn ask(env: &dyn SystemEnv, name: &str) -> Option<ModuleInfo> {
    let out = env.run_cmd("modinfo", &[name]).ok()?;
    out.success.then(|| parse(&out.stdout))
}

/// `None` if `modinfo` does not know the module.
pub(crate) fn info(env: &dyn SystemEnv, name: &str) -> Option<ModuleInfo> {
    if !env.is_live_desktop() {
        return ask(env, name);
    }
    let release = env.read_file_trimmed(Path::new("/proc/sys/kernel/osrelease"))?;
    let dir = Path::new("/lib/modules").join(release);
    let index_path = dir.join("modules.dep");
    let index = stamp(&index_path);
    // Held while it runs, so that two threads do not unpack the same module.
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(k) = known.get(name)
        && k.index == index
        && k.file.is_some()
        && k.file == stamp(&k.path)
    {
        return Some(k.info.clone());
    }
    let path = std::fs::read_to_string(&index_path)
        .ok()
        .and_then(|text| find(&text, &name.replace('-', "_")).map(|path| dir.join(path)));
    let file = path.as_deref().and_then(stamp);
    let info = match path.as_deref().and_then(signature::read) {
        Some((signer, sig_key)) => ModuleInfo {
            version: None,
            signer,
            sig_key,
        },
        None => ask(env, name)?,
    };
    if let Some(path) = path {
        let entry = Known {
            index,
            path,
            file,
            info: info.clone(),
        };
        known.insert(name.to_owned(), entry);
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_found_by_the_name_of_the_module() {
        let index = "kernel/sound/snd-hda-intel.ko.xz: kernel/sound/snd-hda-codec.ko.xz\n\
                     extra/nvidia/nvidia-uvm.ko.xz: extra/nvidia/nvidia.ko.xz\n\
                     extra/nvidia/nvidia.ko.xz:\n";
        assert_eq!(find(index, "nvidia"), Some("extra/nvidia/nvidia.ko.xz"));
        assert_eq!(
            find(index, "snd_hda_intel"),
            Some("kernel/sound/snd-hda-intel.ko.xz")
        );
        assert_eq!(find(index, "snd_hda"), None);
    }

    #[test]
    fn only_the_declared_fields_are_kept() {
        let info = parse(
            "filename: /x.ko\nversion:        620.85\nsrcversion:     AB\nsigner:  Fedora key\nsig_key:  01:02\n",
        );
        assert_eq!(info.version.as_deref(), Some("620.85"));
        assert_eq!(
            (info.signer, info.sig_key),
            ("Fedora key".into(), "01:02".into())
        );
        assert_eq!(parse("filename: /x.ko\n"), ModuleInfo::default());
    }
}
