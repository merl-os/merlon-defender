use super::{Inventory, OPTIONS, UNKNOWN, only_in_one_version, shown};
use crate::{l10n::tr, trf, trn};
use std::collections::BTreeSet;

/// Differences with the reference, split by whether a system update explains them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Review {
    /// Name and description of each change to review.
    pub pending: Vec<(String, String)>,
    pub update: Vec<String>,
}

/// These identify the installed version. The system verifies its signature before using it.
const VERSION: &[&str] = &[
    "OS",
    "IMAGE_ID",
    "Kernel",
    "checksum",
    "container-image-digest",
];

fn label(key: &str) -> &str {
    match key {
        "cmdline SHA256" => tr("boot command line"),
        "requested-packages" | "requested-local-packages" => tr("installed packages"),
        "requested-base-removals" => tr("removed packages"),
        "Taint" => tr("state of the kernel"),
        "origin" | "container-image-reference" | "bootc" => tr("origin of the system"),
        "gpg-enabled" => tr("signature verification"),
        _ => shown(Some(key)).trim_end_matches(" SHA256"),
    }
}

/// Splits `Name [key]` as the inventory writes it.
fn signer(value: &str) -> Option<(&str, &str)> {
    value.strip_suffix(']')?.rsplit_once(" [")
}

impl Inventory {
    pub fn review(&self, old: &Self) -> Review {
        let mut review = Review::default();
        fn field<'a>(inventory: &'a Inventory, key: &str) -> Option<&'a str> {
            inventory.fields.get(key).map(String::as_str)
        }
        let kernel_updated = field(old, "Kernel") != field(self, "Kernel");
        let same_options = old.fields.contains_key(OPTIONS)
            && field(old, OPTIONS) != Some(UNKNOWN)
            && field(old, OPTIONS) == field(self, OPTIONS);

        let keys: BTreeSet<_> = old.fields.keys().chain(self.fields.keys()).collect();
        for key in keys {
            let (before, after) = (field(old, key), field(self, key));
            if before == after || only_in_one_version(key, old) {
                continue;
            }
            let name = shown(Some(key));
            let text = format!("{name} · {} → {}", shown(before), shown(after));
            let explained = after != Some(UNKNOWN)
                && (VERSION.contains(&key.as_str()) || (key == "cmdline SHA256" && same_options));
            if explained {
                review.update.push(text);
            } else {
                review.pending.push((label(key).into(), text));
            }
        }

        // Fedora signs the modules of each kernel with a new key that has the same name.
        let known: BTreeSet<_> = old.modules.values().filter_map(|v| signer(v)).collect();
        let mut explained = 0;
        for (name, value) in &self.modules {
            if old.modules.get(name) == Some(value) {
                continue;
            }
            let trusted = signer(value).is_some_and(|(owner, key)| {
                known.contains(&(owner, key))
                    || (kernel_updated && known.iter().any(|(known, _)| *known == owner))
            });
            if trusted {
                explained += 1;
            } else {
                let before = shown(old.modules.get(name).map(String::as_str));
                review.pending.push((
                    trf!("module {name}", name),
                    trf!(
                        "Module {name} · {before} → {after}",
                        name,
                        before,
                        after = shown(Some(value))
                    ),
                ));
            }
        }
        // The kernel loads and unloads modules as the hardware needs them.
        let unloaded = old
            .modules
            .keys()
            .filter(|name| !self.modules.contains_key(*name))
            .count();
        if explained > 0 {
            review.update.push(trn!(
                explained,
                "1 new or renewed module from a known signer",
                "{n} new or renewed modules from a known signer"
            ));
        }
        if unloaded > 0 {
            review.update.push(trn!(
                unloaded,
                "1 module of the reference not loaded",
                "{n} modules of the reference not loaded"
            ));
        }
        review
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_trust::{FIREWALL, UNSIGNED};

    const FEDORA: &str = "Fedora kernel signing key";

    fn inventory(kernel: &str, key: &str) -> Inventory {
        let mut out = Inventory::default();
        for (name, value) in [
            ("Kernel", kernel),
            ("checksum", kernel),
            ("cmdline SHA256", kernel),
            (OPTIONS, "slab_nomerge"),
            ("Secure Boot", "SecureBoot enabled"),
            ("db SHA256", "aa"),
        ] {
            out.fields.insert(name.into(), value.into());
        }
        out.modules
            .insert("ext4".into(), format!("{FEDORA} [{key}]"));
        out.modules.insert("nvidia".into(), "local [99]".into());
        out
    }

    fn pending(new: &Inventory, old: &Inventory) -> Vec<String> {
        let review = new.review(old);
        review.pending.into_iter().map(|(name, _)| name).collect()
    }

    #[test]
    fn a_kernel_update_has_nothing_to_review() {
        let old = inventory("7.3.9", "01");
        let mut new = inventory("7.3.10", "02");
        new.modules
            .insert("ib_core".into(), format!("{FEDORA} [02]"));
        let review = new.review(&old);
        assert_eq!(review.pending, []);
        assert!(review.update.iter().any(|t| t == "Kernel · 7.3.9 → 7.3.10"));
        assert!(
            review
                .update
                .iter()
                .any(|t| t.starts_with("2 new or renewed modules"))
        );
        assert_eq!(old.review(&old), Review::default());
    }

    #[test]
    fn an_update_does_not_hide_other_changes() {
        let old = inventory("7.3.9", "01");
        let mut new = inventory("7.3.10", "02");
        new.fields.insert("db SHA256".into(), "bb".into());
        new.fields
            .insert(OPTIONS.into(), "slab_nomerge init=/bin/sh".into());
        new.modules.insert("rootkit".into(), UNSIGNED.into());
        new.modules.insert("other".into(), "stranger [07]".into());
        assert_eq!(
            pending(&new, &old),
            [
                "Boot options",
                "boot command line",
                "db",
                "module other",
                "module rootkit"
            ]
        );
    }

    #[test]
    fn a_new_signing_key_needs_a_new_kernel() {
        let old = inventory("7.3.9", "01");
        assert_eq!(pending(&inventory("7.3.9", "02"), &old), ["module ext4"]);
    }

    #[test]
    fn older_references_only_have_the_hash_of_the_options() {
        let mut old = inventory("7.3.9", "01");
        old.fields.remove(OPTIONS);
        assert_eq!(
            pending(&inventory("7.3.10", "02"), &old),
            ["boot command line"]
        );
        // The field that they lack is not a change by itself.
        let same = inventory("7.3.9", "01");
        assert_eq!(same.review(&old), Review::default());
        assert!(same.changes(&old).is_empty());
    }

    #[test]
    fn older_references_do_not_know_whether_the_firewall_was_running() {
        let with = |name: &str, state: &str| {
            let mut out = inventory("7.3.9", "01");
            out.fields.insert(name.into(), state.into());
            out
        };
        let old = with("opensnitchd", "inactive");
        let new = with(FIREWALL, "active");
        assert_eq!(new.review(&old), Review::default());
        assert!(new.changes(&old).is_empty());
        assert_eq!(pending(&with(FIREWALL, "inactive"), &new), [FIREWALL]);
    }

    #[test]
    fn data_that_can_no_longer_be_read_needs_review() {
        let old = inventory("7.3.9", "01");
        let mut new = inventory("7.3.9", "01");
        new.fields.insert("checksum".into(), UNKNOWN.into());
        assert_eq!(pending(&new, &old), ["checksum"]);
    }
}
