//! Read-only overview of the current EFI variables. Keep the saved Inventory
//! format stable so existing baselines can still be compared byte for byte.
use super::{Inventory, run};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const EFI: &str = "/sys/firmware/efi/efivars";
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SHIM: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    Platform,
    Exchange,
    Allowed,
    Mok,
    Revoked,
}
pub const STORES: [Store; 5] = [
    Store::Platform,
    Store::Exchange,
    Store::Allowed,
    Store::Mok,
    Store::Revoked,
];

impl Store {
    pub fn id(self) -> &'static str {
        match self {
            Self::Platform => "PK",
            Self::Exchange => "KEK",
            Self::Allowed => "db",
            Self::Mok => "MokListRT",
            Self::Revoked => "dbx",
        }
    }

    pub(super) fn field(self) -> String {
        format!("{} SHA256", self.id())
    }

    pub(super) fn path(self) -> String {
        let guid = match self {
            Self::Platform | Self::Exchange => GLOBAL,
            Self::Allowed | Self::Revoked => "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
            Self::Mok => SHIM,
        };
        format!("{EFI}/{}-{guid}", self.id())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum State {
    Enabled,
    Disabled,
    Setup,
    Audit,
    ShimDisabled,
    Unknown,
}

fn flag(name: &str, guid: &str) -> Option<bool> {
    let bytes = fs::read(format!("{EFI}/{name}-{guid}")).ok()?;
    match bytes.as_slice() {
        [_, _, _, _, 1] => Some(true),
        [_, _, _, _, 0] => Some(false),
        _ => None,
    }
}

/// Whether Secure Boot is on, if nothing else about it has to be told.
pub(crate) fn usual() -> Option<bool> {
    if flag("SetupMode", GLOBAL)? {
        return None;
    }
    flag("SecureBoot", GLOBAL)
}

fn state(
    efi: Option<bool>,
    setup: Option<bool>,
    audit: Option<bool>,
    shim_disabled: bool,
    mokutil: &str,
) -> State {
    if audit == Some(true) {
        return State::Audit;
    }
    if setup == Some(true) || mokutil.contains("Platform is in Setup Mode") {
        return State::Setup;
    }
    let reported = mokutil.lines().find_map(|line| match line.trim() {
        "SecureBoot enabled" => Some(true),
        "SecureBoot disabled" => Some(false),
        _ => None,
    });
    if efi.is_some() && reported.is_some() && efi != reported {
        return State::Unknown;
    }
    match efi.or(reported) {
        Some(false) => State::Disabled,
        Some(true) if shim_disabled || mokutil.contains("validation is disabled in shim") => {
            State::ShimDisabled
        }
        Some(true) => State::Enabled,
        None => State::Unknown,
    }
}

#[derive(Debug, Clone)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub expires: String,
    pub fingerprint: String,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(result, "{byte:02X}");
    }
    result
}

fn certificate(der: &[u8]) -> Option<Certificate> {
    let mut child = Command::new("openssl")
        .args([
            "x509",
            "-inform",
            "DER",
            "-noout",
            "-subject",
            "-issuer",
            "-enddate",
            "-nameopt",
            "sep_comma_plus,sname,utf8,esc_ctrl,esc_2253",
            "-dateopt",
            "iso_8601",
        ])
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let written = child.stdin.take()?.write_all(der);
    let output = child.wait_with_output().ok()?;
    if written.is_err() || !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let value = |field: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(field))
            .map(str::trim)
    };
    Some(Certificate {
        subject: value("subject=")?.to_owned(),
        issuer: value("issuer=")?.to_owned(),
        expires: value("notAfter=")?.to_owned(),
        fingerprint: hex(&Sha256::digest(der)),
    })
}

#[derive(Debug, Default)]
pub struct Entries {
    pub certificates: Vec<Certificate>,
    pub hashes: Vec<String>,
    pub unrecognized: usize,
}

impl Entries {
    pub fn count(&self) -> usize {
        self.certificates.len() + self.hashes.len() + self.unrecognized
    }
}

// EFI_SIGNATURE_LIST uses little-endian sizes and a mixed-endian GUID.
// Each EFI_SIGNATURE_DATA has a 16-byte SignatureOwner before its payload.
const X509: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const SHA256: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

fn parse_lists(mut data: &[u8]) -> Option<Entries> {
    let mut entries = Entries::default();
    let mut certs_left = 128;
    while !data.is_empty() {
        let header = data.get(..28)?;
        let size =
            |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap()) as usize;
        let (length, extra, stride) = (size(16), size(20), size(24));
        let list = data.get(..length)?.get(28usize.checked_add(extra)?..)?;
        if stride <= 16 || list.is_empty() || list.len() % stride != 0 {
            return None;
        }
        for item in list.chunks_exact(stride) {
            let payload = &item[16..];
            if header[..16] == SHA256 && payload.len() == 32 {
                entries.hashes.push(hex(payload));
            } else if header[..16] == X509 && certs_left > 0 {
                certs_left -= 1;
                if let Some(cert) = certificate(payload) {
                    entries.certificates.push(cert);
                } else {
                    entries.unrecognized += 1;
                }
            } else {
                entries.unrecognized += 1;
            }
        }
        data = &data[length..];
    }
    Some(entries)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Same,
    Changed,
    Unknown,
}

fn compare(old: Option<&String>, data: Option<&[u8]>) -> Comparison {
    match (old, data) {
        (Some(old), Some(data))
            if old.len() == 64 && old.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            if old.eq_ignore_ascii_case(&hex(&Sha256::digest(data))) {
                Comparison::Same
            } else {
                Comparison::Changed
            }
        }
        _ => Comparison::Unknown,
    }
}

pub struct Database {
    pub store: Store,
    pub entries: Option<Entries>,
    pub comparison: Comparison,
}

pub struct Overview {
    pub state: State,
    pub lockdown: Option<String>,
    pub databases: Vec<Database>,
    pub reference: std::io::Result<()>,
}

impl Overview {
    pub fn collect(path: &Path) -> Self {
        let reference = Inventory::load(path);
        let databases = STORES
            .into_iter()
            .map(|store| {
                let bytes = fs::read(store.path()).ok();
                let old = reference
                    .as_ref()
                    .ok()
                    .and_then(|r| r.fields.get(&store.field()));
                // The baseline includes the four efivarfs attribute bytes.
                let comparison = compare(old, bytes.as_deref());
                let entries = bytes
                    .as_deref()
                    .and_then(|data| parse_lists(data.get(4..)?));
                Database {
                    store,
                    entries,
                    comparison,
                }
            })
            .collect();
        let lockdown = fs::read_to_string("/sys/kernel/security/lockdown")
            .ok()
            .and_then(|v| Some(v.split_once('[')?.1.split_once(']')?.0.to_string()));
        let state = state(
            flag("SecureBoot", GLOBAL),
            flag("SetupMode", GLOBAL),
            flag("AuditMode", GLOBAL),
            flag("MokSBStateRT", SHIM) == Some(true),
            &run("mokutil", &["--sb-state"]).unwrap_or_default(),
        );
        Self {
            state,
            lockdown,
            databases,
            reference: reference.map(|_| ()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_state_does_not_hide_shim_or_setup_warnings() {
        let enabled = "SecureBoot enabled";
        assert_eq!(state(None, None, None, false, enabled), State::Enabled);
        assert_eq!(state(Some(false), None, None, false, ""), State::Disabled);
        assert_eq!(state(None, None, None, false, ""), State::Unknown);
        assert_eq!(
            state(Some(false), None, None, false, enabled),
            State::Unknown
        );
        assert_eq!(
            state(
                Some(true),
                None,
                None,
                false,
                "SecureBoot enabled\nSecureBoot validation is disabled in shim"
            ),
            State::ShimDisabled
        );
        assert_eq!(state(None, Some(true), None, false, ""), State::Setup);
        assert_eq!(state(None, Some(true), Some(true), false, ""), State::Audit);
    }

    fn hash_list() -> Vec<u8> {
        let mut data = SHA256.to_vec();
        for size in [124u32, 0, 48] {
            data.extend(size.to_le_bytes());
        }
        data.extend([1; 96]);
        data
    }

    #[test]
    fn counts_individual_revocations_and_handles_unknown_types() {
        let mut list = hash_list();
        let mut other = hash_list();
        other[0] = 0;
        list.extend(other);
        let entries = parse_lists(&list).unwrap();
        assert_eq!(entries.count(), 4);
        assert_eq!(entries.hashes, vec!["01".repeat(32); 2]);
        assert_eq!(entries.unrecognized, 2);
    }

    #[test]
    fn invalid_lengths_are_not_reported_as_empty_stores() {
        let list = hash_list();
        for end in 1..list.len() {
            assert!(parse_lists(&list[..end]).is_none());
        }
        for (index, value) in [(16, 0u32), (20, u32::MAX), (24, 0), (24, 16), (24, 47)] {
            let mut bad = hash_list();
            bad[index..index + 4].copy_from_slice(&value.to_le_bytes());
            assert!(parse_lists(&bad).is_none());
        }
    }

    #[test]
    fn comparison_needs_a_valid_saved_hash_and_current_bytes() {
        let data = b"efivar";
        let old = hex(&Sha256::digest(data)).to_ascii_lowercase();
        assert_eq!(compare(Some(&old), Some(data)), Comparison::Same);
        assert_eq!(compare(Some(&old), Some(b"updated")), Comparison::Changed);
        assert_eq!(compare(Some(&old), None), Comparison::Unknown);
        assert_eq!(
            compare(Some(&"sin verificar".into()), Some(data)),
            Comparison::Unknown
        );
        assert_eq!(compare(None, Some(data)), Comparison::Unknown);
    }
}
