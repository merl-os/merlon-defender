use super::{EdrAlert, EdrSource};
use crate::env::SystemEnv;
use crate::model::Severity;
use chrono::Local;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Computes Shannon entropy of a DNS label (bits/char) to detect hex/base32/base64 DNS exfiltration.
fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

const DNS_EXFIL_ALLOWLIST_SUFFIXES: &[&str] = &[
    "in-addr.arpa",
    "ip6.arpa",
    "amazonaws.com",
    "a2z.com",
    "amazon.com",
    "amazonvideo.com",
    "awsstatic.com",
    "cloudfront.net",
    "akamaiedge.net",
    "akamai.net",
    "akadns.net",
    "fastly.net",
    "cloudflare.net",
    "cloudflare-dns.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "google.com",
    "microsoft.com",
    "windows.net",
    "office.com",
    "office365.com",
    "apple.com",
    "icloud.com",
    "mozilla.net",
    "mozilla.com",
    "github.com",
    "githubusercontent.com",
    "fedoraproject.org",
    "flathub.org",
    "steampowered.com",
    "steamstatic.com",
    "spotify.com",
    "discord.gg",
    "discordapp.com",
    "quad9.net",
    "joindns4.eu",
];

/// Radicle nodes accepted for one domain in the recent log. An address book repeats a few names,
/// while data sent through DNS needs a new one for each piece.
const MAX_RADICLE_NODES: usize = 3;

/// Whether this user runs Radicle.
pub(crate) fn uses_radicle(env: &dyn SystemEnv) -> bool {
    env.path_exists(&env.home_dir().join(Path::new(".radicle/config.json")))
}

/// Some Radicle peers announce their address as `<node id>@<host>`, and the node asks for all of it.
/// The id is an ed25519 public key: `z6Mk` and 44 more base58 characters.
fn is_radicle_node(label: &str) -> bool {
    let id = label.split('@').next().unwrap_or(label);
    let id = id.strip_suffix('\\').unwrap_or(id);
    id.len() < label.len()
        && id.len() == 48
        && id.starts_with("z6mk")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() && b != b'0')
}

/// Label of a subdomain that looks like encoded data. Expects a lowercase name.
fn encoded_label(domain: &str) -> Option<&str> {
    if domain.is_empty() || domain.starts_with('_') {
        return None;
    }
    if DNS_EXFIL_ALLOWLIST_SUFFIXES
        .iter()
        .any(|sfx| domain == *sfx || domain.ends_with(&format!(".{sfx}")))
    {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    // Check subdomain labels (excluding apex + TLD) for encoded payload exfiltration
    let sub_labels = labels.get(..labels.len().checked_sub(2)?)?;
    sub_labels.iter().copied().find(|lbl| {
        if lbl.len() < 48 {
            return false;
        }
        let is_hex = lbl.chars().all(|c| c.is_ascii_hexdigit());
        let ent = shannon_entropy(lbl);
        // Hex-encoded exfil (~3.5+ bits) or base32/base64 high-entropy exfil (>= 3.8 bits)
        (is_hex && ent >= 3.3) || ent >= 3.9
    })
}

/// The same check for a single name, to mark it where it is listed.
pub(crate) fn is_encoded_name(name: &str, radicle: bool) -> bool {
    encoded_label(&name.to_lowercase()).is_some_and(|lbl| !(radicle && is_radicle_node(lbl)))
}

/// Analyzes recent Blocky DNS log lines for high-entropy long-label subdomain exfiltration (`AEGIS-EDR-007`).
/// `radicle` accepts the malformed peer addresses of a Radicle node.
pub fn analyze_dns_exfiltration(blocky_log: &str, radicle: bool) -> Vec<EdrAlert> {
    let now = Local::now().format("%H:%M:%S").to_string();
    let mut alerts = Vec::new();
    let mut seen_domains: HashSet<String> = HashSet::new();
    let mut nodes: HashMap<String, HashSet<String>> = HashMap::new();

    for line in blocky_log.lines().rev() {
        let Some(idx) = line.find("question_name=") else {
            continue;
        };
        let rest = &line[idx + "question_name=".len()..];
        let raw_domain = rest.split_whitespace().next().unwrap_or("");
        let domain = raw_domain.trim_end_matches('.').to_lowercase();
        let Some(lbl) = encoded_label(&domain) else {
            continue;
        };
        let mut apex = domain.rsplitn(3, '.');
        let (Some(tld), Some(name)) = (apex.next(), apex.next()) else {
            continue;
        };
        let base = format!("{name}.{tld}");
        if radicle && is_radicle_node(lbl) {
            let known = nodes.entry(base.clone()).or_default();
            known.insert(lbl.to_string());
            if known.len() <= MAX_RADICLE_NODES {
                continue;
            }
        }
        if seen_domains.insert(base.clone()) {
            alerts.push(EdrAlert {
                id: format!("edr-dnsexfil-{base}"),
                timestamp: now.clone(),
                severity: Severity::Warn,
                source: EdrSource::LiveHeuristic,
                rule_id: "AEGIS-EDR-007".into(),
                pid: None,
                process_name: "blocky-dns".into(),
                exe_path: "blocky.service".into(),
                target_path: domain.clone(),
                summary: format!(
                    "Possible DNS exfiltration/tunneling to `{base}` (encoded subdomain len={})",
                    lbl.len()
                ),
                detail: format!("High-entropy query: {domain}"),
                recommended_action: format!(
                    "Inspect OpenSnitch / recent processes querying `{base}` and block domain in Blocky if unexpected"
                ),
            });
        }
    }

    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlists_amazon_a2z_minerva_subdomains() {
        let log = "question_name=fb788ee3e13c37e386c4fc5c50068dbd4f2d37ac192335d0d1dfd07cb52635b.us-east-1.prod.service.minerva.devices.a2z.com.";
        assert!(analyze_dns_exfiltration(log, false).is_empty());

        let suspicious = "question_name=fb788ee3e13c37e386c4fc5c50068dbd4f2d37ac192335d0d1dfd07cb52635b.evil-exfil.example.";
        let alerts = analyze_dns_exfiltration(suspicious, false);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "AEGIS-EDR-007");
    }

    // Made-up ids with the shape of a real one.
    const IDS: [&str; 4] = [
        "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "z6MkwPq7Rt5vXyZ2bCdEfGhJkLmNaBcDeFgH3jK4mN6pQ8rS",
        "z6Mkn3Vb8xQ2wErTyUiPaSdFgHjKzXcVbNmQ1w2e3r4t5y6u",
        "z6MksT9uVwXyZaBcDeFgHiJkMnPqRsTuV2w3x4y5z6A7b8C9",
    ];

    fn log(ids: &[&str]) -> String {
        ids.iter()
            .map(|id| format!("question_name={id}\\@seed.radicle.test. question_type=A\n"))
            .collect()
    }

    #[test]
    fn a_few_radicle_peers_are_an_address_book() {
        let name = format!("{}@seed.radicle.test", IDS[0]);
        assert!(analyze_dns_exfiltration(&log(&IDS[..2]), true).is_empty());
        assert!(!is_encoded_name(&name, true));
        // Without Radicle on this computer, nothing explains these names.
        assert_eq!(analyze_dns_exfiltration(&log(&IDS[..2]), false).len(), 1);
        assert!(is_encoded_name(&name, false));
    }

    #[test]
    fn many_distinct_radicle_ids_still_alert() {
        assert_eq!(analyze_dns_exfiltration(&log(&IDS), true).len(), 1);
    }

    #[test]
    fn other_data_does_not_pass_as_a_radicle_id() {
        let hex = "4a9f8c21e7b305d6f1a2c84e90b7d312f6e8a4c9b1d2e3f4";
        for label in [
            format!("{hex}\\@seed"),
            IDS[0].to_string(),
            format!("{}x\\@s", IDS[0]),
        ] {
            assert!(!is_radicle_node(&label.to_lowercase()), "{label}");
        }
    }
}
