use super::{EdrAlert, EdrSource};
use crate::model::Severity;
use chrono::Local;
use std::collections::HashSet;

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

/// Analyzes recent Blocky DNS log lines for high-entropy long-label subdomain exfiltration (`AEGIS-EDR-007`).
pub fn analyze_dns_exfiltration(blocky_log: &str) -> Vec<EdrAlert> {
    let now = Local::now().format("%H:%M:%S").to_string();
    let mut alerts = Vec::new();
    let mut seen_domains: HashSet<String> = HashSet::new();

    for line in blocky_log.lines().rev() {
        let Some(idx) = line.find("question_name=") else {
            continue;
        };
        let rest = &line[idx + "question_name=".len()..];
        let raw_domain = rest.split_whitespace().next().unwrap_or("");
        let domain = raw_domain.trim_end_matches('.').to_lowercase();
        if domain.is_empty() || domain.starts_with('_') {
            continue;
        }
        if DNS_EXFIL_ALLOWLIST_SUFFIXES
            .iter()
            .any(|sfx| domain == *sfx || domain.ends_with(&format!(".{sfx}")))
        {
            continue;
        }

        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() < 3 {
            continue;
        }

        // Check subdomain labels (excluding apex + TLD) for encoded payload exfiltration
        let sub_labels = &labels[..labels.len() - 2];
        let suspicious_label = sub_labels.iter().find(|lbl| {
            let len = lbl.len();
            if len < 48 {
                return false;
            }
            let is_hex = lbl.chars().all(|c| c.is_ascii_hexdigit());
            let ent = shannon_entropy(lbl);
            // Hex-encoded exfil (~3.5+ bits) or base32/base64 high-entropy exfil (>= 3.8 bits)
            (is_hex && ent >= 3.3) || ent >= 3.9
        });

        if let Some(lbl) = suspicious_label {
            let base = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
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
    }

    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlists_amazon_a2z_minerva_subdomains() {
        let log = "question_name=fb788ee3e13c37e386c4fc5c50068dbd4f2d37ac192335d0d1dfd07cb52635b.us-east-1.prod.service.minerva.devices.a2z.com.";
        assert!(analyze_dns_exfiltration(log).is_empty());

        let suspicious = "question_name=fb788ee3e13c37e386c4fc5c50068dbd4f2d37ac192335d0d1dfd07cb52635b.evil-exfil.example.";
        let alerts = analyze_dns_exfiltration(suspicious);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "AEGIS-EDR-007");
    }
}
