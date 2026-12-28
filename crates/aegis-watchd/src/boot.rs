use aegis_core::boot_trust::{Inventory, Review};
use aegis_core::notices::{self, Notice};
use aegis_core::{
    l10n::{mark, tr},
    trf,
};
use std::{env, path::PathBuf, thread, time::Duration};

const TITLE: &str = mark("Security · Boot integrity");
const UNAVAILABLE: &str = mark("The local reference cannot be read.");

/// The first line is the notice and the rest its details. `None` if there is nothing to review.
fn message(review: &Review) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    for (name, _) in &review.pending {
        if !names.contains(&name.as_str()) {
            names.push(name);
        }
    }
    let more = names.len().saturating_sub(4);
    names.truncate(4);
    if names.is_empty() {
        return None;
    }
    let mut body = trf!(
        "Check whether you expected these changes: {names}",
        names = names.join(", ")
    );
    if more > 0 {
        body.push_str(&trf!(" and {more} more", more));
    }
    body.push_str(tr(".\n\nTo review"));
    for (_, text) in &review.pending {
        body.push_str(&format!("\n{text}"));
    }
    if !review.update.is_empty() {
        body.push_str(tr("\n\nFrom the system update"));
        for text in &review.update {
            body.push_str(&format!("\n{text}"));
        }
    }
    Some(body)
}

/// Whether the last notice about the boot already said the same, also in an earlier session.
fn already_sent(recent: &[Notice], body: &str) -> bool {
    recent
        .iter()
        .find(|n| n.title == tr(TITLE))
        .is_some_and(|n| body.starts_with(&n.details) && !n.details.is_empty())
}

/// Compare once at login and periodically outside the main notification loop.
pub(super) fn watch() {
    let Some(dir) = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    else {
        return;
    };
    let path = dir.join("aegis/boot-reference.json");
    let mut previous = None;
    let mut seen = false;
    loop {
        let body = match Inventory::load(&path) {
            Ok(reference) => {
                seen = true;
                message(&Inventory::collect().review(&reference))
            }
            Err(e) if !seen && e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => Some(tr(UNAVAILABLE).into()),
        };
        if let Some(body) = &body
            && Some(body) != previous.as_ref()
            && !already_sent(&notices::recent(notices::LOG_LIMIT), body)
        {
            crate::notifications::notify_page(
                "normal",
                "dialog-warning",
                tr(TITLE),
                body,
                "edr",
                true,
            );
        }
        previous = body;
        thread::sleep(Duration::from_secs(900));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(name: &str, text: &str) -> (String, String) {
        (name.into(), text.into())
    }

    fn notice(title: &str, body: &str) -> Notice {
        Notice {
            title: title.into(),
            body: String::new(),
            page: "edr".into(),
            critical: false,
            review: true,
            rules: vec![],
            details: body.chars().take(8192).collect(),
            time: 1,
            check_id: None,
            resolved_at: None,
            read: true,
            edr_ids: vec![],
            repeated: None,
        }
    }

    #[test]
    fn an_update_alone_does_not_notify() {
        let mut review = Review {
            pending: vec![],
            update: vec!["Kernel · 7.3.9 → 7.3.10".into()],
        };
        assert_eq!(message(&review), None);
        review.pending = vec![
            change("installed packages", "requested-packages · a → b"),
            change("installed packages", "requested-local-packages · c → d"),
            change("db", "db SHA256 · e → f"),
        ];
        let body = message(&review).unwrap();
        assert_eq!(
            body.lines().next().unwrap(),
            "Check whether you expected these changes: installed packages, db."
        );
        for text in ["c → d", "e → f", "7.3.10"] {
            assert!(body.contains(text), "{text}");
        }
    }

    #[test]
    fn long_lists_are_shortened_in_the_notice_only() {
        let review = Review {
            pending: (0..6)
                .map(|n| change(&format!("m{n}"), &format!("detail {n}")))
                .collect(),
            update: vec![],
        };
        let body = message(&review).unwrap();
        assert!(body.lines().next().unwrap().ends_with("m3 and 2 more."));
        assert!(body.contains("detail 5"));
    }

    #[test]
    fn the_same_review_is_not_sent_again_after_a_restart() {
        let long = format!("Check: db.\n\n{}", "x".repeat(9000));
        let sent = [notice("Another notice", "nothing"), notice(TITLE, &long)];
        assert!(already_sent(&sent, &long));
        assert!(!already_sent(&sent, "Check: MOK."));
        assert!(!already_sent(&[], &long));
        // Only the last one counts, so a change that comes back is notified.
        let sent = [notice(TITLE, "Check: MOK."), notice(TITLE, &long)];
        assert!(!already_sent(&sent, &long));
    }
}
