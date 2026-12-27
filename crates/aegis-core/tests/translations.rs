//! Compares the texts of the sources of every crate with the catalogs in `po/`.
use aegis_core::l10n::{Entry, languages, parse_po};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Text(String),
    Mark(char),
}

/// The words, texts and marks of a Rust source, without its comments.
fn tokens(source: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        let raw = rest
            .strip_prefix('r')
            .map(|tail| tail.len() - tail.trim_start_matches('#').len())
            .filter(|hashes| rest[1 + hashes..].starts_with('"'));
        let length = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            rest.find("*/").map_or(rest.len(), |end| end + 2)
        } else if let Some(hashes) = raw {
            let start = hashes + 2;
            let end = format!("\"{}", "#".repeat(hashes));
            let length = rest[start..].find(&end).expect("a raw text ends");
            out.push(Token::Text(rest[start..start + length].to_owned()));
            start + length + end.len()
        } else if c == '"' {
            let mut escaped = false;
            let length = rest[1..]
                .find(|c| {
                    let end = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    end
                })
                .expect("a text ends");
            out.push(Token::Text(unescape(&rest[1..=length])));
            length + 2
        } else if let Some(tail) = rest.strip_prefix("'\\") {
            3 + tail[1..].find('\'').expect("a character ends") + 1
        } else if c == '\'' && rest.chars().nth(2) == Some('\'') {
            rest.char_indices().nth(3).map_or(rest.len(), |(i, _)| i)
        } else if c.is_alphanumeric() || c == '_' {
            let length = rest
                .find(|c: char| !c.is_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            out.push(Token::Word(rest[..length].to_owned()));
            length
        } else {
            if !c.is_whitespace() {
                out.push(Token::Mark(c));
            }
            c.len_utf8()
        };
        rest = &rest[length..];
    }
    out
}

fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('\n') => while chars.next_if(|c| c.is_whitespace()).is_some() {},
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// The texts to translate of a source, as entries without translations.
fn texts(source: &str) -> Vec<Entry> {
    let tokens = tokens(source);
    let text = |i: usize| match tokens.get(i) {
        Some(Token::Text(text)) => Some(text.clone()),
        _ => None,
    };
    let mark = |i: usize, c| tokens.get(i) == Some(&Token::Mark(c));
    let mut out = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        let Token::Word(word) = token else { continue };
        let entry = match word.as_str() {
            "tr" | "mark" if mark(i + 1, '(') => text(i + 2).map(|id| Entry {
                id,
                ..Entry::default()
            }),
            "trc" if mark(i + 1, '(') => text(i + 2).zip(text(i + 4)).map(|(context, id)| Entry {
                context,
                id,
                ..Entry::default()
            }),
            "trf" if mark(i + 1, '!') => text(i + 3).map(|id| Entry {
                id,
                ..Entry::default()
            }),
            "trn" if mark(i + 1, '!') => {
                // The number is an expression: both texts come after its comma.
                let mut depth = 0;
                (i + 3..tokens.len())
                    .find(|&j| {
                        match tokens[j] {
                            Token::Mark('(' | '[' | '{') => depth += 1,
                            Token::Mark(')' | ']' | '}') => depth -= 1,
                            _ => {}
                        }
                        depth == 0 && mark(j, ',')
                    })
                    .and_then(|j| text(j + 1).zip(text(j + 3)))
                    .map(|(id, plural_id)| Entry {
                        id,
                        plural_id,
                        ..Entry::default()
                    })
            }
            _ => None,
        };
        out.extend(entry);
    }
    out
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn placeholders(text: &str) -> BTreeSet<&str> {
    text.split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}'))
        .map(|(name, _)| name)
        .filter(|name| !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .collect()
}

#[test]
fn every_text_is_translated() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for krate in fs::read_dir(root.join("crates")).unwrap() {
        sources(&krate.unwrap().path().join("src"), &mut files);
    }
    let mut used = BTreeMap::new();
    for file in files.iter().filter(|file| !file.ends_with("l10n.rs")) {
        for entry in texts(&fs::read_to_string(file).unwrap()) {
            used.insert((entry.context, entry.id), entry.plural_id);
        }
    }
    assert!(used.len() > 1000, "only {} texts were found", used.len());

    let mut problems = Vec::new();
    for language in languages() {
        let po = fs::read_to_string(root.join("po").join(language).join("aegis.po")).unwrap();
        let mut translated = BTreeSet::new();
        for entry in parse_po(&po) {
            let key = (entry.context, entry.id);
            let id = &key.1;
            match used.get(&key) {
                None => problems.push(format!("{language}: left over: {key:?}")),
                Some(plural) if *plural != entry.plural_id => {
                    problems.push(format!("{language}: another plural: {id:?}"));
                }
                Some(_) => {}
            }
            // The form for one may leave its number out.
            let expected = placeholders(if entry.plural_id.is_empty() {
                id
            } else {
                &entry.plural_id
            });
            for form in &entry.forms {
                let mut found = placeholders(form);
                if !entry.plural_id.is_empty() && expected.contains("n") {
                    found.insert("n");
                }
                if form.is_empty() || found != expected {
                    problems.push(format!("{language}: empty or other values: {id:?}"));
                }
            }
            if !translated.insert(key.clone()) {
                problems.push(format!("{language}: twice: {key:?}"));
            }
        }
        for key in used.keys().filter(|key| !translated.contains(*key)) {
            problems.push(format!("{language}: missing: {key:?}"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_texts_are_found_in_the_source() {
    let source = r##"
        // tr("comment")
        let a = ('"', tr("plain"), r#"tr("raw")"#, '\'');
        trc("ctx", "with context"); trf!("value {x}", x = "no");
        trn!(list(1, 2), "1 thing", "{n} things"); mark("split \
            line");
    "##;
    let found: Vec<_> = texts(source).into_iter().map(|entry| entry.id).collect();
    assert_eq!(
        found,
        [
            "plain",
            "with context",
            "value {x}",
            "1 thing",
            "split line"
        ]
    );
}
