//! Translation of the visible text.
//!
//! The English text stands in the code and is the key of the catalogs in `po/`. English is what
//! is shown when the language has no catalog or a text is missing from it. To add a language,
//! write `po/<code>/aegis.po` and add its line to [`CATALOGS`].
//!
//! - [`tr`] for a plain text, also one taken from a table whose texts are marked with [`mark`].
//! - [`trc`] for a text that needs a context to be translated.
//! - [`trf!`](crate::trf) for a text with values: `trf!("Exported to {path}", path = p.display())`.
//! - [`trn!`](crate::trn) for a text that depends on a number, available in it as `{n}`.
//!
//! `tests/translations.rs` reads the sources and fails when a text is missing or left over.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;

/// A `.po` file and the position of the plural form that a number takes in it.
struct Catalog {
    code: &'static str,
    po: &'static str,
    plural: fn(usize) -> usize,
}

const CATALOGS: &[Catalog] = &[Catalog {
    code: "es",
    po: include_str!("../../../po/es/aegis.po"),
    plural: |n| usize::from(n != 1),
}];

/// One entry of a `.po` file. The plural forms are empty in a text without number.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Tells apart two uses of the same English text. Usually empty.
    pub context: String,
    pub id: String,
    pub plural_id: String,
    /// One translation, or one for each plural form.
    pub forms: Vec<String>,
}

struct Messages {
    texts: HashMap<String, Vec<String>>,
    plural: fn(usize) -> usize,
}

fn unquote(line: &str) -> Option<String> {
    let quoted = line.trim().strip_prefix('"')?.strip_suffix('"')?;
    let mut text = String::with_capacity(quoted.len());
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        text.push(match c {
            '\\' => match chars.next()? {
                'n' => '\n',
                't' => '\t',
                other => other,
            },
            _ => c,
        });
    }
    Some(text)
}

/// Reads the entries of a `.po` file. The header, whose key is empty, is left out.
pub fn parse_po(po: &str) -> Vec<Entry> {
    enum Field {
        None,
        Context,
        Id,
        PluralId,
        Form,
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut field = Field::None;
    let mut context = String::new();
    for line in po.lines() {
        let rest = if let Some(rest) = line.strip_prefix("msgctxt ") {
            field = Field::Context;
            rest
        } else if let Some(rest) = line.strip_prefix("msgid_plural ") {
            field = Field::PluralId;
            rest
        } else if let Some(rest) = line.strip_prefix("msgid ") {
            entries.push(Entry {
                context: std::mem::take(&mut context),
                ..Entry::default()
            });
            field = Field::Id;
            rest
        } else if let Some(rest) = line.strip_prefix("msgstr") {
            if let Some(entry) = entries.last_mut() {
                entry.forms.push(String::new());
            }
            field = Field::Form;
            rest.split_once(' ').map_or("", |(_, text)| text)
        } else {
            line
        };
        let Some(text) = unquote(rest) else { continue };
        if let Field::Context = field {
            context.push_str(&text);
            continue;
        }
        let Some(entry) = entries.last_mut() else {
            continue;
        };
        match field {
            Field::None | Field::Context => {}
            Field::Id => entry.id.push_str(&text),
            Field::PluralId => entry.plural_id.push_str(&text),
            Field::Form => entry
                .forms
                .last_mut()
                .expect("a form is added with its line")
                .push_str(&text),
        }
    }
    entries.retain(|entry| !entry.id.is_empty());
    entries
}

/// Key of a text in the catalog, like the one of the `.mo` files of gettext.
fn key(context: &str, text: &str) -> String {
    if context.is_empty() {
        text.to_owned()
    } else {
        format!("{context}\u{4}{text}")
    }
}

fn read(catalog: &Catalog) -> Messages {
    Messages {
        texts: parse_po(catalog.po)
            .into_iter()
            .filter(|entry| entry.forms.iter().all(|form| !form.is_empty()))
            .map(|entry| (key(&entry.context, &entry.id), entry.forms))
            .collect(),
        plural: catalog.plural,
    }
}

/// Language of a locale such as `es_ES.UTF-8`.
fn language(locale: &str) -> &str {
    locale.split(['_', '.', '@']).next().unwrap_or_default()
}

/// The catalog to use, with the rules of gettext: `LANGUAGE` lists the languages in order of
/// preference, unless the locale is that of C.
fn choose(var: impl Fn(&str) -> Option<String>) -> Option<&'static Catalog> {
    let value = |name| var(name).filter(|value| !value.is_empty());
    let locale = value("LC_ALL")
        .or_else(|| value("LC_MESSAGES"))
        .or_else(|| value("LANG"))
        .unwrap_or_default();
    if matches!(language(&locale), "" | "C" | "POSIX") {
        return None;
    }
    let wanted = value("LANGUAGE").unwrap_or(locale);
    for code in wanted.split(':').map(language) {
        if code == "en" {
            return None;
        }
        if let Some(catalog) = CATALOGS.iter().find(|catalog| catalog.code == code) {
            return Some(catalog);
        }
    }
    None
}

fn messages() -> Option<&'static Messages> {
    static MESSAGES: OnceLock<Option<Messages>> = OnceLock::new();
    MESSAGES
        .get_or_init(|| choose(|name| std::env::var(name).ok()).map(read))
        .as_ref()
}

/// The text in the language of the user.
pub fn tr(text: &'static str) -> &'static str {
    messages()
        .and_then(|messages| messages.texts.get(text)?.first())
        .map_or(text, String::as_str)
}

/// Like [`tr`], for an English text that other languages say in more than one way, such as with
/// another gender. The context names what the text is about.
pub fn trc(context: &str, text: &'static str) -> &'static str {
    messages()
        .and_then(|messages| messages.texts.get(&key(context, text))?.first())
        .map_or(text, String::as_str)
}

/// Marks a text of a constant, which is translated with [`tr`] when it is shown.
pub const fn mark(text: &'static str) -> &'static str {
    text
}

/// Chooses the language now. For a program that then clears its environment.
pub fn init() {
    messages();
}

/// Codes of the languages with a catalog.
pub fn languages() -> impl Iterator<Item = &'static str> {
    CATALOGS.iter().map(|catalog| catalog.code)
}

/// Code of each language with a catalog and how to say a text in it, whichever the language of the
/// user is. For the files that hold them all, such as the `.desktop` ones. Reads the catalogs, so
/// it is called once for all the texts of a file.
pub fn translations() -> impl Iterator<Item = (&'static str, impl Fn(&str) -> String)> {
    CATALOGS.iter().map(|catalog| {
        let texts = read(catalog).texts;
        let translate = move |text: &str| {
            let form = texts.get(text).and_then(|forms| forms.first());
            form.map_or(text, String::as_str).to_owned()
        };
        (catalog.code, translate)
    })
}

/// The lines of a key of a `.desktop` file, such as `Name`, in all the languages.
pub fn desktop_key(key: &str, text: &str) -> String {
    let mut lines = format!("{key}={text}");
    for (code, translate) in translations() {
        lines.push_str(&format!("\n{key}[{code}]={}", translate(text)));
    }
    lines
}

#[doc(hidden)]
pub fn fill(text: &str, values: &[(&str, &dyn Display)]) -> String {
    let mut filled = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        filled.push_str(&rest[..start]);
        rest = &rest[start..];
        let value = rest.find('}').and_then(|end| {
            let (_, value) = values.iter().find(|(name, _)| *name == &rest[1..end])?;
            Some((value, end))
        });
        if let Some((value, end)) = value {
            filled.push_str(&value.to_string());
            rest = &rest[end + 1..];
        } else {
            filled.push('{');
            rest = &rest[1..];
        }
    }
    filled.push_str(rest);
    filled
}

#[doc(hidden)]
pub fn plural(one: &'static str, many: &'static str, n: usize) -> &'static str {
    messages()
        .and_then(|messages| messages.texts.get(one)?.get((messages.plural)(n)))
        .map_or(if n == 1 { one } else { many }, String::as_str)
}

/// Translates a text with values: `trf!("{count} of {total}", count, total = list.len())`.
#[macro_export]
macro_rules! trf {
    (@value $name:ident) => { $name };
    (@value $name:ident $value:expr) => { $value };
    ($text:literal $(, $name:ident $(= $value:expr)?)+ $(,)?) => {
        $crate::l10n::fill(
            $crate::l10n::tr($text),
            &[$((stringify!($name), &$crate::trf!(@value $name $($value)?))),+],
        )
    };
}

/// Translates a text that depends on a number: `trn!(alerts, "1 alert", "{n} alerts")`.
#[macro_export]
macro_rules! trn {
    ($n:expr, $one:literal, $many:literal $(, $name:ident $(= $value:expr)?)* $(,)?) => {{
        let n: usize = $n;
        $crate::l10n::fill(
            $crate::l10n::plural($one, $many, n),
            &[("n", &n) $(, (stringify!($name), &$crate::trf!(@value $name $($value)?)))*],
        )
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(vars: &[(&str, &str)]) -> Option<&'static str> {
        choose(|name| {
            let found = vars.iter().find(|(key, _)| *key == name)?;
            Some(found.1.to_owned())
        })
        .map(|catalog| catalog.code)
    }

    #[test]
    fn the_language_follows_the_rules_of_gettext() {
        assert_eq!(code(&[]), None);
        assert_eq!(code(&[("LANG", "es_ES.UTF-8")]), Some("es"));
        assert_eq!(code(&[("LANG", "en_US.UTF-8")]), None);
        assert_eq!(
            code(&[("LANG", "es_ES.UTF-8"), ("LC_ALL", "C.UTF-8")]),
            None
        );
        assert_eq!(
            code(&[("LANG", "C.UTF-8"), ("LANGUAGE", "es")]),
            None,
            "the locale of C turns translation off"
        );
        let languages = |list| code(&[("LANG", "gl_ES.UTF-8"), ("LANGUAGE", list)]);
        assert_eq!(languages("gl:es:en"), Some("es"));
        assert_eq!(languages("gl:en:es"), None);
        assert_eq!(languages(""), None);
    }

    #[test]
    fn reads_wrapped_escaped_and_plural_entries() {
        let entries = parse_po(
            "msgid \"\"\nmsgstr \"Language: es\\n\"\n\n# Note\nmsgid \"\"\n\"One \"\n\"line\"\n\
             msgstr \"Una \\\"línea\\\"\\n\"\n\nmsgid \"1 file\"\nmsgid_plural \"{n} files\"\n\
             msgstr[0] \"1 archivo\"\nmsgstr[1] \"{n} archivos\"\n\nmsgctxt \"window\"\n\
             msgid \"Open\"\nmsgstr \"Abierta\"\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].context, "");
        assert_eq!(entries[2].context, "window");
        assert_eq!(entries[2].id, "Open");
        assert_eq!(entries[0].id, "One line");
        assert_eq!(entries[0].forms, ["Una \"línea\"\n"]);
        assert_eq!(entries[1].plural_id, "{n} files");
        assert_eq!(entries[1].forms, ["1 archivo", "{n} archivos"]);
    }

    #[test]
    fn fills_only_the_values_it_knows() {
        assert_eq!(
            fill("{a} of {b}: {c} {", &[("a", &1), ("b", &"{a}")]),
            "1 of {a}: {c} {"
        );
        let total = 3;
        assert_eq!(trf!("{total} and {x}", total, x = 1 + 1), "3 and 2");
        assert_eq!(
            trn!(1, "1 file in {d}", "{n} files in {d}", d = "x"),
            "1 file in x"
        );
        assert_eq!(
            trn!(0, "1 file in {d}", "{n} files in {d}", d = "x"),
            "0 files in x"
        );
    }
}
