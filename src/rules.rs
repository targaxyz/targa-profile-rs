//! Reads and checks the wording rule files under `data/wording/`.
//!
//! The build script runs this same code on the same files, so a mistake in a
//! rule file fails the build with the file and the phrase.

use crate::json::{self, Json};
use crate::token::{is_han, tokens};

/// One piece of a phrase pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Piece {
    /// This exact word.
    Word(String),
    /// A word that starts with this stem (written `stem*`).
    Prefix(String),
    /// Any number (written `{n}`).
    Number,
    /// Up to two words of any kind (written `~`).
    Gap,
}

/// What a phrase stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Wording of this category (an index into [`Rules::categories`]).
    Category(usize),
    /// A request to talk elsewhere ("text me on", "I am rarely here").
    Ask,
    /// Words that warn against scams ("red flags", "sign of a scam"): the
    /// wording around them is quoted, not used.
    Warning,
}

impl Role {
    /// A small number per role, for tables indexed by role.
    pub(crate) fn slot(self) -> usize {
        match self {
            Role::Ask => 0,
            Role::Warning => 1,
            Role::Category(c) => c + 2,
        }
    }
}

/// A phrase, ready to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Phrase {
    pub(crate) pieces: Vec<Piece>,
    pub(crate) role: Role,
    pub(crate) strong: bool,
    pub(crate) language: String,
}

/// One wording category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Category {
    pub(crate) name: String,
    pub(crate) detail: String,
    /// The category counts only when the profile also asks to talk elsewhere.
    pub(crate) needs_ask: bool,
}

/// Every rule file, read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Rules {
    pub(crate) categories: Vec<Category>,
    pub(crate) phrases: Vec<Phrase>,
    /// Words that, just before a phrase, mean the phrase is denied ("no
    /// guaranteed returns").
    pub(crate) negations: Vec<String>,
    pub(crate) languages: Vec<String>,
}

/// The shortest stem a `stem*` word may have, in characters.
const MIN_STEM: usize = 4;

impl Rules {
    /// Reads `files` (name and contents). `normalize` turns a word of a rule
    /// into the form the text is matched in: the run-time code unmasks it
    /// exactly as the text is unmasked; the build script lower-cases it.
    pub(crate) fn load(files: &[(&str, &str)], normalize: &dyn Fn(&str) -> String) -> Result<Rules, String> {
        let mut rules = Rules::default();
        let categories = files
            .iter()
            .find(|(name, _)| *name == "categories.json")
            .ok_or("categories.json is missing")?;
        let doc = json::parse(categories.1).map_err(|e| format!("categories.json: {e}"))?;
        check_version(&doc).map_err(|e| format!("categories.json: {e}"))?;
        for (name, value) in doc.get("categories").map(Json::members).unwrap_or(&[]) {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                return Err(format!(
                    "categories.json: \"{name}\" must be lower case with underscores"
                ));
            }
            let detail = value
                .get("detail")
                .and_then(Json::as_str)
                .ok_or_else(|| format!("categories.json: \"{name}\" needs a \"detail\" sentence"))?;
            let needs_ask = match value.get("needs_ask") {
                None | Some(Json::Bool(false)) => false,
                Some(Json::Bool(true)) => true,
                Some(_) => {
                    return Err(format!(
                        "categories.json: \"{name}\".\"needs_ask\" must be true or false"
                    ))
                }
            };
            rules.categories.push(Category {
                name: name.clone(),
                detail: detail.to_owned(),
                needs_ask,
            });
        }
        if rules.categories.is_empty() {
            return Err("categories.json: no categories".into());
        }

        for (file, text) in files {
            if *file == "categories.json" {
                continue;
            }
            rules
                .language(file, text, normalize)
                .map_err(|e| format!("{file}: {e}"))?;
        }
        rules.negations.sort();
        rules.negations.dedup();
        Ok(rules)
    }

    fn language(&mut self, file: &str, text: &str, normalize: &dyn Fn(&str) -> String) -> Result<(), String> {
        let doc = json::parse(text)?;
        check_version(&doc)?;
        let language = doc
            .get("language")
            .and_then(Json::as_str)
            .ok_or("\"language\" is missing")?;
        if format!("{language}.json") != file {
            return Err(format!("\"language\" is \"{language}\" but the file is {file}"));
        }
        self.languages.push(language.to_owned());
        for word in doc.strings("negations")? {
            let found = tokens(&normalize(word));
            if found.len() != 1 {
                return Err(format!("negation \"{word}\" must be one word"));
            }
            self.negations.push(found[0].text.clone());
        }
        for (key, role) in [("asks", Role::Ask), ("warnings", Role::Warning)] {
            for phrase in doc.strings(key)? {
                let pieces = pattern(phrase, normalize).map_err(|e| format!("\"{key}\" \"{phrase}\": {e}"))?;
                self.phrases.push(Phrase {
                    pieces,
                    role,
                    strong: false,
                    language: language.to_owned(),
                });
            }
        }
        for (key, strong) in [("phrases", false), ("strong", true)] {
            for (name, list) in doc.get(key).map(Json::members).unwrap_or(&[]) {
                let category = self
                    .categories
                    .iter()
                    .position(|c| c.name == *name)
                    .ok_or_else(|| format!("\"{key}\".\"{name}\" is not in categories.json"))?;
                let Json::Arr(items) = list else {
                    return Err(format!("\"{key}\".\"{name}\" must be a list of phrases"));
                };
                for item in items {
                    let phrase = item
                        .as_str()
                        .ok_or_else(|| format!("\"{key}\".\"{name}\" must hold only strings"))?;
                    let pieces = pattern(phrase, normalize).map_err(|e| format!("phrase \"{phrase}\": {e}"))?;
                    self.phrases.push(Phrase {
                        pieces,
                        role: Role::Category(category),
                        strong,
                        language: language.to_owned(),
                    });
                }
            }
        }
        Ok(())
    }
}

fn check_version(doc: &Json) -> Result<(), String> {
    match doc.get("version") {
        Some(Json::Num(n)) if *n == 1.0 => Ok(()),
        _ => Err("\"version\" must be 1".into()),
    }
}

/// Reads one phrase: words separated by spaces, `stem*`, `{n}` and `~`.
pub(crate) fn pattern(phrase: &str, normalize: &dyn Fn(&str) -> String) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    for word in phrase.split_whitespace() {
        if word == "~" {
            pieces.push(Piece::Gap);
            continue;
        }
        let (word, prefix) = match word.strip_suffix('*') {
            Some(stem) => (stem, true),
            None => (word, false),
        };
        let parts: Vec<&str> = word.split("{n}").collect();
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                pieces.push(Piece::Number);
            }
            if part.contains(['{', '}', '*', '~']) {
                return Err(format!("\"{part}\" holds a stray {{, }}, * or ~"));
            }
            let found = tokens(&normalize(part));
            let last = i + 1 == parts.len();
            for (j, token) in found.iter().enumerate() {
                if token.number {
                    return Err("write numbers as {n}".into());
                }
                if prefix && last && j + 1 == found.len() {
                    if token.text.chars().count() < MIN_STEM || token.text.chars().any(is_han) {
                        return Err(format!(
                            "the stem \"{}\" is shorter than {MIN_STEM} letters",
                            token.text
                        ));
                    }
                    pieces.push(Piece::Prefix(token.text.clone()));
                } else {
                    pieces.push(Piece::Word(token.text.clone()));
                }
            }
            if prefix && last && found.is_empty() {
                return Err("a * must follow a word".into());
            }
        }
    }
    match (pieces.first(), pieces.last()) {
        (Some(Piece::Gap), _) | (_, Some(Piece::Gap)) => return Err("a phrase cannot start or end with ~".into()),
        (None, _) => return Err("the phrase is empty".into()),
        _ => {}
    }
    if pieces.windows(2).any(|w| w[0] == Piece::Gap && w[1] == Piece::Gap) {
        return Err("two ~ in a row".into());
    }
    let solid = pieces.iter().filter(|p| **p != Piece::Gap).count();
    let words = pieces
        .iter()
        .filter(|p| matches!(p, Piece::Word(_) | Piece::Prefix(_)))
        .count();
    if solid < 2 || words == 0 {
        return Err("a phrase needs at least two words (or two Chinese characters), one of them a word".into());
    }
    Ok(pieces)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lower(s: &str) -> String {
        s.to_lowercase()
    }

    #[test]
    fn patterns() {
        assert_eq!(
            pattern("Earn {n} ~ from home*", &lower).unwrap(),
            [
                Piece::Word("earn".into()),
                Piece::Number,
                Piece::Gap,
                Piece::Word("from".into()),
                Piece::Prefix("home".into()),
            ]
        );
        assert_eq!(
            pattern("日赚{n}", &lower).unwrap(),
            [Piece::Word("日".into()), Piece::Word("赚".into()), Piece::Number]
        );
        assert!(pattern("day*", &lower).is_err()); // one word
        assert!(pattern("free", &lower).is_err());
        assert!(pattern("ab* cd", &lower).is_err()); // short stem
        assert!(pattern("~ free money", &lower).is_err());
        assert!(pattern("free ~ ~ money", &lower).is_err());
        assert!(pattern("{n} {n}", &lower).is_err());
        assert!(pattern("free 100", &lower).is_err());
        assert!(pattern("money*  makers*", &lower).is_ok());
    }

    #[test]
    fn bundled_files_load() {
        let files: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/wording_files.rs"));
        let rules = Rules::load(files, &lower).unwrap();
        assert_eq!(rules.categories.len(), 6);
        assert_eq!(rules.languages, ["en", "es", "pt", "ru", "zh"]);
    }
}
