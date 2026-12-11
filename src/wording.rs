//! Matches the wording rules on unmasked text.
//!
//! Each phrase is a short list of pieces (words, word stems, numbers and
//! small gaps). Phrases are indexed by the first three letters of their first
//! word, so each word of the text is compared with the few phrases that can
//! start there, and each comparison reads at most a fixed number of words: the
//! time taken grows in step with the length of the text. Nothing backtracks
//! beyond the two words a gap may skip.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use targa_unmask::{unmask, Options};

use crate::rules::{Category, Piece, Role, Rules};
use crate::token::{is_han, Token};

/// The rule files under `data/wording/`, listed by the build script.
static FILES: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/wording_files.rs"));

/// How many words before a phrase are searched for a negation (two for
/// Chinese, where each character is a word).
const NEGATION_REACH: usize = 4;

/// The rules, indexed.
pub(crate) struct Matcher {
    pub(crate) rules: Rules,
    index: HashMap<String, Vec<usize>>,
    negations: HashSet<String>,
}

/// One phrase found in a text, as a range of its tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hit {
    pub(crate) role: Role,
    /// First token.
    pub(crate) first: usize,
    /// One past the last token.
    pub(crate) end: usize,
    pub(crate) strong: bool,
}

/// The form rule words and text are compared in.
pub(crate) fn unmask_options() -> Options {
    Options::thorough()
}

fn key_of(piece: &Piece) -> String {
    match piece {
        Piece::Word(w) | Piece::Prefix(w) => w.chars().take(3).collect(),
        Piece::Number | Piece::Gap => "#".into(),
    }
}

fn key_of_token(token: &Token) -> String {
    if token.number {
        "#".into()
    } else {
        token.text.chars().take(3).collect()
    }
}

fn fits(piece: &Piece, token: &Token) -> bool {
    match piece {
        Piece::Word(w) => !token.number && token.text == *w,
        Piece::Prefix(stem) => !token.number && token.text.starts_with(stem.as_str()),
        Piece::Number => token.number,
        Piece::Gap => true,
    }
}

/// Where the phrase ends if it matches at `at`: the shortest match. A
/// phrase stays inside one sentence, and a gap never skips a negation.
fn match_at(pieces: &[Piece], tokens: &[Token], at: usize, start: usize, negations: &HashSet<String>) -> Option<usize> {
    let Some((piece, rest)) = pieces.split_first() else {
        return Some(at);
    };
    if *piece == Piece::Gap {
        // A phrase never ends with a gap, so `rest` is not empty.
        return (0..=2)
            .take_while(|&skip| {
                at + skip <= tokens.len()
                    && tokens[at..at + skip]
                        .iter()
                        .all(|t| !t.after_break && !negations.contains(&t.text))
            })
            .find_map(|skip| match_at(rest, tokens, at + skip, start, negations));
    }
    let token = tokens.get(at)?;
    if (at > start && token.after_break) || !fits(piece, token) {
        return None;
    }
    match_at(rest, tokens, at + 1, start, negations)
}

impl Matcher {
    /// The bundled rules, read once.
    pub(crate) fn get() -> &'static Matcher {
        static MATCHER: OnceLock<Matcher> = OnceLock::new();
        MATCHER.get_or_init(|| {
            let options = unmask_options();
            // The build script loads the same files with the same code and
            // fails the build on any error; unmasking a rule word only
            // lower-cases and folds it, so this does not fail either.
            let rules = Rules::load(FILES, &|word: &str| unmask(word, &options)).unwrap_or_default();
            Matcher::new(rules)
        })
    }

    pub(crate) fn new(rules: Rules) -> Matcher {
        let mut index: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, phrase) in rules.phrases.iter().enumerate() {
            if let Some(first) = phrase.pieces.first() {
                index.entry(key_of(first)).or_default().push(i);
            }
        }
        let negations = rules.negations.iter().cloned().collect();
        Matcher {
            rules,
            index,
            negations,
        }
    }

    pub(crate) fn category(&self, index: usize) -> &Category {
        &self.rules.categories[index]
    }

    /// Is the word at `at` denied by a negation just before it, in the same
    /// sentence?
    fn negated(&self, tokens: &[Token], at: usize) -> bool {
        let mut i = at;
        // A Chinese character is a word on its own: look less far back.
        let reach = if tokens[at].text.chars().any(is_han) {
            2
        } else {
            NEGATION_REACH
        };
        for _ in 0..reach {
            if i == 0 || tokens[i].after_break {
                return false;
            }
            i -= 1;
            if self.negations.contains(&tokens[i].text) {
                return true;
            }
        }
        false
    }

    /// Every phrase in `tokens`. Hits of one category that overlap are
    /// merged into one; a merged hit is strong when any part is.
    pub(crate) fn hits(&self, tokens: &[Token]) -> Vec<Hit> {
        let mut hits: Vec<Hit> = Vec::new();
        // For each role: its latest hit.
        let mut last: Vec<Option<usize>> = vec![None; self.rules.categories.len() + 2];
        for at in 0..tokens.len() {
            let Some(candidates) = self.index.get(&key_of_token(&tokens[at])) else {
                continue;
            };
            let mut negated = None;
            for &i in candidates {
                let phrase = &self.rules.phrases[i];
                let Some(end) = match_at(&phrase.pieces, tokens, at, at, &self.negations) else {
                    continue;
                };
                // Asks and warnings hold whatever stands before them.
                if matches!(phrase.role, Role::Category(_)) && *negated.get_or_insert_with(|| self.negated(tokens, at))
                {
                    continue;
                }
                let hit = Hit {
                    role: phrase.role,
                    first: at,
                    end,
                    strong: phrase.strong,
                };
                // Hits come by first token; merge with the last one of the
                // same role when they overlap.
                let slot = phrase.role.slot();
                match last[slot].map(|j| &mut hits[j]) {
                    Some(previous) if previous.end > hit.first => {
                        previous.end = previous.end.max(hit.end);
                        previous.strong |= hit.strong;
                    }
                    _ => {
                        last[slot] = Some(hits.len());
                        hits.push(hit);
                    }
                }
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::tokens;

    fn found(text: &str) -> Vec<(String, String, bool)> {
        let matcher = Matcher::get();
        let plain = unmask(text, &unmask_options());
        let toks = tokens(&plain);
        matcher
            .hits(&toks)
            .into_iter()
            .map(|h| {
                let name = match h.role {
                    Role::Category(c) => matcher.category(c).name.clone(),
                    Role::Ask => "ask".to_owned(),
                    Role::Warning => "warning".to_owned(),
                };
                (
                    name,
                    plain[toks[h.first].start..toks[h.end - 1].end].to_owned(),
                    h.strong,
                )
            })
            .collect()
    }

    #[test]
    fn matches_phrases() {
        assert_eq!(
            found("GUARANTEED 30% weekly profit"),
            [("investment".to_owned(), "guaranteed 30% weekly profit".to_owned(), true)]
        );
        assert_eq!(found("earn $300/day from home")[0].0, "job");
        assert_eq!(found("日赚500元")[0].0, "job");
        assert_eq!(found("Гарантированный доход")[0].0, "investment");
        // Whole words only, and negations hold.
        assert!(found("unguaranteed profitability").is_empty());
        assert!(found("there are no guaranteed returns").is_empty());
        assert_eq!(found("No fees. Guaranteed returns").len(), 1);
        assert!(found("free").is_empty());
        assert!(found("satisfaction guaranteed, no profit motive").is_empty());
        assert!(found("it is guaranteed. Profit").is_empty());
    }
}
