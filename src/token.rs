//! Splits text into the words that wording rules are matched on.
//!
//! A word is a run of letters, a number is a run of digits (with a dot or
//! comma between two digits kept inside it), and every Chinese or Japanese
//! character is a word of its own. Everything else separates words. Used by
//! the build script on the rule files and at run time on unmasked text, so
//! both are split the same way.

/// One word or number, as a byte range of the text it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    /// The word, with "ё" read as "е" so that both spellings match.
    pub(crate) text: String,
    /// First byte in the text.
    pub(crate) start: usize,
    /// One past the last byte in the text.
    pub(crate) end: usize,
    /// True for a run of digits.
    pub(crate) number: bool,
    /// True when a sentence break (a full stop, a question or exclamation
    /// mark, a semicolon, a line break) stands between this token and the one
    /// before it.
    pub(crate) after_break: bool,
}

/// Chinese characters, kana and the CJK compatibility block: one word each.
pub(crate) fn is_han(c: char) -> bool {
    matches!(c as u32,
        0x3040..=0x30FF // Hiragana, Katakana
        | 0x3400..=0x4DBF // CJK Extension A
        | 0x4E00..=0x9FFF // CJK Unified Ideographs
        | 0xF900..=0xFAFF // CJK Compatibility Ideographs
        | 0x20000..=0x3134F) // CJK Extensions B to G
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

fn is_letter(c: char) -> bool {
    !is_digit(c) && !is_han(c) && c.is_alphanumeric()
}

/// A combining mark that belongs to the letter before it (Devanagari vowel
/// signs and the like). Without this, a word in such a script would be cut
/// at every mark.
fn is_mark(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0x0483..=0x0489 | 0x0591..=0x05C7 | 0x0610..=0x061A | 0x064B..=0x065F | 0x0900..=0x0DFF | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
        && !c.is_alphanumeric()
}

fn is_break(c: char) -> bool {
    matches!(
        c,
        '.' | '!' | '?' | ';' | '\n' | '\r' | '\u{2026}' | '\u{3002}' | '\u{FF01}' | '\u{FF1F}' | '\u{FF1B}' | '|'
    )
}

/// Does `rest` start with exactly three digits?
fn thousands(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    bytes.len() >= 3 && bytes[..3].iter().all(u8::is_ascii_digit) && !bytes.get(3).is_some_and(u8::is_ascii_digit)
}

/// Folds the letters that two spellings of a word differ by.
fn fold(word: &str) -> String {
    if word.contains('ё') {
        word.replace('ё', "е")
    } else {
        word.to_owned()
    }
}

/// The words and numbers of `text`, in order. Linear in the length of the
/// text.
pub(crate) fn tokens(text: &str) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let mut chars = text.char_indices().peekable();
    let mut broken = false;
    while let Some((at, c)) = chars.next() {
        if is_han(c) {
            let end = at + c.len_utf8();
            out.push(Token {
                text: text[at..end].to_owned(),
                start: at,
                end,
                number: false,
                after_break: broken,
            });
            broken = false;
        } else if is_digit(c) {
            let mut end = at + c.len_utf8();
            while let Some(&(next_at, next)) = chars.peek() {
                if is_digit(next) {
                    chars.next();
                    end = next_at + next.len_utf8();
                } else if matches!(next, '.' | ',') && text[next_at + 1..].starts_with(|d: char| d.is_ascii_digit()) {
                    chars.next();
                    end = next_at + 1;
                } else if matches!(next, ' ' | '\u{a0}' | '\u{202f}') && thousands(&text[next_at + next.len_utf8()..]) {
                    // "50 000": a group of three digits after a space.
                    chars.next();
                    end = next_at + next.len_utf8();
                } else {
                    break;
                }
            }
            out.push(Token {
                text: text[at..end].to_owned(),
                start: at,
                end,
                number: true,
                after_break: broken,
            });
            broken = false;
        } else if is_letter(c) {
            let mut end = at + c.len_utf8();
            while let Some(&(next_at, next)) = chars.peek() {
                if is_letter(next) || is_mark(next) {
                    chars.next();
                    end = next_at + next.len_utf8();
                } else {
                    break;
                }
            }
            // "R$", "US$", "C$": a currency sign, not a word.
            if end - at <= 3 && text[end..].starts_with('$') {
                continue;
            }
            out.push(Token {
                text: fold(&text[at..end]),
                start: at,
                end,
                number: false,
                after_break: broken,
            });
            broken = false;
        } else if is_break(c) {
            broken = true;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        tokens(text).into_iter().map(|t| t.text).collect()
    }

    #[test]
    fn splits() {
        assert_eq!(
            words("earn $1,500/day — from home!"),
            ["earn", "1,500", "day", "from", "home"]
        );
        assert_eq!(words("日赚500元"), ["日", "赚", "500", "元"]);
        assert_eq!(words("500k 3.5%"), ["500", "k", "3.5"]);
        assert_eq!(words("от 50 000 ₽, 1 2"), ["от", "50 000", "1", "2"]);
        assert_eq!(words("ganhe R$300, US$ 5"), ["ganhe", "300", "5"]);
        assert_eq!(words("ещё"), ["еще"]);
        assert_eq!(words("नमस्ते दुनिया"), ["नमस्ते", "दुनिया"]);
        assert!(words("").is_empty());
        let t = tokens("no. guaranteed");
        assert!(t[1].after_break && !t[0].after_break);
        let t = tokens("1. 2");
        assert_eq!(t.len(), 2);
    }
}
