//! Inputs built to make a careless scanner slow or make it panic. Every
//! field is cut to its limit before it is read and every check is linear in
//! what it reads, so each profile here takes milliseconds; the limit leaves
//! room for a slow machine.

use std::time::{Duration, Instant};

use targa_profile::{scan_profile, Profile, ProfileOptions, Protected, MAX_BIO};

const LIMIT: Duration = Duration::from_secs(3);

const PIECES: &[&str] = &[
    "a",
    "a ",
    "1",
    "1 ",
    "50 000 ",
    "guaranteed ",
    "guaranteed profit ",
    "guaranteed ~ ",
    "earn 1 ",
    "earn 1 per ",
    "invest 1 get ",
    "no ",
    "\"",
    "'",
    "«",
    "“",
    "'a",
    "@",
    "@a ",
    "t.me/a ",
    "wa.me/1",
    "https://",
    "a.co ",
    "a@example.com ",
    "+1 ",
    "f r e e ",
    "fr\u{200b}ee ",
    "ｆｒｅｅ ",
    "𝐟𝐫𝐞𝐞 ",
    "р",
    "\u{301}",
    "\u{e0066}",
    "😀",
    "日赚",
    "日赚1",
    "转1返",
    "稳赚不赔",
    "гарантированный доход ",
    "R$",
    ".",
    "\n",
];

fn fill(piece: &str, size: usize) -> String {
    piece.repeat(size / piece.len() + 1)
}

#[test]
fn pathological_profiles_are_fast() {
    let options = ProfileOptions::new().protected(Protected::new(["binance", "binance.com", "Example Support"]));
    for piece in PIECES {
        let big = fill(piece, MAX_BIO * 2);
        let mut profile = Profile::new()
            .display_name(big.as_str())
            .username(big.as_str())
            .headline(big.as_str())
            .bio(big.as_str());
        profile.links = vec![big.clone(); 64];
        let start = Instant::now();
        let report = scan_profile(&profile, &options);
        let took = start.elapsed();
        assert!(took < LIMIT, "{piece:?} took {took:?}");
        for finding in &report.findings {
            let field = finding.field.as_deref().unwrap();
            if let (Some(span), Some(text)) = (finding.span, profile.field_text(field)) {
                assert!(span.slice(&text).is_some(), "{piece:?}: {finding:?}");
            }
        }
    }
}

#[test]
fn mixed_garbage_never_panics() {
    let mut text = String::new();
    for (i, piece) in PIECES.iter().cycle().take(5_000).enumerate() {
        text.push_str(piece);
        if i % 7 == 0 {
            text.push(' ');
        }
    }
    let mut cut = 0;
    while cut < text.len() {
        let part = &text[cut..];
        let profile = Profile::new().display_name(part).bio(part).link(part);
        let _ = scan_profile(&profile, &ProfileOptions::default());
        cut += 997;
        while !text.is_char_boundary(cut) && cut < text.len() {
            cut += 1;
        }
    }
}
