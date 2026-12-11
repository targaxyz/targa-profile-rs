//! Any profile, any options: nothing may panic, and the findings must keep
//! their shape.
//!
//!     cargo +nightly fuzz run scan_profile

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use targa_profile::{
    scan_profile, AllowList, Confidence, Kind, Profile, ProfileOptions, Protected, Risk, CATEGORIES, FIELDS,
};

#[derive(Arbitrary, Debug)]
struct Input {
    display_name: Option<Text>,
    username: Option<Text>,
    headline: Option<Text>,
    bio: Option<Text>,
    links: Vec<Text>,
    protected: Vec<String>,
    allow: Vec<String>,
    switches: u8,
    floor: u8,
}

/// Free text mixed with fragments the checks care about, so the fuzzer
/// reaches deep paths quickly.
#[derive(Arbitrary, Debug)]
struct Text(Vec<Piece>);

#[derive(Arbitrary, Debug)]
enum Piece {
    Free(String),
    Known(u8),
    Number(u32),
}

const KNOWN: &[&str] = &[
    " ", "\n", ".", ",", "'", "\"", "«", "»", "“", "”", "「", "」", "~", "*", "{n}", "$", "R$", "%", "@", "/", "guaranteed",
    "profit", "returns", "earn", "per day", "from home", "invest", "get", "free usdt", "no", "never", "red flags",
    "widower", "text me on", "whatsapp", "telegram", "t.me/", "wa.me/", "https://", "example.com", "binance", "b1nance",
    "гарантированный", "доход", "от", "в день", "не", "日赚", "稳赚不赔", "不", "免费领", "转", "返", "lucro garantido",
    "ganancias garantizadas", "incall", "outcall", "buy followers", "\u{200b}", "ｆｒｅｅ", "𝐟𝐫𝐞𝐞", "р", "\u{301}", "😀",
];

impl Text {
    fn render(&self) -> String {
        let mut out = String::new();
        for piece in &self.0 {
            match piece {
                Piece::Free(s) => out.push_str(s),
                Piece::Known(i) => out.push_str(KNOWN[*i as usize % KNOWN.len()]),
                Piece::Number(n) => out.push_str(&n.to_string()),
            }
        }
        out
    }
}

fuzz_target!(|input: Input| {
    let mut profile = Profile::new();
    profile.display_name = input.display_name.as_ref().map(Text::render);
    profile.username = input.username.as_ref().map(Text::render);
    profile.headline = input.headline.as_ref().map(Text::render);
    profile.bio = input.bio.as_ref().map(Text::render);
    profile.links = input.links.iter().map(Text::render).collect();

    let s = input.switches;
    let mut options = ProfileOptions::new()
        .disguise(s & 1 != 0)
        .contacts(s & 2 != 0)
        .links(s & 4 != 0)
        .wording(s & 8 != 0)
        .min_confidence([Confidence::Low, Confidence::Medium, Confidence::High][input.floor as usize % 3])
        .allow(AllowList {
            phones: input.allow.clone(),
            emails: input.allow.clone(),
            handles: input.allow.clone(),
            domains: input.allow.clone(),
        });
    if s & 16 != 0 {
        options = options.protected(Protected::new(&input.protected));
    }

    let report = scan_profile(&profile, &options);
    let mut last = 0;
    for finding in &report.findings {
        assert!(finding.confidence >= options.min_confidence);
        assert!(!finding.reasons.is_empty());
        let field = finding.field.as_deref().expect("every finding has a field");
        let order = FIELDS.iter().position(|f| *f == field).expect("a known field");
        assert!(order >= last, "findings come in field order");
        last = order;
        let text = profile.field_text(field).expect("the field has text");
        let span = finding.span.expect("text findings have a span");
        assert!(span.slice(&text).is_some(), "{finding:?}");
        if finding.kind == Kind::Wording {
            assert!(CATEGORIES.contains(&finding.label.as_str()));
        }
    }
    assert_eq!(report.risk == Risk::None, report.findings.is_empty());
});
