# targa-profile

[![CI](https://github.com/targaxyz/targa-profile-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/targaxyz/targa-profile-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/targa-profile.svg)](https://crates.io/crates/targa-profile)
[![docs.rs](https://docs.rs/targa-profile/badge.svg)](https://docs.rs/targa-profile)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Check a user profile for the marks of spam, scams and abuse: contacts parked in the name, disguised text, look-alikes of names you protect, scam wording in five languages and QR codes in the avatar, in Rust.

A scam account often says what it is before it sends a single message. The
display name carries a WhatsApp number, the bio promises "guaranteed 30%
weekly profit", the username copies your support team, the avatar is a QR
code that leads to a Telegram group. This crate reads a profile from any
platform (chat app, dating app, job board, marketplace) and returns every
finding with the field it is in, where it sits in that field, how sure it
is and why, plus an overall risk level to sort a review queue by.

It assumes no platform: you map your profile fields to six optional ones.

## Install

```sh
cargo add targa-profile
```

Rust 1.71 or later with the default features; the `qr` feature needs Rust
1.85.1. No `unsafe`. To read profiles from JSON, turn on the `serde` feature.

## Example

```rust
use targa_profile::{scan_profile, Profile, ProfileOptions, Risk};

// Any app's JSON: keys such as "name", "screen_name", "about" and "urls" are understood.
let json = r#"{
    "name": "Mike | WhatsApp +1 912 555 0187",
    "screen_name": "mike_fx_demo",
    "title": "Forex account manager",
    "about": "GUARANTEED 30% weekly profit 💰 DM me to earn",
    "urls": ["https://t.me/mike_fx_demo"]
}"#;
let profile: Profile = serde_json::from_str(json).unwrap();
let report = scan_profile(&profile, &ProfileOptions::default());

assert_eq!(report.risk, Risk::High);
assert_eq!(report.categories(), ["investment"]);

let first = &report.findings[0];
assert_eq!(first.field.as_deref(), Some("display_name"));
assert_eq!(first.label, "whatsapp");
assert!(first.has_reason("contact_in_name"));
assert_eq!(first.span.unwrap().slice(profile.display_name.as_deref().unwrap()), Some("WhatsApp +1 912 555 0187"));
```

Without `serde`, build the profile in code:
`Profile::new().display_name("…").bio("…").link("…")`.

`cargo run --example show --features serde -- '{"name": "…", "bio": "…"}'`
prints what is found in a profile.

## What it checks

`scan_profile(&profile, &options)` returns a `ProfileReport`: `findings`
(each a `Finding`, the result type shared by the Targa tools, re-exported
here with `Kind`, `Confidence`, `Span` and `Reason`), `risk`, and
`avatar_error` when the avatar could not be read. Every finding has `field`
set, and its `span` counts bytes in that field's text:
`profile.field_text(field)`, which for `links` is the links joined by line
breaks. Findings come by field, in the order of the table, then by place.

| Field | Checked for |
|---|---|
| `display_name` | Contacts and links (reason `contact_in_name`, raised confidence), disguised text, look-alike of a protected name, scam wording. |
| `username` | Phone numbers and messenger links in it (`contact_in_name`), disguised text, look-alike of a protected username. A plain @handle is not reported: a username is one. |
| `headline` | Contacts, links, disguised text, scam wording. |
| `bio` | Contacts, links, disguised text, scam wording. |
| `links` | Links (with the app they lead to), look-alike domains. |
| `avatar` | With the `qr` feature: QR codes, and the contacts and links in them (reason `in_qr_code`, no span). |

Handles, emails and link hosts found anywhere are also checked against the
protected list.

Each check comes from a Targa tool:
[targa-contacts](https://github.com/targaxyz/targa-contacts-rs) (`Kind::Contact`),
[targa-links](https://github.com/targaxyz/targa-links-rs) (`Kind::Link`),
[targa-unmask](https://github.com/targaxyz/targa-unmask-rs) (`Kind::Disguise`),
[targa-lookalike](https://github.com/targaxyz/targa-lookalike-rs) (`Kind::Lookalike`),
[targa-qr](https://github.com/targaxyz/targa-qr-rs) (`Kind::QrCode`), and
this crate's own wording rules (`Kind::Wording`). Their labels and reason
codes are documented there. Contacts and links are looked for in the text as
written and again once disguises are undone ("ｗｈａｔｓａｐｐ", "t . me");
one found only the second way gets the reason `found_after_unmasking` and a
span in the original text.

## Scam wording

A wording finding has `kind: Kind::Wording`, `label` set to the category,
`value` set to the phrase as matched (in plain, unmasked form), a span in the
field, and the reason `wording_<category>` with a plain sentence.

| Category | What it covers | en | es | pt | ru | zh |
|---|---|---|---|---|---|---|
| `investment` | Guaranteed returns, crypto and forex signals, "account managers", "DM me to earn", invest X get Y, copy trading, cloud mining, fund recovery | 103 | 59 | 63 | 56 | 39 |
| `romance` | The stock personas (widower, officer or doctor abroad, oil rig, ship) — counted only with a request to talk elsewhere | 60 | 35 | 30 | 36 | 24 |
| `job` | Pay for likes or simple tasks, "earn $X/day from home", recruiters who move you to WhatsApp or Telegram, reshipping, upfront fees | 97 | 46 | 46 | 48 | 35 |
| `giveaway` | Free money or crypto, airdrops, prizes won, send X get 2X | 60 | 32 | 34 | 33 | 25 |
| `adult` | Escort and explicit-service adverts, in plain words | 47 | 29 | 32 | 26 | 21 |
| `account_sale` | Selling or buying accounts, followers, likes, logins | 49 | 22 | 25 | 25 | 22 |

The numbers are phrases per language (1,259 in all). Phrases are matched on
the unmasked text, so fancy letters, spaced letters, leetspeak, look-alike
letters and invisible characters do not hide them. They are matched as
whole words and never as a single common word: every phrase has at least
two words (or two Chinese characters, used only for terms with no honest
use). A phrase does not cross a sentence break. Each language file also
holds:

- **negations**: a phrase right after "no", "not", "never", "sin", "não",
  "не", "不" and the like is skipped ("no guaranteed returns");
- **asks**: requests to talk elsewhere ("I rarely come here", "text me on",
  "пиши в телеграм", "加我微信"), which `romance` needs;
- **warnings**: words that warn against scams ("red flags", "sinal de golpe",
  "请远离"). In a field with a warning, phrases are reported with the reason
  `warning_context`; a phrase between quotation marks gets the reason
  `quoted`. Both stay at `Low` and do not count for the risk or for
  `categories()`.

## Confidence and risk

A wording phrase starts at `Low`. Then, across the whole profile:

| Rule | Confidence | Reason |
|---|---|---|
| The phrase is marked strong in the data ("guaranteed profit", "incall outcall", "稳赚不赔") | `High` | `strong_phrase` |
| Phrases of two or more categories | `High` | `several_categories` |
| A way to reach the person elsewhere: any contact other than a bare @handle, any link, a QR code | at least `Medium` | `off_platform_contact` |
| Two phrases of the same category | at least `Medium` | `repeated_wording` |

A contact in the display name is `High` (a bare @handle `Medium`); in the
username a phone number is raised one level and a messenger `High`. A link
in the display name is raised one level. All carry `contact_in_name`.

`report.risk` is worked out from the findings kept after `min_confidence`,
by this rule, first match wins:

| Risk | When |
|---|---|
| `high` | A wording finding at `High`; a look-alike at `High`; wording together with a `High` contact in the name; wording together with a contact or link from a QR code. |
| `medium` | A wording finding at `Medium`; a look-alike at `Medium`; a `High` contact in the name; a contact or link from a QR code. |
| `low` | Any other finding: a link, a phone number in the bio, fancy letters, one phrase on its own. |
| `none` | No findings. |

The risk is a ranking aid for a review queue, not a verdict: `high` is where
a person should look first. `ProfileReport` also has `max_confidence()`,
`by_field()` and `categories()`.

Measured on the corpora under `tests/` (see [Limits](#limits)):

| Corpus | Profiles | Result |
|---|---|---|
| `innocent_profiles.json` | 287 honest (en, es, pt, ru, zh) | risk `medium` or `high`: 0 |
| `scam_profiles.json` | 280 scams, 34% disguised | expected category found: 95.1%; risk `medium` or `high`: 93.6% |
| `innocent_profiles_2.json` (used once for tuning) | 120 honest, built to be hard | risk `medium` or `high`: 1 (0.8%) |
| `scam_profiles_2.json` (held out) | 120 scams, 44% disguised | expected category found: 51.7%; risk `medium` or `high`: 37.5% |

The first pair was written by people who had not seen the rules; the first
run on it found 65.2% with no false alarm, and the misses then led to more
phrases. The second pair was written later, again without the rules, and
its scam profiles were never used to tune them: about half is what to expect on
scam text the rules were not built around. Its honest profiles were used
once (10 of 120 were raised by people quoting scam phrases to warn against
them, which led to the `quoted` and `warning_context` rules), so they are
not held out any more: only `scam_profiles_2.json` is.

The corpora are kept in [targa-testdata](https://github.com/targaxyz/targa-testdata), which holds the same files for every port of the tools; `tests/` carries a byte-for-byte copy.

## Options

```rust
use targa_profile::{scan_profile, AllowList, Confidence, Profile, ProfileOptions, Protected};

let options = ProfileOptions::new()
    // Your own contacts and domains: never reported, never look-alikes.
    .allow(AllowList {
        phones: vec!["+1 800 555 0199".into()],
        emails: vec!["help@example.com".into()],
        handles: vec!["@example_support".into()],
        domains: vec!["example.com".into()],
    })
    // Names, usernames and domains that scammers copy.
    .protected(Protected::new(["Example Support", "example_support", "example.com"]))
    .min_confidence(Confidence::Low);

let report = scan_profile(&Profile::new().username("examp1e_support"), &options);
assert!(report.findings.iter().any(|f| f.kind == targa_profile::Kind::Lookalike));
```

| Option | Default | Meaning |
|---|---|---|
| `allow` | empty | `AllowList` from targa-contacts: phones, emails, handles (also for messenger links and look-alikes), domains (also for links). |
| `protected` | `None` | A `targa_lookalike::Protected` list; `None` turns the look-alike check off. Its own `allow` and typo settings apply. |
| `disguise` | `true` | Report disguised text. |
| `contacts` | `true` | Report contacts. Contacts still count for wording confidence when off. |
| `links` | `true` | Report links; still counted when off. |
| `wording` | `true` | Report scam wording. |
| `qr`, `qr_options` | `true`, defaults | With the `qr` feature: scan the avatar, with targa-qr's limits and time budget (250 ms by default). |
| `min_confidence` | `Low` | Leave out findings below this. |

`ProfileOptions` and `Profile` have builder methods; both are
`#[non_exhaustive]` so fields can be added without breaking you.

## Limits

Said plainly:

- **Wording is phrase lists.** A scam written in words not on the list is
  not found: on the held-out corpus about half the scam profiles had no
  phrase the rules know. Emoji between letters ("pr💋vate"), slang that
  changes monthly and text in images are not read.
- **Honest profiles can match.** A financial adviser writing "guaranteed
  returns" without a negation, a dating profile of a widower who works on a
  ship and gives a WhatsApp number. Quotation marks and warning words cover
  people who quote scam phrases; a scammer can add a warning word to hold
  their own phrases at `Low` (the contacts and links still count).
- **Negations are near words only.** "no", "never" and the like up to four
  words before (two Chinese characters); "I'd never say guaranteed
  returns" is caught, longer sentences are not.
- **Five languages for wording.** English, Spanish, Portuguese, Russian,
  Chinese. Contacts, links, disguises and look-alikes work in any language.
- **No language detection.** Every language's phrases are tried on every
  field.
- **Fields are cut.** Display name 512 bytes, username 256, headline 1,024,
  bio 8,192, the links 8,192 (joined by line breaks); the rest is not read
  (`MAX_DISPLAY_NAME` and the other constants). Spans stay valid on the full
  field text.
- **The avatar** is read only for QR codes, only with the `qr` feature, and
  within targa-qr's limits; a file it cannot read gives `avatar_error` and
  no findings.
- **A finding is not a verdict.** Use the risk to order a queue; act
  automatically only on what your platform has measured.

No function panics and there is no `unsafe` code. Every check is linear in
the text it reads and the fields are cut, so a profile takes a bounded
time: `tests/pathological.rs` runs every field at twice its limit with
inputs chosen to be slow, and `fuzz/` holds a fuzz target (`cargo +nightly
fuzz run scan_profile`; 400,000 runs in 60 s found nothing). Wording rules
are matched without regular expressions: each word of the text is compared
with the few phrases that can start there, and a gap skips at most two
words.

## Dependencies

- [`targa-finding`](https://github.com/targaxyz/targa-rs): the shared result type.
- [`targa-unmask`](https://github.com/targaxyz/targa-unmask-rs),
  [`targa-contacts`](https://github.com/targaxyz/targa-contacts-rs),
  [`targa-links`](https://github.com/targaxyz/targa-links-rs),
  [`targa-lookalike`](https://github.com/targaxyz/targa-lookalike-rs): the
  checks this crate combines.
- [`targa-qr`](https://github.com/targaxyz/targa-qr-rs), optional (`qr`):
  QR codes in the avatar; it brings image decoding and needs Rust 1.85.1.
- [`serde`](https://crates.io/crates/serde), optional (`serde`): read
  profiles from JSON, write reports.

No regular expression engine and no JSON crate: the reader for the rule
files (`src/json.rs`) is part of the crate. `serde_json` and `qrcode` are
used by the tests only.

## Data files

The wording rules are data. They live under `data/wording/`, are embedded
when the crate is built, and are checked by the build script: a mistake
fails the build with the file and the phrase. **Adding a language or a
phrase needs no Rust**: edit or add a file, add profiles to the corpora,
run `cargo test`.

**`data/wording/categories.json`** lists the categories: for each, a
`detail` sentence (the reason's text) and `needs_ask` (true when the
category counts only with a request to talk elsewhere). A new category is a
new entry here; add it to `CATEGORIES` in `src/lib.rs` too.

**`data/wording/<language>.json`**, one per language, file named after its
`language` code:

| Key | Holds |
|---|---|
| `version` | Always 1. |
| `language` | The code, the same as the file name. |
| `negations` | Single words that deny a phrase right after them. |
| `asks` | Phrases that ask to talk elsewhere. |
| `warnings` | Phrases that warn against scams. |
| `phrases` | For each category, its phrases. |
| `strong` | For each category, phrases that alone give `High`. |

A phrase is words separated by spaces, compared after unmasking (lower
case, accents dropped, "ё" read as "е"), so write it plainly. Three marks:

- `word*`: any word that starts with the stem (at least four letters):
  `гарантированн* доход*`, `ganancia* garantizada*`;
- `{n}`: any number, digits only, "1,500" and "50 000" included; a
  currency sign before or after is skipped: `earn {n} per day`, `日赚{n}`;
- `~`: up to two words of any kind, never across a negation:
  `guaranteed ~ profit*`.

Chinese is written without spaces and matched character by character.

**The corpora** under `tests/` are JSON arrays of
`{"id", "lang", "profile": {"display_name", "username", "headline", "bio", "links"}}`,
plus `"role"` and `"why"` for honest profiles and `"expect"` (the
categories) and `"disguise"` for scams. They are plain JSON so that the
Python and JavaScript packages can replay them. When you add phrases, add
profiles of both kinds.

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo +1.71 test --locked                             # default features, oldest supported Rust
cargo +1.85.1 test --locked --all-features            # with qr
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo +nightly fuzz run scan_profile -- -max_total_time=60   # needs cargo-fuzz
cargo test --test corpus -- --nocapture               # the rates and every miss
```

## Licence

MIT, see [LICENSE](LICENSE).

Built and used by [Targa](https://targa.dev)
