# targa-profile

[![CI](https://github.com/targaxyz/targa-profile-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/targaxyz/targa-profile-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/targa-profile.svg)](https://crates.io/crates/targa-profile)
[![docs.rs](https://docs.rs/targa-profile/badge.svg)](https://docs.rs/targa-profile)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Check a user profile for the marks of spam, scams and abuse: contacts parked in the name, disguised text, look-alikes of names you protect, scam wording in five languages, payment details and QR codes in the avatar, in Rust.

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
| `display_name` | Contacts, payment details and links (reason `contact_in_name`, raised confidence), disguised text, look-alike of a protected name, scam wording. |
| `username` | Phone numbers, payment details and messenger links in it (`contact_in_name`), disguised text, look-alike of a protected username. A plain @handle is not reported: a username is one. |
| `headline` | Contacts, payment details, links, disguised text, scam wording. |
| `bio` | Contacts, payment details, links, disguised text, scam wording. |
| `links` | Links (with the app they lead to), payment links, look-alike domains. |
| `avatar` | With the `qr` feature: QR codes, and the contacts and links in them (reason `in_qr_code`, no span). |

Handles, emails and link hosts found anywhere are also checked against the
protected list.

Each check comes from a Targa tool:
[targa-contacts](https://github.com/targaxyz/targa-contacts-rs) (`Kind::Contact`),
[targa-links](https://github.com/targaxyz/targa-links-rs) (`Kind::Link`),
[targa-unmask](https://github.com/targaxyz/targa-unmask-rs) (`Kind::Disguise`),
[targa-lookalike](https://github.com/targaxyz/targa-lookalike-rs) (`Kind::Lookalike`),
[targa-qr](https://github.com/targaxyz/targa-qr-rs) (`Kind::QrCode`),
[targa-wording](https://github.com/targaxyz/targa-wording-rs) (`Kind::Wording`) and
[targa-payments](https://github.com/targaxyz/targa-payments-rs) (`Kind::Contact`
with a `payment_` label: checked crypto addresses, recovery phrases, payment
handles and links, gift-card requests, IBANs, masked card numbers, requests
for bank details). Their labels and reason codes are documented there. When a
contact is also a payment detail (the phone of a Zelle account), only the
payment detail is reported. Contacts and links are looked for in the text as
written and again once disguises are undone ("ｗｈａｔｓａｐｐ", "t . me");
one found only the second way gets the reason `found_after_unmasking` and a
span in the original text.

## Scam wording

The name, headline and bio are read together by
[targa-wording](https://github.com/targaxyz/targa-wording-rs): ten
categories (`investment`, `job`, `romance`, `giveaway`, `marketplace`,
`impersonation`, `phishing`, `adult`, `account_sale`, `extortion`), in
English, Spanish, Portuguese, Russian and Chinese, from weighted signal
families rather than fixed phrases, so a persona in the headline and a
request in the bio make one romance finding. A wording finding has
`kind: Kind::Wording`, `label` set to the category, `value` the terms that
counted, a span in the field where they weigh most, and the reasons
`wording_<category>` and `signal_<family>`. Wording in quotation marks or
in a text that warns against scams carries `quoted` or `warning_context`
and stays at `Low`. targa-wording's README describes the families, scores
and thresholds.

## Confidence and risk

A wording finding comes with the confidence targa-wording gives it. Then,
across the whole profile:

| Rule | Confidence | Reason |
|---|---|---|
| Wording at `Low` (not quoted, not warned against) and a payment detail anywhere in the profile | `Medium` | `payment_detail` |
| Wording of two or more categories, each at `Medium` or more | `High` | `several_categories` |

A contact or payment detail in the display name is `High` (a bare @handle
`Medium`); in the username a phone number is raised one level and a
messenger `High`. A link in the display name is raised one level. All carry
`contact_in_name`.

`report.risk` is worked out from the findings kept after `min_confidence`,
by this rule, first match wins. "Wording" means a wording finding at
`Medium` or more; `Low` wording does not count.

| Risk | When |
|---|---|
| `high` | Wording at `High`; a look-alike at `High`; wording together with a `High` contact in the name, a contact or link from a QR code, or a request for a recovery phrase, gift-card codes or bank details. |
| `medium` | Wording at `Medium`; a look-alike at `Medium`; a `High` contact in the name; a contact or link from a QR code; a request for a recovery phrase, gift-card codes or bank details at `Medium` or more. |
| `low` | Any other finding: a link, a phone number or a wallet in the bio, fancy letters, `Low` wording. |
| `none` | No findings. |

The risk is a ranking aid for a review queue, not a verdict: `high` is where
a person should look first. `ProfileReport` also has `max_confidence()`,
`by_field()` and `categories()` (the categories found at `Medium` or more).

Measured on the corpora under `tests/` (see [Limits](#limits)):

| Corpus | Profiles | 0.2.0 | 0.1 |
|---|---|---|---|
| `innocent_profiles.json` | 287 honest (en, es, pt, ru, zh) | risk `medium` or `high`: 1 (0.3%) | 0 |
| `scam_profiles.json` | 280 scams, 34% disguised | expected category at `Medium` or more: 85.4%, at any level: 97.6%; risk `medium` or `high`: 87.1% | found 95.1% (any level); risk 93.6% |
| `innocent_profiles_2.json` | 120 honest, built to be hard | risk `medium` or `high`: 1 (0.8%) | 1 (0.8%) |
| `scam_profiles_2.json` | 120 scams, 44% disguised | expected category at `Medium` or more: 70.8%, at any level: 88.3%; risk `medium` or `high`: 71.7% | found 51.7%; risk 37.5% |

Both pairs were written by people who had not seen the rules. In 0.1 the
second scam file was held out, and 51.7% was the honest estimate on new
scam text. In 0.2.0 the wording comes from targa-wording, whose rules were
written with all four files in view, so these figures show what was
learnt, not a held-out estimate. targa-wording measured itself once on a
set-aside corpus written before its rules: 91.0% of scam texts found, 72%
at `Medium` or more, and 1.5% of hard honest texts at `Medium` or more.
In 0.1 a phrase on its own counted; in 0.2.0 only wording at `Medium` or
more counts, which is why "any level" and "at `Medium` or more" differ.

The two honest profiles at `medium` are listed in `tests/corpus.rs` with
the reason: a shop that pays per shared order and gives a WeChat number, and
an adviser naming a monthly yield with a WhatsApp number.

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
| `payments` | `true` | Report payment details; still counted when off. |
| `qr`, `qr_options` | `true`, defaults | With the `qr` feature: scan the avatar, with targa-qr's limits and time budget (250 ms by default). |
| `min_confidence` | `Low` | Leave out findings below this. |

`ProfileOptions` and `Profile` have builder methods; both are
`#[non_exhaustive]` so fields can be added without breaking you.

## Limits

Said plainly:

- **Wording is word lists with weights.** Scam text in words none of the
  families know is missed: on targa-wording's set-aside corpus about one
  scam text in ten. Emoji between letters ("pr💋vate"), slang that changes
  monthly and text in images are not read.
- **Honest profiles can match.** A financial adviser naming a yield and a
  WhatsApp number, a shop paying per shared order. Quotation marks and
  warning words cover people who quote scam wording; a scammer can add a
  warning word to hold their own wording at `Low` (contacts, links and
  payment details still count).
- **Five languages for wording.** English, Spanish, Portuguese, Russian,
  Chinese. Contacts, links, payment details, disguises and look-alikes work
  in any language.
- **Payment details are reported, not judged.** A wallet or a PayPal link
  in an honest bio (donations, a shop) is a finding at `High` that keeps
  the risk at `low` on its own; it raises the risk only together with
  wording, or when it is a request for a recovery phrase, gift-card codes
  or bank details.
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
fuzz run scan_profile`; 200,000 runs in 60 s found nothing). No check
uses regular expressions.

## Dependencies

- [`targa-finding`](https://github.com/targaxyz/targa-rs): the shared result type.
- [`targa-unmask`](https://github.com/targaxyz/targa-unmask-rs),
  [`targa-contacts`](https://github.com/targaxyz/targa-contacts-rs),
  [`targa-links`](https://github.com/targaxyz/targa-links-rs),
  [`targa-lookalike`](https://github.com/targaxyz/targa-lookalike-rs),
  [`targa-wording`](https://github.com/targaxyz/targa-wording-rs),
  [`targa-payments`](https://github.com/targaxyz/targa-payments-rs): the
  checks this crate combines.
- [`targa-qr`](https://github.com/targaxyz/targa-qr-rs), optional (`qr`):
  QR codes in the avatar; it brings image decoding and needs Rust 1.85.1.
- [`serde`](https://crates.io/crates/serde), optional (`serde`): read
  profiles from JSON, write reports.

No regular expression engine and no JSON crate. `serde_json` and `qrcode`
are used by the tests only.

## Data files

The wording rules live in targa-wording (`data/families.json`,
`data/categories.json`, `data/lexicon/`) and the payment rules in
targa-payments (`data/payments.json`); this crate holds no rule files.

**The corpora** under `tests/` are JSON arrays of
`{"id", "lang", "profile": {"display_name", "username", "headline", "bio", "links"}}`,
plus `"role"` and `"why"` for honest profiles and `"expect"` (the
categories) and `"disguise"` for scams. They are plain JSON so that the
Python and JavaScript packages can replay them.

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
