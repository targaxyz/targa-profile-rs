# Changelog

All notable changes to this crate are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Wording now includes targa-wording's trained model, which reaches
  persona-only scam profiles that the rules held at `Low`.
- The `phishing_link` raise (`Low` phishing wording plus any link) is gone:
  with the model it only raised honest support and seller profiles that
  warn about parcel fees (on a set from an unseen writer: honest profiles
  at `medium` or more 2.3% → 0.3%, scam 82.7% → 82.0%). The bundled
  corpora are training data for that model, so their rates in `cargo test`
  show fit; targa-wording's `data/MODEL.md` gives the held-out figures.

## [0.2.0] - 2026-12-11

### Changed

- Scam wording now comes from
  [targa-wording](https://github.com/targaxyz/targa-wording-rs): ten
  categories instead of six (`marketplace`, `impersonation`, `phishing` and
  `extortion` added), weighted signal families instead of phrase lists, and
  the name, headline and bio read together. `CATEGORIES` has ten entries.
  Wording findings carry `signal_<family>` reasons; their `value` lists the
  terms that counted.
- Only wording at `Medium` or more counts for `categories()` and the risk;
  `Low` wording is still reported. The `strong_phrase` and
  `repeated_wording` reasons are gone (targa-wording scores both); the
  `off_platform_contact` raise is gone, as most honest profiles carry a
  link. Quoted and warned-against wording stays at `Low` as before.
- The wording rule files under `data/wording/`, the build script and the
  JSON reader are removed.

### Added

- Payment details from
  [targa-payments](https://github.com/targaxyz/targa-payments-rs) in every
  text field: checked crypto addresses, recovery phrases, payment handles
  and links, gift-card requests, IBANs, masked card numbers, requests for
  bank details (`Kind::Contact`, `payment_*` labels). A contact that is also
  a payment detail is reported once, as the payment detail. Payment details
  are never checked as look-alikes.
- `ProfileOptions::payments` (on by default).
- Risk rules: payment details never raise the risk on their own (an IBAN
  for invoices, a warning that names a recovery phrase); a request for a
  recovery phrase, gift-card codes or bank details makes wording at
  `Medium` a `high` risk.
- Measured: `scam_profiles_2.json` 51.7% → 88.3% of expected categories
  found (66.7% at `Medium` or more), honest profiles at `medium` or more
  1 of 287 and 1 of 120. On a third set from another writer (300 scam and
  300 honest profiles, split in halves and tuned on both in turn): risk
  `medium` or more for 60.7% and 78.0% of scam profiles, 1.3% and 0.7% of
  honest ones.

## [0.1.2] - 2026-12-11

### Changed

- Examples, docs and tests use only fictional contacts: example domains,
  sample mailboxes, demo handles and fictional phone ranges. No change to the
  library.

## [0.1.1] - 2026-12-11

### Changed

- Test corpora now use fictional or unassigned phone ranges, example domains,
  sample mailboxes and demo handles, so no test entry can point at a real
  person or account. Their shared home is
  [targa-testdata](https://github.com/targaxyz/targa-testdata). No change to
  the library.

## [0.1.0] - 2026-12-11

### Added

- First release.
- `scan_profile(&Profile, &ProfileOptions) -> ProfileReport`: every finding
  in a profile as a `targa_finding::Finding` with its field and a span in
  that field, plus an overall `Risk` (`none`, `low`, `medium`, `high`) by a
  documented rule.
- `Profile` (display name, username, headline, bio, links, avatar) with a
  builder and `field_text`; `Avatar` as file bytes or grey pixels.
- Contacts and links in every text field, also once disguises are undone
  (`found_after_unmasking`); a contact in the display name or username is
  raised and gets `contact_in_name`.
- Disguised text (targa-unmask) and look-alikes of a protected list
  (targa-lookalike) for names, usernames, handles, emails and link hosts.
- Scam wording in six categories (`investment`, `romance`, `job`,
  `giveaway`, `adult`, `account_sale`) and five languages (English,
  Spanish, Portuguese, Russian, Chinese): 1,259 phrases with negations,
  requests to talk elsewhere and warning words, as data under
  `data/wording/`, embedded and checked at build time.
- `ProfileReport::max_confidence`, `by_field` and `categories`.
- `ProfileOptions`: allow list, protected list, each check on or off, a
  minimum confidence.
- `qr` feature (Rust 1.85.1): QR codes in the avatar through targa-qr, and
  the contacts and links they carry (`in_qr_code`).
- `serde` feature: `Profile` reads JSON with the key names most apps use;
  the report serializes.
- Four corpora under `tests/` (407 honest profiles, 400 scam profiles) that
  `cargo test` replays.
- Bounded time on any input and no panics: fields cut to documented
  limits, rules matched without regular expressions, a test with
  pathological inputs and a fuzz target.

[Unreleased]: https://github.com/targaxyz/targa-profile-rs/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/targaxyz/targa-profile-rs/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/targaxyz/targa-profile-rs/releases/tag/v0.1.0
