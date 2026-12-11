# Changelog

All notable changes to this crate are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
