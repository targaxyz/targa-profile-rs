//! Check a user profile for the marks of spam, scams and abuse.
//!
//! Give it a profile from any platform (a chat app, a dating app, a job board,
//! a marketplace): display name, username, headline, bio, links and, with the
//! `qr` feature, the avatar. [`scan_profile`] returns every finding, each with
//! the field it is in and its place in that field, and a [`Risk`] level to
//! rank profiles by.
//!
//! ```
//! use targa_profile::{scan_profile, Profile, ProfileOptions, Risk};
//!
//! let profile = Profile::new()
//!     .display_name("Mike | WhatsApp +1 912 555 0187")
//!     .headline("Forex account manager")
//!     .bio("GUARANTEED 30% weekly profit. DM me to earn!");
//!
//! let report = scan_profile(&profile, &ProfileOptions::default());
//! assert_eq!(report.risk, Risk::High);
//! assert_eq!(report.categories(), ["investment"]);
//!
//! let phone = &report.findings[0];
//! assert_eq!((phone.field.as_deref(), phone.label.as_str()), (Some("display_name"), "whatsapp"));
//! assert!(phone.has_reason("contact_in_name"));
//!
//! // An ordinary profile.
//! let honest = Profile::new()
//!     .display_name("Rachel Kim")
//!     .headline("Technical Recruiter at Example Corp")
//!     .bio("Hiring remote engineers. Satisfaction guaranteed, no profit motive here.");
//! assert_eq!(scan_profile(&honest, &ProfileOptions::default()).risk, Risk::None);
//! ```
//!
//! # What it checks
//!
//! - Contacts and links parked in the name, username, headline and bio
//!   ([targa-contacts](https://docs.rs/targa-contacts),
//!   [targa-links](https://docs.rs/targa-links)), also once disguised text is
//!   undone; a contact in the display name or username has the reason
//!   `contact_in_name`.
//! - Disguised text: fancy letters, mixed scripts, invisible characters
//!   ([targa-unmask](https://docs.rs/targa-unmask)).
//! - Look-alikes of the names and domains you protect
//!   ([targa-lookalike](https://docs.rs/targa-lookalike)).
//! - Scam wording in ten categories and five languages
//!   ([targa-wording](https://docs.rs/targa-wording)): [`CATEGORIES`].
//! - Payment details: checked crypto addresses, recovery phrases, payment
//!   handles, gift-card requests, IBANs, card numbers
//!   ([targa-payments](https://docs.rs/targa-payments)).
//! - With the `qr` feature, QR codes in the avatar
//!   ([targa-qr](https://docs.rs/targa-qr)), and the contacts and links they
//!   carry.
//!
//! The README describes each check, the confidence of wording findings and
//! the rule behind [`Risk`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod scan;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

pub use targa_contacts::AllowList;
pub use targa_finding::{self, Confidence, Finding, Kind, Reason, Span};
pub use targa_lookalike::Protected;

pub use scan::scan_profile;

/// The examples in the README, run as tests.
#[cfg(all(doctest, feature = "serde"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

/// The wording categories of targa-wording, as they appear in a wording
/// finding's `label` and in its reason code `wording_<category>`.
///
/// ```
/// assert_eq!(targa_profile::CATEGORIES.len(), 10);
/// assert!(targa_profile::CATEGORIES.contains(&"account_sale"));
/// ```
pub const CATEGORIES: [&str; 10] = targa_wording::CATEGORIES;

/// The fields a finding can be in, in the order findings are reported.
///
/// ```
/// assert_eq!(targa_profile::FIELDS[0], "display_name");
/// ```
pub const FIELDS: [&str; 6] = ["display_name", "username", "headline", "bio", "links", "avatar"];

/// The longest display name read, in bytes; the rest is not checked.
pub const MAX_DISPLAY_NAME: usize = 512;
/// The longest username read, in bytes.
pub const MAX_USERNAME: usize = 256;
/// The longest headline read, in bytes.
pub const MAX_HEADLINE: usize = 1024;
/// The longest bio read, in bytes.
pub const MAX_BIO: usize = 8192;
/// The most of the links read, in bytes of the links joined by line breaks.
pub const MAX_LINKS: usize = 8192;

/// A profile picture.
///
/// ```
/// use targa_profile::Avatar;
///
/// let file = Avatar::Encoded(vec![0x89, b'P', b'N', b'G']);
/// let grey = Avatar::Luma { width: 2, height: 1, pixels: vec![0, 255] };
/// assert_ne!(file, grey);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Avatar {
    /// An image file as stored: PNG, JPEG, WebP or GIF.
    Encoded(Vec<u8>),
    /// An image you have decoded: one grey byte per pixel, row by row.
    Luma {
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
        /// `width * height` grey bytes.
        pixels: Vec<u8>,
    },
}

/// A user profile, from any platform. Every part is optional.
///
/// Build it with the methods below, or, with the `serde` feature, read it
/// from JSON. JSON keys may use the names most apps use: `name`,
/// `displayName`, `handle`, `screen_name`, `title`, `tagline`, `about`,
/// `description`, `summary`, `urls`, `websites`. Unknown keys are ignored, and
/// `null` is the same as a missing key. The avatar is never read from JSON:
/// set it in code.
///
/// ```
/// use targa_profile::Profile;
///
/// let profile = Profile::new()
///     .display_name("Ana 🌻")
///     .username("ana_1990")
///     .headline("Florist")
///     .bio("Orders by phone")
///     .link("https://example.com/shop");
/// assert_eq!(profile.links.len(), 1);
/// assert_eq!(profile.field_text("display_name").as_deref(), Some("Ana 🌻"));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(default))]
#[non_exhaustive]
pub struct Profile {
    /// The name shown to other people.
    #[cfg_attr(
        feature = "serde",
        serde(alias = "name", alias = "displayName", alias = "full_name", alias = "fullName")
    )]
    pub display_name: Option<String>,
    /// The handle, with or without "@".
    #[cfg_attr(
        feature = "serde",
        serde(
            alias = "handle",
            alias = "screen_name",
            alias = "screenName",
            alias = "login",
            alias = "user_name"
        )
    )]
    pub username: Option<String>,
    /// A one-line title: job title, tagline, status.
    #[cfg_attr(feature = "serde", serde(alias = "title", alias = "tagline", alias = "status"))]
    pub headline: Option<String>,
    /// The free text about the person.
    #[cfg_attr(
        feature = "serde",
        serde(alias = "about", alias = "description", alias = "summary", alias = "about_me")
    )]
    pub bio: Option<String>,
    /// Links the person lists, one per entry.
    #[cfg_attr(
        feature = "serde",
        serde(
            alias = "urls",
            alias = "websites",
            alias = "website_urls",
            deserialize_with = "nullable_list"
        )
    )]
    pub links: Vec<String>,
    /// The profile picture. Checked only with the `qr` feature.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub avatar: Option<Avatar>,
}

#[cfg(feature = "serde")]
fn nullable_list<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    use serde::Deserialize;
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

impl Profile {
    /// An empty profile.
    ///
    /// ```
    /// assert_eq!(targa_profile::Profile::new(), targa_profile::Profile::default());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the display name.
    ///
    /// ```
    /// let p = targa_profile::Profile::new().display_name("Ana");
    /// assert_eq!(p.display_name.as_deref(), Some("Ana"));
    /// ```
    #[must_use]
    pub fn display_name(mut self, text: impl Into<String>) -> Self {
        self.display_name = Some(text.into());
        self
    }

    /// Sets the username.
    ///
    /// ```
    /// let p = targa_profile::Profile::new().username("@ana");
    /// assert_eq!(p.username.as_deref(), Some("@ana"));
    /// ```
    #[must_use]
    pub fn username(mut self, text: impl Into<String>) -> Self {
        self.username = Some(text.into());
        self
    }

    /// Sets the headline.
    ///
    /// ```
    /// let p = targa_profile::Profile::new().headline("Florist");
    /// assert_eq!(p.headline.as_deref(), Some("Florist"));
    /// ```
    #[must_use]
    pub fn headline(mut self, text: impl Into<String>) -> Self {
        self.headline = Some(text.into());
        self
    }

    /// Sets the bio.
    ///
    /// ```
    /// let p = targa_profile::Profile::new().bio("Hello");
    /// assert_eq!(p.bio.as_deref(), Some("Hello"));
    /// ```
    #[must_use]
    pub fn bio(mut self, text: impl Into<String>) -> Self {
        self.bio = Some(text.into());
        self
    }

    /// Adds a link.
    ///
    /// ```
    /// let p = targa_profile::Profile::new().link("https://a.example").link("https://b.example");
    /// assert_eq!(p.links, ["https://a.example", "https://b.example"]);
    /// ```
    #[must_use]
    pub fn link(mut self, url: impl Into<String>) -> Self {
        self.links.push(url.into());
        self
    }

    /// Sets the avatar.
    ///
    /// ```
    /// use targa_profile::{Avatar, Profile};
    /// let p = Profile::new().avatar(Avatar::Encoded(Vec::new()));
    /// assert!(p.avatar.is_some());
    /// ```
    #[must_use]
    pub fn avatar(mut self, avatar: Avatar) -> Self {
        self.avatar = Some(avatar);
        self
    }

    /// The text a finding's span in `field` refers to: the field itself, or
    /// for `links` the links joined by line breaks (`"\n"`). `None` for an
    /// empty field, `avatar` and unknown names.
    ///
    /// ```
    /// use targa_profile::Profile;
    ///
    /// let p = Profile::new().link("https://a.example").link("https://b.example");
    /// assert_eq!(p.field_text("links").as_deref(), Some("https://a.example\nhttps://b.example"));
    /// assert_eq!(p.field_text("bio"), None);
    /// ```
    pub fn field_text(&self, field: &str) -> Option<Cow<'_, str>> {
        let text = match field {
            "display_name" => self.display_name.as_deref().map(Cow::Borrowed),
            "username" => self.username.as_deref().map(Cow::Borrowed),
            "headline" => self.headline.as_deref().map(Cow::Borrowed),
            "bio" => self.bio.as_deref().map(Cow::Borrowed),
            "links" if !self.links.is_empty() => Some(Cow::Owned(self.links.join("\n"))),
            _ => None,
        };
        text.filter(|t| !t.is_empty())
    }
}

/// What to check and what to leave alone.
///
/// ```
/// use targa_profile::{AllowList, Confidence, ProfileOptions, Protected};
///
/// let options = ProfileOptions::new()
///     .allow(AllowList { domains: vec!["example.com".into()], ..AllowList::default() })
///     .protected(Protected::new(["Example Support", "example.com"]))
///     .min_confidence(Confidence::Medium);
/// assert!(options.protected.is_some());
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProfileOptions {
    /// The platform's own phones, emails, handles and domains, never
    /// reported: they apply to contacts, links and look-alikes.
    pub allow: AllowList,
    /// Names, usernames and domains to protect; look-alikes of them are
    /// reported. `None` (the default) turns the look-alike check off.
    pub protected: Option<Protected>,
    /// Report disguised text. On by default.
    pub disguise: bool,
    /// Report contacts. On by default. Contacts still count for the
    /// confidence of wording findings when this is off.
    pub contacts: bool,
    /// Report links. On by default, and counted like contacts when off.
    pub links: bool,
    /// Report scam wording. On by default.
    pub wording: bool,
    /// Report payment details (findings with a `payment_` label). On by
    /// default, and counted like contacts when off.
    pub payments: bool,
    /// Scan the avatar for QR codes. On by default when the `qr` feature is.
    #[cfg(feature = "qr")]
    pub qr: bool,
    /// Limits and time budget for the avatar scan.
    #[cfg(feature = "qr")]
    pub qr_options: targa_qr::Options,
    /// Leave out findings below this confidence. `Low` by default, which
    /// reports everything. [`ProfileReport::risk`] is worked out from the
    /// findings that are kept.
    pub min_confidence: Confidence,
}

impl Default for ProfileOptions {
    fn default() -> Self {
        ProfileOptions {
            allow: AllowList::default(),
            protected: None,
            disguise: true,
            contacts: true,
            links: true,
            wording: true,
            payments: true,
            #[cfg(feature = "qr")]
            qr: true,
            #[cfg(feature = "qr")]
            qr_options: targa_qr::Options::default(),
            min_confidence: Confidence::Low,
        }
    }
}

impl ProfileOptions {
    /// Every check on, nothing allowed, nothing protected.
    ///
    /// ```
    /// let options = targa_profile::ProfileOptions::new();
    /// assert!(options.wording && options.protected.is_none());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the allow list.
    ///
    /// ```
    /// use targa_profile::{scan_profile, AllowList, Profile, ProfileOptions};
    ///
    /// let allow = AllowList { phones: vec!["+1 800 555 0199".into()], ..AllowList::default() };
    /// let profile = Profile::new().bio("Support: +1 800 555 0199");
    /// assert!(scan_profile(&profile, &ProfileOptions::new().allow(allow)).findings.is_empty());
    /// ```
    #[must_use]
    pub fn allow(mut self, allow: AllowList) -> Self {
        self.allow = allow;
        self
    }

    /// Sets the names, usernames and domains to protect.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Kind, Profile, ProfileOptions, Protected};
    ///
    /// let options = ProfileOptions::new().protected(Protected::new(["binance"]));
    /// let report = scan_profile(&Profile::new().username("b1nance_support"), &options);
    /// let copy = report.findings.iter().find(|f| f.kind == Kind::Lookalike).unwrap();
    /// assert_eq!(copy.value, "binance");
    /// ```
    #[must_use]
    pub fn protected(mut self, protected: Protected) -> Self {
        self.protected = Some(protected);
        self
    }

    /// Turns disguised-text findings on or off.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Profile, ProfileOptions};
    ///
    /// let profile = Profile::new().display_name("Pаvel"); // Cyrillic "а"
    /// assert!(!scan_profile(&profile, &ProfileOptions::new()).findings.is_empty());
    /// assert!(scan_profile(&profile, &ProfileOptions::new().disguise(false)).findings.is_empty());
    /// ```
    #[must_use]
    pub fn disguise(mut self, on: bool) -> Self {
        self.disguise = on;
        self
    }

    /// Turns contact findings on or off.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Profile, ProfileOptions};
    ///
    /// let profile = Profile::new().bio("call me on +1 912 555 0100");
    /// assert!(scan_profile(&profile, &ProfileOptions::new().contacts(false)).findings.is_empty());
    /// ```
    #[must_use]
    pub fn contacts(mut self, on: bool) -> Self {
        self.contacts = on;
        self
    }

    /// Turns link findings on or off.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Profile, ProfileOptions};
    ///
    /// let profile = Profile::new().link("https://example.org");
    /// assert!(scan_profile(&profile, &ProfileOptions::new().links(false)).findings.is_empty());
    /// ```
    #[must_use]
    pub fn links(mut self, on: bool) -> Self {
        self.links = on;
        self
    }

    /// Turns wording findings on or off.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Profile, ProfileOptions};
    ///
    /// let profile = Profile::new().bio("guaranteed profit");
    /// assert!(scan_profile(&profile, &ProfileOptions::new().wording(false)).findings.is_empty());
    /// ```
    #[must_use]
    pub fn wording(mut self, on: bool) -> Self {
        self.wording = on;
        self
    }

    /// Turns payment findings on or off.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Profile, ProfileOptions};
    /// let profile = Profile::new().bio("tips: paypal.me/ana_demo");
    /// assert!(scan_profile(&profile, &ProfileOptions::new().payments(false)).findings.iter().all(|f| !f.label.starts_with("payment_")));
    /// ```
    #[must_use]
    pub fn payments(mut self, on: bool) -> Self {
        self.payments = on;
        self
    }

    /// Turns the avatar scan on or off.
    ///
    /// ```
    /// let options = targa_profile::ProfileOptions::new().qr(false);
    /// assert!(!options.qr);
    /// ```
    #[cfg(feature = "qr")]
    #[must_use]
    pub fn qr(mut self, on: bool) -> Self {
        self.qr = on;
        self
    }

    /// Sets the limits and time budget of the avatar scan.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let qr = targa_qr::Options::new().time_budget(Duration::from_millis(100));
    /// let options = targa_profile::ProfileOptions::new().qr_options(qr);
    /// assert_eq!(options.qr_options.time_budget, Duration::from_millis(100));
    /// ```
    #[cfg(feature = "qr")]
    #[must_use]
    pub fn qr_options(mut self, options: targa_qr::Options) -> Self {
        self.qr_options = options;
        self
    }

    /// Sets the lowest confidence reported.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Confidence, Profile, ProfileOptions};
    ///
    /// let profile = Profile::new().bio("free usdt");
    /// assert_eq!(scan_profile(&profile, &ProfileOptions::new()).findings.len(), 1);
    /// let sure = ProfileOptions::new().min_confidence(Confidence::Medium);
    /// assert!(scan_profile(&profile, &sure).findings.is_empty());
    /// ```
    #[must_use]
    pub fn min_confidence(mut self, lowest: Confidence) -> Self {
        self.min_confidence = lowest;
        self
    }
}

/// How much a profile looks like spam, a scam or abuse, worked out from its
/// findings by a fixed rule (see the README). A ranking aid for review
/// queues, not a verdict.
///
/// ```
/// use targa_profile::Risk;
///
/// assert!(Risk::None < Risk::Low && Risk::Medium < Risk::High);
/// assert_eq!(Risk::Medium.as_str(), "medium");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Risk {
    /// Nothing found.
    #[default]
    None,
    /// Something found that ordinary profiles also have: a link, a phone
    /// number in the bio, fancy letters, one scam phrase on its own.
    Low,
    /// Worth a look: scam wording with a way to reach the person elsewhere, a
    /// phone or messenger in the name, a look-alike, a QR code with a link.
    Medium,
    /// Honest profiles rarely look like this: scam wording of two kinds or a
    /// strong phrase, or wording together with a contact in the name.
    High,
}

impl Risk {
    /// The name used in JSON and in the Python and JavaScript packages.
    ///
    /// ```
    /// assert_eq!(targa_profile::Risk::None.as_str(), "none");
    /// ```
    pub const fn as_str(self) -> &'static str {
        match self {
            Risk::None => "none",
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "high",
        }
    }
}

impl fmt::Display for Risk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What [`scan_profile`] found.
///
/// ```
/// use targa_profile::{scan_profile, Confidence, Profile, ProfileOptions, Risk};
///
/// let profile = Profile::new().bio("Crypto signals. Telegram: @fx_mike_demo").link("https://t.me/fx_mike_demo");
/// let report = scan_profile(&profile, &ProfileOptions::default());
/// assert_eq!(report.risk, Risk::Medium);
/// assert_eq!(report.max_confidence(), Some(Confidence::High));
/// let fields: Vec<&str> = report.by_field().into_keys().collect();
/// assert_eq!(fields, ["bio", "links"]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ProfileReport {
    /// Every finding, by field in the order of [`FIELDS`], then by position.
    /// Each has `field` set; its `span` is relative to that field's text
    /// ([`Profile::field_text`]). Findings in the avatar have no span.
    pub findings: Vec<Finding>,
    /// The overall level, from the findings above.
    pub risk: Risk,
    /// Why the avatar could not be scanned, when it could not: not an image,
    /// over a limit. `None` when it was scanned or not given.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub avatar_error: Option<String>,
}

impl ProfileReport {
    /// The highest confidence among the findings, `None` when there are none.
    ///
    /// ```
    /// assert_eq!(targa_profile::ProfileReport::default().max_confidence(), None);
    /// ```
    pub fn max_confidence(&self) -> Option<Confidence> {
        self.findings.iter().map(|f| f.confidence).max()
    }

    /// The findings grouped by field, fields in alphabetical order.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Profile, ProfileOptions};
    ///
    /// let report = scan_profile(&Profile::new().bio("free usdt for everyone"), &ProfileOptions::new());
    /// assert_eq!(report.by_field()["bio"][0].label, "giveaway");
    /// ```
    pub fn by_field(&self) -> BTreeMap<&str, Vec<&Finding>> {
        let mut out: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
        for finding in &self.findings {
            out.entry(finding.field.as_deref().unwrap_or(""))
                .or_default()
                .push(finding);
        }
        out
    }

    /// The wording categories found at medium or high, each once, in the
    /// order of [`CATEGORIES`]. Low wording (a few words, or wording that is
    /// quoted or warned against) does not count.
    ///
    /// ```
    /// use targa_profile::{scan_profile, Profile, ProfileOptions};
    ///
    /// let bio = "Buy followers and likes, cheap instagram accounts. Free usdt airdrop, claim your bonus now";
    /// let report = scan_profile(&Profile::new().bio(bio), &ProfileOptions::new());
    /// assert_eq!(report.categories(), ["giveaway", "account_sale"]);
    /// ```
    pub fn categories(&self) -> Vec<&'static str> {
        CATEGORIES
            .into_iter()
            .filter(|c| self.findings.iter().any(|f| scan::counts(f) && f.label == *c))
            .collect()
    }
}
