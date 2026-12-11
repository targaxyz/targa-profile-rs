//! The checks, field by field, and the profile-wide rules for confidence and
//! risk.

use targa_contacts::{find_with, Options as ContactOptions};
use targa_finding::{Confidence, Finding, Kind, Span};
use targa_links::FindOptions;
use targa_unmask::{findings_with as disguise_findings, unmask_mapped, Unmasked};

use crate::{Profile, ProfileOptions, ProfileReport, Risk, CATEGORIES, FIELDS};

/// The form contacts and links are looked for in a second time.
fn unmask_options() -> targa_unmask::Options {
    targa_unmask::Options::thorough()
}

/// One text field, cut to its limit.
struct Field<'a> {
    name: &'static str,
    text: &'a str,
}

/// The longest prefix of `text` of at most `max` bytes that ends on a
/// character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Everything found before the profile-wide rules.
#[derive(Default)]
struct Found {
    findings: Vec<Finding>,
}

/// Is this a finding of targa-payments?
pub(crate) fn payment(finding: &Finding) -> bool {
    finding.kind == Kind::Contact && finding.label.starts_with("payment_")
}

/// Payment details that pay a scammer when the wording asks for them: a
/// recovery phrase, gift-card codes, bank or card details. They raise the
/// risk only together with scam wording: alone they are as common in
/// honest profiles (an IBAN for invoices, a warning that quotes a phrase).
fn payment_request(finding: &Finding) -> bool {
    matches!(
        finding.label.as_str(),
        "payment_seed_phrase" | "payment_gift_card" | "payment_bank_account"
    ) && finding.confidence >= Confidence::Medium
}

/// Labels of contact findings that name no app: they do not on their own
/// show a way to talk elsewhere.
const PLAIN_HANDLE: &str = "handle";

fn add_reason(finding: &mut Finding, code: &str, detail: &str) {
    if !finding.has_reason(code) {
        finding.reasons.push(targa_finding::Reason {
            code: code.into(),
            detail: detail.into(),
        });
    }
}

fn raise(confidence: Confidence) -> Confidence {
    match confidence {
        Confidence::Low => Confidence::Medium,
        _ => Confidence::High,
    }
}

/// Runs `find` on the text and on its unmasked form. A finding seen only in
/// the unmasked form is placed back on the original text and gets the
/// reason `found_after_unmasking`; one seen in both is reported once, from
/// the original, with the reasons of both.
fn both_ways(text: &str, unmasked: &Unmasked, find: &dyn Fn(&str) -> Vec<Finding>) -> Vec<Finding> {
    let mut found = find(text);
    if unmasked.text == text {
        return found;
    }
    let original = found.len();
    for mut extra in find(&unmasked.text) {
        let Some(span) = extra.span else { continue };
        let span = unmasked.original_span(span.start..span.end);
        if span.is_empty() {
            continue;
        }
        let same = found[..original]
            .iter_mut()
            .find(|f| f.kind == extra.kind && f.span.is_some_and(|s| s.start < span.end && span.start < s.end));
        match same {
            Some(kept) => {
                for reason in extra.reasons {
                    if !kept.has_reason(&reason.code) {
                        kept.reasons.push(reason);
                    }
                }
            }
            None => {
                extra.span = Some(span);
                add_reason(
                    &mut extra,
                    "found_after_unmasking",
                    "Found once the disguised text around it was read as plain text.",
                );
                found.push(extra);
            }
        }
    }
    found.sort_by_key(|f| f.span.map(|s| (s.start, s.end)));
    found
}

fn contact_options(options: &ProfileOptions) -> ContactOptions {
    ContactOptions {
        allow: options.allow.clone(),
        ..ContactOptions::default()
    }
}

fn link_options(options: &ProfileOptions) -> FindOptions {
    options
        .allow
        .domains
        .iter()
        .fold(FindOptions::new(), |found, domain| found.allow(domain.as_str()))
}

/// Is this a messenger link to a handle on the allow list?
fn allowed_app_link(finding: &Finding, options: &ProfileOptions) -> bool {
    finding.label != "web"
        && targa_links::app_link(&finding.value)
            .handle_or_code
            .is_some_and(|handle| allowed_handle(options, &handle))
}

/// Is this handle on the allow list (case and "@" aside)?
fn allowed_handle(options: &ProfileOptions, handle: &str) -> bool {
    let handle = handle.trim_start_matches('@');
    options
        .allow
        .handles
        .iter()
        .any(|a| a.trim_start_matches('@').eq_ignore_ascii_case(handle))
}

/// The contacts, links, disguises and wording of one text field.
fn scan_field(field: &Field<'_>, options: &ProfileOptions, out: &mut Found) {
    let text = field.text;
    if text.trim().is_empty() {
        return;
    }
    let unmasked = unmask_mapped(text, &unmask_options());
    let mut found = Vec::new();

    if field.name != "links" {
        if options.disguise {
            found.extend(disguise_findings(text, &unmask_options()));
        }
        let contacts = contact_options(options);
        let mut contacts = both_ways(text, &unmasked, &|t: &str| find_with(t, &contacts));
        if field.name == "username" {
            // A username is a handle by nature.
            contacts.retain(|f| f.label != PLAIN_HANDLE);
        }
        if options.payments {
            // A payment detail says more than the contact it may also be
            // (the email of a PayPal account, the phone of a Zelle one).
            let payments = targa_payments::find(text);
            contacts.retain(|c| {
                !payments.iter().any(|p| match (c.span, p.span) {
                    (Some(a), Some(b)) => a.start < b.end && b.start < a.end,
                    _ => false,
                })
            });
            found.extend(payments);
        }
        found.extend(contacts);
    } else if options.payments {
        found.extend(targa_payments::find(text));
    }
    let links = link_options(options);
    let mut links = both_ways(text, &unmasked, &|t: &str| targa_links::findings_with(t, &links));
    links.retain(|f| !allowed_app_link(f, options));
    found.extend(links);

    for finding in &mut found {
        finding.field = Some(field.name.into());
        let in_name = matches!(field.name, "display_name" | "username");
        match finding.kind {
            Kind::Contact if in_name => {
                finding.confidence = if finding.label == PLAIN_HANDLE {
                    finding.confidence.max(Confidence::Medium)
                } else if field.name == "username" && finding.label == "phone" {
                    raise(finding.confidence)
                } else {
                    Confidence::High
                };
                add_reason(
                    finding,
                    "contact_in_name",
                    "A way to reach the person elsewhere is written in the name.",
                );
            }
            Kind::Link if field.name == "display_name" => {
                finding.confidence = raise(finding.confidence);
                add_reason(finding, "contact_in_name", "A link is written in the name.");
            }
            _ => {}
        }
    }
    out.findings.extend(found);
}

/// Look-alikes of the protected list: the display name, the username, the
/// handles and the hosts of links and emails found.
fn lookalikes(profile: &[Field<'_>], options: &ProfileOptions, found: &mut Found) {
    let Some(protected) = &options.protected else {
        return;
    };
    let allowed_handle = |handle: &str| allowed_handle(options, handle);
    let mut new = Vec::new();
    for field in profile {
        let text = field.text.trim();
        if text.is_empty() {
            continue;
        }
        let whole = Span::new(0, field.text.len());
        let hit = match field.name {
            "display_name" => protected.check_name(text),
            "username" if !allowed_handle(text) => protected.check_username(text),
            _ => None,
        };
        if let Some(finding) = hit {
            new.push(finding.at(whole).in_field(field.name));
        }
    }
    for finding in &found.findings {
        let hit = match (finding.kind, finding.label.as_str()) {
            (Kind::Link, _) => protected.check_domain(&finding.value),
            (Kind::Contact, "email") => finding
                .value
                .rsplit_once('@')
                .and_then(|(_, domain)| protected.check_domain(domain)),
            (Kind::Contact, "phone") => None,
            // A wallet or a card is not a name.
            (Kind::Contact, label) if label.starts_with("payment_") => None,
            (Kind::Contact, _) if !finding.value.is_empty() && !allowed_handle(&finding.value) => {
                protected.check_username(&finding.value)
            }
            _ => None,
        };
        if let Some(mut hit) = hit {
            hit.span = finding.span;
            hit.field = finding.field.clone();
            new.push(hit);
        }
    }
    // One finding per place and protected entry.
    new.sort_by(|a, b| {
        (&a.field, a.span.map(|s| s.start), &a.value).cmp(&(&b.field, b.span.map(|s| s.start), &b.value))
    });
    new.dedup_by(|a, b| a.field == b.field && a.span == b.span && a.value == b.value);
    found.findings.extend(new);
}

/// Contacts and links carried by a QR code in the avatar.
#[cfg(feature = "qr")]
fn avatar(profile: &Profile, options: &ProfileOptions, found: &mut Found) -> Option<String> {
    use crate::Avatar;

    let picture = profile.avatar.as_ref().filter(|_| options.qr)?;
    let report = match picture {
        Avatar::Encoded(bytes) => targa_qr::scan_with(bytes, &options.qr_options),
        Avatar::Luma { width, height, pixels } => targa_qr::scan_luma(*width, *height, pixels, &options.qr_options),
    };
    let report = match report {
        Ok(report) => report,
        Err(error) => return Some(error.to_string()),
    };
    let contacts = contact_options(options);
    let links = link_options(options);
    for (code, mut qr) in report.codes.iter().zip(report.findings) {
        qr.field = Some("avatar".into());
        found.findings.push(qr);
        let payload = code.text.as_str();
        let carried = find_with(payload, &contacts)
            .into_iter()
            .chain(targa_links::findings_with(payload, &links));
        for mut finding in carried {
            finding.span = None;
            finding.field = Some("avatar".into());
            add_reason(&mut finding, "in_qr_code", "Found in a QR code in the profile picture.");
            found.findings.push(finding);
        }
    }
    None
}

#[cfg(not(feature = "qr"))]
fn avatar(_: &Profile, _: &ProfileOptions, _: &mut Found) -> Option<String> {
    None
}

/// The wording of the name, headline and bio, read together by
/// targa-wording, then raised by what else the profile shows.
fn wording(fields: &[Field<'_>], options: &ProfileOptions, found: &mut Found) {
    if !options.wording {
        return;
    }
    let parts: Vec<(&str, &str)> = fields
        .iter()
        .filter(|f| matches!(f.name, "display_name" | "headline" | "bio"))
        .map(|f| (f.name, f.text))
        .collect();
    if parts.is_empty() {
        return;
    }
    let mut new = targa_wording::find_fields(&parts, &targa_wording::Options::default());
    // Wording of two kinds, each at medium or more on its own: the profile
    // is built around a scam.
    let several = new.iter().filter(|f| counts(f)).count() >= 2;
    // Phishing wording (a threat to the account or a step to verify) sends
    // the reader to a link; in a profile the link sits in its own field,
    // where the wording cannot see it.
    let linked = found.findings.iter().any(|f| f.kind == Kind::Link);
    for finding in &mut new {
        let held = finding.has_reason("quoted") || finding.has_reason("warning_context");
        let anchored = finding.has_reason("signal_account_threat") || finding.has_reason("signal_verify_action");
        if linked && !held && anchored && finding.label == "phishing" && finding.confidence == Confidence::Low {
            finding.confidence = Confidence::Medium;
            add_reason(
                finding,
                "phishing_link",
                "The profile also carries a link, where phishing wording sends the reader.",
            );
        }
    }
    for finding in &mut new {
        if several && counts(finding) {
            finding.confidence = Confidence::High;
            add_reason(
                finding,
                "several_categories",
                "The profile uses the wording of more than one kind of scam.",
            );
        }
    }
    found.findings.extend(new);
}

/// A wording finding that counts: at medium or more, so not quoted and not
/// in a warning (targa-wording holds those at low).
pub(crate) fn counts(finding: &Finding) -> bool {
    finding.kind == Kind::Wording && finding.confidence >= Confidence::Medium
}

/// The overall level, by the rule in the README.
fn risk(findings: &[Finding]) -> Risk {
    let any = |test: &dyn Fn(&Finding) -> bool| findings.iter().any(test);
    let wording_at = |level: Confidence| any(&|f| counts(f) && f.confidence >= level);
    let lookalike_at = |level: Confidence| any(&|f| f.kind == Kind::Lookalike && f.confidence >= level);
    let name_contact = any(&|f| f.has_reason("contact_in_name") && f.confidence == Confidence::High);
    let from_qr = any(&|f| f.has_reason("in_qr_code"));
    let pay_request = any(&payment_request);
    let wording = wording_at(Confidence::Medium);
    if wording_at(Confidence::High)
        || lookalike_at(Confidence::High)
        || (name_contact && wording)
        || (from_qr && wording)
        || (pay_request && wording)
    {
        Risk::High
    } else if wording_at(Confidence::Medium) || lookalike_at(Confidence::Medium) || name_contact || from_qr {
        Risk::Medium
    } else if findings.is_empty() {
        Risk::None
    } else {
        Risk::Low
    }
}

/// Checks a profile: every finding, each with its field and its place in
/// that field, and the overall [`Risk`].
///
/// Each field is cut to its limit ([`MAX_BIO`](crate::MAX_BIO) and the
/// others) before it is read, so the time taken is bounded whatever the
/// input; the avatar scan has its own time budget. Never panics.
///
/// ```
/// use targa_profile::{scan_profile, Kind, Profile, ProfileOptions, Risk};
///
/// let profile = Profile::new()
///     .display_name("Anna")
///     .bio("Earn $300/day from home, just like videos and get paid! Write to t.me/anna_jobs_demo");
/// let report = scan_profile(&profile, &ProfileOptions::default());
///
/// let job = report.findings.iter().find(|f| f.kind == Kind::Wording).unwrap();
/// assert_eq!((job.label.as_str(), job.field.as_deref()), ("job", Some("bio")));
/// assert!(job.span.unwrap().slice(profile.bio.as_deref().unwrap()).unwrap().starts_with("Earn $300/day from home"));
/// assert_eq!(report.risk, Risk::Medium);
/// ```
pub fn scan_profile(profile: &Profile, options: &ProfileOptions) -> ProfileReport {
    // The links joined by line breaks, read no further than the limit.
    let mut joined = String::new();
    for (i, link) in profile.links.iter().enumerate() {
        if joined.len() > crate::MAX_LINKS {
            break;
        }
        if i > 0 {
            joined.push('\n');
        }
        joined.push_str(cut(link, crate::MAX_LINKS + 1));
    }
    let text_fields = [
        ("display_name", profile.display_name.as_deref(), crate::MAX_DISPLAY_NAME),
        ("username", profile.username.as_deref(), crate::MAX_USERNAME),
        ("headline", profile.headline.as_deref(), crate::MAX_HEADLINE),
        ("bio", profile.bio.as_deref(), crate::MAX_BIO),
        ("links", Some(joined.as_str()), crate::MAX_LINKS),
    ];
    let fields: Vec<Field<'_>> = text_fields
        .into_iter()
        .filter_map(|(name, text, max)| {
            text.map(|t| Field {
                name,
                text: cut(t, max),
            })
        })
        .collect();

    let mut found = Found::default();
    for field in &fields {
        scan_field(field, options, &mut found);
    }
    let avatar_error = avatar(profile, options, &mut found);
    lookalikes(&fields, options, &mut found);
    wording(&fields, options, &mut found);

    let mut findings = found.findings;
    findings.retain(|f| {
        f.confidence >= options.min_confidence
            && match f.kind {
                Kind::Contact if payment(f) => options.payments,
                Kind::Contact => options.contacts,
                Kind::Link => options.links,
                _ => true,
            }
    });
    let order = |f: &Finding| {
        let field = FIELDS
            .iter()
            .position(|n| Some(*n) == f.field.as_deref())
            .unwrap_or(FIELDS.len());
        let at = f.span.map_or((usize::MAX, usize::MAX), |s| (s.start, s.end));
        let category = CATEGORIES.iter().position(|c| *c == f.label).unwrap_or(0);
        (field, at, f.kind, category)
    };
    findings.sort_by_key(order);
    let risk = risk(&findings);
    ProfileReport {
        findings,
        risk,
        avatar_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_keeps_characters_whole() {
        assert_eq!(cut("héllo", 2), "h");
        assert_eq!(cut("héllo", 3), "hé");
        assert_eq!(cut("abc", 10), "abc");
    }
}
