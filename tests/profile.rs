//! What each check reports, field by field.

use targa_profile::{
    scan_profile, AllowList, Confidence, Kind, Profile, ProfileOptions, Protected, Risk, CATEGORIES, FIELDS,
};

fn report(profile: &Profile) -> targa_profile::ProfileReport {
    scan_profile(profile, &ProfileOptions::default())
}

#[test]
fn every_finding_has_a_field_and_a_span_in_it() {
    let profile = Profile::new()
        .display_name("Ｍｉｋｅ 📈 tg @mike_fx_demo")
        .username("mike_fx_demo_9125550187")
        .headline("Forex signals | VIP")
        .bio("G u a r a n t e e d profit 💰 write to t . me/mike_fx_demo or mike(at)example(dot)com")
        .link("https://bit.ly/mike-fx-demo")
        .link("https://example.org");
    let found = report(&profile);
    assert!(!found.findings.is_empty());
    for finding in &found.findings {
        let field = finding.field.as_deref().expect("a field");
        assert!(FIELDS.contains(&field));
        let text = profile.field_text(field).expect("the field has text");
        let span = finding.span.expect("a span");
        assert!(span.slice(&text).is_some(), "{finding:?}");
    }
    assert_eq!(found.risk, Risk::High);
}

#[test]
fn contact_in_the_name_is_strong() {
    let found = report(&Profile::new().display_name("Anna WhatsApp +1 912 555 0187"));
    let contact = &found.findings[0];
    assert_eq!((contact.kind, contact.label.as_str()), (Kind::Contact, "whatsapp"));
    assert_eq!(contact.confidence, Confidence::High);
    assert!(contact.has_reason("contact_in_name"));
    assert_eq!(found.risk, Risk::Medium);

    // The same number in a bio is an ordinary business listing.
    let found = report(
        &Profile::new()
            .display_name("Anna's Bakery")
            .bio("Orders: +1 912 555 0187"),
    );
    assert_eq!(found.risk, Risk::Low);
    assert!(!found.findings[0].has_reason("contact_in_name"));
}

#[test]
fn a_username_is_not_a_contact_by_itself() {
    assert!(report(&Profile::new().username("@maria_1987")).findings.is_empty());
}

#[test]
fn disguised_contacts_are_found_after_unmasking() {
    let profile = Profile::new().bio("text me on ｗｈａｔｓａｐｐ: +1 912 555 0100");
    let found = report(&profile);
    assert!(found.findings.iter().any(|f| f.kind == Kind::Contact));
    let bio = profile.bio.as_deref().unwrap();
    for f in &found.findings {
        assert!(f.span.unwrap().slice(bio).is_some());
    }
}

#[test]
fn wording_confidence_follows_the_rule() {
    // A few words on their own: low, and they do not count.
    let found = report(&Profile::new().bio("free usdt"));
    assert_eq!(found.findings[0].confidence, Confidence::Low);
    assert!(found.findings[0].has_reason("wording_giveaway"));
    assert!(found.categories().is_empty());
    assert_eq!(found.risk, Risk::Low);

    // A job pitch with an amount and a way to get paid: medium or more
    // (the model may raise it).
    let found = report(&Profile::new().bio("Earn $300/day from home, just like videos and get paid!"));
    let wording = found.findings.iter().find(|f| f.kind == Kind::Wording).unwrap();
    assert!(wording.confidence >= Confidence::Medium);
    assert!(found.risk >= Risk::Medium);

    // Low wording and a way to pay: a payment detail does not raise the
    // wording or the risk.
    let found = report(&Profile::new().bio("free usdt, wallet TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"));
    let wording = found.findings.iter().find(|f| f.kind == Kind::Wording).unwrap();
    assert_eq!(wording.confidence, Confidence::Low);
    assert_eq!(found.risk, Risk::Low);

    // Two categories: high.
    let found = report(&Profile::new().bio("guaranteed profit. Earn $300/day from home with simple tasks"));
    let wording: Vec<_> = found.findings.iter().filter(|f| f.kind == Kind::Wording).collect();
    assert_eq!(wording.len(), 2);
    assert!(wording
        .iter()
        .all(|f| f.confidence == Confidence::High && f.has_reason("several_categories")));
    assert_eq!(found.risk, Risk::High);

    // Strong wording alone: high.
    let found = report(&Profile::new().bio("lucro garantido de 20% ao dia"));
    assert_eq!(found.findings[0].confidence, Confidence::High);
    assert_eq!(found.risk, Risk::High);
}

#[test]
fn payment_details() {
    let found = report(
        &Profile::new()
            .display_name("Ana | zelle 646-555-0177")
            .bio("tips: paypal.me/ana_demo"),
    );
    let zelle = &found.findings[0];
    assert_eq!(
        (zelle.label.as_str(), zelle.value.as_str()),
        ("payment_zelle", "6465550177")
    );
    assert!(zelle.has_reason("contact_in_name") && zelle.confidence == Confidence::High);
    // The phone is reported once, as the payment detail.
    assert!(found.findings.iter().all(|f| f.label != "phone"));
    assert!(found
        .findings
        .iter()
        .any(|f| f.label == "payment_paypal" && f.value == "ana_demo"));

    // Asking for a recovery phrase, with the wording of the ask: medium or
    // more. A recovery phrase alone (a warning that names one) is not.
    let found = report(&Profile::new().bio("Wallet support. Enter your 12-word recovery phrase to verify your wallet"));
    assert!(found.findings.iter().any(|f| f.label == "payment_seed_phrase"));
    assert!(found.risk >= Risk::Medium);

    let found = report(&Profile::new().bio("Never type your 12-word recovery phrase into any site."));
    assert!(found.risk <= Risk::Low);

    // A wallet is not a look-alike of a protected name.
    let options = ProfileOptions::new().protected(Protected::new(["binance"]));
    let found = scan_profile(&Profile::new().bio("BTC 1BoatSLRHtKNngkdXEeobR76b53LETtpyT"), &options);
    assert!(found.findings.iter().all(|f| f.kind != Kind::Lookalike));
}

#[test]
fn quoted_and_warned_phrases_do_not_count() {
    let found = report(&Profile::new().bio("Red flags: 'guaranteed returns' and 'free usdt'. Call +1 912 555 0100."));
    assert!(found.categories().is_empty());
    assert!(found.findings.iter().any(|f| f.has_reason("quoted")));
    assert_eq!(found.risk, Risk::Low);
}

#[test]
fn five_languages() {
    for (text, category) in [
        ("guaranteed profit of 5% daily", "investment"),
        ("ganancias garantizadas", "investment"),
        ("ganhe R$300 por dia", "job"),
        ("накрутка подписчиков, продажа аккаунтов оптом, дешево", "account_sale"),
        ("免费领USDT空投，立即领取", "giveaway"),
        ("incall outcall, rates by dm", "adult"),
    ] {
        assert!(
            report(&Profile::new().bio(text)).categories().contains(&category),
            "{text}"
        );
    }
}

#[test]
fn lookalikes_of_protected_names() {
    let options = ProfileOptions::new().protected(Protected::new(["Example Support", "example.com", "binance"]));
    let profile = Profile::new()
        .display_name("Example Suppоrt") // Cyrillic "о"
        .username("b1nance_official")
        .bio("login at examp1e.com/verify");
    let found = scan_profile(&profile, &options);
    let fields: Vec<&str> = found
        .findings
        .iter()
        .filter(|f| f.kind == Kind::Lookalike)
        .map(|f| f.field.as_deref().unwrap())
        .collect();
    assert_eq!(fields, ["display_name", "username", "bio"]);
    assert_eq!(found.risk, Risk::High);

    // The allow list covers the real account.
    let options = options.allow(AllowList {
        handles: vec!["b1nance_official".into()],
        ..AllowList::default()
    });
    let found = scan_profile(&Profile::new().username("b1nance_official"), &options);
    assert!(found.findings.iter().all(|f| f.kind != Kind::Lookalike));
}

#[test]
fn allow_list_applies_everywhere() {
    let options = ProfileOptions::new().allow(AllowList {
        phones: vec!["+1 800 555 0199".into()],
        emails: vec!["help@example.com".into()],
        handles: vec!["example_support".into()],
        domains: vec!["example.com".into()],
    });
    let profile = Profile::new()
        .bio("Support: +1 800 555 0199, help@example.com, t.me/example_support")
        .link("https://www.example.com/help");
    assert!(scan_profile(&profile, &options).findings.is_empty());
}

#[test]
fn options_turn_checks_off() {
    let profile = Profile::new()
        .display_name("Pаvel") // Cyrillic "а"
        .bio("free usdt at t.me/x_promo_demo, call +1 912 555 0100")
        .link("https://example.org");
    let all = report(&profile);
    for kind in [Kind::Disguise, Kind::Wording, Kind::Contact, Kind::Link] {
        assert!(all.findings.iter().any(|f| f.kind == kind), "{kind}");
    }
    let off = ProfileOptions::new()
        .disguise(false)
        .wording(false)
        .contacts(false)
        .links(false);
    assert!(scan_profile(&profile, &off).findings.is_empty());
    let sure = ProfileOptions::new().min_confidence(Confidence::High);
    assert!(scan_profile(&profile, &sure)
        .findings
        .iter()
        .all(|f| f.confidence == Confidence::High));
}

#[test]
fn report_helpers() {
    let found = report(
        &Profile::new()
            .display_name("Mia")
            .bio("buy followers and likes, cheap instagram accounts. Free usdt airdrop, claim your bonus now")
            .link("https://t.me/mia_demo"),
    );
    assert_eq!(found.categories(), ["giveaway", "account_sale"]);
    assert_eq!(found.max_confidence(), Some(Confidence::High));
    let by_field = found.by_field();
    assert_eq!(by_field.keys().copied().collect::<Vec<_>>(), ["bio", "links"]);
    assert!(CATEGORIES.iter().all(|c| !c.is_empty()));
}

#[test]
fn findings_come_in_field_order() {
    let found = report(
        &Profile::new()
            .bio("free usdt")
            .headline("simple tasks")
            .display_name("Mia +1 912 555 0187"),
    );
    let fields: Vec<&str> = found.findings.iter().map(|f| f.field.as_deref().unwrap()).collect();
    let mut sorted = fields.clone();
    sorted.sort_by_key(|f| FIELDS.iter().position(|n| n == f));
    assert_eq!(fields, sorted);
}

#[test]
fn long_fields_are_cut() {
    let bio = format!("{}free usdt", "a ".repeat(targa_profile::MAX_BIO));
    assert!(report(&Profile::new().bio(bio)).findings.is_empty());
}

#[cfg(feature = "serde")]
#[test]
fn json_from_any_app() {
    let json = r#"{
        "name": "Mike | WhatsApp +1 912 555 0187",
        "screen_name": "mike_fx_demo",
        "title": null,
        "about": "guaranteed profit",
        "urls": ["https://t.me/mike_fx_demo"],
        "avatar": "https://cdn.example.com/a.png",
        "followers": 12
    }"#;
    let profile: Profile = serde_json::from_str(json).unwrap();
    assert_eq!(profile.username.as_deref(), Some("mike_fx_demo"));
    assert_eq!(profile.links.len(), 1);
    assert!(profile.avatar.is_none());
    let found = report(&profile);
    assert_eq!(found.risk, Risk::High);
    let out = serde_json::to_value(&found).unwrap();
    assert_eq!(out["risk"], "high");
    assert_eq!(out["findings"][0]["field"], "display_name");
    let null_links: Profile = serde_json::from_str(r#"{"links": null}"#).unwrap();
    assert!(null_links.links.is_empty());
}

#[cfg(feature = "qr")]
mod qr {
    use super::*;
    use targa_profile::Avatar;

    fn code(text: &str) -> Avatar {
        let art = qrcode::QrCode::new(text)
            .unwrap()
            .render::<char>()
            .module_dimensions(4, 4)
            .build();
        let width = art.lines().next().unwrap().chars().count() as u32;
        let pixels: Vec<u8> = art
            .lines()
            .flat_map(|l| l.chars().map(|c| if c == ' ' { 255 } else { 0 }))
            .collect();
        let height = pixels.len() as u32 / width;
        Avatar::Luma { width, height, pixels }
    }

    #[test]
    fn qr_code_in_the_avatar() {
        let found = report(
            &Profile::new()
                .display_name("Mia")
                .avatar(code("https://t.me/+AbCdEf123")),
        );
        let qr = found.findings.iter().find(|f| f.kind == Kind::QrCode).unwrap();
        assert_eq!(qr.field.as_deref(), Some("avatar"));
        let link = found.findings.iter().find(|f| f.kind == Kind::Link).unwrap();
        assert_eq!(link.label, "telegram_invite");
        assert!(link.has_reason("in_qr_code") && link.span.is_none());
        assert_eq!(found.risk, Risk::Medium);

        let with_wording = Profile::new()
            .bio("free usdt airdrop, claim your bonus now")
            .avatar(code("https://t.me/+AbCdEf123"));
        assert_eq!(report(&with_wording).risk, Risk::High);
    }

    #[test]
    fn unreadable_avatar() {
        let found = report(&Profile::new().avatar(Avatar::Encoded(b"not an image".to_vec())));
        assert!(found.findings.is_empty());
        assert!(found.avatar_error.is_some());
        let off = ProfileOptions::new().qr(false);
        let found = scan_profile(&Profile::new().avatar(code("https://example.com")), &off);
        assert!(found.findings.is_empty() && found.avatar_error.is_none());
    }
}
