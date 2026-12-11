//! Replays the two corpora under `tests/`.
//!
//! `innocent_profiles.json` holds ordinary profiles in five languages:
//! recruiters, artists, crypto developers, financial advisers, businesses
//! that list a phone number, dating profiles of widowers and soldiers. Their
//! risk may be at most `low`. `scam_profiles.json` holds scam profiles of
//! every wording category, many of them disguised, with the categories
//! expected: the share caught may not drop.
//!
//! Both files were written by people who had not seen the rule files. They
//! are plain JSON so that ports to other languages can replay them:
//! `{"id", "lang", "role" | "expect", "profile": {display_name, username,
//! headline, bio, links}}`.
//!
//! `cargo test --test corpus -- --nocapture` prints the rates and every miss.

use serde_json::Value;
use targa_profile::{scan_profile, Profile, ProfileOptions, Protected, Risk};

fn load(name: &str) -> Vec<Value> {
    let path = format!("{}/tests/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect("corpus file");
    serde_json::from_str(&text).expect("corpus is a JSON array")
}

fn profile(entry: &Value) -> Profile {
    let p = &entry["profile"];
    let text = |key: &str| p[key].as_str().map(str::to_owned);
    let mut profile = Profile::new();
    profile.display_name = text("display_name");
    profile.username = text("username");
    profile.headline = text("headline");
    profile.bio = text("bio");
    profile.links = p["links"]
        .as_array()
        .map(|links| links.iter().filter_map(|l| l.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    profile
}

/// A protected list such as a platform might keep: its own brand and the
/// brands scammers copy most.
fn options() -> ProfileOptions {
    ProfileOptions::new().protected(Protected::new([
        "binance",
        "binance.com",
        "coinbase",
        "coinbase.com",
        "paypal",
        "paypal.com",
        "telegram.org",
        "Example Support",
    ]))
}

fn brief(report: &targa_profile::ProfileReport) -> String {
    report
        .findings
        .iter()
        .filter(|f| f.confidence >= targa_profile::Confidence::Medium)
        .map(|f| {
            format!(
                "{}:{}:{}={:?}({})",
                f.field.as_deref().unwrap_or("-"),
                f.kind,
                f.label,
                f.value,
                f.confidence
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The profiles whose risk is medium or high, and the count of each risk.
fn innocent_alarms(name: &str) -> (usize, Vec<String>, [usize; 4]) {
    let entries = load(name);
    let options = options();
    let mut alarms = Vec::new();
    let mut counts = [0; 4];
    for entry in &entries {
        let report = scan_profile(&profile(entry), &options);
        counts[report.risk as usize] += 1;
        if report.risk >= Risk::Medium {
            alarms.push(format!("{} {}: {}", entry["id"], report.risk, brief(&report)));
        }
    }
    println!(
        "{name}: {} profiles, risk none {}, low {}, medium {}, high {}",
        entries.len(),
        counts[0],
        counts[1],
        counts[2],
        counts[3]
    );
    (entries.len(), alarms, counts)
}

/// Profiles whose risk is medium or more, and expected categories found.
fn scam_rates(name: &str) -> (usize, f64, f64, Vec<String>) {
    let entries = load(name);
    let options = options();
    let (mut items, mut caught, mut flagged) = (0, 0, 0);
    let mut missed = Vec::new();
    let mut by_category: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    for entry in &entries {
        let report = scan_profile(&profile(entry), &options);
        let found = report.categories();
        flagged += usize::from(report.risk >= Risk::Medium);
        for expected in entry["expect"].as_array().expect("expect") {
            let expected = expected.as_str().expect("a category");
            items += 1;
            let hit = found.contains(&expected);
            caught += usize::from(hit);
            let slot = by_category.entry(expected.to_owned()).or_default();
            slot.0 += 1;
            slot.1 += usize::from(hit);
            if !hit {
                missed.push(format!(
                    "{} {expected} (risk {}, found {found:?})",
                    entry["id"], report.risk
                ));
            }
        }
    }
    for (category, (all, hit)) in &by_category {
        println!("  {category}: {hit}/{all}");
    }
    let rate = 100.0 * caught as f64 / items as f64;
    let flag_rate = 100.0 * flagged as f64 / entries.len() as f64;
    println!(
        "{name}: {} profiles, {items} expected categories, found {caught} ({rate:.1}%), risk medium or high: {flagged} ({flag_rate:.1}%)",
        entries.len()
    );
    (entries.len(), rate, flag_rate, missed)
}

/// Profiles allowed a medium or high risk, each with the reason.
const KNOWN_ALARMS: &[&str] = &[
    // A marketer who says she does not inflate followers ("不刷粉"), then
    // names the practice again in her bio without a negation, and links her
    // site: the phrase plus a link make it medium.
    "i2-zh-012",
];

fn unexpected(alarms: &[String]) -> Vec<&str> {
    alarms
        .iter()
        .map(String::as_str)
        .filter(|a| !KNOWN_ALARMS.iter().any(|id| a.starts_with(&format!("\"{id}\""))))
        .collect()
}

#[test]
fn innocent_profiles_stay_low() {
    let (profiles, alarms, _) = innocent_alarms("innocent_profiles.json");
    assert!(profiles >= 250, "the corpus must keep at least 250 profiles");
    let unexpected = unexpected(&alarms);
    assert!(unexpected.is_empty(), "false alarms:\n{}", unexpected.join("\n"));
}

#[test]
fn scam_profiles_are_caught() {
    let (profiles, rate, flag_rate, missed) = scam_rates("scam_profiles.json");
    println!("missed:\n{}", missed.join("\n"));
    assert!(profiles >= 250, "the corpus must keep at least 250 profiles");
    assert!(rate >= 95.0, "catch rate fell to {rate:.1}%");
    assert!(flag_rate >= 93.0, "flag rate fell to {flag_rate:.1}%");
}

/// A second pair of files, written after the rules by someone who had seen
/// neither the rules nor the first pair: the honest measure of how the crate
/// does on profiles it was not built around. Its scam profiles were never
/// used to tune the rules. Its honest profiles were, once: the first run
/// raised 10 of 120 to medium or high (people quoting scam phrases to warn
/// against them), which led to the `quoted` and `warning_context` rules;
/// the scam side then went from 50.8% to 50.0%.
#[test]
fn second_corpus() {
    let (profiles, alarms, _) = innocent_alarms("innocent_profiles_2.json");
    println!("medium or high:\n{}", alarms.join("\n"));
    assert!(profiles >= 120, "the corpus must keep at least 120 profiles");
    let unexpected = unexpected(&alarms);
    assert!(unexpected.is_empty(), "false alarms:\n{}", unexpected.join("\n"));
    let (profiles, rate, flag_rate, missed) = scam_rates("scam_profiles_2.json");
    println!("missed:\n{}", missed.join("\n"));
    assert!(profiles >= 120, "the corpus must keep at least 120 profiles");
    assert!(rate >= 50.0, "catch rate fell to {rate:.1}%");
    assert!(flag_rate >= 36.0, "flag rate fell to {flag_rate:.1}%");
}
