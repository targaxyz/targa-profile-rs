//! Prints what `scan_profile` finds in a profile given as JSON.
//!
//!     cargo run --example show --features serde -- '{"name": "Mike | WhatsApp +1 912 555 0187", "bio": "guaranteed profit"}'

fn main() {
    #[cfg(feature = "serde")]
    {
        use targa_profile::{scan_profile, Profile, ProfileOptions};
        let json = std::env::args().nth(1).unwrap_or_else(|| "{}".into());
        let profile: Profile = match serde_json::from_str(&json) {
            Ok(profile) => profile,
            Err(error) => {
                eprintln!("not a profile: {error}");
                std::process::exit(2);
            }
        };
        let report = scan_profile(&profile, &ProfileOptions::default());
        println!("risk: {}", report.risk);
        for f in &report.findings {
            let text = f.field.as_deref().and_then(|name| profile.field_text(name));
            let written = match (f.span, text) {
                (Some(span), Some(text)) => span.slice(&text).unwrap_or("").to_owned(),
                _ => String::new(),
            };
            let reasons: Vec<&str> = f.reasons.iter().map(|r| r.code.as_str()).collect();
            println!(
                "{:<12} {:<9} {:<16} {:<8} {:?} [{}] {:?}",
                f.field.as_deref().unwrap_or("-"),
                f.kind,
                f.label,
                f.confidence,
                f.value,
                reasons.join(", "),
                written
            );
        }
    }
    #[cfg(not(feature = "serde"))]
    eprintln!("run with --features serde");
}
