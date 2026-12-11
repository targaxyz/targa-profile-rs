//! Lists the wording rule files under `data/wording/` so that the crate
//! embeds every one of them, and checks them: a mistake in a rule file fails
//! the build with the file and the phrase, before any test runs. Adding a
//! language is adding a file.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

#[path = "src/json.rs"]
mod json;
#[path = "src/rules.rs"]
mod rules;
#[path = "src/token.rs"]
mod token;

fn main() {
    let root = env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let data = Path::new(&root).join("data").join("wording");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/json.rs");
    println!("cargo:rerun-if-changed=src/rules.rs");
    println!("cargo:rerun-if-changed=src/token.rs");
    println!("cargo:rerun-if-changed=data/wording");

    let mut names = Vec::new();
    let entries = fs::read_dir(&data).unwrap_or_else(|e| panic!("cannot read {}: {e}", data.display()));
    for entry in entries {
        let name = entry
            .expect("readable directory entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name.ends_with(".json") {
            names.push(name);
        }
    }
    names.sort();

    let mut contents = Vec::new();
    let mut code = String::from("&[\n");
    for name in &names {
        let path = data.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        contents.push(fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display())));
        writeln!(code, "    ({name:?}, include_str!({:?})),", path.display().to_string()).expect("write to a string");
    }
    code.push_str("]\n");

    let files: Vec<(&str, &str)> = names
        .iter()
        .map(String::as_str)
        .zip(contents.iter().map(String::as_str))
        .collect();
    if let Err(error) = rules::Rules::load(&files, &|word: &str| word.to_lowercase()) {
        panic!("wording rule error: {error}");
    }

    let out = env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    fs::write(Path::new(&out).join("wording_files.rs"), code).expect("write the file list");
}
