//! Box 6 of step 1: under 1 MB added to a binary built for size. It builds three small programs with
//! `--profile small`, as Cargo.toml has it: one that calls every function of the store (`proof_size/with.rs`), one
//! that does nothing, and one that uses the standard library as a program with files does anyway.
//!
//! `cargo test --test proof_size -- --ignored --nocapture`
#![cfg(any(unix, windows))]
use std::{fs, path::Path, process::Command};

const TARGET: u64 = 1 << 20;

/// The part of our own Cargo.toml that says how a small binary is built.
fn profiles(ours: &str) -> String {
    let from = |head: &str| {
        let at = ours.find(head).unwrap_or_else(|| panic!("no {head}"));
        let rest = &ours[at..];
        rest[1..].find("\n[").map_or(rest, |end| &rest[..=end + 1]).to_owned()
    };
    from("[profile.release]") + "\n" + &from("[profile.small]")
}

/// The size of each program, stripped.
fn build(dir: &Path, features: &str) -> [u64; 3] {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).unwrap();
    let ours = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let bin =
        |name| format!("[[bin]]\nname = {name:?}\npath = {:?}\n", root.join(format!("tests/proof_size/{name}.rs")));
    let toml = format!(
        "[workspace]\n[package]\nname = \"ceg-size\"\nversion = \"0.0.0\"\nedition = \"2021\"\n{}{}{}\
         [dependencies]\nceg-store = {{ path = {root:?}, {features} }}\n{}",
        bin("with"),
        bin("without"),
        bin("host"),
        profiles(&ours),
    );
    fs::write(dir.join("Cargo.toml"), toml).unwrap();
    // the same versions as here
    fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let done = Command::new(cargo)
        .args(["build", "--profile", "small", "--target-dir", "target"])
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(done.success());
    ["with", "without", "host"].map(|name| {
        let file = dir.join("target/small").join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        fs::metadata(file).unwrap().len()
    })
}

#[test]
#[ignore = "builds everything again for size: a minute"]
fn under_one_megabyte() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("proof-size");
    let [with, without, host] = build(&dir, "");
    println!("with the store {with}, without {without}, a program with files {host} bytes");
    println!(
        "the store adds {} KB to nothing, {} KB to a program with files",
        (with - without) >> 10,
        (with - host) >> 10
    );
    assert!(with - without < TARGET, "{} bytes", with - without);
}
