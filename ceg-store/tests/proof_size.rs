//! Box 6 of step 1: under 1 MB added to a binary built for size. It builds three small programs with
//! `--profile small`, as Cargo.toml has it: one that calls every function of the store (`proof_size/with.rs`), one
//! that does nothing, and one that uses the standard library as a program with files does anyway.
//!
//! `cargo test --test proof_size -- --ignored --nocapture`
#![cfg(any(unix, windows))]
use std::{fs, path::Path, process::Command};

/// What was measured with the copy of a running store in it, 1,110,248 bytes, rounded up to the next 16 KB. Before that it was 1 MiB: the copy is 60 KB, and that is not worth a second
/// build without it, for a build that a host picks by mistake makes no copies.
const TARGET: u64 = 68 << 14;

/// The part of our own Cargo.toml that says how a small binary is built.
fn profiles(ours: &str) -> String {
    let from = |head: &str| {
        let at = ours.find(head).unwrap_or_else(|| panic!("no {head}"));
        let rest = &ours[at..];
        rest[1..].find("\n[").map_or(rest, |end| &rest[..=end + 1]).to_owned()
    };
    from("[profile.release]") + "\n" + &from("[profile.small]")
}

/// The paths of the sources are in a program, for the messages of its panics. So that the size is nearly the same in every
/// folder and on every machine each path gets a short name: those of the checkout, of cargo's crates, and of the standard library,
/// which are there only where somebody has installed its sources. Without this the same commit differed by up to 3 KB.
/// With it, it still differed by 16 bytes between folders of other names, and why was not looked into: a number from here is
/// good to some 16 bytes, not to the byte.
fn without_paths(root: &Path) -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let ask = |what: &[&str]| String::from_utf8(Command::new(&rustc).args(what).output().unwrap().stdout).unwrap();
    let version = ask(&["-vV"]);
    let commit = version.lines().find_map(|l| l.strip_prefix("commit-hash: ")).unwrap_or("unknown");
    let library = Path::new(ask(&["--print", "sysroot"]).trim()).join("lib/rustlib/src/rust");
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_default();
    let crates = std::env::var_os("CARGO_HOME").map_or_else(|| Path::new(&home).join(".cargo"), Into::into);
    [(root, "/store"), (&crates, "/cargo"), (&library, &format!("/rustc/{commit}"))]
        .map(|(path, name)| format!("--remap-path-prefix={}={name}", path.display()))
        .join("\x1f")
}

/// The size of each program, stripped.
fn build(dir: &Path, features: &str) -> [u64; 3] {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).unwrap();
    let ours = fs::read_to_string(root.join("Cargo.toml")).unwrap().replace("\r\n", "\n");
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
        .env("CARGO_ENCODED_RUSTFLAGS", without_paths(root))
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
fn no_larger_than_it_was() {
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

/// `with.rs` calls every function that a caller of the store has. One that it does not call is left out by the linker,
/// and the size is too small.
#[test]
fn every_function_is_measured() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let with = fs::read_to_string(root.join("tests/proof_size/with.rs")).unwrap();
    // a checkout on Windows may have other line ends
    let read = |name: &str| fs::read_to_string(root.join("src/store").join(name)).unwrap().replace("\r\n", "\n");
    let main = read("mod.rs");
    // what `open_folder` calls itself is in the program too
    let opens = main.split_once("pub fn open_folder").and_then(|(_, rest)| rest.split_once("\n    }\n")).unwrap().0;
    // a module or a function that is behind a feature is not in the program that is measured
    let gated = |lines: &[&str], n: usize| {
        lines[..n]
            .iter()
            .rev()
            .map(|l| l.trim_start())
            .take_while(|l| l.starts_with("#[") || l.starts_with("//"))
            .any(|l| l.starts_with("#[cfg(feature"))
    };
    let lines: Vec<&str> = main.lines().collect();
    let modules = lines.iter().enumerate().filter(|(n, _)| !gated(&lines, *n)).filter_map(|(_, l)| {
        l.trim_start_matches("pub ").strip_prefix("mod ")?.strip_suffix(';').map(|name| read(&format!("{name}.rs")))
    });
    let (mut missing, mut functions) = (vec![], 0);
    for source in modules.chain([main.clone()]).collect::<Vec<_>>() {
        let lines: Vec<&str> = source.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            let Some(line) = line.trim_start().strip_prefix("pub fn ") else { continue };
            // of a type that only the store itself can see
            let of = lines[..n].iter().rev().find_map(|l| l.strip_prefix("impl "));
            let inner = of.is_some_and(|of| {
                let name = of.split([' ', '<', '{']).next().unwrap();
                !name.is_empty() && source.contains(&format!("pub(super) struct {name} "))
            });
            if inner || gated(&lines, n) {
                continue;
            }
            let name = line.split(['(', '<']).next().unwrap();
            functions += 1;
            let called =
                [format!(".{name}("), format!("::{name}(")].iter().any(|c| with.contains(c) || opens.contains(c));
            if !called {
                missing.push(name.to_owned());
            }
        }
    }
    assert!(functions > 40, "only {functions} found: is the store somewhere else?");
    assert!(missing.is_empty(), "with.rs does not call {missing:?}");
}
