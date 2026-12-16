//! v63.1.0 -- from disk: **link material is never record content.**
//!
//! CIRISVerify 24.1 adds link modules (a link's cryptography and a link's key
//! slot) behind a `link` feature. A link's keys are not rows and never become
//! one: Persist does not enable the feature and never names what it adds. Two
//! readings, both red on a line that crosses:
//!
//! - `Cargo.toml` enables the `link` feature on any `ciris-*` dependency, or
//!   forwards it (`"<dep>/link"`).
//! - A file under `src/` names a link module's path, `link_slot`, or an item of
//!   either (a path, a `use` group, a `Link*` type), in production or test
//!   code. Comments and string literals are blanked first, so a mention is not
//!   a use.
//!
//! Like the other from-disk gates it reads the tree as it is on disk.

use std::path::PathBuf;

use super::pool_checkout_gate::{blank, rust_files};

/// The crates whose link modules are named, as `use` roots.
const ROOTS: [&str; 2] = ["ciris_crypto", "ciris_keyring"];

/// The 1-based lines of `code` (comments and strings already blanked) that
/// name link material.
fn names_link_material(code: &str) -> Vec<usize> {
    // Whitespace removed, with each kept byte's line.
    let mut flat = String::with_capacity(code.len());
    let mut lines = Vec::with_capacity(code.len());
    let mut line = 1usize;
    for c in code.chars() {
        if c == '\n' {
            line += 1;
        }
        if !c.is_whitespace() {
            flat.push(c);
            lines.push(line);
        }
    }
    let at_line = |i: usize| lines[i.min(lines.len().saturating_sub(1))];
    let mut hits = Vec::new();
    // The link key slot, wherever it is named.
    let mut from = 0;
    while let Some(p) = flat[from..].find("link_slot") {
        hits.push(at_line(from + p));
        from += p + "link_slot".len();
    }
    // A path segment `::link` on any root (an alias of the crate included:
    // `use ciris_crypto as x; x::link::K`), the segment ending there.
    let mut from = 0;
    while let Some(p) = flat[from..].find("::link") {
        let end = from + p + "::link".len();
        let next = flat[end..].chars().next();
        if !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
            hits.push(at_line(from + p));
        }
        from = end;
    }
    for root in ROOTS {
        // The crate under another name hides every path from the readings
        // above: the alias is itself the mention.
        for alias in [format!("{root}as"), format!("externcrate{root}as")] {
            let mut from = 0;
            while let Some(p) = flat[from..].find(&alias) {
                hits.push(at_line(from + p));
                from += p + alias.len();
            }
        }
        // A path into a link module or a `Link*` item of the crate.
        for tail in ["::link", "::Link"] {
            let pat = format!("{root}{tail}");
            let mut from = 0;
            while let Some(p) = flat[from..].find(&pat) {
                hits.push(at_line(from + p));
                from += p + pat.len();
            }
        }
        // A `use` group: `root::{a, link::X, Link}`.
        let open = format!("{root}::{{");
        let mut from = 0;
        while let Some(p) = flat[from..].find(&open) {
            let start = from + p + open.len();
            let mut depth = 1usize;
            let mut end = start;
            for (k, c) in flat[start..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = start + k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let named = flat[start..end]
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|t| t == "link" || t.starts_with("Link"));
            if named {
                hits.push(at_line(from + p));
            }
            from = start;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    hits
}

/// The dependency entries of a `Cargo.toml` (comments cut): an inline entry
/// joined over its lines, or a `[dependencies.<name>]` table, each with the
/// text that spells it, whitespace removed.
fn dependency_entries(toml: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut open = String::new();
    let mut balance = 0i32;
    let mut table: Option<String> = None;
    for raw in toml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if balance == 0 && line.starts_with('[') {
            if let Some(t) = table.take() {
                entries.push(t);
            }
            let is_dep_table = line.contains("dependencies.")
                && line
                    .rsplit('.')
                    .next()
                    .is_some_and(|n| n.trim_matches([']', '"', '\'', ' ']).starts_with("ciris"));
            if is_dep_table {
                table = Some(line.chars().filter(|c| !c.is_whitespace()).collect());
            }
            continue;
        }
        let flat: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(t) = table.as_mut() {
            t.push_str(&flat);
            continue;
        }
        for c in line.chars() {
            match c {
                '{' | '[' => balance += 1,
                '}' | ']' => balance -= 1,
                _ => {}
            }
        }
        open.push_str(&flat);
        if balance <= 0 {
            balance = 0;
            entries.push(std::mem::take(&mut open));
        }
    }
    if let Some(t) = table.take() {
        entries.push(t);
    }
    entries
}

/// The entries of `toml` that enable or forward the `link` feature: a
/// `ciris-*` dependency (by key, or by `package =`) listing `"link"`, or any
/// entry forwarding `"<dep>/link"`.
fn enables_link(toml: &str) -> Vec<String> {
    dependency_entries(toml)
        .into_iter()
        .filter(|e| {
            let ciris = e.starts_with("ciris")
                || e.starts_with("[dependencies.ciris")
                || e.contains("package=\"ciris")
                || e.contains("dependencies.ciris");
            let lists = e.contains("\"link\"") || e.contains("'link'");
            let forwards = e.contains("/link\"") || e.contains("/link'");
            (ciris && lists) || forwards
        })
        .collect()
}

#[test]
fn cargo_toml_never_enables_link_material() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let toml = std::fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let seen = dependency_entries(&toml)
        .iter()
        .filter(|e| e.starts_with("ciris-crypto") || e.starts_with("ciris-keyring"))
        .count();
    assert!(
        seen > 0,
        "the scan reached no ciris-crypto or ciris-keyring entry: it would pass vacuously"
    );
    let bad = enables_link(&toml);
    assert!(
        bad.is_empty(),
        "Cargo.toml enables the `link` feature (link material is never record content): {bad:?}"
    );
}

#[test]
fn src_never_names_link_material() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();
    assert!(
        files.len() > 200,
        "the scan reached {} files under src/: it would pass vacuously",
        files.len()
    );
    let mut offenders = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("read a source file");
        for line in names_link_material(&blank(&text)) {
            offenders.push(format!(
                "{}:{line}",
                path.strip_prefix(&root).expect("under root").display()
            ));
        }
    }
    assert!(
        offenders.is_empty(),
        "link material is never record content; named at {offenders:?}"
    );
}

/// The matchers can fail: each spelling is read red, a mention is not.
#[test]
fn the_matchers_read_each_spelling_red() {
    let red = |src: &str| !names_link_material(&blank(src)).is_empty();
    assert!(red("use ciris_crypto::link::LinkKey;"));
    assert!(red("use ciris_keyring :: link :: Slot;"));
    assert!(red("let s: ciris_keyring::link_slot::Slot;"));
    assert!(red("use ciris_keyring::{Signer, link_slot};"));
    assert!(red("use ciris_crypto::{composite, link::Kdf};"));
    assert!(red("use ciris_crypto::{composite, link};"));
    assert!(red("use ciris_crypto::{composite, LinkKey};"));
    assert!(red("fn f(x: ciris_crypto::LinkKey) {}"));
    // A crate alias, then the link path or slot through it.
    assert!(red("use ciris_crypto as x;"));
    assert!(red("use ciris_keyring as kr; fn f(s: kr::link::Slot) {}"));
    assert!(red("use some_alias::link::Kdf;"));
    assert!(red("use x::{self, link};") || red("use ciris_crypto as x; x::link;"));
    assert!(red("extern crate ciris_keyring as k;"));
    assert!(!red("let n = crate::ask::seats::linked_keys(a);"));
    assert!(!red("crate::federation::Error::link_not_held(op, m)"));
    assert!(!red("// ciris_crypto::link::LinkKey"));
    assert!(!red("let s = \"ciris_keyring::link_slot\";"));
    assert!(!red("use ciris_crypto::{composite, hybrid};"));
    assert!(!red("let linked = 1; // nothing here"));

    let on = "[dependencies]\nciris-crypto = { git = \"x\", features = [\"link\"] }\n";
    assert_eq!(enables_link(on).len(), 1);
    let multi =
        "[dependencies]\nciris-keyring = { git = \"x\",\n  features = [\n    \"link\",\n  ] }\n";
    assert_eq!(enables_link(multi).len(), 1);
    let table = "[dependencies.ciris-crypto]\ngit = \"x\"\nfeatures = [\"link\"]\n";
    assert_eq!(enables_link(table).len(), 1);
    let renamed = "[dependencies]\nk5 = { package = \"ciris-crypto\", features = [\"link\"] }\n";
    assert_eq!(enables_link(renamed).len(), 1);
    let forwarded = "[features]\nlinks = [\"ciris-keyring/link\"]\n";
    assert_eq!(enables_link(forwarded).len(), 1);
    let single = "[dependencies]\nciris-crypto = { git = 'x', features = ['link'] }\n";
    assert_eq!(enables_link(single).len(), 1);
    let single_fwd = "[features]\nlinks = ['ciris-keyring/link']\n";
    assert_eq!(enables_link(single_fwd).len(), 1);
    let off = "[dependencies]\nciris-crypto = { git = \"x\", features = [\"hybrid\"] }\n# features = [\"link\"]\n";
    assert!(enables_link(off).is_empty());
}
