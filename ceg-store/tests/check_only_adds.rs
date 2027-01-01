//! No test runs with the features `check` and `mover` off: the crate is its own dev-dependency with them on. So that this hides nothing, the
//! features may only ever add: with one off there is nothing compiled that is not compiled with it on.
use std::{fs, path::Path};

/// The ways to say "only with the feature", without their spaces.
const ADDS: [&str; 3] = [
    "#[cfg(feature=\"check\")]",
    "#[cfg(all(feature=\"redb\",feature=\"check\",any(unix,windows)))]",
    "#[cfg(feature=\"mover\")]",
];
/// The tool's one `main` that says how to build it, and what must stand there.
const NO_TOOL: &str = "#[cfg(not(all(feature=\"redb\",feature=\"check\",any(unix,windows))))]fnmain(){eprintln!(";

/// What is wrong in a source file. Every word `feature =` must be followed by a name we know, so that no other spelling of
/// `check` goes by, and `check` stands only in the ways above.
fn wrong(path: &str, source: &str) -> Vec<String> {
    let text: String = source.chars().filter(|c| !c.is_whitespace()).collect();
    let (mut wrong, mut no_tool) = (vec![], 0);
    for (at, _) in text.match_indices("feature=") {
        let rest = &text[at + 8..];
        if ["\"redb\"", "\"mistakes\""].iter().any(|name| rest.starts_with(name)) {
            continue;
        }
        let within = |form: &str| {
            form.match_indices("feature=")
                .any(|(i, _)| at.checked_sub(i).and_then(|from| text.get(from..)).is_some_and(|t| t.starts_with(form)))
        };
        if path.ends_with("bin/ceg-store/main.rs") && within(NO_TOOL) {
            no_tool += 1;
        } else if !ADDS.iter().any(|form| within(form)) {
            wrong.push(format!("{path}: {}", text[at.saturating_sub(30)..].chars().take(90).collect::<String>()));
        }
    }
    if no_tool > 1 {
        wrong.push(format!("{path}: more than one `main` without the tool"));
    }
    wrong
}

fn sources(at: &Path, found: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(at).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push((path.to_str().unwrap().replace('\\', "/"), fs::read_to_string(&path).unwrap()));
        }
    }
}

#[test]
fn nothing_is_there_only_without_it() {
    let mut all = vec![];
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    for (feature, least) in [("check", 4), ("mover", 1)] {
        let named = format!("feature = \"{feature}\"");
        let uses = all.iter().filter(|(_, s)| s.contains(&named)).count();
        assert!(uses >= least, "it looks in the wrong place: {uses} of {} files name `{feature}`", all.len());
    }
    let wrong: Vec<_> = all.iter().flat_map(|(path, source)| wrong(path, source)).collect();
    assert!(
        wrong.is_empty(),
        "compiled only when a feature is off, or not known to be harmless:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn it_sees_every_spelling() {
    for good in ["#[cfg(feature = \"check\")] fn a() {}", "#[cfg(not(feature = \"redb\"))] fn a() {}"] {
        assert!(wrong("src/a.rs", good).is_empty(), "{good}");
    }
    let bad = [
        "#[cfg(not(feature = \"check\"))] fn a() {}",
        "#[cfg(\n    not( feature=\"check\" )\n)] fn a() {}",
        "#[cfg(not(any(feature = \"check\", unix)))] fn a() {}",
        "#[cfg(all(unix, not(feature = r\"check\")))] fn a() {}",
        "#[cfg(not(feature = /* the */ \"check\"))] fn a() {}",
        "#[cfg_attr(not(feature = \"check\"), inline)] fn a() {}",
        "if cfg!(feature = \"check\") { a() } else { b() }",
        "#![cfg(not(feature = \"check\"))]",
        "#[cfg(not(all(feature = \"redb\", feature = \"check\", any(unix, windows))))] fn main() { eprintln!(\"\") }",
    ];
    for bad in bad {
        // each of them for every feature that only adds, and for a name that nobody knows
        for name in ["check", "mover", "no-such"] {
            let bad = bad.replace("check", name);
            assert!(!wrong("src/a.rs", &bad).is_empty(), "{bad}");
        }
    }
    assert!(wrong("src/a.rs", "#[cfg(feature = \"mover\")] fn a() {}").is_empty());
    assert!(!wrong("src/a.rs", "#[cfg(feature = \"no-such\")] fn a() {}").is_empty());
}
