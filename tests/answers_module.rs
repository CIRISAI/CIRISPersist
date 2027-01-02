//! The module that keeps SQLite's answers as files (`tests/common/answers.rs`) can fail: a changed answer, a changed
//! generator, a missing file and a changed number of steps are each red, and name the seed, the step and the call.
#[path = "common/answers.rs"]
mod answers;

use answers::Answers;
use serde_json::json;

fn recorded(folder: &std::path::Path) -> std::path::PathBuf {
    let path = folder.join("seed.gz");
    let mut keep = Answers::open_at("demo", 7, 3, path.clone(), true);
    for n in 0..3 {
        keep.check(
            n,
            &json!({"ask": n}),
            &json!({"said": n * 10}),
            &json!("not used"),
        );
    }
    keep.finish();
    path
}

fn compare(
    path: &std::path::Path,
    steps: usize,
    asks: impl Fn(usize) -> i64,
    says: impl Fn(usize) -> i64,
) {
    let mut now = Answers::open_at("demo", 7, steps, path.to_owned(), false);
    for n in 0..steps {
        now.check(
            n,
            &json!({"ask": asks(n)}),
            &json!("not used"),
            &json!({"said": says(n)}),
        );
    }
    now.finish();
}

#[test]
fn what_was_recorded_is_met() {
    let folder = tempfile::tempdir().unwrap();
    let path = recorded(folder.path());
    compare(&path, 3, |n| n as i64, |n| n as i64 * 10);
}

#[test]
#[should_panic(expected = "the file says")]
fn a_changed_answer_is_red_and_says_what_each_side_said() {
    let folder = tempfile::tempdir().unwrap();
    let path = recorded(folder.path());
    compare(
        &path,
        3,
        |n| n as i64,
        |n| if n == 1 { 99 } else { n as i64 * 10 },
    );
}

#[test]
#[should_panic(expected = "another call")]
fn a_changed_generator_is_red_before_any_answer_is_compared() {
    let folder = tempfile::tempdir().unwrap();
    let path = recorded(folder.path());
    compare(
        &path,
        3,
        |n| if n == 2 { 5 } else { n as i64 },
        |n| n as i64 * 10,
    );
}

#[test]
#[should_panic(expected = "generator changed")]
fn another_number_of_steps_is_red() {
    let folder = tempfile::tempdir().unwrap();
    let path = recorded(folder.path());
    compare(&path, 4, |n| n as i64, |n| n as i64 * 10);
}

#[test]
#[should_panic(expected = "no answers of demo")]
fn a_missing_file_is_red_and_never_skipped() {
    let folder = tempfile::tempdir().unwrap();
    compare(
        &folder.path().join("gone.gz"),
        3,
        |n| n as i64,
        |n| n as i64 * 10,
    );
}

#[test]
#[should_panic(expected = "the file says")]
fn an_answer_edited_in_the_file_is_red() {
    use std::io::{Read, Write};
    let folder = tempfile::tempdir().unwrap();
    let path = recorded(folder.path());
    let mut text = String::new();
    flate2::read::GzDecoder::new(&std::fs::read(&path).unwrap()[..])
        .read_to_string(&mut text)
        .unwrap();
    let text = text.replace("{\"said\":10}", "{\"said\":11}");
    let mut packed = flate2::write::GzEncoder::new(vec![], flate2::Compression::best());
    packed.write_all(text.as_bytes()).unwrap();
    std::fs::write(&path, packed.finish().unwrap()).unwrap();
    compare(&path, 3, |n| n as i64, |n| n as i64 * 10);
}
