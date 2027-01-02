//! SQLite's answers of the chance tests, kept as files, so that the comparison outlives SQLite's services.
//!
//! Until the cut of SQL (64.0.0) a chance test makes its calls on SQLite's service and on the new store, and compares. The
//! module keeps SQLite's answers in `tests/answers/<service>/<seed>.gz`, and compares the new store with them, always. At the
//! cut SQLite's services go and only the comparison with the files stays. Lines that go then carry the word `AT-THE-CUT`.
//!
//! **Use, in a test:** `let mut answers = Answers::open("tasks", seed, steps);`, then after each step
//! `answers.check(n, &call, &sqlite_answer, &store_answer);`, at the end `answers.finish();`. A call and an answer are anything
//! that is `Serialize`. An error is kept as its kind, by whoever builds the answer.
//!
//! **Recording** is on only with `CIRIS_PERSIST_WRITE_ANSWERS=1`: then `check` keeps SQLite's answer and `finish` writes the
//! file. Without the variable nothing is written, ever. **Comparing** is the default: the store's answer against the file's.
//! A missing file, another number of steps, a call that the generator makes otherwise (its hash is in the file), and an answer
//! that differs all fail, with the seed, the step, the call, what the file says and what the store said.
//!
//! **How the files are made, again:** run the chance tests of the service on a tree that still has SQLite, with
//! `CIRIS_PERSIST_WRITE_ANSWERS=1`, and commit the files. A changed generator (another call, another number of steps) must
//! fail the test and say so, never write new files in silence: writing happens only with the variable, and comparing, the
//! default, refuses a file whose call hashes or step count differ. (`tests/answers_module.rs` and a planted change in the
//! generator show it.) Once SQLite is gone the files cannot be made again; a change to a generator then means new
//! expectations written by hand.
//!
//! **File:** gzip of JSON lines: one header line, then one line for each step: `<n> <hash of the call> <answer as JSON>`.
//! Answers are JSON, so a field that an answer type gets later does not make a file useless: its name goes into
//! [`NOT_IN_FILES`], and it is left out of what the store says and of the calls' hashes.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Names of fields that the recordings do not have, at any depth. Add a field's name here when an answer or call type gets
/// one after the recording. It is left out of the store's answers and of the calls before they are compared or hashed.
pub const NOT_IN_FILES: &[&str] = &[];

/// Is this run the one that writes the files?
pub fn recording() -> bool {
    std::env::var("CIRIS_PERSIST_WRITE_ANSWERS").as_deref() == Ok("1")
}

/// The folder of a service's files.
pub fn folder(service: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/answers")
        .join(service)
}

fn strip(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| !NOT_IN_FILES.contains(&key.as_str()));
            map.values_mut().for_each(strip);
        }
        Value::Array(items) => items.iter_mut().for_each(strip),
        _ => {}
    }
}

fn json_of(thing: &impl Serialize) -> Value {
    let mut value = serde_json::to_value(thing).expect("a call or an answer is JSON");
    strip(&mut value);
    value
}

fn hash_of(call: &Value) -> String {
    let text = serde_json::to_string(call).unwrap();
    hex::encode(&Sha256::digest(text.as_bytes())[..8])
}

/// One seed's answers of one service.
pub struct Answers {
    service: &'static str,
    seed: u64,
    steps: usize,
    path: PathBuf,
    /// The lines that are being written, when recording.
    record: Option<Vec<String>>,
    /// What the file says: the step, the hash of its call, the answer.
    file: Vec<(usize, String, Value)>,
}

impl Answers {
    /// The answers of `seed`, with `steps` steps, in the service's folder.
    pub fn open(service: &'static str, seed: u64, steps: usize) -> Answers {
        let path = folder(service).join(format!("{seed:016x}.gz"));
        Answers::open_at(service, seed, steps, path, recording())
    }

    /// The same at a path of the caller's, and recording or not as told (for the module's own tests).
    pub fn open_at(
        service: &'static str,
        seed: u64,
        steps: usize,
        path: PathBuf,
        recording: bool,
    ) -> Answers {
        let mut answers = Answers {
            service,
            seed,
            steps,
            path,
            record: None,
            file: vec![],
        };
        if recording {
            answers.record = Some(vec![]);
        } else {
            answers.file = answers.read();
        }
        answers
    }

    fn read(&self) -> Vec<(usize, String, Value)> {
        let bytes = std::fs::read(&self.path).unwrap_or_else(|e| {
            panic!(
                "no answers of {} for seed {:#x} at {}: {e}. Record them with CIRIS_PERSIST_WRITE_ANSWERS=1 while SQLite is there",
                self.service,
                self.seed,
                self.path.display()
            )
        });
        let mut text = String::new();
        GzDecoder::new(&bytes[..])
            .read_to_string(&mut text)
            .unwrap_or_else(|e| panic!("{}: not gzip: {e}", self.path.display()));
        let mut lines = text.lines();
        let header: Value = serde_json::from_str(lines.next().unwrap_or("null"))
            .unwrap_or_else(|e| panic!("{}: no header: {e}", self.path.display()));
        assert_eq!(
            (header["service"].as_str(), header["seed"].as_u64(), header["steps"].as_u64()),
            (Some(self.service), Some(self.seed), Some(self.steps as u64)),
            "{}: the file is of another service, seed or number of steps than the test: the generator changed",
            self.path.display()
        );
        lines
            .map(|line| {
                let mut parts = line.splitn(3, ' ');
                let n = parts.next().and_then(|n| n.parse().ok());
                let (hash, answer) = (parts.next(), parts.next());
                match (n, hash, answer.map(serde_json::from_str::<Value>)) {
                    (Some(n), Some(hash), Some(Ok(answer))) => (n, hash.to_owned(), answer),
                    _ => panic!("{}: a line that is no step: {line}", self.path.display()),
                }
            })
            .collect()
    }

    /// One step: `call` is what was asked, `sqlite` what SQLite said, `store` what the new store said.
    /// Recording keeps SQLite's; comparing checks the store's against the file.
    pub fn check(
        &mut self,
        n: usize,
        call: &impl Serialize,
        sqlite: &impl Serialize,
        store: &impl Serialize,
    ) {
        let call = json_of(call);
        let hash = hash_of(&call);
        if let Some(lines) = &mut self.record {
            let answer = serde_json::to_string(&json_of(sqlite)).unwrap();
            lines.push(format!("{n} {hash} {answer}"));
            return;
        }
        let Some((file_n, file_hash, file_answer)) = self.file.get(n) else {
            panic!(
                "seed {:#x}, step {n}: the file has only {} steps, and the test makes more: the generator changed",
                self.seed,
                self.file.len()
            );
        };
        assert!(
            *file_n == n && *file_hash == hash,
            "seed {:#x}, step {n}: the generator makes another call than the one recorded (call now: {call}): the files are of another generator",
            self.seed
        );
        let store = json_of(store);
        assert!(
            *file_answer == store,
            "seed {:#x}, step {n}, call {call}:\n  the file says  {file_answer}\n  the store says {store}",
            self.seed
        );
    }

    /// The end of the seed: write the file when recording, or check that every step of the file was met.
    pub fn finish(self) {
        if let Some(lines) = self.record {
            assert_eq!(lines.len(), self.steps, "{} steps recorded", lines.len());
            let header = serde_json::json!({
                "service": self.service,
                "seed": self.seed,
                "steps": self.steps,
                "of": "SQLite answers, 63.11.0",
            });
            let mut text = format!("{header}\n");
            for line in &lines {
                text.push_str(line);
                text.push('\n');
            }
            std::fs::create_dir_all(self.path.parent().unwrap()).unwrap();
            let mut packed = GzEncoder::new(vec![], Compression::best());
            packed.write_all(text.as_bytes()).unwrap();
            std::fs::write(&self.path, packed.finish().unwrap()).unwrap();
            return;
        }
        assert_eq!(
            self.file.len(),
            self.steps,
            "seed {:#x}: the file has {} steps and the test {}: the generator changed",
            self.seed,
            self.file.len(),
            self.steps
        );
    }
}
