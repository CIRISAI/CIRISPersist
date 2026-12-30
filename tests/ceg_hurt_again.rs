//! **Hurt, an open that is stopped, hurt again, opened** (CIRISPersist#1389). What an open writes down of a loss is true when it is written. If the
//! power goes under that open and more is lost before the next, the next one must not take the second loss for the first.
//!
//! What the store answers is compared with what was PUT, and with no other open of the store: each thing is there as it was put, or it reads as
//! damaged, or the host is told that it is lost or may be. One exception, and it is counted: where this test itself took away the file that
//! says so (`statements-lost`, `facts-lost`), nothing tells any more.
#![cfg(feature = "ceg-under-test")]

use ceg_store::sim::{Disk, Rng, SimFiles};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::FederationDirectory as _;
use ciris_persist::store::ceg::on_sim::{put_disk, take_disk};
use ciris_persist::store::ceg::{shifted, CegBackend};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use std::collections::BTreeMap;

const ME: &str = "urn:ietf:params:oauth:ckt:sha-256:me";
const SPACE: &str = "ROUTES";
/// Kinds of disk behind each operation: 0 has nothing that was not synced, 1 has all of it, the others a mix.
const VARIANTS: u64 = 4;

/// What was put: this device's facts, and statements by their id.
#[derive(Default)]
struct Was {
    facts: BTreeMap<Vec<u8>, Vec<u8>>,
    statements: BTreeMap<[u8; 32], Vec<u8>>,
}

struct Open(CegBackend, String);

async fn open(files: &SimFiles) -> Open {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let place = format!("a-disk-hurt-again-{n}");
    put_disk(&place, files);
    Open(
        CegBackend::open(place.clone()).await.expect("it opens"),
        place,
    )
}

impl Drop for Open {
    fn drop(&mut self) {
        take_disk(&self.1);
    }
}

fn statement(n: u64) -> Vec<u8> {
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[2; 32], &[3; 32]);
    let text = |s: &str| Value::Text(s.to_owned());
    let payload = Value::Map(vec![
        (text("asserted_at"), Value::Uint(1_000 + n)),
        (text("author"), text(ME)),
    ]);
    let bytes = sign_row_statement(&key, ME, ME, "scores", "chat:general", &payload, vec![]);
    bytes.expect("signed")
}

/// A store with facts, some of them written twice, and statements.
/// `made_again`: the next open makes the index again.
async fn made(made_again: bool) -> (Was, Disk) {
    let mut was = Was::default();
    let files = SimFiles::new().deletes_are_safe();
    let ceg = open(&files).await;
    for n in 0..80_u8 {
        // the first ones once more, with another value
        let (key, value) = (vec![b'k', n % 60], vec![n; 400]);
        let put = ceg.0.for_tests().put_fact(SPACE, &key, &value).await;
        put.expect("a fact");
        was.facts.insert(key, value);
        if n % 4 == 0 {
            let bytes = statement(n.into());
            let row = decode_statement(&bytes).expect("decodes");
            ceg.0.put_edition2_statement(&row).await.expect("a row");
            was.statements.insert(row.statement_id, bytes);
        }
    }
    if made_again {
        ceg.0.for_tests().next_open_makes_the_index_again();
    }
    drop(ceg);
    (was, files.disk())
}

/// What is not there as it was put, and what of that nobody is told.
#[derive(Debug, Default)]
struct Found {
    facts: usize,
    statements: usize,
    /// Of those, told by their names, while the store is sure that no other is lost.
    by_name: usize,
    silent: Vec<String>,
}

async fn compared(was: &Was, disk: &Disk) -> Found {
    let files = SimFiles::from_disk(disk.clone(), false).deletes_are_safe();
    let mut found = Found::default();
    // the open that finds it, and one after it
    for which in ["first", "second"] {
        let ceg = open(&files).await;
        let mut gone = vec![];
        for (key, value) in &was.facts {
            match ceg.0.for_tests().fact(SPACE, key).await {
                Ok(Some(v)) if v == *value => {}
                // it says so itself
                Err(_) => found.facts += 1,
                Ok(other) => {
                    found.facts += 1;
                    let named = other.map_or("gone", |_| "an old value");
                    gone.push((true, key.clone(), named));
                }
            }
        }
        for (id, bytes) in &was.statements {
            match ceg.0.edition2_statement(id).await {
                Ok(Some(b)) if b == *bytes => {}
                Err(_) => found.statements += 1,
                Ok(_) => {
                    found.statements += 1;
                    gone.push((false, id.to_vec(), "gone"));
                }
            }
        }
        let lost = ceg.0.everything_lost().await.expect("a look");
        for (fact, key, how) in gone {
            let sure = if fact {
                !lost.records_lost
            } else {
                !lost.statements_lost
            };
            let told = match fact {
                true => lost.records_lost || lost.facts.iter().any(|(_, k)| *k == key),
                false => lost.statements_lost || lost.statements.iter().any(|s| s[..] == key[..]),
            };
            found.by_name += usize::from(told && sure);
            if !told {
                let kind = if fact { "fact" } else { "statement" };
                let key = hex::encode(&key);
                found
                    .silent
                    .push(format!("{which} open: {kind} {key} {how}"));
            }
        }
    }
    found
}

/// What happens to a file at a place.
#[derive(Clone, Copy, Debug)]
enum Hurt {
    Bit,
    /// Some hundred bytes are zero: a record or two.
    Stretch,
    /// All behind it is zero.
    Tail,
    /// The file is gone.
    Gone,
}

fn hurt(disk: &Disk, file: &str, at: usize, how: Hurt) -> Disk {
    let mut disk = disk.clone();
    if matches!(how, Hurt::Gone) {
        disk.0.remove(file);
        return disk;
    }
    let mut bytes = disk.0.get(file).expect("the file").to_vec();
    let to = match how {
        Hurt::Stretch => bytes.len().min(at + 300),
        _ => bytes.len(),
    };
    match how {
        _ if bytes.len() <= at => {}
        Hurt::Bit => bytes[at] ^= 8,
        _ => bytes[at..to].fill(0),
    }
    disk.0.insert(file.into(), std::sync::Arc::new(bytes));
    disk
}

/// Mostly one bit, and now and then more.
fn how(draw: &mut Rng) -> Hurt {
    match draw.below(8) {
        0 => Hurt::Gone,
        1 | 2 => Hurt::Tail,
        3 | 4 => Hurt::Stretch,
        _ => Hurt::Bit,
    }
}

#[tokio::test]
async fn what_is_lost_after_an_open_was_stopped_is_told() {
    // small files, so that there are some of each log, and one can go whole
    std::env::set_var("CIRIS_CEG_SEGMENTS", "32768,8192");
    let (was, sound) = made(false).await;
    let (was_too, to_make_again) = made(true).await;
    assert_eq!(
        (&was.facts, &was.statements),
        (&was_too.facts, &was_too.statements)
    );
    let of = |log: &str| {
        let files = sound.0.keys().filter(|f| f.starts_with(log));
        files.cloned().collect::<Vec<String>>()
    };
    let (own, log) = (of("own-0"), of("log-0"));
    // the notes beside the logs
    let is_note = |f: &&String| {
        !["own-0", "log-0", "index", "reserve"]
            .iter()
            .any(|n| f.starts_with(n))
            && !f.contains('/')
    };
    println!("files: {:?}", sound.0.keys());
    assert!(own.len() > 3 && log.len() > 2, "{own:?} {log:?}");
    let none = compared(&was, &sound).await;
    assert_eq!((none.facts, none.statements), (0, 0), "{none:?}");

    // `end`: behind this nothing was ever written in the file
    let end = |disk: &Disk, file: &str| {
        let bytes = disk.0.get(file).expect("the file");
        if bytes.len() <= 1024 {
            return bytes.len();
        }
        bytes.iter().rposition(|b| *b != 0).map_or(0, |at| at + 1)
    };
    let mut draw = Rng(shifted(1389));
    let place = |draw: &mut Rng, end: usize| {
        end.min(1024) + draw.below(end.saturating_sub(1024) as u64) as usize
    };
    let (mut disks, mut two, mut facts, mut statements, mut by_name) = (0, 0, 0, 0, 0);
    let mut untold = 0;
    let mut silent = vec![];
    for scene in 0..12 {
        // the index with both, gone before the first hurt, or gone with the second
        let index_goes = scene % 3;
        // every other one is to make its index again, and is stopped under that
        let mut disk = if scene % 2 == 0 {
            &sound
        } else {
            &to_make_again
        }
        .clone();
        if index_goes == 1 {
            disk.0.remove("index").expect("an index");
        }
        // mostly in this device's facts
        let some_file = |draw: &mut Rng| {
            let of = if draw.below(4) == 0 { &log } else { &own };
            of[draw.below(of.len() as u64) as usize].clone()
        };
        let first_file = &some_file(&mut draw);
        let first = place(&mut draw, end(&disk, first_file));
        let first_how = how(&mut draw);
        let disk = hurt(&disk, first_file, first, first_how);
        let by_the_first = compared(&was, &disk).await;
        silent.extend(by_the_first.silent);

        // the open that finds it, stopped behind each of its operations
        let files = SimFiles::from_disk(disk, true).deletes_are_safe();
        drop(open(&files).await);
        let record = files.record();
        let mut seen: Vec<Disk> = vec![];
        for operation in 0..=files.operations() as usize {
            for variant in 0..VARIANTS {
                let mut rng = Rng(shifted(variant << 32 | operation as u64));
                let stopped = record.disk(operation, variant, &mut rng);
                if seen.iter().any(|d| d.0 == stopped.0) {
                    continue;
                }
                seen.push(stopped.clone());
                let notes: Vec<&String> = stopped.0.keys().filter(is_note).collect();
                let file = match draw.below(6) {
                    0 if !notes.is_empty() => {
                        notes[draw.below(notes.len() as u64) as usize].clone()
                    }
                    _ => some_file(&mut draw),
                };
                let file = &file;
                if !stopped.0.contains_key(file) {
                    continue;
                }
                let at = place(&mut draw, end(&stopped, file));
                let second_how = how(&mut draw);
                let at = at.min(stopped.0[file].len().saturating_sub(1));
                let mut again = hurt(&stopped, file, at, second_how);
                if index_goes == 2 {
                    again.0.remove("index");
                }
                let found = compared(&was, &again).await;
                disks += 1;
                two += usize::from(
                    found.facts + found.statements > by_the_first.facts + by_the_first.statements,
                );
                facts += found.facts;
                statements += found.statements;
                by_name += found.by_name;
                // The word that something is lost, taken away itself, takes the telling with it (a limit of the store, STEP2.md).
                let word_gone = |what: &str| {
                    matches!(second_how, Hurt::Gone)
                        && (file == "statements-lost" && what.contains(": statement ")
                            || file == "facts-lost" && what.contains(": fact "))
                };
                for what in found.silent {
                    if word_gone(&what) {
                        untold += 1;
                        continue;
                    }
                    silent.push(format!(
                        "scene {scene}, {first_file} {first_how:?} at {first}, stopped at {operation} ({variant}), {file} {second_how:?} at {at}, index goes {index_goes}: {what}"
                    ));
                }
            }
        }
    }
    println!("{disks} disks, on {two} more was lost by the second hurt; {facts} facts and {statements} statements not as they were put, {by_name} told by name alone; {untold} untold, for the test took away the word itself; {} silent", silent.len());
    for what in silent.iter().take(20) {
        println!("  {what}");
    }
    assert!(silent.is_empty(), "{} times nobody was told", silent.len());
    // without the second hurt none has more than the first
    assert!(disks > 300 && two > 100, "{disks} disks, {two}");
    assert!(facts > 300 && statements > 100, "{facts}, {statements}");
}
