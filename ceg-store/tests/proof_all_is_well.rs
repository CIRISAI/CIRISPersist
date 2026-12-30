//! On a volume that keeps its syncs, a store that has lost something confirmed never opens as if all was well.
//!
//! The end of a log is where that is hard: what cannot be read there may be a commit that a power cut tore, and that nobody was
//! told of. So here everything from some record on is damaged, up to the end of the log, for every record of it.
//!
//! `FULL=1 cargo test --release --test proof_all_is_well -- --include-ignored --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::{Change, Which},
    sim::{Disk, Rng, SimFiles},
    store::{Opening, Settings, Text},
    types::Put,
    Error,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

struct Whole {
    disk: Disk,
    statements: Vec<(u64, Vec<u8>)>,
    facts: BTreeMap<Vec<u8>, Vec<u8>>,
}

fn set(small: bool) -> Settings {
    let mut s = settings();
    if small {
        (s.log.statements, s.log.facts) = (64 << 20, 4 << 20);
    }
    s
}

/// A store that was closed: with one file for each log, as a small node has, or with several.
fn filled(small: bool) -> Whole {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, set(small)).unwrap();
    let (mut rng, mut statements, mut facts) = (seeded(3), vec![], BTreeMap::new());
    for n in 0..14u64 {
        let bytes = statement(&[1], &[2], 1, 1, &text(&mut rng, 500));
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
        statements.push((n, bytes));
        let (key, value) = (vec![b'k', n as u8], text(&mut rng, 500));
        s.change(&[Change { space: 1, key: &key, value: Some(&value) }]).unwrap();
        facts.insert(key, value);
    }
    s.close().unwrap();
    Whole { disk: files.disk(), statements, facts }
}

/// What became of each length of damage: by the log, the hurt and whether the index is there: how many disks; of these with
/// something missing that nothing tells of, by how many whole commits the damage took.
fn all(log: &str) -> BTreeMap<String, (u64, BTreeMap<usize, u64>, String)> {
    let mut counts = BTreeMap::<_, (u64, BTreeMap<usize, u64>, String)>::new();
    let mut rng = seeded(1);
    for small in [true, false] {
        let whole = filled(small);
        let name = whole.disk.0.keys().rfind(|n| n.starts_with(log)).unwrap();
        let bytes = &whole.disk.0[name];
        let records = raw_records(name, bytes);
        for (n, r) in records.iter().enumerate() {
            // from the first byte of the record, or from one inside it
            for from in [r.from, r.from + 9, r.from + 48] {
                let commits = records[n..].iter().filter(|r| r.kind == 7).count();
                for how in ["zeros", "noise", "cut off", "one bit in each record"] {
                    let mut disk = whole.disk.clone();
                    let b = Arc::make_mut(disk.0.get_mut(name).unwrap());
                    match how {
                        "zeros" => b[from..].fill(0),
                        "noise" => b[from..].iter_mut().for_each(|b| *b = rng.next() as u8),
                        "cut off" => b.truncate(from),
                        _ => records[n..].iter().for_each(|r| b[r.from + 9] ^= 1),
                    }
                    for index in ["kept", "gone"] {
                        let disk = if index == "kept" { disk.clone() } else { without_index(disk.clone()).disk() };
                        let files = SimFiles::from_disk(disk, false);
                        let place = format!("small {small}, {how} from {from} of {name} ({} bytes)", bytes.len());
                        let (s, opening) = open_as(&files, 1, set(small)).unwrap_or_else(|e| panic!("{place}: {e}"));
                        let mut missing = 0;
                        for (n, bytes) in &whole.statements {
                            match s.statement(&id(*n)).unwrap().map(|v| v.text) {
                                Some(Text::Whole(b)) if b == *bytes => {}
                                Some(Text::Damaged) => {}
                                None => missing += 1,
                                other => panic!("{place}: {other:?}"),
                            }
                        }
                        let statements = missing;
                        for (key, value) in &whole.facts {
                            match s.fact(1, key) {
                                Ok(Some(v)) if v == *value => {}
                                Err(Error::Damaged { .. }) => {}
                                Ok(None) => missing += 1,
                                other => panic!("{place}: {other:?}"),
                            }
                        }
                        let facts = missing - statements;
                        // each by its own word: that something else is damaged says nothing of it
                        let told = (statements == 0 || opening.statements_lost) && (facts == 0 || opening.facts_lost);
                        let c = counts.entry(format!("{log} {how}, index {index}, one file {small}")).or_default();
                        c.0 += 1;
                        if !told {
                            *c.1.entry(commits).or_default() += 1;
                            c.2 = format!("{place}: {statements} statements and {facts} facts gone; {opening:?}");
                        }
                    }
                }
            }
        }
    }
    for (what, (disks, silent, last)) in &counts {
        println!(
            "{what}: {disks} disks; silent, by the commits lost: {silent:?} {}",
            last.chars().take(260).collect::<String>()
        );
    }
    counts
}

#[test]
fn facts_that_are_lost_at_the_end_of_the_log_are_told_of() {
    assert!(all("own-0").values().all(|c| c.1.is_empty()));
}

#[test]
fn statements_that_are_lost_at_the_end_of_the_log_are_told_of() {
    assert!(all("log-0").values().all(|c| c.1.is_empty()));
}

/// What is lost by an open of this disk: statements, facts, and whether it is told of.
fn lost(whole: &Whole, disk: Disk, small: bool, place: &str) -> (usize, usize, bool, Opening) {
    let files = SimFiles::from_disk(disk, false);
    let (s, opening) = open_as(&files, 1, set(small)).unwrap_or_else(|e| panic!("{place}: {e}"));
    let missing: Vec<_> =
        whole.statements.iter().map(|(n, _)| id(*n)).filter(|i| s.statement(i).unwrap().is_none()).collect();
    let gone = missing.len();
    let facts = whole.facts.keys().filter(|k| matches!(s.fact(1, k), Ok(None))).count();
    // of the statements themselves: that something is damaged somewhere, as in the other log, says nothing of them
    let named = |o: &Opening| missing.iter().all(|i| o.damage.iter().any(|d| d.statement == Some(*i)));
    let says = |o: &Opening| (named(o) || o.statements_lost) && (facts == 0 || o.facts_lost);
    let told = says(&opening);
    // the next open tells the same
    drop(s);
    let mut disk = without_index(files.disk()).disk();
    // what the first one found is told again by the note of it: this one has to find nothing to cut itself
    disk.0.remove("not-told");
    let again = SimFiles::from_disk(disk, false);
    let (_, second) = open_as(&again, 1, set(small)).unwrap_or_else(|e| panic!("{place}, again: {e}"));
    assert!(second.cut == 0, "{place}: the second open cuts off {}", second.cut);
    let still = says(&second);
    (gone, facts, told && still, opening)
}

/// The last `many` commits of a log are damaged.
fn hurt_the_end(disk: &mut Disk, log: &str, many: usize, how: &str, rng: &mut Rng) -> usize {
    let name = disk.0.keys().rfind(|n| n.starts_with(log)).unwrap().clone();
    let records = raw_records(&name, &disk.0[&name]);
    let ends: Vec<usize> = std::iter::once(1024).chain(records.iter().filter(|r| r.kind == 7).map(|r| r.to)).collect();
    let many = many.min(ends.len() - 1);
    let from = ends[ends.len() - 1 - many];
    let b = Arc::make_mut(disk.0.get_mut(&name).unwrap());
    match how {
        "zeros" => b[from..].fill(0),
        "noise" => b[from..].iter_mut().for_each(|b| *b = rng.next() as u8),
        "cut between two commits" => b.truncate(from),
        _ => records.iter().filter(|r| r.from >= from).for_each(|r| b[r.from + 9] ^= 1),
    }
    many
}
const HOW: [&str; 4] = ["zeros", "noise", "cut between two commits", "one bit in each record"];
const WORD: &str = "confirmed";

/// The file that says how far each log is confirmed is hurt too, in one place of it, in two, in all, or it is gone, or is that of
/// another store. The store was closed, so every loss is told of.
#[test]
fn the_word_of_what_is_confirmed_is_hurt_too() {
    let (mut disks, mut most, mut silent, mut rng) = (0, 0, BTreeMap::<String, u64>::new(), seeded(2));
    let mut unknown = 0;
    let other = {
        let files = SimFiles::new();
        let mut set = set(true);
        set.log.salt = Some(99);
        let (s, _) = open_as(&files, 1, set).unwrap();
        s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: b"\\0\\0\\0\\0of another store" }]).unwrap();
        s.close().unwrap();
        files.disk().0[WORD].clone()
    };
    for small in [true, false] {
        let whole = filled(small);
        let places = whole.disk.0[WORD].len().div_ceil(512);
        assert_eq!(places, 6, "three for each log");
        let mut words = vec![("whole".to_owned(), whole.disk.0.get(WORD).cloned())];
        words.push(("gone".to_owned(), None));
        words.push(("empty".to_owned(), Some(Arc::new(vec![]))));
        words.push(("of another store".to_owned(), Some(other.clone())));
        // every choice of its places
        for choice in 1..1u32 << places {
            let mut b = whole.disk.0[WORD].to_vec();
            (0..places).filter(|p| choice >> p & 1 == 1).for_each(|p| b[p * 512 + 14] ^= 4);
            words.push((format!("{} places hurt", choice.count_ones()), Some(Arc::new(b))));
        }
        for (word, bytes) in &words {
            for (log, many, how) in ["log-0", "own-0"]
                .iter()
                .flat_map(|l| [0, 1, 2, 5, 14].map(|m| (*l, m)))
                .flat_map(|(l, m)| HOW.map(|h| (l, m, h)))
            {
                let mut disk = without_index(whole.disk.clone()).disk();
                match bytes {
                    Some(b) => _ = disk.0.insert(WORD.to_owned(), b.clone()),
                    None => _ = disk.0.remove(WORD),
                }
                let many = if many == 0 { 0 } else { hurt_the_end(&mut disk, log, many, how, &mut rng) };
                let place = format!("small {small}, the word {word}, {many} commits of {log}: {how}");
                let (gone, facts, told, opening) = lost(&whole, disk, small, &place);
                disks += 1;
                if !told {
                    *silent.entry(format!("the word {word}, {many} commits")).or_default() += 1;
                    if gone + facts > most {
                        most = gone + facts;
                    }
                }
                assert!(many > 0 || gone + facts == 0, "{place}: {opening:?}");
                // Nobody is told of a loss in a log where there is none. But where no word of that log is left and no index, its
                // file may have ended later, and nobody knows: that is told, of that log alone, also if nothing is missing.
                let sound =
                    |b: &[u8], p: usize| b.get(p * 512..p * 512 + 32) == whole.disk.0[WORD].get(p * 512..p * 512 + 32);
                let known = |of: usize| bytes.as_ref().is_some_and(|b| (of..of + 3).any(|p| sound(b, p)));
                let logs = [
                    ("log-0", 0, Which::Statements, opening.statements_lost),
                    ("own-0", 3, Which::Facts, opening.facts_lost),
                ];
                for (this, of, which, is_lost) in logs {
                    let of_this = |d: &&ceg_store::log::Damage| match (&d.statement, &d.fact) {
                        (Some(_), _) => which == Which::Statements,
                        (_, Some(_)) => which == Which::Facts,
                        _ => d.may_hide() == Some(which),
                    };
                    let damage: Vec<_> = opening.damage.iter().filter(of_this).collect();
                    let is_hurt = many > 0 && this == log;
                    let word = damage.iter().filter(|d| d.file == WORD).count();
                    assert_eq!(word, usize::from(!known(of)), "{place}, {this}: {opening:?}");
                    match (known(of), is_hurt) {
                        (true, false) => assert!(damage.is_empty() && !is_lost, "{place}, {this}: {opening:?}"),
                        (false, false) => {
                            assert!(damage.len() == 1 && is_lost, "{place}, {this}: {opening:?}");
                            unknown += 1;
                        }
                        (false, true) => assert!(is_lost, "{place}, {this}: {opening:?}"),
                        (true, true) => {}
                    }
                }
            }
        }
    }
    println!("{disks} disks; silent: {silent:?}, at most {most} things on one");
    println!(
        "  {unknown} times a log with nothing missing says that it may have lost something, for no word of it is left"
    );
    assert!(disks > 4000 && silent.is_empty());
}

/// An ordinary power cut, at every operation of a work, and the index is gone: what it tore was not confirmed, and nobody is
/// told of damage or of a loss.
#[test]
fn a_power_cut_without_an_index_is_no_alarm() {
    let full = std::env::var("FULL").is_ok();
    let (mut disks, mut cut, mut alarms) = (0, 0, BTreeMap::<String, (u64, String)>::new());
    for seed in 1..=if full { 20 } else { 2 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..46).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for after in (0..=record.len()).step_by(if full { 1 } else { 2 }) {
            for variant in 0..if full { 12 } else { 6 } {
                let files = without_index(record.disk(after, variant, &mut rng));
                let (_, opening) =
                    open(&files).unwrap_or_else(|e| panic!("seed {seed}, after {after}, {variant}: {e}"));
                disks += 1;
                cut += u64::from(opening.cut > 0);
                if !opening.damage.is_empty() || opening.facts_lost || opening.statements_lost {
                    let what = format!(
                        "{:?} {}",
                        opening
                            .damage
                            .iter()
                            .map(|d| (&d.kind, d.file.trim_end_matches(char::is_numeric)))
                            .collect::<Vec<_>>(),
                        opening.facts_lost
                    );
                    alarms.entry(what).or_insert((0, format!("seed {seed}, after {after}, disk {variant}"))).0 += 1;
                }
            }
        }
    }
    println!("{disks} disks, {cut} with something torn; alarms: {alarms:?}");
    assert!(cut > 20 && alarms.is_empty());
}

/// How far that word can be behind. After each commit the power goes and nothing arrives that waited for no sync; there is no
/// index, and the end of the log is cut off just between two commits. How many commits can go without a word, with the words
/// as they are, and with the best one hurt or the two best. After `note_the_end` it is none in all three.
#[test]
fn the_word_is_never_far_behind() {
    let mut most = BTreeMap::<(&str, bool, usize), usize>::new();
    for log in ["log-0", "own-0"] {
        for noted in [false, true] {
            let files = SimFiles::new();
            let (s, _) = open_as(&files, 1, set(true)).unwrap();
            for n in 0..100u64 {
                match log {
                    "log-0" => {
                        let bytes = statement(&[1], &[2], 1, 1, &n.to_le_bytes());
                        s.put(&[Put { statement: id(n), row: id(1000 + n), first_held: 1, bytes: &bytes }]).unwrap();
                    }
                    _ => {
                        let key = n.to_be_bytes();
                        s.change(&[Change { space: 1, key: &key, value: Some(&[1; 8]) }]).unwrap();
                    }
                }
                if noted {
                    s.note_the_end().unwrap();
                }
                let record = files.record();
                let disk = without_index(record.disk(record.len(), 0, &mut seeded(1))).disk();
                let name = disk.0.keys().rfind(|n| n.starts_with(log)).unwrap().clone();
                let ends: Vec<usize> = std::iter::once(1024)
                    .chain(raw_records(&name, &disk.0[&name]).iter().filter(|r| r.kind == 7).map(|r| r.to))
                    .collect();
                assert_eq!(ends.len() as u64, n + 2);
                // the place in the file that each word of this log says, the best first
                let first = if log == "log-0" { 0 } else { 3 };
                let says = |p: usize| u32::from_le_bytes(disk.0[WORD][p * 512 + 16..][..4].try_into().unwrap());
                let mut places = [first, first + 1, first + 2];
                places.sort_by_key(|p| std::cmp::Reverse(says(*p)));
                for hurt in 0..3 {
                    let is_silent = |many: usize| {
                        let mut disk = disk.clone();
                        places[..hurt]
                            .iter()
                            .for_each(|p| Arc::make_mut(disk.0.get_mut(WORD).unwrap())[p * 512 + 14] ^= 4);
                        Arc::make_mut(disk.0.get_mut(&name).unwrap()).truncate(ends[ends.len() - 1 - many]);
                        let (_, o) = open_as(&SimFiles::from_disk(disk, false), 1, set(true)).unwrap();
                        !(o.statements_lost || o.facts_lost)
                    };
                    let silent = (1..=(n as usize + 1).min(100)).take_while(|many| is_silent(*many)).count();
                    let m = most.entry((log, noted, hurt)).or_default();
                    *m = (*m).max(silent);
                }
            }
        }
    }
    most.iter().for_each(|((log, noted, hurt), n)| {
        println!("{log}, note_the_end after each commit: {noted}, the best {hurt} words hurt: at most {n} commits without a word");
    });
    // the word does wait: else nothing was asked
    assert!(most.iter().all(|((_, noted, _), n)| *noted || *n > 20), "{most:?}");
    for ((_, noted, hurt), n) in most {
        assert!(if noted { n == 0 } else { n <= [31, 31, 63][hurt] });
    }
}

/// **The limit that stays, counted and not asked**: the last words did not arrive before the power went, for they wait for no
/// sync, and the commits of those moments are damaged too, and there is no index.
#[test]
fn what_is_silent_if_the_last_words_did_not_arrive() {
    let mut rng = seeded(3);
    let mut said = BTreeMap::<(usize, &str), (u64, u64)>::new();
    for small in [true, false] {
        let files = SimFiles::new();
        let (s, _) = open_as(&files, 1, set(small)).unwrap();
        let mut whole = Whole { disk: Disk::default(), statements: vec![], facts: BTreeMap::new() };
        let mut words = vec![files.disk().0[WORD].clone()];
        for n in 0..9u64 {
            let bytes = statement(&[1], &[2], 1, 1, &text(&mut rng, 100));
            s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
            whole.statements.push((n, bytes));
            let (key, value) = (vec![b'k', n as u8], text(&mut rng, 100));
            s.change(&[Change { space: 1, key: &key, value: Some(&value) }]).unwrap();
            whole.facts.insert(key, value);
            words.push(files.disk().0[WORD].clone());
        }
        whole.disk = files.disk();
        drop(s);
        for (many, how, log) in [1, 2, 3, 6]
            .into_iter()
            .flat_map(|m| HOW.map(|h| (m, h)))
            .flat_map(|(m, h)| ["log-0", "own-0"].map(|l| (m, h, l)))
        {
            let mut disk = without_index(whole.disk.clone()).disk();
            // as it was when those commits had not begun
            disk.0.insert(WORD.to_owned(), words[words.len() - 1 - many].clone());
            if hurt_the_end(&mut disk, log, many, how, &mut rng) != many {
                continue;
            }
            let (_, _, told, _) = lost(&whole, disk, small, &format!("{many} {how} {log}"));
            let s = said.entry((many, how)).or_default();
            (s.0, s.1) = (s.0 + 1, s.1 + u64::from(!told));
        }
    }
    said.iter()
        .for_each(|((many, how), (disks, silent))| println!("{many} commits, {how}: {silent} of {disks} silent"));
    // It is so on every one of them, whatever was put (SHIFT 0 to 15). Should that change, the limit is another one and is written down anew.
    assert!(said.len() == 16 && said.values().all(|(disks, silent)| *disks == 4 && silent == disks), "{said:?}");
}
