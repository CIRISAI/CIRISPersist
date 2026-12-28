//! Many facts in one call.
mod log_common;
use ceg_store::log::{Change, Settings};
use log_common::*;
use std::time::{Duration, Instant};

const LARGE: Settings = Settings { facts: 64 << 20, ..SETTINGS };

/// How long it takes to change `n` facts, `at_once` in one call: put, replaced, and deleted.
fn time(n: u32, at_once: usize) -> [Duration; 3] {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, LARGE, Model::default()).unwrap().0;
    let keys: Vec<_> = (0..n).map(|i| [&[0; 28][..], &i.to_be_bytes()].concat()).collect();
    let done = [Some(&b"a value"[..]), Some(b"another"), None].map(|value| {
        let changes: Vec<_> = keys.iter().map(|key| Change { space: 1, key, value }).collect();
        let mut took = Duration::ZERO;
        for part in changes.chunks(at_once) {
            let begun = Instant::now();
            let c = log.change(part, &|s, k| m.fact(s, k)).unwrap();
            took += begun.elapsed();
            m.add(&c);
        }
        assert_eq!(m.facts.len(), if value.is_some() { n as usize } else { 0 });
        took
    });
    assert!(!files.image().iter().any(|(_, f)| f.windows(7).any(|w| w == b"a value" || w == b"another")));
    done
}

/// 40,000 facts in one call take about as long as in ten calls, and not ten times as long. The best of some tries
/// counts, for something else may run on this machine.
#[test]
fn many_facts_in_one_call() {
    let mut tries = vec![];
    for _ in 0..5 {
        let (one, ten) = (time(40_000, 40_000), time(40_000, 4_000));
        if one.iter().zip(&ten).all(|(one, ten)| *one < *ten * 3) {
            return;
        }
        tries.push((one, ten));
    }
    panic!("one call and ten, to put, replace and delete: {tries:?}");
}

/// What the last commit asked for is done once more at an open whose index has not seen it, with one sync however many facts it changed. A key
/// that is there twice counts once, with its last value.
#[test]
fn once_more_at_the_open() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, LARGE, Model::default()).unwrap().0;
    let keys: Vec<_> = (0..1000u32).map(|i| i.to_be_bytes()).collect();
    let mut before = m.clone();
    for value in [&b"first"[..], b"second"] {
        let twice = keys.iter().map(|key| Change { space: 1, key, value: Some(b"never") });
        let last = keys.iter().map(|key| Change { space: 1, key, value: Some(value) });
        let changes: Vec<_> = twice.chain(last).collect();
        let c = log.change(&changes, &|s, k| m.fact(s, k)).unwrap();
        assert_eq!(c.facts.len(), 1000);
        before = m.clone();
        m.add(&c);
    }
    drop(log);
    let files = Mem::from(files.image());
    let (s, _) = open(&files, LARGE, before).unwrap();
    assert!(content(&s).unwrap().facts.values().all(|v| v == b"second"));
    let syncs = files.trace().iter().filter(|op| matches!(op, Op::Sync(_))).count();
    assert!(syncs < 20, "{syncs} syncs");
}
