//! Where the reserve is short, or a note does not fit: what four planted mistakes changed that no other test saw, or none under every seed.
mod log_common;
use ceg_store::{
    log::{Change, Log, RESERVE_WHOLE},
    sim::SimFiles,
    types::Put,
    Error,
};
use log_common::*;

fn name(i: u32, of: u8) -> [u8; 32] {
    let mut b = [of; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    b
}

/// A store with `n` statements and as many values of one fact. All but the last of these are needed no more. `first`: in its first segment is one that is.
fn with_facts(n: u32, first: bool) -> (SimFiles, Log<SimFiles>, Model) {
    let files = SimFiles::new();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    let change = |log: &mut Log<SimFiles>, m: &mut Model, key: &[u8], value: &[u8]| {
        let c = log.change(&[Change { space: 1, key, value: Some(value) }], &|s, k| m.fact(s, k)).unwrap();
        m.add(&c);
    };
    if first {
        change(&mut log, &mut m, b"needed", &[1; 100]);
    }
    for i in 0..n {
        let bytes = [&[0, 0, 0][..], &[7; 1200]].concat();
        let put = Put { statement: name(i, 1), row: name(i, 0), first_held: 1, bytes: &bytes };
        m.add(&log.put(&[put], &TestRule).unwrap());
        change(&mut log, &mut m, b"k", &[i as u8; 1200]);
    }
    assert!(m.covers.1.segment > 3 && log.reserve() == RESERVE_WHOLE);
    (files, log, m)
}

/// An erasure that needs more than all of the reserve does not touch it. Given up piece by piece and filled again it would be whole in the end as well; but a power cut,
/// or somebody else who takes the room just then, would leave less of it for nothing.
#[test]
fn one_that_is_too_large_leaves_the_reserve_alone() {
    let (files, mut log, mut m) = with_facts(12, true);
    let keys: Vec<_> = (0..1200).map(|i| name(i, 3)).collect();
    for part in keys.chunks(100) {
        let new: Vec<_> = part.iter().map(|k| Change { space: 1, key: k, value: Some(b"v") }).collect();
        m.add(&log.change(&new, &|s, k| m.fact(s, k)).unwrap());
    }
    files.set_free(Some(0));
    let all: Vec<_> = keys.iter().map(|k| Change { space: 1, key: k, value: None }).collect();
    let from = files.operations();
    let done = log.change(&all, &|s, k| m.fact(s, k)).map(drop);
    assert!(matches!(done, Err(Error::Full)), "{done:?}");
    let touched = files.touched(from..files.operations());
    assert!(touched.iter().all(|t| t.1 != "reserve"), "{touched:?}");
    assert_eq!((log.reserve(), log.is_stopped()), (RESERVE_WHOLE, false));
    // and a part of them it takes
    m.add(&log.change(&all[..100], &|s, k| m.fact(s, k)).unwrap());
    assert!(log.reserve() < RESERVE_WHOLE);
}

/// A tidying of facts gives room back, so it is not refused where the reserve is not whole: there is room for what it moves, and not for the rest of the reserve.
#[test]
fn a_tidying_of_facts_does_not_wait_for_the_reserve() {
    let (files, mut log, mut m) = with_facts(40, true);
    files.set_free(Some(0));
    for i in 0..30 {
        m.add(&log.erase(&name(i, 0), &m.voices(&name(i, 0)), &TestRule).unwrap());
    }
    let missing = RESERVE_WHOLE - log.reserve();
    assert!(missing > 5000, "{missing}");
    files.set_free(Some(3000));
    let first = m.fact(1, b"needed").unwrap().unwrap();
    let c = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap().expect("something to do");
    m.add(&c);
    assert!(m.fact(1, b"needed").unwrap().unwrap() != first, "nothing was moved");
    same(&made_again(&log).unwrap(), &m);
}

/// The note of where the facts begin is written for the first time, and there is no room for its second place, also not in the reserve. Then its first place says nothing:
/// a note with one place alone has to be written whole by the next open, and that would not find the room either.
#[test]
fn a_note_that_does_not_fit_says_nothing() {
    let (files, log, m) = with_facts(12, false);
    drop(log);
    let mut disk = files.disk();
    std::sync::Arc::make_mut(disk.0.get_mut("reserve").unwrap()).clear();
    // the segments that are needed no more go, and nothing has to be moved before the note
    let (mut refused, mut done) = (0, 0);
    for free in (0..1200).step_by(20) {
        let files = SimFiles::from_disk(disk.clone(), false);
        files.set_free(Some(free));
        let ((mut log, mut m), damage) = open(&files, SETTINGS, m.clone()).unwrap();
        assert_eq!(damage, []);
        assert!(!files.disk().0.contains_key("own-first"));
        match log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false) {
            Ok(c) => {
                c.iter().for_each(|c| m.add(c));
                done += 1;
            }
            Err(Error::Full) => refused += 1,
            Err(e) => panic!("{free}: {e}"),
        }
        assert!(!log.is_stopped(), "{free}");
        drop(log);
        // the same disk, as full as it was left
        let (store, damage) = open(&files, SETTINGS, m).unwrap_or_else(|e| panic!("with {free} bytes: {e}"));
        assert_eq!(damage, [], "{free}");
        same(&made_again(&store.0).unwrap(), &store.1);
    }
    println!("{refused} refused, {done} done");
    assert!(refused > 20 && done > 20, "{refused} {done}");
}

/// The power went when the note of where the facts begin was written and the segments before it were not deleted yet, and since then the note lost its second place, or a part
/// of it. There is not a free byte. The open writes the note whole before it deletes them, with room from the reserve.
#[test]
fn an_open_writes_a_note_again_on_a_full_disk() {
    let (files, mut log, mut m) = with_facts(12, false);
    let before = files.disk();
    let c = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap();
    c.iter().for_each(|c| m.add(c));
    drop(log);
    let after = files.disk();
    let whole = after.0["own-first"].clone();
    let gone: Vec<_> = before.0.iter().filter(|(name, _)| !after.0.contains_key(*name)).collect();
    assert!(gone.len() > 1 && gone.iter().all(|(name, _)| name.starts_with("own-0")), "{:?}", after.0.keys());
    for left in [20, 300, 512, 520] {
        let mut hurt = after.clone();
        hurt.0.extend(gone.iter().map(|(name, f)| ((*name).clone(), (*f).clone())));
        std::sync::Arc::make_mut(hurt.0.get_mut("own-first").unwrap()).truncate(left);
        let files = SimFiles::from_disk(hurt, false);
        files.set_free(Some(0));
        let (store, damage) =
            open(&files, SETTINGS, m.clone()).unwrap_or_else(|e| panic!("with {left} bytes of the note: {e}"));
        assert_eq!(damage, [], "{left}");
        let now = files.disk();
        assert!(now.0["own-first"] == whole && gone.iter().all(|(name, _)| !now.0.contains_key(*name)), "{left}");
        same(&made_again(&store.0).unwrap(), &store.1);
    }
}
