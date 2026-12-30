//! How many files are opened. Where the first segment of the facts is not known it is looked for under many names, and only a
//! store that was used pays for it.
mod log_common;
use ceg_store::{
    files::{Durability, Files},
    log::{salts, Change, Settings, Which},
    types::Put,
    Error, Result,
};
use log_common::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};

#[derive(Clone, Default)]
struct Counted(Mem, Arc<AtomicUsize>, Arc<AtomicUsize>);

impl Counted {
    fn from(image: Image) -> Self {
        Counted(Mem::from(image), Arc::default(), Arc::default())
    }
    /// How often the folder was listed, in the same way.
    fn listed(&self) -> usize {
        self.2.swap(0, Relaxed)
    }
    /// How many opens there were since the last question.
    fn opens(&self) -> usize {
        self.1.swap(0, Relaxed)
    }
}

impl Files for Counted {
    type File = MemFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<MemFile>> {
        self.1.fetch_add(1, Relaxed);
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        assert_eq!(folder, "", "only the store's own folder");
        self.2.fetch_add(1, Relaxed);
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        self.0.durability()
    }
}

const MANY: usize = 1 << 16;

#[test]
fn a_new_store_and_one_that_is_there() {
    let files = Counted::default();
    assert_eq!(salts(&files).unwrap(), (None, None));
    // the folder is listed once each time that a store looks new, and never after that
    let look = (files.opens(), assert_eq!(files.listed(), 1)).0;
    drop(open(&files, SETTINGS, Model::default()).unwrap());
    let new = (files.opens(), assert_eq!(files.listed(), 1)).0;
    // nothing is in it yet, and then something is
    let numbers = salts(&files).unwrap();
    assert!(numbers.0.is_some() && numbers.0 == numbers.1);
    let (empty, (mut log, _)) = (files.opens(), open(&files, SETTINGS, Model::default()).unwrap().0);
    log.put(&[Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes: &[0; 40] }], &TestRule).unwrap();
    drop(log);
    files.opens();
    files.listed();
    assert_eq!(salts(&files).unwrap(), numbers);
    let used = files.opens();
    drop(open(&files, SETTINGS, Model::default()).unwrap());
    let again = files.opens();
    assert_eq!(files.listed(), 0);
    println!("files opened: {look} by the look at a new store, {new} by its open; {empty}, {used} by the look and {again} by the next open");
    assert!([look, new, empty, used, again].iter().all(|n| (30..150).contains(n)));
}

/// A store that was used. Its facts were tidied so that the first segments are gone, and what says where they begin is lost:
/// the look finds them all the same, and the open too. If no file of them is left, both look everywhere, and the open says so.
#[test]
fn a_used_store_that_lost_where_its_facts_begin() {
    let files = Counted::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    log.put(&[Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes: &[0; 40] }], &TestRule).unwrap();
    // more segments are given up than are looked for in a row
    for i in 0..90u8 {
        m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(&[i; 500]) }], &|s, k| m.fact(s, k)).unwrap());
        if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
            m.add(&c);
        }
    }
    let numbers = log.salts();
    drop(log);
    let mut image = files.0.image();
    let first = image.keys().find(|n| n.starts_with("own-0")).unwrap().clone();
    assert!(*first > *"own-00000010", "{first}");
    ["own-first", "newest-own", "confirmed"].iter().for_each(|n| _ = image.remove(*n));

    let files = Counted::from(image.clone());
    assert_eq!(salts(&files).unwrap(), (Some(numbers.0), Some(numbers.1)));
    let look = files.opens();
    let ((_, m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(m.facts.contains_key(&(1, b"k".to_vec())));
    let opens = files.opens();
    println!("files opened: {look} by the look, {opens} by the open");
    assert!((MANY..MANY + 300).contains(&look) && (MANY..MANY + 300).contains(&opens));

    image.retain(|name, _| !name.starts_with("own-"));
    let files = Counted::from(image);
    assert_eq!(salts(&files).unwrap(), (Some(numbers.0), None));
    let look = files.opens();
    let e = open(&files, SETTINGS, Model::default()).map(drop);
    assert!(matches!(e, Err(Error::Lost { log: Which::Facts })), "{e:?}");
    println!("and with no file of the facts: {look} and {}", files.opens());
    assert!(look >= MANY);
}

/// All is lost but some later segments of one log, whole, in the folder: every other file, and the index. That is no new store.
#[test]
fn later_segments_and_nothing_else() {
    let files = Mem::default();
    let small = Settings { statements: 1400, ..SETTINGS };
    let (mut log, mut m) = open(&files, small, Model::default()).unwrap().0;
    for i in 0..60u8 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[0; 300] };
        m.add(&log.put(&[put], &TestRule).unwrap());
        m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(&[i; 500]) }], &|s, k| m.fact(s, k)).unwrap());
        if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
            m.add(&c);
        }
    }
    drop(log);
    let word = Settings { begin_lost_anew: true, ..small };
    for kept in ["own-", "log-"] {
        let mut image = files.image();
        let later = |n: &str| n.strip_prefix(kept).and_then(|n| n[..8.min(n.len())].parse::<u32>().ok()) > Some(9);
        image.retain(|name, _| later(name));
        assert!(!image.is_empty(), "{kept}");
        let files = Mem::from(image);
        let e = open(&files, small, Model::default()).map(drop);
        assert!(matches!(e, Err(Error::Lost { .. })), "{kept}: {e:?}");
        let (s, damage) = open(&files, word, Model::default()).unwrap();
        assert!(!damage.is_empty());
        if kept == "own-" {
            assert_eq!(s.0.fact(s.1.facts[&(1, b"k".to_vec())], 1, b"k").unwrap(), [59; 500]);
        }
    }
}

/// How many syncs one open of the log makes, with its index and without: no more than these. A kill in the middle of a write leaves a torn end,
/// so that is the open that a phone waits for. The log's word waits for its sync up to 32 commits; so after a kill it is behind.
#[test]
fn the_syncs_of_an_open() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let put = |(log, m): &mut Store, i: u8| {
        m.add(
            &log.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[0; 300] }], &TestRule).unwrap(),
        );
        m.add(&log.change(&[Change { space: 1, key: &[i], value: Some(b"v") }], &|s, k| m.fact(s, k)).unwrap());
    };
    put(&mut s, 1);
    s.0.note_the_end().unwrap();
    let older = files.image()["confirmed"].clone();
    put(&mut s, 2);
    s.0.note_the_end().unwrap();
    let ((log, m), whole) = (s, files.image());
    drop(log);
    for (what, torn, behind, most) in
        [("clean", false, false, [2, 4]), ("torn", true, false, [4, 6]), ("torn, the word behind", true, true, [5, 7])]
    {
        for log in ["log-00000001", "own-00000001"] {
            let mut image = whole.clone();
            if behind {
                image.insert("confirmed".into(), older.clone());
            }
            if torn {
                image.get_mut(log).unwrap().extend([7; 100]);
            }
            let syncs = [m.clone(), Model::default()].map(|index| {
                let files = Mem::from(image.clone());
                open(&files, SETTINGS, index).unwrap();
                assert_eq!(files.image()[log].len(), whole[log].len());
                files.trace().iter().filter(|op| matches!(op, Op::Sync(_))).count()
            });
            println!("{what}, {log}: {syncs:?} syncs, with the index and without");
            assert!(syncs[0] > 1 && syncs[0] <= most[0] && syncs[1] <= most[1], "{what}, {log}: {syncs:?}");
        }
    }
}
