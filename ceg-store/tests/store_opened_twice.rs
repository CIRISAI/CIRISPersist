//! Where syncs are not kept an open opens the log twice: first to ask how far it goes, and then for good. What the first mends the second does
//! not find, and it is carried over. An error between the two: then it is in the note `not-told` and in no mark yet, and the open after that has to
//! make the mark. Plant "what the first of two opens finds is forgotten" of `store_breakages.py`.
#![cfg(feature = "redb")]
use ceg_store::{
    files::{Durability, Files},
    log::Change,
    sim::{Disk, Fault, SimFiles},
    store::{Opening, Settings, Store},
    types::Put,
    Result,
};
use std::sync::Arc;

mod store_common;
use store_common::{settings, statement, ByBytes};

/// A host that promises nothing of its syncs.
#[derive(Clone)]
struct Poor(SimFiles);
impl Files for Poor {
    type File = <SimFiles as Files>::File;
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        Durability::BestEffort
    }
}
type OnPoor = Store<Poor, ceg_store::index::RedbIndex<Poor>, ByBytes>;

fn open(files: &SimFiles) -> Result<(OnPoor, Opening)> {
    let (files, set) = (Poor(files.clone()), Settings { flush_every: 1000, ..settings() });
    Store::open(Arc::new(files.clone()), || set.open_index(files), ByBytes(1), set)
}

/// Two logs of more than one segment, closed in order.
fn closed() -> Disk {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 0..12u8 {
        let bytes = statement(&[9], &[4], 1, 1, &[n; 700]);
        s.put(&[Put { statement: [100 + n; 32], row: [n; 32], first_held: 1, bytes: &bytes }]).unwrap();
        s.change(&[Change { space: 1, key: &[n], value: Some(&[n; 300]) }]).unwrap();
    }
    s.close().unwrap();
    let disk = files.disk();
    for of in ["log-0", "own-0"] {
        assert!(disk.0.keys().filter(|n| n.starts_with(of)).count() > 1, "{of}");
    }
    disk
}

/// A segment is gone, or the note that says where the facts begin. Each operation of the open fails once, in three ways. When the open ends with an
/// error the next one says that facts or statements are lost, and so does the one after that.
/// It counts one at least and no more than where nothing fails: the names that go with an index are counted too, and here it can be kept.
#[test]
fn after_an_error_the_next_open_says_that_something_is_lost() {
    let whole = closed();
    // the first segments of the facts were tidied, so there is a note of where they begin
    let files = SimFiles::from_disk(whole.clone(), false);
    let (s, _) = open(&files).unwrap();
    (0..6u8).for_each(|n| s.change(&[Change { space: 1, key: &[n], value: Some(&[n; 200]) }]).unwrap());
    (0..3).for_each(|_| _ = s.tidy_facts(false).unwrap());
    s.close().unwrap();
    let tidied = files.disk();
    let of = |o: &Opening| (o.facts_lost, o.statements_lost, o.counts);
    for (disk, gone, facts) in
        [(&whole, "log-00000001", false), (&whole, "own-00000001", true), (&tidied, "own-first", true)]
    {
        let mut disk = disk.clone();
        disk.0.remove(gone).unwrap();
        let sound = SimFiles::from_disk(disk.clone(), false);
        let right = of(&open(&sound).unwrap().1);
        assert_eq!((right.0, right.1), (facts, !facts), "{gone}: {right:?}");
        // those that failed, and of them those where the damage was written down and no mark was
        let (mut failed, mut only_noted) = (0, 0);
        for at in 0..sound.operations() {
            for fault in [Fault::Full, Fault::Sync, Fault::ShortWrite] {
                let files = SimFiles::from_disk(disk.clone(), false);
                files.fail_at(at, fault);
                if open(&files).is_ok() {
                    continue;
                }
                files.heal();
                failed += 1;
                let there = |n: &str| files.disk().0.get(n).is_some_and(|b| !b.is_empty());
                only_noted += u32::from(there("not-told") && !there("facts-lost") && !there("statements-lost"));
                for time in 0..2 {
                    let then = open(&files).unwrap().1;
                    let now = of(&then);
                    let what = format!("{gone} is gone, {fault:?} at {at}, open {time} after that: {then:?}");
                    assert_eq!((now.0, now.1), (right.0, right.1), "{what}");
                    let numbers = [(now.2.facts, right.2.facts), (now.2.statements, right.2.statements)];
                    assert!(numbers.iter().all(|(now, right)| (1.min(*right)..=*right).contains(now)), "{what}");
                }
            }
        }
        println!("{gone} is gone: {failed} opens failed, {only_noted} with nothing but the note");
        assert!(failed > 50 && only_noted > 5, "{gone}: {failed}, {only_noted}");
    }
}
