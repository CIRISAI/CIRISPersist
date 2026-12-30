//! A log has lost two things: one that every open sees, and one in its middle that shows only to who reads all of it. An open that sees the
//! first where syncs are not kept throws the index away, reads all of the log and so finds the second. If that open ends with an error the next one has to do the
//! same. It once took the first for no news, kept the index, and the index hid the second: closed in order after that, no
//! open ever told of it.
//!
//! Part D holds this with `store_kept_index`. This is the same scene by other means, with nothing taken from there: what was lost is known here from the
//! bytes that were destroyed on the disk, not from what an undisturbed open says.
#![cfg(feature = "redb")]
use ceg_store::{
    files::{Durability, File, Files},
    index::{RedbIndex, CACHE},
    log,
    sim::{Disk, SimFile, SimFiles},
    store::{Opening, Settings, Store, Text},
    types::{Id, Put, Reading, Rule},
    Error, Result,
};
use std::sync::{Arc, Mutex};

const STATEMENTS: u8 = 48;

/// A statement names nothing and is under no key.
struct Bare;
impl Rule for Bare {
    fn version(&self) -> u64 {
        7
    }
    fn read(&self, _: &[u8]) -> Reading {
        Reading::default()
    }
}

fn text(n: u8) -> Vec<u8> {
    let mut text = format!("the text of statement {n:03} ").into_bytes();
    text.resize(420, n | 128);
    text
}
fn name(n: u8) -> Id {
    [n + 1; 32]
}

/// Syncs are not kept here, and one operation fails: which kind (a read, a write, a sync), and how many of it come before.
#[derive(Clone)]
struct Poor(SimFiles, Arc<Mutex<Option<(u8, u32)>>>);
struct PoorFile(SimFile, Poor);

impl Poor {
    fn comes(&self, kind: u8) -> Result<()> {
        let mut at = self.1.lock().unwrap();
        match &mut *at {
            Some((k, 0)) if *k == kind => {
                *at = None;
                Err(Error::Io(std::io::Error::other("once")))
            }
            Some((k, left)) if *k == kind => {
                *left -= 1;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
impl Files for Poor {
    type File = PoorFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<PoorFile>> {
        Ok(self.0.open(name, create)?.map(|f| PoorFile(f, self.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::BestEffort
    }
}
impl File for PoorFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.1.comes(0)?;
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.1.comes(1)?;
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.1.comes(2)?;
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

type Opened = (Store<Poor, RedbIndex<Poor>, Bare>, Opening);

/// `fails`: the operation of this open that does.
fn open(files: &SimFiles, fails: Option<(u8, u32)>) -> (Result<Opened>, bool) {
    let poor = Poor(files.clone(), Arc::new(Mutex::new(fails)));
    let log = log::Settings { statements: 4 << 10, facts: 4 << 10, salt: Some(5), begin_lost_anew: false };
    let settings = Settings { log, ..Settings::default() };
    let opened = Store::open(Arc::new(poor.clone()), || RedbIndex::look(poor.clone(), CACHE), Bare, settings);
    let came = poor.1.lock().unwrap().take().is_none();
    (opened, came)
}

/// Closed in order.
fn a_store() -> Disk {
    let files = SimFiles::new();
    let (store, _) = open(&files, None).0.unwrap();
    for n in 0..STATEMENTS {
        store.put(&[Put { statement: name(n), row: name(n), first_held: 1, bytes: &text(n) }]).unwrap();
    }
    store.close().unwrap();
    files.disk()
}

/// The file of the log with this text in it, and where: by looking for the bytes.
fn find(disk: &Disk, text: &[u8]) -> (String, usize) {
    let mut there = disk.0.iter().filter(|(n, _)| n.starts_with("log-"));
    there.find_map(|(n, b)| b.windows(text.len()).position(|w| w == text).map(|at| (n.clone(), at))).unwrap()
}

/// What this open has to say and to answer when these statements were destroyed: that statements are lost and in which file, and it serves all the
/// others and none of these.
fn wrong((store, opening): &Opened, file: &str, destroyed: &[u8]) -> Option<String> {
    if !opening.statements_lost {
        return Some("it does not say that statements are lost".into());
    }
    if !store.losses().unwrap().damage.iter().any(|d| d.file == file) {
        return Some(format!("it does not name {file}"));
    }
    (0..STATEMENTS).find_map(|n| {
        let whole = store.statement(&name(n)).unwrap().is_some_and(|v| v.text == Text::Whole(text(n)));
        (whole == destroyed.contains(&n)).then(|| format!("statement {n} is served: {whole}"))
    })
}

fn has(disk: &Disk, file: &str) -> bool {
    disk.0.get(file).is_some_and(|b| !b.is_empty())
}

#[test]
fn what_an_index_hides_is_told_after_an_open_that_failed() {
    let whole = a_store();
    let small: Vec<_> = whole.0.keys().filter(|n| n.starts_with("newest") || n.starts_with("confirmed")).collect();
    assert_eq!(small.len(), 3, "{small:?}");
    let (mut scenes, mut hidden, mut failed, mut went_on, mut there, mut wrongs) = (0, 0, 0, 0, 0, vec![]);
    // two that lie side by side in one file, in the first third of the log, in the middle and further on
    let pairs = |from: u8| (from..).find(|n| find(&whole, &text(*n)).0 == find(&whole, &text(n + 1)).0).unwrap();
    for n in [9, 22, 31].map(pairs) {
        // all of the first one's text, and the head of the second
        let (file, from) = find(&whole, &text(n));
        let (same, to) = find(&whole, &text(n + 1));
        assert!(same == file && from < to, "statement {n}: one behind the other in one file");
        let mut silent = whole.clone();
        Arc::make_mut(silent.0.get_mut(&file).unwrap())[from + 1..to + 3].fill(0x5A);
        let destroyed = [n, n + 1];
        // alone it is silent: the store was closed in order, and nobody reads there
        let (store, opening) = open(&SimFiles::from_disk(silent.clone(), false), None).0.unwrap();
        assert!(!opening.statements_lost && !opening.index_made_again, "{opening:?}");
        drop(store);
        hidden += 1;
        for beside in &small {
            let mut disk = silent.clone();
            disk.0.remove(*beside);
            // undisturbed: the loss that every open sees brings the other to light
            let first = open(&SimFiles::from_disk(disk.clone(), false), None).0.unwrap();
            if !first.1.index_made_again {
                // this open sees neither, so it is no scene for here
                assert!(!first.1.statements_lost, "without {beside}: {:?}", first.1);
                continue;
            }
            assert_eq!(wrong(&first, &file, &destroyed), None, "{file}, without {beside}");
            drop(first);
            scenes += 1;
            for kind in 0..3 {
                for at in 0.. {
                    let files = SimFiles::from_disk(disk.clone(), false);
                    let (opened, came) = open(&files, Some((kind, at)));
                    if !came {
                        break;
                    }
                    if let Ok(opened) = &opened {
                        // it went on from the error: then it has to tell all at once
                        went_on += 1;
                        if let Some(why) = wrong(opened, &file, &destroyed) {
                            wrongs.push(format!(
                                "{file}, without {beside}, operation {at} of kind {kind}, went on: {why}"
                            ));
                        }
                        continue;
                    }
                    failed += 1;
                    let left = files.disk();
                    // the very scene: it is noted, and the index and the word of the close are there
                    there += usize::from(["not-told", "index", "closed"].iter().all(|f| has(&left, f)));
                    for time in ["the next open", "the one behind a close", "and behind one more"] {
                        let opened = open(&files, None).0.unwrap();
                        if let Some(why) = wrong(&opened, &file, &destroyed) {
                            wrongs.push(format!(
                                "{file}, without {beside}, operation {at} of kind {kind} failed, {time}: {why}"
                            ));
                        }
                        opened.0.close().unwrap();
                    }
                }
            }
        }
    }
    println!(
        "{hidden} silent losses, {scenes} disks where one that is seen is beside it; {went_on} opens went on, {failed} failed, {there} of them with the loss noted and the \
         index and the word of the close there; {} WRONG",
        wrongs.len()
    );
    assert!(wrongs.is_empty(), "{:#?}", &wrongs[..wrongs.len().min(6)]);
    assert!(hidden >= 2 && scenes >= 2 && failed > 200 && there > 10, "{hidden}, {scenes}, {failed}, {there}");
}
