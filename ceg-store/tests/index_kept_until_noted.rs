//! What an open finds wrong with the index is written down before the index's file is touched. Of one that is of no use nothing is left
//! but that, so whoever is killed in between, or gets an error, must leave the next open able to say why.
//!
//! One error at every read, write and sync of any file during `Store::open`, then two of them, then an error and a kill. What the note
//! says is asked of the next open and not of its bytes: the process ends just when the file has gone, and the next one is asked.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    sim::{Disk, SimFile, SimFiles},
    store::{Broke, Opening, Store},
    types::Put,
    Error, Result,
};
use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc, Mutex,
    },
};
use store_common::*;

/// A read, a write or a sync.
const KINDS_OF_FAULT: usize = 3;

#[derive(Default)]
struct Watch {
    /// The operations that fail: their kind and how many of that kind come before.
    faults: Vec<(usize, u64)>,
    count: [u64; KINDS_OF_FAULT],
    hit: usize,
    /// What they came to: "sync of index".
    on: Vec<String>,
    /// The first of them came before the store asked for its index: in what it does then where syncs are not kept, for the most part.
    before_the_index: bool,
    /// The disk when the index's file had just been deleted or emptied, for the first time. That it gets shorter alone is no loss: redb cuts
    /// free blocks off its end at every close.
    /// And whether it was emptied, which only the index itself does: after a sync of it that failed, or for a block that is damaged.
    gone: Option<(Disk, bool)>,
}

/// The simulated disk with errors, and it sees what becomes of the file `index`.
#[derive(Clone)]
struct Watched {
    files: SimFiles,
    watch: Arc<Mutex<Watch>>,
    promise: Durability,
    /// The store has asked for its index.
    asked: Arc<AtomicBool>,
    /// The open has come to its end. What the close behind it does is not looked at here.
    ended: Arc<AtomicBool>,
}
struct WatchedFile(SimFile, Watched, String);

impl Watched {
    fn new(disk: &Disk, promise: Durability, faults: &[(usize, u64)], recording: bool) -> Self {
        let watch = Watch { faults: faults.to_vec(), ..Watch::default() };
        let files = SimFiles::from_disk(disk.clone(), recording);
        Watched { files, watch: Arc::new(Mutex::new(watch)), promise, asked: Arc::default(), ended: Arc::default() }
    }
    fn due(&self, kind: usize, name: &str) -> Result<()> {
        if self.ended.load(SeqCst) {
            return Ok(());
        }
        let mut w = self.watch.lock().unwrap();
        let now = (kind, w.count[kind]);
        w.count[kind] += 1;
        if !w.faults.contains(&now) {
            return Ok(());
        }
        w.before_the_index |= w.hit == 0 && !self.asked.load(SeqCst);
        w.hit += 1;
        w.on.push(format!("{} of {name}", ["read", "write", "sync"][kind]));
        Err(Error::Io(std::io::Error::other("one that fails")))
    }
    /// Was there an index before, and is there none now?
    fn after(&self, before: usize, emptied: bool) {
        if before > 0 && len(&self.files.disk()) == 0 && !self.ended.load(SeqCst) {
            self.watch.lock().unwrap().gone.get_or_insert_with(|| (self.files.disk(), emptied));
        }
    }
    /// What it tells, and what the next one tells after a close in order.
    fn open_close_and_open(&self) -> (Opening, Opening) {
        let open = || {
            let index = || settings().open_index(self.clone());
            Store::open(Arc::new(self.clone()), index, ByBytes(1), settings()).unwrap()
        };
        let (store, first) = open();
        store.close().unwrap();
        (first, open().1)
    }
    fn open_store(&self) -> Result<Opening> {
        let index = || {
            self.asked.store(true, SeqCst);
            settings().open_index(self.clone())
        };
        let opened = Store::open(Arc::new(self.clone()), index, ByBytes(1), settings());
        self.ended.store(true, SeqCst);
        opened.map(|(_, opening)| opening)
    }
}
impl Files for Watched {
    type File = WatchedFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<WatchedFile>> {
        Ok(self.files.open(name, create)?.map(|f| WatchedFile(f, self.clone(), name.to_owned())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        let before = len(&self.files.disk());
        self.files.delete(name)?;
        self.after(before, false);
        Ok(())
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }
    fn durability(&self) -> Durability {
        self.promise
    }
}
impl File for WatchedFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.1.due(0, &self.2)?;
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.1.due(1, &self.2)?;
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.1.due(2, &self.2)?;
        self.0.sync()
    }
    fn truncate(&self, to: u64) -> Result<()> {
        let before = if self.2 == "index" { len(&self.1.files.disk()) } else { 0 };
        self.0.truncate(to)?;
        self.1.after(before, true);
        Ok(())
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

fn len(disk: &Disk) -> usize {
    disk.0.get("index").map_or(0, |b| b.len())
}

/// What an open finds.
struct Start {
    name: String,
    disk: Disk,
    promise: Durability,
    /// The store's own rule: where syncs are not kept an index that no close vouches for is no witness, for a power cut may have left
    /// any mix of it, under sums that are right. It is not looked at and goes at once, so there is nothing to say of it but that.
    not_believed: bool,
    /// Nothing is wrong with the index that an open would see. After a close there is nothing left to tell it, so nobody reads its rows.
    sound: bool,
}

impl Start {
    /// Does the store look at the index of this disk?
    fn is_believed(&self, disk: &Disk) -> bool {
        self.promise == Durability::Synced || disk.0.get("closed").is_some_and(|b| !b.is_empty())
    }
}

/// After a kill and after a close, with syncs kept and not kept; an index that is sound, one with both heads damaged, one with every
/// block damaged, and one where that is found only when the rest of the log is told to it.
fn starts() -> Vec<Start> {
    let mut all = vec![];
    for promise in [Durability::Synced, Durability::BestEffort] {
        let on = Watched::new(&Disk::default(), promise, &[], false);
        let (store, _) =
            Store::open(Arc::new(on.clone()), || settings().open_index(on.clone()), ByBytes(1), settings()).unwrap();
        let mut rng = seeded(1);
        let mut put = |n: u64| {
            let bytes = random_statement(&mut rng);
            store.put(&[Put { statement: id(1000 + n), row: id(n), first_held: 1, bytes: &bytes }]).unwrap();
        };
        (0..60).for_each(&mut put);
        store.flush().unwrap();
        (60..63).for_each(&mut put);
        let killed = on.files.disk();
        store.close().unwrap();
        for (closed, disk) in [(false, killed), (true, on.files.disk())] {
            for hurt in ["sound", "its heads", "its blocks", "a block that is read later"] {
                let mut disk = disk.clone();
                let b = Arc::make_mut(disk.0.get_mut("index").unwrap());
                match hurt {
                    "sound" => {}
                    "its heads" => [40, 4136].iter().for_each(|at| b[*at] ^= 1),
                    "its blocks" => (3..b.len() / 4096).for_each(|n| b[n * 4096 + 9] ^= 1),
                    // the rows: their blocks are the ones with the most of the row ids' filler
                    _ => (3..b.len() / 4096)
                        .filter(|n| b[n * 4096..][..4096].iter().filter(|x| **x == 0xAB).count() > 1000)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .for_each(|n| b[n * 4096 + 9] ^= 1),
                }
                all.push(Start {
                    name: format!("{promise:?}, {}, {hurt}", if closed { "closed" } else { "killed" }),
                    disk,
                    promise,
                    not_believed: promise == Durability::BestEffort && !closed,
                    sound: hurt == "sound" || closed && hurt == "a block that is read later",
                });
            }
        }
    }
    all
}

/// Why the index broke, without the place.
fn kind(broke: &Option<Broke>) -> Option<&'static str> {
    broke.as_ref().map(|b| match b {
        Broke::Damaged { .. } => "damaged",
        Broke::Io => "io",
        Broke::Full => "full",
        Broke::Panicked => "panicked",
        _ => "another",
    })
}

#[derive(Default, Debug)]
struct Seen {
    faults: usize,
    before_the_index: usize,
    /// Of two errors only the first came: it ended the open, or the open went on and never came to the second.
    ended_by_the_first: usize,
    ended_before_the_index: usize,
    went_on: usize,
    /// The index was not believed and is made again, that is done and flushed, and the note that says so could not be taken away with a sync.
    note_left: usize,
    failed: usize,
    gone: usize,
    not_believed: usize,
    /// The open failed when the word of the close was used up, where syncs are not kept: by the same rule.
    word_used: usize,
    kills: usize,
    /// Of an index that has gone, nobody says why; or it was sound, there, and thrown away by the next open.
    wrong: Vec<String>,
}

impl Seen {
    /// A process ended and left this disk, on which the index is no more. The next open has to say why it broke; which is what it said.
    fn told_by_the_next(&mut self, start: &Start, disk: &Disk, what: &str) -> Option<&'static str> {
        let opening = Watched::new(disk, start.promise, &[], false).open_store();
        let opening = opening.unwrap_or_else(|e| panic!("{}, {what}: the next open: {e}", start.name));
        let said = kind(&opening.index_broke);
        if said.is_none() {
            self.wrong.push(format!("{}, {what}: the index has gone, and nobody says why", start.name));
        }
        said
    }
    fn say(&self, what: &str) {
        let Seen { faults, before_the_index, failed, gone, not_believed, word_used, kills, wrong, .. } = self;
        println!(
            "{what}: {faults} opens with all of their errors, in {before_the_index} the first before the store asked for its index; {failed} opens failed; \
             the index had gone in {gone}, in {not_believed} it was not believed, and in {word_used} it will not be; {kills} kills; {} WRONG",
            wrong.len()
        );
        let Seen { ended_by_the_first, ended_before_the_index, went_on, note_left, .. } = self;
        println!(
            "{what}: only the first of two errors came in {}: {ended_by_the_first} opens ended with it, {ended_before_the_index} of them before the store \
             asked for its index, and {went_on} went on and told of it; {note_left} went on from a note that could not be taken away",
            ended_by_the_first + went_on
        );
        assert!(wrong.is_empty(), "{} wrong, the first: {:#?}", wrong.len(), &wrong[..wrong.len().min(8)]);
    }
}

/// One open with these errors. False: not all of them came.
fn one(start: &Start, faults: &[(usize, u64)], seen: &mut Seen) -> bool {
    let what = format!("errors at {faults:?}");
    let on = Watched::new(&start.disk, start.promise, faults, false);
    let opened = on.open_store();
    let watch = std::mem::take(&mut *on.watch.lock().unwrap());
    // An open that goes on from an error tells of it
    if let (Ok(opening), true) = (&opened, watch.hit > 0) {
        if watch.before_the_index {
            seen.wrong.push(format!("{}, {what}: it went on from an error before it asked for its index", start.name));
        }
        match (&opening.index_broke, start.not_believed && watch.on == ["sync of not-told"]) {
            (Some(_), _) => {}
            (None, true) => {
                seen.note_left += 1;
                // nothing hangs on it: the next open finds a sound index and makes none
                let next = Watched::new(&on.files.disk(), Durability::Synced, &[], false).open_store().unwrap();
                assert!(!next.index_made_again && next.damage.is_empty(), "{}, {what}: {next:?}", start.name);
            }
            (None, false) => {
                seen.wrong.push(format!("{}, {what}: it went on from {:?} and tells nothing", start.name, watch.on))
            }
        }
    }
    if watch.hit < faults.len() {
        if watch.hit > 0 {
            seen.went_on += usize::from(opened.is_ok());
            seen.ended_by_the_first += usize::from(opened.is_err());
            seen.ended_before_the_index += usize::from(opened.is_err() && watch.before_the_index);
        }
        return false;
    }
    seen.faults += 1;
    seen.before_the_index += usize::from(watch.before_the_index);
    seen.failed += usize::from(opened.is_err());
    match watch.gone {
        Some(_) if start.not_believed => seen.not_believed += 1,
        // The open failed, and then a sync of the index too, when it was closed. Where syncs are not kept nobody would have believed it any
        // more. A delete is never this: that is the store's
        Some((disk, true)) if opened.is_err() && !start.is_believed(&disk) => seen.word_used += 1,
        Some((disk, _)) => {
            seen.gone += 1;
            let said = seen.told_by_the_next(start, &disk, &what);
            // and it is the reason that this open gives, if it gives any
            if let (Ok(opening), Some(_)) = (&opened, said) {
                assert_eq!(said, kind(&opening.index_broke), "{}, {what}", start.name);
            }
        }
        // an error, and the file is there: a sound one is of use to the next open
        // The word of the close counts once. Without it the index is not believed any more, as after a kill
        None if opened.is_err() && !start.is_believed(&on.files.disk()) => seen.word_used += 1,
        None if opened.is_err() => {
            let next = Watched::new(&on.files.disk(), start.promise, &[], false).open_store().unwrap();
            // a reason that was written down is told, also if the index was of use after all
            if next.index_broke.is_none() && !start.sound {
                seen.wrong.push(format!(
                    "{}, {what}: it was there, and the next open does not say what is wrong",
                    start.name
                ));
            }
            if next.index_made_again && start.sound {
                seen.wrong
                    .push(format!("{}, {what}: it was sound and there, and the next open made it again", start.name));
            }
        }
        None => {}
    }
    true
}

/// The operations of an open in which nothing fails.
fn operations(start: &Start) -> [u64; KINDS_OF_FAULT] {
    let on = Watched::new(&start.disk, start.promise, &[], false);
    let opening = on.open_store().unwrap();
    let watch = on.watch.lock().unwrap();
    // the exception is just these starts, and always there
    assert_eq!(watch.gone.is_some(), start.not_believed || !start.sound, "{}", start.name);
    assert_eq!(opening.index_broke.is_some(), !start.not_believed && !start.sound, "{}: {opening:?}", start.name);
    watch.count
}

#[test]
fn an_error_does_not_take_the_index_before_the_note() {
    let (mut seen, mut exceptions) = (Seen::default(), 0);
    for start in starts() {
        exceptions += usize::from(start.not_believed);
        operations(&start);
        for kind in 0..KINDS_OF_FAULT {
            assert!((0..).take_while(|n| one(&start, &[(kind, *n)], &mut seen)).count() > 5, "{}", start.name);
        }
    }
    seen.say("one error");
    assert_eq!(exceptions, 4, "of 16 kinds of start only those after a kill where syncs are not kept");
    assert!(seen.faults > 2000 && seen.before_the_index > 300 && seen.failed > 500 && seen.gone > 500, "{seen:?}");
    assert!(seen.word_used > 0 && seen.word_used < seen.faults / 5, "{seen:?}");
    assert_eq!(seen.note_left, 4, "one in each start where the index is not believed");
    assert!(seen.not_believed < seen.faults / 3, "{seen:?}");
}

#[test]
fn nor_do_two() {
    let mut seen = Seen::default();
    for start in starts() {
        let count = operations(&start);
        let mut rng = seeded(2);
        for _ in 0..env("PAIRS", 400) {
            let mut at = || {
                let kind = rng.below(KINDS_OF_FAULT as u64) as usize;
                (kind, rng.below(count[kind]))
            };
            let pair = [at(), at()];
            if pair[0] != pair[1] {
                one(&start, &pair, &mut seen);
            }
        }
    }
    seen.say("two errors");
    assert!(seen.faults > 1000 && seen.gone > 200, "{seen:?}");
    // an error before the store has asked for its index ends the open, so there is no second one behind it
    assert!(seen.before_the_index == 0 && seen.ended_before_the_index > 100, "{seen:?}");
    // it goes on in 1 to 8 under sixteen shifts, and each of them was asked whether it tells of its error
    assert!(seen.went_on <= 20 && seen.note_left <= 10, "{seen:?}");
}

/// An error, and the process is killed at any operation after it or before. If the index has gone by then the next open says why.
#[test]
fn nor_an_error_and_a_kill() {
    let mut seen = Seen::default();
    for start in starts().iter().filter(|s| !s.not_believed) {
        let count = operations(start);
        let mut rng = seeded(3);
        for _ in 0..env("KILLS", 60) {
            let kind = rng.below(KINDS_OF_FAULT as u64) as usize;
            let fault = (kind, rng.below(count[kind]));
            let on = Watched::new(&start.disk, start.promise, &[fault], true);
            _ = on.open_store();
            seen.faults += on.watch.lock().unwrap().hit;
            let record = on.files.record();
            for after in 0..=record.len() {
                let disk = record.disk(after, 1, &mut seeded(1));
                seen.kills += 1;
                if len(&disk) == 0 {
                    seen.gone += 1;
                    let what = format!("an error at {fault:?}, killed after {after} of {}", record.len());
                    seen.told_by_the_next(start, &disk, &what);
                }
            }
        }
    }
    seen.say("an error and a kill");
    assert!(seen.faults > 400 && seen.kills > 10_000 && seen.gone > 1000, "{seen:?}");
}

/// What an open tells of the log's losses, for the most part: the kinds, the bytes cut off, and whether statements are gone.
fn losses(o: &Opening) -> (BTreeSet<String>, u64, bool) {
    (o.damage.iter().map(|d| format!("{:?} in {}", d.kind, d.file)).collect(), o.cut, o.statements_lost)
}

/// A sound index, and the log has lost something. Then the index may go for that, also a loss that an open before this one has found
/// and written down: what it is a witness of is that loss, and not a reason of its own. It goes only when the loss is in the note. One
/// error at every operation, and the process ends when the index has gone, or the open failed: the next open tells all that one tells which
/// nothing disturbed, and so does the one behind a close in order.
#[test]
fn nor_does_a_loss_of_the_log() {
    let each = env("EACH", 5);
    let (mut disks, mut faults, mut gone, mut failed, mut lossy, mut wrong) = (0, 0, 0, 0, 0, vec![]);
    for start in starts().iter().filter(|s| s.name.ends_with(", sound")) {
        // the head of each file of the store, its first record, and the end of what is in it
        let files: Vec<_> =
            start.disk.0.iter().filter(|(n, b)| *n != "index" && *n != "reserve" && !b.is_empty()).collect();
        for (file, at) in files.iter().flat_map(|(n, _)| [0, 8, 1032, usize::MAX].map(|at| ((*n).clone(), at))) {
            let mut disk = start.disk.clone();
            let b = Arc::make_mut(disk.0.get_mut(&file).unwrap());
            let last = b.iter().rposition(|x| *x != 0).unwrap();
            b[at.min(last)] ^= 1;
            // all of it is gone
            if at == 0 {
                disk.0.remove(&file);
                // of a log that cannot be opened at all the error tells, each time
                if Watched::new(&disk, start.promise, &[], false).open_store().is_err() {
                    continue;
                }
            }
            disks += 1;
            let name = format!("{}, {file} is damaged at {}", start.name, at.min(last));
            let undisturbed = Watched::new(&disk, start.promise, &[], false).open_close_and_open();
            let want = [losses(&undisturbed.0), losses(&undisturbed.1)];
            // and one that has to read all of the log can know of more, but of nothing else than this
            let all =
                Watched::new(&without_index(disk.clone()).disk(), start.promise, &[], false).open_close_and_open();
            let all = losses(&all.0);
            lossy += usize::from(!want[0].0.is_empty());
            for kind in 0..KINDS_OF_FAULT {
                // every one with EACH=1; other ones on each disk
                for n in (disks % each..).step_by(each as usize) {
                    let on = Watched::new(&disk, start.promise, &[(kind, n)], false);
                    let opened = on.open_store();
                    let watch = std::mem::take(&mut *on.watch.lock().unwrap());
                    if watch.hit == 0 {
                        break;
                    }
                    faults += 1;
                    let mut left = vec![];
                    if let Some((disk, _)) = watch.gone {
                        gone += 1;
                        left.push(("the index had gone", disk));
                    }
                    if opened.is_err() {
                        failed += 1;
                        left.push(("the open had failed", on.files.disk()));
                    }
                    for (when, disk) in left {
                        let next = Watched::new(&disk, start.promise, &[], false).open_close_and_open();
                        for (told, want, which) in [
                            (losses(&next.0), &want[0], "the next"),
                            (losses(&next.1), &want[1], "the one behind a close"),
                        ] {
                            let less = !told.0.is_superset(&want.0) || told.1 < want.1 || want.2 && !told.2;
                            // more is right: an index that is made again reads all of the log
                            let more = told.0.iter().any(|t| !want.0.contains(t) && !all.0.contains(t))
                                || told.1 > want.1.max(all.1)
                                || told.2 && !(want.2 || all.2);
                            if less || more {
                                let error = (kind, n, &watch.on);
                                wrong.push(format!(
                                    "{name}, an error at {error:?}, {when}, {which}: {told:?}, undisturbed {want:?}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    println!("a loss of the log: {faults} errors, the index had gone in {gone}, {failed} opens failed, {lossy} of {disks} disks have a loss; {} WRONG", wrong.len());
    assert!(wrong.is_empty(), "{} wrong, the first: {:#?}", wrong.len(), &wrong[..wrong.len().min(8)]);
    assert!(lossy > 40 && faults > 5000 && gone > 2000 && failed > 4000, "{lossy}, {faults}, {gone}, {failed}");
}
