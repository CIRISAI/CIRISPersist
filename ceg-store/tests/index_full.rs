//! A full disk: a write or a sync of the index that finds no room. Its file is as sound as it was, and `open_again` has it back
//! at the last flush, with the proofs, while the disk is still full.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::{least_room, Commit, Index, MemoryIndex, RedbIndex, CACHE},
    sim::{Disk, SimFile, SimFiles},
    types::{At, Entry, Position},
    Error, Result,
};
use index_common::*;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

const IDS: u64 = 60;
const CACHES: [usize; 4] = [0, 64 << 10, 1 << 20, CACHE];

/// The simulated disk, but a sync can find that there is no room, and it can promise nothing.
#[derive(Clone)]
struct Late {
    files: SimFiles,
    no_room: Arc<Mutex<bool>>,
    promise: Durability,
}
struct LateFile(SimFile, Arc<Mutex<bool>>);

impl Late {
    fn new(files: &SimFiles, promise: Durability) -> Self {
        Late { files: files.clone(), no_room: Arc::default(), promise }
    }
}
impl Files for Late {
    type File = LateFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<LateFile>> {
        Ok(self.files.open(name, create)?.map(|f| LateFile(f, self.no_room.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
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
impl File for LateFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        match *self.1.lock().unwrap() {
            true => Err(Error::Full),
            false => self.0.sync(),
        }
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// An index with commits and proofs, flushed, and the model that says the same.
struct Work<F: Files> {
    index: RedbIndex<F>,
    model: MemoryIndex,
    maker: Maker,
}

impl<F: Files> Work<F> {
    fn new(files: F, seed: u64, cache: usize, commits: u64) -> Self {
        let (index, model) = (RedbIndex::open_with_cache(files, cache).unwrap(), MemoryIndex::default());
        let mut w = Work { index, model, maker: Maker::new(seed, IDS) };
        for _ in 0..commits {
            let c = w.maker.commit();
            w.index.add(&c).unwrap();
            w.model.add(&c).unwrap();
        }
        let numbers = numbers(&w.model);
        let proofs: Vec<_> = numbers.iter().step_by(3).map(|n| (*n, 2, &b"a proof"[..])).collect();
        w.index.set_proofs(&proofs).unwrap();
        w.model.set_proofs(&proofs).unwrap();
        w.index.flush().unwrap();
        w
    }
    fn says_what_the_model_says(&self, what: &str) {
        same(&everything(&self.index, IDS).unwrap(), &everything(&self.model, IDS).unwrap(), what);
    }
}

fn numbers(i: &dyn Index) -> Vec<u64> {
    let mut all = vec![];
    i.feed(0, &mut |h| {
        all.push(h.number);
        ceg_store::index::Walk::On
    })
    .unwrap();
    all
}

fn has_proofs(i: &dyn Index) -> bool {
    numbers(i).iter().any(|n| i.proof(*n).unwrap().is_some())
}

/// Commits until the index needs room and finds none: the rest of the commits, which only the log has.
fn until_refused<F: Files>(w: &mut Work<F>, what: &str) -> Vec<Commit> {
    let mut tail = vec![];
    for _ in 0..400 {
        let c = w.maker.commit();
        tail.push(c.clone());
        let added = w.index.add(&c);
        if let Err(e) = added.and_then(|()| if tail.len() % 8 == 0 { w.index.flush() } else { Ok(()) }) {
            assert!(matches!(e, Error::Full), "{what}: {e}");
            assert!(matches!(w.index.newest(), Err(Error::Stopped)), "{what}");
            return tail;
        }
        // a flush that worked is the last one
        if tail.len() % 8 == 0 {
            tail.drain(..).for_each(|c| w.model.add(&c).unwrap());
        }
    }
    panic!("{what}: the disk was never full");
}

/// Room for none to some, and every size of the cache. Opened again it is at the last flush with its proofs, by the same file.
/// Told the rest while the disk is full it answers right, or says that it is full and nothing wrong. With room it goes on.
#[test]
fn a_write_without_room_costs_no_index() {
    for cache in CACHES {
        let (mut fitted, mut did_not) = (0, 0);
        for seed in 0..env("SEEDS", 12) {
            let files = SimFiles::new();
            let mut w = Work::new(files.clone(), seed, cache, 150);
            let what = format!("cache {cache}, seed {seed}");
            files.set_free(Some(seed * 9000));
            let tail = until_refused(&mut w, &what);
            files.set_free(Some(0));
            let before = files.operations();
            // stopped, and also with room it takes nothing before it is opened again
            files.set_free(None);
            assert!(matches!(w.index.flush(), Err(Error::Stopped)), "{what}");
            files.set_free(Some(0));

            w.index.open_again().unwrap();
            w.says_what_the_model_says(&what);
            assert!(has_proofs(&w.index), "{what}");
            let mut told = || {
                for c in &tail {
                    w.index.add(c)?;
                }
                Ok(())
            };
            match told() {
                Ok(()) => {
                    fitted += 1;
                    let mut all = w.model.clone();
                    tail.iter().for_each(|c| all.add(c).unwrap());
                    same(&everything(&w.index, IDS).unwrap(), &everything(&all, IDS).unwrap(), &what);
                    // the flush is refused again, and again nothing is lost
                    if let Err(e) = w.index.flush() {
                        assert!(matches!(e, Error::Full), "{what}: {e}");
                        w.index.open_again().unwrap();
                        w.says_what_the_model_says(&what);
                        tail.iter().for_each(|c| w.index.add(c).unwrap());
                    }
                }
                Err(e) => {
                    assert!(matches!(e, Error::Full), "{what}: {e}");
                    did_not += 1;
                    w.index.open_again().unwrap();
                    w.says_what_the_model_says(&what);
                }
            }
            // room again
            files.set_free(None);
            if w.index.covers() == w.model.covers() {
                tail.iter().for_each(|c| w.index.add(c).unwrap());
            }
            tail.iter().for_each(|c| w.model.add(c).unwrap());
            w.index.flush().unwrap();
            w.says_what_the_model_says(&what);
            // and it is safe: the power goes, and all that was not synced with it
            let record = files.record();
            let cut = SimFiles::from_disk(record.disk(record.len(), 0, &mut ceg_store::sim::Rng(shifted(seed))), false);
            let left = RedbIndex::open(cut).unwrap();
            same(&everything(&left, IDS).unwrap(), &everything(&w.model, IDS).unwrap(), format!("{what}, after a cut"));
            let operations = files.touched(before..files.operations());
            assert!(operations.iter().all(|(_, name)| name == "index"));
            w.index.open_again().unwrap();
            w.says_what_the_model_says(&what);
            assert!(has_proofs(&w.index) && w.index.thrown_away().is_none(), "{what}");
        }
        println!("cache {cache}: the rest fitted in memory {fitted} times, {did_not} times not");
        // a small cache does not hold it, and 1 MB does
        assert!(if cache < 1 << 20 { did_not > 5 } else { fitted > 5 }, "cache {cache}: {fitted}, {did_not}");
    }
}

/// The sync itself says that there is no room. Nobody knows what is on the disk then: the file is emptied, `open_again` says that
/// it is of no use, also with room again, and `reset` begins a new one.
#[test]
fn a_sync_without_room_costs_the_index() {
    let files = SimFiles::new();
    let late = Late::new(&files, Durability::Synced);
    let mut w = Work::new(late.clone(), 1, CACHE, 60);
    let c = w.maker.commit();
    w.index.add(&c).unwrap();
    *late.no_room.lock().unwrap() = true;
    assert!(matches!(w.index.flush(), Err(Error::Full)));
    assert_eq!(files.disk().0["index"].len(), 0);
    for no_room in [true, false] {
        *late.no_room.lock().unwrap() = no_room;
        assert!(matches!(w.index.open_again(), Err(Error::Damaged { .. })), "{no_room}");
        assert!(matches!(w.index.newest(), Err(Error::Stopped)));
        assert_eq!(files.disk().0["index"].len(), 0, "it began a new one");
    }
    w.index.reset(3).unwrap();
    assert_eq!(w.index.covers().2, 3);
    w.index.flush().unwrap();
}

/// What was refused may have changed the file all the same, or somebody else did: `open_again` believes it no more than an open.
/// On a volume that promises nothing all sums are compared; on any other a block is when it is read.
#[test]
fn open_again_does_not_trust_a_damaged_file() {
    for promise in [Durability::BestEffort, Durability::Synced] {
        let (mut refused, mut read, mut unseen) = (0, 0, 0);
        for at in (0..200_000u64).step_by(1500) {
            let files = SimFiles::new();
            let mut w = Work::new(Late::new(&files, promise), 2, CACHE, 60);
            files.set_free(Some(0));
            until_refused(&mut w, "damaged");
            files.set_free(None);
            // every second one is in the sums
            let at = if at % 3000 == 0 { 8192 + at / 3000 * 4 } else { at };
            if !files.damage("index", at, 3) {
                continue;
            }
            match w.index.open_again() {
                Err(e) => {
                    assert!(matches!(e, Error::Damaged { .. }), "{e}");
                    refused += 1;
                }
                Ok(()) => match everything(&w.index, IDS) {
                    Err(e) => {
                        assert!(matches!(e, Error::Damaged { .. }), "{e}");
                        read += 1;
                    }
                    Ok(says) => {
                        same(&says, &everything(&w.model, IDS).unwrap(), format!("a wrong bit at {at}"));
                        unseen += 1;
                    }
                },
            }
        }
        println!("{promise:?}: {refused} refused, {read} found when read, {unseen} where nothing reads");
        assert!(refused > 4 && refused + read > 30);
        assert!(promise != Durability::BestEffort || refused > 60);
    }
}

/// It works on an index that did not stop, and is then at the last flush or later; and it is refused where the file is to be left.
#[test]
fn open_again_of_a_sound_index() {
    let files = SimFiles::new();
    let mut w = Work::new(files.clone(), 3, CACHE, 60);
    let c = w.maker.commit();
    w.index.add(&c).unwrap();
    w.index.open_again().unwrap();
    if w.index.covers() != w.model.covers() {
        w.model.add(&c).unwrap();
    }
    w.says_what_the_model_says("opened again");
    // the file is gone: of no use, and nothing is begun
    files.delete("index").unwrap();
    assert!(matches!(w.index.open_again(), Err(Error::Damaged { .. })));
    assert!(!files.disk().0.contains_key("index"));
    w.index.reset(1).unwrap();
    #[cfg(feature = "check")]
    {
        w.index.leave_file(true);
        assert!(matches!(w.index.open_again(), Err(Error::Invalid(_))));
        w.index.leave_file(false);
        w.index.newest().unwrap();
    }
}

/// A file with holes, as real ones have: a write takes room for each block where nothing was written before.
#[derive(Clone)]
struct Holes(SimFiles, Arc<Mutex<(BTreeSet<u64>, u64)>>);
struct HolesFile(SimFile, Holes);

impl Files for Holes {
    type File = HolesFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<HolesFile>> {
        Ok(self.0.open(name, create)?.map(|f| HolesFile(f, self.clone())))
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
impl File for HolesFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let mut disk = self.1 .1.lock().unwrap();
        for block in at / 4096..(at + buf.len() as u64).div_ceil(4096) {
            if !disk.0.contains(&block) {
                disk.1 = disk.1.checked_sub(1).ok_or(Error::Full)?;
                disk.0.insert(block);
            }
        }
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.1 .1.lock().unwrap().0.retain(|block| block * 4096 < len);
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// The sums of a new group take their room before a block of the group does. Else the blocks could find room and the sums of a
/// new group not, and on a volume that promises nothing the open would refuse a sound index. For flushes of many sizes
/// that go on into a new group: how much room it takes is counted first, and then it is a few blocks too little, where the sums came last.
#[test]
fn the_sums_have_room_when_their_blocks_do() {
    let files = SimFiles::new();
    let with_room = |files: &SimFiles, taken: &BTreeSet<u64>, room: u64| {
        Holes(files.clone(), Arc::new(Mutex::new((taken.clone(), room))))
    };
    let holes = with_room(&files, &BTreeSet::new(), u64::MAX);
    let mut w = Work::new(holes.clone(), 4, CACHE, 60);
    let (big, numbers) = (vec![7; 60_000], numbers(&w.model));
    // proofs make it large: to somewhere in the first group
    let written = |h: &Holes| h.1.lock().unwrap().0.iter().max().copied().unwrap();
    for n in 0.. {
        if written(&holes) >= 700 {
            break;
        }
        w.index.set_proofs(&[(numbers[n % numbers.len()], 100, &big[..])]).unwrap();
        w.index.flush().unwrap();
    }
    let (disk, taken) = (files.disk(), holes.1.lock().unwrap().0.clone());
    drop(w);
    // all that a flush brings stays in this cache until then
    let open = |room| {
        let holes = with_room(&SimFiles::from_disk(disk.clone(), false), &taken, room);
        let index = RedbIndex::open_with_cache(holes.clone(), 64 << 20).unwrap();
        assert!(index.thrown_away().is_none());
        (index, holes)
    };
    let (mut refused, mut into_a_new_group) = (0, 0);
    for proofs in (20..=300).step_by(20) {
        let flush = |i: &mut RedbIndex<Holes>| {
            for n in 0..proofs {
                i.set_proofs(&[(numbers[n % numbers.len()], n as u64, &big[..(n + 1) * 200])])?;
            }
            i.flush()
        };
        let (mut index, holes) = open(1 << 40);
        flush(&mut index).unwrap();
        let takes = (1 << 40) - holes.1.lock().unwrap().1;
        into_a_new_group += usize::from(written(&holes) > 1027);
        for room in takes.saturating_sub(24)..takes {
            let (mut i, _) = open(room);
            let e = flush(&mut i).unwrap_err();
            assert!(matches!(e, Error::Full), "{e}");
            refused += 1;
            i.open_again().unwrap_or_else(|e| panic!("{proofs} proofs, room for {room} blocks of {takes}: {e}"));
            assert!(!everything(&i, IDS).unwrap().is_empty());
        }
    }
    println!("{refused} refused, {into_a_new_group} of 15 sizes go into a new group");
    assert!(into_a_new_group > 5 && refused > 200);
}

/// `least_room` is never more than the file takes, for the smallest rows there are, and not of another order.
#[test]
fn an_index_takes_at_least_so_much() {
    for (rows, per) in [(0, 1), (1, 1), (100, 1), (1000, 1000), (3000, 1000), (10_000, 1000), (100_000, 1000)] {
        let files = SimFiles::from_disk(Disk::default(), false);
        let mut i = RedbIndex::open(files.clone()).unwrap();
        let (mut n, mut rng) = (0, Rng(rows));
        let mut id = || {
            let mut id = [0; 32];
            id.chunks_mut(8).for_each(|c| c.copy_from_slice(&rng.next().to_be_bytes()));
            id
        };
        while n < rows {
            let mut entry = || {
                n += 1;
                let at = At { segment: 1, offset: n as u32, len: 9 };
                Entry { number: n, statement: id(), row: id(), first_held: 1, at, reading: Default::default() }
            };
            let entries = (0..per).map(|_| entry()).collect();
            let covers = Position { segment: 1, offset: n as u32 };
            i.add(&Commit { entries, covers, ..Commit::default() }).unwrap();
        }
        i.flush().unwrap();
        let (takes, least) = (files.disk().0["index"].len() as u64, least_room(rows));
        println!("{rows} rows, {per} in a commit: {takes} bytes, at least {least}");
        assert!(least <= takes && takes < 5 * least, "{rows}: {takes}, {least}");
    }
}

/// No index or one of no use, and no room to begin one: that is no error of opening. It covers nothing, why the old one was not
/// used is kept, nothing panics, and `reset` says that the disk is full until there is room. What was begun leaves no file behind, for the
/// next open would take that for an index that broke.
#[test]
fn no_room_is_no_error_of_opening() {
    let sound = SimFiles::new();
    drop(Work::new(sound.clone(), 6, CACHE, 60));
    for (what, damaged) in [("there was none", false), ("it was damaged", true)] {
        let (mut full, mut begun) = (0, 0);
        for free in (0..200_000).step_by(4096) {
            let mut disk = sound.disk();
            match damaged {
                true => Arc::make_mut(disk.0.get_mut("index").unwrap()).truncate(5000),
                false => _ = disk.0.remove("index"),
            }
            let files = SimFiles::from_disk(disk, false);
            files.set_free(Some(free));
            let mut i = RedbIndex::open(files.clone()).unwrap_or_else(|e| panic!("{what}, {free} free: {e}"));
            assert_eq!(i.thrown_away().is_some(), damaged, "{what}, {free} free");
            assert_eq!((i.covers(), i.tied_to()), Default::default());
            if i.newest().is_ok() {
                begun += 1;
                continue;
            }
            full += 1;
            assert!(matches!(i.newest(), Err(Error::Stopped)));
            assert!(matches!(i.all_facts(&mut |_, _, _| ceg_store::index::Walk::On), Err(Error::Stopped)));
            assert!(matches!(i.flush(), Err(Error::Stopped)));
            assert!(i.open_again().is_err());
            assert!(matches!(i.reset(4), Err(Error::Full)), "{what}, {free} free");
            assert!(!files.disk().0.contains_key("index"), "{what}, {free} free: a file is left");
            assert_eq!(i.thrown_away().is_some(), damaged);
            files.set_free(None);
            assert!(i.open_again().is_err());
            i.reset(4).unwrap();
            assert_eq!((i.covers().2, i.newest().unwrap()), (4, None));
            i.add(&Maker::new(1, IDS).commit()).unwrap();
            i.flush().unwrap();
        }
        println!("{what}: {full} times no room, {begun} times begun");
        assert!(full > 5 && begun > 5);
    }
}

/// `look` changes nothing: a sound index is what `open` gives; with one of no use, or none, it is stopped, says why, and leaves
/// every file byte for byte as it was, also when it is dropped. So whoever is killed then finds the same again. `reset` begins anew.
#[test]
fn a_look_leaves_what_is_of_no_use_as_it_is() {
    let sound = SimFiles::new();
    let w = Work::new(sound.clone(), 7, CACHE, 60);
    let says = everything(&w.model, IDS).unwrap();
    drop(w);
    let (whole, len) = (sound.disk(), sound.disk().0["index"].len());
    let (mut of_use, mut of_none, mut kinds) = (0, 0, BTreeSet::new());
    let mut rng = Rng(shifted(11));
    for n in 0..env("LOOKS", 1500) {
        let mut disk = whole.clone();
        let index = Arc::make_mut(disk.0.get_mut("index").unwrap());
        match n % 5 {
            0 => index.truncate(rng.to(len as u64) as usize),
            // both heads: neither is whole, or redb's own is another under a sum that is right
            1 => (0..2).for_each(|slot| index[slot * 4096 + rng.to(400) as usize] ^= 1 << rng.to(8)),
            2 => forge_heads(index, &mut rng),
            _ => {
                let at = rng.to(len as u64) as usize;
                index[at] ^= 1 << rng.to(8);
            }
        }
        if n == 0 {
            disk.0.remove("index");
        }
        for promise in [Durability::Synced, Durability::BestEffort] {
            let files = SimFiles::from_disk(disk.clone(), false);
            let on = Late::new(&files, promise);
            let mut i = RedbIndex::look(on.clone(), CACHE).unwrap();
            // of use as far as an open can see. Damage in a block is found when that is read
            if i.covers() != Default::default() {
                of_use += 1;
                assert!(i.thrown_away().is_none());
                match everything(&i, IDS) {
                    Ok(now) => same(&now, &says, format!("disk {n}")),
                    Err(e) => assert!(matches!(e, Error::Damaged { .. }), "disk {n}: {e}"),
                }
                continue;
            }
            of_none += 1;
            let why = |i: &RedbIndex<Late>| i.thrown_away().map(|e| e.to_string());
            let first = why(&i);
            kinds.extend(first.clone());
            assert_eq!(first.is_some(), n > 0, "disk {n}");
            assert!(i.tied_to() == 0 && matches!(i.newest(), Err(Error::Stopped)), "disk {n}");
            assert!(files.disk().0 == disk.0, "disk {n}, {promise:?}: a look changed it ({first:?})");
            drop(i);
            assert!(files.disk().0 == disk.0, "disk {n}, {promise:?}: closing changed it ({first:?})");
            i = RedbIndex::look(on, CACHE).unwrap();
            assert_eq!(why(&i), first, "disk {n}: the second look says something else");
            i.reset(2).unwrap();
            assert_eq!((i.newest().unwrap(), i.covers().2), (None, 2));
        }
    }
    println!("{of_use} of use, {of_none} of none, for {} reasons: {kinds:?}", kinds.len());
    assert!(of_use > 500 && of_none > 500 && kinds.len() > 3);
}

/// Some byte of redb's own head is another in both heads, under sums that are right.
fn forge_heads(index: &mut [u8], rng: &mut Rng) {
    let (at, bit) = (32 + rng.to(320) as usize, 1 << rng.to(8));
    for slot in 0..2 {
        let head = &mut index[slot * 4096..][..512];
        head[at] ^= bit;
        let sum = crc32fast::hash(&[&head[..24], &head[28..]].concat());
        head[24..28].copy_from_slice(&sum.to_le_bytes());
    }
}

/// Until an open has accepted the file redb gets no block written and no length set (`Blocks::accept`): that redb asks for neither
/// is a claim about redb, and this holds it. Did it ask, every open would throw a sound index away. An index that was
/// closed, or whose process was killed after any write, also one that was opening it, is taken by the next open.
#[test]
fn a_sound_index_is_never_thrown_away() {
    let (mut looks, mut in_an_open) = (0, 0);
    for (seed, cache) in [(1, 0), (2, 64 << 10), (3, CACHE)] {
        let files = SimFiles::new();
        let mut index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
        let (mut m, mut large) = (Maker::new(seed, IDS), 0);
        index.add(&m.commit()).unwrap();
        index.flush().unwrap();
        let begun = files.operations() as usize;
        for n in 1..=60u8 {
            index.add(&m.commit()).unwrap();
            // it grows over two groups, and gets shorter again
            if n % 5 == 0 && m.last > 0 {
                let bytes = vec![n; if n < 40 { 800_000 } else { 10 }];
                index
                    .set_proofs(&numbers(&index).iter().rev().take(2).map(|n| (*n, 1, &bytes[..])).collect::<Vec<_>>())
                    .unwrap();
            }
            if n % 4 == 0 {
                index.flush().unwrap();
            }
            large = large.max(files.disk().0["index"].len());
            if n % 15 == 0 {
                drop(index);
                index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
            }
        }
        drop(index);
        assert!(large > 5 << 20, "{large}: one group");
        let (record, closed) = (files.record(), files.disk());
        for after in (begun..=record.len()).step_by((record.len() / env("CUTS", 60) as usize).max(1)) {
            // killed: what it wrote is there
            let killed = SimFiles::from_disk(record.disk(after, 1, &mut ceg_store::sim::Rng(1)), true);
            let look = |files: &SimFiles, what: &str| {
                let i = RedbIndex::look(files.clone(), cache).unwrap();
                assert!(i.thrown_away().is_none(), "seed {seed}, after {after}, {what}: {:?}", i.thrown_away());
                i.newest().unwrap();
            };
            let before = killed.disk();
            look(&killed, "killed");
            looks += u32::from(before.0 != closed.0);
            let (opening, done) = (killed.record(), killed.disk());
            for after in 1..opening.len() {
                let disk = opening.disk(after, 1, &mut ceg_store::sim::Rng(1));
                in_an_open += u32::from(disk.0 != done.0);
                look(&SimFiles::from_disk(disk, false), "killed in the open or the close behind it");
            }
        }
    }
    println!("{looks} looks at an index whose process was killed, {in_an_open} at one that was killed while it opened or closed");
    assert!(looks > 100 && in_an_open > 100);
}

/// The index is sound, and its head cannot be written when it is accepted: a file system wants room to write over what is there, or a sync
/// fails. The open says so in `thrown_away`, and the file has all it had: opened once more it is taken, with its proofs.
#[test]
fn a_head_that_cannot_be_written_throws_nothing_away() {
    let sound = SimFiles::new();
    let mut w = Work::new(sound.clone(), 8, CACHE, 40);
    // killed in the middle of a sync, so that the two heads differ and both are written
    let c = w.maker.commit();
    w.index.add(&c).unwrap();
    w.model.add(&c).unwrap();
    let from = sound.operations() as usize;
    w.index.flush().unwrap();
    let record = sound.record();
    let head = |disk: &Disk, slot: usize| disk.0["index"][slot * 4096..][..512].to_vec();
    let disk = (from..record.len())
        .map(|after| record.disk(after, 1, &mut ceg_store::sim::Rng(1)))
        .rfind(|disk| head(disk, 0) != head(disk, 1))
        .unwrap();
    let mut seen = [0, 0];
    for sync in [false, true] {
        for n in 0..6 {
            let files = SimFiles::from_disk(disk.clone(), false);
            let error: fn() -> Error = match sync {
                true => || Error::Io(std::io::Error::other("a sync that fails")),
                false => || Error::Full,
            };
            let refuses = Refuses(files.clone(), Arc::new(Mutex::new(Some((sync, n, error)))));
            let i = RedbIndex::look(refuses.clone(), CACHE).unwrap();
            let was_hit = refuses.1.lock().unwrap().is_none();
            if !was_hit {
                assert!(i.thrown_away().is_none());
                continue;
            }
            seen[usize::from(sync)] += 1;
            match (sync, i.thrown_away()) {
                (true, Some(Error::Io(_))) | (false, Some(Error::Full)) => {}
                (_, other) => panic!("sync {sync}, number {n}: {other:?}"),
            }
            assert!(matches!(i.newest(), Err(Error::Stopped)));
            drop(i);
            let again = RedbIndex::look(refuses, CACHE).unwrap();
            assert!(again.thrown_away().is_none(), "sync {sync}, number {n}: {:?}", again.thrown_away());
            let says = everything(&again, IDS).unwrap();
            same(&says, &everything(&w.model, IDS).unwrap(), format!("sync {sync}, number {n}"));
        }
    }
    println!("{} writes and {} syncs were refused", seen[0], seen[1]);
    assert_eq!(seen, [2, 3]);
}
