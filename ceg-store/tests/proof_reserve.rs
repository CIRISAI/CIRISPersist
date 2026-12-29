//! On a disk without one free byte the owner can still erase: an erasure, an erased voice, a deleted fact and the removal of a small
//! piece are taken, out of a file that is kept for that. Everything that adds something is refused and takes nothing of it. When it
//! is used up an erasure is refused whole. Asked of the store, with its index; `log_reserve.rs` asks the log alone.
//!
//! `FULL=1 cargo test --release --test proof_reserve -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    log::Change,
    sim::{
        harness::{power_cuts_in, Ledger, Plan, Seen, Subject},
        Fault, SimFile, SimFiles,
    },
    store::{Store, Text},
    types::{Id, Put},
    Error, Result,
};
use std::{
    collections::BTreeMap,
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};
use store_common::*;

const RESERVE: &str = "reserve";

fn reserve(files: &SimFiles) -> usize {
    files.disk().0.get(RESERVE).map_or(0, |b| b.len())
}

fn is_left(files: &SimFiles, text: &[u8]) -> bool {
    files.disk().0.values().any(|b| b.windows(text.len()).any(|w| w == text))
}

/// 600 rows of two voices, 600 facts, 60 pieces of 300 bytes. And their texts.
fn filled(files: &SimFiles) -> (Sim, BTreeMap<u64, [Vec<u8>; 2]>) {
    let (s, _) = open(files).unwrap();
    let (mut rng, mut texts) = (seeded(1), BTreeMap::new());
    for n in 0..600u64 {
        let both = [0, 1].map(|v| (v, statement(&[1], &[2], 1, 1, &text(&mut rng, 60))));
        let puts: Vec<Put> = both
            .iter()
            .map(|(v, b)| Put { statement: id(n << 8 | v), row: id(1 << 40 | n), first_held: 1, bytes: b })
            .collect();
        s.put(&puts).unwrap();
        texts.insert(n, both.map(|b| b.1));
    }
    let facts: Vec<_> = (0..600u32).map(|n| (n.to_be_bytes(), text(&mut rng, 30))).collect();
    let all: Vec<_> = facts.iter().map(|(k, v)| Change { space: 1, key: k, value: Some(v) }).collect();
    all.chunks(50).for_each(|c| s.change(c).unwrap());
    (0..60).for_each(|n| assert!(s.put_piece(&id(1 << 50 | n), 300, &mut &text(&mut rng, 300)[..]).unwrap()));
    (s, texts)
}

/// Each kind of change until the first one that is refused.
#[test]
#[ignore = "needs the reserve of part B, 0d58354a: take this off with it"]
fn what_erases_is_taken_and_what_adds_is_refused() {
    for kind in ["rows", "voices", "facts", "pieces"] {
        let files = SimFiles::new();
        let (s, texts) = filled(&files);
        s.note_the_end().unwrap();
        assert_eq!(reserve(&files), 64 << 10);
        files.set_free(Some(0));
        let adds = |when: &str| {
            let had = reserve(&files);
            let b = statement(&[1], &[2], 1, 1, b"new");
            let new = id(u64::MAX);
            let all = [
                ("a put", s.put(&[Put { statement: new, row: new, first_held: 1, bytes: &b }]).map(drop)),
                ("a new fact", s.change(&[Change { space: 1, key: b"new", value: Some(b"new") }])),
                (
                    "a deletion and a new fact in one",
                    s.change(&[
                        Change { space: 1, key: &599u32.to_be_bytes(), value: None },
                        Change { space: 1, key: b"new", value: Some(b"new") },
                    ]),
                ),
                ("a new piece", s.put_piece(&new, 5, &mut &b"bytes"[..]).map(drop)),
            ];
            for (what, r) in all {
                assert!(matches!(r, Err(Error::Full)), "{kind}, {when}: {what}: {r:?}");
            }
            assert_eq!(reserve(&files), had, "{kind}, {when}: what adds something has taken of the reserve");
            assert!(s.statement(&new).unwrap().is_none() && !s.has_piece(&new).unwrap());
            assert!(s.fact(1, b"new").unwrap().is_none() && s.fact(1, &599u32.to_be_bytes()).unwrap().is_some());
            assert!(!s.is_stopped(), "{kind}, {when}");
        };
        adds("before");
        let erase = |n: u64| match kind {
            "rows" => s.erase(&id(1 << 40 | n)).map(|n| assert_eq!(n, 2)),
            "voices" => s.erase_voice(&id(n << 8)).map(|is| assert!(is)),
            "facts" => s.change(&[Change { space: 1, key: &(n as u32).to_be_bytes(), value: None }]),
            _ => s.remove_piece(&id(1 << 50 | n)).map(|is| assert!(is)),
        };
        // what it is: (gone, whole)
        let is = |n: u64| {
            let voice = |v: u64| s.statement(&id(n << 8 | v)).unwrap().unwrap().text;
            match kind {
                "rows" => (
                    voice(0) == Text::Erased && voice(1) == Text::Erased,
                    voice(0) == Text::Whole(texts[&n][0].clone()) && voice(1) == Text::Whole(texts[&n][1].clone()),
                ),
                "voices" => (voice(0) == Text::Erased, voice(0) == Text::Whole(texts[&n][0].clone())),
                "facts" => {
                    let fact = s.fact(1, &(n as u32).to_be_bytes()).unwrap();
                    (fact.is_none(), fact.is_some_and(|f| f.len() == 30))
                }
                _ => {
                    let hash: Id = id(1 << 50 | n);
                    let piece = s.read_piece(&hash, 0, 999).unwrap();
                    (piece.is_none(), piece.is_some_and(|p| p.len() == 300))
                }
            }
        };
        let most = if kind == "pieces" { 60 } else { 590 };
        let mut n = 0;
        let refused = loop {
            if n == most {
                break false;
            }
            match erase(n) {
                Ok(()) => {
                    assert_eq!(is(n), (true, false), "{kind} {n}");
                    if kind == "rows" || kind == "voices" {
                        assert!(!is_left(&files, &texts[&n][0]), "{kind} {n}: the text is still in a file");
                    }
                    n += 1;
                }
                Err(Error::Full) => break true,
                Err(e) => panic!("{kind} {n}: {e}"),
            }
        };
        println!(
            "{kind}: {n} erased without a free byte, then refused: {refused}; left of the reserve: {}",
            reserve(&files)
        );
        // small segments, as here, cost more: each has a header
        assert!(n >= if kind == "pieces" { 60 } else { 150 }, "{kind}: only {n}");
        if refused {
            assert_eq!(is(n), (false, true), "{kind} {n}: refused, and not as it was");
            assert!(matches!(erase(n), Err(Error::Full)));
        }
        // some bytes may be left that were too few for the last one
        files.set_free(Some(0));
        adds("after");
        // every one before is still gone, also after the next open, which has no room either
        (0..n).for_each(|i| assert!(is(i).0, "{kind} {i}"));
        let (names, said) = (content(&s).unwrap(), lists(&s).unwrap());
        let copy = SimFiles::from_disk(files.disk(), false);
        copy.set_free(Some(0));
        let (again, opening) = open(&copy).unwrap();
        assert!(opening.damage.is_empty() && !opening.facts_lost && !opening.statements_lost, "{kind}: {opening:?}");
        assert!(
            content(&again).unwrap() == names && lists(&again).unwrap() == said,
            "{kind}: the next open has others"
        );
        // with room the same store goes on, and the reserve is whole again
        files.set_free(None);
        if refused {
            erase(n).unwrap();
            assert!(is(n).0);
        }
        s.note_the_end().unwrap();
        assert_eq!(reserve(&files), 64 << 10, "{kind}");
        s.put(&[Put { statement: id(7 << 40), row: id(7 << 40), first_held: 1, bytes: b"\0\0\0\0new" }]).unwrap();
        assert!(s.check().unwrap().found_nothing(), "{kind}");
        s.close().unwrap();
    }
}

/// The record of this erasure is larger than all of the reserve: it is refused whole, and what is kept for others stays.
#[test]
#[ignore = "needs the reserve of part B, 0d58354a: take this off with it"]
fn an_erasure_larger_than_the_reserve_takes_none_of_it() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let texts: Vec<_> = (0..1500u64).map(|n| statement(&[1, 2], &[3, 4], 1, 1, &n.to_be_bytes())).collect();
    for (n, some) in texts.chunks(20).enumerate() {
        let puts: Vec<Put> = some
            .iter()
            .enumerate()
            .map(|(i, b)| Put { statement: id((n * 20 + i) as u64), row: id(1 << 40), first_held: 1, bytes: b })
            .collect();
        s.put(&puts).unwrap();
    }
    s.put(&[Put { statement: id(1 << 41), row: id(1 << 41), first_held: 1, bytes: &texts[0] }]).unwrap();
    s.note_the_end().unwrap();
    files.set_free(Some(0));
    let before = (content(&s).unwrap(), lists(&s).unwrap());
    assert!(matches!(s.erase(&id(1 << 40)), Err(Error::Full)));
    assert_eq!(reserve(&files), 64 << 10);
    assert!(before == (content(&s).unwrap(), lists(&s).unwrap()) && !s.is_stopped());
    // the small one after it is taken
    assert_eq!(s.erase(&id(1 << 41)).unwrap(), 1);
    files.set_free(None);
    assert_eq!(s.erase(&id(1 << 40)).unwrap(), 1500);
}

/// The work of the other proofs, and then the disk has not one byte free: erasures of all kinds and changes that are refused, in
/// turn. The power goes at every step of all that.
struct Erases {
    work: Work,
    /// The store after the cut is opened on the full disk too.
    opened_full: bool,
    /// Full once more at this operation: somebody else has taken the room that was made.
    taken: Option<u64>,
    did: Mutex<BTreeMap<String, u64>>,
}
const PART: &str = "without a free byte";

impl Subject for Erases {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        if self.opened_full {
            files.set_free(Some(0));
        }
        let store = self.work.open(files);
        files.set_free(None);
        store
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut run = Run::new(files, self.work.seed, self.work.settings, Some(ledger))?;
        run.goes_on = true;
        for _ in 0..self.work.steps {
            run.step()?;
        }
        run.store().note_the_end()?;
        files.set_free(Some(0));
        let from = files.operations();
        if let Some(at) = self.taken {
            files.fail_at(from + at, Fault::Full);
        }
        for round in 0..3 {
            for what in ["a row", "a put", "a voice", "a fact", "a mixed change", "a piece", "a row"] {
                let done = match what {
                    "a row" => run.kind(Kind::Erase),
                    "a voice" => run.kind(Kind::EraseVoice),
                    "a piece" => run.kind(Kind::PieceRemoved),
                    "a fact" => run.delete_a_fact().map(drop),
                    "a put" => run.put_one(),
                    _ => run.delete_a_fact_and_put_one(),
                };
                let adds = ["a put", "a mixed change"].contains(&what);
                match done {
                    Ok(()) if !adds => {}
                    Err(Error::Full) if adds || self.taken.is_some() => {}
                    // the removal of a large piece makes room, and then there is some
                    Ok(()) => *self.did.lock().unwrap().entry(format!("{what} had room")).or_default() += 1,
                    Err(e) => {
                        return Err(Error::Io(std::io::Error::other(format!("round {round}, {what}: {e}"))));
                    }
                }
                if run.store().is_stopped() {
                    return Err(Error::Stopped);
                }
                if content(run.store())? != run.truth.names() {
                    return Err(Error::Invalid("not what it must be after a change without a free byte"));
                }
                *self.did.lock().unwrap().entry(what.to_owned()).or_default() += 1;
            }
        }
        ledger.part(PART, from..files.operations());
        files.heal();
        Ok(())
    }
    fn look(&self, store: Sim, files: &SimFiles, names: &[Vec<u8>]) -> Result<Seen> {
        self.work.look(store, files, names)
    }
}

fn erases(seed: u64, opened_full: bool, taken: Option<u64>) -> Erases {
    Erases { work: Work::strict(seed, 46), opened_full, taken, did: Default::default() }
}

#[test]
#[ignore = "needs the reserve of part B, 0d58354a: take this off with it"]
fn a_power_cut_while_there_is_not_a_free_byte() {
    let full = std::env::var("FULL").is_ok();
    for seed in 1..=if full { 20 } else { 2 } {
        for opened_full in [false, true] {
            let work = erases(seed, opened_full, None);
            let plan = Plan { seed, disks: if full { 5000 } else { 400 }, cut_the_opening: true };
            let r = power_cuts_in(&work, plan, PART, &SimFiles::new).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            println!("seed {seed}, opened on a full disk {opened_full}: {r}\n  {:?}", work.did.lock().unwrap());
            assert!(r.clean(), "seed {seed}, opened on a full disk {opened_full}: {r}");
        }
    }
}

/// Somebody else takes the room just when it was made: at each operation of all that. What erases is done whole or refused whole.
#[test]
#[ignore = "needs the reserve of part B, 0d58354a: take this off with it"]
fn somebody_else_takes_the_room() {
    let full = std::env::var("FULL").is_ok();
    let (mut tried, mut wrong) = (0, vec![]);
    for seed in 1..=if full { 10 } else { 2 } {
        for at in (0..400).step_by(if full { 1 } else { 3 }) {
            let work = erases(seed, false, Some(at));
            let files = SimFiles::new();
            if let Err(e) = work.work(&files, &Ledger::of(&files)) {
                wrong.push(format!("seed {seed}, at {at}: {e}"));
            }
            tried += 1;
        }
    }
    println!("{tried} tried, wrong: {} {:?}", wrong.len(), wrong.iter().take(4).collect::<Vec<_>>());
    assert!(wrong.is_empty());
}

/// One message, and nothing else.
fn put(s: &Sim, n: u64, size: usize) -> Result<()> {
    let b = statement(&[1], &[2], 1, 1, &vec![1; size]);
    s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &b }]).map(drop)
}

/// The reserve belongs to erasures, also what one of them has freed and not used. So as many erasures are taken while messages keep
/// coming in as without them, and no message is taken while the reserve is not whole.
#[test]
#[ignore = "0d58354a: an erasure cuts 8 KB off the reserve and what it does not use is anybody's: 8 erasures and not 169"]
fn messages_that_keep_coming_take_nothing_from_erasures() {
    let count = |size: Option<usize>| {
        let files = SimFiles::new();
        let (s, _) = filled(&files);
        s.note_the_end().unwrap();
        files.set_free(Some(0));
        let (mut n, mut taken) = (0u64, vec![]);
        loop {
            match s.erase(&id(1 << 40 | n)) {
                Ok(_) => n += 1,
                Err(Error::Full) => break,
                Err(e) => panic!("{e}"),
            }
            let Some(size) = size else { continue };
            // a message, a fact and a piece, and each again
            for i in 0..2u64 {
                let (new, had) = (1 << 45 | n << 2 | i, reserve(&files));
                let adds = [
                    ("a message", put(&s, new, size)),
                    ("a fact", s.change(&[Change { space: 1, key: &new.to_be_bytes(), value: Some(&vec![1; size]) }])),
                    ("a piece", s.put_piece(&id(new), size as u64, &mut &vec![1; size][..]).map(drop)),
                ];
                for (what, r) in adds {
                    match r {
                        Err(Error::Full) => {}
                        Ok(()) => taken.push(format!("{what} after {n} erasures, {had} bytes in the reserve")),
                        Err(e) => panic!("{what}: {e}"),
                    }
                }
            }
        }
        assert!(!s.is_stopped());
        (n, taken)
    };
    let (alone, _) = count(None);
    println!("without messages: {alone} erasures");
    let mut wrong = vec![];
    for size in [60, 600, 4000] {
        let (n, taken) = count(Some(size));
        println!("messages of {size} bytes keep coming: {n} erasures, {} taken {:?}", taken.len(), taken.first());
        if n != alone || !taken.is_empty() {
            wrong.push(size);
        }
    }
    assert!(wrong.is_empty(), "with messages of {wrong:?} bytes it is not as without");
}

/// The reserve is at 40 KB and the disk has 10 KB: too few to make it whole. So nothing that adds is taken, though it would fit. With
/// room the next one makes the reserve whole first, and only then writes its own record.
#[test]
#[ignore = "0d58354a: a change that adds something does not make the reserve whole"]
fn what_adds_makes_the_reserve_whole_first() {
    for what in ["a message", "a fact", "a piece", "a mixed change"] {
        let files = SimFiles::new();
        let (s, _) = filled(&files);
        s.note_the_end().unwrap();
        files.set_free(Some(0));
        let mut n = 0;
        while reserve(&files) > 40 << 10 {
            s.erase(&id(1 << 40 | n)).unwrap();
            n += 1;
        }
        let had = reserve(&files);
        let add = || match what {
            "a message" => put(&s, 1 << 45, 60),
            "a fact" => s.change(&[Change { space: 1, key: b"new", value: Some(b"value") }]),
            "a piece" => s.put_piece(&id(1 << 45), 5, &mut &b"bytes"[..]).map(drop),
            _ => s.change(&[
                Change { space: 1, key: &1u32.to_be_bytes(), value: None },
                Change { space: 1, key: b"new", value: Some(b"value") },
            ]),
        };
        files.set_free(Some(10 << 10));
        let before = (content(&s).unwrap(), lists(&s).unwrap());
        let r = add();
        assert!(matches!(r, Err(Error::Full)), "{what} on a disk with 10 KB, and {had} bytes in the reserve: {r:?}");
        assert!(before == (content(&s).unwrap(), lists(&s).unwrap()), "{what} was refused, and something is other");
        assert!(reserve(&files) >= had && !s.is_stopped());
        // and what erases is taken there
        s.erase(&id(1 << 40 | n)).unwrap();

        files.set_free(None);
        let from = files.operations();
        add().unwrap();
        assert_eq!(reserve(&files), 64 << 10, "{what}");
        let touched = files.touched(from..files.operations());
        let of = |name: &str| touched.iter().position(|t| t.1.starts_with(name));
        let own = [of("log-"), of("own-"), of("bytes/")].into_iter().flatten().min();
        assert!(of(RESERVE).is_some() && of(RESERVE) < own, "{what}: the reserve comes first: {touched:?}");
    }
}

type Tell = Box<dyn Fn() + Send>;
/// So many bytes has a write that an erasure overtakes.
const ON_ITS_WAY: usize = 777;

/// Tells whoever listens just when the reserve was cut, before anything is written into that room, and waits for them a moment.
#[derive(Clone)]
struct Told {
    files: SimFiles,
    cut: Arc<Mutex<Option<Tell>>>,
    /// The same just before bytes of a piece are written, once the store has let the write through.
    write: Arc<Mutex<Option<Tell>>>,
}
struct ToldFile(SimFile, Option<Told>);

impl Files for Told {
    type File = ToldFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<ToldFile>> {
        let told = (name == RESERVE || name.starts_with("bytes/")).then(|| self.clone());
        Ok(self.files.open(name, create)?.map(|f| ToldFile(f, told)))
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
        self.files.durability()
    }
}
impl File for ToldFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        // the writes to the reserve itself are of whole kilobytes
        if let (Some(told), true) = (&self.1, buf.len() == ON_ITS_WAY) {
            if let Some(tell) = &*told.write.lock().unwrap() {
                tell();
            }
        }
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        let is_cut = len < self.0.size()?;
        self.0.truncate(len)?;
        if let (true, Some(told)) = (is_cut, &self.1) {
            if let Some(tell) = &*told.cut.lock().unwrap() {
                tell();
            }
        }
        Ok(())
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// Pieces that were begun before the disk was full. Each time an erasure has cut the reserve, one of them is written to, by
/// another thread and at that very moment: before the record of the erasure is. The room is the erasure's all the same.
#[test]
#[ignore = "needs the reserve of part B, 2c3262c3: take this off with it"]
fn a_piece_that_was_begun_takes_nothing_from_erasures() {
    let count = |writes: bool| {
        let sim = SimFiles::new();
        let texts = filled(&sim).0;
        texts.close().unwrap();
        let files = Told { files: sim.clone(), cut: Default::default(), write: Default::default() };
        let (s, _) =
            Store::open(Arc::new(files.clone()), || settings().open_index(files.clone()), ByBytes(1), settings())
                .unwrap();
        let mut pieces: Vec<_> = (0..400u64).map(|n| s.begin_piece(&id(1 << 52 | n), 1 << 20).unwrap()).collect();
        s.note_the_end().unwrap();
        assert_eq!(reserve(&sim), 64 << 10);
        sim.set_free(Some(0));
        let (now, when) = mpsc::channel::<()>();
        let (done, is_done) = mpsc::channel::<bool>();
        if writes {
            *files.cut.lock().unwrap() = Some(Box::new(move || {
                if now.send(()).is_err() {
                    return;
                }
                // if it waits for the lock that the erasure has, it writes after it
                _ = is_done.recv_timeout(Duration::from_millis(50));
            }));
        } else {
            // the writer ends at once
            drop(now);
        }
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let mut taken = 0;
                while when.recv().is_ok() {
                    let Some(mut p) = pieces.pop() else { break };
                    let is = p.write(&[7; 1000]).is_ok();
                    taken += u64::from(is);
                    _ = done.send(is);
                }
                (taken, pieces)
            });
            let mut n = 0;
            while s.erase(&id(1 << 40 | n)).is_ok() {
                n += 1;
            }
            assert!(!s.is_stopped());
            *files.cut.lock().unwrap() = None;
            (n, writer.join().unwrap().0)
        })
    };
    let ((alone, _), (n, taken)) = (count(false), count(true));
    println!("{alone} erasures; {n} with pieces that are written to, which took room {taken} times");
    assert!(n == alone && taken == 0);
}

/// **The limit that stays**: a write to a piece that the store has let through, and before its bytes arrive an erasure cuts the
/// reserve. Then the bytes take of that room. How much is lost, and that nothing else is wrong.
#[test]
#[ignore = "needs the reserve of part B, 2c3262c3: take this off with it"]
fn a_write_on_its_way_takes_no_more_than_its_own_bytes() {
    const WRITES: u64 = 12;
    let sim = SimFiles::new();
    let (s, _) = filled(&sim);
    s.close().unwrap();
    let files = Told { files: sim.clone(), cut: Default::default(), write: Default::default() };
    let open = || Store::open(Arc::new(files.clone()), || settings().open_index(files.clone()), ByBytes(1), settings());
    let (s, _) = open().unwrap();
    let mut pieces: Vec<_> = (0..WRITES).map(|n| s.begin_piece(&id(1 << 52 | n), 1 << 20).unwrap()).collect();
    s.note_the_end().unwrap();
    sim.set_free(Some(0));
    // the write waits until the reserve is cut, and the erasure until the bytes have arrived
    let (on_its_way, is_on_its_way) = mpsc::channel::<()>();
    let (was_cut, is_cut) = mpsc::channel::<()>();
    let (arrived, has_arrived) = mpsc::channel::<bool>();
    let (is_cut, has_arrived) = (Mutex::new(is_cut), Mutex::new(has_arrived));
    *files.write.lock().unwrap() = Some(Box::new(move || {
        _ = on_its_way.send(());
        _ = is_cut.lock().unwrap().recv_timeout(Duration::from_millis(500));
    }));
    let taken = Arc::new(Mutex::new(0u64));
    let count = taken.clone();
    *files.cut.lock().unwrap() = Some(Box::new(move || {
        _ = was_cut.send(());
        if let Ok(true) = has_arrived.lock().unwrap().recv_timeout(Duration::from_millis(100)) {
            *count.lock().unwrap() += 1;
        }
    }));
    let (mut n, mut overtaken) = (0, 0);
    let mut erase = || match s.erase(&id(1 << 40 | n)) {
        Ok(voices) => {
            assert_eq!(voices, 2);
            n += 1;
            true
        }
        Err(Error::Full) => false,
        Err(e) => panic!("{e}"),
    };
    while let Some(mut p) = pieces.pop() {
        let more = std::thread::scope(|scope| {
            let writer = scope.spawn(|| arrived.send(p.write(&[7; ON_ITS_WAY]).is_ok()));
            // it is let through only while the reserve is whole
            if is_on_its_way.recv_timeout(Duration::from_millis(100)).is_ok() {
                overtaken += 1;
            }
            let more = erase();
            writer.join().unwrap().unwrap();
            more
        });
        // the host makes room, or notes the end: then the next write is let through
        sim.set_free(None);
        s.note_the_end().unwrap();
        sim.set_free(Some(0));
        assert!(more, "one write took the room of an erasure that had 64 KB");
    }
    (*files.cut.lock().unwrap(), *files.write.lock().unwrap()) = (None, None);
    while s.erase(&id(1 << 40 | n)).is_ok() {
        n += 1;
    }
    println!(
        "{overtaken} writes on their way, {} took room of the reserve, each {ON_ITS_WAY} bytes; {n} erasures",
        taken.lock().unwrap()
    );
    assert!(overtaken > 0 && !s.is_stopped());
    (0..n).for_each(|n| assert!(s.voices(&id(1 << 40 | n)).unwrap().iter().all(|h| h.erased)));
    let (names, all) = (content(&s).unwrap(), lists(&s).unwrap());
    sim.set_free(None);
    drop(s);
    let (s, opening) = open().unwrap();
    assert!(opening.damage.is_empty() && content(&s).unwrap() == names && lists(&s).unwrap() == all, "{opening:?}");
}

/// A store that never tidied its facts, on a disk without a free byte: facts are deleted until whole segments are needed no more.
/// Tidying gives their room back, and then something new is taken again.
#[test]
#[ignore = "needs the reserve of part B, 2c3262c3: take this off with it"]
fn the_first_tidying_of_facts_gives_room_back_on_a_full_disk() {
    let files = SimFiles::new();
    let (s, _) = filled(&files);
    s.note_the_end().unwrap();
    s.flush().unwrap();
    assert!(!files.disk().0.contains_key("own-first"), "it was tidied before");
    files.set_free(Some(0));
    for n in 0..300u32 {
        s.change(&[Change { space: 1, key: &n.to_be_bytes(), value: None }]).unwrap();
    }
    let size = || files.disk().0.iter().filter(|f| f.0.starts_with("own-")).map(|f| f.1.len()).sum::<usize>();
    let (before, mut steps) = (size(), vec![]);
    for _ in 0..40 {
        let r = s.tidy_facts(false);
        let end = !matches!(r, Ok(true));
        steps.push(r.map_err(|e| e.to_string()));
        if end {
            break;
        }
    }
    println!("the facts' files had {before} bytes, now {}; {steps:?}", size());
    assert!(!s.is_stopped());
    assert!(size() + (8 << 10) < before, "no room came back");
    assert!((0..300u32).all(|n| s.fact(1, &n.to_be_bytes()).unwrap().is_none()));
    assert!((300..600u32).all(|n| s.fact(1, &n.to_be_bytes()).unwrap().is_some()));
}
