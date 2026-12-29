//! The comparison of an open store's index with its log: it says nothing where nothing is wrong, says what is wrong
//! where something is, changes nothing, and lets others read meanwhile.
mod store_common;
use ceg_store::{
    check::{How, Part, Wrong},
    files::Files,
    index::{Commit, Index, Line, MemoryIndex, Table, Walk},
    log::Change,
    sim::{Rng, SimFiles},
    store::{Checked, Settings, Store, Text},
    types::{At, Held, Id, Key, Number, Position, Put, Space},
    Error, Result,
};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};
use store_common::*;

fn put(statement: u64, row: u64, bytes: &[u8]) -> Put<'_> {
    Put { statement: id(100 + statement), row: id(row), first_held: 7, bytes }
}

/// After every step of the common workload nothing is found, and nothing is changed by looking.
#[test]
fn nothing_is_found_in_a_store_that_is_right() {
    for seed in 1..=3 {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        for step in 0..2 * KINDS.len() {
            run.step().unwrap();
            let (disk, done) = (files.disk(), files.operations());
            let found = run.store().check().unwrap();
            assert!(found.found_nothing(), "seed {seed}, step {step}: {found:?}");
            assert!(found.answer.by_rule && found.damage.is_empty() && found.answer.left_out == 0);
            assert!(files.disk() == disk && files.operations() == done, "it wrote something");
        }
    }
}

/// What the index does wrong.
#[derive(Clone, Debug, PartialEq)]
enum Does {
    Right,
    /// One list by key is without its newest entry.
    Omits(Key),
    /// A line that the log says nothing of.
    Adds(Line),
    /// It has this fact, in place of what it has of that key, however it is asked.
    HasFact(Space, Vec<u8>, At),
    Fails,
    /// The same at the very end, when the lists are asked for as a caller does.
    FailsLate,
    Panics,
    /// It waits in the middle of a comparison: it says so, and goes on when it is told to.
    Waits,
}

type Waits = Arc<(Mutex<mpsc::Sender<()>>, Mutex<mpsc::Receiver<()>>)>;

/// The model, with something wrong while it is compared.
struct Odd<I>(I, Arc<Mutex<Does>>, Waits);
type Each<'a> = &'a mut dyn FnMut(Held) -> Walk;

impl<I: Index> Odd<I> {
    /// A table and one line more.
    fn with(&self, line: Line, table: Table, f: &mut dyn FnMut(Line) -> Walk) -> Result<()> {
        let mut all = vec![line];
        self.0.lines(table, &mut |l| {
            match (&l, &all[0]) {
                (Line::Fact(a, b, _), Line::Fact(x, y, _)) if (a, b) == (x, y) => {}
                _ => all.push(l),
            }
            Walk::On
        })?;
        all.sort();
        all.into_iter().for_each(|l| _ = f(l));
        Ok(())
    }
}

impl<I: Index> Index for Odd<I> {
    fn leave_file(&self, leave: bool) {
        self.0.leave_file(leave)
    }
    fn covers(&self) -> (Position, Position, u64) {
        self.0.covers()
    }
    fn add(&mut self, commit: &Commit) -> Result<()> {
        self.0.add(commit)
    }
    fn flush(&self) -> Result<()> {
        self.0.flush()
    }
    fn tied_to(&self) -> u64 {
        self.0.tied_to()
    }
    fn tie(&mut self, log: u64) -> Result<()> {
        self.0.tie(log)
    }
    fn reset(&mut self, rule: u64) -> Result<()> {
        self.0.reset(rule)
    }
    fn feed(&self, after: Number, f: Each) -> Result<()> {
        self.0.feed(after, f)
    }
    fn voices(&self, row: &Id, f: Each) -> Result<()> {
        self.0.voices(row, f)
    }
    fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.0.rows_from(from, f)
    }
    fn statement(&self, id: &Id) -> Result<Option<Held>> {
        self.0.statement(id)
    }
    fn statements_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.0.statements_from(from, f)
    }
    fn newest(&self) -> Result<Option<Held>> {
        self.0.newest()
    }
    fn namers(&self, named: &Id, f: Each) -> Result<()> {
        self.0.namers(named, f)
    }
    fn under(&self, key: &Key, f: Each) -> Result<()> {
        if *self.1.lock().unwrap() == Does::FailsLate {
            return Err(Error::Damaged { file: "index".into(), at: 9 });
        }
        let mut first = *self.1.lock().unwrap() == Does::Omits(*key);
        self.0.under(key, &mut |h| if std::mem::take(&mut first) { Walk::On } else { f(h) })
    }
    fn rows_under(&self, keys: &[Key], after: Option<&Id>, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.0.rows_under(keys, after, f)
    }
    fn room(&self, room: &Key, families: &[u16], f: Each) -> Result<()> {
        self.0.room(room, families, f)
    }
    fn waiting(&self, missing: &Id, f: Each) -> Result<()> {
        self.0.waiting(missing, f)
    }
    fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>> {
        self.0.proof(number)
    }
    fn set_proofs(&mut self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
        self.0.set_proofs(proofs)
    }
    fn proofs_under(&self, rules: u64, after: Number, f: Each) -> Result<()> {
        self.0.proofs_under(rules, after, f)
    }
    fn lines(&self, table: Table, f: &mut dyn FnMut(Line) -> Walk) -> Result<()> {
        let does = self.1.lock().unwrap().clone();
        match does {
            Does::Fails if table == Table::Keys => return Err(Error::Damaged { file: "index".into(), at: 9 }),
            Does::Panics if table == Table::Keys => panic!("on purpose"),
            Does::Waits if table == Table::Keys => {
                self.2 .0.lock().unwrap().send(()).unwrap();
                self.2 .1.lock().unwrap().recv().unwrap();
            }
            Does::Adds(line) if table == Table::Rooms => return self.with(line, table, f),
            Does::HasFact(space, key, at) if table == Table::Facts => {
                return self.with(Line::Fact(space, key, at), table, f);
            }
            _ => {}
        }
        self.0.lines(table, f)
    }
    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        match &*self.1.lock().unwrap() {
            Does::HasFact(s, k, at) if (*s, &k[..]) == (space, key) => Ok(Some(*at)),
            _ => self.0.fact(space, key),
        }
    }
    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], At) -> Walk) -> Result<()> {
        let does = self.1.lock().unwrap().clone();
        let Does::HasFact(s, k, at) = does else { return self.0.facts(space, from, f) };
        let mut all = std::collections::BTreeMap::new();
        self.0.facts(space, from, &mut |key, at| {
            all.insert(key.to_vec(), at);
            Walk::On
        })?;
        if s == space && k[..] >= *from {
            all.insert(k, at);
        }
        for (key, at) in all {
            if f(&key, at) == Walk::Stop {
                break;
            }
        }
        Ok(())
    }
}

type OddStore = Store<SimFiles, Odd<MemoryIndex>, ByBytes>;

/// Four statements in it; what makes it do wrong; what says that it waits, and what lets it go on.
fn odd() -> (OddStore, Arc<Mutex<Does>>, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let ((say, waits), (go, wait)) = (mpsc::channel(), mpsc::channel());
    let does = Arc::new(Mutex::new(Does::Right));
    let index = Odd(MemoryIndex::new(), does.clone(), Arc::new((Mutex::new(say), Mutex::new(wait))));
    let s = Store::open(Arc::new(SimFiles::new()), || Ok(index), ByBytes(1), settings()).unwrap().0;
    for n in 1..=4 {
        s.put(&[put(n, n, &statement(&[2], &[4], 1, 0, b"text"))]).unwrap();
    }
    (s, does, waits, go)
}

/// It says which row and which list. The store goes on: a difference is no error.
#[test]
fn it_says_what_is_wrong_and_where() {
    let (s, does, ..) = odd();
    assert!(s.check().unwrap().found_nothing());
    *does.lock().unwrap() = Does::Omits(key(4));
    let found = s.check().unwrap();
    assert!(!found.found_nothing());
    let d = &found.answer.differences[0];
    assert!(d.part == Part::Asked && d.wrong == Wrong::Asked, "{d:?}");
    assert!(matches!(&d.entry, Some(Line::Key(k, _)) if *k == key(4)), "{d:?}");

    let line = Line::Room(key(9), 3, 2);
    *does.lock().unwrap() = Does::Adds(line.clone());
    let found = s.check().unwrap();
    let told = found.answer.differences.iter();
    assert!(told.clone().any(|d| {
        d.part == Part::Table(Table::Rooms)
            && d.wrong == Wrong::TooMany
            && d.number == Some(2)
            && d.entry == Some(line.clone())
    }));
    assert!(told.clone().all(|d| matches!(d.entry, Some(Line::Room(..)))), "{found:?}");

    *does.lock().unwrap() = Does::Right;
    assert!(s.check().unwrap().found_nothing() && !s.is_stopped());
    s.put(&[put(5, 5, b"\0\0\0\0")]).unwrap();
}

/// The index gives an error or its engine panics: nobody takes that for "nothing found", and the store stops.
#[test]
fn an_index_that_breaks_off_stops_the_store() {
    for how in [Does::Fails, Does::FailsLate, Does::Panics] {
        let (s, does, ..) = odd();
        *does.lock().unwrap() = how.clone();
        let found = s.check().unwrap();
        assert!(!found.found_nothing() && found.answer.differences.is_empty());
        match (&how, &found.answer.broke_off) {
            (Does::Fails | Does::FailsLate, Some(Error::Damaged { at: 9, .. }))
            | (Does::Panics, Some(Error::Stopped)) => {}
            other => panic!("{other:?}"),
        }
        assert!(s.is_stopped());
        assert!(matches!(s.put(&[put(5, 5, b"\0\0\0\0")]), Err(Error::Stopped)));
        assert!(matches!(s.check(), Err(Error::Stopped)));
        // what was confirmed is still read
        assert!(matches!(s.statement(&id(101)).unwrap().unwrap().text, Text::Whole(_)));
    }
}

/// While it compares, others read, and a change waits until it is done.
#[test]
fn others_read_meanwhile_and_a_change_waits() {
    let (s, does, waits, go) = odd();
    *does.lock().unwrap() = Does::Waits;
    let was_put = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let check = scope.spawn(|| s.check().unwrap());
        waits.recv_timeout(Duration::from_secs(20)).unwrap();
        let change = scope.spawn(|| {
            s.put(&[put(5, 5, b"\0\0\0\0")]).unwrap();
            was_put.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(50));
        // with a change waiting too: in another thread, so that one that waits is told of
        let (say, read) = mpsc::channel();
        scope.spawn(|| {
            let say = say;
            assert!(matches!(s.statement(&id(101)).unwrap().unwrap().text, Text::Whole(_)));
            assert_eq!((s.under(&key(4), 9).unwrap().len(), s.row(&id(2)).unwrap().len()), (4, 1));
            assert_eq!((s.feed(0, 9).unwrap().len(), s.held(&id(105)).unwrap()), (4, None));
            say.send(()).unwrap();
        });
        let read = read.recv_timeout(Duration::from_secs(10));
        let too_early = was_put.load(Ordering::SeqCst);
        // before anything fails: whoever waits must be let go
        go.send(()).unwrap();
        assert!(read.is_ok(), "a read waited for the comparison");
        assert!(!too_early, "a change did not wait for it");
        assert!(check.join().unwrap().found_nothing());
        change.join().unwrap();
    });
    *does.lock().unwrap() = Does::Right;
    assert!(s.check().unwrap().found_nothing());
    assert_eq!(s.feed(0, 9).unwrap().len(), 5);
}

/// The common store with somebody who changes it, two who read and one who compares again and again.
#[test]
fn it_is_right_at_every_moment_of_the_work() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = Rng(3);
    let all: Vec<Vec<u8>> = (0..300).map(|_| random_statement(&mut rng)).collect();
    let (done, reads) = (AtomicBool::new(false), AtomicUsize::new(0));
    let checks = std::thread::scope(|scope| {
        let check = scope.spawn(|| {
            let mut n = 0;
            while !done.load(Ordering::Acquire) {
                let found = s.check().unwrap();
                assert!(found.found_nothing(), "{found:?}");
                n += 1;
            }
            n
        });
        for t in 0..2 {
            let (s, done, reads) = (&s, &done, &reads);
            scope.spawn(move || {
                let mut rng = Rng(t);
                while !done.load(Ordering::Acquire) {
                    s.row(&id(rng.below(20))).unwrap();
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        // so that the others end, also when this one panics
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let end = Done(&done);
        for (n, b) in all.iter().enumerate() {
            let n = n as u64;
            s.put(&[put(n, n % 20, b)]).unwrap();
            match n % 10 {
                3 => _ = s.erase(&id(n % 20)).unwrap(),
                5 => _ = s.erase_voice(&id(100 + n / 2)).unwrap(),
                7 => s.change(&[Change { space: 1, key: &[n as u8 % 4], value: Some(&[1; 300]) }]).unwrap(),
                8 => s.set_proofs(&[(n / 2 + 1, 1, b"proof")]).unwrap(),
                9 => (1..s.segments()).for_each(|i| _ = s.tidy(i).unwrap()),
                _ => {}
            }
        }
        drop(end);
        check.join().unwrap()
    });
    println!("{checks} comparisons, {reads:?} reads");
    assert!(checks > 10 && reads.load(Ordering::Relaxed) > 100);
}

/// The log has begun a piece and taken it back, and the index was not told: only its position is behind.
#[test]
fn what_the_log_took_back_is_no_difference() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put(&[put(1, 1, b"\0\0\0\0")]).unwrap();
    // a file where a folder should be, so that the piece's own cannot be made
    files.open("bytes/00", true).unwrap().unwrap();
    let done = files.operations();
    assert!(s.begin_piece(&id(3), 5).is_err() && !s.is_stopped());
    assert!(files.operations() > done, "the log was not written to");
    let (disk, done) = (files.disk(), files.operations());
    let found = s.check().unwrap();
    assert!(found.found_nothing(), "{found:?}");
    assert!(files.disk() == disk && files.operations() == done, "it wrote something");
    // and the store goes on
    s.put(&[put(2, 2, b"\0\0\0\0")]).unwrap();
    assert!(s.check().unwrap().found_nothing());
}

/// Damage in the log is told of, and is no difference: the kept index knows more of that statement.
#[test]
fn damage_in_the_log_is_no_difference() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[9], &[4], 1, 1, &[b'x'; 200]);
    s.put(&[put(1, 1, &b)]).unwrap();
    s.put(&[put(2, 2, &b)]).unwrap();
    let at = s.held(&id(101)).unwrap().unwrap().at;
    assert!(files.damage("log-00000001", u64::from(at.offset) + 125, 3));
    let Checked { answer, damage, .. } = &s.check().unwrap();
    assert_eq!((answer.differences.len(), answer.left_out, damage.len()), (0, 1, 1), "{answer:?}");
    assert!(answer.parts.iter().all(|p| p.0 == Part::Table(Table::Proofs) || !matches!(p.1, How::No(_))));
}

/// A key that the index alone has is told of, also where the store has said that there may be such. One is lost if it was
/// taken along (its place has no length) or its segment is gone, and the log knows no other value.
#[test]
fn a_fact_too_many_is_told_of() {
    let files = SimFiles::new();
    let does = Arc::new(Mutex::new(Does::Right));
    let ((say, _waits), (_go, wait)) = (mpsc::channel(), mpsc::channel());
    let index = Odd(MemoryIndex::new(), does.clone(), Arc::new((Mutex::new(say), Mutex::new(wait))));
    let s = Store::open(Arc::new(files.clone()), || Ok(index), ByBytes(1), settings()).unwrap().0;
    s.change(&[Change { space: 1, key: b"b", value: Some(b"v") }]).unwrap();
    files.open("facts-indexed", true).unwrap().unwrap();
    let at = |segment| At { segment, offset: 1024, len: 64 };
    let named = At { len: 0, ..at(1) };
    for (key, at, given_up) in [(b"a", at(9), true), (b"a", named, true), (b"a", at(1), false), (b"b", at(9), false)] {
        *does.lock().unwrap() = Does::HasFact(1, key.to_vec(), at);
        let c = s.check().unwrap();
        assert_eq!((c.found_nothing(), c.given_up), (given_up, usize::from(given_up)), "{key:?} {at:?}: {c:?}");
    }
    // and not where the store has not said that there may be some
    Files::delete(&files, "facts-indexed").unwrap();
    *does.lock().unwrap() = Does::HasFact(1, b"a".to_vec(), at(9));
    let c = s.check().unwrap();
    assert!(!c.found_nothing() && c.given_up == 0);
}

/// Changes that are not flushed are in the index's memory, and redb writes them to its file when it needs the room, also for
/// a read. The comparison lets it write nothing; the changes are there afterwards and are flushed as ever. And an index that
/// turns out damaged keeps its file as it was, also when the store goes.
#[test]
#[cfg(feature = "redb")]
fn it_writes_nothing_beside_changes_that_are_not_flushed() {
    let settings = Settings { index_cache: Some(64 << 10), flush_every: u32::MAX, ..settings() };
    let bytes = statement(&[1, 2], &[2, 3], 1, 1, b"text");
    let filled = || {
        let files = SimFiles::new();
        let index = files.clone();
        let (s, _) = Store::open(Arc::new(files.clone()), || settings.open_index(index), ByBytes(1), settings).unwrap();
        for n in 0..12 {
            let puts: Vec<_> = (0..50).map(|m| put(n * 50 + m, n * 50 + m, &bytes)).collect();
            s.put(&puts).unwrap();
            if n == 8 {
                s.flush().unwrap();
            }
        }
        (files, s)
    };
    let (files, s) = filled();
    let (disk, done) = (files.disk(), files.operations());
    for _ in 0..2 {
        assert!(s.check().unwrap().found_nothing());
        assert!(files.disk() == disk && files.operations() == done, "it wrote something");
    }
    s.flush().unwrap();
    assert!(files.disk() != disk && s.check().unwrap().found_nothing());
    drop(s);

    let mut met = 0;
    for block in 2..40 {
        let (files, s) = filled();
        assert!(files.damage("index", block * 4096 + 99, 3));
        let disk = files.disk();
        let found = s.check().unwrap();
        if let Some(e) = &found.answer.broke_off {
            assert!(matches!(e, Error::Damaged { file, .. } if file == "index"), "{e}");
            assert!(!found.found_nothing() && s.is_stopped());
            met += 1;
        }
        assert!(files.disk() == disk, "block {block}: it wrote something");
        if found.answer.broke_off.is_some() {
            drop(s);
            assert!(files.disk() == disk, "block {block}: the end of the store wrote something");
        }
    }
    println!("{met} of 38 damaged blocks were met");
    assert!(met > 5);
}

/// The engine panics in the middle, with changes that are not flushed. They are in the log, and the store that stopped then
/// writes nothing any more, also when it goes.
#[test]
#[cfg(feature = "redb")]
fn after_a_panic_the_index_writes_nothing_when_it_goes() {
    let settings = Settings { flush_every: u32::MAX, ..settings() };
    let files = SimFiles::new();
    let does = Arc::new(Mutex::new(Does::Right));
    let ((say, _waits), (_go, wait)) = (mpsc::channel(), mpsc::channel());
    let open = |s: Settings| s.open_index(files.clone());
    let index = Odd(open(settings).unwrap(), does.clone(), Arc::new((Mutex::new(say), Mutex::new(wait))));
    let s = Store::open(Arc::new(files.clone()), || Ok(index), ByBytes(1), settings).unwrap().0;
    for n in 0..200 {
        s.put(&[put(n, n, b"\0\0\0\0")]).unwrap();
    }
    *does.lock().unwrap() = Does::Panics;
    let disk = files.disk();
    assert!(matches!(s.check().unwrap().answer.broke_off, Some(Error::Stopped)));
    assert!(files.disk() == disk);
    drop(s);
    assert!(files.disk() == disk, "the end of the store wrote something");
    let (s, _) = store_common::open(&files).unwrap();
    assert!(s.feed(0, 999).unwrap().len() == 200 && s.check().unwrap().found_nothing());
}
/// **What a damaged block of the index does to a store that runs, as the docs of `Store::check` say it.** Whoever meets it,
/// the comparison or an ordinary read, the index answers nothing more and the store stops: redb gives no answer after one
/// failed read. The log has everything, and opening makes the index again, but only once somebody has met the block there:
/// after a comparison that can take one open more. Should this fail because a store goes on, the docs can promise more.
#[test]
#[cfg(feature = "redb")]
fn a_damaged_index_stops_a_store_that_runs() {
    const ROWS: u64 = 300;
    let files = SimFiles::new();
    let (s, _) = store_common::open(&files).unwrap();
    for n in 0..ROWS {
        s.put(&[put(n, n, b"\0\0\0\0")]).unwrap();
    }
    s.close().unwrap();
    let whole = files.disk();
    let held = |s: &Store<_, _, ByBytes>| (0..ROWS).filter(|n| s.held(&id(100 + n)).is_ok_and(|h| h.is_some())).count();
    let mut opens = std::collections::BTreeMap::new();
    for block in 2..40 {
        for by_check in [true, false] {
            let files = SimFiles::from_disk(whole.clone(), false);
            let (s, opening) = store_common::open(&files).unwrap();
            assert!(!opening.index_made_again && files.damage("index", block * 4096 + 99, 3));
            let met = match by_check {
                true => s.check().unwrap().answer.broke_off.is_some(),
                false => held(&s) < ROWS as usize,
            };
            if !met {
                continue;
            }
            assert!(s.is_stopped() && held(&s) == 0, "block {block}");
            assert!(matches!(s.put(&[put(999, 999, b"\0\0\0\0")]), Err(Error::Stopped)));
            drop(s);
            let needed = (1..9).find(|_| {
                store_common::open(&files)
                    .is_ok_and(|(s, _)| held(&s) == ROWS as usize && s.check().unwrap().found_nothing())
            });
            *opens.entry((by_check, needed.expect("it never works again"))).or_insert(0) += 1;
        }
    }
    println!("(met by a check, opens until all is there) → blocks: {opens:?}");
    assert!(opens.keys().any(|k| k.0) && opens.keys().any(|k| !k.0));
}
