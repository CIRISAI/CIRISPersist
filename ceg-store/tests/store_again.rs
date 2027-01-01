//! An index that breaks while the store runs: it gives an error, or its engine panics, at any question and any change. The
//! store makes it again from the log and goes on; a change is there once, or not at all, and its caller knows which.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::Files,
    index::{Commit, Index, Line, Table, Walk},
    log::Change,
    sim::{Disk, Fault, SimFiles},
    store::{Broke, IndexNews, Opening, Settings, Store, Text},
    types::{At, Held, Id, Key, Number, Position, Put, Space},
    Error, Result,
};
use std::{
    collections::BTreeMap,
    ops::Range,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
};
use store_common::*;

/// When the index breaks: at the call with this number. And how: 0 an error, 1 a panic.
#[derive(Clone, Default)]
struct When {
    calls: Arc<AtomicU64>,
    at: Arc<AtomicU64>,
    /// Every call from then on, also of a new one.
    always: Arc<AtomicBool>,
    /// Only a question for one statement, whatever `at` says: it is made again well each time, and is of no use.
    questions: Arc<AtomicBool>,
    panics: bool,
    flushes: Arc<AtomicU64>,
    /// A reset waits as long as this is so.
    hold: Arc<AtomicBool>,
}

impl When {
    fn new(at: u64, panics: bool) -> Self {
        When { at: Arc::new(AtomicU64::new(at)), panics, ..When::default() }
    }
    fn break_now(&self) {
        self.at.store(self.calls.load(Ordering::SeqCst), Ordering::SeqCst);
    }
    fn heal(&self) {
        self.at.store(u64::MAX, Ordering::SeqCst);
        self.always.store(false, Ordering::SeqCst);
    }
}

/// An index that breaks. Broken, it gives nothing more until it is reset.
struct Breaks<I>(I, When, AtomicBool);

impl<I> Breaks<I> {
    fn new(index: I, when: &When) -> Self {
        Breaks(index, when.clone(), AtomicBool::new(false))
    }
    fn call(&self) -> Result<()> {
        if self.2.load(Ordering::SeqCst) {
            return Err(Error::Stopped);
        }
        let n = self.1.calls.fetch_add(1, Ordering::SeqCst);
        let at = self.1.at.load(Ordering::SeqCst);
        if n == at || n > at && self.1.always.load(Ordering::SeqCst) {
            self.2.store(true, Ordering::SeqCst);
            if self.1.panics {
                panic!("the engine panics, on purpose");
            }
            return Err(Error::Damaged { file: "index".into(), at: n });
        }
        Ok(())
    }
}

type Each<'a> = &'a mut dyn FnMut(Held) -> Walk;
type Ids<'a> = &'a mut dyn FnMut(&Id) -> Walk;

impl<I: Index> Index for Breaks<I> {
    fn covers(&self) -> (Position, Position, u64) {
        self.0.covers()
    }
    fn tied_to(&self) -> u64 {
        self.0.tied_to()
    }
    fn tie(&mut self, log: u64) -> Result<()> {
        self.call()?;
        self.0.tie(log)
    }
    fn add(&mut self, commit: &Commit) -> Result<()> {
        self.call()?;
        self.0.add(commit)
    }
    fn flush(&self) -> Result<()> {
        self.call()?;
        self.1.flushes.fetch_add(1, Ordering::SeqCst);
        self.0.flush()
    }
    fn reset(&mut self, rule: u64) -> Result<()> {
        self.2.store(false, Ordering::SeqCst);
        while self.1.hold.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        self.call()?;
        self.0.reset(rule)
    }
    fn feed(&self, after: Number, f: Each) -> Result<()> {
        self.call()?;
        self.0.feed(after, f)
    }
    fn voices(&self, row: &Id, f: Each) -> Result<()> {
        self.call()?;
        self.0.voices(row, f)
    }
    fn rows_from(&self, from: &Id, f: Ids) -> Result<()> {
        self.call()?;
        self.0.rows_from(from, f)
    }
    fn statement(&self, id: &Id) -> Result<Option<Held>> {
        if self.1.questions.load(Ordering::SeqCst) {
            self.1.break_now();
        }
        self.call()?;
        self.0.statement(id)
    }
    fn statements_from(&self, from: &Id, f: Ids) -> Result<()> {
        self.call()?;
        self.0.statements_from(from, f)
    }
    fn newest(&self) -> Result<Option<Held>> {
        self.call()?;
        self.0.newest()
    }
    fn namers(&self, named: &Id, f: Each) -> Result<()> {
        self.call()?;
        self.0.namers(named, f)
    }
    fn under(&self, key: &Key, f: Each) -> Result<()> {
        self.call()?;
        self.0.under(key, f)
    }
    fn rows_under(&self, keys: &[Key], after: Option<&Id>, f: Ids) -> Result<()> {
        self.call()?;
        self.0.rows_under(keys, after, f)
    }
    fn room(&self, room: &Key, families: &[u16], f: Each) -> Result<()> {
        self.call()?;
        self.0.room(room, families, f)
    }
    fn waiting(&self, missing: &Id, f: Each) -> Result<()> {
        self.call()?;
        self.0.waiting(missing, f)
    }
    fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>> {
        self.call()?;
        self.0.proof(number)
    }
    fn set_proofs(&mut self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
        self.call()?;
        self.0.set_proofs(proofs)
    }
    fn proofs_under(&self, rules: u64, after: Number, f: Each) -> Result<()> {
        self.call()?;
        self.0.proofs_under(rules, after, f)
    }
    fn lines(&self, table: Table, f: &mut dyn FnMut(Line) -> Walk) -> Result<()> {
        self.0.lines(table, f)
    }
    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        self.call()?;
        self.0.fact(space, key)
    }
    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], At) -> Walk) -> Result<()> {
        self.call()?;
        self.0.facts(space, from, f)
    }
    fn all_facts(&self, f: &mut dyn FnMut(Space, &[u8], At) -> Walk) -> Result<()> {
        self.call()?;
        self.0.all_facts(f)
    }
}

/// The simulated disk with such an index, for the common workload.
#[derive(Clone)]
struct Breaking(SimFiles, When);

type OnIt = Store<SimFiles, Breaks<Engine>, ByBytes>;

impl Place for Breaking {
    type Files = SimFiles;
    type Index = Breaks<Engine>;
    fn open_store(&self, version: u64, settings: Settings) -> Result<(OnIt, Opening)> {
        let index = || Ok(Breaks::new(engine(&self.0)?, &self.1));
        Store::open(Arc::new(self.0.clone()), index, ByBytes(version), settings)
    }
    fn delete_index(&self) -> Result<()> {
        self.0.delete("index")
    }
    fn operations(&self) -> u64 {
        self.0.operations()
    }
    fn touched(&self, operations: Range<u64>) -> Vec<(u64, String)> {
        self.0.touched(operations)
    }
}

fn put(n: u64, bytes: &[u8]) -> Put<'_> {
    Put { statement: id(100 + n), row: id(n), first_held: 1, bytes }
}
const BYTES: &[u8] = b"\0\0\0\0a statement";

/// The common workload, every kind of change there is, and the index breaks at one call of it: each in turn. No step fails,
/// and after each one everything is there and in its lists.
#[test]
fn it_goes_on_wherever_the_index_breaks() {
    const STEPS: usize = 2 * KINDS.len();
    let run = |when: &When| {
        let mut run = Run::new(&Breaking(SimFiles::new(), when.clone()), 5, settings(), None).unwrap();
        let mut news = 0;
        for step in 0..STEPS {
            run.step().unwrap_or_else(|e| panic!("step {step}: {e}"));
            news += run.store().index_news().len();
        }
        let said = lists(run.store()).unwrap();
        assert_eq!(content(run.store()).unwrap(), run.truth.names());
        let calls = when.calls.load(Ordering::SeqCst);
        when.heal();
        assert!(run.store().check().unwrap().found_nothing());
        (said, run.store().index_news().len() + news, calls)
    };
    let sound = When::new(u64::MAX, false);
    let (want, none, calls) = run(&sound);
    assert_eq!(none, 0);
    let step = if std::env::var("FULL").is_ok() { 1 } else { 7 };
    let (mut broke, all) = (AtomicU64::new(0), (0..calls).step_by(step).collect::<Vec<_>>());
    std::panic::set_hook(Box::new(|_| {}));
    let wrong: Vec<String> = std::thread::scope(|scope| {
        let parts = all.chunks(all.len().div_ceil(4)).map(|part| {
            let (run, want, broke) = (&run, &want, &broke);
            scope.spawn(move || {
                let mut wrong = vec![];
                for at in part {
                    for panics in [false, true] {
                        let when = When::new(*at, panics);
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&when))) {
                            Ok((said, news, _)) => {
                                broke.fetch_add(u64::from(news > 0), Ordering::Relaxed);
                                if said != *want {
                                    wrong.push(format!("call {at}, panics {panics}: other lists"));
                                }
                            }
                            Err(e) => {
                                let what = e.downcast_ref::<String>().cloned();
                                let what = what.or(e.downcast_ref::<&str>().map(|s| s.to_string()));
                                wrong.push(format!("call {at}, panics {panics}: {what:?}"));
                            }
                        }
                    }
                }
                wrong
            })
        });
        parts.collect::<Vec<_>>().into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    _ = std::panic::take_hook();
    println!(
        "{calls} calls, {} of them tried twice, {} times it broke while the store ran",
        all.len(),
        broke.get_mut()
    );
    assert!(wrong.is_empty(), "{} wrong, the first: {}", wrong.len(), wrong[0]);
    assert!(*broke.get_mut() > 100);
}

/// A change that meets a broken index, and the power goes at any operation of it, or the disk gives an error. The change is in
/// the store once or not at all, and if its caller was told that it is done it is there.
#[test]
fn a_change_is_there_once_or_not_at_all() {
    let mut cuts = Cuts::default();
    #[derive(Clone, Copy, Debug)]
    enum Does {
        Put,
        Erase,
        Facts,
        Piece,
    }
    let begun = || {
        let files = SimFiles::new();
        let when = When::new(u64::MAX, false);
        let (s, _) = Breaking(files.clone(), when.clone()).open_store(1, settings()).unwrap();
        (0..8).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
        s.change(&[Change { space: 1, key: b"k", value: Some(b"old") }]).unwrap();
        (files, when, s)
    };
    let act = |s: &OnIt, does: Does| match does {
        Does::Put => s.put(&[put(50, BYTES)]).map(drop),
        Does::Erase => s.erase(&id(3)).map(drop),
        Does::Facts => s.change(&[Change { space: 1, key: b"k", value: Some(b"new") }]),
        Does::Piece => s.put_piece(&id(9), 5, &mut &b"piece"[..]).map(drop),
    };
    // whether it is done, by what the store shows; anything between is wrong
    let is_done = |disk: Disk, does: Does, what: &str| -> bool {
        let files = SimFiles::from_disk(disk, false);
        let mut done = None;
        for _ in 0..2 {
            let (s, _) = open(&files).unwrap_or_else(|e| panic!("{what}: {e}"));
            let held = s.feed(0, 99).unwrap();
            let now = match does {
                Does::Put => {
                    assert!(matches!(held.len(), 8 | 9), "{what}: {} statements", held.len());
                    s.held(&id(150)).unwrap().is_some()
                }
                Does::Erase => s.statement(&id(103)).unwrap().unwrap().text == Text::Erased,
                Does::Facts => match s.fact(1, b"k").unwrap().as_deref() {
                    Some(b"new") => true,
                    Some(b"old") => false,
                    other => panic!("{what}: {other:?}"),
                },
                Does::Piece => match s.read_piece(&id(9), 0, 9).unwrap().as_deref() {
                    Some(b"piece") => true,
                    None => false,
                    other => panic!("{what}: {other:?}"),
                },
            };
            assert!(s.check().unwrap().found_nothing(), "{what}");
            assert!(done.is_none_or(|d| d == now), "{what}: the second open finds other things");
            done = Some(now);
        }
        done.unwrap()
    };
    let (mut looked, mut errors, mut kept, mut refused) = (0, 0, 0, 0);
    for does in [Does::Put, Does::Erase, Does::Facts, Does::Piece] {
        // at which call of the change the index breaks: its questions, and what it is told
        for call in 0..4 {
            let (files, when, s) = begun();
            let first = files.operations();
            when.at.store(when.calls.load(Ordering::SeqCst) + call, Ordering::SeqCst);
            act(&s, does).unwrap();
            let broke = !s.index_news().is_empty();
            let end = files.operations();
            std::mem::forget(s);
            if !broke {
                continue;
            }
            let (record, mut rng) = (files.record(), seeded(1));
            for after in first as usize..=end as usize {
                for variant in 0..3 {
                    let what = format!("{does:?}, broke at call {call}, cut after {after}, {variant}");
                    let done = is_done(cuts.disk(&record, after, variant, &mut rng), does, &what);
                    assert!(done || after < end as usize, "{what}: it was confirmed");
                    looked += 1;
                }
            }
            for at in first..end {
                for fault in [Fault::Full, Fault::ShortWrite, Fault::Sync] {
                    let what = format!("{does:?}, broke at call {call}, {fault:?} at {at}");
                    let (files, when, s) = begun();
                    when.at.store(when.calls.load(Ordering::SeqCst) + call, Ordering::SeqCst);
                    files.fail_at(at, fault);
                    let told = act(&s, does);
                    files.heal();
                    drop(s);
                    let done = is_done(files.disk(), does, &what);
                    // an error never says that nothing was kept, but where the log took nothing
                    assert!(done || told.is_err(), "{what}: it was confirmed");
                    if matches!(told, Err(Error::IndexBroken)) {
                        assert!(!done, "{what}: told that the index is broken, and it was kept");
                    }
                    kept += usize::from(told.is_ok());
                    refused += usize::from(told.is_err());
                    errors += 1;
                }
            }
        }
    }
    println!("{looked} cuts; {errors} errors of the disk, {kept} of them the caller did not have to know");
    assert!(looked > 200 && errors > 200 && kept > 50 && refused > 50, "{refused} refused");
}

/// It breaks again and again: twice, then the store tries no more. What does not need the index goes on, and a change that is
/// in the log is not taken back. Then the disk is good again.
#[test]
fn twice_and_then_no_more() {
    for panics in [false, true] {
        let mut when = When::new(u64::MAX, false);
        when.panics = panics;
        let (s, _) = Breaking(SimFiles::new(), when.clone()).open_store(1, settings()).unwrap();
        (0..5).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
        let held = s.held(&id(103)).unwrap().unwrap();

        // the last change is in the log when the index is told of it, and it breaks then
        when.always.store(true, Ordering::SeqCst);
        when.at.store(when.calls.load(Ordering::SeqCst) + 1, Ordering::SeqCst);
        assert!(s.put(&[put(5, BYTES)]).unwrap()[0].new, "it is kept");
        let news = s.index_news();
        assert!(news.len() == 2 && news.iter().all(|n| n.made_again == Some(false) && !n.facts_lost), "{news:?}");
        assert!(news.iter().all(|n| (n.why == Broke::Panicked) == panics), "{news:?}");

        let calls = when.calls.load(Ordering::SeqCst);
        assert!(matches!(s.held(&id(103)), Err(Error::IndexBroken)));
        assert!(matches!(s.row(&id(3)), Err(Error::IndexBroken)));
        assert!(matches!(s.put(&[put(6, BYTES)]), Err(Error::IndexBroken)));
        assert!(matches!(s.erase(&id(1)), Err(Error::IndexBroken)));
        assert!(matches!(s.change(&[Change { space: 1, key: b"k", value: None }]), Err(Error::IndexBroken)));
        assert!(matches!(s.begin_piece(&id(1), 1).map(drop), Err(Error::IndexBroken)));
        assert!(matches!(s.flush(), Err(Error::IndexBroken)) && !s.is_stopped());
        assert_eq!(when.calls.load(Ordering::SeqCst), calls, "it tries on");
        assert!(matches!(s.read(&held).unwrap().text, Text::Whole(b) if b == BYTES));
        // nor does the door for losses, but it has nobody to ask for names
        let losses = s.losses().unwrap();
        assert!(losses.no_index && losses.damage.is_empty() && losses.facts.is_empty(), "{losses:?}");
        assert!(s.segments() == 1 && s.usage(1).unwrap().live > 0 && s.usage_facts().is_ok());

        // the host says so, but it is not good yet
        s.index_try_again();
        assert!(matches!(s.held(&id(103)), Err(Error::IndexBroken)));
        assert_eq!(s.index_news().len(), 4);
        when.heal();
        assert!(matches!(s.held(&id(103)), Err(Error::IndexBroken)), "nobody has said that it is good");
        s.index_try_again();
        assert_eq!(s.held(&id(103)).unwrap(), Some(held));
        assert!(s.held(&id(105)).unwrap().is_some() && s.held(&id(106)).unwrap().is_none());
        assert!(s.index_news().len() == 5 && s.index_news()[4].made_again == Some(true));
        assert!(s.check().unwrap().found_nothing());
        // after a flush it may break twice again
        s.flush().unwrap();
        for n in 6..9 {
            when.break_now();
            s.put(&[put(n, BYTES)]).unwrap();
            s.flush().unwrap();
        }
        assert_eq!(s.feed(0, 99).unwrap().len(), 9);
        s.close().unwrap();
    }
}

/// It can be made again, and each time it breaks at the same question. That ends too.
#[test]
fn made_well_and_of_no_use() {
    let when = When::new(u64::MAX, false);
    let (s, _) = Breaking(SimFiles::new(), when.clone()).open_store(1, settings()).unwrap();
    (0..5).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
    when.questions.store(true, Ordering::SeqCst);
    assert!(matches!(s.held(&id(103)), Err(Error::IndexBroken)));
    let news = s.index_news();
    assert!(news.len() == 2 && news.iter().all(|n| n.made_again == Some(true)), "{news:?}");
    assert!(matches!(s.put(&[put(5, BYTES)]), Err(Error::IndexBroken)));
    when.questions.store(false, Ordering::SeqCst);
    when.heal();
    s.index_try_again();
    assert!(s.held(&id(103)).unwrap().is_some() && s.held(&id(105)).unwrap().is_none());
}

/// A real block of the real index is damaged, and whoever meets it first, a read or a change or the comparison, gets the right
/// answer or makes it possible. It is told of, with the place.
#[test]
fn a_damaged_block_does_not_stop_the_store() {
    const ROWS: u64 = 300;
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..ROWS).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
    s.close().unwrap();
    let whole = files.disk();
    let mut met = [0; 3];
    for block in 2..40 {
        for (by, met) in met.iter_mut().enumerate() {
            let files = SimFiles::from_disk(whole.clone(), false);
            let (s, _) = open(&files).unwrap();
            assert!(files.damage("index", block * 4096 + 99, 3));
            match by {
                0 => assert!((0..ROWS).all(|n| s.held(&id(100 + n)).unwrap().is_some())),
                1 => (0..ROWS).for_each(|n| assert_eq!(s.erase(&id(n)).unwrap(), 1)),
                _ => _ = s.check().unwrap(),
            }
            assert_eq!(s.feed(0, 999).unwrap().len(), ROWS as usize, "block {block}, {by}");
            assert!((0..ROWS).all(|n| s.row(&id(n)).unwrap().len() == 1));
            let news = s.index_news();
            assert!(!s.is_stopped() && news.len() < 2, "{news:?}");
            if let Some(IndexNews { why: Broke::Damaged { file, at }, made_again: Some(true), .. }) = news.first() {
                assert!(file == "index" && *at > 0);
                *met += 1;
            }
            // it asks for more than anybody before it
            let c = s.check().unwrap();
            assert!(c.found_nothing() || c.answer.broke_off.is_some() && s.held(&id(100)).unwrap().is_some());
            assert!(s.check().unwrap().found_nothing());
            // a block that nobody has met can still be met by the next open
            let mended = !s.index_news().is_empty();
            s.close().unwrap();
            assert!(!mended || !open(&files).unwrap().1.index_made_again);
        }
    }
    println!("blocks met by a read, by a change, by the comparison: {met:?}");
    assert!(met.iter().all(|n| *n > 3));
}

/// The facts have a hole that only this index could name. It is gone with it, and the store says so at once and for good. A
/// piece that is being written then is finished as ever.
#[test]
fn what_only_the_index_knew_is_told_of() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 0..60u8 {
        s.change(&[Change { space: 1, key: &[n % 30], value: Some(&[n; 200]) }]).unwrap();
        s.put(&[put(n.into(), &[n; 200])]).unwrap();
    }
    s.close().unwrap();
    let mut disk = files.disk();
    let own: Vec<_> = disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
    disk.0.remove(&own[own.len() - 2]);
    assert!(disk.0.remove("log-00000002").is_some());
    let files = SimFiles::from_disk(disk, false);
    let when = When::new(u64::MAX, false);
    let (s, opening) = Breaking(files.clone(), when.clone()).open_store(1, settings()).unwrap();
    assert!(!opening.facts_lost && !opening.statements_lost);
    let is_there = |s: &OnIt| (0..60).filter(|n| s.statement(&id(100 + n)).unwrap().is_some()).count();
    assert_eq!(is_there(&s), 60);
    let damaged = |s: &OnIt| (0..30).filter(|n| matches!(s.fact(1, &[*n]), Err(Error::Damaged { .. }))).count();
    let named = damaged(&s);
    assert!(named > 3);
    let mut w = s.begin_piece(&id(9), 6).unwrap();
    w.write(b"abc").unwrap();
    // there is no room to write down that they are lost: it is not made again before that is safe
    when.break_now();
    files.fail_at(files.operations(), Fault::Full);
    assert!(matches!(s.fact(1, &[1]), Err(Error::Full)));
    files.heal();
    // but each of them has an older value in the log, which says that it is lost
    assert_eq!((damaged(&s), s.facts(1, &[], 99).unwrap().len()), (named, 30));
    let news = s.index_news();
    assert!(news.len() == 2 && news.iter().all(|n| n.facts_lost && n.statements_lost), "{news:?}");
    assert!(news[0].made_again == Some(false) && news[1].made_again == Some(true), "{news:?}");
    assert!((30..60).contains(&is_there(&s)));
    w.write(b"def").unwrap();
    s.finish_piece(&mut w).unwrap();
    s.flush().unwrap();
    assert_eq!(s.read_piece(&id(9), 0, 9).unwrap().unwrap(), b"abcdef");
    // and one that is given up when the index breaks, at whichever question, leaves nothing
    for call in 0..6 {
        let mut w = s.begin_piece(&id(10), 600).unwrap();
        w.write(&[0xEE; 500]).unwrap();
        when.at.store(when.calls.load(Ordering::SeqCst) + call, Ordering::SeqCst);
        s.give_up_piece(w).unwrap();
        when.heal();
        assert!(!files.disk().0.values().any(|b| b.windows(99).any(|w| w == [0xEE; 99])), "{call}");
        s.flush().unwrap();
    }
    s.close().unwrap();
    let (_, opening) = open(&files).unwrap();
    assert!(opening.facts_lost && opening.statements_lost);
}

/// A statement that is there twice, and the index breaks between the erasures of its two copies: something was erased.
#[test]
fn an_erasure_of_several_copies_says_what_it_did() {
    for call in 0..12 {
        let files = SimFiles::new();
        let when = When::new(u64::MAX, false);
        let (s, _) = Breaking(files.clone(), when.clone()).open_store(1, settings()).unwrap();
        s.put(&[put(1, BYTES)]).unwrap();
        let at = s.held(&id(101)).unwrap().unwrap().at;
        assert!(files.damage("log-00000001", u64::from(at.offset + at.len) - 6, 1));
        assert!(s.put(&[put(1, BYTES)]).unwrap()[0].new);
        when.at.store(when.calls.load(Ordering::SeqCst) + call, Ordering::SeqCst);
        assert!(s.erase_voice(&id(101)).unwrap(), "call {call}");
        when.heal();
        assert!(s.voices(&id(1)).unwrap().iter().all(|h| h.erased) && !s.erase_voice(&id(101)).unwrap());
    }
}

/// Four who read and one who changes meet the broken index at once: it is made again once, and everybody gets their answer.
#[test]
fn many_meet_it_at_once() {
    many_meet(false);
    many_meet(true);
}

fn many_meet(panics: bool) {
    let when = When::new(u64::MAX, panics);
    let (s, _) = Breaking(SimFiles::from_disk(Disk::default(), false), when.clone()).open_store(1, settings()).unwrap();
    (0..200).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
    let done = AtomicBool::new(false);
    let reads = AtomicU64::new(0);
    const TIMES: usize = 30;
    std::thread::scope(|scope| {
        for t in 0..4 {
            let (s, done, reads) = (&s, &done, &reads);
            scope.spawn(move || {
                let mut rng = seeded(t);
                while !done.load(Ordering::Acquire) {
                    let n = rng.below(200);
                    assert_eq!(s.row(&id(n)).unwrap().len(), 1);
                    assert_eq!(s.feed(0, 200).unwrap().len(), 200);
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for n in 0..TIMES as u64 {
                let before = reads.load(Ordering::Relaxed);
                while reads.load(Ordering::Relaxed) < before + 20 {
                    std::thread::yield_now();
                }
                when.break_now();
                s.put(&[put(200 + n, BYTES)]).unwrap();
                s.flush().unwrap();
            }
        }));
        done.store(true, Ordering::Release);
        result.unwrap();
    });
    let news = s.index_news();
    println!("{} reads, made again {} times", reads.load(Ordering::Relaxed), news.len());
    assert!(news.len() <= TIMES && news.len() > TIMES / 2 && news.iter().all(|n| n.made_again == Some(true)));
    let kept: BTreeMap<_, _> = s.feed(0, 999).unwrap().iter().map(|h| (h.statement, h.number)).collect();
    assert_eq!(kept.len(), 200 + TIMES);
}

/// Whoever waits can learn why from another thread, before the making has read anything.
#[test]
fn it_is_told_before_it_begins() {
    let when = When::new(u64::MAX, false);
    let (s, _) = Breaking(SimFiles::new(), when.clone()).open_store(1, settings()).unwrap();
    (0..20).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
    when.hold.store(true, Ordering::SeqCst);
    when.break_now();
    std::thread::scope(|scope| {
        let read = scope.spawn(|| s.row(&id(1)).unwrap().len());
        let begun = std::time::Instant::now();
        let mut news = vec![];
        while news.is_empty() && begun.elapsed().as_secs() < 20 {
            news = s.index_news();
        }
        let waits = !read.is_finished();
        when.hold.store(false, Ordering::SeqCst);
        assert!(news.len() == 1 && news[0].made_again.is_none() && news[0].before == 21 && waits, "{news:?}");
        assert_eq!(read.join().unwrap(), 1);
    });
    let news = s.index_news();
    assert!(news.len() == 1 && news[0].made_again == Some(true), "{news:?}");
}

/// A making ends with a flush, and the store knows that: the next one is due `flush_every` commits later, and what asks
/// for a flush first has none to do.
#[test]
fn a_making_is_a_flush() {
    let when = When::new(u64::MAX, false);
    let settings = Settings { flush_every: 10, ..settings() };
    let (s, _) = Breaking(SimFiles::new(), when.clone()).open_store(1, settings).unwrap();
    let flushes = || when.flushes.load(Ordering::SeqCst);
    (0..5).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
    s.change(&[Change { space: 1, key: b"k", value: Some(b"v") }]).unwrap();
    let before = flushes();
    when.break_now();
    assert_eq!(s.row(&id(1)).unwrap().len(), 1);
    assert_eq!((s.index_news().len(), flushes()), (1, before + 1));
    _ = s.tidy_facts(false).unwrap();
    assert_eq!(flushes(), before + 1, "nothing was new");
    when.break_now();
    assert_eq!(s.row(&id(1)).unwrap().len(), 1);
    assert_eq!((s.index_news().len(), flushes()), (2, before + 2));
    (10..19).for_each(|n| _ = s.put(&[put(n, BYTES)]).unwrap());
    assert_eq!(flushes(), before + 2, "it is not due yet");
    s.put(&[put(19, BYTES)]).unwrap();
    assert_eq!(flushes(), before + 3);
}

/// How long it takes: `ROWS=1000000 cargo test --release --test store_again -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn how_long_it_takes() {
    let rows = env("ROWS", 20_000);
    let folder = std::env::temp_dir().join(format!("ceg-store-again-{}", std::process::id()));
    let (s, _) = Store::open_folder(&folder, ByBytes(1), Settings::default()).unwrap();
    let bytes = |n: u64| statement(&[n as u8], &[n as u8 % 50, 60], 1 + n as u8 % 20, n as u8, &[n as u8; 600]);
    for from in (0..rows).step_by(256) {
        let all: Vec<_> = (from..rows.min(from + 256)).map(|n| (n, bytes(n))).collect();
        s.put(&all.iter().map(|(n, b)| put(*n, b)).collect::<Vec<_>>()).unwrap();
    }
    s.close().unwrap();
    let (s, _) = Store::open_folder(&folder, ByBytes(1), Settings::default()).unwrap();
    // every block of the index, but the heads
    let path = folder.join("index");
    let mut index = std::fs::read(&path).unwrap();
    index.iter_mut().skip(3 * 4096).step_by(4096).for_each(|b| *b ^= 1);
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    use std::io::Write;
    (&file).write_all(&index).unwrap();
    let begun = std::time::Instant::now();
    assert!(s.held(&id(100 + rows / 2)).unwrap().is_some());
    let took = begun.elapsed();
    println!("{rows} rows: the read that met it took {took:?}; {:?}", s.index_news());
    assert_eq!(s.index_news().len(), 1);
    let begun = std::time::Instant::now();
    let losses = s.losses().unwrap();
    println!("the door for all losses: {:?}", begun.elapsed());
    assert!(losses.damage.is_empty() && losses.statements.is_empty());
    drop(s);
    std::fs::remove_dir_all(&folder).unwrap();
}
