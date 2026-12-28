//! What the store answers, what it does not do, and what several threads may do with it at once.
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::MemoryIndex,
    log::{Change, LOOSE, PIECES},
    sim::{harness::Found, Rng, SimFile, SimFiles},
    store::{Settings, Store, Text},
    types::{Id, Put},
    Error, Result,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, Mutex,
};
use store_common::*;

fn put(statement: u64, row: u64, bytes: &[u8]) -> Put<'_> {
    Put { statement: id(100 + statement), row: id(row), first_held: 7, bytes }
}

fn texts(voices: Vec<ceg_store::store::Voice>) -> Vec<Text> {
    voices.into_iter().map(|v| v.text).collect()
}

#[test]
fn every_read_of_the_design() {
    let files = SimFiles::new();
    let (s, opening) = open(&files).unwrap();
    assert_eq!(opening, Default::default());
    // row 1 names 2 and 3, under keys 4 and 5, in room 1 with family 256
    let (a, b, c) = (
        statement(&[2, 3], &[4, 5], 1, 2, b"the first"),
        statement(&[1], &[4], 1, 1, b"the second"),
        statement(&[], &[], 2, 2, b"a second voice"),
    );
    assert_eq!(s.put(&[put(1, 1, &a)]).unwrap(), [1]);
    assert_eq!(s.put(&[put(2, 2, &b), put(3, 1, &c)]).unwrap(), [2, 3]);
    let numbers = |held: Vec<ceg_store::types::Held>| held.iter().map(|h| h.number).collect::<Vec<_>>();
    for reopened in [false, true] {
        let again = reopened.then(|| open(&SimFiles::from_disk(files.disk(), false)).unwrap().0);
        let s = again.as_ref().unwrap_or(&s);
        assert_eq!(texts(s.row(&id(1)).unwrap()), [Text::Whole(a.clone()), Text::Whole(c.clone())]);
        assert!(s.row(&id(9)).unwrap().is_empty());
        let held = s.held(&id(102)).unwrap().unwrap();
        assert_eq!((held.number, held.row, held.first_held, held.erased), (2, id(2), 7, false));
        assert_eq!(s.held(&id(9)).unwrap(), None);
        assert_eq!(s.statement(&id(102)).unwrap().unwrap().text, Text::Whole(b.clone()));
        assert_eq!(numbers(s.namers(&id(1), 9).unwrap()), [2]);
        assert_eq!(numbers(s.under(&key(4), 9).unwrap()), [2, 1]);
        assert_eq!(numbers(s.under(&key(4), 1).unwrap()), [2]);
        assert!(s.under(&key(4), 0).unwrap().is_empty());
        assert_eq!(numbers(s.room(&key(1), &[1, 256]).unwrap()), [1, 2]);
        assert_eq!(numbers(s.room(&key(1), &[256]).unwrap()), [1]);
        assert_eq!(numbers(s.feed(1, 9).unwrap()), [2, 3]);
        assert_eq!(numbers(s.feed(0, 2).unwrap()), [1, 2]);
        assert_eq!(s.rows_from(&[0; 32], 9).unwrap(), [id(1), id(2)]);
        assert_eq!(s.rows_from(&id(2), 9).unwrap(), [id(2)]);
        assert_eq!(numbers(s.waiting(&id(3)).unwrap()), [1]);
        assert!(s.waiting(&id(2)).unwrap().is_empty());
    }
}

#[test]
fn a_statement_is_written_once() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let (a, b) = (statement(&[], &[1], 0, 0, b"one text"), statement(&[], &[1], 0, 0, b"another"));
    assert_eq!(s.put(&[put(1, 1, &a), put(1, 1, &a), put(2, 1, &b), put(1, 1, &a)]).unwrap(), [1, 1, 2, 1]);
    let before = files.operations();
    assert_eq!(s.put(&[put(2, 1, &b), put(1, 1, &a)]).unwrap(), [2, 1]);
    assert_eq!(s.put(&[]).unwrap(), []);
    assert_eq!(files.operations(), before, "nothing is written for what is held");
    assert_eq!(s.put(&[put(1, 1, &a), put(3, 1, &b)]).unwrap(), [1, 3]);

    // erased, and then put again: that is the caller's to decide, and it can be read
    assert_eq!(s.erase(&id(1)).unwrap(), 3);
    assert_eq!(s.erase(&id(1)).unwrap(), 0);
    assert_eq!(s.erase(&id(9)).unwrap(), 0);
    assert_eq!(s.statement(&id(101)).unwrap().unwrap().text, Text::Erased);
    assert!(s.held(&id(101)).unwrap().unwrap().erased);
    assert_eq!(s.put(&[put(1, 1, &a)]).unwrap(), [4]);
    assert_eq!(s.held(&id(101)).unwrap().unwrap().number, 4);
    assert_eq!(s.statement(&id(101)).unwrap().unwrap().text, Text::Whole(a.clone()));
    assert_eq!(s.put(&[put(1, 1, &a)]).unwrap(), [4]);
    assert_eq!(texts(s.row(&id(1)).unwrap()).iter().filter(|t| **t == Text::Erased).count(), 3);
}

/// The place in a list may be an old one: the statement moved, or was erased.
#[test]
fn what_a_list_gave_can_be_read_later() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = Rng(1);
    let all: Vec<Vec<u8>> = (0..40).map(|_| random_statement(&mut rng)).collect();
    all.iter().enumerate().for_each(|(i, b)| _ = s.put(&[put(i as u64, i as u64, b)]).unwrap());
    let old = s.feed(0, 100).unwrap();
    s.erase(&id(0)).unwrap();
    assert!(s.tidy(1).unwrap());
    assert!(!s.tidy(1).unwrap(), "nothing more to gain");
    assert!(matches!(s.tidy(s.segments()), Err(Error::Invalid(_))));
    assert!(matches!(s.tidy(0), Err(Error::Invalid(_))));
    let moved = s.feed(0, 100).unwrap().iter().zip(&old).filter(|(a, b)| a.at != b.at).count();
    assert!(moved > 2);
    assert_eq!(s.read(&old[0]).unwrap().text, Text::Erased);
    for (held, b) in old.iter().zip(&all).skip(1) {
        assert_eq!(s.read(held).unwrap().text, Text::Whole(b.clone()));
    }
    let nobody = ceg_store::types::Held { number: 77, ..old[0] };
    assert!(matches!(s.read(&nobody), Err(Error::Invalid(_))));
}

#[test]
fn facts_and_proofs() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let change = |key, value| Change { space: 3, key, value };
    s.change(&[change(b"a", Some(b"one value")), change(b"b", Some(b"two"))]).unwrap();
    s.change(&[change(b"a", Some(b"another")), change(b"b", None)]).unwrap();
    s.change(&[]).unwrap();
    assert_eq!(s.fact(3, b"a").unwrap().unwrap(), b"another");
    assert_eq!(s.fact(3, b"b").unwrap(), None);
    assert_eq!(s.facts(3, b"", 9).unwrap(), [b"a"]);
    assert!(s.facts(4, b"", 9).unwrap().is_empty());
    for space in [PIECES, LOOSE] {
        assert!(matches!(s.fact(space, b"a"), Err(Error::Invalid(_))));
        assert!(matches!(s.facts(space, b"a", 1), Err(Error::Invalid(_))));
        assert!(matches!(s.change(&[Change { space, key: b"a", value: None }]), Err(Error::Invalid(_))));
    }
    let b = statement(&[], &[], 0, 0, b"proven");
    s.put(&[put(1, 1, &b)]).unwrap();
    s.set_proof(1, 5, b"the proof").unwrap();
    assert_eq!(s.proof(1).unwrap(), Some((5, b"the proof".to_vec())));
    assert!(matches!(s.set_proof(2, 5, b"x"), Err(Error::Invalid(_))));
    assert!(!s.is_stopped(), "what is not possible changed nothing");
    s.erase(&id(1)).unwrap();
    assert_eq!(s.proof(1).unwrap(), None);
}

#[test]
fn pieces_whole_and_in_steps() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = text(&mut Rng(5), 200_000);
    let len = b.len() as u64;
    assert!(s.put_piece(&id(1), len, &mut &b[..]).unwrap());
    assert!(!s.put_piece(&id(1), len, &mut &b[..]).unwrap());
    assert_eq!((s.piece_len(&id(1)).unwrap(), s.piece_len(&id(2)).unwrap()), (Some(len), None));
    assert_eq!(s.read_piece(&id(1), 65_000, 2_000).unwrap().unwrap(), b[65_000..67_000]);
    assert_eq!(s.read_piece(&id(1), len - 5, 100).unwrap().unwrap(), b[b.len() - 5..]);
    assert_eq!(s.read_piece(&id(2), 0, 5).unwrap(), None);
    assert!(matches!(s.begin_piece(&id(1), 5), Err(Error::Invalid(_))));

    // two at a time, but not two of the same
    let (mut one, mut two) = (s.begin_piece(&id(2), 6).unwrap(), s.begin_piece(&id(3), 3).unwrap());
    assert!(matches!(s.begin_piece(&id(2), 6), Err(Error::Invalid(_))));
    assert!(matches!(s.remove_piece(&id(2)), Err(Error::Invalid(_))));
    one.write(b"abc").unwrap();
    two.write(b"xyz").unwrap();
    assert!(matches!(s.finish_piece(&mut one), Err(Error::Invalid(_))));
    s.finish_piece(&mut two).unwrap();
    assert!(matches!(s.finish_piece(&mut two), Err(Error::Invalid(_))));
    assert!(matches!(s.give_up_piece(two), Err(Error::Invalid(_))));
    assert_eq!(s.read_piece(&id(3), 0, 9).unwrap().unwrap(), b"xyz");
    assert!(!s.has_piece(&id(2)).unwrap());
    one.write(b"def").unwrap();
    s.finish_piece(&mut one).unwrap();
    assert_eq!(s.pieces(&[0; 32], 9).unwrap(), [id(1), id(2), id(3)]);
    assert!(s.remove_piece(&id(3)).unwrap());
    assert!(!s.remove_piece(&id(3)).unwrap());
    assert_eq!(s.piece_len(&id(3)).unwrap(), None);

    // bytes that do not come
    let mut short = &b"only this"[..];
    assert!(matches!(s.put_piece(&id(4), 100, &mut short), Err(Error::Io(_))));
    assert!(!s.is_stopped() && !s.has_piece(&id(4)).unwrap());

    // a writer that outlives its store does nothing to the next one's piece
    let mut old = s.begin_piece(&id(5), 3).unwrap();
    old.write(b"old").unwrap();
    s.close().unwrap();
    let (s, opening) = open(&files).unwrap();
    assert_eq!(opening.loose, 1);
    s.put_piece(&id(5), 3, &mut &b"new"[..]).unwrap();
    assert!(matches!(s.finish_piece(&mut old), Err(Error::Invalid(_))));
    assert!(matches!(s.give_up_piece(old), Err(Error::Invalid(_))));
    assert_eq!(s.read_piece(&id(5), 0, 9).unwrap().unwrap(), b"new");
}

/// One write and one sync for a commit; the index is written to seldom.
#[test]
fn the_index_is_flushed_seldom() {
    let files = SimFiles::new();
    let mut settings = settings();
    settings.log.statements = 1 << 20;
    settings.flush_every = 50;
    let (s, _) = open_as(&files, 1, settings).unwrap();
    let b = statement(&[1, 2], &[3], 1, 1, b"text");
    let mut more = 0;
    for i in 0..200 {
        let before = files.operations();
        s.put(&[put(i, i, &b)]).unwrap();
        more += usize::from(files.operations() - before > 2);
    }
    // four flushes, and the index's file grows now and then
    assert!(if cfg!(feature = "redb") { (4..=10).contains(&more) } else { more == 0 }, "{more}");
}

/// A new rule's version reads every statement again, also an old one that reads nothing any more.
#[test]
fn a_new_rule_makes_the_index_again() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[2], &[4], 0, 0, b"text");
    s.put(&[put(1, 1, &b)]).unwrap();
    s.close().unwrap();
    let (s, opening) = open_as(&files, 2, settings()).unwrap();
    assert!(opening.index_made_again);
    assert!(s.under(&key(4), 9).unwrap().is_empty());
    assert_eq!(s.under(&key(5), 9).unwrap().len(), 1);
    s.close().unwrap();
    let (_, opening) = open_as(&files, 2, settings()).unwrap();
    assert_eq!(opening.index_made_again, !cfg!(feature = "redb"));
}

// ---- threads ----

/// Files whose log waits in its next sync until it is let go.
#[derive(Clone)]
struct Slow {
    files: SimFiles,
    armed: Arc<AtomicBool>,
    reached: Arc<Mutex<mpsc::Sender<()>>>,
    go: Arc<Mutex<mpsc::Receiver<()>>>,
}
struct SlowFile(SimFile, Slow, bool);

impl Files for Slow {
    type File = SlowFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<SlowFile>> {
        Ok(self.files.open(name, create)?.map(|f| SlowFile(f, self.clone(), name.starts_with("log-"))))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}
impl File for SlowFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        if self.2 && self.1.armed.swap(false, Ordering::SeqCst) {
            self.1.reached.lock().unwrap().send(()).unwrap();
            self.1.go.lock().unwrap().recv().unwrap();
        }
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// The table in `store/mod.rs`: while a commit waits for its sync the index still answers, a piece can be
/// written, and bytes have to wait.
#[test]
fn who_waits_for_a_sync() {
    let ((reached, has_reached), (go, wait)) = (mpsc::channel(), mpsc::channel());
    let slow = Slow {
        files: SimFiles::new(),
        armed: Arc::default(),
        reached: Arc::new(Mutex::new(reached)),
        go: Arc::new(Mutex::new(wait)),
    };
    let armed = slow.armed.clone();
    let (s, _) = Store::open(Arc::new(slow), || Ok(MemoryIndex::new()), ByBytes(1), settings()).unwrap();
    let b = statement(&[], &[4], 0, 0, b"text");
    s.put(&[put(1, 1, &b)]).unwrap();
    let mut piece = s.begin_piece(&id(9), 3).unwrap();
    armed.store(true, Ordering::SeqCst);
    let read = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| s.put(&[put(2, 2, &b)]).unwrap());
        has_reached.recv().unwrap();
        assert_eq!(s.under(&key(4), 9).unwrap().len(), 1, "what is not synced is told to nobody");
        assert_eq!(s.held(&id(102)).unwrap(), None);
        assert_eq!(s.feed(0, 9).unwrap().len(), 1);
        piece.write(b"abc").unwrap();
        let reader = scope.spawn(|| {
            let voice = s.statement(&id(101)).unwrap().unwrap();
            read.store(true, Ordering::SeqCst);
            voice
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!read.load(Ordering::SeqCst), "bytes did not wait: say so in store/mod.rs");
        go.send(()).unwrap();
        assert_eq!(reader.join().unwrap().text, Text::Whole(b.clone()));
    });
    assert_eq!(s.under(&key(4), 9).unwrap().len(), 2);
}

/// Three read everything they can find while one works: every answer is one that was true at some moment.
#[test]
fn many_read_while_one_writes() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = Rng(8);
    let all: Vec<Vec<u8>> = (0..400).map(|_| random_statement(&mut rng)).collect();
    let done = AtomicBool::new(false);
    let row = |n: usize| (n % 40) as u64;
    let reads: usize = std::thread::scope(|scope| {
        let reader = |seed: u64| {
            let (s, all, done) = (&s, &all, &done);
            move || {
                let (mut rng, mut reads) = (Rng(seed), 0);
                while !done.load(Ordering::Acquire) || reads == 0 {
                    for held in s.feed(rng.below(300), 30).unwrap() {
                        let n = held.number as usize - 1;
                        match s.read(&held).unwrap().text {
                            Text::Whole(b) => assert!(!held.erased && b == all[n], "number {n}"),
                            Text::Erased => {}
                            Text::Damaged => panic!("number {n} is damaged"),
                        }
                        reads += 1;
                    }
                    // a row is erased as one
                    let voices = texts(s.row(&id(rng.below(40))).unwrap());
                    let live = voices.iter().position(|t| *t != Text::Erased).unwrap_or(voices.len());
                    assert!(voices[live..].iter().all(|t| matches!(t, Text::Whole(_))), "half erased: {voices:?}");
                    if let Some(v) = s.fact(1, b"count").unwrap() {
                        assert!(v.iter().all(|b| *b == v[0]));
                    }
                }
                reads
            }
        };
        let readers: Vec<_> = (0..3).map(|seed| scope.spawn(reader(seed))).collect();
        for (n, b) in all.iter().enumerate() {
            s.put(&[put(n as u64, row(n), b)]).unwrap();
            if n % 9 == 8 {
                s.erase(&id(row(n * 7))).unwrap();
                s.change(&[Change { space: 1, key: b"count", value: Some(&[n as u8; 300]) }]).unwrap();
            }
            if n % 40 == 39 {
                (1..s.segments()).for_each(|i| _ = s.tidy(i).unwrap());
                s.tidy_facts(false).unwrap();
            }
        }
        done.store(true, Ordering::Release);
        readers.into_iter().map(|r| r.join().unwrap()).sum()
    });
    println!("{reads} reads");
    assert!(reads > 300);
    assert!(index_is_right(&s, files.disk(), settings()).unwrap());
}

/// Several change it at once: each commit is there whole.
#[test]
fn several_write_at_once() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[1], &[1], 1, 1, b"text");
    std::thread::scope(|scope| {
        for t in 0..4u64 {
            let (s, b) = (&s, &b);
            scope.spawn(move || {
                for n in 0..50 {
                    let numbers = s.put(&[put(t << 8 | n << 1, t, b), put(t << 8 | n << 1 | 1, t, b)]).unwrap();
                    assert_eq!(numbers[1], numbers[0] + 1);
                    // the same statement from all of them is kept once
                    s.put(&[put(1 << 20 | n, 77, b)]).unwrap();
                    let hash: Id = id(t << 8 | n);
                    s.put_piece(&hash, 40, &mut &[t as u8; 40][..]).unwrap();
                }
            });
        }
    });
    assert_eq!(s.feed(0, 9999).unwrap().len(), 4 * 100 + 50);
    assert_eq!(s.pieces(&[0; 32], 9999).unwrap().len(), 200);
    assert!(index_is_right(&s, files.disk(), settings()).unwrap());
}

/// On the system's files: the lock, and everything there again after closing.
#[test]
#[cfg(all(feature = "redb", any(unix, windows)))]
fn in_a_folder_of_the_system() {
    let folder = std::env::temp_dir().join(format!("ceg-store-{}", std::process::id()));
    let open = || Store::open_folder(&folder, ByBytes(1), Settings { flush_every: 7, ..settings() });
    let (s, _) = open().unwrap();
    assert!(matches!(open(), Err(Error::Locked)));
    let mut rng = Rng(3);
    let all: Vec<Vec<u8>> = (0..60).map(|_| random_statement(&mut rng)).collect();
    all.iter().enumerate().for_each(|(i, b)| _ = s.put(&[put(i as u64, i as u64, b)]).unwrap());
    s.put_piece(&id(1), 5, &mut &b"bytes"[..]).unwrap();
    s.change(&[Change { space: 1, key: b"k", value: Some(b"v") }]).unwrap();
    s.erase(&id(3)).unwrap();
    assert!(s.tidy(1).unwrap());
    s.close().unwrap();
    let (s, opening) = open().unwrap();
    assert!(!opening.index_made_again);
    for (i, b) in all.iter().enumerate() {
        let want = if i == 3 { Text::Erased } else { Text::Whole(b.clone()) };
        assert_eq!(texts(s.row(&id(i as u64)).unwrap()), [want]);
    }
    assert_eq!(s.read_piece(&id(1), 0, 9).unwrap().unwrap(), b"bytes");
    assert_eq!(s.fact(1, b"k").unwrap().unwrap(), b"v");
    // it goes without closing: the lock goes with it, and the rest is read from the log
    s.put(&[put(1000, 1000, &all[0])]).unwrap();
    drop(s);
    let (s, _) = open().unwrap();
    assert_eq!(texts(s.row(&id(1000)).unwrap()), [Text::Whole(all[0].clone())]);
    drop(s);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn it_can_be_shared() {
    fn shared<T: Send + Sync>() {}
    shared::<Sim>();
    shared::<Sim<MemoryIndex>>();
    assert_ne!(Found::Erased, Found::Value(vec![]));
}
