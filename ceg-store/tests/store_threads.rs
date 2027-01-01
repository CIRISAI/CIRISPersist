//! Reading while the store is changed. At every file operation of a change, before and after it, somebody asks
//! for everything there is: nobody waits who need not, every answer is the one before the change or the one after
//! it, and what is new in an answer is there after a power cut at that very moment.
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    log::Change as Fact,
    sim::{
        harness::{faults, power_cuts, Change, Ledger, Plan, Seen, Subject},
        Rng, SimFile, SimFiles,
    },
    store::{Settings, Store, Text},
    types::{Id, Put, Rule},
    Result,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex, PoisonError,
    },
    time::{Duration, Instant},
};
use store_common::*;

// ---- a disk that somebody watches ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Doing {
    /// Somebody changing the store reads.
    Read,
    Append,
    Overwrite,
    Sync,
    Other,
}

type Hook = Arc<dyn Fn(&str, Doing) + Send + Sync>;

/// The simulated disk, which says what is done to it before it is done and after. Not what a looker reads.
#[derive(Clone)]
struct Watched(SimFiles, Arc<Mutex<Option<Hook>>>);
struct WatchedFile(SimFile, Arc<str>, Watched);

thread_local!(static LOOKS: Cell<bool> = const { Cell::new(false) });

impl Watched {
    fn new(files: &SimFiles) -> Self {
        Watched(files.clone(), Arc::default())
    }
    fn watch(&self, hook: Option<Hook>) {
        *self.1.lock().unwrap() = hook;
    }
    fn around<T>(&self, name: &str, doing: Doing, f: impl FnOnce() -> T) -> T {
        let hook = self.1.lock().unwrap().clone().filter(|_| !LOOKS.get());
        let Some(hook) = hook else { return f() };
        hook(name, doing);
        let done = f();
        hook(name, doing);
        done
    }
}

impl Files for Watched {
    type File = WatchedFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<WatchedFile>> {
        let file = match create {
            true => self.around(name, Doing::Other, || self.0.open(name, create)),
            false => self.0.open(name, create),
        };
        Ok(file?.map(|f| WatchedFile(f, name.into(), self.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.around(name, Doing::Other, || self.0.delete(name))
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.around(folder, Doing::Read, || self.0.names(folder))
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}

impl File for WatchedFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        // a segment's header is read when its file is opened, and nobody else opens one meanwhile
        if at < 1024 {
            return self.0.read_at(buf, at);
        }
        self.2.around(&self.1, Doing::Read, || self.0.read_at(buf, at))
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let doing = if at < self.0.size()? { Doing::Overwrite } else { Doing::Append };
        self.2.around(&self.1, doing, || self.0.write_at(buf, at))
    }
    fn sync(&self) -> Result<()> {
        self.2.around(&self.1, Doing::Sync, || self.0.sync())
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.2.around(&self.1, Doing::Other, || self.0.truncate(len))
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

#[cfg(feature = "redb")]
type Index = ceg_store::index::RedbIndex<Watched>;
#[cfg(not(feature = "redb"))]
type Index = ceg_store::index::MemoryIndex;
type S = Store<Watched, Index, ByBytes>;

fn open_watched(files: &Watched) -> Result<S> {
    open_with(files, settings())
}

fn open_with(files: &Watched, settings: Settings) -> Result<S> {
    #[cfg(feature = "redb")]
    let index = || Index::open(files.clone());
    #[cfg(not(feature = "redb"))]
    let index = || Ok(Index::new());
    Ok(Store::open(Arc::new(files.clone()), index, ByBytes(1), settings)?.0)
}

// ---- what can be asked ----

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Item {
    Statement(Id),
    Row(Id),
    Fact(Vec<u8>),
    Piece(Id),
    /// How many statements there are.
    Count,
    /// The rows under some keys, in order of their id.
    Under(Vec<u64>),
    /// The ids of the statements that are not erased.
    Ids,
    /// The statement that arrived last. Whoever is given it finds it by its id and in the feed: the index is told of
    /// a whole commit at once, after the log has synced it. Proofs are not asked for here: they come and go under the
    /// same lock, and are no part of the log.
    Newest,
}

/// For each part of the answer its bytes, or `None` for what is erased.
type Answer = Vec<Option<Vec<u8>>>;

const SPACE: u16 = 1;

fn ask<I: ceg_store::index::Index, F: Files>(s: &Store<F, I, ByBytes>, item: &Item) -> Answer {
    let text = |text| match text {
        Text::Whole(b) => Some(b),
        Text::Erased => None,
        Text::Damaged => panic!("{item:?} is damaged"),
    };
    match item {
        Item::Statement(id) => s.statement(id).unwrap().map(|v| text(v.text)).into_iter().collect(),
        Item::Row(id) => s.row(id).unwrap().into_iter().map(|v| text(v.text)).collect(),
        Item::Fact(key) => s.fact(SPACE, key).unwrap().map(Some).into_iter().collect(),
        Item::Piece(hash) => s.read_piece(hash, 0, usize::MAX).unwrap().map(Some).into_iter().collect(),
        Item::Count => s.feed(0, usize::MAX).unwrap().iter().map(|_| None).collect(),
        Item::Under(keys) => {
            let keys: Vec<_> = keys.iter().map(|k| key(*k)).collect();
            s.rows_under(&keys, None, usize::MAX).unwrap().into_iter().map(|id| Some(id.to_vec())).collect()
        }
        Item::Newest => {
            let newest = s.newest().unwrap();
            if let Some(h) = &newest {
                assert!(s.held(&h.statement).unwrap().is_some_and(|x| x.number == h.number));
                assert!(s.feed(h.number - 1, 1).unwrap().iter().any(|x| x.number == h.number));
            }
            newest.map(|h| Some(h.statement.to_vec())).into_iter().collect()
        }
        Item::Ids => s.statements_from(&[0; 32], usize::MAX).unwrap().into_iter().map(|id| Some(id.to_vec())).collect(),
    }
}

/// What it should be. Statements are numbered as they come.
fn wanted(t: &Truth, item: &Item) -> Answer {
    let live = || t.voices.iter().filter_map(|(id, v)| Some((id, v.0, v.1.as_ref()?)));
    match item {
        Item::Statement(id) => t.voices.get(id).map(|v| v.1.clone()).into_iter().collect(),
        Item::Row(id) => t.voices.values().filter(|v| v.0 == *id).map(|v| v.1.clone()).collect(),
        Item::Fact(key) => t.facts.get(&(SPACE, key.clone())).cloned().map(Some).into_iter().collect(),
        Item::Piece(hash) => t.pieces.get(hash).cloned().map(Some).into_iter().collect(),
        Item::Count => t.voices.iter().map(|_| None).collect(),
        Item::Under(keys) => {
            let under = |b: &Vec<u8>| ByBytes(1).read(b).by_row.iter().any(|k| keys.iter().any(|x| key(*x) == *k));
            let rows: BTreeSet<Id> = live().filter(|v| under(v.2)).map(|v| v.1).collect();
            rows.into_iter().map(|id| Some(id.to_vec())).collect()
        }
        Item::Newest => t.voices.keys().next_back().map(|id| Some(id.to_vec())).into_iter().collect(),
        Item::Ids => live().map(|v| Some(v.0.to_vec())).collect(),
    }
}

// ---- the changes ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Put,
    Erase,
    EraseVoice,
    Facts,
    Piece,
    PieceRemoved,
    Tidy,
    TidyFacts,
    Flush,
}

/// Puts, and between them each of the others in turn.
fn kind(step: usize) -> Kind {
    const ALL: [Kind; 12] = [
        Kind::Facts,
        Kind::EraseVoice,
        Kind::Erase,
        Kind::Piece,
        Kind::Tidy,
        Kind::Facts,
        Kind::Flush,
        Kind::Erase,
        Kind::TidyFacts,
        Kind::PieceRemoved,
        Kind::EraseVoice,
        Kind::Tidy,
    ];
    if step.is_multiple_of(2) {
        Kind::Put
    } else {
        ALL[step / 2 % ALL.len()]
    }
}

/// What a read may be in doubt about, and so wait for.
#[derive(Clone, Default)]
struct Doubt {
    items: BTreeSet<Item>,
    /// Only after the log has said that the tidying of this file is done: a sync of another segment, the last one.
    after_tidying: Option<String>,
}

struct Work {
    truth: Truth,
    rng: Rng,
}

type Changes = Vec<Change>;

impl Work {
    fn new(seed: u64) -> Self {
        Work { truth: Truth::default(), rng: seeded(seed) }
    }

    fn put(&mut self, s: &S, how_many: u64, begin: &mut dyn FnMut(&Truth, Doubt, Changes)) -> Result<()> {
        let mut now = self.truth.clone();
        let mut puts = vec![];
        for _ in 0..how_many {
            let statement = id(1 << 32 | now.voices.len() as u64);
            let (row, bytes) = (id(self.rng.below(IDS)), random_statement(&mut self.rng));
            now.voices.insert(statement, (row, Some(bytes.clone())));
            puts.push((statement, row, bytes));
        }
        let changes = puts.iter().map(|p| Change::Put(voice_name(&p.0), p.2.clone())).collect();
        // nobody waits for what is only added
        begin(&now, Doubt::default(), changes);
        self.truth = now;
        let puts: Vec<_> = puts.iter().map(|p| Put { statement: p.0, row: p.1, first_held: 1, bytes: &p.2 }).collect();
        s.put(&puts).map(drop)
    }

    fn erase(&mut self, s: &S, row: Id, begin: &mut dyn FnMut(&Truth, Doubt, Changes)) -> Result<()> {
        let (mut now, mut changes) = (self.truth.clone(), vec![]);
        for (id, v) in now.voices.iter_mut().filter(|v| v.1 .0 == row && v.1 .1.is_some()) {
            v.1 = None;
            changes.push(Change::Erase(voice_name(id)));
        }
        let half = Doubt { items: [Item::Row(row)].into(), ..Doubt::default() };
        begin(&now, half, changes);
        self.truth = now;
        s.erase(&row).map(drop)
    }

    fn facts(&mut self, s: &S, begin: &mut dyn FnMut(&Truth, Doubt, Changes)) -> Result<()> {
        let mut now = self.truth.clone();
        let (mut facts, mut changes) = (vec![], vec![]);
        for n in 0..1 + self.rng.below(2) as u8 {
            let key = vec![b'k', 2 * n + self.rng.below(2) as u8];
            let there = now.facts.contains_key(&(SPACE, key.clone()));
            let len = 20 + self.rng.below(700);
            let value = (!there || self.rng.below(3) > 0).then(|| text(&mut self.rng, len));
            match &value {
                Some(v) => {
                    now.facts.insert((SPACE, key.clone()), v.clone());
                    changes.push(Change::Put(fact_name(SPACE, &key), v.clone()));
                }
                None => {
                    now.facts.remove(&(SPACE, key.clone()));
                    changes.push(Change::Delete(fact_name(SPACE, &key)));
                }
            }
            facts.push((key, value));
        }
        let items = facts.iter().map(|f| Item::Fact(f.0.clone())).collect();
        begin(&now, Doubt { items, ..Doubt::default() }, changes);
        self.truth = now;
        let facts: Vec<_> = facts.iter().map(|(key, v)| Fact { space: SPACE, key, value: v.as_deref() }).collect();
        s.change(&facts)
    }

    fn piece(&mut self, s: &S, begin: &mut dyn FnMut(&Truth, Doubt, Changes)) -> Result<()> {
        let len = 1 + self.rng.below(2500);
        let (hash, b) = (id(2 << 32 | self.rng.below(1 << 30)), text(&mut self.rng, len));
        let mut now = self.truth.clone();
        now.pieces.insert(hash, b.clone());
        begin(&now, Doubt::default(), vec![Change::Put(piece_name(&hash), b.clone())]);
        self.truth = now;
        s.put_piece(&hash, len, &mut &b[..]).map(drop)
    }

    /// One change. `begin` is told what will be so after it before the store is asked, and what may wait.
    fn step(&mut self, s: &S, step: usize, begin: &mut dyn FnMut(&Truth, Doubt, Changes)) -> Result<()> {
        match kind(step) {
            Kind::Put => self.put(s, [1, 3, 2][step / 2 % 3], begin),
            Kind::Erase => {
                let live = || self.truth.voices.values().filter(|v| v.1.is_some()).map(|v| v.0);
                // one with several voices, if there is one
                let row = live().find(|r| live().filter(|x| x == r).count() > 1).or(live().next());
                row.map_or(Ok(()), |row| self.erase(s, row, begin))
            }
            Kind::EraseVoice => {
                let live = || self.truth.voices.iter().filter(|v| v.1 .1.is_some());
                // one whose row has another, if there is one
                let of_several = live().find(|v| live().filter(|x| x.1 .0 == v.1 .0).count() > 1);
                let Some((statement, row)) = of_several.or(live().next()).map(|v| (*v.0, v.1 .0)) else {
                    return Ok(());
                };
                let mut now = self.truth.clone();
                now.voices.insert(statement, (row, None));
                let doubt = Doubt { items: [Item::Row(row)].into(), ..Doubt::default() };
                begin(&now, doubt, vec![Change::Erase(voice_name(&statement))]);
                self.truth = now;
                assert!(s.erase_voice(&statement)?);
                Ok(())
            }
            Kind::Facts => self.facts(s, begin),
            Kind::Piece => self.piece(s, begin),
            Kind::PieceRemoved => {
                let Some(hash) = self.truth.pieces.keys().next().copied() else { return Ok(()) };
                let mut now = self.truth.clone();
                now.pieces.remove(&hash);
                let doubt = Doubt { items: [Item::Piece(hash)].into(), ..Doubt::default() };
                begin(&now, doubt, vec![Change::Delete(piece_name(&hash))]);
                self.truth = now;
                s.remove_piece(&hash).map(drop)
            }
            Kind::Tidy => {
                for segment in 1..s.segments() {
                    begin(&self.truth, moves(s, segment), vec![]);
                    s.tidy(segment)?;
                }
                Ok(())
            }
            Kind::TidyFacts => {
                // what the log knows of a piece is a fact too
                let facts = self.truth.facts.keys().map(|f| Item::Fact(f.1.clone()));
                let items = facts.chain(self.truth.pieces.keys().map(|p| Item::Piece(*p))).collect();
                begin(&self.truth, Doubt { items, ..Doubt::default() }, vec![]);
                s.tidy_facts(false).map(drop)
            }
            Kind::Flush => {
                begin(&self.truth, Doubt::default(), vec![]);
                s.flush()
            }
        }
    }
}

/// What a tidying of this segment moves.
fn moves(s: &S, segment: u32) -> Doubt {
    let held = s.feed(0, usize::MAX).unwrap().into_iter().filter(|h| h.at.segment == segment);
    let items = held.flat_map(|h| [Item::Statement(h.statement), Item::Row(h.row)]).collect();
    Doubt { items, after_tidying: Some(format!("log-{segment:08}")) }
}

// ---- looking at every moment ----

/// An answer: when it was given (in operations of the disk), or `None` if it had to wait for its change.
struct Got {
    item: Item,
    answer: Answer,
    at: Option<u64>,
}

/// What the lookers and the one who changes the store have in common.
struct Look {
    files: SimFiles,
    items: Mutex<Vec<Item>>,
    doubt: Mutex<Doubt>,
    /// Asked and not answered yet.
    open: Mutex<BTreeSet<Item>>,
    /// The lookers go when this does.
    tasks: Mutex<Option<mpsc::Sender<Item>>>,
    answers: Mutex<mpsc::Receiver<(Item, Answer)>>,
    got: Mutex<Vec<Got>>,
    moments: Mutex<BTreeMap<(Kind, Doing), usize>>,
    kind: Mutex<Kind>,
    /// Somebody waited who need not: there is no sense in going on.
    failed: Mutex<Option<String>>,
}

impl Look {
    fn moment(&self, file: &str, doing: Doing) {
        let log = file.starts_with("log-") || file.starts_with("own-");
        // Readers are kept out while a record is overwritten, and while the index is told of a commit, which is
        // when redb writes. In a flush nothing but the sync itself is looked at.
        if doing == Doing::Overwrite && log || file == "index" && doing != Doing::Sync {
            return;
        }
        let kind = *self.kind.lock().unwrap();
        // the places where a read of the writer's says something: between the voices of a row
        if doing == Doing::Read && !(log && matches!(kind, Kind::Erase | Kind::EraseVoice))
            || self.failed.lock().unwrap().is_some()
        {
            return;
        }
        let mut doubt = {
            let mut d = self.doubt.lock().unwrap();
            let other = |tidied: &String| file.starts_with("log-") && !file.starts_with(tidied);
            if doing == Doing::Sync && d.after_tidying.as_ref().is_some_and(other) {
                d.after_tidying = None;
            }
            match d.after_tidying {
                Some(_) => BTreeSet::new(),
                None => d.items.clone(),
            }
        };
        if file == "index" && kind != Kind::Flush {
            // redb syncs its file also when it has to grow, in the middle of an `add`: that keeps everyone out
            doubt.extend(self.items.lock().unwrap().iter().cloned());
        }
        *self.moments.lock().unwrap().entry((kind, doing)).or_default() += 1;
        let answers = self.answers.lock().unwrap();
        // what waited until now
        while let Ok((item, answer)) = answers.try_recv() {
            self.answered(item, answer, None);
        }
        let ask: Vec<Item> = {
            let mut open = self.open.lock().unwrap();
            let ask = self.items.lock().unwrap().iter().filter(|i| !open.contains(*i)).cloned().collect();
            open.extend(Vec::clone(&ask));
            ask
        };
        let tasks = self.tasks.lock().unwrap().clone().unwrap();
        ask.iter().for_each(|i| tasks.send(i.clone()).unwrap());
        loop {
            let sure = self.open.lock().unwrap().iter().any(|i| !doubt.contains(i));
            let doubtful = !self.open.lock().unwrap().is_empty();
            if !sure && !doubtful {
                return;
            }
            let patience = if sure { 5000 } else { 2 };
            match answers.recv_timeout(Duration::from_millis(patience)) {
                Ok((item, answer)) => self.answered(item, answer, Some(self.files.operations())),
                Err(_) if sure => {
                    let open = self.open.lock().unwrap().clone();
                    let waits = open.iter().find(|i| !doubt.contains(i));
                    *self.failed.lock().unwrap() = Some(format!("{kind:?}: {waits:?} waits at {doing:?} of {file}"));
                    return;
                }
                Err(_) => return,
            }
        }
    }

    fn answered(&self, item: Item, answer: Answer, at: Option<u64>) {
        self.open.lock().unwrap().remove(&item);
        self.got.lock().unwrap().push(Got { item, answer, at });
    }

    /// The change is done: whoever waited for it has an answer now.
    fn settle(&self) {
        let answers = self.answers.lock().unwrap();
        while !self.open.lock().unwrap().is_empty() {
            let (item, answer) = answers.recv_timeout(Duration::from_secs(20)).expect("somebody waits for ever");
            self.answered(item, answer, None);
        }
    }
}

/// Lets the lookers go, also when a check fails: a failed test must end.
struct LetGo<'a>(&'a Look);

impl Drop for LetGo<'_> {
    fn drop(&mut self) {
        *self.0.tasks.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

const LOOKERS: usize = 48;

#[test]
fn at_every_moment_of_a_change() {
    let mut cuts = Cuts::default();
    let (mut moments, mut new, mut waited) = (BTreeMap::new(), 0, BTreeMap::<Kind, usize>::new());
    for seed in 1..=env("SEEDS", 3) {
        let disk = SimFiles::new();
        let files = Watched::new(&disk);
        let s = open_watched(&files).unwrap();
        let mut work = Work::new(seed);
        let (tasks, asked) = mpsc::channel::<Item>();
        let (answer, answers) = mpsc::channel();
        let asked = Mutex::new(asked);
        let look = Arc::new(Look {
            files: disk.clone(),
            items: Mutex::default(),
            doubt: Mutex::default(),
            open: Mutex::default(),
            tasks: Mutex::new(Some(tasks)),
            answers: Mutex::new(answers),
            got: Mutex::default(),
            moments: Mutex::default(),
            kind: Mutex::new(Kind::Put),
            failed: Mutex::default(),
        });
        // what was seen for the first time, and when
        let mut news: Vec<(u64, Item, Answer)> = vec![];
        std::thread::scope(|scope| {
            for _ in 0..LOOKERS {
                let (s, asked, answer) = (&s, &asked, answer.clone());
                scope.spawn(move || {
                    LOOKS.set(true);
                    loop {
                        let next = asked.lock().unwrap().recv();
                        let Ok(item) = next else { break };
                        let said = ask(s, &item);
                        if answer.send((item, said)).is_err() {
                            break;
                        }
                    }
                });
            }
            let _let_go = LetGo(&look);
            let watcher = look.clone();
            let hook: Hook = Arc::new(move |file, doing| watcher.moment(file, doing));
            for step in 0..54 {
                let before = work.truth.clone();
                *look.kind.lock().unwrap() = kind(step);
                let mut begin = |now: &Truth, doubt: Doubt, _: Changes| {
                    let mut items: BTreeSet<Item> =
                        [Item::Count, Item::Ids, Item::Newest, Item::Under(vec![2]), Item::Under((0..6).collect())]
                            .into();
                    for t in [&before, now] {
                        items.extend(t.voices.iter().flat_map(|(s, v)| [Item::Statement(*s), Item::Row(v.0)]));
                        items.extend(t.facts.keys().map(|f| Item::Fact(f.1.clone())));
                        items.extend(t.pieces.keys().map(|p| Item::Piece(*p)));
                    }
                    *look.items.lock().unwrap() = items.into_iter().collect();
                    *look.doubt.lock().unwrap() = doubt;
                    files.watch(Some(hook.clone()));
                };
                work.step(&s, step, &mut begin).unwrap();
                files.watch(None);
                look.settle();
                if look.failed.lock().unwrap().is_some() {
                    break;
                }
                for got in std::mem::take(&mut *look.got.lock().unwrap()) {
                    let (was, is) = (wanted(&before, &got.item), wanted(&work.truth, &got.item));
                    let what = format!("seed {seed}, step {step}, {:?}: {:?}", kind(step), got.item);
                    assert!(got.answer == was || got.answer == is, "{what}: neither before nor after");
                    match got.at {
                        None => *waited.entry(kind(step)).or_default() += 1,
                        Some(at) if got.answer != was => news.push((at, got.item, got.answer)),
                        Some(_) => {}
                    }
                }
            }
        });
        if let Some(why) = &*look.failed.lock().unwrap() {
            panic!("seed {seed}: {why}");
        }
        for (k, n) in &*look.moments.lock().unwrap() {
            *moments.entry(*k).or_insert(0) += n;
        }
        // the power goes at the moment of each of these answers
        news.sort();
        news.dedup_by(|a, b| (&a.1, &a.2) == (&b.1, &b.2) && a.0 == b.0);
        let record = disk.record();
        let mut replay = record.replay(seed);
        for (at, item, answer) in &news {
            while (replay.done() as u64) < *at && replay.step() {}
            for variant in 0..4 {
                let files = SimFiles::from_disk(
                    cuts.seen(&record, replay.done(), replay.disk(variant, &mut seeded(variant))),
                    false,
                );
                let (s, _) = open(&files).unwrap();
                assert_eq!(ask(&s, item), *answer, "seed {seed}: {item:?} was seen at operation {at} and is not safe");
            }
        }
        new += news.len();
    }
    println!("{moments:?}\n{new} times something new was seen; waited: {waited:?}");
    for (kind, doing) in [
        (Kind::Put, Doing::Append),
        (Kind::Put, Doing::Sync),
        (Kind::Erase, Doing::Read),
        (Kind::Erase, Doing::Sync),
        (Kind::EraseVoice, Doing::Append),
        (Kind::EraseVoice, Doing::Sync),
        (Kind::Facts, Doing::Sync),
        (Kind::Piece, Doing::Sync),
        (Kind::PieceRemoved, Doing::Sync),
        (Kind::Tidy, Doing::Append),
        (Kind::Tidy, Doing::Sync),
        (Kind::TidyFacts, Doing::Sync),
    ] {
        assert!(moments.contains_key(&(kind, doing)), "no {doing:?} in {kind:?}");
    }
    assert!(!cfg!(feature = "redb") || moments.contains_key(&(Kind::Flush, Doing::Sync)));
    assert!(new > 20);
    // the doubt is there, and only where the store says so
    for kind in [Kind::Erase, Kind::Facts, Kind::PieceRemoved, Kind::Tidy] {
        assert!(waited.contains_key(&kind), "nobody was ever in doubt about {kind:?}");
    }
    assert!(!waited.contains_key(&Kind::Flush), "{waited:?}");
}

// ---- changes while a segment is tidied, and the power goes ----

/// Work in which a segment is tidied, and the store changed in the middle of it: a row with a voice in that
/// segment is erased, statements are put and facts changed. It is the same every time.
struct Meanwhile {
    seed: u64,
    rounds: usize,
}

impl Meanwhile {
    /// Tidy a segment and do `f` while its new file is written and not synced yet. False: it did not come to that.
    fn tidy(files: &Watched, s: &S, segment: u32, f: impl FnOnce() -> Result<()>) -> Result<bool> {
        let (say, said) = mpsc::channel::<bool>();
        let (go, wait) = mpsc::channel::<()>();
        let (reached, wait) = (say.clone(), Mutex::new(wait));
        let name = format!("log-{segment:08}");
        let (first, written) = (AtomicBool::new(true), AtomicBool::new(false));
        files.watch(Some(Arc::new(move |file, doing| {
            if !file.starts_with(&name) || doing == Doing::Read {
                return;
            }
            // Only the sync of what was just written. After a step that failed the new file is cut to nothing and
            // synced: the log is held for that, so nobody may stop there.
            let written = written.swap(doing == Doing::Append, Ordering::SeqCst);
            if doing == Doing::Sync && written && first.swap(false, Ordering::SeqCst) {
                reached.send(true).unwrap();
                _ = wait.lock().unwrap().recv();
            }
        })));
        std::thread::scope(|scope| {
            let tidying = scope.spawn(move || {
                let done = s.tidy(segment);
                _ = say.send(false);
                done
            });
            let there = said.recv().unwrap();
            files.watch(None);
            let did = if there { f() } else { Ok(()) };
            _ = go.send(());
            let tidied = tidying.join().unwrap();
            did.and(tidied).map(|_| there)
        })
    }

    fn all(&self, files: &SimFiles, ledger: Option<&Ledger>, did: &AtomicUsize) -> Result<Truth> {
        let files = Watched::new(files);
        let mut s = open_watched(&files)?;
        let mut work = Work::new(self.seed);
        let mut begin = |_: &Truth, _: Doubt, changes: Changes| {
            if let Some(l) = ledger {
                l.begin(changes);
            }
        };
        let confirm = || ledger.map_or((), Ledger::confirm);
        for round in 0..self.rounds {
            for _ in 0..3 {
                work.put(&s, 3, &mut begin)?;
                confirm();
            }
            work.facts(&s, &mut begin)?;
            confirm();
            for segment in 1..s.segments() {
                let live = |segment: Option<u32>| {
                    let held = s.feed(0, usize::MAX)?;
                    let there = |h: &ceg_store::types::Held| !h.erased && segment.is_none_or(|n| h.at.segment == n);
                    Ok::<_, ceg_store::Error>(held.into_iter().find(there).map(|h| h.row))
                };
                // something to gain, and something copied by the time it is erased
                let Some(row) = live(Some(segment))? else { continue };
                work.erase(&s, row, &mut begin)?;
                confirm();
                let there = Self::tidy(&files, &s, segment, || {
                    if let Some(row) = live(Some(segment))?.or(live(None)?) {
                        work.erase(&s, row, &mut begin)?;
                        confirm();
                    }
                    work.put(&s, 2, &mut begin)?;
                    confirm();
                    work.facts(&s, &mut begin)?;
                    confirm();
                    Ok(())
                })?;
                did.fetch_add(there.into(), Ordering::Relaxed);
            }
            if round == self.rounds / 2 {
                s.close()?;
                s = open_watched(&files)?;
            }
        }
        Ok(work.truth)
    }
}

impl Subject for Meanwhile {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        Ok(open(files)?.0)
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        self.all(files, Some(ledger), &AtomicUsize::new(0)).map(drop)
    }
    fn look(&self, store: Sim, files: &SimFiles, names: &[Vec<u8>]) -> Result<Seen> {
        store_common::Work::new(1, 1).look(store, files, names)
    }
}

/// What is erased while its segment is written anew is in neither file, whenever the power goes.
#[test]
fn a_power_cut_while_a_segment_is_tidied_and_the_store_changed() {
    let (files, did) = (SimFiles::new(), AtomicUsize::new(0));
    let truth = Meanwhile { seed: 1, rounds: 5 }.all(&files, None, &did).unwrap();
    let (s, _) = open(&files).unwrap();
    assert_eq!(content(&s).unwrap(), truth.names());
    assert!(did.load(Ordering::Relaxed) > 5, "{did:?} times something was done meanwhile");
    for seed in 1..=2 {
        let r =
            power_cuts(&Meanwhile { seed, rounds: 3 }, Plan { seed, ..Plan::disks(env("CUTS", 8000) / 2) }).unwrap();
        println!("{r}");
        assert!(r.clean(), "seed {seed}: {r}");
    }
}

/// After a full disk, a short write or a failed sync, whoever of the two it hits.
#[test]
fn a_fault_while_a_segment_is_tidied_and_the_store_changed() {
    let r = faults(&Meanwhile { seed: 3, rounds: 2 }, 1).unwrap();
    println!("{r}");
    assert!(r.clean(), "{r}");
}

/// Far above what a change was ever seen to wait for readers (0.43 s), on a slow system too.
const TOO_LONG: Duration = Duration::from_secs(5);
/// And for the 80 changes of [`overtaken`] together. They take 1.3 s at the most on a machine with twice as many busy threads
/// as processors; with std's `RwLock` alone they were not done before the readers stopped.
const ALL_TOO_LONG: Duration = Duration::from_secs(20);

/// Readers that never stop do not keep a writer out. How long is too long is far above what it takes, on a slow
/// system too: a lock that lets readers in for ever would keep it out until they stop.
#[test]
fn readers_do_not_keep_a_writer_out() {
    let files = Watched::new(&SimFiles::new());
    let s = open_watched(&files).unwrap();
    let mut work = Work::new(9);
    let quiet = &mut |_: &Truth, _: Doubt, _: Changes| {};
    (0..100).for_each(|_| work.put(&s, 10, quiet).unwrap());
    let begun = Instant::now();
    let done = AtomicBool::new(false);
    let (mut longest, reads) = (BTreeMap::<Kind, Duration>::new(), [(); 4].map(|()| AtomicUsize::new(0)));
    let rounds = || reads.each_ref().map(|n| n.load(Ordering::Relaxed));
    let (mut before, mut took) = ([0; 4], Duration::ZERO);
    std::thread::scope(|scope| {
        for (t, reads) in reads.iter().enumerate() {
            let (s, done) = (&s, &done);
            scope.spawn(move || {
                let mut rng = seeded(t as u64);
                // they stop in the end, so that a writer that is kept out is told of
                while !done.load(Ordering::Acquire) && begun.elapsed() < 4 * TOO_LONG {
                    let row = id(rng.below(IDS));
                    _ = (s.row(&row).unwrap(), s.voices(&row).unwrap(), s.fact(SPACE, b"k\0").unwrap());
                    s.pieces(&[0; 32], 2).unwrap().iter().for_each(|p| _ = s.read_piece(p, 0, 9).unwrap());
                    // long ones, so that at almost every moment one of the four has the index
                    (0..20).for_each(|_| _ = s.feed(0, usize::MAX).unwrap());
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        // all of them are at it: a system may let a thread begin later than 60 steps take
        while rounds().contains(&0) && begun.elapsed() < TOO_LONG {
            std::thread::sleep(Duration::from_millis(1));
        }
        before = rounds();
        let work_begun = Instant::now();
        for step in 0..60 {
            let t = Instant::now();
            work.step(&s, step, quiet).unwrap();
            let l = longest.entry(kind(step)).or_default();
            *l = t.elapsed().max(*l);
        }
        took = work_begun.elapsed();
        done.store(true, Ordering::Release);
    });
    println!("60 changes in {took:.1?}, the longest of each kind: {longest:?}");
    println!("rounds of each reader before them {before:?}, and at the end {:?}", rounds());
    assert!(!before.contains(&0), "a reader did not begin");
    assert!(longest.len() == 9 && longest.values().all(|t| *t < TOO_LONG), "{longest:?}");
}

/// When each reader began and when its first reads came back, beside changes that do not wait for it. **Nothing is asked of
/// the order**: it is printed, to tell a reader that the system let run late from one that the store kept waiting. Twice on
/// Windows 60 such changes were done before any of four readers had finished a round. That count was 0, and a reader
/// that the store keeps waiting is counted when the changes end: so none of the four had even begun. Then "ran at" here is
/// later than the changes.
#[test]
fn when_readers_get_in_beside_changes() {
    for run in 1..=5 {
        let s = open_watched(&Watched::new(&SimFiles::new())).unwrap();
        let mut work = Work::new(9);
        let quiet = &mut |_: &Truth, _: Doubt, _: Changes| {};
        (0..100).for_each(|_| work.put(&s, 10, quiet).unwrap());
        let done = AtomicBool::new(false);
        let begun = Instant::now();
        let (changes, readers) = std::thread::scope(|scope| {
            let readers: Vec<_> = (0..4)
                .map(|t| {
                    let (s, done) = (&s, &done);
                    scope.spawn(move || {
                        // it runs; it has asked the index; the bytes of a row; a long list
                        let mut at = [begun.elapsed(); 4];
                        s.held(&id(1000)).unwrap();
                        at[1] = begun.elapsed();
                        s.row(&id(t)).unwrap();
                        at[2] = begun.elapsed();
                        s.feed(0, usize::MAX).unwrap();
                        at[3] = begun.elapsed();
                        let (mut reads, mut longest) = (3, Duration::ZERO);
                        while !done.load(Ordering::Acquire) {
                            let t = Instant::now();
                            s.feed(0, usize::MAX).unwrap();
                            longest = longest.max(t.elapsed());
                            reads += 1;
                        }
                        (at, reads, longest)
                    })
                })
                .collect();
            let first = begun.elapsed();
            (0..60).for_each(|step| work.step(&s, step, quiet).unwrap());
            let changes = (first, begun.elapsed());
            done.store(true, Ordering::Release);
            (changes, readers.into_iter().map(|r| r.join().unwrap()).collect::<Vec<_>>())
        });
        println!("run {run}: 60 changes from {:.1?} to {:.1?}", changes.0, changes.1);
        for ([ran, index, bytes, list], reads, longest) in readers {
            println!(
                "    a reader ran at {ran:.1?}, had the index at {index:.1?}, a row's bytes at {bytes:.1?}, a list at \
                 {list:.1?}; {reads} reads in all, the longest later one {longest:.1?}"
            );
        }
    }
}

/// The other way: one who changes the store again and again without a pause does not keep readers out for [`TOO_LONG`].
/// Four who ask the index, or four who need the log as a read in doubt does. How many reads get through in a second is
/// printed, and how long one waited; neither is promised by design. **It stays green with std's `RwLock` alone too**, where
/// the waits were seen to be longer and not long; it fails where readers wait for a pause of the writer.
#[test]
fn a_writer_that_never_stops_does_not_keep_readers_out() {
    const EACH: usize = 200;
    for has in [Has::Index, Has::Log] {
        let s = open_with(&Watched::new(&SimFiles::from_disk(Default::default(), false)), settings()).unwrap();
        s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &statement(&[], &[], 0, 0, b"") }]).unwrap();
        let (changes, going) = (AtomicUsize::new(0), AtomicBool::new(true));
        let begun = Instant::now();
        let of_each: Vec<(usize, Duration)> = std::thread::scope(|scope| {
            scope.spawn(|| {
                // it stops in the end, so that readers that are kept out are told of
                while going.load(Ordering::Acquire) && begun.elapsed() < 2 * ALL_TOO_LONG {
                    let n = changes.fetch_add(1, Ordering::AcqRel);
                    s.change(&[Fact { space: 0, key: &[n as u8 % 16], value: Some(&[7; 40]) }]).unwrap();
                }
            });
            while changes.load(Ordering::Acquire) < 10 {
                std::thread::yield_now();
            }
            let readers: Vec<_> = (0..4)
                .map(|_| {
                    let s = &s;
                    scope.spawn(move || {
                        let (mut reads, mut longest) = (0, Duration::ZERO);
                        // at least a second, and then until there are enough, or it took too long
                        while begun.elapsed().as_secs() < 1 || reads < EACH && begun.elapsed() < ALL_TOO_LONG {
                            let t = Instant::now();
                            match has {
                                Has::Index => assert!(s.held(&id(1)).unwrap().is_some()),
                                Has::Log => assert_eq!(s.segments(), 1),
                            }
                            longest = longest.max(t.elapsed());
                            reads += 1;
                        }
                        (reads, longest)
                    })
                })
                .collect();
            let of_each = readers.into_iter().map(|r| r.join()).collect::<Vec<_>>();
            // first of all: whatever became of the readers
            going.store(false, Ordering::Release);
            println!("the {has:?}: {changes:?} changes in {:.1?}", begun.elapsed());
            of_each.into_iter().map(|r| r.unwrap()).collect()
        });
        println!("    reads of each reader, and its longest: {of_each:.1?}");
        assert!(of_each.iter().all(|(reads, longest)| *reads >= EACH && *longest < TOO_LONG), "{has:?}: {of_each:?}");
    }
}

/// What a change had to wait for: how long it took, and how often a reader came in from its beginning to its end.
#[derive(Clone, Copy, Debug, Default)]
struct Overtaken {
    took: Duration,
    reads: usize,
    /// Of the one that took longest: until it did something to a file, from then until the last thing it did to
    /// one, and from then to its end. Each with the reads that came in.
    stages: [(Duration, usize); 3],
}

/// What a reader keeps the changes out of.
#[derive(Clone, Copy, Debug)]
enum Has {
    /// The index: a long list.
    Index,
    /// The log, as a read in doubt has it: the use of the facts is counted.
    Log,
}

/// Every kind of change while `readers` have the one or the other for some time each and come back at once. The readers
/// stop in the end, so that a change that is kept out is told of.
fn overtaken(has: Has, readers: usize) -> BTreeMap<Kind, Overtaken> {
    const STEPS: usize = 80;
    let files = Watched::new(&SimFiles::new());
    let s = open_watched(&files).unwrap();
    let mut work = Work::new(9);
    let quiet = &mut |_: &Truth, _: Doubt, _: Changes| {};
    // so many that a list of them takes about a millisecond, in which a change alone would be long done
    let text = statement(&[], &[], 0, 0, b"");
    let many: Vec<Id> = (0..env("MANY", 8000)).map(|n| id(3 << 32 | n)).collect();
    let puts: Vec<_> = many.iter().map(|i| Put { statement: *i, row: *i, first_held: 1, bytes: &text }).collect();
    puts.chunks(500).for_each(|p| _ = s.put(p).unwrap());
    for key in 0..200 {
        s.change(&[Fact { space: 0, key: &[key], value: Some(&[key; 3000]) }]).unwrap();
    }
    let (begun, done) = (Instant::now(), AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let mut worst = BTreeMap::<Kind, Overtaken>::new();
    // when the change under way first and last did something to a file of the log, and the reads until then
    type Ops = Option<[(Instant, usize); 2]>;
    let ops: Arc<Mutex<Ops>> = Arc::default();
    let (at, counted) = (ops.clone(), reads.clone());
    files.watch(Some(Arc::new(move |file, doing| {
        if doing != Doing::Read && file != "index" {
            let now = (Instant::now(), counted.load(Ordering::Relaxed));
            let mut at = at.lock().unwrap();
            *at = Some([at.map_or(now, |o| o[0]), now]);
        }
    })));
    let (mut held_up, mut all) = (Duration::ZERO, Duration::ZERO);
    std::thread::scope(|scope| {
        // somebody who wants nothing but to run: how long the machine lets a thread wait
        let bystander = scope.spawn(|| {
            let mut most = Duration::ZERO;
            while !done.load(Ordering::Acquire) && begun.elapsed() < 2 * ALL_TOO_LONG {
                let t = Instant::now();
                std::thread::sleep(Duration::from_millis(1));
                most = most.max(t.elapsed() - Duration::from_millis(1));
            }
            most
        });
        for _ in 0..readers {
            scope.spawn(|| {
                LOOKS.set(true);
                // they stop in the end, so that a writer that is kept out is told of
                while !done.load(Ordering::Acquire) && begun.elapsed() < 2 * ALL_TOO_LONG {
                    match has {
                        Has::Index => assert!(s.feed(0, usize::MAX).unwrap().len() >= many.len()),
                        Has::Log => assert!(s.usage_facts().unwrap().live > 0),
                    }
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        for step in 0..STEPS {
            let (t, before) = (Instant::now(), reads.load(Ordering::Relaxed));
            work.step(&s, step, quiet).unwrap();
            let (end, after) = (Instant::now(), reads.load(Ordering::Relaxed));
            all += end - t;
            let w = worst.entry(kind(step)).or_default();
            w.reads = w.reads.max(after - before);
            let [first, last] = ops.lock().unwrap().take().unwrap_or([(end, after); 2]);
            if end - t > w.took {
                w.took = end - t;
                w.stages = [
                    (first.0 - t, first.1 - before),
                    (last.0 - first.0, last.1 - first.1),
                    (end - last.0, after - last.1),
                ];
            }
        }
        done.store(true, Ordering::Release);
        held_up = bystander.join().unwrap();
    });
    println!("    all {STEPS} changes: {all:.1?}");
    assert!(all < ALL_TOO_LONG, "{readers} readers with the {has:?} kept the changes out for {all:?}");
    println!("    (a thread that only slept 1 ms at a time was held up {held_up:?} at the longest)");
    worst
}

/// How often each reader may go before one change that waits, if everybody had its turn: a change takes the locks more
/// than once and does things in between. A tidying is of many segments here, and tells the index of the moves of each.
/// **Nothing promises this**: see [`before_its_turn_each_reader_goes_first_a_few_times`].
fn turns(kind: Option<Kind>) -> usize {
    if kind == Some(Kind::Tidy) {
        600
    } else {
        40
    }
}

/// All four cases of [`overtaken`], printed. The changes that were passed more often than [`turns`] says.
fn long_reads() -> Vec<String> {
    let mut too_many = vec![];
    for has in [Has::Index, Has::Log] {
        for readers in [1, 3] {
            println!("{readers} readers that have the {has:?}:");
            for (kind, o) in overtaken(has, readers) {
                let [turn, log, index] = o.stages.map(|(t, reads)| format!("{t:.1?} ({reads} reads)"));
                println!(
                    "    {kind:?}: the longest {:.1?} = {turn} until it had the log + {log} at the log + {index} until \
                     the index was told; the most reads meanwhile {}",
                    o.took, o.reads
                );
                assert!(o.took < TOO_LONG, "{kind:?} was kept out for {:?}", o.took);
                // These three have the log from the first thing they do to a file until the last. Each reader may have
                // been about to count the read before that. What comes after may be long after the lock was let go.
                let has_the_log = matches!(kind, Kind::Put | Kind::Erase | Kind::Facts) && matches!(has, Has::Log);
                let let_in = o.stages[1].1;
                assert!(!has_the_log || let_in <= readers, "{let_in} reads of the log while {kind:?} had it");
                if o.reads > readers * turns(Some(kind)) {
                    too_many.push(format!("{readers} readers with the {has:?}, {kind:?}: {} reads", o.reads));
                }
            }
        }
    }
    too_many
}

/// The log's own two locks: one reader of a long statement, or of a long piece, that comes back at once, while other
/// rows are erased and other pieces removed. As [`long_reads`].
fn long_reads_of_bytes() -> Vec<String> {
    let mut too_many = vec![];
    for piece in [false, true] {
        let mut settings = settings();
        settings.log.statements = 8 << 20;
        let s = open_with(&Watched::new(&SimFiles::new()), settings).unwrap();
        let mut rng = seeded(3);
        let (long, short) = (statement(&[], &[], 0, 0, &text(&mut rng, 2 << 20)), statement(&[], &[], 0, 0, b"short"));
        s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &long }]).unwrap();
        s.put_piece(&id(1), long.len() as u64, &mut &long[..]).unwrap();
        for n in 100..140 {
            s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &short }]).unwrap();
            s.put_piece(&id(n), 5, &mut &b"short"[..]).unwrap();
        }
        let (begun, done, reads) = (Instant::now(), AtomicBool::new(false), AtomicUsize::new(0));
        let (mut took, mut most) = (Duration::ZERO, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Acquire) && begun.elapsed() < 2 * TOO_LONG {
                    match piece {
                        true => assert_eq!(s.read_piece(&id(1), 0, usize::MAX).unwrap().unwrap().len(), long.len()),
                        false => assert!(matches!(s.statement(&id(1)).unwrap().unwrap().text, Text::Whole(_))),
                    }
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            });
            for n in 100..140 {
                let (t, before) = (Instant::now(), reads.load(Ordering::Relaxed));
                match piece {
                    true => assert!(s.remove_piece(&id(n)).unwrap()),
                    false => assert_eq!(s.erase(&id(n)).unwrap(), 1),
                }
                took = took.max(t.elapsed());
                most = most.max(reads.load(Ordering::Relaxed) - before);
            }
            done.store(true, Ordering::Release);
        });
        let what = if piece { "a piece removed" } else { "a row erased" };
        println!("{what}: the longest {took:.1?}, the most reads meanwhile {most}");
        assert!(took < TOO_LONG, "{what}: kept out for {took:?}");
        if most > turns(None) {
            too_many.push(format!("{what}: {most} reads"));
        }
    }
    too_many
}

/// Readers that have the index or the log for a millisecond each and come back at once do not keep a change out for
/// [`TOO_LONG`], nor many changes for [`ALL_TOO_LONG`]. With std's `RwLock` alone they do. That is the whole of it: how many
/// reads go first is not promised, and no time is promised by design.
#[test]
fn a_reader_that_comes_back_at_once_does_not_keep_a_change_out() {
    long_reads();
}

/// The same of the log's own two locks. **This one was not seen to fail** with std's `RwLock` alone: there is more to do
/// between two reads of bytes, so a change gets in.
#[test]
fn a_reader_of_bytes_that_comes_back_at_once_does_not_keep_a_change_out() {
    long_reads_of_bytes();
}

/// The count of the reads that go first, for the machines where it is wanted.
#[test]
#[ignore = "a Mutex does not keep an order: on a busy machine readers pass a change that waits for its turn"]
fn before_its_turn_each_reader_goes_first_a_few_times() {
    let too_many = [long_reads(), long_reads_of_bytes()].concat();
    assert!(too_many.is_empty(), "readers went first again and again: {too_many:?}");
}

/// Two tidy, two change and two read, all at once and as fast as they can.
#[test]
fn everything_at_once() {
    let disk = SimFiles::new();
    let files = Watched::new(&disk);
    // a segment has more of them than the index is told of at once
    let mut settings = settings();
    settings.log.statements = 64 << 10;
    let s = open_with(&files, settings).unwrap();
    let mut rng = seeded(4);
    let texts: Vec<Vec<u8>> = (0..1800).map(|n| statement(&[], &[n as u8 % 5], 1, 1, &text(&mut rng, 24))).collect();
    let row = |n: usize| id((n % 300) as u64);
    let (done, tidied) = (AtomicBool::new(false), AtomicUsize::new(0));
    let erased = Mutex::new(BTreeSet::new());
    std::thread::scope(|scope| {
        let writers: Vec<_> = (0..2)
            .map(|t| {
                let (s, texts, erased) = (&s, &texts, &erased);
                scope.spawn(move || {
                    for n in (t..texts.len()).step_by(2) {
                        let put = Put { statement: id(1000 + n as u64), row: row(n), first_held: 1, bytes: &texts[n] };
                        s.put(&[put]).unwrap();
                        s.change(&[Fact { space: 1, key: &[t as u8], value: Some(&[n as u8; 200]) }]).unwrap();
                        if n % 7 == 0 {
                            let gone = s.voices(&row(n / 2)).unwrap();
                            s.erase(&row(n / 2)).unwrap();
                            erased.lock().unwrap().extend(gone.iter().map(|h| h.number));
                        }
                    }
                })
            })
            .collect();
        for _ in 0..2 {
            scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    for n in 1..s.segments() {
                        tidied.fetch_add(s.tidy(n).unwrap().into(), Ordering::Relaxed);
                    }
                    s.tidy_facts(false).unwrap();
                }
            });
        }
        for t in 0..2 {
            let (s, texts, erased, done) = (&s, &texts, &erased, &done);
            scope.spawn(move || {
                let mut rng = seeded(70 + t);
                while !done.load(Ordering::Acquire) {
                    let gone = erased.lock().unwrap().clone();
                    for h in s.feed(rng.below(1800), 40).unwrap() {
                        let n = u64::from_be_bytes(h.statement[..8].try_into().unwrap()) as usize - 1000;
                        match s.read(&h).unwrap().text {
                            Text::Whole(b) => assert!(b == texts[n] && !gone.contains(&h.number), "erased or another"),
                            Text::Erased => {}
                            Text::Damaged => panic!("{n} is damaged"),
                        }
                    }
                    // erased as one: whatever is live came after what is not
                    let voices = s.row(&id(rng.below(300))).unwrap();
                    let live = voices.iter().position(|v| v.text != Text::Erased).unwrap_or(voices.len());
                    assert!(voices[live..].iter().all(|v| matches!(v.text, Text::Whole(_))), "half erased");
                    if let Some(v) = s.fact(1, &[t as u8]).unwrap() {
                        assert!(v.len() == 200 && v.iter().all(|b| *b == v[0]));
                    }
                }
            });
        }
        let ends: Vec<_> = writers.into_iter().map(|w| w.join()).collect();
        done.store(true, Ordering::Release);
        ends.into_iter().for_each(|e| e.unwrap());
    });
    println!("{tidied:?} times a segment was tidied");
    assert!(tidied.load(Ordering::Relaxed) > 5);
    assert_eq!(s.feed(0, usize::MAX).unwrap().len(), texts.len());
    s.close().unwrap();
    let (s, _) = open(&disk).unwrap();
    assert!(index_is_right(&s, disk.disk(), settings).unwrap());
}
