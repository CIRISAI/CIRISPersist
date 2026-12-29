//! **The power goes at every operation on the files**, under this backend and not only under the store.
//!
//! A [`Sequence`] is a few calls of the backend, one after the other, on a simulated disk that writes down each operation
//! (`ceg_store::sim`). Then, for every operation: the disks that a cut right behind it can leave, a backend opened on each,
//! and all that this backend holds and says compared with a model that knows two states of the call that was under way:
//! **it did not happen, and it happened whole.** A call that had returned has to be there. A third state is an error,
//! unless the call names it ([`Between`]). Then it has to be met in the run, and the same call made again has to
//! end it.
//!
//! What is compared is everything: each fact with its value, each statement with its bytes as they are served, each piece,
//! and the reads of the group. `design/ceg-store/step2/CUTS.md` has the list of the sequences and what was found.
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use ceg_store::sim::{Disk, Record, Rng, SimFiles};

use super::held::Statements;
use super::{spaces, CegBackend};
use crate::federation::edition2::store::StatementCursor;

mod sequences;

/// So many disks behind each operation: 0 has nothing that was not synced, 1 has all of it, the others a mix, torn.
const VARIANTS: u64 = 8;

/// The answer of a function of this backend. Nothing in it waits for anything but the files, and without a runtime those are
/// read right here, so it is there at the first look.
fn now<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match f
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(it) => it,
        std::task::Poll::Pending => panic!("a function of the backend waits for something"),
    }
}

/// One call, and what it said.
fn say<T: Debug, E: Debug>(f: impl Future<Output = Result<T, E>>) -> Result<String, String> {
    match now(f) {
        Ok(it) => Ok(format!("{it:?}")),
        Err(e) => Err(format!("{e:?}")),
    }
}

/// All that a store holds and says, a line for each thing, sorted.
type Look = Vec<String>;

type Call = Box<dyn Fn(&CegBackend) -> Result<String, String> + Sync>;
type Reads = fn(&CegBackend) -> Vec<Result<String, String>>;

/// A state that the map of a part names: neither before nor after. Those lines of what is held that `done` picks are
/// already as after the call, and all others still as before it.
struct Between {
    name: &'static str,
    done: Box<dyn Fn(&str) -> bool + Sync>,
}

struct Step {
    name: &'static str,
    call: Call,
    between: Vec<Between>,
    /// Texts that are in no file any more, once this has happened.
    gone: Vec<Vec<u8>>,
    /// Made again after a cut, this call may give a statement a later place in the feed than it would have had.
    may_be_later: bool,
    /// It draws something at random, so made again it leaves the same keys with other values.
    draws: bool,
    /// What it means that it happened whole, said by itself and not taken from a run: lines that begin so are there,
    /// and lines that begin so are not.
    leaves: Vec<&'static str>,
    takes: Vec<&'static str>,
}

struct Sequence {
    name: &'static str,
    steps: Vec<Step>,
    reads: Reads,
}

fn step(
    name: &'static str,
    call: impl Fn(&CegBackend) -> Result<String, String> + Sync + 'static,
) -> Step {
    Step {
        name,
        call: Box::new(call),
        between: vec![],
        gone: vec![],
        may_be_later: false,
        draws: false,
        leaves: vec![],
        takes: vec![],
    }
}

impl Step {
    fn between(mut self, name: &'static str, done: impl Fn(&str) -> bool + Sync + 'static) -> Self {
        let done = Box::new(done);
        self.between.push(Between { name, done });
        self
    }

    fn may_be_later(mut self) -> Self {
        self.may_be_later = true;
        self
    }

    fn draws(mut self) -> Self {
        self.draws = true;
        self
    }

    fn leaves(mut self, lines: &[&'static str]) -> Self {
        self.leaves.extend(lines);
        self
    }

    fn takes(mut self, lines: &[&'static str]) -> Self {
        self.takes.extend(lines);
        self
    }

    fn gone(mut self, text: &[u8]) -> Self {
        self.gone.push(text.to_vec());
        self
    }
}

/// Lines that begin so are what is held. The others are what the reads say of it.
const HELD: [&str; 3] = ["fact ", "statement ", "piece "];

fn is_held(line: &str) -> bool {
    HELD.iter().any(|h| line.starts_with(h))
}

fn held(look: &Look) -> Look {
    look.iter().filter(|l| is_held(l)).cloned().collect()
}

fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(t) if !t.contains(|c: char| c.is_control()) => t.to_owned(),
        _ => format!("0x{}", hex::encode(bytes)),
    }
}

/// Everything, or the first error: a store that was cut has to be able to say all of it.
fn look(ceg: &CegBackend, reads: Reads) -> Result<Look, String> {
    let store = &ceg.open.store;
    if !ceg.absence().sure() {
        return Err("the store says that it lost facts".into());
    }
    let mut lines = vec![];
    (|| {
        for (name, space) in spaces::ALL {
            for key in store.facts(*space, &[], usize::MAX)? {
                let value = store.fact(*space, &key)?.unwrap_or_default();
                lines.push(format!(
                    "fact {name} {} {}",
                    hex::encode(&key),
                    text(&value)
                ));
            }
        }
        let s = Statements {
            store,
            state: &ceg.open.held,
        };
        for h in store.feed(0, usize::MAX)? {
            // one that was erased may be there again under another number
            let bytes = match h.erased {
                true => "erased".into(),
                false => match s.statement(&h.statement)? {
                    Some(bytes) => {
                        format!("{} {:?}", hex::encode(bytes), s.merged_time(&h.statement))
                    }
                    None => "DAMAGED".into(),
                },
            };
            let (id, row) = (hex::encode(h.statement), hex::encode(h.row));
            lines.push(format!("statement {id} {} of {row} {bytes}", h.number));
        }
        for sha in store.pieces(&[0; 32], usize::MAX)? {
            let len = store.piece_len(&sha)?.unwrap_or(0) as usize;
            let bytes = store.read_piece(&sha, 0, len)?;
            let bytes = bytes.map_or("MISSING".into(), hex::encode);
            lines.push(format!("piece {} {bytes}", hex::encode(sha)));
        }
        Ok(())
    })()
    .map_err(|e: ceg_store::Error| format!("a look fails: {e}"))?;
    for (n, said) in reads(ceg).into_iter().enumerate() {
        let said = said.map_err(|e| format!("read {n} fails: {e}"))?;
        lines.push(format!("read {n:02} {said}"));
    }
    lines.sort_unstable();
    Ok(lines)
}

/// Without the times, for a call that is made again: it is made later.
fn timeless(look: &Look) -> Look {
    static TIMES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        // an instant as text, one in microseconds, the same as eight bytes
        let times = r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z| ?UTC|\+00:00)|\b1[78]\d{14}\b|0006[0-9a-f]{12}";
        regex::Regex::new(times).unwrap()
    });
    let mut lines: Look = look
        .iter()
        .map(|l| TIMES.replace_all(l, "TIME").into_owned())
        .collect();
    lines.sort_unstable();
    lines
}

/// The feed as a set.
fn without_order(line: &mut String) {
    const ONE: &str = "ServedStatement {";
    if line.contains(ONE) {
        let line_of = line
            .trim_end_matches(']')
            .replace("}, ServedStatement", "} ServedStatement");
        let mut all: Vec<_> = line_of.split(ONE).map(str::trim).collect();
        all.sort_unstable();
        *line = all.join(ONE);
    }
}

/// The first lines in which two looks differ.
fn differ(is: &Look, wanted: &Look) -> String {
    let short = |l: &String| l.chars().take(260).collect::<String>();
    let not_in = |a: &Look, b: &Look| -> Vec<String> {
        a.iter()
            .filter(|l| !b.contains(l))
            .take(4)
            .map(short)
            .collect()
    };
    format!(
        "\n    is there: {:#?}\n    is wanted: {:#?}",
        not_in(is, wanted),
        not_in(wanted, is)
    )
}

/// The first file that has one of these texts.
fn left_in(disk: &Disk, texts: &[&Vec<u8>]) -> Option<String> {
    let has = |bytes: &[u8]| {
        texts
            .iter()
            .any(|t| bytes.windows(t.len()).any(|w| w == **t))
    };
    let mut files = disk.0.iter();
    files
        .find(|(_, bytes)| has(bytes))
        .map(|(name, _)| name.clone())
}

/// Somebody who reads the feed page by page, as a peer is served it, and keeps what came last of each statement.
#[derive(Default)]
struct Follower {
    at: Option<StatementCursor>,
    has: BTreeMap<[u8; 32], Vec<u8>>,
}

impl Follower {
    fn reads_on(&mut self, ceg: &CegBackend) -> Result<(), String> {
        loop {
            let page = now(ceg.edition2_statements_since(self.at.as_ref(), 2));
            let page = page.map_err(|e| format!("the feed: {e}"))?;
            let Some(last) = page.last() else {
                return Ok(());
            };
            self.at = Some(last.cursor);
            for s in page {
                self.has.insert(s.cursor.statement_id, s.bytes);
            }
        }
    }

    /// What the feed has from its beginning and this one, who only read on, has not, or has with other bytes. A
    /// statement that is erased is in no feed any more, and nobody is told of that by it.
    fn misses(&self, ceg: &CegBackend) -> Result<Vec<String>, String> {
        let mut all = Self::default();
        all.reads_on(ceg)?;
        let lacks = |(id, bytes): &(&[u8; 32], &Vec<u8>)| self.has.get(*id) != Some(bytes);
        Ok(all
            .has
            .iter()
            .filter(lacks)
            .map(|(id, _)| hex::encode(id))
            .collect())
    }
}

/// The space and the key of what is held.
fn keys_only(look: &Look) -> Look {
    let key = |l: &String| l.splitn(4, ' ').take(3).collect::<Vec<_>>().join(" ");
    look.iter().filter(|l| is_held(l)).map(key).collect()
}

/// What a run of a sequence came to.
#[derive(Default)]
struct Tally {
    operations: usize,
    disks: AtomicUsize,
    /// Disks that were cut again while they were opened.
    second: AtomicUsize,
    again: AtomicUsize,
    /// How often each state was found of a call that was under way.
    states: Mutex<BTreeMap<String, usize>>,
    wrong: Mutex<Vec<String>>,
}

/// The disk of a machine with Linux. By hand, with `CIRIS_CUTS_DISK`: `back`, where a deleted file may be back after a cut,
/// and `by-file`, where a name is safe when its file was synced, as Windows is taken to be.
fn new_disk() -> SimFiles {
    match std::env::var("CIRIS_CUTS_DISK").as_deref() {
        Ok("back") => SimFiles::new(),
        Ok("by-file") => SimFiles::new().names_by_file(),
        Ok(other) => panic!("no such disk: {other}"),
        Err(_) => SimFiles::new().deletes_are_safe(),
    }
}

/// The states after each step, and where in the record each one ends.
struct Model<'a> {
    of: &'a Sequence,
    record: Record,
    ends: Vec<usize>,
    looks: Vec<Look>,
}

fn open(disk: &SimFiles) -> Result<CegBackend, String> {
    CegBackend::open_on(disk).map_err(|e| format!("it does not open: {e}"))
}

impl<'a> Model<'a> {
    fn new(of: &'a Sequence) -> Self {
        let files = new_disk();
        let ceg = open(&files).unwrap();
        let mut ends = vec![files.operations() as usize];
        let mut running = vec![look(&ceg, of.reads).unwrap()];
        for step in &of.steps {
            let said = (step.call)(&ceg);
            said.unwrap_or_else(|e| panic!("{}, {}: {e}", of.name, step.name));
            ends.push(files.operations() as usize);
            // at once: before an open puts it right, or a read, for `has_blob` ends a delete that was cut
            let left = left_in(&files.disk(), &step.gone.iter().collect::<Vec<_>>());
            assert!(
                left.is_none(),
                "{}, {}: its text is still in {left:?}",
                of.name,
                step.name
            );
            running.push(look(&ceg, of.reads).unwrap());
        }
        let record = files.record();
        // what an open finds behind each step, with everything synced: what a cut store has to be like
        let looks: Vec<Look> = ends
            .iter()
            .map(|end| {
                let disk = record.disk(*end, 1, &mut Rng(1));
                let ceg = open(&SimFiles::from_disk(disk, false)).unwrap();
                look(&ceg, of.reads).unwrap()
            })
            .collect();
        // the reads say the same before and after an open. What is held may differ: notes that an open takes away
        for (n, (running, opened)) in running.iter().zip(&looks).enumerate() {
            let said = |l: &Look| -> Look { l.iter().filter(|l| !is_held(l)).cloned().collect() };
            let (a, b) = (said(running), said(opened));
            assert!(a == b, "{}, after {n} steps: {}", of.name, differ(&b, &a));
        }
        for (n, step) in of.steps.iter().enumerate() {
            let is = |line: &&str| looks[n + 1].iter().any(|l| l.starts_with(*line));
            let lacks: Vec<_> = step.leaves.iter().filter(|l| !is(l)).collect();
            assert!(
                lacks.is_empty(),
                "{}, {}: not there: {lacks:?}",
                of.name,
                step.name
            );
            let left: Vec<_> = step.takes.iter().filter(|l| is(l)).collect();
            assert!(
                left.is_empty(),
                "{}, {}: still there: {left:?}",
                of.name,
                step.name
            );
            // or a step would test nothing
            assert!(
                looks[n] != looks[n + 1],
                "{}: {} changes nothing",
                of.name,
                step.name
            );
        }
        Self {
            of,
            record,
            ends,
            looks,
        }
    }

    /// The store as it is behind so many steps, all synced.
    fn opened_after(&self, steps: usize) -> Result<CegBackend, String> {
        let disk = self.record.disk(self.ends[steps], 1, &mut Rng(1));
        open(&SimFiles::from_disk(disk, false))
    }

    /// The step that was under way behind this operation, if one was, and how many had returned.
    fn at(&self, operation: usize) -> (usize, bool) {
        let done = self.ends.iter().rposition(|end| *end <= operation);
        let done = done.unwrap_or(0);
        let last = operation >= self.ends[self.ends.len() - 1];
        // while the first open is under way there is nothing yet, as after it
        (done, !last && operation > self.ends[done])
    }

    /// Which state is this? The number of steps that happened, and the name of a state between two.
    fn state(
        &self,
        found: &Look,
        done: usize,
        under_way: bool,
    ) -> Result<(usize, Option<&Between>), String> {
        if *found == self.looks[done] {
            return Ok((done, None));
        }
        if !under_way {
            return Err(format!(
                "what had returned is not there: {}",
                differ(found, &self.looks[done])
            ));
        }
        let (before, after) = (&self.looks[done], &self.looks[done + 1]);
        if found == after {
            return Ok((done + 1, None));
        }
        let is = held(found);
        for between in &self.of.steps[done].between {
            let picked = |look: &Look, want: bool| -> Look {
                let lines = held(look).into_iter();
                lines.filter(|l| (between.done)(l) == want).collect()
            };
            let mut mix = picked(before, false);
            mix.extend(picked(after, true));
            mix.sort_unstable();
            if is == mix {
                return Ok((done, Some(between)));
            }
        }
        Err(format!(
            "a third state. Beside before: {}\n  and beside after: {}",
            differ(found, before),
            differ(found, after)
        ))
    }

    /// One disk: open it, compare, make the call again, and cut the opening too.
    fn try_disk(
        &self,
        tally: &Tally,
        operation: usize,
        variant: u64,
        disk: Disk,
    ) -> Result<(), String> {
        let (done, under_way) = self.at(operation);
        let files = SimFiles::from_disk(disk, true);
        let ceg = open(&files)?;
        let opened = files.record();
        let found = look(&ceg, self.of.reads)?;
        let (happened, between) = self.state(&found, done, under_way)?;
        tally.disks.fetch_add(1, Ordering::Relaxed);
        if under_way {
            let step = &self.of.steps[done];
            let state = match between {
                Some(b) => format!("{}: {}", step.name, b.name),
                None if happened > done => format!("{}: after", step.name),
                None => format!("{}: before", step.name),
            };
            *tally.states.lock().unwrap().entry(state).or_default() += 1;
        }
        for step in &self.of.steps[..happened] {
            // a later call may have brought it back, and then it is held
            let held = |t: &Vec<u8>| {
                found
                    .iter()
                    .any(|l| is_held(l) && l.contains(&hex::encode(t)))
            };
            let gone: Vec<_> = step.gone.iter().filter(|t| !held(t)).collect();
            if let Some(name) = left_in(&files.disk(), &gone) {
                return Err(format!("{}: its text is still in {name}", step.name));
            }
        }
        // while the disk was being opened the power goes again: one kind of disk for each operation, in turn
        if variant == operation as u64 % VARIANTS {
            for n in 0..opened.len() {
                let disk =
                    opened.disk(n, variant + 1, &mut Rng(operation as u64 * 1000 + n as u64));
                let second = open(&SimFiles::from_disk(disk, false))
                    .and_then(|ceg| look(&ceg, self.of.reads))
                    .map_err(|e| format!("cut again at {n} of the opening: {e}"))?;
                if second != found {
                    let why = differ(&second, &found);
                    return Err(format!("cut again at {n} of the opening: {why}"));
                }
                tally.second.fetch_add(1, Ordering::Relaxed);
            }
        }
        // nobody was told of an end, so the caller asks again
        if under_way && happened == done {
            let step = &self.of.steps[done];
            // one read the feed before the call that was cut, one between the cut and the same call again
            let mut before = Follower::default();
            before.reads_on(&self.opened_after(done)?)?;
            let mut between_the_two = Follower::default();
            between_the_two.reads_on(&ceg)?;
            (step.call)(&ceg).map_err(|e| format!("the same call again: {e}"))?;
            drop(ceg);
            let ceg = open(&files)?;
            for (who, mut follower) in [("before", before), ("between", between_the_two)] {
                follower.reads_on(&ceg)?;
                let misses = follower.misses(&ceg)?;
                if !misses.is_empty() {
                    return Err(format!("who read the feed {who} never gets {misses:?}"));
                }
            }
            let mut now = timeless(&look(&ceg, self.of.reads)?);
            let mut after = timeless(&self.looks[done + 1]);
            if step.may_be_later {
                now.iter_mut().chain(&mut after).for_each(without_order);
            }
            if step.draws {
                (now, after) = (keys_only(&now), keys_only(&after));
            }
            if now != after {
                return Err(format!(
                    "the same call again does not end it: {}",
                    differ(&now, &after)
                ));
            }
            tally.again.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Cut a sequence everywhere, and say what was found.
fn cut(of: &Sequence) -> Tally {
    let model = Model::new(of);
    let tally = Tally {
        operations: model.record.len(),
        ..Tally::default()
    };
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut replay = model.record.replay(1);
                loop {
                    let operation = next.fetch_add(1, Ordering::Relaxed);
                    if operation > model.record.len() {
                        break;
                    }
                    while replay.done() < operation && replay.step() {}
                    for variant in 0..VARIANTS {
                        let mut rng = Rng(variant << 32 | operation as u64);
                        let disk = replay.disk(variant, &mut rng);
                        if let Err(e) = model.try_disk(&tally, operation, variant, disk) {
                            let (done, _) = model.at(operation);
                            let step = of.steps.get(done).map_or("the end", |s| s.name);
                            let mut wrong = tally.wrong.lock().unwrap();
                            wrong.push(format!(
                                "{}, {step}, operation {operation}, disk {variant}: {e}",
                                of.name
                            ));
                        }
                    }
                }
            });
        }
    });
    tally
}

/// Cut a sequence everywhere. Nothing is wrong, and each state that a step may leave was left.
fn holds(of: &Sequence) {
    let started = std::time::Instant::now();
    let tally = cut(of);
    let states = tally.states.into_inner().unwrap();
    println!(
        "{}: {} calls, {} operations, {} disks, {} cut again while they were opened, {} calls made again, {:.1} s",
        of.name,
        of.steps.len(),
        tally.operations,
        tally.disks.into_inner(),
        tally.second.into_inner(),
        tally.again.into_inner(),
        started.elapsed().as_secs_f32(),
    );
    for (state, n) in &states {
        println!("  {state} {n}");
    }
    let wrong = tally.wrong.into_inner().unwrap();
    for w in wrong.iter().take(3) {
        println!("WRONG {w}");
    }
    assert!(
        wrong.is_empty(),
        "{}: {} disks are wrong: {}",
        of.name,
        wrong.len(),
        wrong[0]
    );
    for step in &of.steps {
        for state in ["before", "after"]
            .into_iter()
            .chain(step.between.iter().map(|b| b.name))
        {
            let state = format!("{}: {state}", step.name);
            assert!(
                states.contains_key(&state),
                "{}: never found: {state}",
                of.name
            );
        }
    }
}
