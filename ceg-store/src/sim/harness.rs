//! Try a store on every disk a power cut can leave, and with every fault, and count what is wrong.
//!
//! A [`Subject`] says how to open the store, does the work and looks at what is left. While it works it tells
//! the [`Ledger`] what it is about to commit and what is confirmed. After a cut the store must be as it was
//! after one of its commits: no earlier than the last one confirmed, no later than the last one begun. The
//! ledger works out what that is, so a subject never judges anything but its own index.
//!
//! What is counted is what `design/ceg-store/bench/src/powercut.rs` counts, for any kind of record: names with
//! values, put, replaced, erased and deleted. Work that changes nothing (tidying, a new segment, a new index)
//! needs no word to the ledger: what was confirmed must be there whenever it is cut.
//!
//! A run is the same every time for the same seed, on any number of threads.
use super::{Disk, Fault, Record, Replay, Rng, SimFiles};
use crate::{Error, Result};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    hash::{DefaultHasher, Hash, Hasher},
    ops::Range,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Mutex, MutexGuard, PoisonError},
};

/// What a commit does to one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Keep this value under this name. What was there before is replaced, and its bytes must go.
    Put(Vec<u8>, Vec<u8>),
    /// Take the value away and keep the name: it is served as erased, and its bytes must go.
    Erase(Vec<u8>),
    /// Take away the name too.
    Delete(Vec<u8>),
}

/// What the store says about a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// This value.
    Value(Vec<u8>),
    /// It was there and is erased.
    Erased,
}

/// What a subject saw in the store.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    /// Every name the store has, with what it says about it. A name it reports missing (damaged too) is not here.
    pub found: BTreeMap<Vec<u8>, Found>,
    /// The index lists exactly what is there.
    pub index_right: bool,
    /// A new row was put, and is still there after closing and opening again. It is not in `found`.
    pub takes_a_new_row: bool,
}

/// What a [`Subject`] says with `Error::Invalid(..)` when an open tells of damage where there is none. It has a count
/// of its own: the store opens.
pub const FALSE_DAMAGE: &str = "an open that tells of damage where there is none";
/// The same for a store that was opened, took a change, and does not open any more. It counts as not opening.
pub const NOT_AGAIN: &str = "a store that does not open after a change";

/// A store to try, and the work it does.
pub trait Subject: Sync {
    /// The open store.
    type Store;
    /// Open the store on this disk. An error or a panic counts as "does not open".
    fn open(&self, files: &SimFiles) -> Result<Self::Store>;
    /// The work. It opens the store itself, tells the ledger of each commit, and simply returns at the end.
    /// It should do the same every time, so that a run can be made again; with threads of its own it cannot, and
    /// then each cut is still judged by the record it is cut from. With a fault it returns the first error it gets.
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()>;
    /// Read everything, then try a new row, then close. `names` are all the ledger knows of.
    fn look(&self, store: Self::Store, files: &SimFiles, names: &[Vec<u8>]) -> Result<Seen>;
}

/// What the work has begun and what is confirmed, and when.
pub struct Ledger {
    files: SimFiles,
    book: Mutex<Book>,
}

#[derive(Clone, Default)]
struct Book {
    /// Each commit, and how many operations there had been when it began.
    begun: Vec<(u64, Vec<Change>)>,
    /// How many operations there had been when commit 1, 2, .. was confirmed.
    confirmed: Vec<u64>,
    /// Stretches of the work: a name, the operations before it, the operations after it.
    parts: Vec<(String, u64, u64)>,
}

impl Ledger {
    /// One for work that is done without the harness.
    pub fn of(files: &SimFiles) -> Self {
        Self::new(files)
    }

    fn new(files: &SimFiles) -> Self {
        Ledger { files: files.clone(), book: Default::default() }
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Say what the next commit does, before the store is asked for it. All of it is there afterwards, or none.
    pub fn begin(&self, changes: Vec<Change>) {
        let at = self.files.operations();
        self.book().begun.push((at, changes));
    }

    /// The store has confirmed the oldest commit that was not confirmed yet.
    pub fn confirm(&self) {
        let at = self.files.operations();
        self.book().confirmed.push(at);
    }

    /// The store has refused the commit that was begun last, as on a full disk, and goes on: nothing of it may ever be there, at
    /// no moment since it began. What it would have done is a name or a value that was never put.
    pub fn refused(&self) {
        let mut book = self.book();
        if book.begun.len() > book.confirmed.len() {
            book.begun.pop();
        }
    }

    /// Commit `n`, counted from 1, can be seen by a reader, or was confirmed: whichever comes first counts. For work
    /// on several threads, where a reader may act on a commit before its writer has the word. Instead of
    /// [`Ledger::confirm`], not beside it. Whether this was the first word of it.
    pub fn shown(&self, n: usize) -> bool {
        let mut book = self.book();
        let at = self.files.operations();
        let first = book.confirmed.len() < n;
        while book.confirmed.len() < n {
            book.confirmed.push(at);
        }
        first
    }

    /// Say what some operations were (as [`SimFiles::operations`] counted before them and after them):
    /// [`power_cuts_in`] cuts in the parts of one name alone. Parts may lie in each other, and one name may have
    /// several.
    pub fn part(&self, name: &str, operations: Range<u64>) {
        self.book().parts.push((name.to_owned(), operations.start, operations.end));
    }
}

/// How much to try.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    /// At least this many disks. Every operation gets the same number, and never fewer than four: the first
    /// two are the disk that lost all that it may and the one that lost nothing, and mistakes hide on both.
    pub disks: u64,
    /// Another seed, other disks.
    pub seed: u64,
    /// After every fourth cut, open the store, cut the power once more in what opening did, and look again.
    pub cut_the_opening: bool,
}

impl Plan {
    /// This many disks, with the opening cut too.
    pub fn disks(disks: u64) -> Self {
        Plan { disks, seed: 42, cut_the_opening: true }
    }
}

/// What was tried and what was wrong. Each count is of disks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Disks looked at.
    pub disks: u64,
    /// Of these, where what they are about has happened: the cut lost something that was written, the fault came to an operation, the
    /// work was not at its end when the process was killed, the flipped bit was read. After a fault or a kill and then a cut: both.
    pub damaged: u64,
    /// How many different ones: with few operations and many disks for each, some are made twice.
    pub different: u64,
    /// Disks made by a second cut while the store was opening.
    pub second_cuts: u64,
    /// Operations in the work, or in the parts of it that were cut.
    pub operations: u64,
    /// Opening gave an error or a panic, the first time or after a change ([`NOT_AGAIN`]).
    pub does_not_open: u64,
    /// The store was open, and reading or changing it gave an error or a panic.
    pub a_call_fails: u64,
    /// The store opens and tells of damage, and there is none ([`FALSE_DAMAGE`]).
    pub false_damage: u64,
    /// Of these, a panic. The work itself panicking counts too.
    pub panics: u64,
    /// A value that was never put under its name, a name that was never put, or one erased that nobody erased.
    pub wrong_bytes: u64,
    /// Something is not there, and something from a later commit is.
    pub missing_before_a_later_one: u64,
    /// One part of a commit is there and another is not.
    pub half_a_commit: u64,
    /// The subject says that the index lists other rows than are there.
    pub index_wrong: u64,
    /// A new row was not kept.
    pub takes_no_new_row: u64,
    /// Something confirmed is gone.
    pub confirmed_lost: u64,
    /// The most names lost at once.
    pub most_lost: u64,
    /// The store serves a value whose erasure or deletion was confirmed.
    pub erased_readable: u64,
    /// Bytes of a value that is gone (erased, deleted, replaced) are in a file, before the store is opened
    /// or after.
    pub erased_text_in_a_file: u64,
    /// The first of each kind, in words, with where it was.
    pub first: Vec<String>,
    /// A hash of each disk, until they are counted.
    hashes: HashSet<u64>,
}

impl Report {
    /// Is nothing wrong? A report that looked at nothing is not clean, and neither is one with (almost) no damage: it says nothing.
    pub fn clean(&self) -> bool {
        self.met_its_damage() && self.first.is_empty()
    }

    /// Was the damage there on at least one disk in ten? With power cuts, faults and flipped bits that do nothing no report passes.
    pub fn met_its_damage(&self) -> bool {
        self.damaged > 0 && self.damaged * 10 >= self.disks
    }

    /// Do this, and count its disks as damaged if they are.
    fn damaged_if(&mut self, is: bool, looks: impl FnOnce(&mut Self)) {
        let had = self.disks;
        looks(self);
        self.damaged += if is { self.disks - had } else { 0 };
    }

    /// Nothing wrong was served, no panic. All that can be asked where a bit was flipped: what is damaged is lost.
    pub fn served_nothing_wrong(&self) -> bool {
        self.met_its_damage() && self.wrong_bytes + self.panics + self.erased_readable == 0
    }

    fn count(&mut self, wrong: &[Wrong], lost: u64, place: impl Fn() -> String) {
        for w in wrong {
            let n = match w {
                Wrong::DoesNotOpen(_) => &mut self.does_not_open,
                Wrong::CallFails(_) => &mut self.a_call_fails,
                Wrong::FalseDamage => &mut self.false_damage,
                Wrong::Panic => &mut self.panics,
                Wrong::Bytes => &mut self.wrong_bytes,
                Wrong::Missing => &mut self.missing_before_a_later_one,
                Wrong::Half => &mut self.half_a_commit,
                Wrong::Index => &mut self.index_wrong,
                Wrong::NoNewRow => &mut self.takes_no_new_row,
                Wrong::Lost => &mut self.confirmed_lost,
                Wrong::Readable => &mut self.erased_readable,
                Wrong::Text => &mut self.erased_text_in_a_file,
            };
            *n += 1;
            if *n == 1 {
                self.first.push(format!("{w}, {}", place()));
            }
        }
        self.most_lost = self.most_lost.max(lost);
    }

    fn add(&mut self, o: Report) {
        self.disks += o.disks;
        self.damaged += o.damaged;
        self.second_cuts += o.second_cuts;
        self.most_lost = self.most_lost.max(o.most_lost);
        for (n, more) in [
            (&mut self.does_not_open, o.does_not_open),
            (&mut self.a_call_fails, o.a_call_fails),
            (&mut self.false_damage, o.false_damage),
            (&mut self.panics, o.panics),
            (&mut self.wrong_bytes, o.wrong_bytes),
            (&mut self.missing_before_a_later_one, o.missing_before_a_later_one),
            (&mut self.half_a_commit, o.half_a_commit),
            (&mut self.index_wrong, o.index_wrong),
            (&mut self.takes_no_new_row, o.takes_no_new_row),
            (&mut self.confirmed_lost, o.confirmed_lost),
            (&mut self.erased_readable, o.erased_readable),
            (&mut self.erased_text_in_a_file, o.erased_text_in_a_file),
        ] {
            *n += more;
        }
        self.first.extend(o.first);
        self.hashes.extend(o.hashes);
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} disks ({} different, {} of a second cut, on {} the damage is there) from {} operations | does not open {} | a call fails {} (a panic {}) | false damage {} | wrong bytes {} | \
             missing before a later one {} | half a commit {} | index wrong {} | takes no new row {} | \
             confirmed lost {} (most at once {}) | erased readable {} | erased text in a file {}",
            self.disks,
            self.different,
            self.second_cuts,
            self.damaged,
            self.operations,
            self.does_not_open,
            self.a_call_fails,
            self.panics,
            self.false_damage,
            self.wrong_bytes,
            self.missing_before_a_later_one,
            self.half_a_commit,
            self.index_wrong,
            self.takes_no_new_row,
            self.confirmed_lost,
            self.most_lost,
            self.erased_readable,
            self.erased_text_in_a_file
        )?;
        self.first.iter().try_for_each(|x| write!(f, "\n  first: {x}"))
    }
}

enum Wrong {
    DoesNotOpen(String),
    CallFails(String),
    FalseDamage,
    Panic,
    Bytes,
    Missing,
    Half,
    Index,
    NoNewRow,
    Lost,
    Readable,
    Text,
}

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Wrong::DoesNotOpen(why) => return write!(f, "does not open ({why})"),
            Wrong::CallFails(why) => return write!(f, "a call fails ({why})"),
            Wrong::FalseDamage => "damage is told and there is none",
            Wrong::Panic => "a panic",
            Wrong::Bytes => "wrong bytes",
            Wrong::Missing => "something is missing before a later one",
            Wrong::Half => "half a commit is there",
            Wrong::Index => "the index lists other rows than are there",
            Wrong::NoNewRow => "takes no new row",
            Wrong::Lost => "something confirmed is gone",
            Wrong::Readable => "something erased is back",
            Wrong::Text => "erased text is in a file",
        })
    }
}

/// What a name is after a commit. `Value`: which one, by number.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Is {
    Nothing,
    Erased,
    Value(usize),
}

/// The ledger made ready to judge many disks.
struct Judge {
    begun: Vec<u64>,
    confirmed: Vec<u64>,
    parts: Vec<(String, u64, u64)>,
    names: Vec<Vec<u8>>,
    /// For each name, what it is from which commit on. Commit 0 is the empty store.
    history: Vec<Vec<(usize, Is)>>,
    values: Vec<Vec<u8>>,
    /// Eight bytes that are in one value alone, and in no name: which value.
    grams: HashMap<[u8; 8], usize>,
    /// Which first two bytes `grams` has: most of a file needs no look into it.
    begins: Vec<bool>,
}

const GRAM: usize = 8;

/// All runs of eight bytes that say something: six of them differ. With five zeros among them the other three are met by chance, in a check
/// sum behind a small number: a statement that begins `2, 0, 0, 0, 0, 0, 5, 70, 222` was called left in the log for that.
fn grams(bytes: &[u8]) -> impl Iterator<Item = [u8; GRAM]> + '_ {
    let all = bytes.windows(GRAM).filter_map(|w| <[u8; GRAM]>::try_from(w).ok());
    all.filter(|g| g.iter().collect::<HashSet<_>>().len() >= 6)
}

fn two(gram: &[u8]) -> usize {
    usize::from(gram[0]) << 8 | usize::from(gram[1])
}

impl Judge {
    fn new(ledger: &Ledger) -> Self {
        let book = ledger.book().clone();
        let mut numbers: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut histories: BTreeMap<Vec<u8>, Vec<(usize, Is)>> = BTreeMap::new();
        for (i, (_, changes)) in book.begun.iter().enumerate() {
            for change in changes {
                let (name, is) = match change {
                    Change::Put(name, value) => {
                        let n = numbers.len();
                        (name, Is::Value(*numbers.entry(value.clone()).or_insert(n)))
                    }
                    Change::Erase(name) => (name, Is::Erased),
                    Change::Delete(name) => (name, Is::Nothing),
                };
                let h = histories.entry(name.clone()).or_insert_with(|| vec![(0, Is::Nothing)]);
                // the last change of a commit is what it does
                h.retain(|v| v.0 != i + 1);
                if h.last().is_none_or(|v| v.1 != is) {
                    h.push((i + 1, is));
                }
            }
        }
        let mut values = vec![vec![]; numbers.len()];
        numbers.into_iter().for_each(|(v, n)| values[n] = v);
        let (names, history): (Vec<_>, Vec<_>) = histories.into_iter().unzip();
        let mut of: HashMap<[u8; GRAM], Option<usize>> = HashMap::new();
        for (n, v) in values.iter().enumerate() {
            for g in grams(v) {
                of.entry(g).and_modify(|x| *x = x.filter(|x| *x == n)).or_insert(Some(n));
            }
        }
        names.iter().flat_map(|n| grams(n)).for_each(|g| _ = of.remove(&g));
        let grams: HashMap<_, _> = of.into_iter().filter_map(|(g, n)| Some((g, n?))).collect();
        let mut begins = vec![false; 1 << 16];
        grams.keys().for_each(|g| begins[two(g)] = true);
        Judge {
            begun: book.begun.iter().map(|b| b.0).collect(),
            confirmed: book.confirmed,
            parts: book.parts,
            names,
            history,
            values,
            grams,
            begins,
        }
    }

    /// The last commit confirmed and the last one begun when this many operations were done.
    fn commits(&self, done: u64) -> (usize, usize) {
        let confirmed = self.confirmed.iter().filter(|at| **at <= done).count();
        (confirmed, self.begun.iter().filter(|at| **at < done).count().max(confirmed))
    }

    /// What a name is after a commit.
    fn is(&self, name: usize, commit: usize) -> Is {
        self.history[name].iter().rev().find(|v| v.0 <= commit).map_or(Is::Nothing, |v| v.1)
    }

    /// Everything wrong with what was seen, how many names were lost, and the commit after which it is so.
    fn judge(&self, (confirmed, begun): (usize, usize), seen: &Seen, disk: &Disk) -> (Vec<Wrong>, u64, Option<usize>) {
        let mut wrong = vec![];
        let mut bytes = seen.found.keys().any(|n| self.names.binary_search(n).is_err());
        // for each name the commits after which it is what the store says: from, to
        let mut fits: Vec<Vec<(usize, usize)>> = vec![];
        let mut readable = false;
        let mut lost = 0;
        for (n, name) in self.names.iter().enumerate() {
            let found = seen.found.get(name);
            let same = |is: Is| match (found, is) {
                (None, Is::Nothing) | (Some(Found::Erased), Is::Erased) => true,
                (Some(Found::Value(v)), Is::Value(i)) => *v == self.values[i],
                _ => false,
            };
            let h = &self.history[n];
            let end = |i: usize| h.get(i + 1).map_or(usize::MAX, |next| next.0 - 1);
            let fit: Vec<_> = (0..h.len()).filter(|i| h[*i].0 <= begun && same(h[*i].1)).collect();
            // never what the store says: something else than was put, or erased by nobody
            bytes |= fit.is_empty();
            let fit: Vec<_> = fit.into_iter().map(|i| (h[i].0, end(i))).collect();
            if !fit.iter().any(|f| f.1 >= confirmed) {
                match (self.is(n, confirmed), found) {
                    (Is::Erased | Is::Nothing, Some(Found::Value(_))) => readable = !fit.is_empty() || readable,
                    _ => lost += 1,
                }
            }
            fits.push(fit);
        }
        let known = fits.iter().filter(|f| !f.is_empty());
        let whole = |c: &usize| known.clone().all(|f| f.iter().any(|(from, to)| (from..=to).contains(&c)));
        // it may be at an earlier commit than was confirmed; that is counted as lost
        let at = (0..=begun).rev().find(whole);
        if at.is_none() {
            // each name where it is latest; the newest change that is there, and what is older than it
            let latest: Vec<(usize, usize)> = known.clone().filter_map(|f| f.last().copied()).collect();
            let newest = latest.iter().map(|f| f.0).max().unwrap_or(0);
            // its next change is part of the newest commit that is there, or of one before it
            wrong.extend(latest.iter().any(|f| f.1.saturating_add(1) < newest).then_some(Wrong::Missing));
            wrong.extend(latest.iter().any(|f| f.1.saturating_add(1) == newest).then_some(Wrong::Half));
        }
        wrong.extend(bytes.then_some(Wrong::Bytes));
        wrong.extend((lost > 0).then_some(Wrong::Lost));
        wrong.extend(readable.then_some(Wrong::Readable));
        wrong.extend((!seen.index_right).then_some(Wrong::Index));
        wrong.extend((!seen.takes_a_new_row).then_some(Wrong::NoNewRow));
        if self.text_left(at.unwrap_or(0).max(confirmed), begun, disk) {
            wrong.push(Wrong::Text);
        }
        (wrong, lost, at)
    }

    /// Is something of a value in a file that is gone after this commit?
    fn text_left(&self, commit: usize, begun: usize, disk: &Disk) -> bool {
        let mut gone = vec![false; self.values.len()];
        for h in &self.history {
            h.iter().filter(|v| v.0 < commit).for_each(|v| {
                if let Is::Value(n) = v.1 {
                    gone[n] = true;
                }
            });
        }
        // the same value may be somewhere else, or be on its way
        for h in &self.history {
            for (i, v) in h.iter().enumerate() {
                let over = h.get(i + 1).is_some_and(|next| next.0 <= commit);
                if let (Is::Value(n), false, true) = (v.1, over, v.0 <= begun) {
                    gone[n] = false;
                }
            }
        }
        if !gone.contains(&true) {
            return false;
        }
        let left = |w: &[u8]| {
            self.begins[two(w)]
                && <&[u8; GRAM]>::try_from(w).ok().and_then(|g| self.grams.get(g)).is_some_and(|n| gone[*n])
        };
        disk.0.values().any(|content| content.windows(GRAM).any(left))
    }
}

struct Try<'a, S: Subject> {
    subject: &'a S,
    judge: &'a Judge,
    /// The disk is one of [`SimFiles::names_by_file`].
    by_file: bool,
}

impl<S: Subject> Try<'_, S> {
    /// Open the store on this disk, look, and count what is wrong with it. The commit it shows, if it is one.
    fn look(
        &self,
        files: &SimFiles,
        commits: (usize, usize),
        report: &mut Report,
        place: impl Fn() -> String,
    ) -> Option<usize> {
        report.disks += 1;
        report.hashes.insert(hash(&files.start));
        let opened = catch_unwind(AssertUnwindSafe(|| self.subject.open(files)));
        let (mut wrong, lost, at) = match opened {
            Ok(Ok(store)) => {
                match catch_unwind(AssertUnwindSafe(|| self.subject.look(store, files, &self.judge.names))) {
                    Ok(Ok(seen)) => self.judge.judge(commits, &seen, &files.disk()),
                    Ok(Err(Error::Invalid(NOT_AGAIN))) => (vec![Wrong::DoesNotOpen(NOT_AGAIN.into())], 0, None),
                    Ok(Err(Error::Invalid(FALSE_DAMAGE))) => (vec![Wrong::FalseDamage], 0, None),
                    Ok(Err(e)) => (vec![Wrong::CallFails(e.to_string())], 0, None),
                    Err(_) => (vec![Wrong::CallFails("a panic".into()), Wrong::Panic], 0, None),
                }
            }
            Ok(Err(Error::Invalid(FALSE_DAMAGE))) => (vec![Wrong::FalseDamage], 0, None),
            Ok(Err(e)) => (vec![Wrong::DoesNotOpen(e.to_string())], 0, None),
            Err(_) => (vec![Wrong::DoesNotOpen("a panic".into()), Wrong::Panic], 0, None),
        };
        // an erasure that was confirmed holds before anything is opened, not only after it was done again
        let text = |w: &Wrong| matches!(w, Wrong::Text);
        if !wrong.iter().any(text) && self.judge.text_left(commits.0, commits.1, &files.start) {
            wrong.push(Wrong::Text);
        }
        report.count(&wrong, lost, place);
        at
    }

    /// Open the store on this disk, cut the power in what that does, and look at one disk this leaves.
    fn cut_the_opening(&self, disk: Disk, commits: (usize, usize), rng: &mut Rng, report: &mut Report, place: &str) {
        let files = SimFiles::from_disk(disk, true);
        let files = if self.by_file { files.names_by_file() } else { files };
        // one that does not open is counted where it was cut first
        let opened = catch_unwind(AssertUnwindSafe(|| self.subject.open(&files).map(drop)));
        let record = files.record();
        if !matches!(opened, Ok(Ok(()))) || record.is_empty() {
            return;
        }
        let (after, variant) = (1 + rng.below(record.len() as u64) as usize, rng.below(4));
        let disk = record.disk(after, variant, rng);
        report.second_cuts += 1;
        self.look(&SimFiles::from_disk(disk, false), commits, report, || {
            format!("{place}, then a cut after operation {after} of opening it, disk {variant}")
        });
    }
}

impl<S: Subject> Try<'_, S> {
    /// A process has ended and its system has not: what it wrote can be read, and not all of it is safe. The store
    /// is opened there; then the power goes, while it opens or later; then it is opened again. **What the first
    /// open has shown must stay**, also if it was never confirmed, for somebody may have acted on it.
    fn open_then_cut(&self, files: &SimFiles, commits: (usize, usize), cuts: u64, seed: u64, on: On) {
        let On { report, place, came } = on;
        // what it shows is seen on a copy, for looking writes too
        let copy = SimFiles::from_disk(files.disk(), false);
        let mut shown = None;
        report.damaged_if(came, |report| shown = self.look(&copy, commits, report, || format!("{place}, opened")));
        let before = files.record().len();
        let opened = catch_unwind(AssertUnwindSafe(|| {
            let store = self.subject.open(files)?;
            let opened = files.record().len();
            drop(store);
            Ok::<_, Error>(opened)
        }));
        // one that does not open was counted above
        let (Some(shown), Ok(Ok(opened))) = (shown, opened) else { return };
        let record = files.record();
        for variant in 0..cuts {
            let mut rng = Rng(seed << 32 | variant);
            let after = match variant % 3 {
                0 => opened,
                1 => record.len(),
                _ => before + rng.below((opened - before) as u64 + 1) as usize,
            };
            let now = if after >= opened { (commits.0.max(shown), commits.1) } else { commits };
            // every kind of disk at every one of the three moments
            let disk = record.disk(after, variant / 3, &mut rng);
            report.second_cuts += 1;
            let lost = disk != record.disk(after, 1, &mut Rng(0));
            report.damaged_if(came && lost, |report| {
                self.look(&SimFiles::from_disk(disk, false), now, report, || {
                    let what = if after < opened { "a cut while it is opened" } else { "opened, then a cut" };
                    format!("{place}, {what} after operation {after}, disk {}", variant / 3)
                });
            });
        }
    }
}

struct On<'a> {
    report: &'a mut Report,
    place: &'a str,
    /// The fault or the kill was there.
    came: bool,
}

fn hash(disk: &Disk) -> u64 {
    let mut h = DefaultHasher::new();
    disk.0.hash(&mut h);
    h.finish()
}

/// Do parts 0, 1, .. of some work on every processor, and add the reports up in order.
fn on_all(parts: u64, work: impl Fn(u64, &mut Report) + Sync) -> Report {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u64).min(parts).max(1);
    let mut each: Vec<(u64, Report)> = std::thread::scope(|s| {
        let work = &work;
        let workers: Vec<_> = (0..threads)
            .map(|t| {
                s.spawn(move || {
                    let one = |part| {
                        let mut r = Report::default();
                        work(part, &mut r);
                        (part, r)
                    };
                    (t..parts).step_by(threads as usize).map(one).collect::<Vec<_>>()
                })
            })
            .collect();
        // a panic here is the harness's own: a subject's is caught where it is called
        workers.into_iter().flat_map(|w| w.join().expect("the harness does not panic")).collect()
    });
    each.sort_by_key(|e| e.0);
    let mut all = Report::default();
    for (_, r) in each {
        all.add(r);
    }
    // of each kind only the first
    let mut kinds = HashSet::new();
    all.first.retain(|f| kinds.insert(f.split([',', '(']).next().map(str::to_owned)));
    all.different = std::mem::take(&mut all.hashes).len() as u64;
    all
}

/// The work once, with nothing wrong: its record and its ledger.
fn once<S: Subject>(subject: &S, disk: &(dyn Fn() -> SimFiles + Sync)) -> Result<(Record, Judge)> {
    let files = disk();
    let ledger = Ledger::new(&files);
    subject.work(&files, &ledger)?;
    let record = files.record();
    if record.is_empty() {
        return Err(Error::Invalid("the work did nothing to the disk"));
    }
    Ok((record, Judge::new(&ledger)))
}

/// Cut the power before the first operation of the work and after each one, look at what is left, and count.
/// An error is the work's own, with nothing cut.
pub fn power_cuts<S: Subject>(subject: &S, plan: Plan) -> Result<Report> {
    power_cuts_on(subject, plan, &SimFiles::new)
}

/// [`power_cuts`] on another kind of disk, for example one where a delete is safe at once.
pub fn power_cuts_on<S: Subject>(subject: &S, plan: Plan, disk: &(dyn Fn() -> SimFiles + Sync)) -> Result<Report> {
    cut(subject, plan, None, disk)
}

/// [`power_cuts_on`], but only after each operation of the parts that the work gave this name with
/// [`Ledger::part`]. All of the plan's disks are for them. An error if the work has no such part.
pub fn power_cuts_in<S: Subject>(
    subject: &S,
    plan: Plan,
    part: &str,
    disk: &(dyn Fn() -> SimFiles + Sync),
) -> Result<Report> {
    cut(subject, plan, Some(part), disk)
}

fn cut<S: Subject>(
    subject: &S,
    plan: Plan,
    part: Option<&str>,
    disk: &(dyn Fn() -> SimFiles + Sync),
) -> Result<Report> {
    let (record, judge) = once(subject, disk)?;
    let in_part = |point: &u64| {
        part.is_none_or(|part| judge.parts.iter().any(|(n, from, to)| n == part && from < point && point <= to))
    };
    let points: Vec<u64> = (0..=record.len() as u64).filter(in_part).collect();
    if points.is_empty() {
        return Err(Error::Invalid("the work has no such part"));
    }
    let variants = plan.disks.div_ceil(points.len() as u64).max(4);
    let on = Try { subject, judge: &judge, by_file: record.by_file };
    // each part is a stretch of the record, so that it is not replayed from the start for each point
    let stretches: Vec<&[u64]> = points.chunks(points.len().div_ceil(64)).collect();
    let mut report = on_all(stretches.len() as u64, |n, report| {
        let mut replay = record.replay(plan.seed);
        for &point in stretches[n as usize] {
            while (replay.done() as u64) < point && replay.step() {}
            let commits = judge.commits(point);
            let nothing_lost = replay.disk(1, &mut Rng(0));
            for variant in 0..variants {
                let mut rng = Rng(plan.seed ^ Rng(point << 32 | variant).next());
                let disk = replay.disk(variant, &mut rng);
                let place = || format!("after operation {point}, disk {variant}, {} commits confirmed", commits.0);
                report.damaged_if(disk != nothing_lost, |report| {
                    on.look(&SimFiles::from_disk(disk.clone(), false), commits, report, place);
                    if plan.cut_the_opening && variant % 4 == 3 {
                        on.cut_the_opening(disk, commits, &mut rng, report, &place());
                    }
                });
            }
        }
    });
    report.operations = if part.is_some() { points.len() } else { record.len() } as u64;
    Ok(report)
}

/// Do the work again for every operation and every [`Fault`] that can happen to it. Then look at what the
/// process leaves when it ends there, and at `cuts` disks of a power cut at that moment.
///
/// The disk has room again when the store is opened. What is asked is the same as after a power cut.
pub fn faults<S: Subject>(subject: &S, cuts: u64) -> Result<Report> {
    fail(subject, cuts, false)
}

/// [`faults`], but the store is opened after the fault **before** the power goes: what a failed sync left can be
/// read then and is not on the disk. A fault, an open, a power cut, an open, at `cuts` disks for each fault, a
/// third of them in what the first open does. What that open has shown must stay.
pub fn faults_then_an_opening<S: Subject>(subject: &S, cuts: u64) -> Result<Report> {
    fail(subject, cuts, true)
}

/// The process is killed after each operation of the work, and nothing else is wrong. The store is opened again,
/// the power goes, and it is opened again: as in [`faults_then_an_opening`].
pub fn deaths_then_an_opening<S: Subject>(subject: &S, cuts: u64) -> Result<Report> {
    let (record, judge) = once(subject, &SimFiles::new)?;
    let on = Try { subject, judge: &judge, by_file: record.by_file };
    let mut report = on_all(record.len() as u64 + 1, |point, report| {
        let place = format!("killed after operation {point}");
        let files = record.killed(point as usize);
        let came = (point as usize) < record.len();
        on.open_then_cut(&files, judge.commits(point), cuts, point, On { report, place: &place, came });
    });
    report.operations = record.len() as u64;
    Ok(report)
}

fn fail<S: Subject>(subject: &S, cuts: u64, open_first: bool) -> Result<Report> {
    let (record, _) = once(subject, &SimFiles::new)?;
    let every = [Fault::Full, Fault::ShortWrite, Fault::Sync];
    let all: Vec<(usize, Fault)> =
        (0..record.len()).flat_map(|at| every.map(|f| (at, f))).filter(|(at, f)| record.can(*at, *f)).collect();
    let mut report = on_all(all.len() as u64, |part, report| {
        let (at, fault) = all[part as usize];
        let files = SimFiles::new();
        files.fail_at(at as u64, fault);
        let ledger = Ledger::new(&files);
        let done = catch_unwind(AssertUnwindSafe(|| subject.work(&files, &ledger)));
        let place = format!("{fault:?} at operation {at}");
        if done.is_err() {
            report.count(&[Wrong::Panic], 0, || format!("{place}, in the work"));
        }
        let came = files.struck() > 0;
        files.heal();
        let judge = Judge::new(&ledger);
        let on = Try { subject, judge: &judge, by_file: record.by_file };
        let commits = judge.commits(files.operations());
        if open_first {
            return on.open_then_cut(&files, commits, cuts, part, On { report, place: &place, came });
        }
        report.damaged_if(came, |report| {
            on.look(&SimFiles::from_disk(files.disk(), false), commits, report, || {
                format!("{place}, the process ends")
            });
        });
        let record = files.record();
        for variant in 0..cuts {
            let mut rng = Rng((at as u64) << 32 | variant);
            let disk = record.disk(record.len(), variant, &mut rng);
            let lost = disk != files.disk();
            report.damaged_if(came && lost, |report| {
                on.look(&SimFiles::from_disk(disk, false), commits, report, || {
                    format!("{place}, then a cut, disk {variant}")
                });
            });
        }
    });
    report.operations = record.len() as u64;
    Ok(report)
}

/// Flip one bit, `times` times, each on a disk of a power cut at some moment of the work: half of them in what
/// one read gives while the store is opened and looked at, half on the disk itself.
///
/// A store cannot serve what is damaged, and the end of a log that is damaged looks like a cut: ask
/// [`Report::served_nothing_wrong`] of this, not [`Report::clean`].
pub fn flipped_bits<S: Subject>(subject: &S, times: u64, seed: u64) -> Result<Report> {
    let (record, judge) = once(subject, &SimFiles::new)?;
    let on = Try { subject, judge: &judge, by_file: record.by_file };
    let mut report = on_all(times, |part, report| {
        let mut rng = Rng(seed ^ Rng(part).next());
        // the end of the work half the time: that is where the most is on the disk
        let all = record.len() as u64;
        let point = if rng.below(2) == 0 { all } else { rng.below(all + 1) };
        let mut replay: Replay = record.replay(seed);
        while (replay.done() as u64) < point && replay.step() {}
        let disk = replay.disk(0, &mut rng);
        let files = SimFiles::from_disk(disk.clone(), false);
        let place = if part % 2 == 0 {
            // how many reads there are to choose from
            let count = SimFiles::from_disk(disk, false);
            on.look(&count, judge.commits(point), &mut Report::default(), String::new);
            let (read, bit) = (rng.below(count.reads()), rng.next());
            files.flip_in_read(read, bit);
            format!("one bit of read {read} flipped")
        } else {
            let names: Vec<_> = disk.0.iter().filter(|f| !f.1.is_empty()).collect();
            let Some((name, content)) = names.get(rng.below(names.len() as u64) as usize) else { return };
            let at = rng.below(content.len() as u64);
            files.damage(name, at, rng.next() as u8);
            format!("one bit of byte {at} of {name} flipped")
        };
        report.damaged_if(true, |report| {
            on.look(&files, judge.commits(point), report, || format!("after operation {point}, {place}"));
        });
        report.damaged -= u64::from(files.struck() == 0);
    });
    report.operations = record.len() as u64;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_bytes_among_zeros_are_no_text() {
        let begins = [2, 0, 0, 0, 0, 0, 5, 70, 222, 164, 212, 213, 237, 40];
        let all: Vec<_> = grams(&begins).collect();
        assert_eq!(all, begins.windows(GRAM).skip(3).collect::<Vec<_>>());
    }
}
