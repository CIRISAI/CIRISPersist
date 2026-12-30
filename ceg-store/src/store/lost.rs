//! Whether the log of facts lost confirmed records whose keys nobody knows. Then "there is no such fact" is no answer.
//!
//! An index that covers the place of a lost record still names its key, and reading it says "damaged". Once that index is
//! made again nobody knows the key, and an open tells of such damage only while the index has not gone past it: the next
//! one reads on behind it. The log also mends its notes, and a tidying that gives up what is damaged leaves no
//! trace. So an index that is made again takes the names along from the old one ([`names`]), and it is written down
//! before any of that, in one of two files that the store never removes:
//!
//! - `facts-lost`: the keys are not known;
//! - `facts-indexed`: the index names them and the log has no trace of them any more. If the index goes, they are lost.
//!
//! For the statements there is only `statements-lost`: the ids are not known, or will not be when this index goes.
//!
//! While the names are on their way from the old index to the new one they are in `not-told` (`found.rs`).
use super::{again, found};
use crate::{
    files::{File, Files},
    index::{Fact, Index, Walk},
    log::{Damage, Harm, Log, Which, LOOSE},
    types::{At, Position, Reading, Rule, Space},
    Error, Result,
};
use std::{collections::HashSet, hash::BuildHasher};

/// That one of them is there says it, whatever is in it: a wrong bit takes nothing away.
pub(super) const LOST: &str = "facts-lost";
pub(super) const INDEXED: &str = "facts-indexed";
/// The same of the statements: some are lost, and nobody knows which.
pub(super) const STATEMENTS: &str = "statements-lost";

pub(super) fn is_said<F: Files>(files: &F, what: &str) -> Result<bool> {
    Ok(files.open(what, false)?.is_some())
}

/// So a file of these begins. After it come the marks of what was lost, 8 bytes each.
const BEGIN: &[u8; 24] = b"records are lost; where:";

/// The marks in it, each once. A file without any says one thing: it is of an older version, or the power went when it was begun.
pub(super) fn marks<F: Files>(files: &F, what: &str) -> Result<Vec<u64>> {
    let marks = placed(files, what)?;
    Ok(if marks.is_empty() && is_said(files, what)? { vec![NO_PLACE] } else { marks })
}

/// The mark of a loss of which nobody knows the place.
pub(super) const NO_PLACE: u64 = 1;

/// The marks that are written there. Zeros are none: a write whose length arrived and whose bytes did not.
fn placed<F: Files>(files: &F, what: &str) -> Result<Vec<u64>> {
    let Some(f) = files.open(what, false)? else { return Ok(vec![]) };
    let mut b = vec![0; usize::try_from(f.size()?).unwrap_or(0).min(MOST)];
    let n = f.read_at(&mut b, 0)?;
    let all = b.get(BEGIN.len()..n).unwrap_or_default().chunks_exact(8);
    Ok(all.map(|m| m.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))).filter(|m| *m != 0).collect())
}

/// As long as such a file gets: with 131,069 marks. A loss after that has none, and [`Counts`] stays as it is.
const MOST: usize = 1 << 20;

/// Write down that these are lost. One that is there already is not written again, so that the same loss found again is no new
/// one. `Error::Full`: there is no room for it. It can be done again then, and what is there of it says no more than that something is lost.
pub(super) fn say<F: Files>(files: &F, what: &str, lost: &[u64]) -> Result<()> {
    let mut all = placed(files, what)?;
    let before = all.len();
    for mark in lost {
        if !all.contains(mark) && (all.len() + 1) * 8 + BEGIN.len() <= MOST {
            all.push(*mark);
        }
    }
    if all.len() == before {
        return Ok(());
    }
    let Some(f) = files.open(what, true)? else { return Err(Error::Invalid("a file layer that makes no file")) };
    // the old ones again at their places: what a cut leaves of this is no less than there was
    let bytes: Vec<u8> = BEGIN.iter().copied().chain(all.iter().flat_map(|m| m.to_le_bytes())).collect();
    f.write_at(&bytes, 0)?;
    f.sync()
}

/// The mark of a loss that is new. A note is written anew, so one that is lost was not lost before, and counts again.
pub(super) fn new_mark<F: Files>(files: &F, what: &str, d: &Damage) -> Result<u64> {
    let (mut mark, all) = (mark(d), marks(files, what)?);
    while mark >> 60 == 7 && all.contains(&mark) {
        mark += 1;
    }
    Ok(mark)
}

/// By this a loss is known again: what it is, and where.
pub(super) fn mark(d: &Damage) -> u64 {
    mark_of(d.kind, &d.file, d.at)
}

/// The same, of a loss that may be in the note already: then as it was told first, for the place where it begins may have moved when
/// something was cut off. By [`found::same`], as in the note itself, so that one loss is one in all of them.
pub(super) fn mark_as_noted(noted: &[Damage], d: &Damage) -> u64 {
    mark(noted.iter().find(|n| found::same(n, d)).unwrap_or(d))
}

pub(super) fn mark_of(kind: Harm, file: &str, at: u64) -> u64 {
    let kind = match kind {
        Harm::Hole => 1,
        Harm::End => 2,
        Harm::Segment => 3,
        Harm::Header => 4,
        Harm::BegunAnew => 5,
        Harm::LastWord => 6,
        _ => 7,
    };
    // the notes, of which there are few
    let segment = segment_of(file).unwrap_or(file.len() as u32);
    kind << 60 | u64::from(segment) << 32 | at & 0xffff_ffff
}

/// How many losses are written down of which nobody has the names. They only grow: **a number that is higher than the one seen
/// before means that something more was lost since**, for example an answer that was given to the loss before. The same loss
/// found again does not count again, nor does an index that is made again. One loss can count for several, and for more
/// later, as when a hole grows.
///
/// Whoever goes by the number also looks whether this open told of a loss, [`super::Opening::damage`]; [`super::Losses`] lists them.
///
/// Limits: 131,069 are the most that are written. **What is lost after that is not counted**, so the number stays as it is and says nothing any more.
/// That something is lost is still said then, and [`super::Losses`] still names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Of the facts. 0 as long as `facts_lost` is false.
    pub facts: usize,
    /// Of the statements. 0 as long as `statements_lost` is false.
    pub statements: usize,
}

pub(super) fn counts<F: Files>(files: &F) -> Result<Counts> {
    Ok(Counts { facts: marks(files, LOST)?.len(), statements: marks(files, STATEMENTS)?.len() })
}

/// Whether damage is in the log of facts: in a segment, or in a note that says where it begins or how far it goes.
pub(super) fn is_of_facts(d: &Damage) -> bool {
    d.file.starts_with("own-") || d.file == "newest-own" || is_the_word(d) && d.may_hide() == Some(Which::Facts)
}

/// How far each log was confirmed is not known any more, so it may have lost its end.
fn is_the_word(d: &Damage) -> bool {
    d.file == "confirmed"
}

/// Whether statements may be lost in this without anybody knowing which. Of a record that is damaged the id is known.
pub(super) fn hides_statements(d: &Damage) -> bool {
    let hides = matches!(d.kind, Harm::Hole | Harm::End | Harm::Segment | Harm::BegunAnew);
    (hides || is_the_word(d)) && !is_of_facts(d)
}

/// In which segment it is, of whichever log. `None`: in a note.
pub(super) fn segment(d: &Damage) -> Option<u32> {
    segment_of(&d.file)
}

fn segment_of(file: &str) -> Option<u32> {
    file.split('-').nth(1)?.parse().ok()
}

/// Reads nothing in a statement.
pub(super) struct NoRule;
impl Rule for NoRule {
    fn version(&self) -> u64 {
        0
    }
    fn read(&self, _: &[u8]) -> Reading {
        Reading::default()
    }
}

/// Which of the two files is for damage in the facts that the log is about to write over. Where the facts begin is before
/// all that an index covers, so one that is kept has the keys.
pub(super) fn what_to_say(d: &Damage) -> &'static str {
    match &d.file[..] {
        "own-first" => INDEXED,
        _ => LOST,
    }
}

/// What the log of facts says of itself, to an index that covers it up to some place, or to none.
#[derive(Default)]
pub(super) struct News {
    /// Records are lost, whoever has their keys.
    pub any: bool,
    /// Records are lost, or may be, whose keys the index does not have.
    pub lost: Vec<u64>,
    /// The log may have lost records that the index has, and will not say so again.
    pub indexed: Vec<u64>,
    /// The log has lost records that the index has, and says so whenever it is read from there.
    pub held: Vec<u64>,
    /// Statements are lost, or may be, that this index does not have, or that the next one will not have.
    pub statements: Vec<u64>,
    /// All that was found.
    pub damage: Vec<Damage>,
    /// Names of facts whose last word is lost, by what the log says itself: also without an old index.
    pub named: Vec<Fact>,
    /// Where the log still has a fact whose key can be read.
    read: Vec<(u32, u32)>,
    /// What was changed or deleted after the place that the index covers: a hash of each key, with a secret of this process, for a tidying can have
    /// moved a million of them. Two keys with one hash would hide a loss: with a million changed one in 10^13 for each lost fact.
    changed: HashSet<u64>,
}

impl News {
    /// The marks of those that the log names itself.
    pub(super) fn named_marks(&self) -> Vec<u64> {
        let mark = |f: &Fact| match f {
            Fact::Put(_, _, at) => Some(6 << 60 | u64::from(at.segment) << 32 | u64::from(at.offset)),
            Fact::Deleted(..) => None,
        };
        self.named.iter().filter_map(mark).collect()
    }
}

/// It only looks: what cannot be read is written over by the walk that comes after this, and by then the store has
/// written down that something is lost.
///
/// **Everything counts** that is damaged or gone behind what the index covers, so that a kind of damage that is new
/// does too, but for the value of a fact whose key can be read.
///
/// `noted`: what the note has, for the marks. `seen`, `to`: up to where the index has the statements and the facts. `covered`: up to where it, or the one before it, knew the facts. `all`: it is to be made again, so the log is
/// read from its beginning. The new one takes over the names of facts, and none of statements.
pub(super) fn news<F: Files>(
    log: &Log<F>,
    (seen, to): (Position, Position),
    covered: Option<Position>,
    all: bool,
    noted: &[Damage],
) -> Result<News> {
    let mark = |d: &Damage| mark_as_noted(noted, d);
    let from = if all { Default::default() } else { (seen, to) };
    let mut news = News::default();
    let damage = log.look_through(from, &NoRule, &mut |commit| {
        for fact in commit.facts {
            match &fact {
                Fact::Put(_, _, at) => news.read.push((at.segment, at.offset)),
                Fact::Deleted(..) => {}
            }
            if let (true, Fact::Put(space, key, _) | Fact::Deleted(space, key)) =
                (covered.is_some_and(|c| commit.covers_facts > c), fact)
            {
                news.changed.insert(hash_of(&news.changed, space, &key));
            }
        }
        Ok(())
    })?;
    // the log was read from its beginning to its end
    debug_assert!(news.read.is_sorted());
    let is_new = |d: &&Damage| hides_statements(d) && (all || segment(d).is_none_or(|n| n >= seen.segment));
    news.statements = damage.iter().filter(is_new).map(mark).collect();
    // the log ends before what the index has seen: what came after that is gone too, and it has not seen that
    let end = covered.filter(|c| log.covers().1 < *c);
    news.lost.extend(end.map(|c| 8 << 60 | u64::from(c.segment) << 32 | u64::from(c.offset)));
    for d in damage.iter().filter(|d| is_of_facts(d)) {
        let segment = segment(d);
        let at = u32::try_from(d.at).unwrap_or(u32::MAX);
        if segment.is_some_and(|n| news.read.binary_search(&(n, at)).is_ok()) {
            continue;
        }
        news.any = true;
        match (d.kind, segment, &d.fact) {
            // Of a loose one a name would have its file removed, and it may have been finished.
            (Harm::LastWord, Some(segment), Some((space, key))) if *space != LOOSE => {
                news.named.push(Fact::Put(*space, key.clone(), At { segment, offset: at, len: 0 }));
                continue;
            }
            _ => {}
        }
        match (segment, covered) {
            // the index has seen all of it; it is told of again whenever an index is made from here
            (Some(n), Some(c)) if n < c.segment || n == c.segment && d.len > 0 && d.at + d.len <= c.offset.into() => {
                news.held.push(mark(d));
            }
            // where the facts begin is before all that the index covers
            (None, Some(_)) if d.file == "own-first" => news.indexed.push(mark(d)),
            _ => news.lost.push(mark(d)),
        }
    }
    news.any |= !news.lost.is_empty();
    news.damage = damage;
    Ok(news)
}

fn hash_of(with: &HashSet<u64>, space: Space, key: &[u8]) -> u64 {
    with.hasher().hash_one((space, key))
}

/// How many facts and pieces the index names that the log has not. Read from its table, so of today: one that was put again or deleted is none any more.
/// If it cannot be read whoever asks it next finds that.
pub(super) fn named<I: Index>(index: &I) -> usize {
    let mut n = 0;
    let count = |n: &mut usize| {
        index.all_facts(&mut |space, _, at| {
            *n += usize::from(at.len == 0 && space != LOOSE);
            Walk::On
        })
    };
    _ = again::caught(|| count(&mut n));
    n
}

/// The facts that an index has and the log has lost: with their places, which say nothing any more. The index is about to
/// be made again, and the new one would not know them. An error: it cannot say all of them.
///
/// A name has a place of no length: no record is that short, so reading it says "damaged", and the log overwrites
/// nothing there when the fact is changed.
pub(super) fn names<I: Index>(index: &I, news: &News) -> Result<Vec<Fact>> {
    let mut names = vec![];
    index.all_facts(&mut |space, key, at| {
        let is_there = news.read.binary_search(&(at.segment, at.offset)).is_ok();
        // A value that was overwritten is told of as deleted too, and if what came after it is lost the log names it.
        let of_it = |f: &Fact| matches!(f, Fact::Put(s, k, _) if *s == space && k[..] == *key);
        let changed = || news.changed.contains(&hash_of(&news.changed, space, key)) && !news.named.iter().any(of_it);
        if !is_there && !changed() {
            // its place says nothing any more: something else may come to lie there
            names.push(Fact::Put(space, key.to_vec(), At { len: 0, ..at }));
        }
        Walk::On
    })?;
    Ok(names)
}

/// Empty first: a file that was deleted may come back so.
pub(super) fn take_away<F: Files>(files: &F, what: &str) -> Result<()> {
    if let Some(f) = files.open(what, false)? {
        f.truncate(0)?;
        f.sync()?;
        drop(f);
        files.delete(what)?;
    }
    Ok(())
}
