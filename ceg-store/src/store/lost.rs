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
//! A last one, `facts-moving`, is there while the names are on their way from the old index to the new one.
use crate::{
    files::{File, Files},
    index::{Fact, Index, Walk},
    log::{Damage, Harm, Log, Which, LOOSE},
    types::{At, Position, Reading, Rule},
    Error, Result,
};

/// That one of them is there says it, whatever is in it: a wrong bit takes nothing away.
pub(super) const LOST: &str = "facts-lost";
pub(super) const INDEXED: &str = "facts-indexed";
/// The same of the statements: some are lost, and nobody knows which.
pub(super) const STATEMENTS: &str = "statements-lost";

pub(super) fn is_said<F: Files>(files: &F, what: &str) -> Result<bool> {
    Ok(files.open(what, false)?.is_some())
}

/// On a full disk an empty file says it too; `Error::Full` if there is no room even for that.
pub(super) fn say<F: Files>(files: &F, what: &str) -> Result<()> {
    if is_said(files, what)? {
        return Ok(());
    }
    let Some(f) = files.open(what, true)? else { return Err(Error::Invalid("a file layer that makes no file")) };
    match f.write_at(b"records are lost\n", 0) {
        Ok(()) | Err(Error::Full) => f.sync(),
        failed => failed,
    }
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
    d.file.split('-').nth(1)?.parse().ok()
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
    pub lost: bool,
    /// The log may have lost records that the index has, and will not say so again.
    pub indexed: bool,
    /// Statements are lost, or may be, that this index does not have, or that the next one will not have.
    pub statements: bool,
    /// Names of facts whose last word is lost, by what the log says itself: also without an old index.
    pub named: Vec<Fact>,
    /// Where the log still has a fact whose key can be read.
    read: Vec<(u32, u32)>,
    /// What was deleted after the place that the index covers.
    deleted: Vec<Fact>,
}

/// It only looks: what cannot be read is written over by the walk that comes after this, and by then the store has
/// written down that something is lost.
///
/// **Everything counts** that is damaged or gone behind what the index covers, so that a kind of damage that is new
/// does too, but for the value of a fact whose key can be read.
///
/// `seen`, `covered`: up to where the index has the statements and the facts. `all`: it is to be made again, so the log is
/// read from its beginning. The new one takes over the names of facts, and none of statements.
pub(super) fn news<F: Files>(log: &Log<F>, seen: Position, covered: Option<Position>, all: bool) -> Result<News> {
    let from = if all { Default::default() } else { (seen, covered.unwrap_or_default()) };
    let mut news = News::default();
    let damage = log.look_through(from, &NoRule, &mut |commit| {
        for fact in commit.facts {
            match fact {
                Fact::Put(_, _, at) => news.read.push((at.segment, at.offset)),
                deleted if covered.is_some_and(|c| commit.covers_facts > c) => news.deleted.push(deleted),
                Fact::Deleted(..) => {}
            }
        }
        Ok(())
    })?;
    // the log was read from its beginning to its end
    debug_assert!(news.read.is_sorted());
    news.statements =
        damage.iter().any(|d| hides_statements(d) && (all || segment(d).is_none_or(|n| n >= seen.segment)));
    // the log ends before what the index has seen: what came after that is gone too, and it has not seen that
    news.lost = covered.is_some_and(|c| log.covers().1 < c);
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
            (Some(n), Some(c)) if n < c.segment || n == c.segment && d.len > 0 && d.at + d.len <= c.offset.into() => {}
            // where the facts begin is before all that the index covers
            (None, Some(_)) if d.file == "own-first" => news.indexed = true,
            _ => news.lost = true,
        }
    }
    news.any |= news.lost;
    Ok(news)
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
        let deleted = |d: &Fact| matches!(d, Fact::Deleted(s, k) if *s == space && k[..] == *key);
        if !is_there && !news.deleted.iter().any(deleted) {
            // its place says nothing any more: something else may come to lie there
            names.push(Fact::Put(space, key.to_vec(), At { len: 0, ..at }));
        }
        Walk::On
    })?;
    Ok(names)
}

/// While names are in no index on the disk: which index had them. If it is not that one any more, they are lost.
const MOVING: &str = "facts-moving";

pub(super) type Covers = (Position, Position, u64);

fn encode(c: Covers) -> Vec<u8> {
    let places = [c.0.segment, c.0.offset, c.1.segment, c.1.offset];
    places.iter().flat_map(|n| n.to_le_bytes()).chain(c.2.to_le_bytes()).chain([1]).collect()
}

/// Whether names were on their way when the power went, and this is not the index any more that has them.
pub(super) fn were_dropped<F: Files>(files: &F, index: Covers) -> Result<bool> {
    let Some(f) = files.open(MOVING, false)? else { return Ok(false) };
    let mut b = [0; 26];
    let n = f.read_at(&mut b, 0)?;
    // an empty one came back after it was deleted
    Ok(n > 0 && b.get(..n) != Some(&encode(index)[..]))
}

pub(super) fn begin_to_move<F: Files>(files: &F, index: Covers) -> Result<()> {
    let Some(f) = files.open(MOVING, true)? else { return Err(Error::Invalid("a file layer that makes no file")) };
    f.write_at(&encode(index), 0)?;
    f.sync()
}

pub(super) fn have_moved<F: Files>(files: &F) -> Result<()> {
    if let Some(f) = files.open(MOVING, false)? {
        f.truncate(0)?;
        f.sync()?;
        drop(f);
        files.delete(MOVING)?;
    }
    Ok(())
}
