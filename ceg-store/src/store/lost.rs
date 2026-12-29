//! Whether the log of facts lost confirmed records whose keys nobody knows. Then "there is no such fact" is no answer.
//!
//! An index that covers the place of a lost record still names its key, and reading it says "damaged". Once that index is
//! made again nobody knows the key, and an open tells of such damage only while the index has not gone past it: the next
//! one reads on behind it. The log also mends its notes, and a tidying that gives up what is damaged leaves no
//! trace. So it is written down before any of that, in one of two files that the store never removes:
//!
//! - `facts-lost`: the keys are not known;
//! - `facts-indexed`: the index names them and the log has no trace of them any more. If the index goes, they are lost.
use crate::{
    files::{File, Files},
    index::Fact,
    log::{Damage, Log},
    types::{Position, Rule},
    Error, Result,
};
use std::collections::HashSet;

/// That one of them is there says it, whatever is in it: a wrong bit takes nothing away.
pub(super) const LOST: &str = "facts-lost";
pub(super) const INDEXED: &str = "facts-indexed";

pub(super) fn is_said<F: Files>(files: &F, what: &str) -> Result<bool> {
    Ok(files.open(what, false)?.is_some())
}

/// On a full disk an empty file says it too; `Error::Full` if there is no room even for that.
pub(super) fn say<F: Files>(files: &F, what: &str) -> Result<()> {
    if is_said(files, what)? {
        return Ok(());
    }
    let Some(f) = files.open(what, true)? else { return Err(Error::Invalid("a file layer that makes no file")) };
    match f.write_at(b"the log of facts has lost records\n", 0) {
        Ok(()) | Err(Error::Full) => f.sync(),
        failed => failed,
    }
}

/// Whether damage is in the log of facts: in a segment, or in a note that says where it begins or how far it goes.
pub(super) fn is_of_facts(d: &Damage) -> bool {
    d.file.starts_with("own-") || d.file == "newest-own"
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
    /// Records are lost whose keys the index does not have either.
    pub lost: bool,
    /// The log may have lost records that the index has, and will not say so again.
    pub indexed: bool,
}

/// It only looks: what cannot be read is written over by the walk that comes after this, and by then the store has
/// written down that something is lost.
///
/// **Everything counts** that is damaged or gone behind what the index covers, so that a kind of damage that is new
/// does too, but for the value of a fact whose key can be read.
pub(super) fn news<F: Files>(log: &Log<F>, rule: &dyn Rule, covered: Option<Position>) -> Result<News> {
    let mut read = HashSet::new();
    let from = (log.covers().0, covered.unwrap_or_default());
    let damage = log.look_through(from, rule, &mut |commit| {
        for fact in commit.facts {
            if let Fact::Put(_, _, at) = fact {
                read.insert((at.segment, u64::from(at.offset)));
            }
        }
        Ok(())
    })?;
    let mut news = News::default();
    for d in damage.iter().filter(|d| is_of_facts(d)) {
        let segment = d.file.strip_prefix("own-").and_then(|n| n.parse().ok());
        match (segment, covered) {
            (Some(n), _) if read.contains(&(n, d.at)) => {}
            // the index has seen all of it; it is told of again whenever an index is made from here
            (Some(n), Some(c)) if n < c.segment || n == c.segment && d.at + d.len <= c.offset.into() => {}
            // where the facts begin is before all that the index covers
            (None, Some(_)) if d.file == "own-first" => news.indexed = true,
            _ => news.lost = true,
        }
    }
    Ok(news)
}
