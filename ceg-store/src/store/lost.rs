//! Whether the log of facts lost records whose keys nobody knows. Then "there is no such fact" is no answer.
//!
//! An open tells of such damage only while the index has not gone past it: one that was made again without the
//! record covers its place, and the next open reads on behind it. The log also mends its notes, and a tidying that
//! gives up what is damaged leaves no trace. So the loss is written down, in a file of its own, before any of that.
//! One moment is left: a lost note is written again by the log's own open, and only then is it said here. A power cut in
//! between those few writes, in the very open that found the note lost, is forgotten.
use crate::{
    files::{File, Files},
    index::Fact,
    log::{Damage, Log},
    types::{Position, Rule},
    Error, Result,
};
use std::collections::HashSet;

/// That it is there says it, whatever is in it: a wrong bit takes nothing away.
const LOST: &str = "facts-lost";

pub(super) fn is_said<F: Files>(files: &F) -> Result<bool> {
    Ok(files.open(LOST, false)?.is_some())
}

/// Written once and never removed by the store. On a full disk an empty file says it too; `Error::Full` if there is no
/// room even for that.
pub(super) fn say<F: Files>(files: &F) -> Result<()> {
    if is_said(files)? {
        return Ok(());
    }
    let Some(f) = files.open(LOST, true)? else { return Err(Error::Invalid("a file layer that makes no file")) };
    match f.write_at(b"records of the facts were lost whose keys are not known\n", 0) {
        Ok(()) | Err(Error::Full) => f.sync(),
        failed => failed,
    }
}

/// Whether damage is in the log of facts: in a segment, or in a note that says where it begins or how far it goes.
pub(super) fn is_of_facts(d: &Damage) -> bool {
    d.file.starts_with("own-") || d.file == "newest-own"
}

/// Whether something is damaged or gone in the log of facts from `from` on, or of a segment before it, and it is not
/// just the value of a fact whose key can be read. **Everything else counts**, so that a kind of damage that is new
/// does too.
pub(super) fn is_lost<F: Files>(log: &Log<F>, rule: &dyn Rule, from: Position) -> Result<bool> {
    let mut known = HashSet::new();
    let damage = log.walk((log.covers().0, from), rule, &mut |commit| {
        for fact in commit.facts {
            if let Fact::Put(_, _, at) = fact {
                known.insert((at.segment, u64::from(at.offset)));
            }
        }
        Ok(())
    })?;
    let known = |d: &Damage| {
        let segment = d.file.strip_prefix("own-").and_then(|n| n.parse().ok());
        segment.is_some_and(|n| known.contains(&(n, d.at)))
    };
    Ok(damage.iter().any(|d| is_of_facts(d) && !known(d)))
}
