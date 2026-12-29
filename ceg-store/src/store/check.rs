//! Does the index of an open store say what its log says? Behind the feature `check`.
use super::{lost, Store};
use crate::{
    check::{Anew, Answer, How, Part, Wrong},
    files::Files,
    index::{Index, Line, Table},
    log::Damage,
    types::Rule,
    Error, Result,
};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::atomic::Ordering,
};

/// What [`Store::check`] found.
#[derive(Debug, Default)]
pub struct Checked {
    /// Where the index is not as the log says, and how each part of it was compared. **Look at `broke_off` too:** if
    /// it is there, the comparison ended before its end, and no difference means nothing.
    pub answer: Answer,
    /// What is damaged in all of the log.
    pub damage: Vec<Damage>,
    /// So many facts are named by the index alone: the log lost their records and has no trace of them any more, or
    /// [`Store::tidy_facts`] gave them up. That is as it should be, and none of them is among the differences. **Only this index has these keys: do not throw it away.**
    pub given_up: usize,
}

impl Checked {
    /// The comparison came to its end, looked at every part and found no difference. It says nothing of damage in the
    /// log, and of the proofs only that they are of statements that are there and not erased: the log knows nothing
    /// of proofs.
    pub fn found_nothing(&self) -> bool {
        let looked = |(part, how): &(Part, How)| *part == Part::Table(Table::Proofs) || !matches!(how, How::No(_));
        self.answer.differences.is_empty()
            && self.answer.broke_off.is_none()
            && self.answer.parts.len() == Table::ALL.len() + 2
            && self.answer.parts.iter().all(looked)
    }
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Compare the index with the log, by the store's own rule: every number, every table entry by entry, and every
    /// list as a caller asks for it. No flush is needed first: the index is asked as it is now.
    ///
    /// **It reads all of the log and the index and writes to no file of the store**, also where they are damaged: what
    /// cannot be read stays for whoever looks at it next.
    ///
    /// **For tests and repairs, not for a node's ordinary work**: see what waits for it.
    ///
    /// It reads all of the log and holds an index of it in memory. **Every change waits until it is done**, and so
    /// may what waits behind a change: reads in doubt, `usage`, `usage_facts`, `segments`. All other reads go on.
    ///
    /// An error is one of the log, or `Error::Stopped`. If the index gives an error, or its engine panics, what was
    /// found before is in the answer and `broke_off` says so. **An index with a damaged block is `Error::Damaged` there, with
    /// the index's file and the place, and its file is left as it was.** A panic is `Error::Stopped`; it cannot be caught in
    /// a program built with `panic = "abort"`.
    ///
    /// **After `broke_off` this store is of no use any more**: the engine of the index answers nothing after one failed read, so
    /// the store has stopped, as it does when an ordinary read meets such a block. Drop it and open it again. Nothing is
    /// lost, for the log has everything. The open makes the index again if it meets the block; if not, the first read that
    /// does stops the store once more, and the open after that makes it again.
    pub fn check(&self) -> Result<Checked> {
        let w = self.no_changes();
        if self.is_stopped() {
            return Err(Error::Stopped);
        }
        // The log may have taken back what it had begun, and the index is told of that by the next flush. To tell it here
        // would be a change.
        let told_all = self.is_told_all(&w);
        let anew = Anew::of(&w.log, Some(&self.rule));
        if let Some(e) = anew.broke_off {
            return Err(e);
        }
        let mut answer = Answer::default();
        {
            // shared: nobody can want the index alone, for that takes the log, which is held here
            let index = self.index();
            index.leave_file(true);
            if catch_unwind(AssertUnwindSafe(|| anew.compare(&*index, &mut answer))).is_err() {
                answer.broke_off = Some(Error::Stopped);
            }
            match answer.broke_off {
                // It stays so until the index is gone: closing it writes to the file too.
                Some(_) => self.stopped.store(true, Ordering::Release),
                None => index.leave_file(false),
            }
        }
        if !told_all {
            answer.differences.retain(|d| d.wrong != Wrong::End);
        }
        let given_up = self.take_given_up(&anew, &mut answer)?;
        Ok(Checked { answer, damage: anew.damage, given_up })
    }

    /// Take out of the differences the facts that are lost and that the index names all the same. The store has said that
    /// there may be some; this one was taken along from an older index, or its segment was tidied away; and the log has no
    /// other value for the key. Any other place that says nothing is a wrong one.
    fn take_given_up(&self, anew: &Anew, answer: &mut Answer) -> Result<usize> {
        if !lost::is_said(&*self.files, lost::INDEXED)? {
            return Ok(0);
        }
        let (all, mut given_up) = (std::mem::take(&mut answer.differences), 0);
        for d in all {
            if let (Wrong::TooMany, Some(Line::Fact(space, key, at))) = (&d.wrong, &d.entry) {
                let lost = at.len == 0 || self.files.open(&format!("own-{:08}", at.segment), false)?.is_none();
                if lost && anew.index.fact(*space, key)?.is_none() {
                    given_up += 1;
                    continue;
                }
            }
            answer.differences.push(d);
        }
        Ok(given_up)
    }
}
