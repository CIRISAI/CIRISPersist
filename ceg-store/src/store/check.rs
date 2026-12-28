//! Does the index of an open store say what its log says? Behind the feature `check`.
use super::Store;
use crate::{
    check::{Anew, Answer, How, Part},
    files::Files,
    index::{Index, Table},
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
    /// list as a caller asks for it. Nothing is changed, on the disk or in what the store says. No flush is needed
    /// first: the index is asked as it is now.
    ///
    /// **For tests and repairs, not for a node's ordinary work**: see what waits for it.
    ///
    /// It reads all of the log and holds an index of it in memory. **Every change waits until it is done**, and so
    /// may what waits behind a change: reads in doubt, `usage`, `usage_facts`, `segments`. All other reads go on.
    ///
    /// An error is one of the log, or `Error::Stopped`. If the index gives an error, or its engine panics, what was
    /// found before is in the answer, `broke_off` says so, and the store stops: open it again. A panic is
    /// `Error::Stopped` there. It cannot be caught in a program built with `panic = "abort"`.
    pub fn check(&self) -> Result<Checked> {
        let w = loop {
            let w = self.no_changes();
            if self.is_stopped() {
                return Err(Error::Stopped);
            }
            if self.is_told_all(&w) {
                break w;
            }
            drop(w);
            let w = self.writer()?;
            self.tell_position(&w)?;
        };
        let anew = Anew::of(&w.log, Some(&self.rule));
        if let Some(e) = anew.broke_off {
            return Err(e);
        }
        let mut answer = Answer::default();
        // shared: nobody can want the index alone, for that takes the log, which is held here
        if catch_unwind(AssertUnwindSafe(|| anew.compare(&*self.index(), &mut answer))).is_err() {
            answer.broke_off = Some(Error::Stopped);
        }
        if answer.broke_off.is_some() {
            self.stopped.store(true, Ordering::Release);
        }
        Ok(Checked { answer, damage: anew.damage })
    }
}
