//! All that is lost or damaged, of a store that runs.
use super::{
    lost,
    read::{During, Text, Voice},
    Store,
};
use crate::{
    files::Files,
    index::{Fact, Index, Walk},
    log::{Damage, Harm},
    types::{At, Held, Id, NoRule, Rule, Space},
    Error, Result,
};
use std::collections::HashSet;

/// What [`Store::losses`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Losses {
    /// What is damaged or gone in all of the log, and what stands sound next to it. Also where nothing is lost by it: an
    /// old value that nobody needs, a note that is written again.
    pub damage: Vec<Damage>,
    /// The statements that the index names and that read "damaged": their record is damaged, or gone.
    pub statements: Vec<Held>,
    /// The facts that the index names and that read "damaged". The keys may be secret. In the space [`crate::log::PIECES`]
    /// they are the records of pieces, by their hashes.
    pub facts: Vec<(Space, Vec<u8>)>,
    /// There was no index to ask (`Error::IndexBroken`): the two lists are empty, and that says nothing.
    pub no_index: bool,
    /// More statements are lost, or may be, and nobody can name them: [`super::Opening::statements_lost`].
    pub statements_lost: bool,
    /// The same of the facts: [`super::Opening::facts_lost`].
    pub facts_lost: bool,
    /// How many losses that makes: [`super::Opening::counts`].
    pub counts: lost::Counts,
    /// So many commits in a row could not write how far the log is confirmed, as on a full disk: [`crate::log::Log::words_missed`].
    /// Nothing is lost, but damage to them could be cut off in silence later. [`Store::note_the_end`] tries again.
    pub words_missed: u32,
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Everything that is lost or damaged, as it is now, whenever it was found and by whom. It repairs nothing and writes
    /// nothing, but that an index which breaks in it is made again. What an open has mended is not in it any more, such as a
    /// note that was written again: [`super::Opening::damage`] had that. Files of bytes are not read.
    ///
    /// **For when the news tells of a loss, and not on a timer.** It reads all of the log, and every change waits until it is
    /// done: 0.1 s with 200,000 statements of 600 bytes, 0.6 s with 1,000,000, if the system has the files in memory. Reads go
    /// on, except where they are in doubt.
    pub fn losses(&self) -> Result<Losses> {
        match self.asking(|| self.look_for_losses(true)) {
            Err(Error::IndexBroken) => self.look_for_losses(false),
            done => done,
        }
    }

    fn look_for_losses(&self, ask: bool) -> Result<Losses> {
        let w = self.no_changes();
        let (mut numbers, mut places) = (vec![], vec![]);
        let damage = w.log.look_through(Default::default(), &NoRule, &mut |commit| {
            numbers.extend(commit.entries.iter().map(|e| e.number));
            places.extend(commit.facts.iter().filter_map(|f| match f {
                Fact::Put(_, _, at) => Some((at.segment, at.offset)),
                Fact::Deleted(..) => None,
            }));
            Ok(())
        })?;
        let mut found = Losses { no_index: !ask, ..Losses::default() };
        if ask {
            let mut ids: Vec<Id> = damage.iter().filter_map(|d| d.statement).collect();
            self.ask(|index| {
                index.feed(0, &mut |held| {
                    if !held.erased && numbers.binary_search(&held.number).is_err() {
                        ids.push(held.statement);
                    }
                    Walk::On
                })?;
                index.all_facts(&mut |space, key, at| {
                    // A name has a place that says nothing any more. No disk was found on which another record lies just there.
                    if at.len == 0 || places.binary_search(&(at.segment, at.offset)).is_err() {
                        found.facts.push((space, key.to_vec()));
                    }
                    Walk::On
                })?;
                for d in &damage {
                    let (Harm::Record, Some((space, key))) = (d.kind, &d.fact) else { continue };
                    // unless it has a newer value
                    let is_it = |now: &At| Some(now.segment) == lost::segment(d) && u64::from(now.offset) == d.at;
                    if index.fact(*space, key)?.is_some_and(|now| now.len > 0 && is_it(&now)) {
                        found.facts.push((*space, key.clone()));
                    }
                }
                Ok(())
            })?;
            let mut seen = HashSet::new();
            for id in ids.into_iter().filter(|id| seen.insert(*id)) {
                // unless it was put again, or erased
                if let Some(Voice { held, text: Text::Damaged }) = self.best(During::Nothing, &id)?.flatten() {
                    found.statements.push(held);
                }
            }
        }
        found.counts = lost::counts(&*self.files)?;
        (found.statements_lost, found.facts_lost) = (found.counts.statements > 0, found.counts.facts > 0);
        found.words_missed = w.log.words_missed();
        found.damage = damage;
        Ok(found)
    }
}
