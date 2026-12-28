//! The index: a cache of the log, behind one trait, a group of functions for each of its eight tables.
//!
//! Nothing in it is told to anybody before the log has it, and it holds nothing the log cannot make
//! again. It can be deleted at any time; a damaged index costs seconds, never data.
//!
//! The tables are those of the design (README §3.3). `covers`, `add`, `flush` and `reset` are how it
//! follows the log, not answers.
use crate::{
    types::{Entry, Held, Id, Key, Number, Position, Space},
    Result,
};

/// What walking a list should do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walk {
    /// Go on.
    On,
    /// Enough.
    Stop,
}

/// A change to this device's own facts, in the order of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    /// A fact was put: where its record is.
    Put(Space, Vec<u8>, crate::types::At),
    /// A fact was deleted.
    Deleted(Space, Vec<u8>),
}

/// One whole commit of the log, as the index is told of it. All of it is applied or none.
#[derive(Clone, Debug, Default)]
pub struct Commit {
    /// New statements, in order of arrival.
    pub entries: Vec<Entry>,
    /// Rows erased: they keep their number and their place in every list, and are served as erased.
    pub erased: Vec<Id>,
    /// Changes to own facts.
    pub facts: Vec<Fact>,
    /// Records that moved when a segment was tidied: (number, new place).
    pub moved: Vec<(Number, crate::types::At)>,
    /// The log position after this commit, in the statements' log.
    pub covers: Position,
    /// The same for the log of own facts.
    pub covers_facts: Position,
}

/// What an engine has to do to be the index.
pub trait Index: Send {
    /// The log positions it covers (statements, own facts) and the rule's version it was made under.
    /// A fresh index covers `Position::default()`.
    fn covers(&self) -> (Position, Position, u64);
    /// Apply one commit: seen at once by the reads below, and safe after the next `flush`.
    /// After a power cut the index is at some earlier commit, whole.
    fn add(&mut self, commit: &Commit) -> Result<()>;
    /// Make everything added so far safe.
    fn flush(&mut self) -> Result<()>;
    /// Empty it, for a new rule's version: the store then reads the log into it again.
    fn reset(&mut self, rule_version: u64) -> Result<()>;

    /// Table 1, number → place in the log, row id, first held: the feed, in order of arrival.
    /// Walks numbers greater than `after`.
    fn feed(&self, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 2, row id → numbers: a row's voices, in order of arrival.
    fn voices(&self, row: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 2 again: row ids in order of hash, from `from` on, each once, for comparing sets with a peer.
    fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()>;
    /// Table 3, statement id → number: is it held already.
    fn statement(&self, statement: &Id) -> Result<Option<Held>>;
    /// Table 4: who names this row, newest first.
    fn namers(&self, named: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 5: the rows under a key, newest first.
    fn under(&self, key: &Key, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 5 again: all rows of a room in the given families, in order of arrival, in one read.
    fn room(&self, room: &Key, families: &[u16], f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 6: who waits for a row that is not held: the rows that name it, while it is missing.
    fn waiting(&self, missing: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 7: a number's proof and the rules it was made under. The store keeps the bytes; a new Verify
    /// release makes each proof once more.
    fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>>;
    /// Table 7 again: keep a proof. A proof is a cache too: losing it costs time, never a verdict.
    fn set_proof(&mut self, number: Number, rules: u64, proof: &[u8]) -> Result<()>;
    /// Table 8, space, key → place in the log: this device's own facts.
    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<crate::types::At>>;
    /// Table 8 again: the keys of a space from `from` on, in order.
    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], crate::types::At) -> Walk) -> Result<()>;
}
