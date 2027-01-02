//! The index: a cache of the log, behind one trait, a group of functions for each of its eight tables.
//!
//! Nothing in it is told to anybody before the log has it, and it holds nothing the log cannot make
//! again. It can be deleted at any time; a damaged index costs seconds, never data.
//!
//! The tables are those of the design (README §3.3). `covers`, `add`, `flush` and `reset` are how it
//! follows the log, not answers.
//!
//! # What both versions do alike
//!
//! - A commit is applied in this order: `entries`, `erased`, `erased_voices`, `facts`, `moved`.
//! - A row's number is the one its entry gives. Numbers rise within a commit and from one to the next, and one
//!   may be missing: the log leaves out what is damaged. An entry whose number does not rise is
//!   `Error::Invalid`, and nothing is applied.
//! - A row in `erased` that is not held changes nothing. A voice that comes after the erasure is a new one,
//!   and is not erased.
//! - A voice in `erased_voices` keeps its number and its places and is served as erased. The other voices of its
//!   row stay as they are. A number the index does not have is passed over, and erasing twice is erasing once.
//! - A statement that comes twice gets two numbers, and `statement` answers with the first. It is a voice of the
//!   same row each time, for its bytes say of which.
//! - A name, key or family given twice counts once.
//! - A row waits for every row it names that is not held yet, itself not counted, and stops waiting when
//!   that row comes. An erased row is held. `waiting` is in order of arrival.
//! - The proof of an erased voice goes with it, and it takes no new one, whether it was erased alone or with
//!   its row. A new statement's number has none.
//! - A move to the place a record has already changes nothing, and one for a number the index does not have is
//!   passed over: after damage the log tells once more where everything is.
//! - A proof for a number the index does not have is `Error::Invalid`.
//!
//! # After an error
//!
//! After any error but `Error::Invalid` an index stops: every call but `open_again` and `reset` gives `Error::Stopped`.
//! Open it again, with [`Index::open_again`] or anew: it is at the last `flush` that worked, and the log says the rest. That
//! holds on a full disk too, where a write that found no room leaves the file as sound as it was. If what was read did
//! not match its checksum, or a sync failed, for want of room too, the file is emptied and the next open begins a new one.
use crate::{
    types::{Entry, Held, Id, Key, Number, Position, Space},
    Error, Result,
};

#[cfg(feature = "redb")]
mod blocks;
#[cfg(feature = "redb")]
pub mod in_redb;
pub mod memory;

#[cfg(feature = "redb")]
pub use blocks::FORMAT;
#[cfg(feature = "redb")]
pub use in_redb::{RedbIndex, CACHE};
pub use memory::MemoryIndex;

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
    /// Single voices erased, by number, while the others of their row stay. A statement can be there twice, and
    /// only the number says which one it is.
    pub erased_voices: Vec<Number>,
    /// Changes to own facts.
    pub facts: Vec<Fact>,
    /// Records that moved when a segment was tidied: (number, new place).
    pub moved: Vec<(Number, crate::types::At)>,
    /// The log position after this commit, in the statements' log.
    pub covers: Position,
    /// The same for the log of own facts.
    pub covers_facts: Position,
}

/// The tables that [`Index::lines`] walks: all but the rows themselves, which are `feed`.
#[cfg(feature = "check")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)] // each is the `Line` of its name
pub enum Table {
    Voices,
    Statements,
    Names,
    Keys,
    ByRow,
    Rooms,
    Waiting,
    Proofs,
    Facts,
}

#[cfg(feature = "check")]
impl Table {
    /// Every one of them.
    pub const ALL: [Table; 9] = [
        Table::Voices,
        Table::Statements,
        Table::Names,
        Table::Keys,
        Table::ByRow,
        Table::Rooms,
        Table::Waiting,
        Table::Proofs,
        Table::Facts,
    ];
}

/// One entry of a table. In one table they sort as the table does.
#[cfg(feature = "check")]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Line {
    /// A row and the number of a voice.
    Voice(Id, Number),
    /// A statement and the first of its numbers.
    Statement(Id, Number),
    /// A row that is named, and who names it.
    Name(Id, Number),
    /// A key and what is under it.
    Key(Key, Number),
    /// `Reading::by_row`: a key, the first 8 bytes of the row id as a big-endian number, and the number.
    ByRow(Key, u64, Number),
    /// A room, a family and what is in it.
    Room(Key, u16, Number),
    /// A row that is missing, and who waits for it.
    Waiting(Id, Number),
    /// A number, the rules its proof was made under, and the proof.
    Proof(Number, u64, Vec<u8>),
    /// A space, a key, and where the fact is.
    Fact(Space, Vec<u8>, crate::types::At),
}

/// Do the entries' numbers rise from `last` on?
fn rising(mut last: Number, entries: &[Entry]) -> Result<()> {
    for e in entries {
        if e.number <= last {
            return Err(Error::Invalid("an entry whose number is not after the one before it"));
        }
        last = e.number;
    }
    Ok(())
}

/// So many bytes at least the file of an index of so many statements takes: for telling somebody how much room is missing where
/// one cannot be made. It is a lower bound, for statements that name nothing and are under no key. Usual ones took up to six
/// times as much, so if there was an index before, its length says more.
pub fn least_room(statements: u64) -> u64 {
    statements.saturating_mul(200).saturating_add(60_000)
}

/// What an engine has to do to be the index.
pub trait Index: Send {
    /// The log positions it covers (statements, own facts) and the rule's version it was made under.
    /// A fresh index covers `Position::default()`.
    fn covers(&self) -> (Position, Position, u64);
    /// Which log it was made from: what [`Index::tie`] was last told, 0 if nothing or after a `reset`. An index of another
    /// log says nothing about this one, not even which facts were lost, though its position may fit.
    fn tied_to(&self) -> u64;
    /// Say which log it is made from, by the salt of its checksums, before anything of that log is added. Safe after the
    /// next `flush` as `add` is, and never later than what is added after it.
    fn tie(&mut self, log: u64) -> Result<()>;
    /// Why the file that was there was not used when this index was opened, and a new one was begun. `None`: it was used,
    /// or there was none. A panic of the engine is `Error::Invalid`.
    fn thrown_away(&self) -> Option<&Error> {
        None
    }
    /// Apply one commit: seen at once by the reads below, and safe after the next `flush`.
    /// After a power cut the index is at some earlier commit, whole.
    fn add(&mut self, commit: &Commit) -> Result<()>;
    /// Make everything added so far safe. Reads go on meanwhile, also while the disk syncs, and a second
    /// flush waits for the first.
    fn flush(&self) -> Result<()>;
    /// After an error: close it, and open the same file again. Nothing is deleted, and nothing is begun anew. It also works
    /// on an index that did not stop.
    ///
    /// Ok: it answers again. It is at the last `flush` that worked or at a later commit, whole and with its proofs, and
    /// [`Index::covers`] says at which: **what the log has behind that it does not know, so nobody may ask it before it is told.**
    /// An error: it is stopped. `Error::Full`: there was no room even to open it, and the file is as it was, so try once more
    /// later. After any other the file is of no use, and `reset` begins a new one.
    ///
    /// While the disk is full it can be told only what fits in its cache and in the free places of its file. Told more, `add` is
    /// `Error::Full` and it is stopped once more. It never says of a row that it was told that it is not there.
    ///
    /// An index that has no file, or does not say how, is of no use after an error: `Error::Stopped`.
    fn open_again(&mut self) -> Result<()> {
        Err(Error::Stopped)
    }
    /// Empty it, for a new rule's version: the store then reads the log into it again.
    fn reset(&mut self, rule_version: u64) -> Result<()>;

    /// For whoever copies its file while it is changed: which places of it were written since this was last asked, each from and to, in no order. `None`:
    /// nothing was noted until now, or the index does not say, so it can be any. `go_on`: note what comes from here on.
    fn written(&self, go_on: bool) -> Option<Vec<(u64, u64)>> {
        let _ = go_on;
        None
    }

    /// Table 1, number → place in the log, row id, first held: the feed, in order of arrival.
    /// Walks numbers greater than `after`.
    fn feed(&self, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 2, row id → numbers: a row's voices, in order of arrival.
    fn voices(&self, row: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 2 again: row ids in order of hash, from `from` on, each once, for comparing sets with a peer.
    fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()>;
    /// Table 3, statement id → number: is it held already.
    fn statement(&self, statement: &Id) -> Result<Option<Held>>;
    /// Table 3 again: statement ids in order of hash, from `from` on, each once, without the erased ones.
    fn statements_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()>;
    /// The entry with the highest number, erased or not.
    fn newest(&self) -> Result<Option<Held>>;
    /// Table 4: who names this row, newest first.
    fn namers(&self, named: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 5: the rows under a key, newest first.
    fn under(&self, key: &Key, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 5 again, `Reading::by_row`: the rows under any of these keys in order of their id, those after `after`,
    /// each once, without those that have no voice under the keys that is not erased.
    fn rows_under(&self, keys: &[Key], after: Option<&Id>, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()>;
    /// Table 5 again: all rows of a room in the given families, in order of arrival, in one read.
    fn room(&self, room: &Key, families: &[u16], f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 6: who waits for a row that is not held: the rows that name it, while it is missing.
    fn waiting(&self, missing: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Table 7: a number's proof and the rules it was made under. The store keeps the bytes; a new Verify
    /// release makes each proof once more.
    fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>>;
    /// Table 7 again: keep a proof. A proof is a cache too: losing it costs time, never a verdict.
    fn set_proof(&mut self, number: Number, rules: u64, proof: &[u8]) -> Result<()> {
        self.set_proofs(&[(number, rules, proof)])
    }
    /// Table 7 again: keep several, all or none: number, rules, proof. An erased statement takes none, which is no
    /// error.
    fn set_proofs(&mut self, proofs: &[(Number, u64, &[u8])]) -> Result<()>;
    /// Table 7 again: the statements whose proof was made under these rules, in order of arrival, those with a
    /// number greater than `after`. It walks over the proofs made under other rules.
    fn proofs_under(&self, rules: u64, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()>;
    /// Every entry of a table, in its order, also those of erased statements. It reads all of the table. An index
    /// made again from the log has no `Line::ByRow` for a statement that was erased.
    #[cfg(feature = "check")]
    fn lines(&self, table: Table, f: &mut dyn FnMut(Line) -> Walk) -> Result<()>;
    /// While `leave` is true the index changes nothing in its file: not to make room in its cache, and not when it
    /// finds the file damaged. It answers as ever, and stops at the damage as ever; the file is then emptied by whoever
    /// opens it next and reads the damage. A `flush` or a `reset` meanwhile is `Error::Invalid`. Whoever sets it keeps every
    /// change out.
    ///
    /// After `leave_file(false)` the index is as if it had never been set: what could not be written meanwhile was kept in
    /// memory, and the next `flush` makes all of it safe. That is so while the index answers. After an error, or a
    /// panic of the engine, leave it set until the index is closed, for closing it writes too.
    #[cfg(feature = "check")]
    fn leave_file(&self, leave: bool) {
        let _ = leave;
    }
    /// Table 8, space, key → place in the log: this device's own facts.
    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<crate::types::At>>;
    /// Table 8 again: the keys of a space from `from` on, in order.
    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], crate::types::At) -> Walk) -> Result<()>;
    /// Table 8 again: every fact of every space, in order of space and key. It reads all of the table. It says nothing
    /// of what the log has behind [`Index::covers`], and a fact that was deleted is not in it.
    fn all_facts(&self, f: &mut dyn FnMut(Space, &[u8], crate::types::At) -> Walk) -> Result<()> {
        let mut walk = Walk::On;
        for space in 0..=Space::MAX {
            self.facts(space, &[], &mut |key, at| {
                walk = f(space, key, at);
                walk
            })?;
            if walk == Walk::Stop {
                break;
            }
        }
        Ok(())
    }
    /// How many statements it has, each copy and the erased ones among them, and how many facts, of every space.
    fn counts(&self) -> Result<(u64, u64)> {
        let (mut statements, mut facts) = (0, 0);
        self.feed(0, &mut |_| {
            statements += 1;
            Walk::On
        })?;
        self.all_facts(&mut |_, _, _| {
            facts += 1;
            Walk::On
        })?;
        Ok((statements, facts))
    }
}
