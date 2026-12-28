//! The index in ordinary maps: the model the other is compared with, and what tests of the other parts use.
//! It is written to be plainly right, not to be fast.
use super::{rising, Commit, Fact, Index, Walk};
use crate::{
    types::{At, Entry, Held, Id, Key, Number, Position, Space},
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Bound,
};

type Numbers = BTreeSet<Number>;

/// Every table in memory. `flush` does nothing: it is empty again when it is dropped.
#[derive(Clone, Debug, Default)]
pub struct MemoryIndex {
    covers: Position,
    covers_facts: Position,
    rule_version: u64,
    rows: BTreeMap<Number, Held>,
    voices: BTreeMap<Id, Numbers>,
    statements: HashMap<Id, Number>,
    named: HashMap<Id, Numbers>,
    keys: HashMap<Key, Numbers>,
    rooms: HashMap<(Key, u16), Numbers>,
    waiting: HashMap<Id, Numbers>,
    proofs: HashMap<Number, (u64, Vec<u8>)>,
    facts: BTreeMap<(Space, Vec<u8>), At>,
}

impl MemoryIndex {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    fn walk<'a>(&self, numbers: impl Iterator<Item = &'a Number>, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        for held in numbers.filter_map(|n| self.rows.get(n)) {
            if f(*held) == Walk::Stop {
                break;
            }
        }
        Ok(())
    }
}

impl Index for MemoryIndex {
    fn covers(&self) -> (Position, Position, u64) {
        (self.covers, self.covers_facts, self.rule_version)
    }

    fn add(&mut self, commit: &Commit) -> Result<()> {
        let last = self.rows.last_key_value().map_or(0, |(n, _)| *n);
        rising(last, &commit.entries)?;
        for e in &commit.entries {
            let Entry { number, statement, row, first_held, at, .. } = *e;
            self.rows.insert(number, Held { number, statement, row, first_held, at, erased: false });
            self.voices.entry(e.row).or_default().insert(number);
            self.waiting.remove(&e.row);
            self.statements.entry(e.statement).or_insert(number);
            for name in &e.reading.names {
                self.named.entry(*name).or_default().insert(number);
                if !self.voices.contains_key(name) {
                    self.waiting.entry(*name).or_default().insert(number);
                }
            }
            for key in &e.reading.keys {
                self.keys.entry(*key).or_default().insert(number);
            }
            if let Some(room) = e.reading.room {
                self.rooms.entry(room).or_default().insert(number);
            }
        }
        let of_rows = commit.erased.iter().filter_map(|row| self.voices.get(row)).flatten();
        for n in of_rows.chain(&commit.erased_voices) {
            self.rows.entry(*n).and_modify(|held| held.erased = true);
            self.proofs.remove(n);
        }
        for fact in &commit.facts {
            match fact {
                Fact::Put(space, key, at) => _ = self.facts.insert((*space, key.clone()), *at),
                Fact::Deleted(space, key) => _ = self.facts.remove(&(*space, key.clone())),
            }
        }
        for (n, at) in &commit.moved {
            self.rows.entry(*n).and_modify(|held| held.at = *at);
        }
        (self.covers, self.covers_facts) = (commit.covers, commit.covers_facts);
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }

    fn reset(&mut self, rule_version: u64) -> Result<()> {
        *self = Self { rule_version, ..Self::default() };
        Ok(())
    }

    fn feed(&self, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        for (_, held) in self.rows.range((Bound::Excluded(after), Bound::Unbounded)) {
            if f(*held) == Walk::Stop {
                break;
            }
        }
        Ok(())
    }

    fn voices(&self, row: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(self.voices.get(row).into_iter().flatten(), f)
    }

    fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        for (row, _) in self.voices.range(*from..) {
            if f(row) == Walk::Stop {
                break;
            }
        }
        Ok(())
    }

    fn statement(&self, statement: &Id) -> Result<Option<Held>> {
        Ok(self.statements.get(statement).and_then(|n| self.rows.get(n)).copied())
    }

    fn namers(&self, named: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(self.named.get(named).into_iter().flat_map(|n| n.iter().rev()), f)
    }

    fn under(&self, key: &Key, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(self.keys.get(key).into_iter().flat_map(|n| n.iter().rev()), f)
    }

    fn room(&self, room: &Key, families: &[u16], f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        let all: Numbers = families.iter().filter_map(|x| self.rooms.get(&(*room, *x))).flatten().copied().collect();
        self.walk(all.iter(), f)
    }

    fn waiting(&self, missing: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(self.waiting.get(missing).into_iter().flatten(), f)
    }

    fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>> {
        Ok(self.proofs.get(&number).cloned())
    }

    fn set_proof(&mut self, number: Number, rules: u64, proof: &[u8]) -> Result<()> {
        match self.rows.get(&number) {
            None => Err(Error::Invalid("a proof for a number the index does not have")),
            Some(held) if held.erased => Ok(()),
            Some(_) => {
                self.proofs.insert(number, (rules, proof.to_vec()));
                Ok(())
            }
        }
    }

    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        Ok(self.facts.get(&(space, key.to_vec())).copied())
    }

    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], At) -> Walk) -> Result<()> {
        for ((s, key), at) in self.facts.range((space, from.to_vec())..) {
            if *s != space || f(key, *at) == Walk::Stop {
                break;
            }
        }
        Ok(())
    }
}
