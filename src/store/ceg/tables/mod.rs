//! **Records of this device that are no statements**: an agent's tasks and thoughts, certificates, the parts of a trace that
//! its owner keeps alone. On SQLite each kind was a table.
//!
//! - A record is one fact. It has the columns that SQLite's row had, with the same values ([`Row`]). So a store that is
//!   moved over is compared value by value, and one function moves every table.
//! - A [`Table`] says where its records are, which columns say which record it is, and in which lists it stands.
//! - A list is made of facts without a value. A record's places in its lists change in the same commit as the record, so no
//!   place names a record that is not there, and no record lacks one.
//! - **A key holds hashes and numbers only** ([`super::spaces`]): it can stay in the store's files after its fact was
//!   deleted, until that segment is tidied.
//!
//! **How a service is written.** What it reads before it writes, and the write, happen under the one lock for writers:
//!
//! ```ignore
//! self.statements("update_task_status", move |s| {
//!     let (store, _alone) = (s.store, s.lock());
//!     let Some(mut row) = TASKS.get(store, &TASKS.at(&[&id]))? else { return Ok(false) };
//!     row.set("status", new_status.as_sql_str());
//!     let mut batch = Batch::default();
//!     TASKS.put(store, &mut batch, &row)?;
//!     batch.write(store)?;
//!     Ok(true)
//! })
//! ```
//!
//! A read that walks a list, or reads more than one record, is a [`super::CegBackend::listing`]: `self.listing("list_tasks", move |store| ..)`. It sees one moment. One that
//! gets a single record by its key needs no more than `self.store("get_task", move |store| ..)`.
//!
//! **Damage.** A damaged record is an error where it is asked for by its key, and in a list too, as on SQLite. It can be written anew and deleted. A list that had
//! better give the rest says so: `TASKS.serving("list_tasks").each_in(..)` passes it over, and the store counts each such answer under that name
//! ([`super::lost::Absence::left_out`]). Never where a record that is missing would let something through, and never to ask whether there is one.
//!
//! **Loss.** If facts were lost, a place can be left without its record, and a record without its place. The next open puts that right ([`put_right`]).
#![allow(dead_code)] // until every table is here
#[cfg(feature = "cirislens_correlations")]
mod correlations;
#[cfg(feature = "cirislens_deferral_reports")]
mod deferrals;
#[cfg(feature = "secrets")]
pub(super) mod secrets;
#[cfg(feature = "cirislens_tasks")]
mod tasks;
#[cfg(test)]
mod tests;
#[cfg(feature = "cirislens_thoughts")]
mod thoughts;
#[cfg(feature = "cirislens_tickets")]
mod tickets;

use std::collections::{BTreeMap, BTreeSet};

use ceg_store::types::Space;
use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

use super::blobs::facts::{decode, encode, is_there, number, under, Batch};
use super::{disk_takes_none, CegStore};

type Kept<T> = Result<T, StoreError>;

/// A value as SQLite keeps one. NULL is no cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cell {
    Int(i64),
    /// The bits of the number, for JSON has no word for some of them.
    Real(u64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Serialize for Cell {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        match self {
            Cell::Int(n) => to.serialize_i64(*n),
            Cell::Text(s) => to.serialize_str(s),
            Cell::Real(bits) => to.collect_map([("r", *bits)]),
            Cell::Bytes(b) => to.collect_map([("b", hex::encode(b))]),
        }
    }
}

impl<'de> Deserialize<'de> for Cell {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Int(i64),
            Text(String),
            Real { r: u64 },
            Bytes { b: String },
        }
        Ok(match Written::deserialize(from)? {
            Written::Int(n) => Cell::Int(n),
            Written::Text(s) => Cell::Text(s),
            Written::Real { r } => Cell::Real(r),
            Written::Bytes { b } => Cell::Bytes(hex::decode(b).map_err(serde::de::Error::custom)?),
        })
    }
}

/// What goes into a column: a value, or nothing for NULL.
pub(crate) trait IntoCell {
    fn into_cell(self) -> Option<Cell>;
}

impl IntoCell for Cell {
    fn into_cell(self) -> Option<Cell> {
        Some(self)
    }
}
impl IntoCell for &str {
    fn into_cell(self) -> Option<Cell> {
        Some(Cell::Text(self.to_owned()))
    }
}
impl IntoCell for String {
    fn into_cell(self) -> Option<Cell> {
        Some(Cell::Text(self))
    }
}
impl IntoCell for i64 {
    fn into_cell(self) -> Option<Cell> {
        Some(Cell::Int(self))
    }
}
impl IntoCell for i32 {
    fn into_cell(self) -> Option<Cell> {
        Some(Cell::Int(self.into()))
    }
}
/// As SQLite keeps a BOOLEAN.
impl IntoCell for bool {
    fn into_cell(self) -> Option<Cell> {
        Some(Cell::Int(self.into()))
    }
}
/// SQLite has no number for NaN, and keeps NULL.
impl IntoCell for f64 {
    fn into_cell(self) -> Option<Cell> {
        (!self.is_nan()).then_some(Cell::Real(self.to_bits()))
    }
}
impl IntoCell for Vec<u8> {
    fn into_cell(self) -> Option<Cell> {
        Some(Cell::Bytes(self))
    }
}
impl<T: IntoCell> IntoCell for Option<T> {
    fn into_cell(self) -> Option<Cell> {
        self.and_then(IntoCell::into_cell)
    }
}

/// A record whose columns are not what they should be. It names the column and nothing of its value.
#[derive(Debug)]
pub(crate) struct Unread(pub String);

/// A record: its columns that are not NULL.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Row(BTreeMap<String, Cell>);

impl Row {
    /// Put this into a column, or NULL.
    pub fn set(&mut self, column: &str, value: impl IntoCell) -> &mut Self {
        match value.into_cell() {
            Some(cell) => self.0.insert(column.to_owned(), cell),
            None => self.0.remove(column),
        };
        self
    }

    pub fn cell(&self, column: &str) -> Option<&Cell> {
        self.0.get(column)
    }

    /// Its columns, in the order of their names.
    pub fn cells(&self) -> impl Iterator<Item = (&str, &Cell)> {
        self.0.iter().map(|(column, cell)| (column.as_str(), cell))
    }

    fn of_kind<'a, T>(
        &'a self,
        column: &str,
        kind: &str,
        read: impl Fn(&'a Cell) -> Option<T>,
    ) -> Result<Option<T>, Unread> {
        let Some(cell) = self.cell(column) else {
            return Ok(None);
        };
        read(cell)
            .map(Some)
            .ok_or_else(|| Unread(format!("the column {column} is no {kind}")))
    }

    pub fn text_opt(&self, column: &str) -> Result<Option<&str>, Unread> {
        self.of_kind(column, "text", |c| match c {
            Cell::Text(s) => Some(s.as_str()),
            _ => None,
        })
    }

    pub fn int_opt(&self, column: &str) -> Result<Option<i64>, Unread> {
        self.of_kind(column, "whole number", |c| match c {
            Cell::Int(n) => Some(*n),
            _ => None,
        })
    }

    /// A whole number counts too, as SQLite gives one for a REAL.
    pub fn real_opt(&self, column: &str) -> Result<Option<f64>, Unread> {
        self.of_kind(column, "number", |c| match c {
            Cell::Real(bits) => Some(f64::from_bits(*bits)),
            #[allow(clippy::cast_precision_loss)]
            Cell::Int(n) => Some(*n as f64),
            _ => None,
        })
    }

    pub fn bytes_opt(&self, column: &str) -> Result<Option<&[u8]>, Unread> {
        self.of_kind(column, "bytes", |c| match c {
            Cell::Bytes(b) => Some(b.as_slice()),
            _ => None,
        })
    }

    pub fn text(&self, column: &str) -> Result<&str, Unread> {
        there(column, self.text_opt(column))
    }

    pub fn int(&self, column: &str) -> Result<i64, Unread> {
        there(column, self.int_opt(column))
    }

    pub fn real(&self, column: &str) -> Result<f64, Unread> {
        there(column, self.real_opt(column))
    }

    pub fn bytes(&self, column: &str) -> Result<&[u8], Unread> {
        there(column, self.bytes_opt(column))
    }

    pub fn flag(&self, column: &str) -> Result<bool, Unread> {
        Ok(self.int(column)? != 0)
    }

    pub fn time(&self, column: &str) -> Result<DateTime<Utc>, Unread> {
        there(column, self.time_opt(column))
    }

    pub fn time_opt(&self, column: &str) -> Result<Option<DateTime<Utc>>, Unread> {
        let Some(text) = self.text_opt(column)? else {
            return Ok(None);
        };
        let at = DateTime::parse_from_rfc3339(text);
        let at = at.map_err(|_| Unread(format!("the column {column} is no time")))?;
        Ok(Some(at.with_timezone(&Utc)))
    }

    pub fn json_opt(&self, column: &str) -> Result<Option<serde_json::Value>, Unread> {
        let Some(text) = self.text_opt(column)? else {
            return Ok(None);
        };
        let value = serde_json::from_str(text);
        value
            .map(Some)
            .map_err(|_| Unread(format!("the column {column} is no JSON")))
    }

    /// The text of a column for a key, or none. What is no text counts as its number or its bytes.
    fn for_key(&self, column: &str) -> Vec<u8> {
        match self.cell(column) {
            None => vec![],
            Some(Cell::Text(s)) => s.as_bytes().to_vec(),
            Some(Cell::Int(n)) => n.to_string().into_bytes(),
            Some(Cell::Real(bits)) => bits.to_be_bytes().to_vec(),
            Some(Cell::Bytes(b)) => b.clone(),
        }
    }
}

fn there<T>(column: &str, read: Result<Option<T>, Unread>) -> Result<T, Unread> {
    read?.ok_or_else(|| Unread(format!("the column {column} is empty")))
}

/// A hash of several texts that keeps apart where one ends and the next begins.
pub(crate) fn named(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// A time in a key, so that the later one comes later. What is no time counts as the first of all.
pub(crate) fn up(at: i64) -> [u8; 8] {
    number(at.max(0))
}

/// The same, so that the later one comes first.
pub(crate) fn down(at: i64) -> [u8; 8] {
    number(i64::MAX - at.max(0))
}

/// The microseconds of a time as SQLite's row has it.
pub(crate) fn micros(text: Option<&str>) -> i64 {
    let at = text.and_then(|t| DateTime::parse_from_rfc3339(t).ok());
    at.map_or(0, |at| at.timestamp_micros())
}

/// A time as SQLite's rows have it.
pub(crate) fn time_text(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Which record it is: a hash of its key columns, or the number where the only one is a whole number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyedBy {
    Texts(&'static [&'static str]),
    /// Given by the store, the next one each time, as SQLite's `INTEGER PRIMARY KEY`.
    Number(&'static str),
}

/// One kind of record. Each is a constant beside the service that keeps it, and stands in [`ALL`].
pub(crate) struct Table {
    /// Its name on SQLite.
    pub name: &'static str,
    /// Where the records are, and where their places in lists are.
    pub rows: Space,
    pub lists: Space,
    pub keyed_by: KeyedBy,
    /// The record's places in lists. Each begins with one byte that says which list it is, and has the record's own key put
    /// behind it, by which equal places are kept apart.
    pub places: fn(&Row) -> Vec<Vec<u8>>,
}

/// So many facts are read at once.
const PAGE: usize = 256;

impl Table {
    /// The key of the record with these texts in its key columns, in their order.
    pub fn at(&self, texts: &[&str]) -> Vec<u8> {
        debug_assert!(
            matches!(self.keyed_by, KeyedBy::Texts(columns) if columns.len() == texts.len())
        );
        let parts: Vec<&[u8]> = texts.iter().map(|t| t.as_bytes()).collect();
        named(&parts).to_vec()
    }

    /// The key of the record with this number.
    pub fn at_number(&self, n: i64) -> Vec<u8> {
        debug_assert!(matches!(self.keyed_by, KeyedBy::Number(_)));
        number(n).to_vec()
    }

    pub fn key_of(&self, row: &Row) -> Kept<Vec<u8>> {
        match self.keyed_by {
            KeyedBy::Texts(columns) => {
                let parts: Vec<Vec<u8>> = columns.iter().map(|c| row.for_key(c)).collect();
                let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
                Ok(named(&parts).to_vec())
            }
            KeyedBy::Number(column) => match row.cell(column) {
                Some(Cell::Int(n)) if *n >= 0 => Ok(number(*n).to_vec()),
                _ => Err(StoreError::Invalid("a record without its number")),
            },
        }
    }

    fn key_len(&self) -> usize {
        match self.keyed_by {
            KeyedBy::Texts(_) => 32,
            KeyedBy::Number(_) => 8,
        }
    }

    pub fn get(&self, store: &CegStore, key: &[u8]) -> Kept<Option<Row>> {
        store.fact(self.rows, key)?.map(|v| decode(&v)).transpose()
    }

    /// Is there a record with this key? A damaged one is there too.
    pub fn has(&self, store: &CegStore, key: &[u8]) -> Kept<bool> {
        is_there(store, self.rows, key)
    }

    /// The places that a record has now. Of one that cannot be read they are looked for by its key, in all lists.
    fn places_now(&self, store: &CegStore, key: &[u8]) -> Kept<Vec<Vec<u8>>> {
        match self.get(store, key) {
            Ok(None) => Ok(vec![]),
            Ok(Some(row)) => Ok(self.places_of(&row, key)),
            Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
                let mut all = under(store, self.lists, &[])?;
                all.retain(|place| place.ends_with(key));
                Ok(all)
            }
            Err(e) => Err(e),
        }
    }

    fn places_of(&self, row: &Row, key: &[u8]) -> Vec<Vec<u8>> {
        let mut places = (self.places)(row);
        places.iter_mut().for_each(|p| p.extend_from_slice(key));
        places.sort_unstable();
        places.dedup();
        places
    }

    /// The facts of a record as they stand in a store that had none, each with its space, its key and its value: what moves a store over writes these, and compares them.
    #[allow(clippy::type_complexity)]
    pub fn facts_of(&self, row: &Row) -> Kept<Vec<(Space, Vec<u8>, Vec<u8>)>> {
        let key = self.key_of(row)?;
        let places = self.places_of(row, &key).into_iter();
        let mut facts = vec![(self.rows, key, encode(row)?)];
        facts.extend(places.map(|place| (self.lists, place, vec![])));
        Ok(facts)
    }

    /// Write a record, new or in the place of the one with its key. `batch` must not have that record yet.
    pub fn put(&self, store: &CegStore, batch: &mut Batch, row: &Row) -> Kept<()> {
        let key = self.key_of(row)?;
        let (old, new) = (self.places_now(store, &key)?, self.places_of(row, &key));
        for gone in old.iter().filter(|p| !new.contains(p)) {
            batch.delete(self.lists, gone.clone());
        }
        for place in new.into_iter().filter(|p| !old.contains(p)) {
            batch.put(self.lists, place, vec![]);
        }
        batch.put(self.rows, key, encode(row)?);
        Ok(())
    }

    /// Take a record away. Whether it was there.
    pub fn delete(&self, store: &CegStore, batch: &mut Batch, key: &[u8]) -> Kept<bool> {
        if !self.has(store, key)? {
            return Ok(false);
        }
        for place in self.places_now(store, key)? {
            batch.delete(self.lists, place);
        }
        batch.delete(self.rows, key.to_vec());
        Ok(true)
    }

    /// The lists of this kind without the records that cannot be read, for the read of this name.
    pub fn serving(&'static self, read: &'static str) -> Serving {
        Serving {
            table: self,
            read,
            met: std::cell::Cell::new(0),
        }
    }

    /// The first record of a list: for what is there once at most. One that cannot be read is the error, and never "there is none".
    pub fn first_in(&self, store: &CegStore, list: &[u8]) -> Kept<Option<Row>> {
        let mut first = None;
        self.each_in(store, list, list, &mut |row| {
            first = Some(row);
            Ok(false)
        })?;
        Ok(first)
    }

    /// The records of a list, in the order of their places, from the place `from` on. `each` says whether to go on. One that cannot be read is the error.
    pub fn each_in(
        &self,
        store: &CegStore,
        list: &[u8],
        from: &[u8],
        each: &mut dyn FnMut(Row) -> Kept<bool>,
    ) -> Kept<()> {
        self.walk_in(store, list, from, &|key| self.get(store, key), each)
    }

    fn walk_in(
        &self,
        store: &CegStore,
        list: &[u8],
        from: &[u8],
        get: Get<'_>,
        each: &mut dyn FnMut(Row) -> Kept<bool>,
    ) -> Kept<()> {
        walk(store, self.lists, list, from, &mut |place| {
            let at = place.len().saturating_sub(self.key_len());
            match get(&place[at..])? {
                Some(row) => each(row),
                None => Ok(true),
            }
        })
    }

    /// The same in groups: the records whose places differ in their own keys alone, as those of one moment. SQL breaks such a
    /// tie by a text, and a hash cannot: whoever needs that order sorts the group.
    pub fn each_group_in(
        &self,
        store: &CegStore,
        list: &[u8],
        from: &[u8],
        each: &mut dyn FnMut(Vec<Row>) -> Kept<bool>,
    ) -> Kept<()> {
        self.walk_groups(store, list, from, &|key| self.get(store, key), each)
    }

    fn walk_groups(
        &self,
        store: &CegStore,
        list: &[u8],
        from: &[u8],
        get: Get<'_>,
        each: &mut dyn FnMut(Vec<Row>) -> Kept<bool>,
    ) -> Kept<()> {
        let (mut head, mut group, mut goes_on) = (vec![], vec![], true);
        walk(store, self.lists, list, from, &mut |place| {
            let at = place.len().saturating_sub(self.key_len());
            if head != place[..at] && !group.is_empty() {
                goes_on = each(std::mem::take(&mut group))?;
            }
            head = place[..at].to_vec();
            if goes_on {
                group.extend(get(&place[at..])?);
            }
            Ok(goes_on)
        })?;
        if goes_on && !group.is_empty() {
            each(group)?;
        }
        Ok(())
    }

    /// Every record, in the order of the keys: by number, or in no order that means anything.
    pub fn each(
        &self,
        store: &CegStore,
        from: &[u8],
        each: &mut dyn FnMut(Row) -> Kept<bool>,
    ) -> Kept<()> {
        walk(
            store,
            self.rows,
            &[],
            from,
            &mut |key| match self.get(store, key)? {
                Some(row) => each(row),
                None => Ok(true),
            },
        )
    }

    /// How many places a list has. No record is read.
    pub fn count_in(&self, store: &CegStore, list: &[u8]) -> Kept<u64> {
        let mut n = 0;
        walk(store, self.lists, list, list, &mut |_| {
            n += 1;
            Ok(true)
        })?;
        Ok(n)
    }

    /// How many records there are.
    pub fn count(&self, store: &CegStore) -> Kept<u64> {
        let mut n = 0;
        walk(store, self.rows, &[], &[], &mut |_| {
            n += 1;
            Ok(true)
        })?;
        Ok(n)
    }

    /// The number after the highest that is there: that of the next record. Ask it under the writers' lock.
    pub fn next_number(&self, store: &CegStore) -> Kept<i64> {
        // the keys are in order, so a few looks find the last one
        let (mut low, mut high) = (0_i64, i64::MAX);
        let is_any_from =
            |n: i64| -> Kept<bool> { Ok(!store.facts(self.rows, &number(n), 1)?.is_empty()) };
        while low < high {
            let middle = low + (high - low) / 2;
            if is_any_from(middle)? {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        // `low` is the first number from which on there is nothing
        Ok(low.max(1))
    }
}

/// How a list gets a record by its key.
type Get<'a> = &'a dyn Fn(&[u8]) -> Kept<Option<Row>>;

/// The lists of a table for a read that gives the rest where a record cannot be read ([`Table::serving`]).
pub(crate) struct Serving {
    table: &'static Table,
    read: &'static str,
    met: std::cell::Cell<u32>,
}

impl Serving {
    fn get(&self, store: &CegStore, key: &[u8]) -> Kept<Option<Row>> {
        let read = self.table.get(store, key);
        match &read {
            // bytes that are whole and say nothing: nobody has counted that yet
            Err(StoreError::Invalid(_)) => store.absence().damaged_fact(self.table.rows, key),
            Err(StoreError::Damaged { .. }) => {}
            _ => return read,
        }
        store.absence().left_out(self.read);
        self.met.set(self.met.get() + 1);
        Ok(None)
    }

    /// How many records this walk passed over, and only this one.
    pub fn passed_over(&self) -> u32 {
        self.met.get()
    }

    /// [`Table::each_in`] without what cannot be read.
    pub fn each_in(
        &self,
        store: &CegStore,
        list: &[u8],
        from: &[u8],
        each: &mut dyn FnMut(Row) -> Kept<bool>,
    ) -> Kept<()> {
        let get = |key: &[u8]| self.get(store, key);
        self.table.walk_in(store, list, from, &get, each)
    }

    /// [`Table::each_group_in`] without what cannot be read.
    pub fn each_group_in(
        &self,
        store: &CegStore,
        list: &[u8],
        from: &[u8],
        each: &mut dyn FnMut(Vec<Row>) -> Kept<bool>,
    ) -> Kept<()> {
        let get = |key: &[u8]| self.get(store, key);
        self.table.walk_groups(store, list, from, &get, each)
    }
}

/// **Put the lists of these tables right**, for a store that lost facts, before anybody else has it. A place without its record goes, or its parent could never be deleted
/// and the record written anew would stand in the list twice; a record that is missing in a list comes back into it. The places of a record that cannot be read stay,
/// also where only the disk gives an error for it, and so does a fact of the table as a whole that is kept among its lists: its key is no longer than a record's.
/// A disk that takes no write keeps no node from its start: the lists stay as they are, and the next open puts them right.
/// How many facts were written for it.
pub(super) fn put_right(store: &CegStore, tables: &[&Table]) -> Kept<usize> {
    let mut all = 0;
    for table in tables {
        let (mut wanted, mut unread) = (BTreeSet::new(), BTreeSet::new());
        walk(store, table.rows, &[], &[], &mut |key| {
            match table.get(store, key) {
                Ok(Some(row)) => wanted.extend(table.places_of(&row, key)),
                Err(StoreError::Damaged { .. } | StoreError::Invalid(_) | StoreError::Io(_)) => {
                    unread.insert(key.to_vec());
                }
                read => drop(read?),
            }
            Ok(true)
        })?;
        let mut gone = vec![];
        walk(store, table.lists, &[], &[], &mut |place| {
            // a place has the byte of its list before the record's key. What is shorter is a fact of the table as a whole
            let Some(at) = place
                .len()
                .checked_sub(table.key_len())
                .filter(|at| *at > 0)
            else {
                return Ok(true);
            };
            if !wanted.remove(place) && !unread.contains(&place[at..]) {
                gone.push(place.to_vec());
            }
            Ok(true)
        })?;
        let changes = wanted.len() + gone.len();
        let mut batch = Batch::default();
        gone.into_iter()
            .for_each(|place| batch.delete(table.lists, place));
        wanted
            .into_iter()
            .for_each(|place| batch.put(table.lists, place, vec![]));
        match batch.write(store) {
            Err(e) if disk_takes_none(&e) => {
                tracing::warn!(
                    table = table.name,
                    error = %e,
                    "ceg: the disk takes no write, so lists of this device's own records wait for the next start to be put right"
                );
                break;
            }
            done => drop(done?),
        }
        all += changes;
    }
    Ok(all)
}

/// What a test does once in the middle of a walk: in this store, by its address, and behind the first page of keys of this space, before one of
/// its records is read.
#[cfg(test)]
type Meanwhile = (usize, Space, Box<dyn FnOnce(&CegStore) + Send>);
#[cfg(test)]
static MEANWHILE: std::sync::Mutex<Vec<Meanwhile>> = std::sync::Mutex::new(vec![]);

#[cfg(test)]
fn in_between(store: &CegStore, space: Space) {
    let at = std::ptr::from_ref(store) as usize;
    let mut all = MEANWHILE.lock().unwrap();
    let found = all.iter().position(|(s, of, _)| (*s, *of) == (at, space));
    let does = found.map(|n| all.remove(n).2);
    drop(all);
    if let Some(does) = does {
        does(store);
    }
}

/// The keys of a space that begin with `prefix`, in order, from `from` on. `each` says whether to go on.
fn walk(
    store: &CegStore,
    space: Space,
    prefix: &[u8],
    from: &[u8],
    each: &mut dyn FnMut(&[u8]) -> Kept<bool>,
) -> Kept<()> {
    let mut from = from.max(prefix).to_vec();
    loop {
        let page = store.facts(space, &from, PAGE)?;
        let more = page.len() == PAGE;
        #[cfg(test)]
        in_between(store, space);
        for key in &page {
            if !key.starts_with(prefix) || !each(key)? {
                return Ok(());
            }
        }
        match page.into_iter().last() {
            Some(last) if more => {
                // the next key that is possible
                from = last;
                from.push(0);
            }
            _ => return Ok(()),
        }
    }
}

/// Every table. What moves a store over goes through it, and a table that is not here is not moved.
pub(crate) const ALL: &[&Table] = &[
    #[cfg(feature = "cirislens_tasks")]
    &tasks::TASKS,
    #[cfg(feature = "cirislens_thoughts")]
    &thoughts::THOUGHTS,
    #[cfg(feature = "cirislens_tickets")]
    &tickets::TICKETS,
    #[cfg(feature = "secrets")]
    &secrets::SECRETS,
    #[cfg(feature = "secrets")]
    &secrets::LOOKS,
    #[cfg(feature = "secrets")]
    &secrets::KEYS,
    #[cfg(feature = "secrets")]
    &secrets::FILTER,
];
