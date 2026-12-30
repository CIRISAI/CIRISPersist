//! **The form in which a part of the new store gives the facts of an SQLite table** (`design/ceg-store/step4/FACTS.md`).
//!
//! A part writes one [`Table`] for each table that it owns, beside its own encoder, so that there is one encoding. The mover does the rest: it reads the lines,
//! puts the facts, compares both ways, and tells which lines do not read. The same line gives the same bytes at every run: no clock, no chance, no map
//! without an order.
#![allow(dead_code)] // until the first part has its tables here
use std::fmt;

use ceg_store::types::Space;
use rusqlite::types::{FromSql, ValueRef};
use rusqlite::Row;

/// One fact, as the store's own doors would write it. A fact "without a value" has an empty one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Fact {
    pub(crate) space: Space,
    pub(crate) key: Vec<u8>,
    pub(crate) value: Vec<u8>,
}

/// Without what is in it, which can be somebody's text.
impl fmt::Debug for Fact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (key, value) = (hex::encode(&self.key), self.value.len());
        write!(f, "a fact in {} at {key} with {value} bytes", self.space)
    }
}

/// This column of the line does not read. It is an error and never a default, and it quotes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NotRead(pub(crate) &'static str);

/// How the lines of one table become facts.
pub(crate) struct Table {
    /// The table, as `tables.rs` names it.
    pub(crate) name: &'static str,
    /// Every line, with an order that is the same at each run. What the line does not say by itself is a column of this `SELECT`: a count of the
    /// lines before it is a `row_number()`, a look into another table an `EXISTS`. A fact for the whole table is a [`Table`] of its own with one line.
    pub(crate) select: &'static str,
    /// The columns by which a line is named to the host. None of them has a text of a person in it. Empty for a fact of the whole table.
    pub(crate) key: &'static [&'static str],
    /// The facts of a line. All of them or none: of a line that is left out nothing is written.
    pub(crate) facts: fn(&Row<'_>) -> Result<Vec<Fact>, NotRead>,
}

/// A column by its name. A `NULL` reads only as an `Option`.
pub(crate) fn column<T: FromSql>(line: &Row<'_>, name: &'static str) -> Result<T, NotRead> {
    line.get(name).map_err(|_| NotRead(name))
}

impl Table {
    /// The name of a line, in hex: its key columns, each behind its length, so that no two lines have one name.
    pub(crate) fn name_of(&self, line: &Row<'_>) -> rusqlite::Result<String> {
        let mut name = vec![];
        for column in self.key {
            let number;
            let part = match line.get_ref(*column)? {
                ValueRef::Text(b) | ValueRef::Blob(b) => b,
                ValueRef::Integer(n) => {
                    number = n.to_be_bytes();
                    &number
                }
                ValueRef::Real(n) => {
                    number = n.to_be_bytes();
                    &number
                }
                ValueRef::Null => &[],
            };
            if self.key.len() > 1 {
                name.extend((part.len() as u32).to_be_bytes());
            }
            name.extend(part);
        }
        Ok(hex::encode(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    /// Notes about somebody, each with its place among those of the same person.
    const NOTES: Table = Table {
        name: "notes",
        select: "SELECT who, words, row_number() OVER (PARTITION BY who ORDER BY rowid) - 1 AS nth FROM notes ORDER BY who, rowid",
        key: &["who", "nth"],
        facts: |line| {
            let (who, nth): (Vec<u8>, i64) = (column(line, "who")?, column(line, "nth")?);
            let words: String = column(line, "words")?;
            let key = [&who[..], &nth.to_be_bytes()].concat();
            Ok(vec![
                Fact { space: 1, key: key.clone(), value: words.into_bytes() },
                Fact { space: 2, key, value: vec![] },
            ])
        },
    };
    /// One fact for all of them. No line: no fact.
    const LAST: Table = Table {
        name: "notes",
        select: "SELECT max(at) AS at FROM notes HAVING count(*) > 0",
        key: &[],
        facts: |line| {
            let at: i64 = column(line, "at")?;
            Ok(vec![Fact {
                space: 1,
                key: b"last".to_vec(),
                value: at.to_be_bytes().to_vec(),
            }])
        },
    };

    type Line = (String, Result<Vec<Fact>, NotRead>);

    fn lines(c: &Connection, table: &Table) -> Vec<Line> {
        let mut st = c.prepare(table.select).unwrap();
        let all = st.query_map([], |line| Ok((table.name_of(line)?, (table.facts)(line))));
        all.unwrap().collect::<Result<_, _>>().unwrap()
    }

    #[test]
    fn a_line_with_its_place_a_fact_of_the_whole_table_and_a_column_that_does_not_read() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE notes (who BLOB, words, at INTEGER)")
            .unwrap();
        assert_eq!(lines(&c, &LAST), []);
        c.execute_batch(
            "INSERT INTO notes VALUES (x'aa', 'one', 5), (x'bb', 'two', 9), (x'aa', 'three', 7), (x'aa', NULL, 1)",
        )
        .unwrap();
        let all = lines(&c, &NOTES);
        assert_eq!(all, lines(&c, &NOTES), "the same at each run");
        let words: Vec<_> = all
            .iter()
            .map(|(_, f)| f.as_ref().map(|f| f[0].value.clone()))
            .collect();
        assert_eq!(
            words,
            [
                Ok(b"one".to_vec()),
                Ok(b"three".to_vec()),
                Err(&NotRead("words")),
                Ok(b"two".to_vec())
            ]
        );
        let mut names: Vec<_> = all.iter().map(|(name, _)| name.clone()).collect();
        assert_eq!(names[1], "00000001aa000000080000000000000001");
        names.dedup();
        assert_eq!(names.len(), 4);
        let last = lines(&c, &LAST);
        assert_eq!(
            (&*last[0].0, last[0].1.as_ref().unwrap()[0].value[7]),
            ("", 9)
        );
        // no text of anybody is in what a log would print
        assert!(
            !format!("{all:?}").contains("one") && !format!("{:?}", all[0].1).contains("6f6e65")
        );
    }
}
