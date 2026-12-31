//! **The form in which a part of the new store gives the facts of an SQLite table** (`design/ceg-store/step4/FACTS.md`).
//!
//! A part writes one [`Table`] for each table that it owns, beside its own encoder, so that there is one encoding (`src/store/ceg/moved/`). The mover does
//! the rest: it reads the lines, puts the facts, compares both ways, and tells which lines do not read. The same line gives the same bytes at every run: no
//! clock, no chance, no map without an order.
use std::fmt;

use ceg_store::types::Space;
use chrono::{DateTime, Utc};
use rusqlite::types::{FromSql, ValueRef};
use rusqlite::Row;
use zeroize::{Zeroize as _, Zeroizing};

/// One fact, as the store's own doors would write it. A fact "without a value" has an empty one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Fact {
    pub(crate) space: Space,
    pub(crate) key: Vec<u8>,
    pub(crate) value: Vec<u8>,
}

/// One of them is this device's content master, in plain as SQLite has it. So none is left in memory.
impl Drop for Fact {
    fn drop(&mut self) {
        self.value.zeroize();
    }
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

/// The bytes that a line carries, and the hash under which the new store keeps them.
pub(crate) struct Piece {
    pub(crate) hash: [u8; 32],
    pub(crate) bytes: Vec<u8>,
}

/// What no line says by itself and the mover gives.
#[derive(Default)]
pub(crate) struct Given {
    /// This device's content master: the names of the graph and of an agent's records are made with it. `None`: there is none, or it cannot be had now.
    pub(crate) master: Option<Zeroizing<[u8; 32]>>,
}

impl Given {
    /// The master, for a table that says [`Table::needs_the_master`]: the mover has looked before it reads the first line.
    pub(crate) fn master(&self) -> Result<&[u8; 32], NotRead> {
        self.master.as_deref().ok_or(NotRead("the content master"))
    }
}

/// The bytes that a line carries, or `None` for a line without.
type PieceOf = fn(&Row<'_>) -> Result<Option<Piece>, NotRead>;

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
    pub(crate) facts: fn(&Row<'_>, &Given) -> Result<Vec<Fact>, NotRead>,
    /// The bytes that a line carries, where the table has such.
    pub(crate) piece: Option<PieceOf>,
    /// Whether [`Self::facts`] asks for [`Given::master`].
    pub(crate) needs_the_master: bool,
}

/// For a table without bytes that needs nothing: `Table { name, select, key, facts, ..PLAIN }`.
pub(crate) const PLAIN: Table = Table {
    name: "",
    select: "",
    key: &[],
    facts: |_, _| Ok(vec![]),
    piece: None,
    needs_the_master: false,
};

/// A column by its name. A `NULL` reads only as an `Option`.
pub(crate) fn column<T: FromSql>(line: &Row<'_>, name: &'static str) -> Result<T, NotRead> {
    line.get(name).map_err(|_| NotRead(name))
}

/// A time in a form that SQLite's doors write. One that does not read is an error, and never the time of the move.
pub(crate) fn instant(line: &Row<'_>, name: &'static str) -> Result<DateTime<Utc>, NotRead> {
    instant_or_none(line, name)?.ok_or(NotRead(name))
}

/// The same where a line can have none.
pub(crate) fn instant_or_none(
    line: &Row<'_>,
    name: &'static str,
) -> Result<Option<DateTime<Utc>>, NotRead> {
    let text: Option<String> = column(line, name)?;
    let read = |t: String| crate::store::sqlite::parse_sqlite_instant(&t).ok_or(NotRead(name));
    text.map(read).transpose()
}

/// An id or a hash that is kept as its 32 bytes.
pub(crate) fn id(line: &Row<'_>, name: &'static str) -> Result<[u8; 32], NotRead> {
    let bytes: Vec<u8> = column(line, name)?;
    bytes.try_into().map_err(|_| NotRead(name))
}

/// One that is kept as 64 hex digits, without capitals.
pub(crate) fn id_in_hex(line: &Row<'_>, name: &'static str) -> Result<[u8; 32], NotRead> {
    let (text, mut id): (String, _) = (column(line, name)?, [0; 32]);
    let small = !text.bytes().any(|b| b.is_ascii_uppercase());
    match hex::decode_to_slice(text, &mut id) {
        Ok(()) if small => Ok(id),
        _ => Err(NotRead(name)),
    }
}

/// A number that is never below 0.
pub(crate) fn count(line: &Row<'_>, name: &'static str) -> Result<u64, NotRead> {
    let n: i64 = column(line, name)?;
    u64::try_from(n).map_err(|_| NotRead(name))
}

/// A yes or a no, which SQLite keeps as 1 or 0. Any other number is an error.
pub(crate) fn yes_or_no(line: &Row<'_>, name: &'static str) -> Result<bool, NotRead> {
    match column::<i64>(line, name)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(NotRead(name)),
    }
}

/// A value as the new store keeps it, by serde, so that its bytes are those that the doors write: the order of the members counts.
pub(crate) fn json<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("the parts keep nothing that has no JSON")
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
        facts: |line, _| {
            let (who, nth): (Vec<u8>, i64) = (column(line, "who")?, column(line, "nth")?);
            let words: String = column(line, "words")?;
            let key = [&who[..], &nth.to_be_bytes()].concat();
            Ok(vec![
                Fact { space: 1, key: key.clone(), value: words.into_bytes() },
                Fact { space: 2, key, value: vec![] },
            ])
        },
        ..PLAIN
    };
    /// One fact for all of them. No line: no fact.
    const LAST: Table = Table {
        name: "notes",
        select: "SELECT max(at) AS at FROM notes HAVING count(*) > 0",
        key: &[],
        facts: |line, _| {
            let at: i64 = column(line, "at")?;
            Ok(vec![Fact {
                space: 1,
                key: b"last".to_vec(),
                value: at.to_be_bytes().to_vec(),
            }])
        },
        ..PLAIN
    };

    type Line = (String, Result<Vec<Fact>, NotRead>);

    fn lines(c: &Connection, table: &Table) -> Vec<Line> {
        let mut st = c.prepare(table.select).unwrap();
        let all = st.query_map([], |line| {
            Ok((table.name_of(line)?, (table.facts)(line, &Given::default())))
        });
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
