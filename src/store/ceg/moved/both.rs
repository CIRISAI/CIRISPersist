//! **Tests only: what the tests of every part of the move use.** SQLite's own doors write a store, its lines are made into facts, and the facts go into a new
//! store. Then a test asks both.
//!
//! Two tests are the same for every table, so they are here and a part only calls them: [`columns_without_a_fact`] and [`takes_a_default_for`].
use std::collections::{BTreeMap, BTreeSet};

use ceg_store::log::Change;
use ceg_store::types::Space;
use rusqlite::types::Value;
use rusqlite::Connection;

use super::super::{spaces, CegBackend, Failed};
use crate::federation::BlobStorage as _;
use crate::store::moving::facts::{Fact, Given, NotRead, Table};
use crate::store::sqlite::SqliteBackend;
use crate::store::Backend as _;

/// An SQLite store in memory, with all its tables.
pub(super) async fn an_old_store() -> SqliteBackend {
    let old = SqliteBackend::open_in_memory().await.expect("sqlite");
    old.run_migrations().await.expect("migrations");
    crate::store::moving::facts::give_functions(&old.conn_handle().lock()).expect("functions");
    old
}

/// **The lines of all parts in one store**, for the test of the whole move (`crate::store::moving`).
pub(crate) async fn everything(old: &SqliteBackend) {
    super::blobs::tests::fill(old).await;
    super::keys::tests::fill(old).await;
    super::erase::tests::fill(old).await;
    super::agent::tests::fill(old).await;
    super::rows::tests::fill(old);
    #[cfg(all(
        feature = "cirislens_wa_cert",
        feature = "cirislens_service_token_revocation"
    ))]
    super::sign_in::tests::fill(old).await;
    // the key pair of the blobs' part opens under no master. SQLite's own door makes one that does
    assert_eq!(
        set(old, "DELETE FROM federation_content_kem_identity", &[]),
        1
    );
    old.load_or_init_content_kem_identity()
        .await
        .expect("a key pair");
    // one of the agent's part is a hard case that was given to others, which no door makes. The look would stop at it
    let own = "UPDATE federation_attestations SET tier = 'local', promoted_at = NULL WHERE tier <> 'local'";
    assert_eq!(set(old, own, &[]), 1);
}

/// A line by its name, with its facts.
pub(super) type Line = (String, Result<Vec<Fact>, NotRead>);

/// Every line of this table.
pub(super) fn lines_of(conn: &Connection, table: &Table, given: &Given) -> Vec<Line> {
    let mut statement = conn.prepare(table.select).expect(table.name);
    let lines = statement.query_map([], |line| {
        Ok((table.name_of(line)?, (table.facts)(line, given)))
    });
    lines
        .expect(table.name)
        .collect::<Result<_, _>>()
        .expect(table.name)
}

/// The facts of these tables by space and key. Two lines that write one key have to write the same: which of them came last would decide otherwise.
pub(super) fn facts_of(
    old: &SqliteBackend,
    tables: &[Table],
    given: &Given,
) -> BTreeMap<(Space, Vec<u8>), Vec<u8>> {
    let (conn, mut all) = (old.conn_handle(), BTreeMap::new());
    let conn = conn.lock();
    for table in tables {
        for (name, facts) in lines_of(&conn, table, given) {
            for f in facts.unwrap_or_else(|e| panic!("{} {name}: {e:?}", table.name)) {
                let before = all.insert((f.space, f.key.clone()), f.value.clone());
                let same = before.is_none_or(|b| b == f.value);
                assert!(same, "{} {name} writes {f:?} another way", table.name);
            }
        }
    }
    all
}

/// The bytes that these tables carry, by their hash.
pub(super) fn pieces_of(old: &SqliteBackend, tables: &[Table]) -> BTreeMap<[u8; 32], Vec<u8>> {
    let (conn, mut all) = (old.conn_handle(), BTreeMap::new());
    let conn = conn.lock();
    for (table, piece) in tables.iter().filter_map(|t| Some((t, t.piece?))) {
        let mut statement = conn.prepare(table.select).expect(table.name);
        let mut lines = statement.query([]).expect(table.name);
        while let Some(line) = lines.next().expect(table.name) {
            if let Some(piece) = piece(line).expect(table.name) {
                all.insert(piece.hash, piece.bytes);
            }
        }
    }
    all
}

/// **These tables of `old` in a new store**, bytes first, as the mover puts them.
pub(super) async fn moved(old: &SqliteBackend, tables: &[Table], given: &Given) -> CegBackend {
    let new = CegBackend::open_in_memory().await.expect("ceg");
    put_into(&new, old, tables, given).await;
    new
}

/// The same into a store that is there: one that a test has put the statements into.
pub(super) async fn put_into(
    new: &CegBackend,
    old: &SqliteBackend,
    tables: &[Table],
    given: &Given,
) {
    let (pieces, facts) = (pieces_of(old, tables), facts_of(old, tables, given));
    let put = new.store("moved", move |store| {
        for (hash, bytes) in &pieces {
            store.put_piece(hash, bytes.len() as u64, &mut &bytes[..])?;
        }
        let changes: Vec<Change> = facts
            .iter()
            .map(|((space, key), value)| Change {
                space: *space,
                key,
                value: Some(value),
            })
            .collect();
        Ok::<_, Failed<crate::store::Error>>(store.change(&changes)?)
    });
    put.await.expect("they are put");
}

/// Every fact of these spaces in this store: to compare what was moved with what the new store's own doors write.
pub(super) async fn kept(
    store: &CegBackend,
    of: &'static [Space],
) -> BTreeMap<(Space, Vec<u8>), Vec<u8>> {
    let kept = store.store("kept", move |store| {
        let mut all = BTreeMap::new();
        for space in of {
            for key in store.facts(*space, &[], usize::MAX)? {
                let value = store.fact(*space, &key)?.unwrap_or_default();
                all.insert((*space, key), value);
            }
        }
        Ok::<_, Failed<crate::store::Error>>(all)
    });
    kept.await.expect("they are read")
}

/// Which spaces two stores differ in, and by which keys: for a message that a person can read.
pub(super) fn differ(
    a: &BTreeMap<(Space, Vec<u8>), Vec<u8>>,
    b: &BTreeMap<(Space, Vec<u8>), Vec<u8>>,
) -> Vec<String> {
    let keys: BTreeSet<_> = a.keys().chain(b.keys()).collect();
    let mut out = vec![];
    for key in keys.into_iter().filter(|k| a.get(*k) != b.get(*k)) {
        let show = |v: Option<&Vec<u8>>| {
            v.map_or("nothing".into(), |v| {
                String::from_utf8_lossy(v).into_owned()
            })
        };
        let (space, name) = (spaces::name_of(key.0), hex::encode(&key.1));
        out.push(format!(
            "{space} {name}: {} / {}",
            show(a.get(key)),
            show(b.get(key))
        ));
    }
    out
}

/// A column of a table, and whether a line can have none there.
struct Column {
    name: String,
    of_type: String,
}

fn columns(conn: &Connection, table: &str) -> Vec<Column> {
    let mut statement = conn
        .prepare("SELECT name, type FROM pragma_table_xinfo(?1) WHERE hidden = 0")
        .expect("columns");
    let all = statement.query_map([table], |c| {
        Ok(Column {
            name: c.get(0)?,
            of_type: c.get::<_, String>(1)?.to_ascii_uppercase(),
        })
    });
    let all: Vec<_> = all
        .expect(table)
        .collect::<Result<_, _>>()
        .expect("columns");
    assert!(!all.is_empty(), "there is no table {table}");
    all
}

/// All that the tables of this name say of the store as it is now, bytes too. An error is an answer like any other.
fn said(conn: &Connection, table: &str, tables: &[Table], given: &Given) -> Vec<String> {
    let mut all = vec![];
    for t in tables.iter().filter(|t| t.name == table) {
        for (_, facts) in lines_of(conn, t, given) {
            all.push(facts.map_or_else(
                |e| format!("{e:?}"),
                |facts| {
                    let one = |f: &Fact| {
                        format!(
                            "{} {} {}",
                            f.space,
                            hex::encode(&f.key),
                            hex::encode(&f.value)
                        )
                    };
                    facts.iter().map(one).collect::<Vec<_>>().join(", ")
                },
            ));
        }
        let Some(piece) = t.piece else { continue };
        let mut statement = conn.prepare(t.select).expect(table);
        let mut lines = statement.query([]).expect(table);
        while let Some(line) = lines.next().expect(table) {
            let said = piece(line).map(|p| p.map(|p| (p.hash, p.bytes)));
            all.push(format!("{said:?}"));
        }
    }
    all
}

/// Every line of `table`, with this column changed in all of them, and then as it was.
fn with_changed<T>(
    conn: &Connection,
    table: &str,
    column: &str,
    to: &str,
    then: impl FnOnce(&Connection) -> T,
) -> Option<T> {
    conn.execute_batch(
        "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF; SAVEPOINT one",
    )
    .expect("a savepoint");
    let done = conn.execute(&format!("UPDATE \"{table}\" SET \"{column}\" = {to}"), []);
    let out = done.is_ok().then(|| then(conn));
    conn.execute_batch("ROLLBACK TO one; RELEASE one; PRAGMA ignore_check_constraints = OFF")
        .expect("as it was");
    out
}

/// **The columns of `table` that no fact has.** Each column is changed alone, in every line that there is, and what the tables say has to change; an error counts as
/// a change. The part's list `LEFT_OUT` has to have these and no others, so a column that a later migration brings turns this red.
///
/// The lines have to have every column set somewhere: what is `NULL` in every line gets a value here, and what has one gets another.
pub(super) fn columns_without_a_fact(
    old: &SqliteBackend,
    table: &str,
    tables: &[Table],
    given: &Given,
) -> BTreeSet<String> {
    let conn = old.conn_handle();
    let conn = conn.lock();
    let before = said(&conn, table, tables, given);
    assert!(!before.is_empty(), "no line in {table}");
    let mut without = BTreeSet::new();
    for column in columns(&conn, table) {
        let name = &column.name;
        // another value of the same kind, whatever it was
        let to = format!(
            "CASE typeof(\"{name}\") WHEN 'integer' THEN \"{name}\" + 1 WHEN 'real' THEN \"{name}\" + 1.5 \
             WHEN 'blob' THEN \"{name}\" || x'01' WHEN 'text' THEN \"{name}\" || 'x' ELSE {} END",
            match &column.of_type {
                t if t.contains("INT") => "7",
                t if t.contains("BLOB") => "x'07'",
                t if t.contains("REAL") => "7.5",
                _ => "'x'",
            }
        );
        // A change that SQLite refuses even so says nothing. Where it is a key that two lines would share, one line is enough; where other columns are made from it as
        // from JSON, it gets another JSON
        let one = format!(
            "CASE WHEN rowid = (SELECT max(rowid) FROM \"{table}\") THEN {to} ELSE \"{name}\" END"
        );
        let after = [&to, &one, &"'{}'".to_owned()].into_iter().find_map(|to| {
            with_changed(&conn, table, name, to, |conn| {
                said(conn, table, tables, given)
            })
        });
        let after = after.unwrap_or_else(|| panic!("{table}.{name} cannot be changed"));
        if after == before {
            without.insert(name.clone());
        }
    }
    without
}

/// **The columns of `table` for which a default is taken where the value does not read.** Each column gets a value of another kind in every line. A column that
/// counts has to give an error then; one of [`columns_without_a_fact`] is not asked. This has to be empty.
pub(super) fn takes_a_default_for(
    old: &SqliteBackend,
    table: &str,
    tables: &[Table],
    given: &Given,
) -> BTreeSet<String> {
    let without = columns_without_a_fact(old, table, tables, given);
    let conn = old.conn_handle();
    let conn = conn.lock();
    let mut defaults = BTreeSet::new();
    for column in columns(&conn, table) {
        if without.contains(&column.name) {
            continue;
        }
        // something that no such column holds: no text, no whole number, no bytes. A text that has a form (a time, JSON, hex, one word of several) is
        // for the part to try
        let others: &[&str] = match &column.of_type {
            t if t.contains("INT") => &["x'ff00'", "-7.25"],
            t if t.contains("BLOB") => &["-7.25"],
            _ => &["x'ff00'"],
        };
        for to in others {
            let reads = with_changed(&conn, table, &column.name, to, |conn| {
                let of = tables.iter().filter(|t| t.name == table);
                let mut lines = of.flat_map(|t| {
                    let of_bytes = t.piece.map(|piece| {
                        let mut statement = conn.prepare(t.select).expect(table);
                        let mut lines = statement.query([]).expect(table);
                        let mut fails = false;
                        while let Some(line) = lines.next().expect(table) {
                            fails |= piece(line).is_err();
                        }
                        !fails
                    });
                    let facts = lines_of(conn, t, given);
                    let fails = facts.iter().any(|(_, f)| f.is_err());
                    // a table can be read by several: it is enough that one of them does not read it
                    [Some(!fails), of_bytes].into_iter().flatten()
                });
                lines.all(|reads| reads)
            });
            // SQLite refuses it itself: then no such line can be
            if reads == Some(true) {
                defaults.insert(column.name.clone());
            }
        }
    }
    defaults
}

/// A value of SQLite, for a test that sets one column by hand.
pub(super) fn set(old: &SqliteBackend, sql: &str, values: &[Value]) -> usize {
    let conn = old.conn_handle();
    let conn = conn.lock();
    conn.execute(sql, rusqlite::params_from_iter(values))
        .expect(sql)
}
