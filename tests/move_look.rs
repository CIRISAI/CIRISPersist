//! The look before a move (CIRISPersist#1389, step 4): what it counts, what it names, and that it writes nothing.
#![cfg(all(feature = "ceg", feature = "host"))]

use ciris_persist::store::moving::look::{look, Error, Left, Look, Stop, Uses, MARK};
use ciris_persist::store::moving::tables::{Class, Group, Holds, ReadBy, FROM, TABLES};
use ciris_persist::store::{sqlite::SqliteBackend, Backend};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A word that is put into every text of every row.
const WORD: &str = "SOMEBODYS-WORDS";

async fn new_store(home: &Path) -> PathBuf {
    let path = home.join("a %3f #1.db");
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    b.run_migrations().await.expect("migrate");
    path
}

/// A connection for which nothing is checked, so that a row can be put into any table.
fn loose(path: &Path) -> Connection {
    let c = Connection::open(path).expect("open");
    c.execute_batch(
        "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; PRAGMA wal_autocheckpoint = 0;",
    )
    .expect("pragmas");
    let triggers: Vec<String> = names(&c, "trigger");
    for t in triggers {
        c.execute_batch(&format!("DROP TRIGGER {t}")).expect("drop");
    }
    c
}

fn names(c: &Connection, kind: &str) -> Vec<String> {
    let mut st = c
        .prepare("SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%'")
        .expect("prepare");
    let all = st.query_map([kind], |r| r.get(0)).expect("query");
    all.collect::<Result<_, _>>().expect("names")
}

/// Put `rows` rows into a table, with the word in each text.
fn fill(c: &Connection, table: &str, rows: usize) {
    let mut st = c
        .prepare(&format!("PRAGMA table_xinfo({table})"))
        .expect("prepare");
    let columns: Vec<(String, String, i64)> = st
        .query_map([], |r| Ok((r.get(1)?, r.get(2)?, r.get(6)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("columns");
    let own: Vec<_> = columns.iter().filter(|c| c.2 == 0).collect();
    let list: Vec<_> = own.iter().map(|c| format!("\"{}\"", c.0)).collect();
    for n in 0..rows {
        let values: Vec<String> = own
            .iter()
            .map(|(name, kind, _)| match (&name[..], &kind[..]) {
                ("edition", _) => "2".into(),
                ("epoch", _) if table == "federation_community_dek_epoch" => "0".into(),
                ("signed_envelope", _) if table == "transport_destinations" => "NULL".into(),
                ("tier", _) if table == "federation_attestations" => "'local'".into(),
                ("attestation_envelope", _) => {
                    format!("'{{\"dimension\":\"hard_case:{WORD}{n}\"}}'")
                }
                // an index reads some of them as JSON
                (_, "TEXT") => format!("'\"{WORD}{n}\"'"),
                (_, "BLOB") => format!("CAST('{WORD}{n}' AS BLOB)"),
                _ => format!("{}", 1000 + n),
            })
            .collect();
        c.execute_batch(&format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            list.join(","),
            values.join(",")
        ))
        .unwrap_or_else(|e| panic!("{table}: {e}"));
    }
}

fn count(l: &Look, table: &str) -> u64 {
    l.tables.iter().find(|t| t.0 == table).expect("listed").2
}

/// The stops that are not about room, which hangs on the machine.
fn stops(l: &Look) -> Vec<Stop> {
    let room = |s: &&Stop| !matches!(s, Stop::NoRoom | Stop::RoomUnknown);
    l.stops.iter().filter(room).cloned().collect()
}

type Seen = BTreeMap<String, (u64, std::time::SystemTime, Vec<u8>)>;

fn files(home: &Path) -> Seen {
    std::fs::read_dir(home)
        .expect("list")
        .map(|e| {
            let e = e.expect("entry");
            let m = e.metadata().expect("metadata");
            let bytes = std::fs::read(e.path()).expect("read");
            let name = e.file_name().to_string_lossy().into_owned();
            (
                name,
                (
                    m.len(),
                    m.modified().expect("time"),
                    Sha256::digest(bytes).to_vec(),
                ),
            )
        })
        .collect()
}

#[tokio::test]
async fn the_list_has_every_table_of_the_migrations_once() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    let made: BTreeSet<String> = names(&Connection::open(&path).expect("open"), "table")
        .into_iter()
        .filter(|t| t != "refinery_schema_history")
        .collect();
    let listed: BTreeSet<String> = TABLES.iter().map(|t| t.0.to_owned()).collect();
    assert_eq!(listed.len(), TABLES.len(), "a table is there twice");
    assert_eq!(listed, made);
    let l = look(&path, &Uses::default()).expect("look");
    assert_eq!(l.version, FROM);
    assert_eq!(stops(&l), [], "a new store has nothing in the way");
    assert!(l.missing.is_empty());
}

#[tokio::test]
async fn a_closed_store_is_not_touched() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    // whatever the backend left, a last close by one connection cleans up
    Connection::open(&path)
        .and_then(|c| c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)"))
        .expect("checkpoint");
    let before = files(home.path());
    look(&path, &Uses::default()).expect("look");
    assert_eq!(files(home.path()), before);
}

/// Rows that are in the write-ahead file only, of a node that runs and of one that was killed.
#[tokio::test]
async fn what_is_in_the_write_ahead_file_is_counted_and_nothing_is_written() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    let serving = loose(&path);
    fill(&serving, "ceg_statements", 3);
    let wal = |p: &Path| {
        std::fs::metadata(format!("{}-wal", p.display()))
            .expect("wal")
            .len()
    };
    assert!(wal(&path) > 0);

    let killed = tempfile::tempdir().expect("tempdir");
    for name in files(home.path()).keys().filter(|n| !n.ends_with("-shm")) {
        std::fs::copy(home.path().join(name), killed.path().join(name)).expect("copy");
    }
    for home in [home.path(), killed.path()] {
        let path = home.join(path.file_name().expect("name"));
        let data = |mut f: Seen| {
            f.retain(|name, _| !name.ends_with("-shm"));
            f
        };
        let before = data(files(home));
        let l = look(&path, &Uses::default()).expect("look");
        assert_eq!(count(&l, "ceg_statements"), 3);
        assert_eq!(data(files(home)), before);
    }
    // and the node goes on
    fill_more(&serving);
    let l = look(&path, &Uses::default()).expect("look");
    assert_eq!(count(&l, "ceg_statements"), 2);
    let done: (i64, i64, i64) = serving
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .expect("checkpoint");
    assert_eq!(done.0, 0, "no reader is left behind that keeps the file");
}

fn fill_more(c: &Connection) {
    c.execute(
        "DELETE FROM ceg_statements WHERE kid IN (SELECT kid FROM ceg_statements LIMIT 1)",
        [],
    )
    .expect("delete");
}

/// A row in each table, one table at a time: it is counted there and nowhere else, and it stops what it has to stop.
#[tokio::test]
async fn a_row_in_any_table_is_told_and_its_words_are_not() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    let c = loose(&path);
    for (table, class) in TABLES {
        let before = look(&path, &Uses::default()).expect("look");
        fill(&c, table, if table == "ceg_generation" { 0 } else { 2 });
        let l = look(&path, &Uses::default()).expect("look");
        for ((name, _, a), (_, _, b)) in before.tables.iter().zip(&l.tables) {
            let more = if *name == table && table != "ceg_generation" {
                2
            } else {
                0
            };
            assert_eq!(b - a, more, "{name}, after rows in {table}");
        }
        let expected = match class {
            // the parts of the graph are only in a build with it
            Class::Facts
                if table.starts_with("cirisgraph_") && cfg!(not(feature = "cirisgraph")) =>
            {
                vec![Stop::NotBuilt(table, 2)]
            }
            Class::Host(group) => vec![Stop::NotSaid(group, 2)],
            // each is made from a row of another table, and there is none
            _ if table == "hard_case_events" => vec![Stop::NotPlaced(
                table,
                "an event without the row that it is made from",
                2,
            )],
            Class::Earlier {
                read_by: ReadBy::Door | ReadBy::Public,
                ..
            } => vec![Stop::StillRead(table, 2)],
            Class::Earlier {
                text: Holds::Statement | Holds::Words,
                ..
            } => vec![Stop::EarlierNotSaid(2)],
            _ => vec![],
        };
        assert_eq!(stops(&l), expected, "{table}");
        assert!(!l.to_string().contains(WORD), "{table}: {l}");
        assert!(!format!("{l:?}").contains(WORD), "{table}");
        if !matches!(table, "ceg_generation" | "trace_events_factor_rollup_meta") {
            assert!(l.to_string().contains(table), "{table} is not named");
            c.execute(&format!("DELETE FROM {table}"), [])
                .expect("delete");
        }
    }
}

#[tokio::test]
async fn rows_of_a_moved_table_without_a_place_stop_the_move() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    let c = loose(&path);
    for (table, change) in [
        ("ceg_statements", "index_v = 2"),
        ("federation_keys", "edition = 1"),
        ("federation_attestations", "tier = 'federation'"),
        (
            "federation_attestations",
            "attestation_envelope = '{\"dimension\":\"hardXcase:a\"}'",
        ),
        ("federation_attestations", "attestation_envelope = '{}'"),
        ("transport_destinations", "signed_envelope = 'x'"),
        ("hard_case_events", "attestation_id = NULL"),
        ("hard_case_events", "attestation_id = 'gone'"),
    ] {
        fill(&c, table, 3);
        if table == "hard_case_events" {
            fill(&c, "federation_attestations", 3);
        }
        assert_eq!(
            stops(&look(&path, &Uses::default()).expect("look")),
            [],
            "{table}"
        );
        c.execute(&format!("UPDATE {table} SET {change} WHERE rowid = 2"), [])
            .expect("update");
        let l = look(&path, &Uses::default()).expect("look");
        assert!(
            matches!(stops(&l)[..], [Stop::NotPlaced(t, _, 1)] if t == table),
            "{table}, {change}: {:?}",
            l.stops
        );
        for table in [table, "federation_attestations"] {
            c.execute(&format!("DELETE FROM {table}"), [])
                .expect("delete");
        }
    }
}

/// Telemetry's raw rows go when they are summed up, and the sums stand in the graph. So a store of a host that uses it can have no row in telemetry's own table.
#[cfg(feature = "cirisgraph")]
#[tokio::test]
async fn sums_in_the_graph_are_telemetrys() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    let c = loose(&path);
    fill(&c, "cirisgraph_nodes", 3);
    let ask = |uses: Uses| stops(&look(&path, &uses).expect("look"));
    assert_eq!(ask(Uses::default()), []);
    c.execute(
        "UPDATE cirisgraph_nodes SET node_type = 'tsdb_summary' WHERE rowid = 1",
        [],
    )
    .expect("update");
    assert_eq!(ask(Uses::default()), [Stop::Sums(1)]);
    // with rows of its own, too, the host is asked once
    fill(&c, "cirisgraph_telemetry_metrics", 2);
    assert_eq!(ask(Uses::default()), [Stop::NotSaid(Group::Telemetry, 2)]);
    let keep = Uses {
        keep: vec![Group::Telemetry],
        ..Uses::default()
    };
    assert_eq!(ask(keep), []);
}

/// Two answers about one table are none.
#[tokio::test]
async fn a_word_for_a_table_that_is_still_read_is_one() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    fill(&loose(&path), "wholeness_witness_corpus", 2);
    let ask = |said: &[(&str, Left)]| {
        let still_read = said.iter().map(|(t, l)| ((*t).to_owned(), *l)).collect();
        let uses = Uses {
            still_read,
            ..Uses::default()
        };
        stops(&look(&path, &uses).expect("look"))
    };
    let (table, stop) = (
        "wholeness_witness_corpus",
        [Stop::StillRead("wholeness_witness_corpus", 2)],
    );
    assert_eq!(ask(&[]), stop);
    assert_eq!(ask(&[("goals", Left::Keep)]), stop);
    assert_eq!(ask(&[(table, Left::Keep), (table, Left::Delete)]), stop);
    for left in [Left::Keep, Left::Delete] {
        assert_eq!(ask(&[(table, left)]), []);
    }
}

#[tokio::test]
async fn the_host_says_which_groups_it_uses() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    fill(&loose(&path), "cirislens_tickets", 4);
    let ask = |used: &[Group], not_used: &[Group]| {
        let uses = Uses {
            used: used.to_vec(),
            delete: not_used.to_vec(),
            ..Uses::default()
        };
        stops(&look(&path, &uses).expect("look"))
    };
    assert_eq!(ask(&[], &[]), [Stop::NotSaid(Group::Tickets, 4)]);
    assert_eq!(ask(&[], &[Group::Tickets]), []);
    assert_eq!(ask(&[Group::Tickets], &[]), [Stop::InUse(Group::Tickets)]);
    let both = Uses {
        delete: vec![Group::Tickets],
        keep: vec![Group::Tickets],
        ..Uses::default()
    };
    assert_eq!(
        stops(&look(&path, &both).expect("look")),
        [Stop::NotSaid(Group::Tickets, 4)],
        "two answers are none"
    );
    // one that is used stops the move also without a row
    assert_eq!(
        ask(&[Group::Audit], &[Group::Tickets]),
        [Stop::InUse(Group::Audit)]
    );
    // and one that is said both ways is in use
    assert_eq!(
        ask(&[Group::Tickets], &[Group::Tickets]),
        [Stop::InUse(Group::Tickets)]
    );
}

#[tokio::test]
async fn another_version_an_unknown_table_and_a_moved_file() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    let c = loose(&path);
    fill(&c, "ceg_statements", 2);
    c.execute_batch(
        "CREATE TABLE \"the hosts \"\" own\" (a); INSERT INTO \"the hosts \"\" own\" VALUES (1);",
    )
    .expect("table");
    let l = look(&path, &Uses::default()).expect("look");
    assert_eq!(stops(&l), [Stop::Unknown("the hosts \" own".into(), 1)]);
    c.execute_batch("DROP TABLE \"the hosts \"\" own\"; DROP TABLE local_agent_records; DELETE FROM refinery_schema_history WHERE version > 318;")
        .expect("older");
    let l = look(&path, &Uses::default()).expect("look");
    assert_eq!(
        (l.version, &l.missing[..]),
        (318, &["local_agent_records"][..])
    );
    assert_eq!(stops(&l), [Stop::Version(318)]);
    assert_eq!(count(&l, "ceg_statements"), 2, "what is there is counted");
    c.execute(
        "UPDATE refinery_schema_history SET version = ?1 WHERE version = 318",
        [MARK],
    )
    .expect("mark");
    assert_eq!(
        stops(&look(&path, &Uses::default()).expect("look")),
        [Stop::Moved]
    );
}

#[tokio::test]
async fn the_room_counts_every_byte_that_is_moved() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = new_store(home.path()).await;
    let c = loose(&path);
    let empty = look(&path, &Uses::default()).expect("look");
    c.execute_batch("PRAGMA wal_autocheckpoint = 1000")
        .expect("pragma");
    fill(&c, "ceg_statements", 1);
    fill(&c, "federation_blobs", 1);
    c.execute("UPDATE ceg_statements SET bytes = zeroblob(3000000)", [])
        .expect("update");
    c.execute(
        "UPDATE federation_blobs SET bytes_inline = zeroblob(5000000)",
        [],
    )
    .expect("update");
    let l = look(&path, &Uses::default()).expect("look");
    assert_eq!((l.statement_bytes, l.blob_bytes), (3_000_000, 5_000_000));
    let more = l.need - empty.need;
    assert!((8_050_000..8_060_000).contains(&more), "{more}");
    // and what is in the lines that become facts, which can be long
    fill(&c, "purge_row_stubs", 1);
    c.execute(
        "UPDATE purge_row_stubs SET stub = hex(zeroblob(1000000))",
        [],
    )
    .expect("update");
    let longer = look(&path, &Uses::default()).expect("look").need - l.need;
    assert!((2_000_000..2_010_000).contains(&longer), "{longer}");
    assert!(l.free.expect("this system says it") > 0);
}

#[test]
fn what_is_no_store_is_told_and_not_made() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("a.db");
    assert!(matches!(
        look(&path, &Uses::default()),
        Err(Error::NotThere)
    ));
    assert!(!path.exists());
    std::fs::write(&path, vec![7; 9000]).expect("write");
    assert!(matches!(
        look(&path, &Uses::default()),
        Err(Error::NotPersists)
    ));
    std::fs::remove_file(&path).expect("remove");
    let c = Connection::open(&path).expect("open");
    c.execute_batch("CREATE TABLE t (a)").expect("table");
    drop(c);
    assert!(matches!(
        look(&path, &Uses::default()),
        Err(Error::NotPersists)
    ));
}
