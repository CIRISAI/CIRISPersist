//! The frame of the CEG backend (CIRISPersist#1389, step 2): one statement goes in through an [`Engine`] opened by
//! its address and comes back byte for byte, also after a close and an open.
//!
//! The statements are Kernel's minted cases (`tests/vectors/kernel_cases/`), written as `tests/ask_rows.rs` does:
//! with the store-level write that the door ends in.
#![cfg(feature = "ceg")]

#[path = "common/on_disk.rs"]
mod on_disk;

use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, Engine, EngineError};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

async fn open(address: &str) -> Result<Engine, EngineError> {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ceg-shell".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, address).await
}

/// The first rows of the minted cases, as many as asked for, with the ids the cases say they have.
fn statements(n: usize) -> Vec<AdmittedRow> {
    let load = |name: &str| -> serde_json::Value {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/kernel_cases");
        serde_json::from_slice(&std::fs::read(format!("{folder}/{name}")).unwrap()).unwrap()
    };
    let index = load("keyview_minted.json");
    let pools: Vec<_> = index["pools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| load(f.as_str().unwrap()))
        .collect();
    let said = index["cases"][0]["statements"].as_array().unwrap();
    let rows: Vec<_> = said
        .iter()
        .take(n)
        .map(|s| {
            let key = s["statement"].as_str().unwrap();
            let bytes = pools.iter().find_map(|p| p[key].as_str()).unwrap();
            let row = decode_statement(&hex::decode(bytes).unwrap()).unwrap();
            assert_eq!(s["statement_id_hex"], hex::encode(row.statement_id));
            row
        })
        .collect();
    assert_eq!(rows.len(), n, "the case has too few statements");
    rows
}

#[tokio::test]
async fn a_statement_goes_in_and_comes_back_byte_for_byte() {
    let engine = open("ceg::memory:").await.unwrap();
    assert!(matches!(engine.backend(), BackendDispatch::Ceg(_)));
    let directory = engine.federation_directory();
    let rows = statements(2);
    let (held, other) = (&rows[0], &rows[1]);
    assert_ne!(held.statement_id, other.statement_id);

    let read = directory.edition2_statement(&held.statement_id).await;
    assert_eq!(read.unwrap(), None, "nothing is held yet");
    assert!(directory.put_edition2_statement(held).await.unwrap());
    let read = directory.edition2_statement(&held.statement_id).await;
    assert_eq!(read.unwrap().as_deref(), Some(&held.bytes[..]));
    let read = directory.edition2_statement(&other.statement_id).await;
    assert_eq!(read.unwrap(), None, "the other one was never put");

    let again = directory.put_edition2_statement(held).await;
    assert!(!again.unwrap(), "it is held already");
}

#[tokio::test]
async fn a_statement_is_there_after_a_close_and_an_open() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}/store", folder.path().display());
    let held = statements(1).remove(0);
    {
        let engine = open(&address).await.unwrap();
        let directory = engine.federation_directory();
        assert!(directory.put_edition2_statement(&held).await.unwrap());
    }
    let engine = open(&address).await.unwrap();
    let directory = engine.federation_directory();
    let read = directory.edition2_statement(&held.statement_id).await;
    assert_eq!(read.unwrap().as_deref(), Some(&held.bytes[..]));
}

#[tokio::test]
async fn a_function_that_is_not_written_says_so_by_its_name() {
    let engine = open("ceg::memory:").await.unwrap();
    let read = engine.federation_directory().get_attestation("00").await;
    let said = read.unwrap_err().to_string();
    assert!(said.contains("ceg: not yet: get_attestation"), "{said}");
}

/// What is in a table of its own and is no statement of the CEG, this store does not keep. A host can ask beforehand,
/// reading or writing it is an error that says so, and what only removes it has removed nothing.
#[tokio::test]
async fn what_this_store_does_not_keep_it_refuses_by_name() {
    let engine = open("ceg::memory:").await.unwrap();
    let keeps = engine.keeps_tables();
    assert!(!keeps.trace_rows && !keeps.detection_events && !keeps.fountain_content);
    let from = chrono::DateTime::UNIX_EPOCH;
    let window = ciris_persist::read::TimeWindow {
        since: from,
        until: from + chrono::Duration::days(1),
    };
    let everything = ciris_persist::scope::CallerScope::Unauthenticated;
    fn said<T, E: std::fmt::Display>(answer: Result<T, E>) -> String {
        answer.err().map_or("no error".into(), |e| e.to_string())
    }
    for (what, said) in [
        (
            "trace rows",
            said(engine.trace_agents(window, everything).await),
        ),
        ("aggregation tiers", said(engine.get_aggregation("a").await)),
        (
            "aggregation tiers",
            said(engine.list_aggregations_at_level(1, 9).await),
        ),
        (
            "fountain content",
            said(engine.get_fountain_content("a", "b").await),
        ),
        (
            "fountain content",
            said(engine.list_held_fountain_content("a").await),
        ),
        (
            "storage budgets",
            said(engine.get_installed_storage_budget("a").await),
        ),
        (
            "table of detection events",
            said(engine.get_detection_events(Default::default()).await),
        ),
        (
            "table of detection events",
            said(engine.get_edge_detection_events(Default::default()).await),
        ),
    ] {
        assert!(
            said.contains(&format!("this store keeps no {what}")),
            "{said}"
        );
    }
    // a host that frees its disk by age, and one that archives its audit, hear it and do not take it for "done"
    let by_age = said(engine.delete_traces_older_than(from, 9).await);
    assert!(by_age.contains("this store keeps no traces"), "{by_age}");
    #[cfg(feature = "cirisaudit")]
    {
        let archived = said(engine.archive_audit_range(window.since, window.until).await);
        let found = said(engine.lookup_audit_archive(uuid::Uuid::nil()).await);
        for said in [archived, found] {
            assert!(said.contains("this store keeps no audit"), "{said}");
        }
    }
    let gone = engine.evict_fountain_content_hard_delete("a", "b").await;
    assert_eq!(gone.unwrap(), 0);
    let erased = engine.delete_traces_for_agent_id_hash("a").await.unwrap();
    assert_eq!((erased.trace_events, erased.trace_llm_calls), (0, 0));
}

/// The upkeep that a host's clock asks for: no error at any tick, and a report that says whose it is.
#[tokio::test]
async fn the_upkeep_of_a_host_is_answered() {
    use ciris_persist::engine::EngineMaintenance;
    use ciris_persist::maintenance::MaintenanceService as _;
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}/store", folder.path().display());
    let engine = open(&address).await.unwrap();
    for _ in 0..3 {
        // other stores can be built in, and this engine has this one
        #[allow(unreachable_patterns)]
        let said = match engine.maintenance() {
            EngineMaintenance::Ceg(m) => m.maintain().await.expect("no error at a tick"),
            _ => panic!("not the CEG store"),
        };
        assert_eq!(said.vacuum.dialect, "ceg");
        assert!(!said.vacuum.vacuumed && said.vacuum.skipped_reason.is_none());
        assert_eq!(said.archive.total_removed, 0);
        assert!(said.footprint.total_bytes > 0);
    }
}

/// Edge's doors for a file's bytes in steps (`src/engine/piece_doors.rs`) reach this backend too: on an empty store
/// each gives the answer it gives on SQLite, or names the function that is not written yet.
#[tokio::test]
async fn the_doors_for_edge_reach_this_backend() {
    use ciris_persist::engine::piece_doors::{Begun, NotKept};
    fn answered<T: std::fmt::Debug, E: std::fmt::Display>(
        door: &str,
        answer: Result<T, E>,
        right: impl Fn(&T) -> bool,
    ) {
        match answer {
            Ok(it) => assert!(right(&it), "{door}: {it:?}"),
            Err(e) => assert!(e.to_string().contains("ceg: not yet: "), "{door}: {e}"),
        }
    }
    let engine = open("ceg::memory:").await.unwrap();
    let row = statements(1).remove(0).row_id;
    let id = [7; 32];
    let begun = engine.begin_blob(&row, &id, 9).await;
    answered("begin_blob", begun, |b| {
        matches!(b, Begun::Refused(NotKept::NoFileRow))
    });
    let part = engine.blob_range(&id, 0, 9).await;
    answered("blob_range", part, Option::is_none);
    answered("blob", engine.blob(&id).await, Option::is_none);
    answered("has_blobs", engine.has_blobs(&[id]).await, |h| {
        h == &[false]
    });
    let cut = engine.cut_withdrawn_file_blob(&row, "node").await;
    answered("cut_withdrawn_file_blob", cut, |cut| !cut);
}

/// What tests may do below every door (`src/store/ceg/for_tests.rs`).
#[cfg(feature = "ceg-under-test")]
mod below_every_door {
    use super::*;
    use ciris_persist::store::ceg::{
        for_tests::{self, Counts},
        CegBackend,
    };
    use ciris_persist::store::ceg::{Again, Errs, News, Signal};

    fn ceg(engine: &Engine) -> &CegBackend {
        let BackendDispatch::Ceg(b) = engine.backend() else {
            panic!("not the CEG store")
        };
        b
    }

    #[tokio::test]
    async fn a_store_is_counted() {
        let engine = open("ceg::memory:").await.unwrap();
        let t = ceg(&engine).for_tests();
        // an engine puts rows of its own when it starts
        let new = t.counts().await.unwrap();
        let device = |c: &Counts| c.facts.get("DEVICE").copied().unwrap_or_default();
        let directory = engine.federation_directory();
        for row in statements(2) {
            assert!(directory.put_edition2_statement(&row).await.unwrap());
        }
        t.put_fact("DEVICE", b"a", b"1").await.unwrap();
        t.put_fact("DEVICE", b"b", b"2").await.unwrap();
        t.put_fact("DEVICE", b"b", b"3").await.unwrap();
        let counts = t.counts().await.unwrap();
        assert_eq!(counts.statements, new.statements + 2);
        assert_eq!((counts.erased, counts.pieces), (new.erased, new.pieces));
        assert_eq!(device(&counts), device(&new) + 2);
        assert_eq!(
            t.fact("DEVICE", b"b").await.unwrap().as_deref(),
            Some(&b"3"[..])
        );
        t.delete_fact("DEVICE", b"b").await.unwrap();
        assert_eq!(t.fact("DEVICE", b"b").await.unwrap(), None);
        t.put_piece(b"a piece").await.unwrap();
        let erased = t.erase_row(&statements(1)[0].row_id.0).await.unwrap();
        assert!(erased > 0);
        let after = t.counts().await.unwrap();
        assert_eq!(after.statements, counts.statements - erased);
        assert_eq!(after.erased, counts.erased + erased);
        assert_eq!(after.pieces, counts.pieces + 1);
        assert!(t.put_fact("NO SUCH SPACE", b"a", b"1").await.is_err());
    }

    /// The search that the tests of an erasure use (`tests/common/on_disk.rs`), on a store of this backend.
    #[tokio::test]
    async fn the_search_for_erased_text_looks_into_the_stores_folder() {
        let folder = tempfile::tempdir().unwrap();
        let address = format!("ceg://{}/node.db.ceg", folder.path().display());
        let engine = open(&address).await.unwrap();
        let directory = engine.federation_directory();
        let row = statements(1).remove(0);
        assert!(directory.put_edition2_statement(&row).await.unwrap());
        let marks = [row.bytes.clone()];
        assert_eq!(on_disk::found_on_disk(folder.path(), &marks).len(), 1);
        let t = ceg(&engine).for_tests();
        assert_eq!(t.erase_row(&row.row_id.0).await.unwrap(), 1);
        assert_eq!(on_disk::found_on_disk(folder.path(), &marks), vec![]);
        let nothing = tempfile::tempdir().unwrap();
        let empty = nothing.path().to_owned();
        let looked = std::panic::catch_unwind(|| on_disk::found_on_disk(&empty, &marks));
        assert!(looked.is_err(), "a search that looked into no file passed");
    }

    /// A folder that a newer Persist wrote is refused, in words for a person, and is left as it is.
    #[tokio::test]
    async fn a_folder_of_a_newer_persist_is_refused_in_words() {
        fn crc32(bytes: &[u8]) -> u32 {
            !bytes.iter().fold(!0, |crc, b| {
                (0..8).fold(crc ^ u32::from(*b), |c, _| {
                    (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())
                })
            })
        }
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join("store");
        let address = format!("ceg://{}", folder.display());
        drop(open(&address).await.unwrap());
        // the number of the format, in both copies of a segment's header (`ceg-store/src/log/chain.rs`)
        let log = folder.join("log-00000001");
        let mut bytes = std::fs::read(&log).unwrap();
        for header in [0, 512] {
            let header = &mut bytes[header..header + 48];
            assert!(header.starts_with(b"cegstor1"));
            header[7] = b'2';
            let crc = crc32(&header[..44]).to_le_bytes();
            header[44..].copy_from_slice(&crc);
        }
        std::fs::write(&log, &bytes).unwrap();
        let said = open(&address).await.err().expect("refused").to_string();
        assert!(said.contains("written by a newer Persist"), "{said}");
        assert!(!said.contains("record in"), "it is no damage: {said}");
        assert_eq!(std::fs::read(&log).unwrap(), bytes);
    }

    /// All files are gone but one note of the store. It is no new store: the node opens and serves, and every open says that both logs were
    /// lost, until the host has judged it. (`Error::Lost` is for who does not let the store begin them anew; the backend does.)
    #[tokio::test]
    async fn a_folder_with_one_note_left_is_no_new_store() {
        use ciris_persist::store::ceg::Which;
        for left in ["newest-log", "newest-own", "confirmed"] {
            let home = tempfile::tempdir().unwrap();
            let folder = home.path().join("store");
            let address = format!("ceg://{}", folder.display());
            let row = statements(1).remove(0);
            {
                let engine = open(&address).await.unwrap();
                assert_eq!(engine.store_news().unwrap().logs_lost, [], "a new one");
                let directory = engine.federation_directory();
                assert!(directory.put_edition2_statement(&row).await.unwrap());
                let t = ceg(&engine).for_tests();
                t.put_fact("DEVICE", b"a", b"1").await.unwrap();
            }
            let mut there = false;
            for file in std::fs::read_dir(&folder).unwrap() {
                let file = file.unwrap();
                if file.file_name() == left {
                    there = true;
                } else if file.path().is_dir() {
                    std::fs::remove_dir_all(file.path()).unwrap();
                } else {
                    std::fs::remove_file(file.path()).unwrap();
                }
            }
            assert!(there, "{left}");
            for again in 0..2 {
                let engine = open(&address).await.expect(left);
                let news = engine.store_news().unwrap();
                let mut lost: Vec<_> = news.logs_lost.iter().map(|l| l.log).collect();
                lost.sort_by_key(|l| *l == Which::Facts);
                let both = [Which::Statements, Which::Facts];
                assert_eq!(lost, both, "{left}, {again}: {news:?}");
                assert!(news.records_lost && news.statements_lost, "{left}, {again}");
                assert!(!news.is_well());
                // it serves
                let directory = engine.federation_directory();
                let new = directory.put_edition2_statement(&row).await.unwrap();
                assert_eq!(new, again == 0, "{left}");
            }
        }
    }

    /// After facts were lost the node opens and serves, takes in what is new, and says loudly that it lost some: the host has
    /// the message before the first answer that may be wrong, and the evidence as data. It stays so at every later open.
    #[tokio::test]
    async fn a_store_that_lost_facts_says_so_and_goes_on_saying_so() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join("store");
        let address = format!("ceg://{}", folder.display());
        let row = statements(1).remove(0);
        let (kept, lost) = ([0xA1; 32], [0xB2; 32]);
        for _ in 0..2 {
            let engine = open(&address).await.unwrap();
            let t = ceg(&engine).for_tests();
            assert!(t.absence_is_sure(), "nothing is lost");
            let news = engine.store_news().expect("this backend has news");
            assert!(news.is_well(), "and the host is told so: {news:?}");
            assert!(news.answers.iter().all(|a| a.given == 0));
            let mut signals = engine.store_signals().unwrap();
            assert!(signals.try_recv().is_err(), "there is nothing to say");
            t.put_fact("DEVICE", &kept, b"1").await.unwrap();
            t.put_fact("DEVICE", &lost, b"2").await.unwrap();
            t.put_piece(b"bytes whose record gets lost").await.unwrap();
            let directory = engine.federation_directory();
            directory.put_edition2_statement(&row).await.unwrap();
        }
        assert!(for_tests::lose_fact(&folder, &lost).unwrap() > 0);
        for again in ["the first open", "a later one"] {
            let engine = open(&address).await.unwrap();
            let t = ceg(&engine).for_tests();
            assert_eq!(t.fact("DEVICE", &lost).await.unwrap(), None, "{again}");
            assert!(t.fact("DEVICE", &kept).await.unwrap().is_some(), "{again}");
            assert!(!t.absence_is_sure(), "{again}: a fact was lost");
            let mut signals = engine.store_signals().unwrap();
            let first = Signal::AtOpen { records_lost: true };
            assert_eq!(signals.try_recv(), Ok(first), "{again}");
            let news = engine.store_news().unwrap();
            assert!(news.records_lost && news.records_lost_since.is_some());
            let told = |file: &str| news.damage_at_open.iter().any(|d| d.file.starts_with(file));
            assert_eq!(told("own-"), again == "the first open", "{again}: {news:?}");
            assert!(!told("log-"));
            // the piece whose record is there is no news
            assert_eq!(news.bytes_without_record, Some(vec![]), "{again}");
            let of = |news: &News, read| {
                let line = news.answers.iter().find(|a| a.read == read);
                line.expect("it is in the table").clone()
            };
            let before = of(&news, "fold_held");
            assert_eq!(
                (before.errs, before.again),
                (Errs::LetsThrough, Again::Partly)
            );
            let unknown = ciris_persist::federation::edition2::names::RowId([7; 32]);
            let held = engine.federation_directory().fold_held(&unknown).await;
            assert_eq!(held.unwrap(), None, "{again}: it is answered");
            let after = of(&engine.store_news().unwrap(), "fold_held");
            assert_eq!(after.given, before.given + 1);
            assert!(after.first.is_some());
            let answered = std::iter::from_fn(|| signals.try_recv().ok())
                .filter(|s| {
                    matches!(
                        s,
                        Signal::Answered {
                            errs: Errs::LetsThrough,
                            ..
                        }
                    )
                })
                .count();
            assert_eq!(answered, 1, "{again}: once for a direction");
            let directory = engine.federation_directory();
            let held = directory.edition2_statement(&row.statement_id).await;
            assert!(held.unwrap().is_some(), "{again}: the statements stay");
            let new = statements(3).remove(if again == "the first open" { 1 } else { 2 });
            assert!(directory.put_edition2_statement(&new).await.unwrap());
        }
    }

    /// A whole log is lost: its files are gone, or nothing in them can be read. The node starts all the same, says which log and what
    /// that means before all else, and the files that are there stay until the host has them removed.
    #[tokio::test]
    async fn a_node_starts_though_a_whole_log_is_lost() {
        use ciris_persist::store::ceg::Which;
        for (log, prefix) in [(Which::Statements, "log-"), (Which::Facts, "own-")] {
            for gone in [true, false] {
                let case = format!("{prefix}, gone: {gone}");
                let folder = tempfile::tempdir().unwrap();
                let address = format!("ceg://{}/store", folder.path().display());
                let row = statements(1).remove(0);
                {
                    let engine = open(&address).await.unwrap();
                    let directory = engine.federation_directory();
                    directory.put_edition2_statement(&row).await.unwrap();
                    let t = ceg(&engine).for_tests();
                    t.put_fact("DEVICE", b"a", b"1").await.unwrap();
                }
                for file in std::fs::read_dir(folder.path().join("store")).unwrap() {
                    let file = file.unwrap();
                    if file.file_name().to_string_lossy().starts_with(prefix) {
                        if gone {
                            std::fs::remove_file(file.path()).unwrap();
                        } else {
                            let len = std::fs::read(file.path()).unwrap().len();
                            std::fs::write(file.path(), vec![7; len]).unwrap();
                        }
                    }
                }
                for again in [false, true] {
                    let engine = open(&address).await.expect(&case);
                    let news = engine.store_news().unwrap();
                    let lost: Vec<_> = news.logs_lost.iter().map(|l| l.log).collect();
                    assert_eq!(lost, [log], "{case}: {news:?}");
                    assert_eq!(news.logs_lost[0].files.is_empty(), gone, "{case}");
                    assert!(!news.is_well());
                    let mut signals = engine.store_signals().unwrap();
                    let mut told = std::iter::from_fn(|| signals.try_recv().ok());
                    assert!(told.any(|s| s == Signal::LogLost { log }), "{case}");
                    assert_eq!(news.records_lost, log == Which::Facts, "{case}");
                    let of_statements = log == Which::Statements;
                    assert_eq!(news.statements_lost, of_statements, "{case}: at every open");
                    // a root may have been in that log: it is said at every start, also where the store says no more of the log
                    let root = news.opened_without_root.as_ref();
                    assert_eq!(root.is_some(), log == Which::Statements, "{case}");
                    let known = root.is_none_or(|r| r.log_lost && r.since.is_some() == again);
                    assert!(known, "{case}, again: {again}: {root:?}");
                    // it goes on
                    let directory = engine.federation_directory();
                    let new = directory.put_edition2_statement(&row).await.unwrap();
                    assert_eq!(new, log == Which::Statements && !again, "{case}");
                }
                let engine = open(&address).await.expect(&case);
                // also where no file was left: the loss is judged
                assert!(engine.remove_files_set_aside(log).await.unwrap(), "{case}");
                assert!(!engine.remove_files_set_aside(log).await.unwrap(), "once");
                assert_eq!(engine.store_news().unwrap().logs_lost, []);
                drop(engine);
                // KNOWN until step 1 has `later/judged-is-heard.patch`: a host that judges and writes nothing is told once more, of no file
                let engine = open(&address).await.expect(&case);
                let news = engine.store_news().unwrap();
                let told: Vec<_> = news.logs_lost.iter().map(|l| (l.log, &l.files)).collect();
                assert_eq!(told, [(log, &vec![])], "{case}");
                // its first write ends that
                let t = ceg(&engine).for_tests();
                t.put_fact("DEVICE", b"b", b"2").await.unwrap();
                drop(engine);
                let engine = open(&address).await.expect(&case);
                let news = engine.store_news().unwrap();
                assert_eq!(news.logs_lost, []);
                let root = news.opened_without_root.is_some();
                assert_eq!(
                    root,
                    log == Which::Statements,
                    "{case}: until a root is in force"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_damaged_statement_is_missing_and_the_others_are_not() {
        let folder = tempfile::tempdir().unwrap();
        let address = format!("ceg://{}/store", folder.path().display());
        let rows = statements(2);
        let (bad, good) = (rows[0].statement_id, rows[1].statement_id);
        {
            let engine = open(&address).await.unwrap();
            let directory = engine.federation_directory();
            let t = ceg(&engine).for_tests();
            assert!(t.damage_statement(&bad).await.is_err(), "it is not held");
            for row in &rows {
                assert!(directory.put_edition2_statement(row).await.unwrap());
            }
            t.damage_statement(&bad).await.unwrap();
            let mut signals = engine.store_signals().unwrap();
            assert_eq!(directory.edition2_statement(&bad).await.unwrap(), None);
            let met = Signal::Damaged { kind: "statement" };
            assert_eq!(signals.try_recv(), Ok(met));
            assert_eq!(directory.edition2_statement(&bad).await.unwrap(), None);
            assert!(signals.try_recv().is_err(), "it was said");
            let news = engine.store_news().unwrap();
            assert_eq!((news.damaged.len(), news.records_lost), (1, false));
            let damaged = &news.damaged[0];
            assert_eq!((damaged.kind, damaged.met), ("statement", 1));
            assert_eq!(damaged.keys, [bad.to_vec()]);
            assert!(directory.edition2_statement(&good).await.unwrap().is_some());
        }
        let engine = open(&address).await.unwrap();
        let directory = engine.federation_directory();
        // nobody has met it in this open. Who asks for everything has its name, and so has the news from then on
        assert_eq!(engine.store_news().unwrap().damaged, []);
        let all = engine.everything_lost().await.unwrap().unwrap();
        assert_eq!((&all.statements[..], &all.facts[..]), (&[bad][..], &[][..]));
        assert!(all.places.iter().any(|p| p.statement == Some(bad)));
        assert!(!all.statements_lost && !all.records_lost && !all.no_index);
        assert_eq!(engine.store_news().unwrap().damaged[0].keys, [bad.to_vec()]);
        assert_eq!(directory.edition2_statement(&bad).await.unwrap(), None);
        assert!(directory.edition2_statement(&good).await.unwrap().is_some());
        // it is taken again when it is put again
        assert!(directory.put_edition2_statement(&rows[0]).await.unwrap());
        assert_eq!(
            directory.edition2_statement(&bad).await.unwrap(),
            Some(rows[0].bytes.clone())
        );
        let all = engine.everything_lost().await.unwrap().unwrap();
        assert_eq!(all.statements, [[0; 32]; 0], "a peer has mended it");
    }
}

/// Two backends of one process on one folder.
mod shared {
    use super::*;
    use ceg_store::files::SystemFiles;
    use ciris_persist::federation::FederationDirectory;
    use ciris_persist::store::ceg::CegBackend;
    use std::path::Path;

    async fn at(folder: &Path) -> CegBackend {
        CegBackend::open(folder).await.expect("it opens")
    }

    /// Another process opens the store, if `CEG_SHELL_FOLDER` says which. For the test below.
    #[tokio::test]
    #[ignore = "a helper process of the test below"]
    async fn another_process() {
        if let Some(folder) = std::env::var_os("CEG_SHELL_FOLDER") {
            match CegBackend::open(folder).await {
                Ok(_) => println!("HELPER opened"),
                Err(e) => println!("HELPER refused: {e}"),
            }
        }
    }

    fn in_another_process(folder: &Path) -> String {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "shared::another_process", "--ignored"])
            .arg("--nocapture")
            .env("CEG_SHELL_FOLDER", folder)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let at = text.find("HELPER ").unwrap_or_else(|| panic!("{text}"));
        text[at + 7..].lines().next().unwrap().to_owned()
    }

    /// What one writes the other reads at once, there is one generation, and one goes on when the other has gone.
    /// When both have gone the store is closed, and another process gets it right after.
    #[tokio::test]
    async fn two_on_one_folder_have_one_store() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join("store");
        let rows = statements(2);
        let (one, two) = (at(&folder).await, at(&folder).await);
        let before = two.edition2_generation().await.unwrap();
        assert_eq!(one.edition2_generation().await.unwrap(), before);
        assert!(one.put_edition2_statement(&rows[0]).await.unwrap());
        let read = two.edition2_statement(&rows[0].statement_id).await;
        assert_eq!(read.unwrap().as_deref(), Some(&rows[0].bytes[..]));
        let after = two.edition2_generation().await.unwrap();
        assert_ne!(after, before, "the other's write moves it");
        assert_eq!(one.edition2_generation().await.unwrap(), after);
        assert!(!two.put_edition2_statement(&rows[0]).await.unwrap());

        let refused = "refused: backend: ceg: open: another process holds the store";
        assert_eq!(in_another_process(&folder), refused);
        drop(one);
        assert!(two.put_edition2_statement(&rows[1]).await.unwrap());
        assert_eq!(in_another_process(&folder), refused, "one still has it");
        drop(two);
        assert_eq!(in_another_process(&folder), "opened");
    }

    /// The folder counts and not how it is written: a longer way, a slash at the end, a link, a relative path.
    #[tokio::test]
    async fn a_folder_has_one_store_by_all_its_names() {
        // in the working directory, so that there is a relative path to it
        let home = tempfile::tempdir_in(".").unwrap();
        let folder = home.path().canonicalize().unwrap().join("store");
        let one = at(&folder).await;
        let row = statements(1).remove(0);
        assert!(one.put_edition2_statement(&row).await.unwrap());
        let mut names = vec![
            folder.join("../store"),
            Path::new(&format!("{}/", folder.display())).to_owned(),
            Path::new(home.path().file_name().unwrap()).join("store"),
        ];
        #[cfg(unix)]
        {
            names.push(home.path().join("a link"));
            std::os::unix::fs::symlink(&folder, names.last().unwrap()).unwrap();
        }
        for name in names {
            let other = at(&name).await;
            let read = other.edition2_statement(&row.statement_id).await;
            assert!(read.unwrap().is_some(), "{}", name.display());
        }
    }

    /// If somebody has the folder who is not in the list, the lock refuses. Then the folder is free for the next try.
    #[tokio::test]
    async fn who_is_not_in_the_list_is_kept_out_by_the_lock() {
        let home = tempfile::tempdir().unwrap();
        let files = SystemFiles::new(home.path()).unwrap();
        let lock = files.lock().unwrap();
        for _ in 0..2 {
            let said = CegBackend::open(home.path()).await.err();
            let said = said.expect("it is locked").to_string();
            assert!(said.contains("another process holds the store"), "{said}");
        }
        drop(lock);
        let one = at(home.path()).await;
        assert!(files.lock().is_err());
        drop(one);
        assert!(files.lock().is_ok());
    }

    /// An open at the moment when the last one goes waits for it and is not refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_open_while_the_last_one_goes() {
        let home = tempfile::tempdir().unwrap();
        for _ in 0..100 {
            let one = at(home.path()).await;
            let going = tokio::task::spawn_blocking(move || drop(one));
            at(home.path()).await;
            going.await.unwrap();
        }
    }

    /// `ceg::memory:` twice is two stores, as `sqlite::memory:` is.
    #[tokio::test]
    async fn in_memory_each_is_its_own() {
        let row = statements(1).remove(0);
        for address in ["sqlite::memory:", "ceg::memory:"] {
            let (one, two) = (open(address).await.unwrap(), open(address).await.unwrap());
            let [one, two] = [&one, &two].map(Engine::federation_directory);
            assert!(one.put_edition2_statement(&row).await.unwrap());
            let read = two.edition2_statement(&row.statement_id).await;
            assert_eq!(read.unwrap(), None, "{address}");
        }
    }
}
