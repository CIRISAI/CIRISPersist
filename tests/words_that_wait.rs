//! Hidden words that come before the record which proves who wrote them wait in the memory of the process. **Any start forgets
//! them**, and then the record brings nothing. For a row of a room there are two ways back: the row comes again, or the host asks
//! `disclosures_wanted_since` for the rows that lack their words and fetches them from a peer. For a private row, which that list
//! leaves out, there is only the first (CIRISPersist#1389, `design/ceg-store/step2/CUTS.md`). On SQLite
//! and, with `ceg-under-test`, on the new store. It says what is so today.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use erase_scene::*;
use std::path::Path;

const WORDS: &str = "THE-WORDS";

async fn open(path: &Path) -> Engine {
    let address = match cfg!(feature = "ceg-under-test") {
        true => format!("ceg://{}", path.display()),
        false => format!("sqlite:///{}", path.display()),
    };
    person(0xD5, &address).await.engine
}

async fn put(e: &Engine, statements: &[&Vec<u8>]) {
    for st in statements {
        e.put_edition2_statement(st, None).await.expect("held");
    }
}

/// Is a member of the room sent the row with its words?
async fn sent(e: &Engine, to: &str, row: &RowId) -> bool {
    let sent = e.statement_for_peer(&to.to_owned(), row).await;
    let sent = sent.expect("asked").expect("the row");
    let words = WORDS.as_bytes();
    sent.windows(words.len()).any(|w| w == words)
}

/// How the record comes to be held after the row.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Proof {
    /// By the door, which looks at once at what waits.
    ByTheDoor,
    /// Below it, so that only a read looks.
    HeldOnly,
}

/// The words are sent: when the proof is there, and after the row has come once more.
async fn words(proof: Proof, start_before_the_proof: bool, start_after_it: bool) -> [bool; 2] {
    let folder = tempfile::tempdir().expect("a folder");
    let path = folder.path().join("node");
    let (p, d) = (
        person(0xD5, "sqlite::memory:"),
        person(0xD6, "sqlite::memory:"),
    );
    let (p, d) = (p.await, d.await);
    let scratch = person(0xE0, "sqlite::memory:").await.engine;
    put(&scratch, &[&p.record]).await;
    add_device_with(&scratch, &p, &d, 600, true, None, None).await;
    let rows = scratch.federation_directory();
    let rows = rows.edition2_statements_since(None, 100).await;
    let rows: Vec<Vec<u8>> = rows
        .expect("the feed")
        .into_iter()
        .map(|s| s.bytes)
        .collect();
    let (room, _, head, founded) = chat_in_room(&p, &p, "a room", 13).await;
    let shown = chat_as(&d, &pen_of(&d, &p), &founded, &head, WORDS).await;
    let (id, record) = (RowId::of_statement(&shown).expect("a row"), &rows[1]);

    let mut e = open(&path).await;
    put(&e, &[&rows[0], &rows[2], &rows[3], &room, &shown]).await;
    assert!(e.awaiting_proof_len() > 0, "it waits");
    if start_before_the_proof {
        drop(e);
        e = open(&path).await;
        assert_eq!(e.awaiting_proof_len(), 0, "it is forgotten");
    }
    match proof {
        Proof::ByTheDoor => put(&e, &[record]).await,
        Proof::HeldOnly => {
            let dir = e.federation_directory();
            let held = put_statement(dir.as_ref(), record, None, INGEST_TIER).await;
            held.expect("held");
        }
    }
    if start_after_it {
        drop(e);
        e = open(&path).await;
    }
    let first = sent(&e, &p.pen.iss, &id).await;
    put(&e, &[&shown]).await;
    [first, sent(&e, &p.pen.iss, &id).await]
}

#[tokio::test]
async fn a_start_forgets_the_words_that_wait() {
    for proof in [Proof::ByTheDoor, Proof::HeldOnly] {
        assert_eq!(words(proof, false, false).await, [true, true], "{proof:?}");
        assert_eq!(words(proof, true, false).await, [false, true], "{proof:?}");
    }
    // the door has kept them, and the read has not looked yet
    assert_eq!(words(Proof::ByTheDoor, false, true).await, [true, true]);
    assert_eq!(words(Proof::HeldOnly, false, true).await, [false, true]);
}

/// Can this node read the words itself?
async fn read(e: &Engine, row: &RowId) -> bool {
    let shown = e.row_payload_opened(row).await.expect("asked");
    format!("{shown:?}").contains(WORDS)
}

/// After a start has forgotten the words: does the list of what this node lacks have the row, and do the words come back by it?
#[tokio::test]
async fn the_ways_back() {
    use ciris_persist::ask::disclosures::Fetched;
    use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension, sorted_map};
    use ciris_persist::federation::erasable;
    use ciris_verify_core::cde::Value;
    for private in [false, true] {
        let folder = tempfile::tempdir().expect("a folder");
        let path = folder.path().join("node");
        let (p, d) = (
            person(0xD5, "sqlite::memory:"),
            person(0xD6, "sqlite::memory:"),
        );
        let (p, d) = (p.await, d.await);
        let scratch = person(0xE0, "sqlite::memory:").await.engine;
        put(&scratch, &[&p.record]).await;
        add_device_with(&scratch, &p, &d, 600, true, None, None).await;
        let rows = scratch.federation_directory();
        let rows = rows.edition2_statements_since(None, 100).await;
        let rows: Vec<Vec<u8>> = rows
            .expect("the feed")
            .into_iter()
            .map(|s| s.bytes)
            .collect();
        let (room, _, head, founded) = chat_in_room(&p, &p, "a room", 13).await;
        let as_p = pen_of(&d, &p);
        let shown = if private {
            let t = |s: &str| Value::Text(s.to_owned());
            let dim = "chat:message:v1";
            let payload = sorted_map(vec![
                (t("dimension"), t(dim)),
                (t("author"), t(&p.pen.iss)),
                (t("asserted_at"), Value::Uint(2100)),
                (t("cohort_scope"), t("self")),
                (t("body"), Value::Map(vec![(t("note"), t(WORDS))])),
            ]);
            let family = family_of_dimension(dim).expect("a family");
            let iss = &p.pen.iss;
            let clear = draft_row(&as_p.kid, iss, iss, "scores", &family, &payload);
            let blind = erasable::seal_draft(&clear.expect("a draft"), &["body.note"]);
            let blind = blind.expect("sealed");
            let bare = d.engine.sign_draft(&blind.draft).await.expect("signed");
            let shown = erasable::with_disclosures(&bare, &blind.disclosures.disclosures);
            shown.expect("presented")
        } else {
            chat_as(&d, &as_p, &founded, &head, WORDS).await
        };
        let id = RowId::of_statement(&shown).expect("a row");
        let me = p.pen.iss.clone();
        let e = open(&path).await;
        put(&e, &[&rows[0], &rows[2], &rows[3], &room, &shown]).await;
        drop(e);
        let e = open(&path).await;
        put(&e, &[&rows[1]]).await;
        assert!(!read(&e, &id).await, "they are forgotten");
        let (wanted, _) = e
            .disclosures_wanted_since(&me, None, 1000)
            .await
            .expect("asked");
        assert_eq!(wanted.contains(&id), !private, "private: {private}");
        if !private {
            // a peer that has them, and what the host does with the list
            put(
                &p.engine,
                &[&rows[0], &rows[2], &rows[3], &rows[1], &room, &shown],
            )
            .await;
            let got = p.engine.fetch_disclosures(&me, &id).await.expect("asked");
            let Fetched::Disclosed(set) = got else {
                panic!("{got:?}");
            };
            e.put_disclosures(&me, &id, &set).await.expect("kept");
            assert!(read(&e, &id).await, "by the list");
            continue;
        }
        put(&e, &[&shown]).await;
        assert!(read(&e, &id).await, "by the row alone");
    }
}
