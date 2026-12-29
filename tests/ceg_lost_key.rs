//! CIRISPersist#1389 (step 2) — **the content key of a node is lost**, through the engine's doors.
//!
//! Two ways to go on, by one switch (`NEW_KEYS_AFTER_A_LOSS`, `src/store/ceg/sealed.rs`): a new key is made and counted, or
//! none is made until somebody has judged. `design/ceg-store/step2/BLOBS.md`, section 4b.
#![cfg(all(feature = "sqlite", feature = "ceg-under-test"))]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::content_grants::{KeepSealed, SealedDisclosure};
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::federation::at_rest_cascade::{
    seal, wrap_dek_v2, ContentMasterRow, WRAP_ALGORITHM_V2,
};
use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable;
use ciris_persist::federation::{BlobError, BlobStorage};
use ciris_persist::store::ceg::{for_tests, CegBackend};
use ciris_verify_core::cde::Value;
use erase_scene::*;
use std::path::Path;

/// The reads on the way here. With `lost.rs` as the owner has decided it they go on by themselves.
const READS: &[&str] = &[
    "fold_held",
    "fold_state",
    "has_blob",
    "stream_positions_of_chunk",
    "dag_manifests_of_chunk",
    "blob_received_under",
    "purge_tombstoned",
    "purge_tombstone_notices",
    "purge_execution",
    "lookup_public_key",
    "revocations_for_subject",
    "the content master",
    "the content KEM identity",
    "the takedowns of a blob",
];

fn t(x: &str) -> Value {
    Value::Text(x.to_owned())
}

/// A private note: the row as it travels, the row with its words, the digest of the words and the words as they are hashed.
async fn note(of: &Person, words: &str, at: u64) -> (Vec<u8>, Vec<u8>, [u8; 32], Vec<u8>) {
    let payload = sorted_map(vec![
        (t("author"), t(&of.pen.iss)),
        (t("dimension"), t("chat:message:v1")),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("text"), t(words))])),
    ]);
    let (sealed, set) = erasable::seal(&payload, &["body.text"]).unwrap();
    let pen = &of.pen;
    let d = draft_row(&pen.kid, &pen.iss, &pen.iss, "scores", "chat:.", &sealed).unwrap();
    let bare = of.engine.sign_draft(&d).await.unwrap();
    let whole = erasable::with_disclosures(&bare, &set.disclosures).unwrap();
    (bare, whole, set.digests()[0], set.disclosures[0].clone())
}

/// What the node reads of a row, or how it fails.
async fn reads(node: &Person, row: &[u8], words: &str) -> Result<bool, String> {
    let row = RowId::of_statement(row).unwrap();
    let read = node.engine.row_payload_opened(&row).await;
    let read = read.map_err(|e| e.to_string())?;
    Ok(format!("{read:?}").contains(words))
}

/// A node with a public room and a private note, then without its content key. The copy that somebody had of it.
struct Lost {
    folder: tempfile::TempDir,
    key: ContentMasterRow,
    pair: (String, String),
    note: Vec<u8>,
    chat: Vec<u8>,
}

const OLD: &str = "WORDS FROM BEFORE THE LOSS";
const PUBLIC: &str = "WORDS FOR EVERYBODY";

fn address(folder: &Path) -> String {
    format!("ceg://{}", folder.join("store").display())
}

async fn node(folder: &Path) -> Person {
    let node = person(0x81, &address(folder)).await;
    let own = node.engine.set_local_device_keys(Default::default()).await;
    own.unwrap();
    node
}

async fn lost() -> Lost {
    let folder = tempfile::tempdir().unwrap();
    let b = node(folder.path()).await;
    b.engine
        .put_edition2_statement(&b.record, None)
        .await
        .unwrap();
    let (founding, chat, ..) = chat_in_room(&b, &b, PUBLIC, 5).await;
    let (bare, whole, ..) = note(&b, OLD, 2000).await;
    for st in [&founding, &chat, &whole] {
        b.engine.put_edition2_statement(st, None).await.unwrap();
    }
    assert_eq!(reads(&b, &bare, OLD).await, Ok(true));
    let store = CegBackend::open(folder.path().join("store")).await.unwrap();
    let key = store.load_or_init_content_master_row().await.unwrap();
    let pair = store.load_or_init_content_kem_identity().await.unwrap();
    store
        .for_tests()
        .delete_fact("CONTENT_MASTER", &[0])
        .await
        .unwrap();
    drop((store, b));
    for_tests::say_facts_were_lost(&folder.path().join("store")).unwrap();
    Lost {
        folder,
        key,
        pair: (pair.x25519_pubkey_b64, pair.ml_kem_768_pubkey_b64),
        note: bare,
        chat,
    }
}

/// The node open again, and the store below it.
async fn after(l: &Lost) -> (CegBackend, Person) {
    let store = CegBackend::open(l.folder.path().join("store"))
        .await
        .unwrap();
    for read in READS {
        store.for_tests().let_go_on(read);
    }
    let b = node(l.folder.path()).await;
    (store, b)
}

/// The switch says "wait". The node opens and serves what is not sealed; whatever needs the key says by name why it does
/// not work; and with the key brought back everything reads as before.
#[tokio::test]
async fn it_waits_for_a_judgement() {
    const WHY: &str =
        "the content master was lost, and no new one is made until somebody has judged";
    let l = lost().await;
    let (store, b) = after(&l).await;
    store.for_tests().fails("new keys after a loss");
    // what is not sealed
    assert_eq!(reads(&b, &l.chat, PUBLIC).await, Ok(true));
    let peer = person(0x82, "sqlite::memory:").await;
    let given = b
        .engine
        .fetch_disclosures(&peer.pen.iss, &RowId::of_statement(&l.chat).unwrap())
        .await
        .unwrap();
    assert!(!matches!(given, Fetched::NotHeld), "{given:?}");
    // what is
    for _ in 0..2 {
        let said = reads(&b, &l.note, OLD).await.unwrap_err();
        assert!(said.contains(WHY), "{said}");
        let said = b.engine.local_identity_aggregate(None, None).await;
        let said = said.unwrap_err().to_string();
        assert!(said.contains(WHY), "{said}");
    }
    // THE PUT OF A PRIVATE NOTE SAYS THAT IT WAS HELD: its row is, and its words are not (`after_admission`)
    let (bare, whole, ..) = note(&b, "WORDS WHILE IT WAITS", 3000).await;
    b.engine.put_edition2_statement(&whole, None).await.unwrap();
    assert_eq!(reads(&b, &bare, "WORDS WHILE IT WAITS").await, Ok(false));

    // a key that is not the one
    let other = ContentMasterRow {
        key_kind: "software".into(),
        master_key_b64: Some(format!("{}=", "A".repeat(43)).into()),
        descriptor: "another key".into(),
    };
    let said = store.bring_back_content_master(&other).await.unwrap_err();
    assert!(matches!(said, BlobError::InvalidArgument(_)), "{said}");
    // and the one
    assert!(store.bring_back_content_master(&l.key).await.unwrap());
    assert!(
        store.bring_back_content_master(&l.key).await.unwrap(),
        "again"
    );
    assert_eq!(reads(&b, &l.note, OLD).await, Ok(true));
    let now = store.load_or_init_content_kem_identity().await.unwrap();
    assert!((now.x25519_pubkey_b64, now.ml_kem_768_pubkey_b64) == l.pair);
    store.load_content_kem_private_halves().await.unwrap();
    // the words of that note come again with the row
    b.engine.put_edition2_statement(&whole, None).await.unwrap();
    assert_eq!(reads(&b, &bare, "WORDS WHILE IT WAITS").await, Ok(true));
    // after a close too
    drop((store, b));
    let (_store, b) = after(&l).await;
    assert_eq!(reads(&b, &l.note, OLD).await, Ok(true));
}

/// The switch as it stands: a new key is made. New notes are kept, the old one is not opened, and what a peer seals for the
/// old pair is counted by a name of its own.
#[tokio::test]
async fn it_goes_on_with_a_new_key() {
    const SEALED_FOR_THE_OLD: &str = "content sealed for the lost key pair";
    let l = lost().await;
    let (store, b) = after(&l).await;
    let (bare, whole, ..) = note(&b, "WORDS AFTER THE LOSS", 3000).await;
    b.engine.put_edition2_statement(&whole, None).await.unwrap();
    assert_eq!(reads(&b, &bare, "WORDS AFTER THE LOSS").await, Ok(true));
    let old = reads(&b, &l.note, OLD).await;
    assert!(!matches!(old, Ok(true)), "the old one opened");
    assert_eq!(reads(&b, &l.chat, PUBLIC).await, Ok(true));

    // a peer gives the words of a note, sealed for this device
    let pair = store.load_or_init_content_kem_identity().await.unwrap();
    let new = (pair.x25519_pubkey_b64, pair.ml_kem_768_pubkey_b64);
    assert!(new != l.pair);
    let (bare, _, digest, plain) = note(&b, "WORDS FROM A PEER", 4000).await;
    b.engine.put_edition2_statement(&bare, None).await.unwrap();
    let row = RowId::of_statement(&bare).unwrap();
    let dek = [6; 32];
    let sealed_for = |(x, ml): &(String, String)| SealedDisclosure {
        digest,
        envelope: seal(&dek, &plain, Some(&digest)).unwrap().to_bytes(),
        wrap_algorithm: WRAP_ALGORITHM_V2.into(),
        wrapped_dek: wrap_dek_v2(x, ml, &dek).unwrap(),
    };
    let unsure = || b.engine.store_news().unwrap().records_lost.unwrap();
    let me = &b.pen.iss;
    // Other reads on the way are counted too. So the same is done with this name silent, and then not.
    let mut rose = vec![];
    for counted in [false, true, true] {
        if counted {
            store.for_tests().let_go_on(SEALED_FOR_THE_OLD);
        }
        let before = unsure();
        let given = [sealed_for(&l.pair)];
        let kept = b.engine.put_sealed_disclosures(me, &row, &given);
        let kept = kept.await.unwrap();
        assert!(matches!(kept, KeepSealed::NotOpened(_)), "{kept:?}");
        rose.push(unsure() - before);
    }
    assert_eq!(rose[1..], [rose[0] + 1; 2], "{rose:?}");
    let given = [sealed_for(&new)];
    let kept = b.engine.put_sealed_disclosures(me, &row, &given);
    let kept = kept.await.unwrap();
    assert!(matches!(kept, KeepSealed::Kept { .. }), "{kept:?}");
    assert_eq!(reads(&b, &bare, "WORDS FROM A PEER").await, Ok(true));

    // the old key comes back: the new one still counts
    assert!(!store.bring_back_content_master(&l.key).await.unwrap());
    assert_eq!(reads(&b, &bare, "WORDS FROM A PEER").await, Ok(true));
}

/// Where nothing was lost, no key can be put in the place of the one that is there or beside it.
#[tokio::test]
async fn no_key_is_brought_where_none_was_lost() {
    let folder = tempfile::tempdir().unwrap();
    let store = CegBackend::open(folder.path()).await.unwrap();
    let other = CegBackend::open_in_memory().await.unwrap();
    let other = other.load_or_init_content_master_row().await.unwrap();
    assert!(store.bring_back_content_master(&other).await.is_err());
    let own = store.load_or_init_content_master_row().await.unwrap();
    assert!(store.bring_back_content_master(&other).await.is_err());
    assert!(store.bring_back_content_master(&own).await.unwrap());
}
