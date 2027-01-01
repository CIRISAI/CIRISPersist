//! **The proofs of voices outlive the index** (CIRISPersist#1389, `ROWS.md`). What a held statement was proven to be rests on what was
//! held then, so a proof made anew need not come out the same. SQLite keeps the proofs in a table. The new store's index is a cache, so there
//! they are facts, and an index that is lost changes no answer.
#![cfg(all(feature = "ceg", feature = "test-anchor"))]

#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::person::person_directory;
use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::ask::rows::{forget_kept_for_tests, load_row};
use ciris_persist::federation::edition2::emit::{
    draft_row, key_record_end, key_record_payload, refs_target, with_member,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, Engine};
use ed25519_dalek::SigningKey;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use world::{person, sign, Person};

/// The node's engine over the store in this folder.
async fn open(address: &str) -> Engine {
    let seed = [7; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ceg-proofs").expect("a key");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "ceg-proofs".into(),
        Some(Arc::new(mldsa)),
        Some("ceg-proofs".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer, address).await;
    engine.expect("the store opens")
}

/// The record of `new` as the successor of `old`: the new key's own statement, and the old key's voice over it.
async fn rotation(old: &Person, new: &Person, at: u64) -> [Vec<u8>; 2] {
    let iss = &old.pen.iss;
    let end = key_record_end(&["user"], at, None);
    let payload = key_record_payload(&new.key, &["user"], iss, at, end, None).expect("a payload");
    let record = RowId::of_statement(&old.record).expect("a row id");
    let payload = with_member(payload, "refs", refs_target(&record.0)).expect("refs");
    let (kid, sub) = (&new.pen.kid, &new.pen.iss);
    let d = draft_row(kid, iss, sub, "scores", "key:record", &payload).expect("a draft");
    let own = sign(new, &d).await;
    let pen = Pen {
        kid: old.pen.kid,
        iss: iss.clone(),
    };
    let voice = further_voice(&own, &pen).expect("a voice");
    [sign(old, &voice).await, own]
}

/// What the node says of the two successors: whether each one's record is a row, and what its directory has.
async fn answers(engine: &Engine, of: [(&RowId, &Person); 2]) -> Vec<String> {
    let dir = engine.federation_directory();
    let mut said = vec![];
    for (row, who) in of {
        said.push(format!("{:?}", load_row(dir.as_ref(), row).await));
        let known = person_directory(dir.as_ref(), &who.pen.iss).await;
        said.push(format!("{:?}", known.map(|d| d.key_record)));
    }
    said
}

/// Both rotations come, the first of these first, and are read after each statement. Then `lose`, with nobody at the store.
/// What was said before and after, and whether the one that came first was a row.
async fn before_and_after(address: &str, lose: impl FnOnce() + Send) -> (Vec<String>, Vec<String>) {
    let m = "sqlite::memory:";
    let (old, one, two) = (person(m).await, person(m).await, person(m).await);
    let (first, second) = (
        rotation(&old, &one, 1_000).await,
        rotation(&old, &two, 2_000).await,
    );
    let [a, b] = [&first, &second].map(|r| RowId::of_statement(&r[1]).expect("a row id"));
    let of = [(&a, &one), (&b, &two)];

    let engine = open(address).await;
    for st in [&old.record].into_iter().chain(&first).chain(&second) {
        engine.put_edition2_statement(st, None).await.expect("held");
        answers(&engine, of).await;
    }
    let before = answers(&engine, of).await;
    drop(engine);
    forget_kept_for_tests();
    lose();
    let engine = open(address).await;
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("another backend");
    };
    let mended = ceg.news().mended;
    assert!(
        mended.iter().any(|m| m.what == "the index"),
        "it was not lost: {mended:?}"
    );
    let after = answers(&engine, of).await;
    forget_kept_for_tests();
    (before, after)
}

/// A debug build's frames of the door and of a producer are too large for a test's own thread.
fn on_a_big_stack(f: impl Future<Output = ()> + Send + 'static) {
    let run = || {
        let mut runtime = tokio::runtime::Builder::new_multi_thread();
        let runtime = runtime.enable_all().thread_stack_size(64 << 20).build();
        runtime.expect("a runtime").block_on(f);
    };
    let thread = std::thread::Builder::new().stack_size(256 << 20).spawn(run);
    thread.expect("a thread").join().expect("the test's body");
}

fn index_of(folder: &Path) -> std::path::PathBuf {
    folder.join("index")
}

#[test]
fn a_lost_index_changes_no_answer() {
    on_a_big_stack(async {
        let folder = tempfile::tempdir().expect("a folder");
        let at = folder.path().join("store");
        let (before, after) = before_and_after(&format!("ceg://{}", at.display()), || {
            std::fs::remove_file(index_of(&at)).expect("the index goes");
        })
        .await;
        // else the scene shows nothing
        assert!(before[0].starts_with("Ok(Row("), "{}", before[0]);
        assert!(before[2].starts_with("Ok(NotPresentable"), "{}", before[2]);
        assert_eq!(before, after);
    });
}
