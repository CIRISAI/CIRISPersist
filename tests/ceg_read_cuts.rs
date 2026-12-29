//! The power goes while a door is asked that only reads, and that writes on its way (CIRISPersist#1389,
//! `design/ceg-store/step2/CUTS.md`): there a cut is least expected.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/cut_scene.rs"]
mod cut_scene;
#[path = "common/door_cuts.rs"]
mod door_cuts;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ceg_store::sim::SimFiles;
use ciris_persist::federation::edition2::emit::sorted_map;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use cut_scene::*;
use door_cuts::*;
use erase_scene::*;
use std::sync::Arc;

/// The history of the accord, on a node that holds a halt which it never judged.
#[tokio::test]
async fn the_history_of_the_accord() {
    use ciris_persist::federation::edition2::fixture_genesis::{self as fixture, FAMILY_KEY_ID};
    use ciris_persist::federation::edition2::{genesis, halt::FAMILY_CONSTITUTIONAL};
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    genesis::add_test_attestation_root(fixture::mock_attestation_root_der());
    let rooted: Start = Box::new(|address| {
        Box::pin(async move {
            let engine = Engine::with_signer_test_genesis(signer(0xD4), &address).await;
            engine.expect("a node")
        })
    });
    let bundle = fixture::bundle_v2();
    let (key, iss) = (bundle.holder_key(0), bundle.holder_identity_ref(0));
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let halt = sorted_map(vec![
        (t("accord_root"), t(FAMILY_KEY_ID)),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(iss)),
        (t("invocation_id"), t("read-cuts")),
        (t("nonce"), Value::Bytes(vec![7; 32])),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ]);
    let halt = ciris_verify_core::edition2::sign_row_statement(
        &key,
        iss,
        FAMILY_KEY_ID,
        "scores",
        FAMILY_CONSTITUTIONAL,
        &halt,
        vec![],
    )
    .expect("signed");
    let id = row(&halt);
    let read: Door = Box::new(move |e| {
        Box::pin(async move {
            let events = e.accord_history(0).await.expect("the history");
            let it = events.iter().find(|e| e.row == id).expect("the halt");
            assert!(it.in_force_here, "whatever a cut left, the read says it");
            "in force".into()
        })
    });
    for (how, files) in both() {
        cut(
            &format!("the history{how}"),
            &files,
            &rooted,
            &[&held_only(std::slice::from_ref(&halt))],
            &read,
            &[],
        )
        .await
        .is(&["set_active_halt"], &[]);
    }
}

/// What a device wrote in a room is held before the record that proves the device, so its hidden words wait in memory. Then the
/// record is there, and nobody has looked again: the next read of the row does all that follows an admission.
#[tokio::test]
async fn a_read_carries_out_an_admission() {
    let (p, d) = (person(0xD5, M).await, person(0xD6, M).await);
    let rows = added(&p, &d, 600, None).await;
    let proof = held_only(&rows[1..2]);
    let (room, _, head, founded) = chat_in_room(&p, &p, "a room", 13).await;
    let shown = chat_as(&d, &pen_of(&d, &p), &founded, &head, "THE-WORDS").await;
    let known = all_of(&[rows[0].clone(), rows[2].clone(), rows[3].clone(), room]);
    let has_row = puts(&[&shown]);
    let (id, me) = (row(&shown), p.pen.iss.clone());
    let statement = ciris_persist::ask::rows::decode_statement(&shown).expect("a row");
    let statement = statement.statement_id;
    // what the reader is given has the words, or not
    let given = |said: String| match said.contains(&hex::encode("THE-WORDS")) {
        true => "with the words".to_owned(),
        false => format!("WITHOUT: {said}"),
    };
    let to = me.clone();
    let fetch: Door = Box::new(move |e| {
        let to = to.clone();
        Box::pin(async move {
            use ciris_persist::ask::disclosures::Fetched;
            match e.fetch_disclosures(&to, &id).await.expect("asked") {
                Fetched::Disclosed(set) => given(hex::encode(set.disclosures.concat())),
                other => given(short(&other)),
            }
        })
    });
    let to = me.clone();
    let send: Door = Box::new(move |e| {
        let to = to.clone();
        Box::pin(async move {
            let sent = e.statement_for_peer(&to, &id).await.expect("asked");
            given(hex::encode(sent.expect("the row")))
        })
    });
    let to = me;
    let send_it: Door = Box::new(move |e| {
        let to = to.clone();
        Box::pin(async move {
            let sent = e.statement_for_peer_by_statement(&to, &statement).await;
            given(hex::encode(sent.expect("asked").expect("the row")))
        })
    });
    for (name, door) in [
        ("fetch_disclosures", &fetch),
        ("statement_for_peer", &send),
        ("statement_for_peer_by_statement", &send_it),
    ] {
        for (how, files) in both() {
            cut(
                &format!("{name}{how}"),
                &files,
                &node(0xD5, &[]),
                &[&known, &has_row, &proof],
                door,
                &[("the row again", &has_row)],
            )
            .await
            // a start forgets what waited: the row has to come again. Till then the read says that there are no words
            .is(&["store_planned_blob", "note_blob_received"], &[]);
        }
    }
}

/// A node with sealed words whose content key was lost with other records.
async fn without_its_key(seed: u8, statements: &[Vec<u8>]) -> SimFiles {
    let files = new_disk();
    let place = Named::new(&files);
    let engine = node(seed, &[])(place.address()).await;
    all_of(statements)(&engine).await;
    let ciris_persist::BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store");
    };
    let tests = ceg.for_tests();
    let key = tests.fact("CONTENT_MASTER", &[0]).await.expect("a look");
    assert!(key.is_some(), "it has sealed words");
    tests
        .delete_fact("CONTENT_MASTER", &[0])
        .await
        .expect("gone");
    drop(engine);
    let mut disk = files.disk();
    disk.0.insert("facts-lost".into(), Arc::new(vec![]));
    SimFiles::from_disk(disk, true).deletes_are_safe()
}

/// A read of sealed words on a node that lost its content key makes a new one.
#[tokio::test]
async fn a_read_makes_the_content_key() {
    use ciris_persist::ask::mls::{MlsGroup, Trees};
    use ciris_persist::ask::produce::mls::{leaf_vouch, LeafVouchFacts, VouchPlacement};
    use ciris_persist::ask::produce::RoomVoice;
    use ciris_persist::federation::erasable::with_disclosures;
    let p = person(0xD7, M).await;
    let (_, shown) = note(&p, "words from before", 500).await;
    let (room, _, _, founded) = chat_in_room(&p, &p, "a room", 13).await;
    let vouch = leaf_vouch(
        &p.pen,
        &LeafVouchFacts {
            suite: 77,
            rooms: &[(&[0x11; 32][..], &founded.group)],
            valid_from_ms: 500,
            valid_until_ms: 500 + 864_000_000,
            placement: VouchPlacement::SelfCollective,
            voice: RoomVoice::Public,
            asserted_at_ms: 2000,
        },
    )
    .expect("a vouch");
    let signed = p.engine.sign_draft(&vouch.draft).await.expect("signed");
    let vouch = with_disclosures(&signed, &vouch.disclosures.disclosures).expect("presented");
    let id = row(&shown);
    let open: Door = Box::new(move |e| {
        Box::pin(async move {
            // the new key does not open them, and the read is an error
            let read = e.row_payload_opened(&id).await;
            assert!(read.is_err(), "{read:?}");
            short(&read)
        })
    });
    let group = ciris_persist::ask::seats::group_id32(&founded.group).expect("a group");
    let me = p.pen.iss.clone();
    let commit: Door = Box::new(move |e| {
        let me = [me.clone()];
        Box::pin(async move {
            let chat = MlsGroup::Chat { gen: 0 };
            let head = e.mls_commit_head(&group, &me, chat, Trees::Unstated);
            let head = head.await.map(|_| "a head");
            assert!(head.is_err(), "{head:?}");
            short(&head)
        })
    });
    let files = without_its_key(0xD7, &[p.record.clone(), shown]).await;
    cut(
        "sealed words are read",
        &files,
        &node(0xD7, &[]),
        &[],
        &open,
        &[],
    )
    .await
    .is(&["load_or_init_content_master_row"], &[]);
    let files = without_its_key(0xD7, &[p.record.clone(), room, vouch]).await;
    cut(
        "a room's commits are asked for",
        &files,
        &node(0xD7, &[]),
        &[],
        &commit,
        &[],
    )
    .await
    .is(&["load_or_init_content_master_row"], &[]);
}
