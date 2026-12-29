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
use ciris_persist::federation::at_rest_cascade::ContentMasterRow;
use ciris_persist::federation::edition2::emit::sorted_map;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use cut_scene::*;
use door_cuts::*;
use erase_scene::*;
use std::cell::RefCell;
use std::rc::Rc;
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
    for (how, files) in both().await {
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
        for (how, files) in both().await {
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

/// A node with sealed words whose content key was lost with other records, and the copy that its host had of it. With `pair` the key
/// pair is gone too.
async fn without_its_key(
    seed: u8,
    statements: &[Vec<u8>],
    pair: bool,
) -> (SimFiles, ContentMasterRow) {
    use ciris_persist::federation::BlobStorage as _;
    let files = new_disk();
    let place = Named::new(&files);
    let engine = node(seed, &[])(place.address()).await;
    all_of(statements)(&engine).await;
    kem_of(&engine).await;
    let ciris_persist::BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store");
    };
    let copy = ceg.load_or_init_content_master_row().await.expect("a key");
    let gone = [("CONTENT_MASTER", true), ("CONTENT_KEM", pair)];
    for (space, _) in gone.iter().filter(|(_, gone)| *gone) {
        let tests = ceg.for_tests();
        assert!(tests.fact(space, &[0]).await.expect("a look").is_some());
        tests.delete_fact(space, &[0]).await.expect("gone");
    }
    drop(engine);
    let mut disk = files.disk();
    disk.0.insert("facts-lost".into(), Arc::new(vec![]));
    (SimFiles::from_disk(disk, true).deletes_are_safe(), copy)
}

/// The keys that the news calls missing.
fn missing(e: &Engine) -> Vec<&'static str> {
    let news = e.store_news().expect("this backend has news");
    news.keys_missing.iter().map(|m| m.what).collect()
}

/// The host orders new keys, or brings the old one back; a cut in the first, and then the second.
#[tokio::test]
async fn the_host_decides_about_a_lost_key() {
    let p = person(0xD8, M).await;
    let (_, shown) = note(&p, "words from before", 500).await;
    let id = row(&shown);
    let order: Door = Box::new(|e| {
        Box::pin(async move {
            let said = e.make_new_content_keys().await;
            assert_eq!(missing(e), Vec::<&str>::new(), "whatever a cut left");
            assert_eq!(kem_of(e).await, kem_of(e).await, "one pair");
            short(&said)
        })
    });
    // what the host is told at the start, and after something needed the pair, in each state that a cut leaves
    let told = Rc::new(RefCell::new(vec![]));
    let look: Door = {
        let told = told.clone();
        Box::new(move |e| {
            let told = told.clone();
            Box::pin(async move {
                let at_the_start = missing(e);
                let need = e.local_identity_aggregate(None, None).await;
                assert_eq!(need.is_err(), !missing(e).is_empty(), "the need says it");
                told.borrow_mut().push((at_the_start, missing(e)));
                String::new()
            })
        })
    };
    // and what comes of the old key then: whether it counts, and whether the old words are read
    let back = Rc::new(RefCell::new(vec![]));
    for pair in [false, true] {
        let statements = [p.record.clone(), shown.clone()];
        let (files, copy) = without_its_key(0xD8, &statements, pair).await;
        // the door goes on on its disk, so each has one of its own
        let another = SimFiles::from_disk(files.disk(), true).deletes_are_safe();
        let what = if pair {
            "both keys are"
        } else {
            "the master is"
        };
        let copy = Arc::new(copy);
        let heard = back.clone();
        let bring_back: Door = Box::new(move |e| {
            let (copy, heard) = (copy.clone(), heard.clone());
            Box::pin(async move {
                let said_so = e.bring_back_content_master(&copy).await.expect("taken");
                let read = e.row_payload_opened(&id).await;
                let read = format!("{read:?}").contains("words from before");
                let (left, new) = (missing(e), e.store_news().unwrap().new_keys.len());
                let said = format!(
                    "it counts: {said_so}, the old words: {read}, missing: {left:?}, new: {new}"
                );
                heard.borrow_mut().push((said_so, read));
                said
            })
        });
        let start = node(0xD8, &[]);
        let name = format!("new keys are ordered, {what} lost");
        cut(
            &name,
            &files,
            &start,
            &[],
            &order,
            &[("the old one", &bring_back), ("a look", &look)],
        )
        .await
        .is(&["make_new_content_keys", "make_new_content_keys"], &[]);
        let (master, kem) = ("the content master", "the content KEM identity");
        let both = if pair {
            vec![master, kem]
        } else {
            vec![master]
        };
        // KNOWN: with the new master written and the pair not, a start says nothing where an old pair is there, which no key
        // opens; the first need says it. To be turned round when the order is one write.
        let half = if pair { vec![kem] } else { vec![] };
        let expected = [(both.clone(), both), (half, vec![kem]), (vec![], vec![])];
        assert_eq!(told.take(), expected);
        // KNOWN: the old key counts only where nothing of the order was written
        assert_eq!(back.take(), [(true, true), (false, false), (false, false)]);
        let name = format!("the old key is brought back, {what} lost");
        cut(&name, &another, &start, &[], &bring_back, &[])
            .await
            .is(&["bring_back_content_master"], &[]);
        let back = back.take();
        assert!(back.iter().all(|b| *b == (true, true)), "{back:?}");
    }
}

/// A read of sealed words on a node that lost its content key says so, and makes nothing: that is the host's to decide.
#[tokio::test]
async fn a_read_makes_no_content_key() {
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
            let read = e.row_payload_opened(&id).await.map(|_| "words");
            let said = read.expect_err("nobody can open them").to_string();
            assert!(said.contains("the content master is missing"), "{said}");
            assert_eq!(missing(e), ["the content master"]);
            said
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
            let said = head.expect_err("nobody can read the vouch").to_string();
            assert!(said.contains("the content master is missing"), "{said}");
            said
        })
    });
    let (files, _) = without_its_key(0xD7, &[p.record.clone(), shown], false).await;
    cut(
        "sealed words are read",
        &files,
        &node(0xD7, &[]),
        &[],
        &open,
        &[],
    )
    .await
    .is(&[], &[]);
    let (files, _) = without_its_key(0xD7, &[p.record.clone(), room, vouch], false).await;
    cut(
        "a room's commits are asked for",
        &files,
        &node(0xD7, &[]),
        &[],
        &commit,
        &[],
    )
    .await
    .is(&[], &[]);
}
