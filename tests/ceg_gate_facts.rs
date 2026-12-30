//! **Which of this device's own facts the gates read** (CIRISPersist#1389, step 3's `ROOMS.md`, 4.4). An answer of a gate is to say how
//! long it holds, so the store keeps a list of the facts that changed (`src/store/ceg/changed.rs`). Its table says of each kind of fact
//! whether a gate reads it. Here the gates are asked, and the store tells which kinds they read: none may be one of which the table says
//! that no gate does.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/door_cuts.rs"]
#[allow(unused_imports)]
mod door_cuts;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/file_scene.rs"]
mod file_scene;

use ciris_persist::ask::chunks::plan_file;
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, takedown_notice, ContentFacts, FileAddress, FileBody,
    Founder, Founding, GroupKind, RoomVoice, TakedownNotice,
};
use ciris_persist::ask::{audience, blobs};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::{BackendDispatch, Engine};
use erase_scene::*;
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet};

const M: &str = "ceg::memory:";

fn ceg(e: &Engine) -> &CegBackend {
    match e.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("another backend"),
    }
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(bytes).into()
}

fn link(to: &str) -> LinkFacts<String> {
    LinkFacts {
        attributed: Some(to.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: 50_000,
    }
}

/// The kinds of facts that each gate read, and the functions through which.
type Read = BTreeMap<&'static str, BTreeSet<(&'static str, &'static str)>>;

/// Every gate is asked about a row and these blobs, for the node itself and for a peer.
async fn ask(
    e: &Engine,
    me: &str,
    peer: &str,
    row: &RowId,
    stream: &str,
    all: &[[u8; 32]],
    read: &mut Read,
) {
    let ceg = ceg(e);
    let (me, peer) = (&me.to_owned(), &peer.to_owned());
    let l = &link(peer);
    let mut said = vec![];
    macro_rules! gate {
        ($name:literal, $asked:expr) => {{
            ceg.for_tests().watch();
            let answer = $asked.await;
            said.push(
                format!("{}: {:?}", $name, answer)
                    .chars()
                    .take(90)
                    .collect::<String>(),
            );
            let kinds = read.entry($name).or_default();
            for (function, all) in ceg.for_tests().facts_read() {
                kinds.extend(all.into_iter().map(|kind| (kind, function)));
            }
        }};
    }
    for sha in all {
        for to in [me, peer] {
            for held in [true, false] {
                gate!(
                    "may_offer_blob",
                    blobs::may_offer_blob(ceg, me, to, sha, l, held)
                );
                gate!(
                    "may_offer_file_blob",
                    e.may_offer_file_blob(me, to, stream, sha, l, held)
                );
            }
            gate!(
                "may_receive_blob",
                blobs::may_receive_blob(ceg, me, to, sha, l)
            );
            gate!(
                "may_receive_file_blob",
                e.may_receive_file_blob(me, to, stream, sha, l)
            );
            gate!("may_serve", blobs::may_serve(ceg, to, row, sha));
        }
    }
    gate!("file_holders", e.file_holders(me, row));
    gate!("owed_files", e.owed_files(me, None, 100, None));
    for to in [me, peer] {
        gate!("may_receive", audience::may_receive(ceg, row, to));
    }
    said.sort();
    said.dedup();
    println!("{}", said.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn every_kind_of_fact_that_a_gate_reads_is_in_the_table() {
    let mut read = Read::new();
    let a = &person(0xA1, M).await;
    let peer = person(0xA2, M).await;
    let (me, peer_key) = (a.pen.iss.clone(), peer.pen.iss.clone());
    let bytes: Vec<u8> = (0..12_500u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    for chunked in [false, true] {
        let f = file_scene::file(a, &bytes, chunked).await;
        let node = person(0xA3, M).await;
        let e = &node.engine;
        let stream = format!("file-{}", hex::encode([9; 32]));
        let mut all = vec![sha(&bytes), sha(b"nobody's")];
        if chunked {
            all = vec![
                f.plan.manifest_sha256,
                sha(&f.plan.chunks[0]),
                sha(&f.plan.chunks[2]),
                sha(b"nobody's"),
            ];
        }
        println!("== chunked: {chunked}: before anything is held");
        ask(e, &me, &peer_key, &f.id, &stream, &all, &mut read).await;
        put_all(e, &peer.record).await;
        for st in &f.known {
            put_all(e, st).await;
        }
        println!("== the row");
        ask(e, &me, &peer_key, &f.id, &stream, &all, &mut read).await;
        if chunked {
            let kept = e.put_file_manifest(&f.id, &f.plan.manifest, &f.sth).await;
            println!("{kept:?}");
            e.put_file_chunk(&f.id, 0, &f.plan.chunks[0])
                .await
                .expect("a chunk");
        } else {
            e.put_file_bytes(&f.id, &bytes).await.expect("bytes");
        }
        println!("== the bytes, or some");
        ask(e, &me, &peer_key, &f.id, &stream, &all, &mut read).await;
        put_all(e, &f.withdrawn).await;
        println!("== withdrawn");
        ask(e, &me, &peer_key, &f.id, &stream, &all, &mut read).await;
    }
    in_a_room_of_two(&mut read).await;

    // private words, sealed on the author's own node
    let (room, chat, _, _) = chat_in_room(a, a, "words of a room", 21).await;
    let row = RowId::of_statement(&chat).expect("a row");
    for st in [&a.record, &room, &chat] {
        put_all(&a.engine, st).await;
    }
    println!("== words, on the author's node");
    ask(
        &a.engine,
        &me,
        &peer_key,
        &row,
        "no stream",
        &[sha(&bytes)],
        &mut read,
    )
    .await;

    let mut not_told = BTreeSet::new();
    for (gate, kinds) in &read {
        println!("{gate}");
        for (kind, function) in kinds {
            println!("    {kind} by {function}");
        }
        not_told.extend(
            ceg(&a.engine)
                .for_tests()
                .not_told_of(kinds.iter().map(|(kind, _)| *kind)),
        );
    }
    // a scene that lets no gate look at anything would show nothing
    let kinds: BTreeSet<_> = read.values().flatten().map(|(kind, _)| *kind).collect();
    assert!(read.len() >= 8, "gates: {:?}", read.keys());
    assert!(kinds.len() >= 12, "kinds of facts: {kinds:?}");
    assert_eq!(
        not_told,
        BTreeSet::new(),
        "a gate reads these, and the table says that none does"
    );
}

/// A room of two, so that a gate says yes, waits for a receipt, and reads whose the bytes are. On the author's node.
async fn in_a_room_of_two(read: &mut Read) {
    let (a, b) = (person(0xB1, M).await, person(0xB2, M).await);
    let e = &a.engine;
    let (me, peer) = (a.pen.iss.clone(), b.pen.iss.clone());
    let founders = [&a, &b].map(|p| Founder {
        key: p.pen.iss.clone(),
        role: None,
    });
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "two",
            founders: &founders,
            duty_holders: &[("moderate", &[&me]), ("takedown", &[&me])],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[8; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("a room");
    let first = e.sign_draft(&founded.draft).await.expect("signed");
    let voice = further_voice(&first, &b.pen).expect("a voice");
    let second = b.engine.sign_draft(&voice).await.expect("signed");
    for st in [&a.record, &b.record, &first, &second] {
        put_all(e, st).await;
    }
    let head = RowId::of_statement(&first).expect("a row").0;
    let facts = |at| ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let bytes: Vec<u8> = b"A FILE OF TWO "
        .iter()
        .copied()
        .cycle()
        .take(50_000)
        .collect();
    let digest = format!("sha256:{}", hex::encode(sha(&bytes)));
    let stream = format!("file-{}", hex::encode([10; 32]));
    let plan = plan_file(&stream, &bytes, 20_000, None).expect("plan");
    let leaves = plan.leaves();
    let sth = e
        .sign_stream_sth(&stream, &leaves, leaves.len() as u64)
        .await
        .expect("a head");
    for (address, at) in [
        (FileAddress::Digest(&digest), 2000),
        (FileAddress::Stream(&stream), 2100),
    ] {
        let chunked = at == 2100;
        let row = file_row(&a.pen, address, bytes.len() as u64, None, &body, &facts(at))
            .expect("a file's row");
        let row = e.sign_draft(&row.draft).await.expect("signed");
        put_all(e, &row).await;
        let id = RowId::of_statement(&row).expect("a row");
        let all = if chunked {
            e.put_file_manifest(&id, &plan.manifest, &sth)
                .await
                .expect("the list");
            e.put_file_chunk(&id, 0, &plan.chunks[0])
                .await
                .expect("a chunk");
            vec![
                plan.manifest_sha256,
                sha(&plan.chunks[0]),
                sha(&plan.chunks[2]),
            ]
        } else {
            e.put_file_bytes(&id, &bytes).await.expect("bytes");
            vec![sha(&bytes)]
        };
        println!("== in a room of two, chunked: {chunked}");
        ask(e, &me, &peer, &id, &stream, &all, read).await;
        for (n, blob) in all.iter().take(2).enumerate() {
            let at = at + 10 + n as u64;
            let here = e.own_file_blob_receipt(
                &a.pen,
                &id,
                blob,
                CustodyState::Here,
                RoomVoice::Public,
                at,
            );
            // a file in one blob has its receipt since the bytes came
            if let Ok(here) = here.await {
                put_all(e, &e.sign_draft(&here).await.expect("signed")).await;
            }
        }
        println!("== with the node's receipts");
        ask(e, &me, &peer, &id, &stream, &all, read).await;
        let notice = takedown_notice(
            &a.pen,
            &TakedownNotice {
                legal_basis: "court_order",
                kind: GroupKind::Community,
                group: &founded.group,
                head: &head,
                content_row: &id.0,
                content_sha256: &all[0],
                content_holders: &[&me],
                claimant: &me,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "it has to go",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at + 50,
            },
        );
        let notice = e
            .sign_draft(&notice.expect("a notice"))
            .await
            .expect("signed");
        put_all(e, &notice).await;
        println!("== under a takedown");
        ask(e, &me, &peer, &id, &stream, &all, read).await;
        let act = RowId::of_statement(&notice).expect("a row");
        println!("== taken down: {:?}", e.takedown_tombstone(&act).await);
        ask(e, &me, &peer, &id, &stream, &all, read).await;
    }
}

async fn put_all(e: &Engine, statement: &[u8]) {
    e.put_edition2_statement(statement, None)
        .await
        .expect("held");
}
