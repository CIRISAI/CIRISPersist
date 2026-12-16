//! A withdrawal that arrives BEFORE the list row that makes its device speak
//! for its person carries nothing out; when the list row lands the file's
//! bytes are cut, without any other event. P has D1, D2 is its third key: D2's
//! add lands only with D1's assent, which arrives last. The store that reads
//! signs none of the rows. Both backends.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::produce::{
    claim_withdraw, file_row, found_room, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, Pen, RoomVoice,
};
use ciris_persist::federation::edition2::names::RowId;
use sha2::Digest as _;
use uw::*;

async fn carry(from: &Person, to: &ciris_persist::Engine, ids: &[RowId]) {
    let dir = from.engine.federation_directory();
    for id in ids {
        for st in dir.edition2_voices(id).await.expect("voices") {
            put(to, &st, "a carried row").await;
        }
    }
}

async fn late_withdrawal(dsn: &str) {
    let w = roster_world("sqlite::memory:").await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let yes = put(&w.a.engine, &yes, "D1 assents to D2").await;
    let reader = person(dsn).await.engine;
    let a_rec = RowId::of_statement(&w.a.record).unwrap();
    let d1_rec = RowId::of_statement(&w.b_record).unwrap();
    let d2_rec = RowId::of_statement(&w.d2_record).unwrap();
    carry(&w.a, &reader, &[a_rec, d1_rec, w.d1_add]).await;

    // A's room and one file of A's with its bytes beside it, held by the
    // reader.
    let a = &w.a;
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a late list",
            founders: &[Founder {
                key: a.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 3_000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    put(&a.engine, &fa, "the room").await;
    let head = put(&reader, &fa, "the room").await;
    let mut bytes = fresh().to_vec();
    bytes.resize(64 * 1024, b'.');
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let d = file_row(
        &a.pen,
        FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
        bytes.len() as u64,
        None,
        &FileBody::Public {
            format: "application/octet-stream",
            name: "a file",
            codec: None,
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 4_000,
        },
    )
    .expect("file row");
    let fst = a.engine.sign_blind_draft(&d).await.expect("signs");
    put(&a.engine, &fst, "A's file").await;
    let fid = put(&reader, &fst, "A's file").await;
    reader
        .put_file_bytes(&fid, &bytes)
        .await
        .expect("the bytes are kept");

    // D2 withdraws the file as A, naming A's add of D2 as its head. D2's list
    // is not held yet.
    let pen = Pen {
        kid: w.d2.pen.kid,
        iss: a.pen.iss.clone(),
    };
    let wd = claim_withdraw(&pen, &fst, Some(&w.prop.0), 6_000).expect("withdraw draft");
    put(&reader, &sign(&w.d2, &wd).await, "D2 withdraws the file").await;
    assert!(
        reader.file_bytes(&sha).await.expect("read").is_some(),
        "D2's list is not held: the bytes stay"
    );
    // D2's rows arrive, its add before the assent that completes it.
    let dir = reader.federation_directory();
    let trace = |what: &'static str| {
        let dir = dir.clone();
        let d2 = w.d2.pen.iss.clone();
        async move {
            println!(
                "TRACE {what}: person_of_key(D2) = {:?}; retries {}",
                ciris_persist::ask::seats::person_of_key(dir.as_ref(), &d2).await,
                ciris_persist::ask::counters::counters().late_list_retries
            );
        }
    };
    trace("before D2's rows").await;
    carry(&w.a, &reader, &[d2_rec, w.prop]).await;
    trace("after D2's record and add").await;
    assert!(
        reader.file_bytes(&sha).await.expect("read").is_some(),
        "the add alone does not complete the list: the bytes stay"
    );
    carry(&w.a, &reader, &[yes]).await;
    trace("after the assent").await;
    {
        use ciris_persist::ask::rows::{load_row, Loaded};
        if let Ok(Loaded::Row(r)) = load_row(dir.as_ref(), &fid).await {
            println!(
                "TRACE withdrawn_held(file) = {:?}",
                ciris_persist::ask::withdrawals::withdrawn_held(dir.as_ref(), &r).await
            );
        }
    }
    assert!(
        reader.file_bytes(&sha).await.expect("read").is_none(),
        "the assent landed last: the bytes are cut, with no other event"
    );
}

both!(
    sqlite_a_withdrawal_waits_for_the_list_that_lands_last,
    postgres_a_withdrawal_waits_for_the_list_that_lands_last,
    late_withdrawal
);
