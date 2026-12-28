//! CIRISPersist#1389 (step 2) — **what a takedown leaves of a chunked file**, on today's SQLite store.
//!
//! All of them. A takedown notice cites one digest, and the row has to name it. A chunked file's row names a stream and
//! its hidden name, and neither the manifest nor a chunk. So a notice that cites those is not carried out, and one that
//! cites the name takes the name away. The bytes stay until a withdrawal of the row is held. This test holds that answer;
//! it does not say that it is the right one. `design/ceg-store/step2/BLOBS.md`, section 4a.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::chunks::{plan_file, ManifestOutcome};
use ciris_persist::ask::produce::{
    file_row, found_room, takedown_notice, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, RoomVoice, TakedownNotice,
};
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

#[tokio::test]
async fn a_takedown_of_a_chunked_file_leaves_all_its_bytes() {
    let folder = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", folder.path().join("node.db").display());
    let node = person(0x61, &dsn).await;
    let author = person(0x62, "sqlite::memory:").await;
    let e = &node.engine;
    e.set_local_device_keys(Default::default()).await.unwrap(); // no key of the author here

    // the author's room, in which the author holds `takedown`
    let holder: &[&str] = &[author.pen.iss.as_str()];
    let founded = found_room(
        &author.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chunks",
            founders: &[Founder {
                key: author.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[("moderate", holder), ("takedown", holder)],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[7; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .unwrap();
    let founding = author.engine.sign_draft(&founded.draft).await.unwrap();
    let head = RowId::of_statement(&founding).unwrap().0;

    // a file of three chunks, each with a mark of its own
    let marks: Vec<Vec<u8>> = (0..3)
        .map(|n| format!("THE-CHUNK-WITH-NUMBER-{n} ").into_bytes())
        .collect();
    let chunk = |mark: &Vec<u8>| {
        mark.iter()
            .copied()
            .cycle()
            .take(20_000)
            .collect::<Vec<_>>()
    };
    let bytes: Vec<u8> = marks.iter().flat_map(chunk).collect();
    let stream = format!("file-{}", hex::encode([9; 32]));
    let plan = plan_file(&stream, &bytes, 20_000, None).unwrap();
    assert_eq!(plan.chunks.len(), 3);
    let sth = author
        .engine
        .sign_stream_sth(&stream, &plan.leaves(), 3)
        .await
        .unwrap();
    let public = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let file = file_row(
        &author.pen,
        FileAddress::Stream(&stream),
        plan.size,
        None,
        &public,
        &facts,
    )
    .unwrap();
    let name = file.disclosures.digests()[0];
    let file = author.engine.sign_draft(&file.draft).await.unwrap();
    let row = RowId::of_statement(&file).unwrap();
    for st in [&author.record, &founding, &file] {
        e.put_edition2_statement(st, None).await.unwrap();
    }
    let kept = e.put_file_manifest(&row, &plan.manifest, &sth).await;
    assert_eq!(kept.unwrap(), ManifestOutcome::Stored(plan.manifest_sha256));
    for (seq, bytes) in plan.chunks.iter().enumerate() {
        e.put_file_chunk(&row, seq as u64, bytes).await.unwrap();
    }
    let on_disk = || found_on_disk(folder.path(), &marks).len();
    assert!(on_disk() >= 3);

    let ids: Vec<[u8; 32]> = plan.leaves();
    let blobs = [&[plan.manifest_sha256], &ids[..]].concat();
    let notice = async |cites: &[u8; 32], at: u64| {
        let notice = takedown_notice(
            &author.pen,
            &TakedownNotice {
                // on this basis the bytes go at once
                legal_basis: "court_order",
                kind: GroupKind::Community,
                group: &founded.group,
                head: &head,
                content_row: &row.0,
                content_sha256: cites,
                content_holders: &[author.pen.iss.as_str()],
                claimant: &author.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "it has to go",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .unwrap();
        let notice = author.engine.sign_draft(&notice).await.unwrap();
        e.put_edition2_statement(&notice, None).await.unwrap();
        RowId::of_statement(&notice).unwrap()
    };

    // A notice that cites the file's manifest, or a chunk, is not carried out: the row names neither to it.
    for (n, cites) in blobs.iter().enumerate() {
        let refused = e
            .takedown_tombstone(&notice(cites, 3000 + n as u64).await)
            .await;
        let said = format!("{:?}", refused.unwrap_err());
        assert!(said.contains("takedown_unauthorised"), "{said}");
    }
    // One that cites the hidden name, the one digest the row does name, is carried out, and reaches the name only.
    let report = e.takedown_tombstone(&notice(&name, 3100).await).await;
    assert!(report.unwrap().tombstoned);

    assert_eq!(e.has_blobs(&blobs).await.unwrap(), [true; 4]);
    for (id, bytes) in ids.iter().zip(&plan.chunks) {
        assert_eq!(e.blob(id).await.unwrap().as_ref(), Some(bytes));
        assert_eq!(e.purge_withheld(id).await.unwrap(), None);
    }
    assert!(on_disk() >= 3, "all three marks are in a file");

    // The withdrawal of the row takes them all, at the door that admits it.
    let withdrawal = withdraw_chat(&author, &file, &head).await;
    e.put_edition2_statement(&withdrawal, None).await.unwrap();
    assert_eq!(e.has_blobs(&blobs).await.unwrap(), [false; 4]);
    assert_eq!(on_disk(), 0);
}
