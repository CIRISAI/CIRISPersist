//! A file's row in a room and what goes with it, for the tests that cut a door.
#![allow(dead_code)]

use super::erase_scene::*;
use ciris_persist::ask::chunks::{plan_file, PlannedFile};
use ciris_persist::ask::produce::{
    file_row, found_room, takedown_notice, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, RoomVoice, TakedownNotice,
};
use ciris_persist::federation::edition2::names::RowId;
use sha2::Digest as _;
use std::sync::Arc;

/// The bytes of a blob come in steps, and `meanwhile` happens after the last step and before the end. What the door says.
#[cfg(feature = "ceg-under-test")]
pub fn comes_while(
    id: RowId,
    blob: Vec<u8>,
    meanwhile: super::door_cuts::Door,
) -> super::door_cuts::Door {
    use ciris_persist::engine::piece_doors::Begun;
    let meanwhile = std::rc::Rc::new(meanwhile);
    Box::new(move |e| {
        let (blob, meanwhile) = (blob.clone(), meanwhile.clone());
        Box::pin(async move {
            let sha: [u8; 32] = sha2::Sha256::digest(&blob).into();
            let begun = e.begin_blob(&id, &sha, blob.len() as u64).await;
            let said = match begun {
                Ok(Begun::Receiver(mut r)) => {
                    let _ = r.write(&blob).await.expect("taken");
                    meanwhile(e).await;
                    format!("the end: {:?}", r.finish().await)
                }
                other => {
                    meanwhile(e).await;
                    format!("the beginning: {other:?}")
                }
            };
            said.chars().take(90).collect()
        })
    })
}

/// Nothing happens.
#[cfg(feature = "ceg-under-test")]
pub fn nothing() -> super::door_cuts::Door {
    Box::new(|_| Box::pin(async { String::new() }))
}

/// A file's row in a room, and the author's withdrawal of it.
pub async fn file(a: &Person, bytes: &[u8], chunked: bool) -> FileScene {
    let (room, _, head, founded) = chat_in_room(a, a, "the room", 14).await;
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2500,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)));
    let stream = format!("file-{}", hex::encode([9; 32]));
    let plan = plan_file(&stream, bytes, 20_000, None).expect("plan");
    let address = if chunked {
        FileAddress::Stream(&stream)
    } else {
        FileAddress::Digest(&digest)
    };
    let drafted =
        file_row(&a.pen, address, bytes.len() as u64, None, &body, &facts).expect("a file's row");
    let row = a.engine.sign_draft(&drafted.draft).await.expect("signed");
    let sth = a
        .engine
        .sign_stream_sth(&stream, &plan.leaves(), plan.chunks.len() as u64)
        .await
        .expect("a head");
    let withdrawn = withdraw_chat(a, &row, &head).await;
    FileScene {
        known: vec![a.record.clone(), room, row.clone()],
        withdrawn,
        id: RowId::of_statement(&row).expect("a row"),
        plan: Arc::new(plan),
        sth: Arc::new(sth),
    }
}

pub struct FileScene {
    /// The author's record, the room and the file's row.
    pub known: Vec<Vec<u8>>,
    /// The withdrawal itself.
    pub withdrawn: Vec<u8>,
    pub id: RowId,
    pub plan: Arc<PlannedFile>,
    pub sth: Arc<ciris_verify_core::transparency::SignedTreeHead>,
}

/// A file in a room, and the notice of who may take it down.
pub struct TakedownScene {
    /// The author's record, the room, the file's row and the notice.
    pub known: Vec<Vec<u8>>,
    pub id: RowId,
    /// The notice's row.
    pub act: RowId,
}

pub async fn takedown(a: &Person, bytes: &[u8]) -> TakedownScene {
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a room",
            founders: &[Founder {
                key: a.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[("moderate", &[&a.pen.iss]), ("takedown", &[&a.pen.iss])],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[7; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("a room");
    let room = a.engine.sign_draft(&founded.draft).await.expect("signed");
    let head = RowId::of_statement(&room).expect("a row").0;
    let sha: [u8; 32] = sha2::Sha256::digest(bytes).into();
    let digest = format!("sha256:{}", hex::encode(sha));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2500,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let drafted = file_row(
        &a.pen,
        FileAddress::Digest(&digest),
        bytes.len() as u64,
        None,
        &body,
        &facts,
    );
    let row = a
        .engine
        .sign_draft(&drafted.expect("a file's row").draft)
        .await
        .expect("signed");
    let id = RowId::of_statement(&row).expect("a row");
    let me = a.pen.iss.as_str();
    let notice = takedown_notice(
        &a.pen,
        &TakedownNotice {
            legal_basis: "court_order",
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            content_row: &id.0,
            content_sha256: &sha,
            content_holders: &[me],
            claimant: me,
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "it has to go",
            counter_notice_channel: None,
            expires_at_ms: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("a notice");
    let notice = a.engine.sign_draft(&notice).await.expect("signed");
    let act = RowId::of_statement(&notice).expect("a row");
    TakedownScene {
        known: vec![a.record.clone(), room, row, notice],
        id,
        act,
    }
}
