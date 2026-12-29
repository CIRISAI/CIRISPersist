//! A file's row in a room and what goes with it, for the tests that cut a door.
#![allow(dead_code)]

use super::erase_scene::*;
use ciris_persist::ask::chunks::{plan_file, PlannedFile};
use ciris_persist::ask::produce::{
    file_row, ContentFacts, FileAddress, FileBody, GroupKind, RoomVoice,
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
