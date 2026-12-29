//! CIRISPersist#1319 and #1389 (step 2) — **what a store takes on disk**, by `Engine::store_space`, on both stores.
//!
//! What is put has to show in the number, about as much as was put; and what is taken away has to show too: SQLite keeps
//! the room in its file and says so in `free_inside_bytes`, the new store deletes the file of the bytes.
#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::produce::{
    file_row, found_room, ContentFacts, FileAddress, FileBody, Founder, Founding, GroupKind,
    RoomVoice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::maintenance::StoreFootprint;
use ciris_persist::Engine;
use erase_scene::*;
use sha2::{Digest as _, Sha256};

const MB: u64 = 1 << 20;
const FILES: u64 = 6;
const CHATS: u64 = 120;
const TEXT: usize = 6000;

async fn space(node: &Engine) -> StoreFootprint {
    let space = node.store_space().await.unwrap().expect("this store says");
    let parts = space.database_bytes + space.wal_bytes + space.shm_bytes + space.temp_bytes;
    assert_eq!(space.total_bytes, parts, "{space:?}");
    space
}

/// Bytes that no store can make shorter.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![];
    for n in 0u64.. {
        if out.len() >= len {
            break;
        }
        out.extend(Sha256::digest(
            [seed.to_le_bytes(), n.to_le_bytes()].concat(),
        ));
    }
    out.truncate(len);
    out
}

async fn what_is_put_and_what_goes(address: &str, node: Engine) {
    let new_store = address.starts_with("ceg://") || cfg!(feature = "ceg-under-test");
    let author = person(0x72, "sqlite::memory:").await;
    node.set_local_device_keys(Default::default())
        .await
        .unwrap();
    let founded = found_room(
        &author.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "space",
            founders: &[Founder {
                key: author.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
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
    for st in [&author.record, &founding] {
        node.put_edition2_statement(st, None).await.unwrap();
    }

    // the bytes of files
    let before = space(&node).await;
    let mut rows = vec![];
    for n in 0..FILES {
        let bytes = noise(n, MB as usize);
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 2000 + n,
        };
        let body = FileBody::Public {
            format: "application/octet-stream",
            name: "f.bin",
            codec: None,
        };
        let address = FileAddress::Digest(&digest);
        let row = file_row(&author.pen, address, MB, None, &body, &facts).unwrap();
        let row = author.engine.sign_draft(&row.draft).await.unwrap();
        node.put_edition2_statement(&row, None).await.unwrap();
        let last = space(&node).await.total_bytes;
        let id = RowId::of_statement(&row).unwrap();
        node.put_file_bytes(&id, &bytes).await.unwrap();
        let grew = space(&node).await.total_bytes.saturating_sub(last);
        // SQLite may put a page of the log over an old one, so there only the sum is looked at
        assert!(!new_store || grew >= MB, "file {n}: {grew}");
        rows.push(row);
    }
    let files = space(&node).await;
    let grew = files.total_bytes - before.total_bytes;
    let most = if new_store { 2 * MB } else { 12 * MB };
    assert!(
        (FILES * MB..=FILES * MB + most).contains(&grew),
        "{FILES} MB of files: {grew}"
    );

    // statements
    let mut put = 0;
    for n in 0..CHATS {
        let text = hex::encode(noise(100 + n, TEXT / 2));
        let chat = chat_as(&author, &author.pen, &founded, &head, &text).await;
        let last = space(&node).await.total_bytes;
        node.put_edition2_statement(&chat, None).await.unwrap();
        let grew = space(&node).await.total_bytes.saturating_sub(last);
        // a put that has returned is in the number, and nothing has to be called before
        assert!(!new_store || grew >= chat.len() as u64, "row {n}: {grew}");
        put += chat.len() as u64;
    }
    let chats = space(&node).await;
    println!("{address}: {before:?}, files {files:?}, {put} bytes of statements {chats:?}");
    if new_store {
        let grew = chats.total_bytes - files.total_bytes;
        assert!((put..=put * 4).contains(&grew), "{put} of rows: {grew}");
    } else {
        // the -wal may shrink meanwhile
        let grew = chats.database_bytes + chats.wal_bytes - before.total_bytes;
        assert!(grew >= FILES * MB + put, "{put} of rows: {grew}");
    }

    // the files go, by the withdrawals of their rows
    for row in &rows {
        let withdrawal = withdraw_chat(&author, row, &head).await;
        node.put_edition2_statement(&withdrawal, None)
            .await
            .unwrap();
    }
    let after = space(&node).await;
    println!("{address}: withdrawn {after:?}");
    if new_store {
        let gone = chats.total_bytes.saturating_sub(after.total_bytes);
        assert!(gone >= FILES * MB - MB / 2, "{gone}");
        assert_eq!(after.free_inside_bytes, 0, "it cannot say");
    } else {
        let free = after.free_inside_bytes - chats.free_inside_bytes;
        assert!(free >= FILES * MB - MB / 2, "{free}");
    }
}

#[tokio::test]
async fn sqlite_says_what_it_takes() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("sqlite:///{}", folder.path().join("node.db").display());
    let node = person(0x71, &address).await.engine;
    what_is_put_and_what_goes(&address, node).await;
}

/// And after a close and an open it says the same, with nothing counted yet.
#[cfg(feature = "ceg")]
#[tokio::test]
async fn the_new_store_says_what_it_takes() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}", folder.path().join("store").display());
    let node = person(0x71, &address).await.engine;
    let first = space(&node).await;
    assert!(first.total_bytes > 0, "{first:?}");
    what_is_put_and_what_goes(&address, node).await;

    let mut all = 0;
    let mut folders = vec![folder.path().join("store")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            match entry.metadata().unwrap() {
                m if m.is_dir() => folders.push(entry.path()),
                m => all += m.len(),
            }
        }
    }
    let node = person(0x71, &address).await.engine;
    let open = space(&node).await;
    // an open and a close write a little to the index
    assert!(open.total_bytes.abs_diff(all) < MB, "{all} {open:?}");
}
