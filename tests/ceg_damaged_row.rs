//! Bytes that two rows name, where one of the two is damaged and the other is withdrawn (CIRISPersist#1389, `ROWS.md`,
//! section 16). For every reader the damaged row is gone. Its bytes must stay all the same: once a peer offers the statement
//! again the row is back, and its bytes would be gone for good.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::produce::{
    file_row, ContentFacts, FileAddress, FileBody, GroupKind, RoomVoice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::{erasable, BlobStorage, FederationDirectory};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::{BackendDispatch, Engine};
use ciris_verify_core::cde::{self, Value};
use erase_scene::*;
use sha2::Digest as _;

const M: &str = "ceg::memory:";

fn ceg(e: &Engine) -> &CegBackend {
    match e.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("another backend"),
    }
}

fn payload(statement: &[u8]) -> Value {
    let Value::Tag(18, inner) = cde::decode(statement).unwrap() else {
        panic!("no statement")
    };
    let parts = inner.as_array().unwrap().to_vec();
    cde::decode(parts[2].as_bytes().unwrap()).unwrap()
}

/// `to` with the unsigned header of `from`, where the words of its hidden members are.
fn with_the_words_of(from: &[u8], to: &[u8]) -> Vec<u8> {
    let parts = |st: &[u8]| {
        let Value::Tag(18, inner) = cde::decode(st).unwrap() else {
            panic!("no statement")
        };
        inner.as_array().unwrap().to_vec()
    };
    let mut row = parts(to);
    row[1] = parts(from)[1].clone();
    cde::encode(&Value::Tag(18, Box::new(Value::Array(row))))
}

struct Scene {
    author: Person,
    node: Person,
    group: String,
    head: [u8; 32],
    /// A message of the author with hidden words, not yet offered.
    message: Vec<u8>,
}

async fn scene() -> Scene {
    let (author, node) = (person(0xA1, M).await, person(0xA2, M).await);
    let (room, message, head, founded) = chat_in_room(&author, &author, "THE-WORDS", 21).await;
    node.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("no key of the author is this node's");
    let s = Scene {
        author,
        node,
        group: founded.group,
        head,
        message,
    };
    s.offer(&s.author.record).await;
    s.offer(&room).await;
    s
}

impl Scene {
    async fn offer(&self, statement: &[u8]) -> RowId {
        let put = self
            .node
            .engine
            .put_edition2_statement(statement, None)
            .await;
        put.expect("held");
        RowId::of_statement(statement).unwrap()
    }

    fn facts(&self, at: u64) -> ContentFacts<'_> {
        ContentFacts {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }

    /// A file row of the author that states this digest.
    async fn file(&self, digest: &[u8; 32], len: usize, at: u64) -> Vec<u8> {
        self.file_of(&self.author, digest, len, at).await
    }

    /// The same by somebody else.
    async fn file_of(&self, by: &Person, digest: &[u8; 32], len: usize, at: u64) -> Vec<u8> {
        let body = FileBody::Public {
            format: "application/octet-stream",
            name: "f.bin",
            codec: None,
        };
        let address = format!("sha256:{}", hex::encode(digest));
        let address = FileAddress::Digest(&address);
        let facts = self.facts(at);
        let row = file_row(&by.pen, address, len as u64, None, &body, &facts);
        let draft = row.expect("a file row").draft;
        by.engine.sign_draft(&draft).await.expect("signed")
    }

    async fn withdraw(&self, statement: &[u8]) {
        let w = withdraw_chat(&self.author, statement, &self.head).await;
        self.offer(&w).await;
    }

    async fn has(&self, digest: &[u8; 32]) -> bool {
        BlobStorage::has_blob(ceg(&self.node.engine), digest)
            .await
            .unwrap()
    }

    async fn damage(&self, row: &RowId) {
        let tests = ceg(&self.node.engine).for_tests();
        assert_eq!(tests.damage_row(&row.0).await.unwrap(), 1);
    }

    /// Else the scene is the one with a whole row, and shows nothing. Asked at its end, for before that nobody has met the damage.
    async fn was_damaged(&self, row: &RowId) {
        let voices = ceg(&self.node.engine).edition2_voices(row).await;
        assert!(voices.unwrap().is_empty(), "it can still be read");
    }
}

/// What is with the second row when the first is withdrawn.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Second {
    Whole,
    Damaged,
    /// It never was.
    None,
}
use Second::{Damaged, None as Never, Whole};

/// Two files of the author with the same bytes.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_a_damaged_row_names_stays() {
    let bytes = b"THE SAME FILE TWICE".repeat(1_200);
    let digest: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    for second in [Whole, Damaged, Never] {
        let s = scene().await;
        let (one, two) = (
            s.file(&digest, bytes.len(), 2500).await,
            s.file(&digest, bytes.len(), 2600).await,
        );
        for (n, row) in [&one, &two].into_iter().enumerate() {
            if n == 0 || second != Never {
                let id = s.offer(row).await;
                let put = s.node.engine.put_file_bytes(&id, &bytes).await;
                put.expect("the bytes");
            }
        }
        assert!(s.has(&digest).await);
        if second == Damaged {
            s.damage(&RowId::of_statement(&two).unwrap()).await;
        }
        s.withdraw(&one).await;
        println!("FILE {second:?}: held {}", s.has(&digest).await);
        assert_eq!(s.has(&digest).await, second != Never, "{second:?}");
        if second == Damaged {
            s.was_damaged(&RowId::of_statement(&two).unwrap()).await;
        }
    }
}

/// The damaged row is of somebody else, and this node only passes it on: it has the row, and the bytes never came under it.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_a_strangers_damaged_row_names_stays() {
    let bytes = b"A FILE OF TWO PEOPLE".repeat(1_200);
    let digest: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    for second in [Whole, Damaged, Never] {
        let s = scene().await;
        let stranger = person(0xA3, M).await;
        s.offer(&stranger.record).await;
        let one = s.file(&digest, bytes.len(), 2500).await;
        let id = s.offer(&one).await;
        let put = s.node.engine.put_file_bytes(&id, &bytes).await;
        put.expect("the bytes");
        let mut hurt = None;
        if second != Never {
            let two = s.file_of(&stranger, &digest, bytes.len(), 2600).await;
            let two = s.offer(&two).await;
            let came = ceg(&s.node.engine).blob_received_under(&digest).await;
            assert_eq!(came.unwrap(), [id], "nothing came under the second");
            if second == Damaged {
                s.damage(&two).await;
                hurt = Some(two);
            }
        }
        s.withdraw(&one).await;
        println!("STRANGER {second:?}: held {}", s.has(&digest).await);
        assert_eq!(s.has(&digest).await, second != Never, "{second:?}");
        if let Some(two) = hurt {
            s.was_damaged(&two).await;
        }
    }
}

/// The hidden words of a message, and a file row that states their digest: anybody who sees the message can write one.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_of_a_damaged_message_stay() {
    for second in [Whole, Damaged] {
        let s = scene().await;
        let message = s.offer(&s.message).await;
        let mut words = vec![];
        for d in erasable::digests(&payload(&s.message)) {
            if s.has(&d).await {
                words.push(d);
            }
        }
        assert!(!words.is_empty(), "the words came with the message");
        let mut files = vec![];
        for (n, d) in words.iter().enumerate() {
            let file = s.file(d, 20_000, 2500 + n as u64).await;
            s.offer(&file).await;
            files.push(file);
        }
        if second == Damaged {
            s.damage(&message).await;
        }
        for file in &files {
            s.withdraw(file).await;
        }
        for d in &words {
            println!("WORDS {second:?}: held {}", s.has(d).await);
            assert!(s.has(d).await, "{second:?}");
        }
        if second == Damaged {
            s.was_damaged(&message).await;
        }
    }
}

/// Two messages with the same hidden words, the first withdrawn by its author.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_of_two_messages() {
    for second in [Whole, Damaged, Never] {
        let s = scene().await;
        let Value::Map(mut again) = payload(&s.message) else {
            panic!("a map")
        };
        for (k, v) in &mut again {
            if k.as_text() == Some("asserted_at") {
                *v = Value::Uint(2700);
            }
        }
        let decoded = ciris_persist::ask::rows::decode_statement(&s.message).unwrap();
        let draft = ciris_persist::federation::edition2::emit::draft_row(
            &s.author.pen.kid,
            &s.author.pen.iss,
            &decoded.sub,
            "scores",
            &decoded.family,
            &Value::Map(again),
        );
        let signed = s.author.engine.sign_draft(&draft.unwrap()).await.unwrap();
        let two = with_the_words_of(&s.message, &signed);
        s.offer(&s.message).await;
        let mut words = vec![];
        for d in erasable::digests(&payload(&s.message)) {
            if s.has(&d).await {
                words.push(d);
            }
        }
        assert!(!words.is_empty());
        let mut hurt = None;
        if second != Never {
            let id = s.offer(&two).await;
            if second == Damaged {
                s.damage(&id).await;
                hurt = Some(id);
            }
        }
        s.withdraw(&s.message).await;
        for d in &words {
            println!("MESSAGES {second:?}: held {}", s.has(d).await);
            assert_eq!(s.has(d).await, second != Never, "{second:?}");
        }
        if let Some(id) = hurt {
            s.was_damaged(&id).await;
        }
    }
}
