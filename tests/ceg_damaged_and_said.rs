//! A call that deletes and a damaged row that bears on it (CIRISPersist#1389, `STEP2.md`, "A deletion and a statement that cannot be read"): what goes, what
//! stays, and what is said. The ends of purges are in `tests/takedown_rooms.rs` and `tests/steward_purge_v62.rs`.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    content_withdraw, evict_device, file_row, further_voice, key_record, occurrence, BindingScope,
    ContentFacts, Eviction, FileAddress, FileBody, GrantPlacement, GroupKind, KeyRecord,
    Occurrence, OccurrenceKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::{BlobStorage, FederationDirectory};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::{BackendDispatch, Engine};
use erase_scene::*;
use sha2::Digest as _;

const M: &str = "ceg::memory:";

fn ceg(e: &Engine) -> &CegBackend {
    match e.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("another backend"),
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn has(e: &Engine, digest: &[u8; 32]) -> bool {
    BlobStorage::has_blob(ceg(e), digest).await.expect("read")
}

async fn damage(e: &Engine, row: &RowId) {
    let done = ceg(e).for_tests().damage_row(&row.0).await;
    assert!(done.expect("damaged") > 0);
}

// ---- a device of a person, and its end

/// A device's own record, issued by `issuer`.
async fn device_record(dev: &Person, issuer: &Person) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&issuer.pen.iss),
    })
    .expect("device record draft");
    dev.engine.sign_draft(&rec).await.expect("device signs")
}

/// `p` adds `dev` as a device, with both voices.
async fn occurrence_of(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    head: RowId,
    cites: &[RowId],
) -> RowId {
    let cites: Vec<[u8; 32]> = cites.iter().map(|c| c.0).collect();
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at_ms,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &cites,
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    // The device's own statement is its proof of possession: it keeps the
    // key's own reference.
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    let id = put(store, &by_p).await;
    put(store, &by_d).await;
    id
}

async fn assent(store: &Engine, a: &Person, who: &Person, on: &RowId, at: u64) -> RowId {
    let dir = store.federation_directory();
    let d = roster_vote(
        dir.as_ref(),
        &who.pen,
        VoteState::Assent,
        &a.pen.iss,
        &on.0,
        &a.pen.iss,
        None,
        at,
    )
    .await
    .expect("vote draft");
    let st = who.engine.sign_draft(&d).await.expect("vote signs");
    put(store, &st).await
}

/// A node that is nobody's of these holds a room of `author`, a file in it with its bytes, and `author`'s devices B and K, seated.
struct Scene {
    node: Engine,
    author: Person,
    b: Person,
    k: Person,
    head: [u8; 32],
    file: Vec<u8>,
    digest: [u8; 32],
    /// What the eviction of K names.
    record: RowId,
    seated: RowId,
    voted: RowId,
    base: u64,
}

async fn scene() -> Scene {
    let base = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 600_000;
    let (author, node) = (person(0xA1, M).await, person(0xA2, M).await.engine);
    let (b, k) = (person(0xA3, M).await, person(0xA4, M).await);
    node.set_local_device_keys(Default::default())
        .await
        .expect("no key of these is this node's");
    let (room, _, head, founded) = chat_in_room(&author, &author, "WORDS", 21).await;
    let record = put(&node, &author.record).await;
    put(&node, &room).await;
    let rb = put(&node, &device_record(&b, &author).await).await;
    let with_b = occurrence_of(&node, &author, &b, 2_000, record, &[rb]).await;
    let rk = put(&node, &device_record(&k, &author).await).await;
    let seated = occurrence_of(&node, &author, &k, base, with_b, &[rk]).await;
    let voted = assent(&node, &author, &b, &seated, base + 1_000).await;

    let bytes = b"A FILE THAT K TAKES BACK ".repeat(1_000);
    let digest: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: base + 2_000,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let address = format!("sha256:{}", hex::encode(digest));
    let address = FileAddress::Digest(&address);
    let len = bytes.len() as u64;
    let file = file_row(&author.pen, address, len, None, &body, &facts).expect("a file row");
    let file = author.engine.sign_draft(&file.draft).await.expect("signed");
    let row = put(&node, &file).await;
    node.put_file_bytes(&row, &bytes).await.expect("the bytes");
    Scene {
        node,
        author,
        b,
        k,
        head,
        file,
        digest,
        record,
        seated,
        voted,
        base,
    }
}

impl Scene {
    /// The author evicts K, and B assents: both rows.
    async fn evicts_k(&self) -> [RowId; 2] {
        let at = self.base + 5_000;
        let tips = self.node.trusted_through_of(&self.k.pen.iss).await;
        let tips: Vec<[u8; 32]> = tips.expect("tips").iter().map(|r| r.0).collect();
        let draft = evict_device(
            &self.author.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &self.author.pen.iss,
                occurrence_key_id: &self.k.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &self.seated.0,
                further_heads: &[],
                cites: &[self.record.0, self.voted.0],
                trusted_through: &tips,
                asserted_at_ms: at,
            },
        );
        let draft = draft.expect("an eviction");
        let st = self.author.engine.sign_draft(&draft).await.expect("signed");
        let evicted = put(&self.node, &st).await;
        let vote = assent(&self.node, &self.author, &self.b, &evicted, at + 1_000).await;
        [evicted, vote]
    }

    /// K takes the author's file back, as the author.
    async fn k_withdraws(&self) -> Vec<u8> {
        let as_the_author = Pen {
            kid: self.k.pen.kid,
            iss: self.author.pen.iss.clone(),
        };
        let draft = content_withdraw(
            &as_the_author,
            &Retraction {
                target_statement: &self.file,
                head: &self.head,
                voice: RoomVoice::Public,
                asserted_at_ms: self.base + 8_000,
            },
        );
        let draft = draft.expect("a withdrawal");
        self.k.engine.sign_draft(&draft).await.expect("K signs")
    }
}

/// The scene shows what it is about: K's withdrawal takes the file while K is a device of the author, and does nothing once K is evicted.
#[tokio::test(flavor = "multi_thread")]
async fn an_evicted_keys_withdrawal_takes_nothing() {
    for evicted in [false, true] {
        let s = scene().await;
        if evicted {
            s.evicts_k().await;
        }
        assert!(has(&s.node, &s.digest).await);
        put(&s.node, &s.k_withdraws().await).await;
        s.node.withdrawal_sweep().await.expect("sweep");
        assert_eq!(has(&s.node, &s.digest).await, evicted, "evicted: {evicted}");
    }
}

/// **K is evicted, and that cannot be read**: the eviction is damaged, or the assent that made it count. K's withdrawal comes then, or was here before
/// and a sweep asks again. Nothing is deleted, for the row that cannot be read says whether K may. Offered again, K's withdrawal takes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_by_a_key_whose_end_is_damaged_takes_nothing() {
    let mut gone = vec![];
    for (damaged, what) in ["the eviction", "the assent to it"].iter().enumerate() {
        for held_before in [false, true] {
            let s = scene().await;
            let (rows, dir) = (s.evicts_k().await, s.node.federation_directory());
            let row = rows[damaged];
            let whole = dir.edition2_voices(&row).await.expect("held");
            let withdrawal = s.k_withdraws().await;
            if held_before {
                put(&s.node, &withdrawal).await;
            }
            damage(&s.node, &row).await;
            assert!(has(&s.node, &s.digest).await);
            // the door may refuse it, or keep it and wait
            _ = s.node.put_edition2_statement(&withdrawal, None).await;
            let came = has(&s.node, &s.digest).await;
            _ = s.node.withdrawal_sweep().await;
            let swept = has(&s.node, &s.digest).await;
            if !came || !swept {
                gone.push(format!(
                    "{what} damaged, held before: {held_before}: there after it came: {came}, after the sweep: {swept}"
                ));
                continue;
            }
            for voice in &whole {
                put(&s.node, voice).await;
            }
            put(&s.node, &withdrawal).await;
            let said = s.node.withdrawal_sweep().await.expect("sweep");
            assert_eq!(said.failed, 0, "{said:?}");
            assert!(has(&s.node, &s.digest).await);
        }
    }
    assert!(gone.is_empty(), "{gone:#?}");
}
