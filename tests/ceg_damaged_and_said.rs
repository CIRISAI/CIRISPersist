//! A call that deletes and a damaged row that bears on it (CIRISPersist#1389, `STEP2.md`, "A deletion and a statement that cannot be read"): what goes, what
//! stays, and what is said. The ends of purges are in `tests/takedown_rooms.rs` and `tests/steward_purge_v62.rs`.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::chunks::{plan_file, ManifestOutcome};
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::own_copy::Answer;
use ciris_persist::ask::produce::{
    content_withdraw, evict_device, file_row, further_voice, key_record, occurrence, BindingScope,
    ContentFacts, Eviction, FileAddress, FileBody, GrantPlacement, GroupKind, KeyRecord,
    Occurrence, OccurrenceKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::BlobStorage;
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

/// The statement is held, and nothing that follows from it was done, as where the node stops there.
async fn hold(e: &Engine, st: &[u8]) {
    let st = ciris_persist::ask::rows::decode_statement(st).expect("decodes");
    let put = ciris_persist::federation::FederationDirectory::put_edition2_statement(ceg(e), &st);
    put.await.expect("held");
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

fn file_bytes() -> Vec<u8> {
    b"A FILE THAT K TAKES BACK ".repeat(1_000)
}

/// A node that is nobody's of these holds a room of `author`, a file in it with its bytes, and `author`'s devices B and K, seated.
struct Scene {
    node: Engine,
    author: Person,
    b: Person,
    k: Person,
    head: [u8; 32],
    group: String,
    file: Vec<u8>,
    digest: [u8; 32],
    /// What the eviction of K names.
    record: RowId,
    seated: RowId,
    voted: RowId,
    base: u64,
}

async fn scene() -> Scene {
    scene_at(M).await
}

/// The node's store is at `dsn`.
async fn scene_at(dsn: &str) -> Scene {
    let base = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 600_000;
    let (author, node) = (person(0xA1, M).await, person(0xA2, dsn).await.engine);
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

    let bytes = file_bytes();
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
        group: founded.group.clone(),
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
        self.k_takes_back(&self.file).await
    }

    async fn k_takes_back(&self, statement: &[u8]) -> Vec<u8> {
        let as_the_author = Pen {
            kid: self.k.pen.kid,
            iss: self.author.pen.iss.clone(),
        };
        let draft = content_withdraw(
            &as_the_author,
            &Retraction {
                target_statement: statement,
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

/// **The same through the other doors that make the cut**: the bytes are offered once more while they are held, and a host asks for the cut itself.
/// Without damage both do what the withdrawal is worth.
#[tokio::test(flavor = "multi_thread")]
async fn no_other_door_cuts_while_the_end_of_the_key_is_damaged() {
    use ciris_persist::ask::own_copy::with_device_keys;
    let mut wrong = vec![];
    for door in ["the bytes offered again", "the host's own cut"] {
        for (evicted, damaged) in [
            (false, None),
            (true, None),
            (true, Some(0)),
            (true, Some(1)),
        ] {
            let s = scene().await;
            let mut rows = vec![];
            if evicted {
                rows.extend(s.evicts_k().await);
            }
            // the withdrawal is held, and the node stopped before it cut anything
            hold(&s.node, &s.k_withdraws().await).await;
            assert!(has(&s.node, &s.digest).await);
            if let Some(n) = damaged {
                damage(&s.node, &rows[n]).await;
            }
            let file = RowId::of_statement(&s.file).expect("row id");
            if door == "the host's own cut" {
                let cut = s.node.cut_withdrawn_file_blob(&file, "node");
                _ = with_device_keys(Some(Default::default()), cut).await;
            } else {
                _ = s.node.put_file_bytes(&file, &file_bytes()).await;
            }
            if has(&s.node, &s.digest).await != evicted {
                wrong.push(format!("{door}, evicted {evicted}, damaged {damaged:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// **The index is made again after the damage**, so nobody knows any more what the damaged row was about. The cut waits all the same, and the sweep
/// counts it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_waits_also_after_the_index_was_made_again() {
    for damaged in [0, 1] {
        let home = tempfile::tempdir().expect("a folder");
        let dsn = format!("ceg://{}", home.path().join("node").display());
        let mut s = scene_at(&dsn).await;
        let row = s.evicts_k().await[damaged];
        damage(&s.node, &row).await;
        let folder = ceg(&s.node).for_tests().folder().to_owned();
        s.node = person(0xA9, M).await.engine;
        std::fs::remove_file(folder.join("index")).expect("the index");
        s.node = person(0xA2, &dsn).await.engine;
        let told = s.node.set_local_device_keys(Default::default()).await;
        told.expect("no key of these is this node's");
        let known = s.node.damaged_statements().await.expect("read");
        assert_eq!(known.len(), 1);
        assert!(known[0].row == row.0 && known[0].family.is_none());
        _ = s
            .node
            .put_edition2_statement(&s.k_withdraws().await, None)
            .await;
        assert!(has(&s.node, &s.digest).await);
        let said = s.node.withdrawal_sweep().await.expect("sweep");
        assert!(said.failed > 0 && said.settled == 0, "{said:?}");
        assert!(has(&s.node, &s.digest).await);
    }
}

/// What the store says and writes of a cut that waits: the host hears it, no header says that something was deleted, and the sweep counts a row it
/// could not read also where no bytes are here to delete.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_that_waits_is_told_and_leaves_no_header() {
    for with_bytes in [true, false] {
        let s = scene().await;
        let row = s.evicts_k().await[0];
        if !with_bytes {
            assert!(BlobStorage::delete_blob(ceg(&s.node), &s.digest)
                .await
                .expect("deleted"));
        }
        damage(&s.node, &row).await;
        _ = s
            .node
            .put_edition2_statement(&s.k_withdraws().await, None)
            .await;
        let said = s.node.withdrawal_sweep().await.expect("sweep");
        assert!(said.failed > 0 && said.settled == 0, "{said:?}");
        let news = s.node.store_news().expect("the news");
        let told = |w: &str| news.waiting.iter().any(|x| x.read.starts_with(w));
        assert!(told("the cut of what is withdrawn"), "{:?}", news.waiting);
        let first = news
            .unfinished
            .iter()
            .find(|u| u.work == "withdrawal_sweep");
        let first = first.and_then(|u| u.first.clone()).expect("the first");
        assert!(first.contains(&row.hex()), "{first}");
        let headers = s.node.federation_directory();
        let headers = headers.list_purge_executions_since(None, 10).await;
        assert!(headers.expect("read").is_empty());
    }
}

/// K may withdraw, and **what is damaged is another row that bears on the same file**: a withdrawal of the file by the author, a second voice of K's
/// own withdrawal, or a second voice of the file's row. Nobody can say what it says, so the bytes stay until it was offered again.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_row_about_the_same_file_holds_the_cut_back() {
    for which in ["another withdrawal", "its own voice", "the file's voice"] {
        let s = scene().await;
        let withdrawal = s.k_withdraws().await;
        let of = match which {
            "its own voice" => Some(&withdrawal),
            "the file's voice" => Some(&s.file),
            _ => None,
        };
        let other = if let Some(row) = of {
            // B signs as a device of the author
            let pen = Pen {
                kid: s.b.pen.kid,
                iss: s.author.pen.iss.clone(),
            };
            let second = further_voice(row, &pen).expect("a voice");
            s.b.engine.sign_draft(&second).await.expect("signed")
        } else {
            let draft = content_withdraw(
                &s.author.pen,
                &Retraction {
                    target_statement: &s.file,
                    head: &s.head,
                    voice: RoomVoice::Public,
                    asserted_at_ms: s.base + 7_000,
                },
            );
            let draft = draft.expect("a withdrawal");
            s.author.engine.sign_draft(&draft).await.expect("signed")
        };
        hold(&s.node, &other).await;
        assert!(has(&s.node, &s.digest).await);
        // this voice alone, and not the others of its row
        let id = ciris_persist::ask::rows::decode_statement(&other);
        let id = id.expect("decodes").statement_id;
        let damaged = ceg(&s.node).for_tests().damage_statement(&id).await;
        damaged.expect("damaged");
        _ = s.node.put_edition2_statement(&withdrawal, None).await;
        assert!(has(&s.node, &s.digest).await, "{which}");
        put(&s.node, &other).await;
        s.node.withdrawal_sweep().await.expect("sweep");
        assert!(!has(&s.node, &s.digest).await, "{which}");
    }
}

/// **The withdrawal seems to count for nothing, and that because of the damage**: what cannot be read is the row that made K a device of the author.
/// Nothing is deleted, no delete is tried, and the sweep does not call that settled without a word. Offered again, the withdrawal is carried out.
#[tokio::test(flavor = "multi_thread")]
async fn a_sweep_says_that_a_withdrawals_own_ground_is_damaged() {
    let s = scene().await;
    let whole = s.node.federation_directory();
    let whole = whole.edition2_voices(&s.seated).await.expect("held");
    hold(&s.node, &s.k_withdraws().await).await;
    damage(&s.node, &s.seated).await;
    let said = s.node.withdrawal_sweep().await.expect("sweep");
    assert!(has(&s.node, &s.digest).await);
    assert!(said.failed > 0, "{said:?}");
    for voice in &whole {
        put(&s.node, voice).await;
    }
    let said = s.node.withdrawal_sweep().await.expect("sweep");
    assert_eq!((said.failed, said.settled), (0, 1), "{said:?}");
    assert!(!has(&s.node, &s.digest).await);
}

/// The author's file in chunks, whole on the node: its row, and the digest of its second chunk.
async fn in_chunks(s: &Scene) -> (Vec<u8>, [u8; 32]) {
    let bytes: Vec<u8> = (0..45_000u32).map(|i| (i / 7 % 251) as u8).collect();
    let sid = format!("file-{}", hex::encode([0xC5; 32]));
    let plan = plan_file(&sid, &bytes, 10_000, None).expect("plan");
    let (signer, leaves) = (&s.author.engine, plan.leaves());
    let top = signer.sign_stream_sth(&sid, &leaves, leaves.len() as u64);
    let top = top.await.expect("a head");
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &s.group,
        head: &s.head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: s.base + 2_500,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "g.bin",
        codec: None,
    };
    let address = FileAddress::Stream(&sid);
    let row = file_row(&s.author.pen, address, plan.size, None, &body, &facts);
    let st = signer.sign_draft(&row.expect("a file row").draft).await;
    let st = st.expect("signed");
    let id = put(&s.node, &st).await;
    let kept = s.node.put_file_manifest(&id, &plan.manifest, &top).await;
    assert!(matches!(kept, Ok(ManifestOutcome::Stored(_))), "{kept:?}");
    for (n, chunk) in plan.chunks.iter().enumerate() {
        let kept = s.node.put_file_chunk(&id, n as u64, chunk).await;
        kept.expect("a chunk");
    }
    (st, sha2::Sha256::digest(&plan.chunks[1]).into())
}

/// **The three doors that are left**: the person answers "delete" for a copy, the host cuts a file in chunks, and the assent that seats K is offered, which
/// carries out what K withdrew before. While K sits, each deletes; once K is evicted none does, and none while the eviction or the assent to it is
/// damaged.
#[tokio::test(flavor = "multi_thread")]
async fn no_answer_no_chunk_and_no_late_row_cuts_while_the_end_of_the_key_is_damaged() {
    let mut wrong = vec![];
    for door in ["the person's answer", "chunks", "the assent to K's seat"] {
        for (evicted, damaged) in [
            (false, None),
            (true, None),
            (true, Some(0)),
            (true, Some(1)),
        ] {
            let s = scene().await;
            let (st, digest) = match door {
                "chunks" => in_chunks(&s).await,
                _ => (s.file.clone(), s.digest),
            };
            let mut rows = vec![];
            if evicted {
                rows.extend(s.evicts_k().await);
            }
            hold(&s.node, &s.k_takes_back(&st).await).await;
            assert!(has(&s.node, &digest).await, "{door}: it is here");
            if let Some(n) = damaged {
                damage(&s.node, &rows[n]).await;
            }
            let row = RowId::of_statement(&st).expect("row id");
            match door {
                "the person's answer" => {
                    _ = s.node.own_copy_answer(&[row], Answer::Delete).await;
                }
                "chunks" => _ = s.node.cut_withdrawn_file_chunks(&row).await,
                _ => {
                    let list = s.node.federation_directory();
                    let vote = list.edition2_voices(&s.voted).await.expect("held");
                    _ = s.node.put_edition2_statement(&vote[0], None).await;
                }
            }
            if has(&s.node, &digest).await != evicted {
                wrong.push(format!("{door}, evicted {evicted}, damaged {damaged:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
