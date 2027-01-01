//! **A deletion and a damaged statement** (CIRISPersist#1389, `design/ceg-store/STEP2.md`, "A deletion and a statement that cannot be read"). To a reader
//! a damaged statement counts as missing. A call that deletes must not go by that: it says so, deletes nothing that rests on it, and no purge is final by
//! it. Each case has the damage, what the call says, what lies on the disk, and how it ends once the row is offered again.
//!
//! **A row that is itself to go is mended by offering it again**, though the door refuses it for the act that wants it gone ([`refused_again`]): its text is
//! written back before the door judges it (`write_back`). Then what waited for it ends. What has to hold for that is in
//! `only_the_statement_that_was_held_is_written_back`.
//!
//! What a large file and a damaged withdrawal do is in `takedown_rooms.rs`.
#![cfg(feature = "ceg-under-test")]

#[path = "common/big_stack.rs"]
mod big_stack;
#[path = "common/on_disk.rs"]
mod on_disk;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::produce::{
    content_row, content_withdraw, file_row, found_room, further_voice, reconsideration,
    takedown_notice, ContentFacts, FileAddress, FileBody, Founder, Founding, GroupKind,
    Reconsideration, Retraction, RoomVoice, TakedownNotice,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::takedown::TakedownFinalized;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts;
use ciris_persist::federation::erasable::{self, BlindDraft};
use ciris_persist::federation::Error;
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::{BackendDispatch, Engine};
use ciris_verify_core::cde::{self, Value};
use sha2::Digest as _;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use world::{person, put, sign, Person};

const WINDOWED: &str = "community_standards";

struct Days(AtomicI64);

impl ciris_persist::host::clock::Clock for Days {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::days(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        ciris_persist::host::clock::SystemClock.monotonic()
    }
}

fn day(n: i64) {
    static C: OnceLock<Arc<Days>> = OnceLock::new();
    let c = C.get_or_init(|| {
        let c = Arc::new(Days(AtomicI64::new(0)));
        ciris_persist::host::clock::install(c.clone());
        c
    });
    c.0.store(n, Ordering::SeqCst);
}

/// The scenes share the clock, so one at a time.
fn alone<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    day(0);
    big_stack::big(f);
    day(0);
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

fn store_of(e: &Engine) -> &CegBackend {
    match e.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("the CEG store"),
    }
}

/// Each voice of this row goes bad on the disk. What they were, as a peer has them.
async fn hurt(e: &Engine, row: &RowId) -> Vec<Vec<u8>> {
    let whole = e.federation_directory().edition2_voices(row).await;
    let whole = whole.expect("held");
    let hurt = store_of(e).for_tests().damage_row(&row.0).await;
    assert_eq!(hurt.expect("damaged"), whole.len());
    assert!(!whole.is_empty(), "there is something to damage");
    whole
}

fn is_there(home: &Path, mark: &str) -> bool {
    !on_disk::found_on_disk(home, &[mark.as_bytes().to_vec()]).is_empty()
}

async fn is_final(e: &Engine, notice: &str) -> bool {
    let header = e.federation_directory().purge_execution(notice).await;
    let header = header.expect("read").expect("the header");
    header.finalized_at.is_some()
}

/// The call says that it is held back, and by which damaged rows.
fn held_back_by(said: Result<TakedownFinalized, Error>) -> Vec<String> {
    let Err(Error::PurgeRefused { token, body }) = said else {
        panic!("it was not held back: {said:?}")
    };
    assert_eq!(token, "takedown_content_unbound", "{body}");
    assert_eq!(body["retryable"], true, "{body}");
    let rows = body["damaged"].as_array().expect("which rows").iter();
    rows.map(|r| r.as_str().expect("an id").to_owned())
        .collect()
}

/// A peer offers the damaged row again. It is taken down, so the door refuses it as before.
async fn refused_again(e: &Engine, whole: &[Vec<u8>]) {
    for voice in whole {
        match e.put_edition2_statement(voice, None).await {
            Err(Error::PurgeRefused { token, .. }) => assert_eq!(token, "purge_tombstoned"),
            other => panic!("it is taken down: {other:?}"),
        }
    }
}

/// How many damaged statements the news name. The list says the same.
async fn damaged(e: &Engine) -> usize {
    let news = e.store_news().expect("the news").damaged;
    let named = news.iter().filter(|d| d.kind == "statement").map(|d| d.met);
    let named = named.sum();
    let all = e.damaged_statements().await.expect("the list");
    assert_eq!(all.len(), named);
    named
}

/// What [`Scene::gates`] says where a small file is given to nobody.
const NOBODY: [bool; 3] = [false; 3];

/// `b`'s node holds a room: `a` takes down, `r` reviews, `c` writes.
struct Scene {
    a: Person,
    r: Person,
    c: Person,
    b: Person,
    group: String,
    head: [u8; 32],
    home: tempfile::TempDir,
}

impl Scene {
    async fn new() -> Self {
        let home = tempfile::tempdir().expect("a directory");
        let node = format!("sqlite:///{}", home.path().join("node.db").display());
        let m = "sqlite::memory:";
        let (a, r, c, b) = (
            person(m).await,
            person(m).await,
            person(m).await,
            person(&node).await,
        );
        let keys = b.engine.set_local_device_keys(Default::default());
        keys.await.expect("device keys");
        let all = [&a, &r, &c, &b];
        for p in all {
            put(&b.engine, &p.record, "a key record").await;
        }
        let founders = all.map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        });
        let (of_a, of_r) = ([a.pen.iss.as_str()], [r.pen.iss.as_str()]);
        let f = found_room(
            &a.pen,
            &Founding {
                kind: GroupKind::Community,
                name: "damaged",
                founders: &founders,
                duty_holders: &[("moderate", &of_a), ("takedown", &of_a), ("review", &of_r)],
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &world::fresh(),
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("found_room");
        let st = sign(&a, &f.draft).await;
        put(&b.engine, &st, "a founding").await;
        for p in &all[1..] {
            let voice = sign(p, &further_voice(&st, &p.pen).expect("voice")).await;
            put(&b.engine, &voice, "another founder").await;
        }
        let (group, head) = (f.group.clone(), id(&st).0);
        Self {
            a,
            r,
            c,
            b,
            group,
            head,
            home,
        }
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

    async fn holds(&self, by: &Person, d: &BlindDraft) -> Vec<u8> {
        let st = sign(by, &d.draft).await;
        let with = erasable::with_disclosures(&st, &d.disclosures.disclosures).expect("presented");
        put(&self.b.engine, &with, "a row with its words").await;
        st
    }

    /// `c`'s message; its row, and the digest of its words.
    async fn says(&self, words: &str) -> (Vec<u8>, [u8; 32]) {
        let text = |s: &str| Value::Text(s.to_owned());
        let body = Value::Map(vec![(text("text"), text(words))]);
        let d = content_row(&self.c.pen, "chat:message:v1", &body, &self.facts(2000));
        let d = d.expect("message");
        (self.holds(&self.c, &d).await, d.disclosures.digests()[0])
    }

    /// A small file: its bytes are in its row.
    async fn posts(&self, by: &Person, name: &str, bytes: &[u8], at: u64) -> (Vec<u8>, [u8; 32]) {
        let public = FileBody::Public {
            format: "text/plain",
            name,
            codec: None,
        };
        let address = format!("sha256:{}", hex::encode(sha(bytes)));
        let address = FileAddress::Digest(&address);
        let len = bytes.len() as u64;
        let d = file_row(&by.pen, address, len, Some(bytes), &public, &self.facts(at));
        (self.holds(by, &d.expect("file row")).await, sha(bytes))
    }

    /// `a` takes it down, and it is carried out on this node but for its end.
    async fn takes_down(&self, st: &[u8], digest: &[u8; 32]) -> RowId {
        let holders = [self.a.pen.iss.as_str()];
        let d = takedown_notice(
            &self.a.pen,
            &TakedownNotice {
                legal_basis: WINDOWED,
                kind: GroupKind::Community,
                group: &self.group,
                head: &self.head,
                content_row: &id(st).0,
                content_sha256: digest,
                content_holders: &holders,
                claimant: &self.a.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "breaks the room's standards",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 2100,
            },
        );
        let e = &self.b.engine;
        let n = put(e, &sign(&self.a, &d.expect("notice")).await, "a notice").await;
        e.takedown_tombstone(&n).await.expect("it counts");
        n
    }

    /// Is this small file given to `r`: by the gate, by its statement's name, and its bytes by theirs?
    async fn gates(&self, st: &[u8], digest: &[u8; 32]) -> [bool; 3] {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        use ciris_persist::ask::blobs::{may_serve, MayServe};
        let (e, to) = (&self.b.engine, &self.r.pen.iss);
        let dir = e.federation_directory();
        let gate = may_receive(dir.as_ref(), &id(st), to).await;
        let statement = decode_statement(st).expect("decode").statement_id;
        let statement = e.statement_for_peer_by_statement(to, &statement).await;
        let bytes = may_serve(dir.as_ref(), to, &id(st), digest).await;
        [
            matches!(gate, Ok(MayReceive::Yes)),
            matches!(statement, Ok(Some(_))),
            matches!(bytes, Ok(MayServe::Yes)),
        ]
    }

    async fn reverses(&self, n: &RowId) -> RowId {
        let d = reconsideration(
            &self.r.pen,
            &Reconsideration {
                grounds: "procedural_error",
                outcome: Some("reversed"),
                kind: GroupKind::Community,
                group: &self.group,
                head: Some(&self.head),
                notice: &n.0,
                voice: RoomVoice::Public,
                asserted_at_ms: 2200,
            },
        );
        let st = sign(&self.r, &d.expect("ruling")).await;
        put(&self.b.engine, &st, "a reversal").await
    }
}

/// A takedown was lifted, and the ruling that lifted it is damaged: nothing is deleted, by the host or by a sweep. With the ruling again it is over.
#[test]
fn a_takedown_whose_reversal_is_damaged_deletes_nothing() {
    for small in [false, true] {
        alone(move || async move {
            let s = Scene::new().await;
            let e = &s.b.engine;
            let mark = "WORDS THAT WERE GIVEN BACK";
            let (st, digest) = match small {
                false => s.says(mark).await,
                true => s.posts(&s.c, "ITS NAME", mark.as_bytes(), 2000).await,
            };
            let n = s.takes_down(&st, &digest).await;
            let notice = hex::encode(n.0);
            let ruling = s.reverses(&n).await;
            let whole = hurt(e, &ruling).await;
            day(31);
            for _ in 0..2 {
                let by = held_back_by(e.purge_finalize(&notice).await);
                assert_eq!(by, [ruling.hex()], "small {small}");
                e.takedown_sweep().await.expect("a sweep");
                assert!(!is_final(e, &notice).await && is_there(s.home.path(), mark));
            }
            for voice in &whole {
                put(e, voice, "a peer offers it again").await;
            }
            let done = e.purge_finalize(&notice).await.expect("asked");
            assert!(done.voided && !done.destroyed(), "{done:?}");
            assert!(is_final(e, &notice).await && is_there(s.home.path(), mark));
            let held = e.federation_directory().edition2_voices(&id(&st)).await;
            assert_eq!(held.expect("read").len(), 1);
            assert_eq!(e.purge_withheld(&digest).await.expect("asked"), None);
        });
    }
}

/// Two rows of the room have the same bytes in them, and the takedown of the one reaches the other. That one is damaged: the call says so, and the
/// purge is not final while its bytes lie there. Offered again it is mended and given to nobody, and the next question ends the purge.
#[test]
fn a_second_row_with_the_same_bytes_that_is_damaged_keeps_a_takedown_open() {
    alone(|| async {
        let s = Scene::new().await;
        let e = &s.b.engine;
        let mark = "BYTES THAT TWO ROWS HAVE";
        let (first, digest) = s.posts(&s.c, "ONE", mark.as_bytes(), 2000).await;
        let (second, _) = s.posts(&s.r, "TWO", mark.as_bytes(), 2050).await;
        let n = s.takes_down(&first, &digest).await;
        let notice = hex::encode(n.0);
        let whole = hurt(e, &id(&second)).await;
        day(31);
        for _ in 0..2 {
            let by = held_back_by(e.purge_finalize(&notice).await);
            assert_eq!(by, [id(&second).hex()]);
            e.takedown_sweep().await.expect("a sweep");
            assert!(!is_final(e, &notice).await && is_there(s.home.path(), mark));
        }
        let before = s.gates(&second, &digest).await;
        assert_eq!(before, NOBODY, "it is withheld");
        assert_eq!(damaged(e).await, 1);
        refused_again(e, &whole).await;
        assert_eq!(damaged(e).await, 0, "nothing is damaged any more");
        assert_eq!(s.gates(&second, &digest).await, before);
        e.purge_finalize(&notice).await.expect("it ends");
        assert!(is_final(e, &notice).await && !is_there(s.home.path(), mark));
        refused_again(e, &whole).await;
        assert!(
            !is_there(s.home.path(), mark),
            "it was erased, so it does not come back"
        );
    });
}

/// The author withdraws a row that is damaged by then: the sweep counts it as failed and the news name it, and its content stays. With the row again it
/// is carried out, also of a small file, which the door does not keep and does not say so.
#[test]
fn a_sweep_says_that_a_withdrawn_row_is_damaged() {
    for small in [false, true] {
        alone(move || async move {
            let s = Scene::new().await;
            let e = &s.b.engine;
            let mark = "WORDS THAT ARE WITHDRAWN";
            let (st, _) = match small {
                false => s.says(mark).await,
                true => s.posts(&s.c, "ITS NAME", mark.as_bytes(), 2000).await,
            };
            let whole = hurt(e, &id(&st)).await;
            let of = Retraction {
                target_statement: &st,
                head: &s.head,
                voice: RoomVoice::Public,
                asserted_at_ms: 2200,
            };
            let w = content_withdraw(&s.c.pen, &of).expect("a withdrawal");
            put(e, &sign(&s.c, &w).await, "a withdrawal").await;
            for _ in 0..2 {
                let said = e.withdrawal_sweep().await.expect("a sweep");
                assert_eq!((said.failed, said.settled), (1, 0), "{said:?}");
                let news = e.store_news().expect("the news").unfinished;
                let of_it = news.iter().find(|u| u.work == "withdrawal_sweep");
                let first = of_it.and_then(|u| u.first.clone()).expect("the first");
                assert!(first.contains(&id(&st).hex()), "{first}");
                assert!(is_there(s.home.path(), mark));
            }
            for voice in &whole {
                put(e, voice, "a peer offers it again").await;
            }
            let said = e.withdrawal_sweep().await.expect("a sweep");
            assert_eq!((said.failed, said.settled), (0, 1), "{said:?}");
            assert!(!is_there(s.home.path(), mark), "small {small}");
        });
    }
}

/// The same statement with another signature. Its id is the same, for the signature is not in the hash.
fn with_a_false_signature(st: &[u8]) -> Vec<u8> {
    let Value::Tag(18, inner) = cde::decode(st).expect("cbor") else {
        panic!("a COSE_Sign1")
    };
    let mut parts = inner.as_array().expect("four parts").to_vec();
    let mut signature = parts[3].as_bytes().expect("a signature").to_vec();
    signature[10] ^= 1;
    parts[3] = Value::Bytes(signature);
    let forged = cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))));
    assert_eq!(
        receipts::statement_id_of(&forged),
        receipts::statement_id_of(st)
    );
    assert_ne!(forged, st);
    forged
}

/// What has the form of a receipt, and says nothing.
fn receipt(n: u8) -> Vec<u8> {
    let proofs = Value::Map(vec![(
        Value::int(-1),
        Value::Array(vec![Value::Bytes(vec![n])]),
    )]);
    let one = cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(vec![]),
            Value::Map(vec![(Value::int(396), proofs)]),
            Value::Null,
            Value::Bytes(vec![n]),
        ])),
    ));
    assert!(receipts::is_ceg_receipt(&one));
    one
}

/// A damaged row that is taken down is offered again, and the door refuses it each time. **Only the statement that was held is written back:** not one with a
/// false signature, and not the receipts that come with it. The receipts of before are served with it again. A copy that is whole is not
/// written a second time.
#[test]
fn only_the_statement_that_was_held_is_written_back() {
    alone(|| async {
        let s = Scene::new().await;
        let e = &s.b.engine;
        let (st, digest) = s.posts(&s.c, "ITS NAME", b"A SMALL FILE", 2000).await;
        let with = |st: &[u8], n| receipts::with_receipts(st, &[receipt(n)]).expect("a statement");
        put(e, &with(&st, 1), "the same with a receipt").await;
        s.takes_down(&st, &digest).await;
        let row = id(&st);
        let served = async || {
            let all = e.federation_directory().edition2_voices(&row).await;
            all.expect("read")
        };
        let copies = async || {
            let all = store_of(e).everything().expect("a look");
            let id = hex::encode(receipts::statement_id_of(&st).expect("an id"));
            all.iter()
                .filter(|l| l.starts_with("statement ") && l.contains(&id))
                .count()
        };
        assert_eq!(served().await, [with(&st, 1)]);
        hurt(e, &row).await;
        assert!(served().await.is_empty());

        refused_again(e, &[with_a_false_signature(&st)]).await;
        assert_eq!((served().await.len(), damaged(e).await), (0, 1));
        refused_again(e, &[with(&st, 2)]).await;
        assert_eq!(served().await, [with(&st, 1)], "as it was held");
        assert_eq!(damaged(e).await, 0);
        assert_eq!(s.gates(&st, &digest).await, NOBODY);
        let before = copies().await;
        assert!(before > 0);
        refused_again(e, &[st.clone(), with(&st, 3)]).await;
        assert_eq!(copies().await, before);
        assert_eq!(served().await, [with(&st, 1)]);
    });
}

/// By each door that takes a statement from a peer.
#[test]
fn each_door_for_a_peers_statement_writes_it_back() {
    use ciris_persist::federation::edition2::accord_rescan::FeedPosition;
    for door in ["plain", "from a peer", "at a feed"] {
        alone(move || async move {
            let s = Scene::new().await;
            let e = &s.b.engine;
            let (st, digest) = s.posts(&s.c, "ITS NAME", b"A SMALL FILE", 2000).await;
            s.takes_down(&st, &digest).await;
            let (row, peer) = (id(&st), &s.r.pen.iss);
            hurt(e, &row).await;
            let read = e.federation_directory().edition2_voices(&row).await;
            assert!(read.expect("read").is_empty() && damaged(e).await == 1);
            let feed = FeedPosition {
                plane: "statements".into(),
                peer: peer.clone(),
                position: "1".into(),
            };
            let said = match door {
                "plain" => e.apply_replicated_statement(&st, &row.0).await,
                "from a peer" => e.apply_replicated_statement_from(&st, &row.0, peer).await,
                _ => {
                    e.apply_replicated_statement_at_feed(&st, &row.0, &feed)
                        .await
                }
            };
            let refused = matches!(&said, Err(Error::PurgeRefused { token, .. }) if *token == "purge_tombstoned");
            assert!(refused, "{door}: {said:?}");
            assert_eq!(damaged(e).await, 0, "{door}");
            assert_eq!(s.gates(&st, &digest).await, NOBODY, "{door}");
        });
    }
}

#[cfg(feature = "test-anchor")]
mod steward {
    use super::*;
    use ciris_keyring::MlDsa65SoftwareSigner;
    use ciris_persist::ask::produce::{
        steward_purge_notice, steward_purge_ruling, Pen, PurgePlacement, StewardPurgeNotice,
        StewardPurgeRuling,
    };
    use ciris_persist::ask::steward::row_record;
    use ciris_persist::ask::takedown::origin;
    use ciris_persist::federation::edition2::emit::Draft;
    use ciris_persist::federation::edition2::fixture_genesis::{
        bundle_v2, identity_ref_of, kid_of, mock_attestation_root_der, test_key,
    };
    use ciris_persist::federation::edition2::genesis::add_test_attestation_root;
    use ciris_persist::signing::LocalSigner;
    use ed25519_dalek::SigningKey;

    fn pen(seed: u8) -> Pen {
        Pen {
            kid: kid_of(seed),
            iss: identity_ref_of(seed),
        }
    }

    fn signs(seed: u8, d: &Draft) -> Vec<u8> {
        let by = test_key(seed).sign(&d.sig_structure);
        d.assemble(by.expect("a fixture key signs"))
    }

    /// A node with the fixture's genesis, a purge by two of its three holders that names two rows by their ids, and those rows.
    pub(super) struct Purge {
        pub(super) node: Engine,
        pub(super) home: tempfile::TempDir,
        pub(super) notice: RowId,
        pub(super) bundle: [u8; 32],
        /// Two small files, and what is in each.
        pub(super) rows: [(Vec<u8>, &'static str); 2],
    }

    impl Purge {
        pub(super) async fn new() -> Self {
            std::env::set_var("CIRIS_TESTING_MODE", "true");
            add_test_attestation_root(mock_attestation_root_der());
            let home = tempfile::tempdir().expect("a directory");
            let place = format!("sqlite:///{}", home.path().join("node.db").display());
            let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xD1; 32], "steward");
            let signer = LocalSigner::from_parts(
                SigningKey::from_bytes(&[0xD1; 32]),
                "steward-node".to_owned(),
                Some(Arc::new(mldsa.expect("a key"))),
                Some("steward".into()),
            );
            let node = Engine::with_signer_test_genesis(Arc::new(signer), &place).await;
            let node = node.expect("a node");
            let c = person("sqlite::memory:").await;
            put(&node, &c.record, "a key record").await;
            let founders = [Founder {
                key: c.pen.iss.clone(),
                role: None,
            }];
            let f = found_room(
                &c.pen,
                &Founding {
                    kind: GroupKind::Community,
                    name: "purges",
                    founders: &founders,
                    duty_holders: &[],
                    consensus_protocol: "majority",
                    founded_at_ms: 1000,
                    nonce: &[9; 32],
                    membership: None,
                    cites: &[],
                    voice: None,
                },
            )
            .expect("found_room");
            let st = sign(&c, &f.draft).await;
            put(&node, &st, "a founding").await;
            let mut rows = vec![];
            for (n, mark) in ["THE FIRST ROW TO GO", "THE SECOND ROW TO GO"]
                .into_iter()
                .enumerate()
            {
                let public = FileBody::Public {
                    format: "text/plain",
                    name: "f.txt",
                    codec: None,
                };
                let digest = format!("sha256:{}", hex::encode(sha(mark.as_bytes())));
                let facts = ContentFacts {
                    kind: GroupKind::Community,
                    group: &f.group,
                    head: &id(&st).0,
                    prev: None,
                    further_prev: &[],
                    answers: None,
                    voice: RoomVoice::Public,
                    asserted_at_ms: 2000 + n as u64,
                };
                let d = file_row(
                    &c.pen,
                    FileAddress::Digest(&digest),
                    mark.len() as u64,
                    Some(mark.as_bytes()),
                    &public,
                    &facts,
                );
                let row = sign(&c, &d.expect("file row").draft).await;
                put(&node, &row, "a file").await;
                rows.push((row, mark));
            }
            let dir = node.federation_directory();
            let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None).await;
            let root = root.expect("the genesis in force");
            let bundle = root.bundle.expect("one bundle in force").0;
            let selection: Vec<String> = rows.iter().map(|(st, _)| row_record(&id(st))).collect();
            let d = steward_purge_notice(
                &pen(1),
                &StewardPurgeNotice {
                    lineage: &root.family_key_id.expect("the lineage's name"),
                    bundle: &bundle,
                    selection: &selection,
                    selection_counts: Some(&[("attestation", 2)]),
                    content_holders: &[],
                    jurisdiction: "US",
                    good_faith_statement: "in good faith",
                    claim_text: "traces that never ran",
                    expires_at_ms: None,
                    placement: PurgePlacement::Commons,
                    asserted_at_ms: bundle_v2().asserted_at_ms + 4000,
                },
            );
            let one = signs(1, &d.expect("notice"));
            let notice = put(&node, &one, "a notice").await;
            let two = signs(2, &further_voice(&one, &pen(2)).expect("voice"));
            put(&node, &two, "a second holder").await;
            let done = node
                .steward_purge_execute(&notice, &selection, origin::LOCAL)
                .await;
            assert!(done.expect("it counts").tombstoned);
            Self {
                node,
                home,
                notice,
                bundle,
                rows: rows.try_into().expect("two"),
            }
        }

        /// A holder's ruling that the purge is reversed. `bundle`: by which one it is to be counted.
        pub(super) async fn is_reversed(&self, bundle: &[u8; 32]) -> RowId {
            let d = steward_purge_ruling(
                &pen(1),
                &StewardPurgeRuling {
                    grounds: "procedural_error",
                    outcome: "reversed",
                    bundle,
                    notice: &self.notice.0,
                    placement: PurgePlacement::Commons,
                    asserted_at_ms: bundle_v2().asserted_at_ms + 5000,
                },
            );
            put(&self.node, &signs(1, &d.expect("ruling")), "a ruling").await
        }

        pub(super) fn there(&self) -> [bool; 2] {
            [0, 1].map(|n| is_there(self.home.path(), self.rows[n].1))
        }
    }

    /// One of the two rows that a steward's purge names is damaged. The call says which, and the purge is not final while it lies there.
    /// Offered again it is mended, and the purge ends.
    #[test]
    fn a_damaged_row_that_a_stewards_purge_names_keeps_it_open() {
        alone(|| async {
            let p = Purge::new().await;
            let e = &p.node;
            let notice = p.notice.hex();
            let row = id(&p.rows[1].0);
            assert_eq!(p.there(), [true; 2]);
            let whole = hurt(e, &row).await;
            day(4);
            for _ in 0..2 {
                let by = held_back_by(e.purge_finalize(&notice).await);
                assert_eq!(by, [row.hex()]);
                e.takedown_sweep().await.expect("a sweep");
                assert!(!is_final(e, &notice).await && p.there()[1]);
            }
            assert_eq!(p.there(), [false, true], "the other one is gone");
            refused_again(e, &whole).await;
            assert_eq!(p.there(), [false, true], "mended, and not gone by that");
            e.purge_finalize(&notice).await.expect("it ends");
            assert!(is_final(e, &notice).await);
            assert_eq!(p.there(), [false; 2]);
        });
    }

    /// A ruling on a steward's purge is damaged: nothing is deleted. One that cannot be counted yet holds the purge back by itself once it is there again;
    /// one that is short of its count does not, and the purge ends.
    #[test]
    fn a_damaged_ruling_on_a_stewards_purge_holds_it_back() {
        for can_be_counted in [false, true] {
            alone(move || async move {
                let p = Purge::new().await;
                let e = &p.node;
                let notice = p.notice.hex();
                let bundle = if can_be_counted { p.bundle } else { [0x77; 32] };
                let ruling = p.is_reversed(&bundle).await;
                let whole = hurt(e, &ruling).await;
                day(4);
                for _ in 0..2 {
                    let by = held_back_by(e.purge_finalize(&notice).await);
                    assert_eq!(by, [ruling.hex()], "{can_be_counted}");
                    e.takedown_sweep().await.expect("a sweep");
                    assert!(!is_final(e, &notice).await);
                    assert_eq!(p.there(), [true; 2], "{can_be_counted}");
                }
                for voice in &whole {
                    put(e, voice, "a peer offers it again").await;
                }
                let done = e.purge_finalize(&notice).await;
                assert_eq!(done.is_ok(), can_be_counted, "{done:?}");
                assert_eq!(is_final(e, &notice).await, can_be_counted);
                assert_eq!(p.there(), [!can_be_counted; 2]);
            });
        }
    }
}
