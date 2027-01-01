//! v63.8.0 (CC 3.1.3.3, CC 2.6.1.10) — **a row gives, and its withdrawal takes
//! away, only what came to a node as that row's own content.**
//!
//! The digest of a hidden member (a message's words, a file's name) and the
//! stream of a chunked file are text a row's author typed, and every holder of a
//! signed row reads them off it. So anybody can write a row that states those of
//! somebody else's row. Here a stranger does: `m` shares a room with `b`, and is
//! in no room with `a`. `b`'s node is asked.
//!
//! Each case has its control: `a`'s and `m`'s ordinary rows are given, and their
//! own withdrawals cut them. SQLite; Postgres where `CIRIS_PERSIST_TEST_PG_URL`
//! is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::blobs::{may_offer_blob, may_serve, MayServe};
use ciris_persist::ask::chunks::{plan_file, ManifestOutcome};
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::produce::{
    content_row, content_withdraw, file_row, found_room, further_voice, revoke_key, ContentFacts,
    FileAddress, FileBody, Founder, Founding, GrantPlacement, GroupKind, KeyRevocation, Retraction,
    RoomVoice,
};
use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::{self, BlindDraft};
use ciris_persist::federation::{ChunkManifest, ChunkRef};
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_verify_core::cde::{self, Value};
use sha2::Digest as _;
use std::collections::BTreeSet;
use world::{person, put, sign, Person};

fn t(x: &str) -> Value {
    Value::Text(x.to_owned())
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

fn bytes_of(tag: &str, n: usize) -> Vec<u8> {
    tag.bytes().cycle().take(n).collect()
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

struct Room {
    kind: GroupKind,
    group: String,
    head: [u8; 32],
}

impl Room {
    fn facts(&self, at: u64) -> ContentFacts<'_> {
        ContentFacts {
            kind: self.kind,
            group: &self.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }
}

/// `b`'s node, the room of `a` and `b`, and the room of `m` and `b`.
struct Scene {
    a: Person,
    b: Person,
    m: Person,
    of_a: Room,
    of_m: Room,
}

async fn room(store: &Person, one: &Person, two: &Person) -> Room {
    group(store, GroupKind::Community, &[one, two]).await
}

/// A group its members found together, held on `store`'s node.
async fn group(store: &Person, kind: GroupKind, members: &[&Person]) -> Room {
    let one = members[0];
    let founders: Vec<Founder> = members
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let f = found_room(
        &one.pen,
        &Founding {
            kind,
            name: "own content",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &world::fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let first = sign(one, &f.draft).await;
    put(&store.engine, &first, "founding").await;
    for m in &members[1..] {
        let voice = sign(m, &further_voice(&first, &m.pen).expect("voice")).await;
        put(&store.engine, &voice, "another founder").await;
    }
    Room {
        kind,
        group: f.group.clone(),
        head: id(&first).0,
    }
}

impl Scene {
    async fn new(dsn: &str) -> Self {
        let (a, b, m) = (person(dsn).await, person(dsn).await, person(dsn).await);
        // As a host does: without its device keys a node cuts no withdrawn row.
        b.engine
            .set_local_device_keys(Default::default())
            .await
            .expect("device keys");
        for p in [&a, &b, &m] {
            put(&b.engine, &p.record, "a key record").await;
        }
        let of_a = room(&b, &a, &b).await;
        let of_m = room(&b, &m, &b).await;
        Self {
            a,
            b,
            m,
            of_a,
            of_m,
        }
    }

    /// `by`'s message with its words, held on `b`'s node: its bare statement
    /// and the digest of the words.
    async fn says(&self, by: &Person, r: &Room, words: &str, at: u64) -> (Vec<u8>, [u8; 32]) {
        let d = message(by, r, words, at);
        let bare = sign(by, &d.draft).await;
        self.hold(&bare, &d).await;
        (bare, d.disclosures.digests()[0])
    }

    /// Hold `bare` with the words `d` minted for it, as a peer presents them.
    async fn hold(&self, bare: &[u8], d: &BlindDraft) {
        let st = erasable::with_disclosures(bare, &d.disclosures.disclosures).expect("presented");
        put(&self.b.engine, &st, "a message with its words").await;
    }

    /// `m`'s message in `m`'s own room whose hidden member is `digest`: signed
    /// by `m`, and valid.
    async fn borrows(&self, digest: [u8; 32], at: u64) -> Vec<u8> {
        self.borrows_in(&self.of_m, digest, at).await
    }

    /// The same in the room `r`.
    async fn borrows_in(&self, r: &Room, digest: [u8; 32], at: u64) -> Vec<u8> {
        let d = message(&self.m, r, "hello", at);
        let Value::Map(mut p) = cde::decode(&d.draft.payload).expect("payload") else {
            panic!("the payload is a map");
        };
        let mut set = false;
        for (_, v) in p.iter_mut().filter(|(k, _)| *k == t("body")) {
            let Value::Map(body) = v else {
                panic!("the body is a map");
            };
            for (_, x) in body.iter_mut() {
                if let Value::Array(a) = x {
                    *a = vec![Value::Bytes(digest.to_vec())];
                    set = true;
                }
            }
        }
        assert!(set, "the message commits to a hidden member");
        let pen = &self.m.pen;
        let d = draft_row(
            &pen.kid,
            &pen.iss,
            &pen.iss,
            "scores",
            "chat:.",
            &sorted_map(p),
        )
        .expect("draft");
        let st = sign(&self.m, &d).await;
        put(&self.b.engine, &st, "m's message").await;
        st
    }

    async fn takes_back(&self, by: &Person, r: &Room, st: &[u8], at: u64) {
        let w = content_withdraw(
            &by.pen,
            &Retraction {
                target_statement: st,
                head: &r.head,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("withdrawal");
        put(&self.b.engine, &sign(by, &w).await, "a withdrawal").await;
    }

    /// Whether `b`'s node has the large file of the row `st` whole.
    async fn is_whole(&self, st: &[u8]) -> bool {
        let h = self.b.engine.file_holdings(&id(st)).await;
        h.expect("holdings").is_some_and(|h| h.whole())
    }

    /// Whether `b`'s node gives `to` the words `words` for the row `st`.
    async fn gives(&self, to: &Person, st: &[u8], words: &str) -> bool {
        let w = words.as_bytes();
        let has = |s: &[u8]| s.windows(w.len()).any(|x| x == w);
        let given = match self
            .b
            .engine
            .fetch_disclosures(&to.pen.iss, &id(st))
            .await
            .expect("fetch")
        {
            Fetched::Disclosed(s) => s.disclosures.iter().any(|d| has(d)),
            _ => false,
        };
        // The set travels beside the statement by the same answer.
        let beside = self
            .b
            .engine
            .statement_for_peer(&to.pen.iss, &id(st))
            .await
            .expect("statement")
            .is_some_and(|s| has(&s));
        assert_eq!(given, beside, "one answer by both ways");
        given
    }
}

fn message(by: &Person, r: &Room, words: &str, at: u64) -> BlindDraft {
    content_row(
        &by.pen,
        "chat:message:v1",
        &Value::Map(vec![(t("text"), t(words))]),
        &r.facts(at),
    )
    .expect("message")
}

/// Nobody reads another room's words by stating their digest; nor does taking
/// that row back delete them, or keep them from arriving later.
async fn words(dsn: &str) {
    let s = Scene::new(dsn).await;
    let (says, digest) = s.says(&s.a, &s.of_a, "WORDS OF THE FIRST ROOM", 2000).await;
    let w = "WORDS OF THE FIRST ROOM";
    assert!(s.gives(&s.b, &says, w).await, "a member is given the words");
    assert!(!s.gives(&s.m, &says, w).await, "a stranger is not");

    let borrowed = s.borrows(digest, 2100).await;
    assert!(
        !s.gives(&s.m, &borrowed, w).await,
        "a row that states the digest of another row's words gives nobody the words"
    );
    let wanted = async || {
        let (rows, _) =
            s.b.engine
                .disclosures_wanted_since(&s.b.pen.iss, None, 1000)
                .await
                .expect("wanted");
        rows
    };
    assert!(
        !wanted().await.contains(&id(&borrowed)),
        "nor does the node ask others for them: one of an earlier version would give them"
    );
    s.takes_back(&s.m, &s.of_m, &borrowed, 2200).await;
    s.b.engine.withdrawal_sweep().await.expect("sweep");
    assert!(
        s.gives(&s.b, &says, w).await,
        "taking that row back leaves the words with the row they came under"
    );

    // Stated and taken back BEFORE the words arrive.
    let late = message(&s.a, &s.of_a, "WORDS STILL TO COME", 2300);
    let early = s.borrows(late.disclosures.digests()[0], 2310).await;
    s.takes_back(&s.m, &s.of_m, &early, 2320).await;
    let bare = sign(&s.a, &late.draft).await;
    s.hold(&bare, &late).await;
    assert!(
        s.gives(&s.b, &bare, "WORDS STILL TO COME").await,
        "the end of m's row keeps nobody else's words from arriving"
    );

    // m has read a's words elsewhere, and sends them as m's own, with the set.
    let quoted = message(&s.a, &s.of_a, "WORDS M HAS READ", 2400);
    let quote = s.borrows(quoted.disclosures.digests()[0], 2410).await;
    s.hold(&quote, &quoted).await;
    assert!(
        s.gives(&s.m, &quote, "WORDS M HAS READ").await,
        "what came with m's row is m's to show"
    );
    let bare = sign(&s.a, &quoted.draft).await;
    s.hold(&bare, &quoted).await;
    s.takes_back(&s.m, &s.of_m, &quote, 2420).await;
    assert!(
        !s.gives(&s.m, &quote, "WORDS M HAS READ").await,
        "m's own copy ends with m's row"
    );
    assert!(
        s.gives(&s.b, &bare, "WORDS M HAS READ").await,
        "and a's words, which came with a's row too, stay"
    );

    // The control: a's own withdrawal cuts a's words, for good.
    s.takes_back(&s.a, &s.of_a, &says, 2500).await;
    assert!(
        !s.gives(&s.b, &says, w).await,
        "a's own withdrawal cuts them"
    );
    assert!(
        s.b.engine
            .file_bytes(&digest)
            .await
            .expect("read")
            .is_none(),
        "and the bytes are gone from the store"
    );
}

/// A person's private note, sealed at rest under the node's own key: a row that
/// states the digest of its words gives nobody the words, and takes none of
/// them back.
async fn notes(dsn: &str) {
    let s = Scene::new(dsn).await;
    let words = "A PRIVATE NOTE";
    let payload = sorted_map(vec![
        (t("author"), t(&s.b.pen.iss)),
        (t("dimension"), t("chat:message:v1")),
        (t("asserted_at"), Value::Uint(2000)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("text"), t(words))])),
    ]);
    let (sealed, set) = erasable::seal(&payload, &["body.text"]).expect("sealed");
    let pen = &s.b.pen;
    let d = draft_row(&pen.kid, &pen.iss, &pen.iss, "scores", "chat:.", &sealed).expect("draft");
    let bare = sign(&s.b, &d).await;
    let st = erasable::with_disclosures(&bare, &set.disclosures).expect("presented");
    put(&s.b.engine, &st, "b's private note").await;
    let reads = || async {
        let p = s.b.engine.row_payload_opened(&id(&bare)).await;
        format!("{:?}", p.expect("read")).contains(words)
    };
    assert!(reads().await, "b's own node reads b's note");
    assert!(
        !s.gives(&s.m, &bare, words).await,
        "a stranger is not given it"
    );

    let borrowed = s.borrows(set.digests()[0], 2100).await;
    assert!(
        !s.gives(&s.m, &borrowed, words).await,
        "a row that states the note's digest gives nobody the note"
    );
    s.takes_back(&s.m, &s.of_m, &borrowed, 2200).await;
    s.b.engine.withdrawal_sweep().await.expect("sweep");
    assert!(reads().await, "nor does its end take the note from b");
}

/// Words this node kept before it recorded what bytes come under (63.5.0): the
/// row that was held no later than they were gives them, and a row that states
/// their digest afterwards does not. Taken back, each cuts what is its own.
async fn before_the_record(dsn: &str) {
    let s = Scene::new(dsn).await;
    let w = "WORDS OF AN OLDER VERSION";
    let (says, digest) = s.says(&s.a, &s.of_a, w, 2000).await;
    age(&s.b, dsn, &digest, &id(&says)).await;
    assert!(s.gives(&s.b, &says, w).await, "the row they came with");
    let borrowed = s.borrows(digest, 2100).await;
    assert!(!s.gives(&s.m, &borrowed, w).await, "a row that came later");
    s.takes_back(&s.m, &s.of_m, &borrowed, 2200).await;
    assert!(s.gives(&s.b, &says, w).await, "it takes nothing back");
    s.takes_back(&s.a, &s.of_a, &says, 2300).await;
    assert!(
        s.b.engine
            .file_bytes(&digest)
            .await
            .expect("read")
            .is_none(),
        "the row they came with does"
    );
}

/// Make the bytes `digest` and their row `row` a day old, and unrecorded.
async fn age(node: &Person, dsn: &str, digest: &[u8; 32], row: &RowId) {
    use ciris_persist::engine::BackendDispatch;
    const DAY_US: i64 = 86_400_000_000;
    let (d, r) = (digest.to_vec(), row.0.to_vec());
    match node.engine.backend() {
        BackendDispatch::Sqlite(b) => {
            let changed = b
                .write(move |c| {
                    Ok::<_, rusqlite::Error>((
                        c.execute("DELETE FROM local_blob_received WHERE sha256 = ?1", [&d])?,
                        c.execute(
                            "UPDATE federation_blobs SET first_seen_at = \
                             strftime('%Y-%m-%d %H:%M:%f', 'now', '-1 day') WHERE sha256 = ?1",
                            [&d],
                        )?,
                        c.execute(
                            "UPDATE ceg_statements SET first_held_us = first_held_us - ?2 \
                              WHERE row_id = ?1",
                            rusqlite::params![r, DAY_US + 1_000_000],
                        )?,
                    ))
                })
                .await
                .expect("aged");
            assert_eq!(changed, (1, 1, 1));
        }
        #[cfg(feature = "ceg-under-test")]
        BackendDispatch::Ceg(b) => {
            let below = b.for_tests();
            below
                .blob_is_older(digest, DAY_US / 1000)
                .await
                .expect("aged");
            let held = below.held_later(&row.0, -DAY_US - 1_000_000).await;
            assert_eq!(held.expect("its row too"), 1);
        }
        #[cfg(all(feature = "ceg", not(feature = "ceg-under-test")))]
        BackendDispatch::Ceg(_) => panic!("no address here opens this backend"),
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(_) => {
            let (c, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
                .await
                .expect("connect");
            tokio::spawn(conn);
            let changed = (
                c.execute(
                    "DELETE FROM cirislens.local_blob_received WHERE sha256 = $1",
                    &[&d],
                )
                .await
                .expect("unrecorded"),
                c.execute(
                    "UPDATE cirislens.federation_blobs \
                        SET first_seen_at = now() - interval '1 day' WHERE sha256 = $1",
                    &[&d],
                )
                .await
                .expect("a day old"),
                c.execute(
                    "UPDATE cirislens.ceg_statements \
                        SET first_held_us = first_held_us - $2 WHERE row_id = $1",
                    &[&r, &(DAY_US + 1_000_000)],
                )
                .await
                .expect("its row too"),
            );
            assert_eq!(changed, (1, 1, 1));
        }
    }
    let _ = dsn;
}

/// The same with the bytes of a file, and with a file row that states the
/// digest.
async fn files(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let bytes = bytes_of("a file of the first room ", 20_000);
    let digest = sha(&bytes);
    let named = format!("sha256:{}", hex::encode(digest));
    let public = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let file = |by: &Person, r: &Room, at: u64| {
        file_row(
            &by.pen,
            FileAddress::Digest(&named),
            bytes.len() as u64,
            None,
            &public,
            &r.facts(at),
        )
        .expect("file row")
        .draft
    };
    let of_a = sign(&s.a, &file(&s.a, &s.of_a, 2000)).await;
    put(e, &of_a, "a's file").await;
    e.put_file_bytes(&id(&of_a), &bytes).await.expect("kept");
    let dir = e.federation_directory();
    let serves = |to: &Person, st: &[u8]| {
        let (to, row, dir) = (to.pen.iss.clone(), id(st), dir.clone());
        async move {
            may_serve(dir.as_ref(), &to, &row, &digest)
                .await
                .expect("may_serve")
        }
    };
    assert_eq!(serves(&s.b, &of_a).await, MayServe::Yes, "a member's node");
    assert_eq!(serves(&s.m, &of_a).await, MayServe::No, "a stranger's");

    // m's file row in m's room states a's digest.
    let of_m = sign(&s.m, &file(&s.m, &s.of_m, 2100)).await;
    put(e, &of_m, "m's file row").await;
    assert_eq!(
        serves(&s.m, &of_m).await,
        MayServe::No,
        "bytes that came for the first room are given to nobody of the second"
    );
    let link = LinkFacts {
        attributed: Some(s.m.pen.iss.clone()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: bytes.len() as u64,
    };
    assert_eq!(
        may_offer_blob(
            dir.as_ref(),
            &s.b.pen.iss,
            &s.m.pen.iss,
            &digest,
            &link,
            true
        )
        .await
        .expect("the gate")
        .word(),
        "custody_not_for_audience",
        "the Kernel's gate says the same"
    );
    // The same bytes sent for m's row too are m's to show.
    e.put_file_bytes(&id(&of_m), &bytes).await.expect("again");
    assert_eq!(serves(&s.m, &of_m).await, MayServe::Yes);

    // A MESSAGE of m's whose hidden member is the file's digest, taken back.
    let borrowed = s.borrows(digest, 2200).await;
    s.takes_back(&s.m, &s.of_m, &borrowed, 2210).await;
    s.takes_back(&s.m, &s.of_m, &of_m, 2220).await;
    e.withdrawal_sweep().await.expect("sweep");
    assert_eq!(
        e.file_bytes(&digest).await.expect("read").as_deref(),
        Some(&bytes[..]),
        "a's file is still whole"
    );
    assert_eq!(serves(&s.b, &of_a).await, MayServe::Yes);

    // The control: a's own withdrawal deletes it.
    s.takes_back(&s.a, &s.of_a, &of_a, 2300).await;
    assert!(
        e.file_bytes(&digest).await.expect("read").is_none(),
        "a's own withdrawal deletes the file"
    );
}

/// The same with the stream of a chunked file.
async fn streams(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let bytes = bytes_of("a large file of the first room ", 45_000);
    let sid = format!("file-{}", hex::encode(sha(&world::fresh())));
    let plan = plan_file(&sid, &bytes, 10_000, None).expect("plan");
    let sth =
        s.a.engine
            .sign_stream_sth(&sid, &plan.leaves(), plan.chunks.len() as u64)
            .await
            .expect("a's head");
    let public = FileBody::Public {
        format: "application/octet-stream",
        name: "big.bin",
        codec: None,
    };
    let file = |by: &Person, r: &Room, at: u64| {
        file_row(
            &by.pen,
            FileAddress::Stream(&sid),
            plan.size,
            None,
            &public,
            &r.facts(at),
        )
        .expect("file row")
        .draft
    };
    let whole = |st: &[u8]| {
        let row = id(st);
        async move {
            e.file_holdings(&row)
                .await
                .expect("holdings")
                .is_some_and(|h| h.whole())
        }
    };
    let of_a = sign(&s.a, &file(&s.a, &s.of_a, 2000)).await;
    put(e, &of_a, "a's file").await;
    assert!(matches!(
        e.put_file_manifest(&id(&of_a), &plan.manifest, &sth)
            .await
            .expect("manifest"),
        ManifestOutcome::Stored(_)
    ));
    for (i, c) in plan.chunks.iter().enumerate() {
        e.put_file_chunk(&id(&of_a), i as u64, c)
            .await
            .expect("chunk");
    }
    assert!(whole(&of_a).await);

    // m's file row names a's stream, and is taken back.
    let of_m = sign(&s.m, &file(&s.m, &s.of_m, 2100)).await;
    put(e, &of_m, "m's file row").await;
    s.takes_back(&s.m, &s.of_m, &of_m, 2110).await;
    e.withdrawal_sweep().await.expect("sweep");
    assert!(
        whole(&of_a).await,
        "a stream is its producer's: the end of another's row takes nothing of it"
    );

    // a posts the same file twice: one row's end leaves it to the other.
    let again = sign(&s.a, &file(&s.a, &s.of_a, 2200)).await;
    put(e, &again, "a's second row").await;
    s.takes_back(&s.a, &s.of_a, &of_a, 2300).await;
    assert!(whole(&again).await, "a's other row still keeps the file");

    // The control: with a's last row gone, so is the file.
    s.takes_back(&s.a, &s.of_a, &again, 2400).await;
    assert!(!whole(&again).await);
    assert!(
        e.file_bytes(&plan.manifest_sha256)
            .await
            .expect("read")
            .is_none()
            && e.file_bytes(&sha(&plan.chunks[0]))
                .await
                .expect("read")
                .is_none(),
        "a's own withdrawal deletes the file"
    );
}

/// `m`'s file row in `m`'s own room that states `digest` as its file's.
async fn states_as_a_file(s: &Scene, digest: &[u8; 32], at: u64) -> Vec<u8> {
    let named = format!("sha256:{}", hex::encode(digest));
    let public = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let d = file_row(
        &s.m.pen,
        FileAddress::Digest(&named),
        20_000,
        None,
        &public,
        &s.of_m.facts(at),
    )
    .expect("file row")
    .draft;
    let st = sign(&s.m, &d).await;
    put(&s.b.engine, &st, "m's file row").await;
    st
}

/// Whether `b`'s node says it has `digest` for `m` under `m`'s file row `st`, by
/// both gates.
async fn gives_as_a_file(s: &Scene, st: &[u8], digest: &[u8; 32]) -> bool {
    let dir = s.b.engine.federation_directory();
    let served = may_serve(dir.as_ref(), &s.m.pen.iss, &id(st), digest)
        .await
        .expect("may_serve");
    let link = LinkFacts {
        attributed: Some(s.m.pen.iss.clone()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: 20_000,
    };
    let (me, peer) = (&s.b.pen.iss, &s.m.pen.iss);
    let offered = may_offer_blob(dir.as_ref(), me, peer, digest, &link, true)
        .await
        .expect("the gate")
        .word();
    served == MayServe::Yes || offered == "go"
}

/// Words from before the record again: somebody who has read them sends them
/// under a row of their own, and states their digest as a file's.
async fn before_the_record_again(dsn: &str) {
    let s = Scene::new(dsn).await;
    let w = "WORDS OF AN OLDER VERSION";
    let older = message(&s.a, &s.of_a, w, 2000);
    let says = sign(&s.a, &older.draft).await;
    s.hold(&says, &older).await;
    let digest = older.disclosures.digests()[0];
    age(&s.b, dsn, &digest, &id(&says)).await;

    let as_a_file = states_as_a_file(&s, &digest, 2100).await;
    assert!(
        !gives_as_a_file(&s, &as_a_file, &digest).await,
        "a file row that states the digest of older words gives nobody the words"
    );
    s.takes_back(&s.m, &s.of_m, &as_a_file, 2110).await;
    s.b.engine.withdrawal_sweep().await.expect("sweep");
    assert!(s.gives(&s.b, &says, w).await, "nor does its end take them");

    let quote = s.borrows(digest, 2200).await;
    s.hold(&quote, &older).await;
    assert!(
        s.gives(&s.b, &says, w).await,
        "sent once more for another row, they are still those of the row they came with"
    );
    s.takes_back(&s.m, &s.of_m, &quote, 2210).await;
    s.b.engine.withdrawal_sweep().await.expect("sweep");
    assert!(s.gives(&s.b, &says, w).await, "and stay when that one ends");

    s.takes_back(&s.a, &s.of_a, &says, 2300).await;
    assert!(
        s.b.engine
            .file_bytes(&digest)
            .await
            .expect("read")
            .is_none(),
        "the row they came with takes them"
    );
}

/// In a household the words are kept sealed, one copy for each digest. A member
/// with a changed app sends somebody else's words first, under a row of their
/// own, and takes it back.
async fn household(dsn: &str) {
    let s = Scene::new(dsn).await;
    let home = group(&s.b, GroupKind::Family, &[&s.a, &s.b, &s.m]).await;
    let w = "WORDS OF THE HOUSEHOLD";
    let said = message(&s.a, &home, w, 2000);
    let digest = said.disclosures.digests()[0];
    let early = s.borrows_in(&home, digest, 2010).await;
    s.hold(&early, &said).await;
    let says = sign(&s.a, &said.draft).await;
    s.hold(&says, &said).await;
    let reads = async || {
        let p = s.b.engine.row_payload_opened(&id(&says)).await;
        format!("{:?}", p.expect("read")).contains(w)
    };
    assert!(reads().await, "b's node reads a's words");
    s.takes_back(&s.m, &home, &early, 2100).await;
    s.b.engine.withdrawal_sweep().await.expect("sweep");
    assert!(
        reads().await,
        "the end of the row they came with first leaves them to a's"
    );
    s.takes_back(&s.a, &home, &says, 2200).await;
    s.b.engine.withdrawal_sweep().await.expect("sweep");
    assert!(!reads().await, "a's own withdrawal cuts them");
}

/// The digest of a sealed copy is no secret to those it was sealed for: a file
/// row that states it gives nobody the copy, and its end deletes nothing. The
/// copy is from before the record.
async fn sealed_copies(dsn: &str) {
    let s = Scene::new(dsn).await;
    let home = group(&s.b, GroupKind::Family, &[&s.a, &s.b]).await;
    let w = "WORDS KEPT SEALED";
    let said = message(&s.a, &home, w, 2000);
    let says = sign(&s.a, &said.draft).await;
    s.hold(&says, &said).await;
    let dir = s.b.engine.federation_directory();
    let address = dir
        .disclosure_seal_of(&said.disclosures.digests()[0])
        .await
        .expect("read")
        .expect("sealed");
    age(&s.b, dsn, &address, &id(&says)).await;
    let as_a_file = states_as_a_file(&s, &address, 2100).await;
    assert!(!gives_as_a_file(&s, &as_a_file, &address).await);
    s.takes_back(&s.m, &s.of_m, &as_a_file, 2110).await;
    s.b.engine.withdrawal_sweep().await.expect("sweep");
    let p = s.b.engine.row_payload_opened(&id(&says)).await;
    assert!(format!("{:?}", p.expect("read")).contains(w));
}

/// A large file's manifest lists the digests of its chunks, and that is text its
/// producer typed too: a file that lists the digest of somebody's words, of
/// their file, or of the list of their large file, gives nobody those and takes
/// none of them with it.
async fn listed_as_chunks(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let (says, new) = s.says(&s.a, &s.of_a, "WORDS A MANIFEST LISTS", 2000).await;
    let (older, old) = s.says(&s.a, &s.of_a, "OLDER WORDS IT LISTS", 2010).await;
    age(&s.b, dsn, &old, &id(&older)).await;
    // a's large file, whose list of chunks stands on the same plane.
    let large = bytes_of("a large file of the first room ", 45_000);
    let sid = format!("file-{}", hex::encode(sha(&world::fresh())));
    let plan = plan_file(&sid, &large, 10_000, None).expect("plan");
    let of_a = streamed(
        &s,
        &s.a,
        &s.of_a,
        &sid,
        (&plan.manifest, &plan.leaves(), plan.size),
        2020,
    )
    .await;
    for (i, c) in plan.chunks.iter().enumerate() {
        e.put_file_chunk(&id(&of_a), i as u64, c)
            .await
            .expect("chunk");
    }

    let real = bytes_of("m's own chunk ", 20_000);
    let entry = |sha: [u8; 32], size: usize| ChunkRef {
        sha,
        size: u32::try_from(size).expect("size"),
        seq: None,
        epoch: None,
    };
    let chunks = vec![
        entry(new, 60),
        entry(old, 60),
        entry(plan.manifest_sha256, 60),
        entry(sha(&real), real.len()),
    ];
    let m = ChunkManifest {
        v: 1,
        total_size: chunks.iter().map(|c| u64::from(c.size)).sum(),
        chunks,
        chunk_tier: None,
        stream_id: None,
    };
    let listed: Vec<[u8; 32]> = m.chunks.iter().map(|c| c.sha).collect();
    let sid_m = format!("file-{}", hex::encode(sha(&world::fresh())));
    let of_m = streamed(
        &s,
        &s.m,
        &s.of_m,
        &sid_m,
        (&m.to_jcs_bytes(), &listed, m.total_size),
        2100,
    )
    .await;
    let link = LinkFacts {
        attributed: Some(s.m.pen.iss.clone()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: m.total_size,
    };
    for (what, d) in [("new", new), ("older", old)] {
        let word = e
            .may_offer_file_blob(&s.b.pen.iss, &s.m.pen.iss, &sid_m, &d, &link, true)
            .await
            .expect("the gate")
            .word();
        assert_ne!(
            word, "go",
            "the {what} words are given to nobody as a chunk"
        );
    }
    s.takes_back(&s.m, &s.of_m, &of_m, 2200).await;
    e.withdrawal_sweep().await.expect("sweep");
    assert!(s.gives(&s.b, &says, "WORDS A MANIFEST LISTS").await);
    assert!(s.gives(&s.b, &older, "OLDER WORDS IT LISTS").await);
    assert!(
        e.file_holdings(&id(&of_a))
            .await
            .expect("holdings")
            .is_some_and(|h| h.whole()),
        "a's large file is whole"
    );
}

/// `by`'s chunked file row in `r`, with its list of chunks and the head that
/// seals it, held on `b`'s node.
async fn streamed(
    s: &Scene,
    by: &Person,
    r: &Room,
    sid: &str,
    (manifest, leaves, size): (&[u8], &[[u8; 32]], u64),
    at: u64,
) -> Vec<u8> {
    let sth = by
        .engine
        .sign_stream_sth(sid, leaves, leaves.len() as u64)
        .await
        .expect("a head");
    let public = FileBody::Public {
        format: "application/octet-stream",
        name: "big.bin",
        codec: None,
    };
    let d = file_row(
        &by.pen,
        FileAddress::Stream(sid),
        size,
        None,
        &public,
        &r.facts(at),
    )
    .expect("file row")
    .draft;
    let st = sign(by, &d).await;
    put(&s.b.engine, &st, "a large file's row").await;
    let kept =
        s.b.engine
            .put_file_manifest(&id(&st), manifest, &sth)
            .await
            .expect("manifest");
    assert!(matches!(kept, ManifestOutcome::Stored(_)), "{kept:?}");
    st
}

/// The other way round: a message whose hidden member is the digest of a chunk of
/// somebody's large file, held before the chunk arrives, takes nothing back.
async fn chunk_named_by_words(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let large = bytes_of("a large file of the first room ", 45_000);
    let sid = format!("file-{}", hex::encode(sha(&world::fresh())));
    let plan = plan_file(&sid, &large, 10_000, None).expect("plan");
    let early = s.borrows(sha(&plan.chunks[0]), 1990).await;
    let of_a = streamed(
        &s,
        &s.a,
        &s.of_a,
        &sid,
        (&plan.manifest, &plan.leaves(), plan.size),
        2000,
    )
    .await;
    for (i, c) in plan.chunks.iter().enumerate() {
        e.put_file_chunk(&id(&of_a), i as u64, c)
            .await
            .expect("chunk");
    }
    s.takes_back(&s.m, &s.of_m, &early, 2100).await;
    e.withdrawal_sweep().await.expect("sweep");
    assert!(
        e.file_holdings(&id(&of_a))
            .await
            .expect("holdings")
            .is_some_and(|h| h.whole()),
        "a's large file is whole"
    );
}

/// `by`'s large file in `r`, whole on `b`'s node: its row.
async fn whole_file(s: &Scene, by: &Person, r: &Room, sid: &str, bytes: &[u8], at: u64) -> Vec<u8> {
    let plan = plan_file(sid, bytes, 10_000, None).expect("plan");
    let list = (&plan.manifest[..], &plan.leaves()[..], plan.size);
    let st = streamed(s, by, r, sid, list, at).await;
    for (i, c) in plan.chunks.iter().enumerate() {
        s.b.engine
            .put_file_chunk(&id(&st), i as u64, c)
            .await
            .expect("chunk");
    }
    assert!(s.is_whole(&st).await);
    st
}

fn stream_id() -> String {
    format!("file-{}", hex::encode(sha(&world::fresh())))
}

/// The id of a stream is text too, and whoever seals it first on a node is its
/// producer there. A row of anybody else's that names it is never shown the
/// other's bytes as its own.
async fn a_stream_sealed_by_another(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let sid = stream_id();
    let theirs = bytes_of("what m would show as a's ", 45_000);
    let of_m = whole_file(&s, &s.m, &s.of_m, &sid, &theirs, 1900).await;

    let real = bytes_of("a large file of the first room ", 45_000);
    let plan = plan_file(&sid, &real, 10_000, None).expect("plan");
    let public = FileBody::Public {
        format: "application/octet-stream",
        name: "big.bin",
        codec: None,
    };
    let d = file_row(
        &s.a.pen,
        FileAddress::Stream(&sid),
        plan.size,
        None,
        &public,
        &s.of_a.facts(2000),
    )
    .expect("file row")
    .draft;
    let of_a = sign(&s.a, &d).await;
    put(e, &of_a, "a's file").await;
    let row = id(&of_a);
    assert!(
        e.read_file(&row, &[]).await.expect("read").is_none(),
        "m's bytes are never shown as a's file"
    );
    let holds = e.file_holdings(&row).await.expect("holdings");
    assert!(holds.is_some_and(|h| h.manifest.is_none()));
    assert!(e.file_chunk(&row, 0).await.expect("chunk").is_none());
    let rows = e.file_rows_of_stream(&sid).await.expect("rows");
    assert_eq!(rows, vec![id(&of_m)], "nor does a's row hold m's up");
    // a's own list does not get in (a limit), and is not taken for m's.
    let leaves = plan.leaves();
    let sth =
        s.a.engine
            .sign_stream_sth(&sid, &leaves, leaves.len() as u64)
            .await
            .expect("a head");
    let kept = e.put_file_manifest(&row, &plan.manifest, &sth).await;
    assert!(!matches!(
        kept.expect("answer"),
        ManifestOutcome::Stored(_) | ManifestOutcome::AlreadyHeld(_)
    ));
    // The end of a's row takes nothing of m's.
    s.takes_back(&s.a, &s.of_a, &of_a, 2100).await;
    e.withdrawal_sweep().await.expect("sweep");
    assert!(s.is_whole(&of_m).await);
}

/// A row that names somebody else's stream or lists their bytes holds nothing up:
/// the file is given as before, and its own row's end takes it.
async fn one_more_row_that_names_it(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let sid = stream_id();
    let large = bytes_of("a large file of the first room ", 45_000);
    let of_a = whole_file(&s, &s.a, &s.of_a, &sid, &large, 2000).await;
    let plan = plan_file(&sid, &large, 10_000, None).expect("plan");
    let first = sha(&plan.chunks[0]);
    let link = LinkFacts {
        attributed: Some(s.a.pen.iss.clone()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: plan.size,
    };
    let offered = async |d: &[u8; 32]| {
        let (me, a) = (&s.b.pen.iss, &s.a.pen.iss);
        let v = e.may_offer_file_blob(me, a, &sid, d, &link, true).await;
        v.expect("the gate").word()
    };
    let before = (offered(&plan.manifest_sha256).await, offered(&first).await);

    let public = FileBody::Public {
        format: "application/octet-stream",
        name: "big.bin",
        codec: None,
    };
    let d = file_row(
        &s.m.pen,
        FileAddress::Stream(&sid),
        plan.size,
        None,
        &public,
        &s.of_m.facts(2100),
    )
    .expect("file row")
    .draft;
    let of_m = sign(&s.m, &d).await;
    put(e, &of_m, "m's row that names a's stream").await;
    let after = (offered(&plan.manifest_sha256).await, offered(&first).await);
    assert_eq!(before, after, "a's room is given the file as before");
    assert_ne!(before.0, "custody_not_for_audience");
    let rows = e.file_rows_of_stream(&sid).await.expect("rows");
    assert_eq!(
        rows,
        vec![id(&of_a)],
        "the stream's rows are its producer's"
    );
    let at = e.file_blobs_of(&first).await.expect("places");
    assert!(at.iter().all(|p| p.row == id(&of_a)) && !at.is_empty());

    // A small file of a's whose digest m's large file lists as a chunk.
    let small = bytes_of("a file of the first room ", 20_000);
    let named = format!("sha256:{}", hex::encode(sha(&small)));
    let d = file_row(
        &s.a.pen,
        FileAddress::Digest(&named),
        small.len() as u64,
        None,
        &public,
        &s.of_a.facts(2200),
    )
    .expect("file row")
    .draft;
    let inline = sign(&s.a, &d).await;
    put(e, &inline, "a's file").await;
    e.put_file_bytes(&id(&inline), &small).await.expect("kept");
    let m = ChunkManifest {
        v: 1,
        total_size: small.len() as u64,
        chunks: vec![ChunkRef {
            sha: sha(&small),
            size: u32::try_from(small.len()).expect("size"),
            seq: None,
            epoch: None,
        }],
        chunk_tier: None,
        stream_id: None,
    };
    let list = (&m.to_jcs_bytes()[..], &[sha(&small)][..], m.total_size);
    streamed(&s, &s.m, &s.of_m, &stream_id(), list, 2300).await;
    s.takes_back(&s.a, &s.of_a, &inline, 2400).await;
    e.withdrawal_sweep().await.expect("sweep");
    assert!(
        e.file_bytes(&sha(&small)).await.expect("read").is_none(),
        "a list that merely names a file does not keep it from its author's withdrawal"
    );
}

/// The same large file posted twice, not sealed, is two streams over the same
/// bytes with the same list: each is whole by itself, the end of one leaves the
/// other whole, and the end of both leaves nothing.
async fn the_same_file_twice(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let large = bytes_of("one public file ", 45_000);
    let (one, two) = (stream_id(), stream_id());
    let first = whole_file(&s, &s.a, &s.of_a, &one, &large, 2000).await;
    let second = whole_file(&s, &s.m, &s.of_m, &two, &large, 2100).await;
    for st in [&first, &second] {
        let read = e.read_file(&id(st), &[]).await.expect("read");
        assert_eq!(read.as_deref(), Some(&large[..]));
    }
    let plan = plan_file(&one, &large, 10_000, None).expect("plan");
    let at = e
        .file_blobs_of(&plan.manifest_sha256)
        .await
        .expect("places");
    let rows: BTreeSet<RowId> = at.iter().map(|p| p.row).collect();
    assert_eq!(rows, BTreeSet::from([id(&first), id(&second)]));

    s.takes_back(&s.a, &s.of_a, &first, 2200).await;
    e.withdrawal_sweep().await.expect("sweep");
    assert!(s.is_whole(&second).await, "the other one stays whole");
    s.takes_back(&s.m, &s.of_m, &second, 2300).await;
    e.withdrawal_sweep().await.expect("sweep");
    for d in [plan.manifest_sha256, sha(&plan.chunks[0])] {
        assert!(e.file_bytes(&d).await.expect("read").is_none(), "gone");
    }
}

/// The producer of a stream is the key that sealed it, also once that key has
/// ended: its withdrawal takes the file.
async fn its_key_has_ended(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let large = bytes_of("a large file of the first room ", 45_000);
    let of_a = whole_file(&s, &s.a, &s.of_a, &stream_id(), &large, 2000).await;
    let back = content_withdraw(
        &s.a.pen,
        &Retraction {
            target_statement: &of_a,
            head: &s.of_a.head,
            voice: RoomVoice::Public,
            asserted_at_ms: 2100,
        },
    )
    .expect("withdrawal");
    let back = sign(&s.a, &back).await;
    let good = [id(&back).0];
    let end = revoke_key(
        &s.a.pen,
        &KeyRevocation {
            revoked_key: &s.a.pen.iss,
            revoked_after_ms: Some(5000),
            placement: GrantPlacement::Federation,
            cites: &good,
            trusted_through: &good,
            asserted_at_ms: 5000,
        },
    )
    .expect("revocation");
    put(e, &sign(&s.a, &end).await, "a's key has ended").await;
    put(e, &back, "the withdrawal").await;
    e.withdrawal_sweep().await.expect("sweep");
    assert!(!s.is_whole(&of_a).await, "the withdrawal takes the file");
}

/// Two people post the same file in two rooms. Before this node has the bytes,
/// the answer is whether a row may be served: nobody is refused because another
/// row names them too.
async fn asked_before_the_bytes(dsn: &str) {
    let s = Scene::new(dsn).await;
    let digest = sha(b"a file two people post");
    let of_m = states_as_a_file(&s, &digest, 2000).await;
    let named = format!("sha256:{}", hex::encode(digest));
    let public = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let d = file_row(
        &s.a.pen,
        FileAddress::Digest(&named),
        20_000,
        None,
        &public,
        &s.of_a.facts(2100),
    )
    .expect("file row")
    .draft;
    let of_a = sign(&s.a, &d).await;
    put(&s.b.engine, &of_a, "a's file").await;
    let dir = s.b.engine.federation_directory();
    for (who, st) in [(&s.a, &of_a), (&s.m, &of_m)] {
        let answer = may_serve(dir.as_ref(), &who.pen.iss, &id(st), &digest).await;
        assert_eq!(answer.expect("may_serve"), MayServe::Yes);
    }
}

/// Words from before the record, taken in while the node's clock had been set
/// back: their row's place in the order of arrival, which never goes back, is an
/// hour later than the words' own instant. They are its words all the same.
async fn a_clock_that_went_back(dsn: &str) {
    let s = Scene::new(dsn).await;
    let w = "WORDS FROM AN HOUR AGO";
    let (says, digest) = s.says(&s.a, &s.of_a, w, 2000).await;
    age(&s.b, dsn, &digest, &id(&says)).await;
    held_later(&s.b, dsn, &id(&says), 3_600_000_000).await;
    let borrowed = s.borrows(digest, 2100).await;
    assert!(!s.gives(&s.m, &borrowed, w).await, "a row that came later");
    assert!(s.gives(&s.b, &says, w).await, "the row they came with");
    s.takes_back(&s.m, &s.of_m, &borrowed, 2200).await;
    assert!(s.gives(&s.b, &says, w).await, "it takes nothing back");
    s.takes_back(&s.a, &s.of_a, &says, 2300).await;
    let left = s.b.engine.file_bytes(&digest).await.expect("read");
    assert!(left.is_none(), "the row they came with does");
}

/// Move the instant `row` was first held at `by_us` later.
async fn held_later(node: &Person, dsn: &str, row: &RowId, by_us: i64) {
    use ciris_persist::engine::BackendDispatch;
    let r = row.0.to_vec();
    match node.engine.backend() {
        BackendDispatch::Sqlite(b) => {
            let sql = "UPDATE ceg_statements SET first_held_us = first_held_us + ?2 \
                        WHERE row_id = ?1";
            let n = b
                .write(move |c| c.execute(sql, rusqlite::params![r, by_us]))
                .await;
            assert_eq!(n.expect("moved"), 1);
        }
        #[cfg(feature = "ceg-under-test")]
        BackendDispatch::Ceg(b) => {
            assert_eq!(
                b.for_tests()
                    .held_later(&row.0, by_us)
                    .await
                    .expect("moved"),
                1
            );
        }
        #[cfg(all(feature = "ceg", not(feature = "ceg-under-test")))]
        BackendDispatch::Ceg(_) => panic!("no address here opens this backend"),
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(_) => {
            let (c, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
                .await
                .expect("connect");
            tokio::spawn(conn);
            let sql = "UPDATE cirislens.ceg_statements \
                          SET first_held_us = first_held_us + $2 WHERE row_id = $1";
            assert_eq!(c.execute(sql, &[&r, &by_us]).await.expect("moved"), 1);
        }
    }
    let _ = dsn;
}

/// Run on a big stack: a debug build's scene does not fit a test thread's.
fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

macro_rules! both {
    ($sqlite:ident, $postgres:ident, $body:path) => {
        #[test]
        fn $sqlite() {
            big(|| async { Box::pin($body("sqlite::memory:")).await });
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $postgres() {
            big(|| async {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                Box::pin($body(&dsn)).await;
                fresh_pg::drop_pg(&base, &name).await;
            });
        }
    };
}

both!(
    a_borrowed_digest_gives_and_takes_no_words_sqlite,
    a_borrowed_digest_gives_and_takes_no_words_postgres,
    words
);
both!(
    a_borrowed_digest_gives_and_takes_no_note_sqlite,
    a_borrowed_digest_gives_and_takes_no_note_postgres,
    notes
);
both!(
    words_kept_before_the_record_stay_their_rows_sqlite,
    words_kept_before_the_record_stay_their_rows_postgres,
    before_the_record
);
both!(
    older_words_sent_again_stay_their_rows_sqlite,
    older_words_sent_again_stay_their_rows_postgres,
    before_the_record_again
);
both!(
    a_households_words_are_not_the_first_senders_sqlite,
    a_households_words_are_not_the_first_senders_postgres,
    household
);
both!(
    a_sealed_copy_is_no_file_sqlite,
    a_sealed_copy_is_no_file_postgres,
    sealed_copies
);
both!(
    a_list_of_chunks_gives_and_takes_only_its_own_sqlite,
    a_list_of_chunks_gives_and_takes_only_its_own_postgres,
    listed_as_chunks
);
both!(
    words_that_name_a_chunk_take_no_large_file_sqlite,
    words_that_name_a_chunk_take_no_large_file_postgres,
    chunk_named_by_words
);
both!(
    a_stream_sealed_by_another_is_no_ones_else_sqlite,
    a_stream_sealed_by_another_is_no_ones_else_postgres,
    a_stream_sealed_by_another
);
both!(
    one_more_row_that_names_a_file_holds_nothing_up_sqlite,
    one_more_row_that_names_a_file_holds_nothing_up_postgres,
    one_more_row_that_names_it
);
both!(
    the_same_file_twice_is_two_files_sqlite,
    the_same_file_twice_is_two_files_postgres,
    the_same_file_twice
);
both!(
    an_ended_keys_withdrawal_takes_its_file_sqlite,
    an_ended_keys_withdrawal_takes_its_file_postgres,
    its_key_has_ended
);
both!(
    two_rows_name_bytes_not_here_yet_sqlite,
    two_rows_name_bytes_not_here_yet_postgres,
    asked_before_the_bytes
);
both!(
    older_words_stay_their_rows_after_a_clock_step_sqlite,
    older_words_stay_their_rows_after_a_clock_step_postgres,
    a_clock_that_went_back
);
both!(
    a_borrowed_digest_gives_and_takes_no_file_sqlite,
    a_borrowed_digest_gives_and_takes_no_file_postgres,
    files
);
both!(
    a_borrowed_stream_takes_no_large_file_sqlite,
    a_borrowed_stream_takes_no_large_file_postgres,
    streams
);
