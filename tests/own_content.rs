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
    content_row, content_withdraw, file_row, found_room, further_voice, ContentFacts, FileAddress,
    FileBody, Founder, Founding, GroupKind, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::{self, BlindDraft};
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_verify_core::cde::{self, Value};
use sha2::Digest as _;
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
    group: String,
    head: [u8; 32],
}

impl Room {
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
    let founders: Vec<Founder> = [one, two]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let f = found_room(
        &one.pen,
        &Founding {
            kind: GroupKind::Community,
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
    let second = sign(two, &further_voice(&first, &two.pen).expect("voice")).await;
    put(&store.engine, &second, "the second founder").await;
    Room {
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
        let d = message(&self.m, &self.of_m, "hello", at);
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
    a_borrowed_digest_gives_and_takes_no_file_sqlite,
    a_borrowed_digest_gives_and_takes_no_file_postgres,
    files
);
both!(
    a_borrowed_stream_takes_no_large_file_sqlite,
    a_borrowed_stream_takes_no_large_file_postgres,
    streams
);
