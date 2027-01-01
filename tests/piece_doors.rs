//! CIRISPersist#1389 (step 2) — the doors that take a file's bytes in steps
//! and serve a part of a chunk (`src/engine/piece_doors.rs`), on SQLite in
//! memory and in a file, and on Postgres where `CIRIS_PERSIST_TEST_PG_URL` is
//! set.
//!
//! Every answer is compared with the way a caller keeps, or reads, a whole
//! blob without them ([`old_way`], `ask::blobs::get`). Where that would change
//! the state, a second node (`whole`) stands in the same state and is asked
//! there.

#![cfg(feature = "sqlite")]
// With SQLite alone the backend is of one kind.
#![allow(irrefutable_let_patterns)]

#[path = "common/erase_scene.rs"]
mod erase_scene;
#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::ask::blobs::{self, PutOutcome};
use ciris_persist::ask::chunks::{
    plan_file, ChunkError, ChunkOutcome, ManifestOutcome, PlannedFile, StreamKey,
};
use ciris_persist::ask::own_copy::with_device_keys;
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, reconsideration, takedown_notice, ContentFacts,
    FileAddress, FileBody, Founder, Founding, GroupKind, Reconsideration, RoomVoice,
    TakedownNotice,
};
use ciris_persist::engine::piece_doors::{Begun, BlobReceiver, NotKept, Received, Wrote};
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::blobs::{ChunkManifest, ChunkRef, CHUNK_MANIFEST_VERSION_STREAM};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use ciris_persist::federation::types::cohort_scope::CryptoTier;
use ciris_persist::federation::{BlobRange, BlobStorage as _};
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::Engine;
use erase_scene::*;
use sha2::Digest as _;

/// `$x` with `$b` the backend of the engine `$e`.
macro_rules! on_store {
    ($e:expr, $b:ident => $x:expr) => {
        match $e.backend() {
            BackendDispatch::Sqlite(b) => {
                let $b = b.as_ref();
                $x
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => {
                let $b = b.as_ref();
                $x
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                let $b = b.as_ref();
                $x
            }
        }
    };
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

/// A small generator with a fixed seed (xorshift64*).
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.below(256) as u8).collect()
    }
}

/// The author and two nodes that hold the same rows.
struct Scene {
    author: Person,
    node: Person,
    whole: Person,
    founding: Vec<u8>,
    head: [u8; 32],
    group: String,
}

/// A file row on both nodes.
struct File {
    row: RowId,
    statement: Vec<u8>,
    /// The digest of its name, where the row commits to one.
    name: Option<[u8; 32]>,
}

/// A chunked file: its row, its plan and the head that seals it.
struct Chunked {
    file: File,
    plan: PlannedFile,
    sth: ciris_verify_core::transparency::SignedTreeHead,
}

async fn scene(dsn: &str) -> Scene {
    let m = "sqlite::memory:";
    let author = person(0x51, m).await;
    let node = person(0x52, dsn).await;
    let whole = person(0x53, m).await;
    let (founding, _, head, founded) = chat_in_room(&author, &author, "room", 7).await;
    let sc = Scene {
        author,
        node,
        whole,
        founding,
        head,
        group: founded.group,
    };
    for p in [&sc.node, &sc.whole] {
        p.engine
            .set_local_device_keys(Default::default())
            .await
            .expect("no key of the author here");
    }
    sc.hold(&sc.author.record).await;
    sc.hold(&sc.founding).await;
    sc
}

impl Scene {
    /// Put a statement on both nodes.
    async fn hold(&self, st: &[u8]) {
        for p in [&self.node, &self.whole] {
            p.engine
                .put_edition2_statement(st, None)
                .await
                .expect("held");
        }
    }

    async fn sign_row(&self, address: FileAddress<'_>, size: u64, sealed: bool, at: u64) -> File {
        let voice_head = sha(b"a voice head");
        let body = if sealed {
            FileBody::Private {
                epoch: 0,
                minter: &self.author.pen.iss,
                sealed: b"sealed descriptor",
            }
        } else {
            FileBody::Public {
                format: "application/octet-stream",
                name: "f.bin",
                codec: None,
            }
        };
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: if sealed {
                RoomVoice::Private(&voice_head)
            } else {
                RoomVoice::Public
            },
            asserted_at_ms: at,
        };
        let d = file_row(&self.author.pen, address, size, None, &body, &facts).expect("file row");
        let statement = self.author.engine.sign_draft(&d.draft).await.expect("sign");
        File {
            row: RowId::of_statement(&statement).unwrap(),
            statement,
            name: d.disclosures.digests().first().copied(),
        }
    }

    /// The author's file `bytes` in chunks of `each`; its row is on no node.
    async fn chunked(&self, n: u8, bytes: &[u8], each: usize, sealed: bool) -> Chunked {
        let sid = stream(n);
        let key = StreamKey {
            dek: [n; 32],
            epoch: 4,
        };
        let plan = plan_file(&sid, bytes, each, sealed.then_some(&key)).expect("plan");
        self.of_plan(n, plan, sealed).await
    }

    async fn of_plan(&self, n: u8, plan: PlannedFile, sealed: bool) -> Chunked {
        let sid = stream(n);
        let sth = self
            .author
            .engine
            .sign_stream_sth(&sid, &plan.leaves(), plan.chunks.len() as u64)
            .await
            .expect("the author's head");
        let at = 2500 + u64::from(n);
        let file = self
            .sign_row(FileAddress::Stream(&sid), plan.size, sealed, at)
            .await;
        Chunked { file, plan, sth }
    }

    /// The row and the manifest of `c`, on both nodes.
    async fn hold_manifest(&self, c: &Chunked) {
        self.hold(&c.file.statement).await;
        for p in [&self.node, &self.whole] {
            assert_eq!(
                p.engine
                    .put_file_manifest(&c.file.row, &c.plan.manifest, &c.sth)
                    .await
                    .unwrap(),
                ManifestOutcome::Stored(c.plan.manifest_sha256)
            );
        }
    }

    /// The author's small file `bytes`, its row on both nodes.
    async fn small(&self, bytes: &[u8], at: u64) -> File {
        let digest = format!("sha256:{}", hex::encode(sha(bytes)));
        let f = self
            .sign_row(FileAddress::Digest(&digest), bytes.len() as u64, false, at)
            .await;
        self.hold(&f.statement).await;
        f
    }

    /// Go on in a room in which the author holds every duty; `both_nodes`: the
    /// people of the two nodes are its members too.
    async fn found_with_duties(&mut self, both_nodes: bool) {
        let me = [self.author.pen.iss.as_str()];
        // Nobody rules on their own notice.
        let judge = [[&self.author, &self.node][usize::from(both_nodes)]
            .pen
            .iss
            .as_str()];
        let mut people = vec![&self.author];
        if both_nodes {
            people.extend([&self.node, &self.whole]);
        }
        let founded = found_room(
            &self.author.pen,
            &Founding {
                kind: GroupKind::Community,
                name: "with duties",
                founders: &people
                    .iter()
                    .map(|p| Founder {
                        key: p.pen.iss.clone(),
                        role: None,
                    })
                    .collect::<Vec<_>>(),
                duty_holders: &[("moderate", &me), ("takedown", &me), ("review", &judge)],
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &sha(&self.founding),
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("a room");
        let st = self.author.engine.sign_draft(&founded.draft).await;
        let st = st.expect("sign");
        for p in &people[1..] {
            self.hold(&p.record).await;
        }
        self.hold(&st).await;
        for p in &people[1..] {
            let voice = further_voice(&st, &p.pen).expect("voice");
            let voice = p.engine.sign_draft(&voice).await.expect("sign");
            self.hold(&voice).await;
        }
        self.founding = st;
        self.head = RowId::of_statement(&self.founding).unwrap().0;
        self.group = founded.group;
    }

    /// The author's notice on `f`, which names `digest`; held by both nodes.
    async fn notice(&self, f: &File, digest: &[u8; 32], basis: &str) -> RowId {
        let me = [self.author.pen.iss.as_str()];
        let d = takedown_notice(
            &self.author.pen,
            &TakedownNotice {
                legal_basis: basis,
                kind: GroupKind::Community,
                group: &self.group,
                head: &self.head,
                content_row: &f.row.0,
                content_sha256: digest,
                content_holders: &me,
                claimant: &self.author.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "breaks the room's standards",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 4000,
            },
        )
        .expect("notice");
        let st = self.author.engine.sign_draft(&d).await.expect("sign");
        self.hold(&st).await;
        RowId::of_statement(&st).unwrap()
    }

    async fn withdraw(&self, f: &File) {
        let w = withdraw_chat(&self.author, &f.statement, &self.head).await;
        self.hold(&w).await;
    }
}

fn stream(n: u8) -> String {
    format!("file-{}", hex::encode([n; 32]))
}

/// How many rows each table has that a byte door writes.
async fn counts(e: &Engine) -> Vec<i64> {
    const TABLES: [&str; 5] = [
        "federation_blobs",
        "federation_streams",
        "federation_stream_chunks",
        "federation_stream_epoch_counts",
        "local_blob_received",
    ];
    match e.backend() {
        BackendDispatch::Sqlite(b) => b
            .read(|c| {
                let count = |t| c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0));
                TABLES.iter().map(count).collect::<Result<Vec<i64>, _>>()
            })
            .await
            .expect("count"),
        // The new store has no tables: its pieces, and its facts about bytes by their kind.
        #[cfg(feature = "ceg-under-test")]
        BackendDispatch::Ceg(b) => {
            let held = b.for_tests().counts().await.expect("count");
            let of = |kind: &str| -> usize {
                let of_kind = held
                    .facts
                    .iter()
                    .filter(|(space, _)| space.starts_with(kind));
                of_kind.map(|(_, n)| n).sum()
            };
            let kinds = ["BLOB", "DAG_", "STREAM", "ROOT_CHILD", "CHILD_ROOT"];
            let mut n = vec![i64::try_from(held.pieces).expect("few")];
            n.extend(kinds.map(|k| i64::try_from(of(k)).expect("few")));
            n
        }
        #[cfg(all(feature = "ceg", not(feature = "ceg-under-test")))]
        BackendDispatch::Ceg(_) => unreachable!("no test here opens one"),
        // Only the node under test is on Postgres.
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(_) => {
            let node = PG.with(|dbs| dbs.lock().expect("unshared").node.clone());
            let (c, conn) = tokio_postgres::connect(&node, tokio_postgres::NoTls)
                .await
                .expect("the node's database");
            tokio::spawn(conn);
            let mut n = Vec::new();
            for t in TABLES {
                let sql = format!("SELECT COUNT(*) FROM cirislens.{t}");
                n.push(c.query_one(&sql, &[]).await.expect("count").get(0));
            }
            n
        }
    }
}

/// The databases of one test on Postgres.
#[cfg(feature = "postgres")]
struct Dbs {
    /// Of the node under test.
    node: String,
    /// Of a node more.
    more: String,
    /// Every one, as [`fresh_pg::fresh_pg`] made it.
    all: Vec<(String, String, String)>,
}

#[cfg(feature = "postgres")]
tokio::task_local! {
    static PG: std::sync::Mutex<Dbs>;
}

/// A store of its own for one node more ([`Scene`] has two), beside the node's.
fn beside(dsn: &str) -> String {
    #[cfg(feature = "postgres")]
    if let Ok(more) = PG.try_with(|dbs| dbs.lock().expect("unshared").more.clone()) {
        return more;
    }
    dsn.replace("node.db", "more.db")
}

/// A store of its own for the node of a further scene in one test: the file `name`, or a
/// database.
async fn anew(dsn: &str, name: &str) -> String {
    #[cfg(feature = "postgres")]
    if PG.try_with(|_| ()).is_ok() {
        let db = fresh_pg::fresh_pg().await.expect("the test's Postgres");
        return PG.with(|dbs| {
            let mut dbs = dbs.lock().expect("unshared");
            dbs.node.clone_from(&db.0);
            dbs.all.push(db);
            dbs.node.clone()
        });
    }
    dsn.replace("node.db", name)
}

async fn begin(e: &Engine, row: &RowId, blob: &[u8]) -> BlobReceiver {
    match e
        .begin_blob(row, &sha(blob), blob.len() as u64)
        .await
        .unwrap()
    {
        Begun::Receiver(r) => r,
        o => panic!("begin: {o:?}"),
    }
}

/// `begin` for a blob that is here: the verdict, before a byte is sent.
async fn here(e: &Engine, row: &RowId, blob: &[u8]) -> Received {
    match e
        .begin_blob(row, &sha(blob), blob.len() as u64)
        .await
        .unwrap()
    {
        Begun::Here(v) => v,
        o => panic!("begin: {o:?}"),
    }
}

async fn refused(e: &Engine, row: &RowId, id: &[u8; 32], len: usize) -> NotKept {
    let before = counts(e).await;
    let no = match e.begin_blob(row, id, len as u64).await.unwrap() {
        Begun::Refused(o) => o,
        o => panic!("begin: {o:?}"),
    };
    assert_eq!(counts(e).await, before, "begin writes nothing");
    no
}

/// How a caller keeps a whole blob without these doors.
async fn old_way(e: &Engine, row: &RowId, bytes: &[u8]) -> Result<Received, ChunkError> {
    let id = sha(bytes);
    let Some(f) = on_store!(e, b => blobs::file_row_of(b, row).await)? else {
        return Ok(Received::NotKept(NotKept::NoFileRow));
    };
    if let blobs::FileAddress::Digest(_) = f.address {
        return Ok(Received::File(e.put_file_bytes(row, bytes).await?));
    }
    let Some(list) = e.file_chunks(row, 0, 1 << 20).await? else {
        return Ok(Received::NotKept(NotKept::NoManifest));
    };
    let mut out = Vec::new();
    for c in list.iter().filter(|c| c.sha256 == id) {
        out.push((c.seq, e.put_file_chunk(row, c.seq, bytes).await?));
    }
    Ok(if out.is_empty() {
        Received::NotKept(NotKept::NotNamed)
    } else {
        Received::Chunk(out)
    })
}

/// The refusal of the door that takes the bytes whole.
///
/// A chunk is put at `seq`, for the list that says the position may be gone.
async fn old_way_no(e: &Engine, row: &RowId, seq: u64, bytes: &[u8]) -> String {
    let f = on_store!(e, b => blobs::file_row_of(b, row).await).unwrap();
    let f = f.unwrap();
    let no = match f.address {
        blobs::FileAddress::Digest(_) => e
            .put_file_bytes(row, bytes)
            .await
            .map(drop)
            .map_err(ChunkError::from),
        blobs::FileAddress::Stream(_) => e.put_file_chunk(row, seq, bytes).await.map(drop),
    };
    no.unwrap_err().to_string()
}

/// `bytes` cut in one of four ways.
fn steps(how: usize, bytes: &[u8], rng: &mut Rng) -> Vec<Vec<u8>> {
    match how {
        0 => bytes.chunks(1).map(<[u8]>::to_vec).collect(),
        1 => bytes.chunks(16 * 1024).map(<[u8]>::to_vec).collect(),
        2 => vec![bytes.to_vec()],
        _ => {
            let mut left = bytes;
            let mut out = Vec::new();
            while !left.is_empty() {
                // An empty step is among them.
                let n = (rng.below(5000) as usize).min(left.len());
                out.push(left[..n].to_vec());
                left = &left[n..];
            }
            out
        }
    }
}

/// Send `parts` to `r`; each must be taken.
async fn send(r: &mut BlobReceiver, parts: &[Vec<u8>]) {
    let mut missing = r.missing();
    for p in parts {
        missing -= p.len() as u64;
        assert_eq!(r.write(p).await.unwrap(), Wrote::Taken { missing });
    }
}

/// The folder of a store in a file.
fn folder(dsn: &str) -> Option<std::path::PathBuf> {
    let path = dsn.strip_prefix("sqlite:///")?;
    Some(std::path::Path::new(path).parent()?.to_path_buf())
}

/// Every way of cutting gets the old way's verdict, and the same bytes are
/// held after it: a clear and a sealed chunk, a chunk that stands at two
/// positions, and a small file.
async fn steps_are_the_whole(dsn: String) {
    let sc = scene(&dsn).await;
    let mut rng = Rng(11);
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let bytes = rng.bytes(100_000);
    let mut twice = bytes[..42_000].to_vec();
    twice.copy_within(..21_000, 21_000);
    twice.extend_from_slice(&bytes[42_000..]);

    let mut blobs = Vec::new();
    for (n, sealed, of) in [(1, false, &bytes), (2, true, &bytes), (3, false, &twice)] {
        let c = sc.chunked(n, of, 21_000, sealed).await;
        sc.hold_manifest(&c).await;
        assert_eq!(c.plan.chunks.len(), 5);
        blobs.extend(c.plan.chunks.into_iter().map(|b| (c.file.row, b)));
    }
    for at in 0..4 {
        let b = rng.bytes(30_000);
        blobs.push((sc.small(&b, 3000 + at).await.row, b));
    }
    for (i, (row, blob)) in blobs.iter().enumerate() {
        // The second half of `twice` is its first half: here already.
        if i != 11 {
            // Another file may hold the same bytes.
            let before = counts(e).await;
            let mut r = begin(e, row, blob).await;
            send(&mut r, &steps(i % 4, blob, &mut rng)).await;
            assert_eq!(counts(e).await, before, "nothing is kept before finish");
            let got = r.finish().await.unwrap();
            assert_eq!(got, old_way(w, row, blob).await.unwrap(), "blob {i}");
            assert!(got.held());
        }
        assert_eq!(e.blob(&sha(blob)).await.unwrap().as_ref(), Some(blob));
        let got = here(e, row, blob).await;
        assert_eq!(got, old_way(w, row, blob).await.unwrap(), "here, blob {i}");
        assert!(got.held());
    }
    assert_eq!(counts(e).await, counts(w).await);
    for (row, _) in &blobs[..15] {
        assert!(e.file_holdings(row).await.unwrap().unwrap().whole());
    }
    // One id at two positions: both were asked, each once.
    let (row, blob) = &blobs[10];
    let held = ChunkOutcome::AlreadyHeld(sha(blob));
    assert_eq!(
        here(e, row, blob).await,
        Received::Chunk(vec![(0, held.clone()), (1, held)])
    );

    // A chunk of the usual size, in records of 16 KiB.
    let big = rng.bytes(600 * 1024);
    let c = sc.chunked(4, &big, 512 * 1024, false).await;
    sc.hold_manifest(&c).await;
    let blob = &c.plan.chunks[0];
    let mut r = begin(e, &c.file.row, blob).await;
    send(&mut r, &steps(1, blob, &mut rng)).await;
    assert!(r.finish().await.unwrap().held());
    assert_eq!(
        e.file_chunk(&c.file.row, 0).await.unwrap().as_ref(),
        Some(blob)
    );
}

/// A wrong byte, too many, too few, an abort and a drop leave nothing held,
/// in the tables and in the files; for a chunk and for a small file.
async fn nothing_is_left(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    for small in [false, true] {
        let mark = format!("PIECE-DOOR-MARK-{small} ").into_bytes();
        let bytes: Vec<u8> = mark.iter().copied().cycle().take(40_000).collect();
        let (row, blob) = if small {
            (sc.small(&bytes, 2400).await.row, bytes)
        } else {
            let c = sc.chunked(1, &bytes, 20_000, false).await;
            sc.hold_manifest(&c).await;
            (c.file.row, c.plan.chunks[0].clone())
        };
        let (row, blob, n) = (&row, &blob, blob.len());
        let before = counts(e).await;
        let clean = |what: &'static str| {
            let (before, dsn, mark) = (before.clone(), dsn.clone(), mark.clone());
            async move {
                assert_eq!(e.blob(&sha(blob)).await.unwrap(), None, "{what}");
                assert_eq!(counts(e).await, before, "{what}: a table grew");
                if let Some(dir) = folder(&dsn) {
                    assert_eq!(found_on_disk(&dir, &[mark]), vec![], "{what}: on disk");
                }
            }
        };
        let not = Received::NotKept(NotKept::NotTheBlob);
        let all = Wrote::Taken { missing: 0 };

        for at in [0, n / 2, n - 1] {
            let mut wrong = blob.clone();
            wrong[at] ^= 1;
            let mut r = begin(e, row, blob).await;
            assert_eq!(r.write(&wrong).await.unwrap(), all);
            assert_eq!(r.finish().await.unwrap(), not);
            clean("a wrong byte").await;
        }

        // One byte too many, at the end and in one step; the right bytes came
        // first, and still it is refused.
        let mut r = begin(e, row, blob).await;
        assert_eq!(r.write(blob).await.unwrap(), all);
        assert_eq!(r.write(b"x").await.unwrap(), Wrote::TooMany);
        assert_eq!(r.write(b"").await.unwrap(), Wrote::TooMany, "no way back");
        assert_eq!(r.finish().await.unwrap(), not);
        clean("too many, at the end").await;
        let mut long = blob.clone();
        long.push(0);
        let mut r = begin(e, row, blob).await;
        assert_eq!(r.write(&long).await.unwrap(), Wrote::TooMany);
        assert_eq!(r.write(blob).await.unwrap(), Wrote::TooMany, "no way back");
        assert_eq!(r.finish().await.unwrap(), not);
        clean("too many, in one step").await;

        let mut r = begin(e, row, blob).await;
        assert_eq!(
            r.write(&blob[..n - 1]).await.unwrap(),
            Wrote::Taken { missing: 1 }
        );
        assert_eq!(r.finish().await.unwrap(), not);
        clean("too few").await;
        assert_eq!(begin(e, row, blob).await.finish().await.unwrap(), not);
        clean("none at all").await;
        if small {
            // Declared one too long, which nothing refuses early: the whole
            // blob comes, and the sender did not keep its word.
            let Begun::Receiver(mut r) = e.begin_blob(row, &sha(blob), n as u64 + 1).await.unwrap()
            else {
                panic!("begin")
            };
            assert_eq!(r.write(blob).await.unwrap(), Wrote::Taken { missing: 1 });
            assert_eq!(r.finish().await.unwrap(), not);
            clean("fewer than declared").await;
        }

        let mut r = begin(e, row, blob).await;
        assert_eq!(r.write(blob).await.unwrap(), all);
        r.abort().await.unwrap();
        clean("an abort").await;
        let mut r = begin(e, row, blob).await;
        assert_eq!(r.write(blob).await.unwrap(), all);
        drop(r);
        clean("a drop").await;

        // And after all of it the blob is taken, and the search finds it.
        let mut r = begin(e, row, blob).await;
        assert_eq!(r.write(blob).await.unwrap(), all);
        assert!(r.finish().await.unwrap().held());
        assert_ne!(counts(e).await, before);
        if let Some(dir) = folder(&dsn) {
            assert_ne!(found_on_disk(&dir, &[mark]), vec![]);
        }
    }
}

/// Each early refusal of `begin_blob`, beside the old way's answer in the
/// same state.
async fn begin_refuses_alike(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let bytes = Rng(5).bytes(50_000);
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    let row = &c.file.row;
    let blob = &c.plan.chunks[0];
    let (id, n) = (sha(blob), blob.len());
    let old = |b: &'static str, want: NotKept| async move {
        let got = old_way(e, row, blob).await.unwrap();
        assert_eq!(got, Received::NotKept(want), "{b}");
        assert_eq!(refused(e, row, &sha(blob), blob.len()).await, want, "{b}");
    };

    old("no row", NotKept::NoFileRow).await;
    sc.hold(&c.file.statement).await;
    old("no manifest", NotKept::NoManifest).await;
    // The stream's address is no digest, manifest or not.
    assert_eq!(refused(e, row, &[1; 32], n).await, NotKept::StreamAddress);
    e.put_file_manifest(row, &c.plan.manifest, &c.sth)
        .await
        .unwrap();
    assert_eq!(refused(e, row, &[1; 32], n).await, NotKept::StreamAddress);
    // Not named: other bytes, and the manifest itself.
    for other in [&bytes[1..20_001], &c.plan.manifest[..]] {
        assert_eq!(
            old_way(e, row, other).await.unwrap(),
            Received::NotKept(NotKept::NotNamed)
        );
        assert_eq!(
            refused(e, row, &sha(other), other.len()).await,
            NotKept::NotNamed
        );
    }
    // Named, with another length: no such bytes are the chunk.
    for len in [0, 19_999, 20_001] {
        assert_eq!(
            e.put_file_chunk(row, 0, &bytes[..len]).await.unwrap(),
            ChunkOutcome::NotTheChunk
        );
        assert_eq!(refused(e, row, &id, len).await, NotKept::OtherLength);
    }
    // A small file's row names its digest only.
    let small = sc.small(&bytes[..30_000], 2400).await;
    assert_eq!(
        old_way(e, &small.row, blob).await.unwrap(),
        Received::File(PutOutcome::NotTheAddress)
    );
    assert_eq!(refused(e, &small.row, &id, n).await, NotKept::NotNamed);

    // Over the cap: the store's error, word for word.
    for (row, blob) in [(row, &blob[..]), (&small.row, &bytes[..30_000])] {
        let (id, n) = (sha(blob), blob.len());
        on_store!(e, b => b.set_inline_bytes_cap(n - 1));
        let early = e.begin_blob(row, &id, n as u64).await.unwrap_err();
        let whole = old_way(e, row, blob).await.unwrap_err();
        assert!(early.to_string().contains("exceeds deployment cap"));
        assert!(
            whole
                .to_string()
                .ends_with(&early.to_string()["chunks: ".len()..]),
            "{early} / {whole}"
        );
        // At the cap it is taken.
        on_store!(e, b => b.set_inline_bytes_cap(n));
        let mut r = begin(e, row, blob).await;
        send(&mut r, &[blob.to_vec()]).await;
        assert!(r.finish().await.unwrap().held());
        // Held, and the cap lowered: here, whatever the cap.
        on_store!(e, b => b.set_inline_bytes_cap(n - 1));
        let got = here(e, row, blob).await;
        assert!(got.held());
        assert_eq!(got, old_way(e, row, blob).await.unwrap());
        // Another length than the blob that is here.
        assert_eq!(refused(e, row, &id, n - 1).await, NotKept::OtherLength);
        on_store!(e, b => b.set_inline_bytes_cap(1024 * 1024));
    }

    // Withdrawn: the manifest is cut with it, and the old way would wait for
    // it without end; `put_file_chunk` says what is so.
    sc.withdraw(&c.file).await;
    assert_eq!(
        old_way(e, row, blob).await.unwrap(),
        Received::NotKept(NotKept::NoManifest)
    );
    assert_eq!(
        e.put_file_chunk(row, 0, blob).await.unwrap(),
        ChunkOutcome::Withdrawn
    );
    assert_eq!(refused(e, row, &id, n).await, NotKept::Withdrawn);
}

/// What `begin` answers for a blob that is here under another row, or at one
/// of its two positions, beside the old way on the other node.
async fn here_already(dsn: String) {
    let sc = scene(&dsn).await;
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let half = Rng(13).bytes(20_000);
    let mut bytes = half.repeat(2);
    bytes.extend_from_slice(b"the tail");

    // At one position of two: received, and kept at both.
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&c).await;
    for x in [e, w] {
        x.put_file_chunk(&c.file.row, 1, &half).await.unwrap();
    }
    let mut r = begin(e, &c.file.row, &half).await;
    send(&mut r, std::slice::from_ref(&half)).await;
    let got = r.finish().await.unwrap();
    assert_eq!(got, old_way(w, &c.file.row, &half).await.unwrap());
    assert_eq!(
        got,
        Received::Chunk(vec![
            (0, ChunkOutcome::Stored(sha(&half))),
            (1, ChunkOutcome::AlreadyHeld(sha(&half)))
        ])
    );
    // Held for one file, named by another: not at its place there.
    let mut longer = bytes.clone();
    longer.push(0);
    let other = sc.chunked(2, &longer, 20_000, false).await;
    sc.hold_manifest(&other).await;
    drop(begin(e, &other.file.row, &half).await);
    // A small file that two rows name. The second row is recorded too, as
    // the whole door records it, so its bytes outlive the first row.
    let small = Rng(14).bytes(30_000);
    let one = sc.small(&small, 2400).await;
    let two = sc.small(&small, 2401).await;
    assert_ne!(one.row, two.row);
    for x in [e, w] {
        x.put_file_bytes(&one.row, &small).await.unwrap();
    }
    let before = counts(e).await;
    assert_eq!(
        here(e, &two.row, &small).await,
        old_way(w, &two.row, &small).await.unwrap()
    );
    assert_ne!(counts(e).await, before, "the row is recorded");
    assert_eq!(counts(e).await, counts(w).await);

    // The first is withdrawn while the second keeps the bytes; then both.
    for f in [&one, &two] {
        sc.withdraw(f).await;
        let ask = e
            .begin_blob(&one.row, &sha(&small), small.len() as u64)
            .await;
        let got = match ask.unwrap() {
            Begun::Here(v) => v,
            Begun::Receiver(mut r) => {
                send(&mut r, std::slice::from_ref(&small)).await;
                r.finish().await.unwrap()
            }
            Begun::Refused(no) => Received::NotKept(no),
        };
        // The whole door says of a withdrawn row by an error what is a reason
        // here.
        match old_way(w, &one.row, &small).await {
            Ok(whole) => assert_eq!(got, whole),
            Err(x) => {
                assert!(x.to_string().contains("row_withdrawn"), "{x}");
                assert_eq!(got, Received::NotKept(NotKept::Withdrawn));
            }
        }
        assert_eq!(
            e.has_blobs(&[sha(&small)]).await.unwrap(),
            w.has_blobs(&[sha(&small)]).await.unwrap()
        );
    }
}

/// **One manifest in two streams** (V320): the same public file posted twice
/// has one list of chunks and two places for each. What is held for one is not
/// here for the other; each is received, and each goes, by itself.
async fn one_manifest_two_streams(dsn: String) {
    let sc = scene(&dsn).await;
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let bytes = b"ONE-FILE-POSTED-TWICE ".repeat(3_000);
    let one = sc.chunked(1, &bytes, 20_000, false).await;
    let two = sc.chunked(2, &bytes, 20_000, false).await;
    assert_eq!(one.plan.manifest, two.plan.manifest);
    assert_ne!(one.file.row, two.file.row);
    sc.hold_manifest(&one).await;
    sc.hold_manifest(&two).await;
    let (r1, r2) = (&one.file.row, &two.file.row);
    let chunks = &one.plan.chunks;
    let n = chunks.len();
    assert_eq!(n, 4);
    let at = |seq: usize, o: fn([u8; 32]) -> ChunkOutcome| {
        Received::Chunk(vec![(seq as u64, o(sha(&chunks[seq])))])
    };

    // The first two chunks: whole for one file, then for the other.
    for (row, other) in [(r1, r2), (r2, r1)] {
        for (seq, chunk) in chunks[..2].iter().enumerate() {
            let mut r = begin(e, row, chunk).await;
            send(&mut r, std::slice::from_ref(chunk)).await;
            assert_eq!(e.file_chunk(row, seq as u64).await.unwrap(), None);
            let got = r.finish().await.unwrap();
            assert_eq!(got, old_way(w, row, chunk).await.unwrap());
            assert_eq!(got, at(seq, ChunkOutcome::Stored));
            assert_eq!(
                here(e, row, chunk).await,
                at(seq, ChunkOutcome::AlreadyHeld)
            );
            assert_eq!(
                e.file_chunk(row, seq as u64).await.unwrap().as_ref(),
                Some(chunk)
            );
        }
        // Never said of the other file by what is held for this one.
        let held = e.file_holdings(other).await.unwrap().unwrap();
        let want = if other == r2 { n } else { n - 2 };
        assert_eq!(held.missing().len(), want);
    }
    // The third: both at once.
    let mut both = [
        begin(e, r1, &chunks[2]).await,
        begin(e, r2, &chunks[2]).await,
    ];
    for r in &mut both {
        send(
            r,
            &chunks[2]
                .chunks(7_000)
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>(),
        )
        .await;
    }
    for (r, row) in both.into_iter().zip([r1, r2]) {
        let got = r.finish().await.unwrap();
        assert_eq!(got, old_way(w, row, &chunks[2]).await.unwrap());
        assert_eq!(got, at(2, ChunkOutcome::Stored));
    }
    assert_eq!(counts(e).await, counts(w).await);

    // The last one is on its way for both when the first file is withdrawn.
    let last = &chunks[3];
    let mut both = [begin(e, r1, last).await, begin(e, r2, last).await];
    for r in &mut both {
        send(r, std::slice::from_ref(last)).await;
    }
    sc.withdraw(&one.file).await;
    let [first, second] = both;
    assert_eq!(
        first.finish().await.unwrap(),
        Received::NotKept(NotKept::Withdrawn)
    );
    assert_eq!(second.finish().await.unwrap(), at(3, ChunkOutcome::Stored));
    assert_eq!(
        refused(e, r1, &sha(last), last.len()).await,
        NotKept::Withdrawn
    );
    // The second file is whole, and is served by its parts.
    assert!(e.file_holdings(r2).await.unwrap().unwrap().whole());
    let mut read = Vec::new();
    for (seq, chunk) in chunks.iter().enumerate() {
        assert_eq!(here(e, r2, chunk).await, at(seq, ChunkOutcome::AlreadyHeld));
        let mut from = 0;
        while let Some(p) = e.blob_range(&sha(chunk), from, 16_384).await.unwrap() {
            assert_eq!(p.blob_len, chunk.len() as u64);
            if p.bytes.is_empty() {
                break;
            }
            from += p.bytes.len() as u64;
            read.extend(p.bytes);
        }
    }
    assert_eq!(read, bytes);
    let m = one.plan.manifest_sha256;
    assert_eq!(e.blob_range(&m, 0, 9).await.unwrap(), None, "the list");
    // Withdrawn too: nothing is left of either.
    sc.withdraw(&two.file).await;
    for chunk in chunks {
        assert_eq!(e.blob_range(&sha(chunk), 0, 9).await.unwrap(), None);
    }
    if let Some(dir) = folder(&dsn) {
        let mark = b"ONE-FILE-POSTED-TWICE ".to_vec();
        assert_eq!(found_on_disk(&dir, &[mark]), vec![]);
    }
}

/// **A file that is taken down** (CC 4.5.3) by a notice of its room: each door
/// answers what the whole door answers, inside the window in which the bytes
/// are still held, and after they were destroyed. The same file under another
/// stream, which the notice does not name, goes on.
async fn taken_down(dsn: String) {
    for basis in ["community_standards", "ncmec_csam"] {
        let mut sc = scene(&anew(&dsn, &format!("{basis}.db")).await).await;
        sc.found_with_duties(false).await;
        let e = &sc.node.engine;
        let w = &sc.whole.engine;
        let bytes = Rng(31).bytes(50_000);
        let down = sc.chunked(1, &bytes, 20_000, false).await;
        let other = sc.chunked(2, &bytes, 20_000, false).await;
        sc.hold_manifest(&down).await;
        sc.hold_manifest(&other).await;
        // One whose list no other file has: it goes with the takedown.
        let mine = Rng(32).bytes(50_000);
        let alone = sc.chunked(3, &mine, 20_000, false).await;
        sc.hold_manifest(&alone).await;
        let small = sc.small(&bytes[..30_000], 2400).await;
        let unheld = sc.small(&bytes[..29_000], 2401).await;
        let chunks = &down.plan.chunks;
        for x in [e, w] {
            for row in [&down.file.row, &other.file.row] {
                x.put_file_chunk(row, 0, &chunks[0]).await.unwrap();
            }
            x.put_file_bytes(&small.row, &bytes[..30_000])
                .await
                .unwrap();
        }
        let mut chunk = begin(e, &down.file.row, &chunks[1]).await;
        send(&mut chunk, std::slice::from_ref(&chunks[1])).await;
        let mut file = begin(e, &unheld.row, &bytes[..29_000]).await;
        send(&mut file, &[bytes[..29_000].to_vec()]).await;

        for (f, digest) in [
            (&down.file, down.file.name.expect("a name")),
            (&alone.file, alone.file.name.expect("a name")),
            (&small, sha(&bytes[..30_000])),
            (&unheld, sha(&bytes[..29_000])),
        ] {
            let notice = sc.notice(f, &digest, basis).await;
            for x in [e, w] {
                x.takedown_tombstone(&notice).await.expect("carried out");
            }
        }
        // A small file's bytes, and a list, go at once or stay for the window.
        let gone = basis == "ncmec_csam";
        let ids = [alone.plan.manifest_sha256, sha(&bytes[..30_000])];
        assert_eq!(e.has_blobs(&ids).await.unwrap(), [!gone, !gone], "{basis}");
        let (mut heard, mut early) = (0, 0);
        // What `begin` says, or what `finish` says of what was on its way.
        for (row, seq, blob, on_its_way) in [
            (&down.file.row, 0, &chunks[0][..], None),
            (&down.file.row, 1, &chunks[1][..], Some(chunk)),
            (&alone.file.row, 0, &alone.plan.chunks[0][..], None),
            (&small.row, 0, &bytes[..30_000], None),
            (&unheld.row, 0, &bytes[..29_000], Some(file)),
        ] {
            let before = counts(e).await;
            let old = old_way_no(w, row, seq, blob).await;
            assert!(old.contains("purge_tombstoned"), "{basis}: {old}");
            let mut asked = Vec::new();
            if let Some(r) = on_its_way {
                asked.push(r.finish().await);
            }
            asked.push(
                match e.begin_blob(row, &sha(blob), blob.len() as u64).await {
                    Err(x) => Err(x),
                    Ok(Begun::Receiver(mut r)) => {
                        send(&mut r, &[blob.to_vec()]).await;
                        r.finish().await
                    }
                    Ok(Begun::Refused(no)) => {
                        early += 1;
                        Ok(Received::NotKept(no))
                    }
                    Ok(o) => panic!("{basis}: {o:?}"),
                },
            );
            for got in asked {
                let down = Received::NotKept(NotKept::TakenDown);
                assert_eq!(got.unwrap(), down, "{basis}: a reason, no error");
                heard += 1;
            }
            assert_eq!(counts(e).await, before, "{basis}: something was kept");
        }
        // Said before a byte is sent: of the blobs that are here, and of the
        // file whose list is gone. The shared list is still here.
        assert_eq!((heard, early), (7, 2), "{basis}");
        // The range is that of `get`, whose bytes stay for the other file.
        let part = e.blob_range(&sha(&chunks[0]), 5, 9).await.unwrap();
        assert_eq!(part.unwrap().bytes, chunks[0][5..14]);
        assert_eq!(e.file_chunk(&down.file.row, 0).await.unwrap(), None);
        assert!(here(e, &other.file.row, &chunks[0]).await.held());
        let mut r = begin(e, &other.file.row, &chunks[1]).await;
        send(&mut r, std::slice::from_ref(&chunks[1])).await;
        assert!(r.finish().await.unwrap().held());
    }
}

/// **What each function answers about a large file that is taken down**, asked
/// for a member of its room: before, with the notice held and not carried out,
/// inside its window, and after one that destroys at once.
async fn answers_for_a_large_file(dsn: String) {
    let mut table: std::collections::BTreeMap<&str, Vec<String>> = Default::default();
    for state in ["before", "notice held", "in the window", "destroyed"] {
        let mut sc = scene(&anew(&dsn, &format!("{}.db", state.len())).await).await;
        sc.found_with_duties(true).await;
        let e = &sc.node.engine;
        let c = sc.chunked(1, &Rng(33).bytes(50_000), 20_000, false).await;
        sc.hold_manifest(&c).await;
        let (row, m, chunk) = (&c.file.row, c.plan.manifest_sha256, sha(&c.plan.chunks[0]));
        for (seq, b) in c.plan.chunks.iter().enumerate() {
            e.put_file_chunk(row, seq as u64, b).await.unwrap();
        }
        let (me, peer) = (&sc.node.pen.iss, &sc.whole.pen.iss);
        for (at, id) in [(5000, m), (5001, chunk)] {
            let here = CustodyState::Here;
            let d = e.own_file_blob_receipt(&sc.node.pen, row, &id, here, RoomVoice::Public, at);
            let st = e
                .sign_draft(&d.await.expect("receipt"))
                .await
                .expect("sign");
            sc.hold(&st).await;
        }
        if state != "before" {
            let basis = ["community_standards", "ncmec_csam"][usize::from(state == "destroyed")];
            let notice = sc.notice(&c.file, &c.file.name.unwrap(), basis).await;
            if state != "notice held" {
                e.takedown_tombstone(&notice).await.expect("carried out");
            }
        }
        let link = LinkFacts {
            attributed: Some(peer.clone()),
            key_matches_row: true,
            announced: false,
            shaping: LinkShaping::None,
            wants: Want::Bytes,
            whole_size: c.plan.size,
        };
        let sid = stream(1);
        let mut says = |what, answer: String| table.entry(what).or_default().push(answer);
        let audience =
            on_store!(e, b => ciris_persist::ask::audience::may_receive(b, row, peer).await);
        says(
            "audience::may_receive(row)",
            format!("{:?}", audience.unwrap()),
        );
        for (id, names) in [
            (
                chunk,
                [
                    "chunk: held",
                    "chunk: blob_range",
                    "chunk: blobs::may_offer_blob",
                    "chunk: may_offer_file_blob",
                    "chunk: blobs::may_serve",
                ],
            ),
            (
                m,
                [
                    "manifest: held",
                    "manifest: blob_range",
                    "manifest: blobs::may_offer_blob",
                    "manifest: may_offer_file_blob",
                    "manifest: blobs::may_serve",
                ],
            ),
        ] {
            let held = e.has_blobs(&[id]).await.unwrap()[0];
            says(names[0], held.to_string());
            let part = e.blob_range(&id, 0, 9).await.unwrap();
            says(names[1], part.map_or("None", |_| "the bytes").to_owned());
            let offer =
                on_store!(e, b => blobs::may_offer_blob(b, me, peer, &id, &link, held).await);
            says(names[2], offer.unwrap().word().to_string());
            let offer = e.may_offer_file_blob(me, peer, &sid, &id, &link, held);
            says(names[3], offer.await.unwrap().word().to_string());
            let serve = on_store!(e, b => blobs::may_serve(b, peer, row, &id).await).unwrap();
            says(names[4], format!("{serve:?}"));
        }
        let manifest = e.file_manifest(row).await.unwrap();
        says(
            "file_manifest",
            manifest.map_or("None", |_| "Some").to_owned(),
        );
        // CIRISEdge's serving path rests on the next two: they go on answering
        // for a file that is taken down while its bytes are held, and so Edge comes to ask
        // `may_offer_file_blob`, which stops it. If one of them answered
        // nothing there, Edge would not ask. A change of either needs the word
        // of whoever keeps CIRISEdge first.
        let plan = e.file_plan(row).await.unwrap();
        says("file_plan", plan.map_or("None", |_| "Some").to_owned());
        let at = e.file_blobs_of(&chunk).await.unwrap();
        let at = at.iter().filter(|a| a.row == *row).count();
        says("file_blobs_of(chunk) names the row", at.to_string());
        let owed = e.owed_files(me, None, 9, None).await.unwrap();
        let owed = owed.iter().any(|o| o.row == *row);
        says("owed_files lists it", owed.to_string());
        // The same question of a node that holds the row and not the bytes.
        let owed = sc
            .whole
            .engine
            .owed_files(peer, None, 9, None)
            .await
            .unwrap();
        let owed = owed.iter().any(|o| o.row == *row);
        says("owed_files lists it, with no chunk held", owed.to_string());
    }
    let undecided = "Undecided(\"chunked files are not served in 62.0\")";
    // before, notice held, in the window, destroyed
    let want = [
        ("audience::may_receive(row)", ["Yes"; 4]),
        (
            "chunk: blob_range",
            ["the bytes", "the bytes", "the bytes", "None"],
        ),
        ("chunk: blobs::may_offer_blob", ["no_file_row"; 4]),
        ("chunk: blobs::may_serve", [undecided; 4]),
        ("chunk: held", ["true", "true", "true", "false"]),
        (
            "chunk: may_offer_file_blob",
            ["go", "wait_row", "wait_row", "no_file_row"],
        ),
        ("file_blobs_of(chunk) names the row", ["1", "1", "1", "0"]),
        ("file_manifest", ["Some", "None", "None", "None"]),
        ("file_plan", ["Some", "Some", "Some", "None"]),
        ("manifest: blob_range", ["None"; 4]),
        ("manifest: blobs::may_offer_blob", ["no_file_row"; 4]),
        ("manifest: blobs::may_serve", [undecided; 4]),
        ("manifest: held", ["true", "true", "true", "false"]),
        (
            "manifest: may_offer_file_blob",
            ["go", "wait_row", "wait_row", "no_file_row"],
        ),
        ("owed_files lists it", ["false"; 4]),
        (
            "owed_files lists it, with no chunk held",
            ["true", "false", "false", "false"],
        ),
    ];
    assert_eq!(table.len(), want.len());
    for (what, answers) in want {
        assert_eq!(table[what], answers, "{what}");
    }
}

/// **A chunk that a file of another room has too**, asked for by a member of
/// the first room who is not in the other: what each function answers before
/// the first file is taken down, inside the window, and destroyed. The two
/// files share the first chunk and not the list.
async fn answers_for_a_shared_chunk(dsn: String) {
    let both = r#"{"first", "other"}"#;
    let in_the_first = [
        ("blob_range(chunk)", ["the bytes"; 3]),
        ("file_blobs_of(chunk)", [both, both, r#"{"other"}"#]),
        ("first: audience::may_receive", ["Yes"; 3]),
        ("first: file_plan", ["Some", "Some", "None"]),
        ("first: its own chunk is held", ["true", "true", "false"]),
        (
            "first: may_offer_file_blob",
            ["go", "wait_row", "no_file_row"],
        ),
        ("other: audience::may_receive", ["No"; 3]),
        ("other: file_plan", ["Some"; 3]),
        ("other: may_offer_file_blob", ["not_audience"; 3]),
    ];
    // A member of both rooms: the other file is theirs too.
    let mut in_both = in_the_first;
    in_both[6].1 = ["Yes"; 3];
    in_both[8].1 = ["go"; 3];
    for (member_of_both, want) in [(false, in_the_first), (true, in_both)] {
        let dsn = dsn.replace("node.db", &format!("{member_of_both}-node.db"));
        let table = shared_chunk_table(dsn, member_of_both).await;
        assert_eq!(table.len(), want.len());
        for (what, answers) in want {
            assert_eq!(table[what], answers, "{what}, in both: {member_of_both}");
        }
    }
}

/// The answers of [`answers_for_a_shared_chunk`]: before, in the window,
/// destroyed.
async fn shared_chunk_table(
    dsn: String,
    member_of_both: bool,
) -> std::collections::BTreeMap<&'static str, Vec<String>> {
    let mut table: std::collections::BTreeMap<&str, Vec<String>> = Default::default();
    for state in ["before", "in the window", "destroyed"] {
        let mut sc = scene(&anew(&dsn, &format!("{}.db", state.len())).await).await;
        let bytes = Rng(36).bytes(50_000);
        let mut others = bytes[..20_000].to_vec();
        others.extend(Rng(37).bytes(30_000));
        // The other file is in the author's own room, or in one of all three.
        if member_of_both {
            sc.found_with_duties(true).await;
        }
        let other = sc.chunked(2, &others, 20_000, false).await;
        sc.hold_manifest(&other).await;
        sc.found_with_duties(true).await;
        let first = sc.chunked(1, &bytes, 20_000, false).await;
        sc.hold_manifest(&first).await;
        assert_ne!(first.plan.manifest, other.plan.manifest);
        let e = &sc.node.engine;
        for c in [&other, &first] {
            for (seq, b) in c.plan.chunks.iter().enumerate() {
                e.put_file_chunk(&c.file.row, seq as u64, b).await.unwrap();
            }
        }
        let (row, two) = (&first.file.row, &other.file.row);
        let shared = sha(&first.plan.chunks[0]);
        let (me, peer) = (&sc.node.pen.iss, &sc.whole.pen.iss);
        for (at, of) in [(5000, row), (5001, two)] {
            let here = CustodyState::Here;
            let d = e.own_file_blob_receipt(&sc.node.pen, of, &shared, here, RoomVoice::Public, at);
            let st = e
                .sign_draft(&d.await.expect("receipt"))
                .await
                .expect("sign");
            sc.hold(&st).await;
        }
        if state != "before" {
            let basis = ["community_standards", "ncmec_csam"][usize::from(state == "destroyed")];
            let notice = sc
                .notice(&first.file, &first.file.name.unwrap(), basis)
                .await;
            e.takedown_tombstone(&notice).await.expect("carried out");
        }
        let mut says = |what, answer: String| table.entry(what).or_default().push(answer);
        for (names, of) in [
            (["first: file_plan", "first: audience::may_receive"], row),
            (["other: file_plan", "other: audience::may_receive"], two),
        ] {
            let plan = e.file_plan(of).await.unwrap();
            says(names[0], plan.map_or("None", |_| "Some").to_owned());
            let got =
                on_store!(e, b => ciris_persist::ask::audience::may_receive(b, of, peer).await);
            says(names[1], format!("{:?}", got.unwrap()));
        }
        let named: std::collections::BTreeSet<&str> = e
            .file_blobs_of(&shared)
            .await
            .unwrap()
            .iter()
            .map(|a| if a.row == *row { "first" } else { "other" })
            .collect();
        says("file_blobs_of(chunk)", format!("{named:?}"));
        for (what, sid, size) in [
            ("first: may_offer_file_blob", stream(1), first.plan.size),
            ("other: may_offer_file_blob", stream(2), other.plan.size),
        ] {
            let link = LinkFacts {
                attributed: Some(peer.clone()),
                key_matches_row: true,
                announced: false,
                shaping: LinkShaping::None,
                wants: Want::Bytes,
                whole_size: size,
            };
            let offer = e.may_offer_file_blob(me, peer, &sid, &shared, &link, true);
            says(what, offer.await.unwrap().word().to_string());
        }
        let part = e.blob_range(&shared, 0, 9).await.unwrap();
        says(
            "blob_range(chunk)",
            part.map_or("None", |_| "the bytes").to_owned(),
        );
        let own = e.has_blobs(&[sha(&first.plan.chunks[1])]).await.unwrap()[0];
        says("first: its own chunk is held", own.to_string());
    }
    table
}

/// **A takedown that is reversed.** `owed_files` leaves the file out while it
/// stands and lists it again after, on a node that carried it out and on one
/// that did not; and `begin_blob` takes its chunks again.
async fn a_reversed_takedown(dsn: String) {
    let mut sc = scene(&dsn).await;
    sc.found_with_duties(true).await;
    let c = sc.chunked(1, &Rng(34).bytes(50_000), 20_000, false).await;
    sc.hold_manifest(&c).await;
    let (row, chunks) = (&c.file.row, &c.plan.chunks);
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    e.put_file_chunk(row, 0, &chunks[0]).await.unwrap();
    let owed = || async {
        let mut out = Vec::new();
        for (x, me) in [(e, &sc.node.pen.iss), (w, &sc.whole.pen.iss)] {
            let list = x.owed_files(me, None, 9, None).await.unwrap();
            out.push(list.iter().any(|o| o.row == *row));
        }
        out
    };
    assert_eq!(owed().await, [true, true], "before");
    let name = c.file.name.expect("a name");
    let notice = sc.notice(&c.file, &name, "community_standards").await;
    assert_eq!(owed().await, [false, false], "the notice is held");
    e.takedown_tombstone(&notice).await.expect("carried out");
    assert_eq!(owed().await, [false, false], "carried out on one node");
    let id = sha(&chunks[0]);
    assert_eq!(refused(e, row, &id, 20_000).await, NotKept::TakenDown);

    let d = reconsideration(
        &sc.node.pen,
        &Reconsideration {
            grounds: "procedural_error",
            outcome: Some("reversed"),
            kind: GroupKind::Community,
            group: &sc.group,
            head: Some(&sc.head),
            notice: &notice.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 6000,
        },
    )
    .expect("ruling");
    sc.hold(&e.sign_draft(&d).await.expect("sign")).await;
    assert_eq!(owed().await, [true, true], "reversed: owed again");
    assert!(here(e, row, &chunks[0]).await.held());
    for x in [e, w] {
        let mut r = begin(x, row, &chunks[1]).await;
        send(&mut r, std::slice::from_ref(&chunks[1])).await;
        assert!(r.finish().await.unwrap().held());
    }
}

/// A small file of one room has the bytes of a chunk of another room's file,
/// and is taken down in its own. The mark does not bind the other file.
async fn a_mark_of_another_room(dsn: String) {
    let mut sc = scene(&dsn).await;
    let c = sc.chunked(1, &Rng(35).bytes(50_000), 20_000, false).await;
    sc.hold_manifest(&c).await;
    sc.found_with_duties(false).await;
    let blob = &c.plan.chunks[0];
    let small = sc.small(blob, 2400).await;
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let mut on_its_way = begin(e, &c.file.row, blob).await;
    send(&mut on_its_way, std::slice::from_ref(blob)).await;
    let notice = sc.notice(&small, &sha(blob), "ncmec_csam").await;
    for x in [e, w] {
        x.takedown_tombstone(&notice).await.expect("carried out");
        // The small file itself is down.
        let no = x.put_file_bytes(&small.row, blob).await.unwrap_err();
        assert!(no.to_string().contains("purge_tombstoned"), "{no}");
    }
    let got = on_its_way.finish().await.unwrap();
    assert!(got.held());
    assert_eq!(got, old_way(w, &c.file.row, blob).await.unwrap());
    assert!(here(e, &c.file.row, blob).await.held());
}

/// A manifest may name one id with two lengths. Each position answers for
/// itself, and the blob is not held at every place.
async fn two_lengths(dsn: String) {
    let sc = scene(&dsn).await;
    let mut c = sc.chunked(2, &Rng(4).bytes(60_000), 20_000, true).await;
    let blob = c.plan.chunks[0].clone();
    c.plan.chunks[1] = blob.clone();
    let mut chunks: Vec<ChunkRef> = (0u64..)
        .zip(&c.plan.chunks)
        .map(|(i, b)| ChunkRef {
            sha: sha(b),
            size: b.len() as u32,
            seq: Some(i),
            epoch: Some(4),
        })
        .collect();
    chunks[1].size -= 1;
    let m = ChunkManifest {
        v: CHUNK_MANIFEST_VERSION_STREAM,
        total_size: chunks.iter().map(|c| u64::from(c.size)).sum(),
        chunks,
        chunk_tier: Some(CryptoTier::CommunityDek),
        stream_id: Some(stream(2)),
    };
    c.plan.manifest = m.to_jcs_bytes();
    c.plan.manifest_sha256 = sha(&c.plan.manifest);
    c.plan.size = m.total_size;
    let c = sc.of_plan(2, c.plan, true).await;
    sc.hold_manifest(&c).await;
    let mut r = begin(&sc.node.engine, &c.file.row, &blob).await;
    send(&mut r, std::slice::from_ref(&blob)).await;
    let got = r.finish().await.unwrap();
    assert_eq!(
        got,
        old_way(&sc.whole.engine, &c.file.row, &blob).await.unwrap()
    );
    assert_eq!(
        got,
        Received::Chunk(vec![
            (0, ChunkOutcome::Stored(sha(&blob))),
            (1, ChunkOutcome::NotTheChunk)
        ])
    );
    assert!(!got.held());
}

/// `finish` asks again what can change: a row withdrawn while the bytes came
/// keeps nothing.
async fn withdrawn_on_the_way(dsn: String) {
    let sc = scene(&dsn).await;
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let bytes = Rng(6).bytes(50_000);
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&c).await;
    let small = sc.small(&bytes, 2400).await;
    let blob = &c.plan.chunks[0];
    let mut chunk = begin(e, &c.file.row, blob).await;
    let mut wrong = begin(e, &c.file.row, blob).await;
    let mut file = begin(e, &small.row, &bytes).await;
    send(&mut chunk, std::slice::from_ref(blob)).await;
    send(&mut wrong, &[vec![0; blob.len()]]).await;
    send(&mut file, std::slice::from_ref(&bytes)).await;
    sc.withdraw(&c.file).await;
    sc.withdraw(&small).await;
    assert_eq!(
        chunk.finish().await.unwrap(),
        Received::NotKept(NotKept::Withdrawn)
    );
    assert_eq!(
        wrong.finish().await.unwrap(),
        Received::NotKept(NotKept::NotTheBlob),
        "the bytes are looked at first"
    );
    // A small file's row: the refusal of `put_file_bytes`, an error there.
    let old = old_way(w, &small.row, &bytes).await.unwrap_err();
    assert!(old.to_string().contains("row_withdrawn"), "{old}");
    assert_eq!(
        file.finish().await.unwrap(),
        Received::NotKept(NotKept::Withdrawn),
        "a reason, no error"
    );
    assert_eq!(
        e.has_blobs(&[sha(blob), sha(&bytes)]).await.unwrap(),
        [false, false]
    );
}

/// What a takedown writes first: a tombstone that names the blob.
async fn tombstone(e: &Engine, n: u8, blob: &[u8; 32]) {
    let now = chrono::Utc::now();
    let notice_id = hex::encode([n; 32]);
    let header = PurgeExecution {
        notice_id: notice_id.clone(),
        selection_digest: hex::encode([n; 32]),
        claimant_key_id: "claimant".into(),
        legal_basis: "a basis".into(),
        record_count: 1,
        notice_jcs: String::new(),
        cosignatures_json: "[]".into(),
        executed_by: "node".into(),
        origin: "local".into(),
        executed_at: now,
        admitted_at: now,
        finalized_at: None,
    };
    let record = PurgeTombstone {
        notice_id,
        ordinal: 0,
        plane: PurgePlane::Blob,
        record_ref: hex::encode(blob),
        derived_from: None,
    };
    let put = e.federation_directory();
    put.purge_put_execution(&header, &[record])
        .await
        .expect("the tombstone");
}

/// **What can change between `begin_blob` and `finish`.** The receiver keeps
/// the positions and nothing else, so each of these is heard at `finish`, the
/// old way's answer in the same state is the same, and nothing is held.
async fn changed_on_the_way(dsn: String) {
    let sc = scene(&dsn).await;
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let bytes = b"CHANGED-ON-THE-WAY ".repeat(3_000);
    let mark = b"CHANGED-ON-THE-WAY ".to_vec();
    for (n, what) in [(1u8, "a takedown"), (2, "no manifest"), (3, "no row")] {
        let c = sc
            .chunked(n, &[&[n][..], &bytes].concat(), 20_000, false)
            .await;
        sc.hold_manifest(&c).await;
        let (row, blob) = (&c.file.row, &c.plan.chunks[0]);
        let before = counts(e).await;
        let mut r = begin(e, row, blob).await;
        send(&mut r, std::slice::from_ref(blob)).await;
        for x in [e, w] {
            let dir = x.federation_directory();
            match n {
                // The chunk itself is taken down.
                1 => tombstone(x, n, &sha(blob)).await,
                // The manifest is, and its bytes are deleted.
                2 => {
                    tombstone(x, n, &c.plan.manifest_sha256).await;
                    assert!(
                        on_store!(x, b => b.delete_blob(&c.plan.manifest_sha256).await).unwrap()
                    );
                }
                // The file row is purged.
                _ => {
                    tombstone(x, n, &[n; 32]).await;
                    let (record, notice) = (hex::encode([n; 32]), hex::encode([n; 32]));
                    let gone =
                        dir.purge_drop_tombstoned_row(&row.0, "blob", &record, &notice, None);
                    assert_eq!(gone.await.expect("dropped"), 1);
                }
            }
        }
        let after = counts(e).await;
        let got = r.finish().await;
        match n {
            1 => {
                let old = old_way(w, row, blob).await.unwrap_err();
                assert!(old.to_string().contains("tombstoned"), "{what}: {old}");
                let down = Received::NotKept(NotKept::TakenDown);
                assert_eq!(got.unwrap(), down, "{what}: a reason, no error");
            }
            _ => {
                let no = [NotKept::NoManifest, NotKept::NoFileRow][usize::from(n) - 2];
                assert_eq!(got.unwrap(), Received::NotKept(no), "{what}");
                let old = old_way(w, row, blob).await.unwrap();
                assert_eq!(old, Received::NotKept(no), "{what}");
            }
        }
        assert_eq!(e.has_blobs(&[sha(blob)]).await.unwrap(), [false], "{what}");
        assert_eq!(counts(e).await, after, "{what}: finish kept something");
        if n != 2 {
            assert_eq!(after, before, "{what}");
        }
        if let Some(dir) = folder(&dsn) {
            assert_eq!(
                found_on_disk(&dir, std::slice::from_ref(&mark)),
                vec![],
                "{what}"
            );
        }
    }

    // A withdrawal that cuts nothing yet, on a node whose device keys were
    // never told: the manifest is still there, and still nothing is taken.
    let n = person(0x61, &beside(&dsn)).await;
    let c = sc.chunked(9, &bytes, 20_000, false).await;
    for st in [&sc.author.record, &sc.founding, &c.file.statement] {
        n.engine.put_edition2_statement(st, None).await.unwrap();
    }
    let (row, blob) = (&c.file.row, &c.plan.chunks[0]);
    n.engine
        .put_file_manifest(row, &c.plan.manifest, &c.sth)
        .await
        .unwrap();
    let mut r = begin(&n.engine, row, blob).await;
    send(&mut r, std::slice::from_ref(blob)).await;
    let gone = withdraw_chat(&sc.author, &c.file.statement, &sc.head).await;
    n.engine.put_edition2_statement(&gone, None).await.unwrap();
    assert!(n.engine.file_manifest(row).await.unwrap().is_some());
    assert_eq!(
        r.finish().await.unwrap(),
        Received::NotKept(NotKept::Withdrawn)
    );
    assert_eq!(n.engine.has_blobs(&[sha(blob)]).await.unwrap(), [false]);
}

/// A chunk that came by another way meanwhile, at one of its two positions and
/// then at both: `finish` says of each position what is so.
async fn came_by_another_way(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let half = Rng(21).bytes(20_000);
    let mut bytes = half.repeat(2);
    bytes.extend_from_slice(b"the tail");
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&c).await;
    let row = &c.file.row;
    let stored = ChunkOutcome::Stored(sha(&half));
    let held = ChunkOutcome::AlreadyHeld(sha(&half));
    let mut two = [begin(e, row, &half).await, begin(e, row, &half).await];
    for r in &mut two {
        send(r, std::slice::from_ref(&half)).await;
    }
    let [one, two] = two;
    e.put_file_chunk(row, 1, &half).await.unwrap();
    assert_eq!(
        one.finish().await.unwrap(),
        Received::Chunk(vec![(0, stored), (1, held.clone())])
    );
    assert_eq!(
        two.finish().await.unwrap(),
        Received::Chunk(vec![(0, held.clone()), (1, held)])
    );
    assert!(e.file_chunk(row, 0).await.unwrap().is_some());
}

/// **Why `finish` may keep the positions `begin_blob` read.** A stream has one
/// chunk list for good: another manifest is refused while the first is held,
/// and also after the first was deleted. The first one is taken again.
async fn one_list_for_good(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let bytes = Rng(22).bytes(50_000);
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&c).await;
    let row = &c.file.row;
    // The same stream and size, cut otherwise, with the author's own head.
    let other = sc.chunked(1, &bytes, 25_000, false).await;
    let another = || e.put_file_manifest(row, &other.plan.manifest, &other.sth);
    let conflict = ManifestOutcome::Conflict(c.plan.manifest_sha256);
    assert_eq!(another().await.unwrap(), conflict);
    let blob = &c.plan.chunks[2];
    let mut r = begin(e, row, blob).await;
    send(&mut r, std::slice::from_ref(blob)).await;
    assert!(on_store!(e, b => b.delete_blob(&c.plan.manifest_sha256).await).unwrap());
    assert_eq!(another().await.unwrap(), conflict, "after a delete too");
    assert_eq!(
        e.put_file_manifest(row, &c.plan.manifest, &c.sth)
            .await
            .unwrap(),
        ManifestOutcome::Stored(c.plan.manifest_sha256)
    );
    assert_eq!(
        r.finish().await.unwrap(),
        Received::Chunk(vec![(2, ChunkOutcome::Stored(sha(blob)))])
    );
}

#[cfg(not(feature = "ceg-under-test"))]
/// Every SQL statement that runs on a store in memory, by its text.
static RAN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(not(feature = "ceg-under-test"))]
unsafe extern "C" fn ran(
    _: u32,
    _: *mut std::ffi::c_void,
    statement: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> i32 {
    // SAFETY: SQLite gives a prepared statement here, whose text outlives the
    // call.
    let sql = rusqlite::ffi::sqlite3_sql(statement.cast());
    if !sql.is_null() {
        let sql = std::ffi::CStr::from_ptr(sql).to_string_lossy();
        RAN.lock().unwrap().push(sql.into_owned());
    }
    0
}

#[cfg(not(feature = "ceg-under-test"))]
/// The SQL that ran since the last call, sorted.
fn sql_since() -> Vec<String> {
    let mut sql = std::mem::take(&mut *RAN.lock().unwrap());
    sql.sort();
    sql
}

/// **What a chunk costs.** Counted, not timed: `finish` asks the store what
/// `put_file_chunk` asks it and nothing more, so it does not read the chunk
/// list a second time; and `begin_blob` asks no more than one read of the list
/// does. So a chunk in steps costs no more than the way it was taken before:
/// read the list, put the chunk.
///
/// Only this store is watched. But the rows kept in memory are the whole
/// process's, and other stores push them out: so it runs alone ([`ALONE`]).
#[cfg(not(feature = "ceg-under-test"))]
#[test]
fn a_chunk_costs_no_more_than_before() {
    let _alone = ALONE.write().unwrap_or_else(|e| e.into_inner());
    spawned(false, |dsn| async move {
        let sc = scene(&dsn).await;
        let c = sc.chunked(1, &Rng(23).bytes(90_000), 10_000, true).await;
        sc.hold_manifest(&c).await;
        let (e, row, chunks) = (&sc.node.engine, &c.file.row, &c.plan.chunks);
        let BackendDispatch::Sqlite(b) = e.backend() else {
            panic!("SQLite")
        };
        b.read(|conn| {
            // SAFETY: the connection lives as long as the store, and `ran`
            // takes no context.
            let done = unsafe {
                rusqlite::ffi::sqlite3_trace_v2(
                    conn.handle(),
                    rusqlite::ffi::SQLITE_TRACE_STMT,
                    Some(ran),
                    std::ptr::null_mut(),
                )
            };
            assert_eq!(done, rusqlite::ffi::SQLITE_OK);
        })
        .await;
        let is_list = |sql: &&String| sql.contains("federation_dag_chunks");
        // The first chunk makes the stream's row, the second is like the rest.
        for chunk in &chunks[..2] {
            assert!(old_way(e, row, chunk).await.unwrap().held());
        }
        sql_since();
        let _ = e.file_chunks(row, 0, 1 << 20).await.unwrap();
        let list = sql_since();
        assert_eq!(list.iter().filter(is_list).count(), 1, "the list is seen");
        let _ = e.put_file_chunk(row, 2, &chunks[2]).await.unwrap();
        let put = sql_since();
        assert_eq!(put.iter().filter(is_list).count(), 1);

        for chunk in &chunks[3..6] {
            let mut r = begin(e, row, chunk).await;
            let begun = sql_since();
            assert_eq!(begun.iter().filter(is_list).count(), 1);
            assert!(
                begun.len() <= list.len(),
                "begin asks {} times, the list is read with {}",
                begun.len(),
                list.len()
            );
            send(&mut r, &steps(1, chunk, &mut Rng(1))).await;
            assert!(sql_since().is_empty(), "a write asks nothing");
            assert!(r.finish().await.unwrap().held());
            let done = sql_since();
            assert_eq!(done.len(), put.len(), "finish asks more than the put");
            assert!(done == put, "finish asks something else than the put");
        }
    });
}

/// Two receivers for one blob: a stalled one and one that lies keep nobody
/// out, the first good one is `Stored`, the next `AlreadyHeld`.
async fn two_receivers(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let c = sc.chunked(1, &Rng(7).bytes(50_000), 20_000, false).await;
    sc.hold_manifest(&c).await;
    let row = &c.file.row;
    let blob = &c.plan.chunks[1];
    let stored = Received::Chunk(vec![(1, ChunkOutcome::Stored(sha(blob)))]);
    let held = Received::Chunk(vec![(1, ChunkOutcome::AlreadyHeld(sha(blob)))]);
    let mut stalled = begin(e, row, blob).await;
    let mut liar = begin(e, row, blob).await;
    let mut a = begin(e, row, blob).await;
    let mut b = begin(e, row, blob).await;
    send(&mut stalled, &[blob[..1].to_vec()]).await;
    send(&mut liar, &[vec![0; blob.len()]]).await;
    for part in blob.chunks(7_000) {
        assert!(matches!(a.write(part).await.unwrap(), Wrote::Taken { .. }));
        assert!(matches!(b.write(part).await.unwrap(), Wrote::Taken { .. }));
    }
    assert_eq!(b.finish().await.unwrap(), stored);
    assert_eq!(a.finish().await.unwrap(), held);
    assert_eq!(
        liar.finish().await.unwrap(),
        Received::NotKept(NotKept::NotTheBlob)
    );
    send(&mut stalled, &[blob[1..].to_vec()]).await;
    assert_eq!(stalled.finish().await.unwrap(), held);
    assert_eq!(e.file_chunk(row, 1).await.unwrap().as_ref(), Some(blob));
}

/// A part of a blob is that part of what `ask::blobs::get` gives, and nothing
/// where that gives nothing.
async fn ranges(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let mut rng = Rng(8);
    let bytes = rng.bytes(50_000);
    let clear = sc.chunked(1, &bytes, 20_000, false).await;
    let sealed = sc.chunked(2, &bytes, 20_000, true).await;
    let mut ids = Vec::new();
    for c in [&clear, &sealed] {
        sc.hold_manifest(c).await;
        for (i, chunk) in c.plan.chunks.iter().enumerate() {
            for (from, len) in [(0, 9), (0, 0), (u64::MAX, 1)] {
                assert_eq!(
                    e.blob_range(&sha(chunk), from, len).await.unwrap(),
                    None,
                    "no bytes of a blob that is not held is not an empty part"
                );
            }
            e.put_file_chunk(&c.file.row, i as u64, chunk)
                .await
                .unwrap();
            ids.push(sha(chunk));
        }
    }
    let small = sc.small(&bytes, 2400).await;
    e.put_file_bytes(&small.row, &bytes).await.unwrap();
    ids.push(sha(&bytes));
    for id in &ids {
        let whole = on_store!(e, b => blobs::get(b, id).await).unwrap();
        let whole = whole.expect("held");
        let n = whole.len() as u64;
        let mut asks = vec![
            (0, n),
            (0, 1),
            (n - 1, 1),
            (n - 1, 2),
            (0, n + 1),
            (0, u64::MAX),
            (5, u64::MAX),
            (n, 1),
            (n, 0),
            (n + 1, 1),
            (u64::MAX, u64::MAX),
            (0, 0),
            (7, 0),
        ];
        asks.extend((0..60).map(|_| (rng.below(n + 100), rng.below(n + 100))));
        for (from, len) in asks {
            let part = e.blob_range(id, from, len).await.unwrap().expect("held");
            let a = from.min(n) as usize;
            let z = from.saturating_add(len).min(n) as usize;
            assert_eq!(part.bytes, whole[a..z], "{len} from {from}");
            assert_eq!(part.blob_len, n);
        }
    }
    // Withdrawn and cut: neither has it.
    sc.withdraw(&clear.file).await;
    assert_eq!(
        on_store!(e, b => blobs::get(b, &ids[0]).await).unwrap(),
        None
    );
    for (from, len) in [(0, 9), (0, 0), (u64::MAX, 1)] {
        assert_eq!(e.blob_range(&ids[0], from, len).await.unwrap(), None);
    }
}

/// A file's clear manifest is held under its digest, and `get` gives nothing
/// for it. The store's own range read gives bytes of the FILE there; this door
/// gives nothing. So too for a chunk of another file that has the manifest's
/// bytes.
async fn a_clear_manifest(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let bytes = Rng(9).bytes(50_000);
    let one = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&one).await;
    for (i, chunk) in one.plan.chunks.iter().enumerate() {
        e.put_file_chunk(&one.file.row, i as u64, chunk)
            .await
            .unwrap();
    }
    let m = &one.plan.manifest;
    let nothing = || async {
        assert_eq!(
            on_store!(e, b => blobs::get(b, &sha(m)).await).unwrap(),
            None
        );
        for (from, len) in [(0, 10), (0, 0), (u64::MAX, 1)] {
            assert_eq!(e.blob_range(&sha(m), from, len).await.unwrap(), None);
        }
    };
    nothing().await;
    assert_eq!(
        on_store!(e, b => b.get_blob_range(&sha(m), 0, 9).await).unwrap(),
        Some(BlobRange::Inline(bytes[..10].to_vec())),
        "what this test is about"
    );
    let mut two = m.clone();
    two.resize(20_000, 0);
    let two = sc.chunked(2, &two, m.len(), false).await;
    sc.hold_manifest(&two).await;
    let mut r = begin(e, &two.file.row, m).await;
    send(&mut r, std::slice::from_ref(m)).await;
    assert!(r.finish().await.unwrap().held());
    assert_eq!(e.file_chunk(&two.file.row, 0).await.unwrap(), None);
    nothing().await;
}

/// The four small doors, each beside the function it stands for, on the
/// backend and in the same state.
async fn small_doors(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    for cap in [1024 * 1024, 77_777] {
        on_store!(e, b => b.set_inline_bytes_cap(cap));
        assert_eq!(e.inline_bytes_cap(), cap);
        assert_eq!(on_store!(e, b => b.inline_bytes_cap()), cap);
    }
    let bytes = Rng(12).bytes(50_000);
    let c = sc.chunked(1, &bytes, 20_000, true).await;
    sc.hold_manifest(&c).await;
    e.put_file_chunk(&c.file.row, 1, &c.plan.chunks[1])
        .await
        .unwrap();
    let small = sc.small(&bytes, 2400).await;
    e.put_file_bytes(&small.row, &bytes).await.unwrap();
    let ids = [
        sha(&c.plan.chunks[0]),
        sha(&c.plan.chunks[1]),
        c.plan.manifest_sha256,
        sha(&bytes),
        [8; 32],
        [9; 32],
    ];
    let has = e.has_blobs(&ids).await.unwrap();
    assert_eq!(has, on_store!(e, b => blobs::has(b, &ids).await).unwrap());
    assert_eq!(has, [false, true, true, true, false, false]);
    assert!(e.has_blobs(&[]).await.unwrap().is_empty());
    let mut some = 0;
    for id in &ids {
        let got = e.blob(id).await.unwrap();
        some += usize::from(got.is_some());
        assert_eq!(got, on_store!(e, b => blobs::get(b, id).await).unwrap());
    }
    assert_eq!(some, 2);

    // The cut, on two nodes whose device keys were never told: there the
    // door that admits the withdrawal cuts nothing yet.
    let n = person(0x61, &beside(&dsn)).await;
    let m = person(0x62, "sqlite::memory:").await;
    let w = withdraw_chat(&sc.author, &small.statement, &sc.head).await;
    for p in [&n, &m] {
        for st in [&sc.author.record, &sc.founding, &small.statement] {
            p.engine.put_edition2_statement(st, None).await.unwrap();
        }
        p.engine.put_file_bytes(&small.row, &bytes).await.unwrap();
    }
    // The two answers: the door's on `n`, the function's on `m`.
    let both = |keys: Option<std::collections::BTreeSet<String>>| {
        let (n, m, row) = (&n.engine, &m.engine, &small.row);
        async move {
            let nn = n.local_derived_key_id().await.unwrap();
            let mm = m.local_derived_key_id().await.unwrap();
            let door = with_device_keys(keys.clone(), n.cut_withdrawn_file_blob(row, &nn)).await;
            let cut = async { on_store!(m, b => blobs::cut_if_withdrawn(b, row, &mm).await) };
            let func = with_device_keys(keys, cut).await;
            assert_eq!(format!("{door:?}"), format!("{func:?}"));
            let id = [sha(&Rng(12).bytes(50_000))];
            let held = n.has_blobs(&id).await.unwrap();
            assert_eq!(held, m.has_blobs(&id).await.unwrap());
            (door.ok(), held[0])
        }
    };
    assert_eq!(both(Some(Default::default())).await, (Some(false), true));
    for p in [&n, &m] {
        p.engine.put_edition2_statement(&w, None).await.unwrap();
    }
    // In no scope at all, as a caller outside Persist calls it.
    let (nn, mm) = (
        n.engine.local_derived_key_id().await.unwrap(),
        m.engine.local_derived_key_id().await.unwrap(),
    );
    let door = n.engine.cut_withdrawn_file_blob(&small.row, &nn).await;
    let func = on_store!(m.engine, b => blobs::cut_if_withdrawn(b, &small.row, &mm).await);
    assert_eq!(format!("{door:?}"), format!("{func:?}"));
    assert_ne!(door.ok(), Some(true), "in no scope nothing is cut");
    let untold = both(None).await;
    assert!(
        untold.1 && untold.0 != Some(true),
        "keys not told: {untold:?}"
    );
    assert_eq!(
        both(Some(Default::default())).await,
        (Some(true), false),
        "told, and none of the author's: cut"
    );
    assert_eq!(both(Some(Default::default())).await, (Some(false), false));
}

/// Held shared by every test, and alone by the one that counts.
static ALONE: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// [`spawned`], beside the other tests.
fn run<F, Fut>(on_disk: bool, f: F)
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let _beside = ALONE.read().unwrap_or_else(|e| e.into_inner());
    spawned(on_disk, f);
}

/// Run a test body on a big stack, as `chunked_files` does. `on_disk`: the
/// store of the node under test is a file.
fn spawned<F, Fut>(on_disk: bool, f: F)
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let dir = tempfile::tempdir().expect("folder");
            let dsn = if on_disk {
                format!("sqlite:///{}", dir.path().join("node.db").display())
            } else {
                "sqlite::memory:".to_owned()
            };
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_stack_size(16 << 20)
                .build()
                .expect("runtime")
                // Spawned: so every door's future is `Send`, receivers held
                // across an await among them.
                .block_on(async { tokio::spawn(f(dsn)).await })
                .expect("the test body");
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

/// [`run`] with the node under test on Postgres, in a database of its own, and
/// another for the scenes that want a node more ([`beside`]).
#[cfg(feature = "postgres")]
fn run_pg<F, Fut>(f: F)
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    run(false, |_| async {
        let (Some(node), Some(more)) = (fresh_pg::fresh_pg().await, fresh_pg::fresh_pg().await)
        else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let dsn = node.0.clone();
        let dbs = Dbs {
            node: dsn.clone(),
            more: more.0.clone(),
            all: vec![node, more],
        };
        let test = async {
            f(dsn).await;
            PG.with(|dbs| std::mem::take(&mut dbs.lock().expect("unshared").all))
        };
        for (_, base, name) in PG.scope(std::sync::Mutex::new(dbs), test).await {
            fresh_pg::drop_pg(&base, &name).await;
        }
    });
}

macro_rules! both {
    ($($body:ident),* $(,)?) => {
        mod memory { $( #[test] fn $body() { super::run(false, super::$body); } )* }
        mod file { $( #[test] fn $body() { super::run(true, super::$body); } )* }
        #[cfg(feature = "postgres")]
        mod postgres { $( #[test] fn $body() { super::run_pg(super::$body); } )* }
    };
}

both!(
    steps_are_the_whole,
    nothing_is_left,
    begin_refuses_alike,
    here_already,
    one_manifest_two_streams,
    taken_down,
    answers_for_a_large_file,
    answers_for_a_shared_chunk,
    a_reversed_takedown,
    a_mark_of_another_room,
    two_lengths,
    withdrawn_on_the_way,
    changed_on_the_way,
    came_by_another_way,
    one_list_for_good,
    two_receivers,
    ranges,
    a_clear_manifest,
    small_doors,
);
