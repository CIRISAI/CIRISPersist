//! CIRISPersist#1389 (step 2) — the doors that take a file's bytes in steps
//! and serve a part of a chunk (`src/engine/piece_doors.rs`), on SQLite in
//! memory and in a file.
//!
//! Every answer is compared with the door that takes, or gives, the bytes
//! whole. Where that door would change the state, a second node (`whole`)
//! stands in the same state and is asked there.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::chunks::{
    plan_file, ChunkError, ChunkOutcome, ManifestOutcome, PlannedFile, StreamKey,
};
use ciris_persist::ask::produce::{
    file_row, ContentFacts, FileAddress, FileBody, GroupKind, RoomVoice,
};
use ciris_persist::engine::piece_doors::{Begun, ChunkReceiver, FileReceiver, Wrote};
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::at_rest_cascade::AT_REST_ENVELOPE_OVERHEAD;
use ciris_persist::federation::blobs::{ChunkManifest, ChunkRef, CHUNK_MANIFEST_VERSION_STREAM};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::types::cohort_scope::CryptoTier;
use ciris_persist::federation::{BlobRange, BlobStorage as _};
use ciris_persist::store::SqliteBackend;
use ciris_persist::Engine;
use erase_scene::*;
use sha2::Digest as _;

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

    async fn withdraw(&self, f: &File) {
        let w = withdraw_chat(&self.author, &f.statement, &self.head).await;
        self.hold(&w).await;
    }
}

fn stream(n: u8) -> String {
    format!("file-{}", hex::encode([n; 32]))
}

#[allow(irrefutable_let_patterns)]
fn store(e: &Engine) -> &SqliteBackend {
    let BackendDispatch::Sqlite(b) = e.backend() else {
        panic!("SQLite")
    };
    b
}

/// How many rows each table has that a byte door writes.
async fn counts(e: &Engine) -> Vec<i64> {
    store(e)
        .read(|c| {
            [
                "federation_blobs",
                "federation_streams",
                "federation_stream_chunks",
                "federation_stream_epoch_counts",
            ]
            .iter()
            .map(|t| c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0)))
            .collect::<Result<Vec<i64>, _>>()
        })
        .await
        .expect("count")
}

async fn begin(e: &Engine, row: &RowId, seq: u64, len: usize) -> ChunkReceiver {
    match e.begin_file_chunk(row, seq, len as u64).await.unwrap() {
        Begun::Receiver(r) => r,
        Begun::Refused(o) => panic!("begin: {o:?}"),
    }
}

async fn begin_file(e: &Engine, row: &RowId, len: usize) -> FileReceiver {
    match e.begin_file_bytes(row, len as u64).await.unwrap() {
        Begun::Receiver(r) => r,
        Begun::Refused(o) => panic!("begin: {o:?}"),
    }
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
async fn send(r: &mut ChunkReceiver, parts: &[Vec<u8>]) {
    let mut missing = r.missing();
    for p in parts {
        missing -= p.len() as u64;
        assert_eq!(r.write(p).await.unwrap(), Wrote::Taken { missing });
    }
}

/// Every way of cutting gets the whole door's verdict, and the same bytes
/// are held after it. Clear and sealed.
async fn steps_are_the_whole(dsn: String) {
    let sc = scene(&dsn).await;
    let mut rng = Rng(11);
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let bytes = rng.bytes(100_000);
    for (n, sealed) in [(1, false), (2, true)] {
        let c = sc.chunked(n, &bytes, 21_000, sealed).await;
        sc.hold_manifest(&c).await;
        assert_eq!(c.plan.chunks.len(), 5);
        // Twice: the second time every chunk is held.
        for held in [false, true] {
            for (i, chunk) in c.plan.chunks.iter().enumerate() {
                let seq = i as u64;
                let mut r = begin(e, &c.file.row, seq, chunk.len()).await;
                send(&mut r, &steps(i % 4, chunk, &mut rng)).await;
                assert_eq!(
                    e.file_chunk(&c.file.row, seq).await.unwrap().is_some(),
                    held,
                    "nothing is held before finish"
                );
                let got = r.finish().await.unwrap();
                let whole = w.put_file_chunk(&c.file.row, seq, chunk).await.unwrap();
                assert_eq!(got, whole, "chunk {i}, sealed {sealed}");
                assert_eq!(
                    got,
                    if held {
                        ChunkOutcome::AlreadyHeld(sha(chunk))
                    } else {
                        ChunkOutcome::Stored(sha(chunk))
                    }
                );
                assert_eq!(
                    e.file_chunk(&c.file.row, seq).await.unwrap().as_ref(),
                    Some(chunk)
                );
            }
        }
        assert!(e.file_holdings(&c.file.row).await.unwrap().unwrap().whole());
        assert_eq!(counts(e).await, counts(w).await);
    }
    // A chunk of the usual size, in records of 16 KiB.
    let big = rng.bytes(600 * 1024);
    let c = sc.chunked(3, &big, 512 * 1024, false).await;
    sc.hold_manifest(&c).await;
    let mut r = begin(e, &c.file.row, 0, 512 * 1024).await;
    send(&mut r, &steps(1, &c.plan.chunks[0], &mut rng)).await;
    assert_eq!(
        r.finish().await.unwrap(),
        ChunkOutcome::Stored(sha(&c.plan.chunks[0]))
    );
    assert_eq!(
        e.file_chunk(&c.file.row, 0).await.unwrap().as_ref(),
        Some(&c.plan.chunks[0])
    );
}

/// A wrong byte, too many, too few, an abort and a drop leave nothing held,
/// in the tables and in the files.
async fn nothing_is_left(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let mark = b"PIECE-DOOR-MARK ".to_vec();
    let bytes: Vec<u8> = mark.iter().copied().cycle().take(40_000).collect();
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&c).await;
    let row = &c.file.row;
    let chunk = &c.plan.chunks[0];
    let before = counts(e).await;
    let clean = |what: &'static str| {
        let (before, dsn, mark) = (before.clone(), dsn.clone(), mark.clone());
        async move {
            assert_eq!(e.file_chunk(row, 0).await.unwrap(), None, "{what}");
            assert_eq!(
                e.file_holdings(row).await.unwrap().unwrap().missing().len(),
                2,
                "{what}"
            );
            assert_eq!(counts(e).await, before, "{what}: a table grew");
            if let Some(dir) = folder(&dsn) {
                assert_eq!(found_on_disk(&dir, &[mark]), vec![], "{what}: on disk");
            }
        }
    };

    for at in [0, 9_999, 19_999] {
        let mut wrong = chunk.clone();
        wrong[at] ^= 1;
        let mut r = begin(e, row, 0, wrong.len()).await;
        assert_eq!(r.write(&wrong).await.unwrap(), Wrote::Taken { missing: 0 });
        assert_eq!(r.finish().await.unwrap(), ChunkOutcome::NotTheChunk);
        clean("a wrong byte").await;
    }

    // One byte too many, at the end and in one step; the right bytes came
    // first, and still it is not the chunk.
    let mut r = begin(e, row, 0, chunk.len()).await;
    assert_eq!(r.write(chunk).await.unwrap(), Wrote::Taken { missing: 0 });
    assert_eq!(r.write(b"x").await.unwrap(), Wrote::TooMany);
    assert_eq!(r.write(b"").await.unwrap(), Wrote::TooMany, "no way back");
    assert_eq!(r.finish().await.unwrap(), ChunkOutcome::NotTheChunk);
    clean("too many, at the end").await;
    let mut long = chunk.clone();
    long.push(0);
    let mut r = begin(e, row, 0, chunk.len()).await;
    assert_eq!(r.write(&long).await.unwrap(), Wrote::TooMany);
    assert_eq!(r.write(chunk).await.unwrap(), Wrote::TooMany, "no way back");
    assert_eq!(r.finish().await.unwrap(), ChunkOutcome::NotTheChunk);
    clean("too many, in one step").await;

    let mut r = begin(e, row, 0, chunk.len()).await;
    assert_eq!(
        r.write(&chunk[..19_999]).await.unwrap(),
        Wrote::Taken { missing: 1 }
    );
    assert_eq!(r.finish().await.unwrap(), ChunkOutcome::NotTheChunk);
    clean("too few").await;
    let r = begin(e, row, 0, chunk.len()).await;
    assert_eq!(r.finish().await.unwrap(), ChunkOutcome::NotTheChunk);
    clean("none at all").await;

    let mut r = begin(e, row, 0, chunk.len()).await;
    assert_eq!(r.write(chunk).await.unwrap(), Wrote::Taken { missing: 0 });
    r.abort().await.unwrap();
    clean("an abort").await;
    let mut r = begin(e, row, 0, chunk.len()).await;
    assert_eq!(r.write(chunk).await.unwrap(), Wrote::Taken { missing: 0 });
    drop(r);
    clean("a drop").await;

    // And after all of it the chunk is taken, and the search finds it.
    let mut r = begin(e, row, 0, chunk.len()).await;
    assert_eq!(r.write(chunk).await.unwrap(), Wrote::Taken { missing: 0 });
    assert_eq!(r.finish().await.unwrap(), ChunkOutcome::Stored(sha(chunk)));
    assert_ne!(counts(e).await, before);
    if let Some(dir) = folder(&dsn) {
        assert_ne!(found_on_disk(&dir, &[mark]), vec![]);
    }
}

/// The folder of a store in a file.
fn folder(dsn: &str) -> Option<std::path::PathBuf> {
    let path = dsn.strip_prefix("sqlite:///")?;
    Some(std::path::Path::new(path).parent()?.to_path_buf())
}

/// `begin` for a chunk of `len` bytes answers what the whole door answers
/// for `bodies` of that length, on the same node, and it writes nothing.
async fn refused_alike(e: &Engine, row: &RowId, seq: u64, bodies: &[&[u8]], want: ChunkOutcome) {
    let before = counts(e).await;
    let got = match e
        .begin_file_chunk(row, seq, bodies[0].len() as u64)
        .await
        .unwrap()
    {
        Begun::Refused(o) => o,
        Begun::Receiver(_) => panic!("begin took what must be {want:?}"),
    };
    assert_eq!(got, want);
    for b in bodies {
        assert_eq!(e.put_file_chunk(row, seq, b).await.unwrap(), got);
    }
    assert_eq!(counts(e).await, before);
}

/// Each early refusal of `begin_file_chunk`, beside the whole door's answer.
async fn begin_refuses_alike(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let mut rng = Rng(5);
    let bytes = rng.bytes(50_000);
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    let row = &c.file.row;
    let right = &c.plan.chunks[0][..];
    let zeros = vec![0; right.len()];

    refused_alike(e, row, 0, &[right, &zeros], ChunkOutcome::NoFileRow).await;
    let small = sc.small(&bytes[..30_000], 2400).await;
    refused_alike(e, &small.row, 0, &[right, &zeros], ChunkOutcome::NotChunked).await;
    sc.hold(&c.file.statement).await;
    refused_alike(e, row, 0, &[right, &zeros], ChunkOutcome::NoManifest).await;
    e.put_file_manifest(row, &c.plan.manifest, &c.sth)
        .await
        .unwrap();
    for seq in [3, 99, u64::MAX] {
        refused_alike(e, row, seq, &[right, &zeros], ChunkOutcome::NotInManifest).await;
    }
    // Other lengths, that of another chunk of the file among them.
    for body in [&right[..19_999], &bytes[..20_001], &c.plan.chunks[2], b""] {
        refused_alike(e, row, 0, &[body], ChunkOutcome::NotTheChunk).await;
    }

    // Over the cap: the store's error, word for word.
    store(e).set_inline_bytes_cap(19_999);
    let early = e.begin_file_chunk(row, 0, 20_000).await.unwrap_err();
    let whole = e.put_file_chunk(row, 0, right).await.unwrap_err();
    assert_eq!(early.to_string(), whole.to_string());
    assert!(matches!(early, ChunkError::Store(_)), "{early:?}");
    // At the cap it is taken.
    store(e).set_inline_bytes_cap(20_000);
    let mut r = begin(e, row, 0, 20_000).await;
    send(&mut r, &[right.to_vec()]).await;
    assert_eq!(r.finish().await.unwrap(), ChunkOutcome::Stored(sha(right)));
    // The one difference that is written down: held, and the cap lowered.
    store(e).set_inline_bytes_cap(19_999);
    assert!(e.begin_file_chunk(row, 0, 20_000).await.is_err());
    assert_eq!(
        e.put_file_chunk(row, 0, right).await.unwrap(),
        ChunkOutcome::AlreadyHeld(sha(right))
    );
    store(e).set_inline_bytes_cap(1024 * 1024);

    // A sealed chunk too short to be sealed at all, as a manifest may name it.
    let short = vec![7u8; AT_REST_ENVELOPE_OVERHEAD - 1];
    let mut s = sc.chunked(2, &bytes, 20_000, true).await;
    s.plan.chunks[1] = short.clone();
    let m = ChunkManifest {
        v: CHUNK_MANIFEST_VERSION_STREAM,
        total_size: s.plan.chunks.iter().map(|c| c.len() as u64).sum(),
        chunks: (0u64..)
            .zip(&s.plan.chunks)
            .map(|(i, c)| ChunkRef {
                sha: sha(c),
                size: c.len() as u32,
                seq: Some(i),
                epoch: Some(4),
            })
            .collect(),
        chunk_tier: Some(CryptoTier::CommunityDek),
        stream_id: Some(stream(2)),
    };
    s.plan.manifest = m.to_jcs_bytes();
    s.plan.manifest_sha256 = sha(&s.plan.manifest);
    s.plan.size = m.total_size;
    let s = sc.of_plan(2, s.plan, true).await;
    sc.hold_manifest(&s).await;
    refused_alike(e, &s.file.row, 1, &[&short], ChunkOutcome::NotTheChunk).await;

    // Withdrawn: said before the wait for a manifest, which is cut with it.
    sc.withdraw(&c.file).await;
    for seq in [0, 99] {
        refused_alike(e, row, seq, &[right, &zeros], ChunkOutcome::Withdrawn).await;
    }
}

/// `finish` asks everything again: a row withdrawn while the bytes came
/// keeps nothing, whether all of them came or not.
async fn withdrawn_on_the_way(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let bytes = Rng(6).bytes(50_000);
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&c).await;
    let chunk = &c.plan.chunks[0];
    let mut all = begin(e, &c.file.row, 0, chunk.len()).await;
    let mut some = begin(e, &c.file.row, 0, chunk.len()).await;
    let mut over = begin(e, &c.file.row, 0, chunk.len()).await;
    send(&mut all, std::slice::from_ref(chunk)).await;
    send(&mut some, &[chunk[..5].to_vec()]).await;
    assert_eq!(over.write(&bytes).await.unwrap(), Wrote::TooMany);
    sc.withdraw(&c.file).await;
    for r in [all, some, over] {
        assert_eq!(r.finish().await.unwrap(), ChunkOutcome::Withdrawn);
    }
    assert_eq!(e.file_chunk(&c.file.row, 0).await.unwrap(), None);
    assert_eq!(e.blob_len(&sha(chunk)).await.unwrap(), None);
}

/// Two receivers for one chunk: a stalled one and one that lies keep nobody
/// out, the first good one is `Stored`, the next `AlreadyHeld`.
async fn two_receivers(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let bytes = Rng(7).bytes(50_000);
    let c = sc.chunked(1, &bytes, 20_000, false).await;
    sc.hold_manifest(&c).await;
    let row = &c.file.row;
    let chunk = &c.plan.chunks[1];
    let mut stalled = begin(e, row, 1, chunk.len()).await;
    let mut liar = begin(e, row, 1, chunk.len()).await;
    let mut a = begin(e, row, 1, chunk.len()).await;
    let mut b = begin(e, row, 1, chunk.len()).await;
    send(&mut stalled, &[chunk[..1].to_vec()]).await;
    send(&mut liar, &[vec![0; chunk.len()]]).await;
    for (x, y) in chunk.chunks(7_000).zip(chunk.chunks(7_000)) {
        assert!(matches!(a.write(x).await.unwrap(), Wrote::Taken { .. }));
        assert!(matches!(b.write(y).await.unwrap(), Wrote::Taken { .. }));
    }
    assert_eq!(b.finish().await.unwrap(), ChunkOutcome::Stored(sha(chunk)));
    assert_eq!(
        a.finish().await.unwrap(),
        ChunkOutcome::AlreadyHeld(sha(chunk))
    );
    assert_eq!(liar.finish().await.unwrap(), ChunkOutcome::NotTheChunk);
    send(&mut stalled, &[chunk[1..].to_vec()]).await;
    assert_eq!(
        stalled.finish().await.unwrap(),
        ChunkOutcome::AlreadyHeld(sha(chunk))
    );
    assert_eq!(e.file_chunk(row, 1).await.unwrap().as_ref(), Some(chunk));
}

/// A part of a chunk is that part of what `file_chunk` gives, and nothing
/// where that gives nothing.
async fn ranges(dsn: String) {
    let sc = scene(&dsn).await;
    let e = &sc.node.engine;
    let mut rng = Rng(8);
    let bytes = rng.bytes(50_000);
    let clear = sc.chunked(1, &bytes, 20_000, false).await;
    let sealed = sc.chunked(2, &bytes, 20_000, true).await;
    assert_eq!(
        e.file_chunk_range(&clear.file.row, 0, 0, 9).await.unwrap(),
        None,
        "no row"
    );
    for c in [&clear, &sealed] {
        sc.hold_manifest(c).await;
        let row = &c.file.row;
        assert_eq!(e.file_chunk_range(row, 1, 0, 9).await.unwrap(), None);
        assert_eq!(
            e.file_chunk_range(row, 1, 0, 0).await.unwrap(),
            None,
            "no bytes of a chunk that is not held is not an empty part"
        );
        for (i, chunk) in c.plan.chunks.iter().enumerate() {
            e.put_file_chunk(row, i as u64, chunk).await.unwrap();
        }
        for seq in [3, 99] {
            assert_eq!(e.file_chunk_range(row, seq, 0, 9).await.unwrap(), None);
        }
        for i in 0..3u64 {
            let whole = e.file_chunk(row, i).await.unwrap().expect("held");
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
                let part = e
                    .file_chunk_range(row, i, from, len)
                    .await
                    .unwrap()
                    .expect("held");
                let a = from.min(n) as usize;
                let z = from.saturating_add(len).min(n) as usize;
                assert_eq!(part.bytes, whole[a..z], "chunk {i}, {len} from {from}");
                assert_eq!(part.chunk_len, n);
            }
        }
    }
    // A small file is not served by position, by either door.
    let small = sc.small(&bytes, 2400).await;
    e.put_file_bytes(&small.row, &bytes).await.unwrap();
    assert_eq!(e.file_chunk(&small.row, 0).await.unwrap(), None);
    assert_eq!(e.file_chunk_range(&small.row, 0, 0, 9).await.unwrap(), None);
    // Withdrawn and cut: neither door has it.
    sc.withdraw(&clear.file).await;
    assert_eq!(e.file_chunk(&clear.file.row, 0).await.unwrap(), None);
    for (from, len) in [(0, 9), (0, 0), (u64::MAX, 1)] {
        assert_eq!(
            e.file_chunk_range(&clear.file.row, 0, from, len)
                .await
                .unwrap(),
            None
        );
    }
}

/// A chunk whose bytes are the manifest of another file held here is held as
/// that manifest. `file_chunk` serves nothing there, and so does the range:
/// the store's own range read would give the other file's bytes.
async fn another_files_manifest(dsn: String) {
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
    let mut two = m.clone();
    two.resize(20_000, 0);
    let two = sc.chunked(2, &two, m.len(), false).await;
    sc.hold_manifest(&two).await;
    let mut r = begin(e, &two.file.row, 0, m.len()).await;
    send(&mut r, std::slice::from_ref(m)).await;
    assert_eq!(r.finish().await.unwrap(), ChunkOutcome::Stored(sha(m)));

    assert_eq!(e.file_chunk(&two.file.row, 0).await.unwrap(), None);
    assert_eq!(
        store(e).get_blob_range(&sha(m), 0, 9).await.unwrap(),
        Some(BlobRange::Inline(bytes[..10].to_vec())),
        "what this test is about"
    );
    for (from, len) in [(0, 10), (0, 0), (u64::MAX, 1)] {
        assert_eq!(
            e.file_chunk_range(&two.file.row, 0, from, len)
                .await
                .unwrap(),
            None
        );
    }
}

/// The same for a small file's bytes, beside `put_file_bytes`.
async fn small_files(dsn: String) {
    let sc = scene(&dsn).await;
    let (e, w) = (&sc.node.engine, &sc.whole.engine);
    let mut rng = Rng(10);

    // Refused before a byte is sent.
    let c = sc.chunked(1, &rng.bytes(50_000), 20_000, false).await;
    for held in [false, true] {
        if held {
            sc.hold(&c.file.statement).await;
        }
        let early = match e.begin_file_bytes(&c.file.row, 9).await.unwrap() {
            Begun::Refused(o) => o,
            Begun::Receiver(_) => panic!("begin took it"),
        };
        assert_eq!(early, e.put_file_bytes(&c.file.row, &[0; 9]).await.unwrap());
    }

    for how in 0..4 {
        let bytes = rng.bytes(30_000);
        let f = sc.small(&bytes, 3000 + how as u64).await;
        let before = counts(e).await;

        // A wrong byte, too few, too many, an abort, a drop.
        let mut wrong = bytes.clone();
        wrong[29_999] ^= 1;
        let mut r = begin_file(e, &f.row, wrong.len()).await;
        assert_eq!(r.write(&wrong).await.unwrap(), Wrote::Taken { missing: 0 });
        assert_eq!(
            r.finish().await.unwrap(),
            w.put_file_bytes(&f.row, &wrong).await.unwrap()
        );
        // The declared length is one too long: all of the file came, and the
        // sender did not keep its word.
        let mut r = begin_file(e, &f.row, bytes.len() + 1).await;
        assert_eq!(r.write(&bytes).await.unwrap(), Wrote::Taken { missing: 1 });
        assert_eq!(
            r.finish().await.unwrap(),
            ciris_persist::ask::blobs::PutOutcome::NotTheAddress
        );
        let mut r = begin_file(e, &f.row, bytes.len()).await;
        assert_eq!(r.write(&bytes).await.unwrap(), Wrote::Taken { missing: 0 });
        assert_eq!(r.write(&[0]).await.unwrap(), Wrote::TooMany);
        assert_eq!(
            r.finish().await.unwrap(),
            ciris_persist::ask::blobs::PutOutcome::NotTheAddress
        );
        let mut r = begin_file(e, &f.row, bytes.len()).await;
        assert_eq!(r.write(&bytes).await.unwrap(), Wrote::Taken { missing: 0 });
        r.abort().await.unwrap();
        let mut r = begin_file(e, &f.row, bytes.len()).await;
        assert_eq!(r.write(&bytes).await.unwrap(), Wrote::Taken { missing: 0 });
        drop(r);
        assert_eq!(counts(e).await, before);
        assert_eq!(e.file_bytes(&sha(&bytes)).await.unwrap(), None);

        // Over the cap, word for word.
        store(e).set_inline_bytes_cap(29_999);
        assert_eq!(
            e.begin_file_bytes(&f.row, 30_000)
                .await
                .unwrap_err()
                .to_string(),
            e.put_file_bytes(&f.row, &bytes)
                .await
                .unwrap_err()
                .to_string()
        );
        store(e).set_inline_bytes_cap(1024 * 1024);

        // Taken, then held already.
        for _ in 0..2 {
            let mut r = begin_file(e, &f.row, bytes.len()).await;
            for p in steps(how, &bytes, &mut rng) {
                assert!(matches!(r.write(&p).await.unwrap(), Wrote::Taken { .. }));
            }
            assert_eq!(r.missing(), 0);
            assert_eq!(
                r.finish().await.unwrap(),
                w.put_file_bytes(&f.row, &bytes).await.unwrap()
            );
            assert_eq!(
                e.file_bytes(&sha(&bytes)).await.unwrap().as_ref(),
                Some(&bytes)
            );
        }
        // Withdrawn: the bytes go, and both doors refuse alike.
        sc.withdraw(&f).await;
        let mut r = begin_file(e, &f.row, bytes.len()).await;
        assert_eq!(r.write(&bytes).await.unwrap(), Wrote::Taken { missing: 0 });
        let steps = r.finish().await.unwrap_err();
        let whole = w.put_file_bytes(&f.row, &bytes).await.unwrap_err();
        assert_eq!(steps.to_string(), whole.to_string());
        assert_eq!(e.file_bytes(&sha(&bytes)).await.unwrap(), None);
    }
}

/// Run a test body on a big stack, as `chunked_files` does. `on_disk`: the
/// store of the node under test is a file.
fn run<F, Fut>(on_disk: bool, f: F)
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

macro_rules! both {
    ($($body:ident),* $(,)?) => {
        mod memory { $( #[test] fn $body() { super::run(false, super::$body); } )* }
        mod file { $( #[test] fn $body() { super::run(true, super::$body); } )* }
    };
}

both!(
    steps_are_the_whole,
    nothing_is_left,
    begin_refuses_alike,
    withdrawn_on_the_way,
    two_receivers,
    ranges,
    another_files_manifest,
    small_files,
);
