//! One of the two stores, behind its address, in a process of its own.
//!
//! Persist keeps readings in memory for the whole process, for the two newest
//! generations it saw. Two stores in one process push each other's out at
//! every step: each reading would begin from nothing, and what a side keeps
//! would never be tested. A node has one store, so each side has a process
//! ([`serve`]); the test talks to it ([`super::pair`]).

use super::bytes;
use super::planted::{Kind, Plant, Planted};
use super::reads::{ask, Ans, Read};
use super::roots;
use super::rules::TOKEN_TWICE;
use super::small;
use super::world::{genesis as genesis_of_the_world, node_ref, Door, Op, Step, NODE_SEED};
use ciris_keyring::{Ed25519SoftwareSigner, MlDsa65SoftwareSigner};
use ciris_persist::ask::admit::admit;
use ciris_persist::ask::concluded::SeatsConcluded;
use ciris_persist::ask::moderation::{members_action_tombstone, members_report_removed};
use ciris_persist::ask::own_copy::Answer;
use ciris_persist::ask::rows::{decode_statement, forget_kept_for_tests};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::ask::takedown::origin::LOCAL;
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::edition2::fixture_genesis::install_ceremony_v2;
use ciris_persist::federation::edition2::genesis::set_test_reader_anchor;
use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::{Generation, StatementCursor};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::host::{Clock, HostSeams};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value as Json};
use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The one clock of the process, set by the test before every step. All of
/// Persist reads its time through `host::clock`, so both stores, the engine's
/// doors included, read the same instant.
///
/// With it goes Persist's single-thread profile (`HostSeams`): a store does
/// its work on the thread that asks, not on a pool. It is what a node of one
/// thread runs, no answer depends on which thread was first, and it saves
/// the handing over, which was a third of the time. `BESIDE_POOL=1` keeps the
/// native pool.
struct WorldClock {
    now_ms: AtomicI64,
    /// The latest instant ever set: the monotonic reading never goes back.
    most: AtomicI64,
    /// What passed while the world stood still ([`quiet`]): for the monotonic
    /// reading alone.
    beside: AtomicI64,
}

impl Clock for WorldClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp_millis(self.now_ms.load(Ordering::SeqCst))
            .expect("an instant of the world")
    }
    fn monotonic(&self) -> std::time::Duration {
        let ms = self.most.load(Ordering::SeqCst) + self.beside.load(Ordering::SeqCst);
        std::time::Duration::from_millis(u64::try_from(ms).unwrap_or(0))
    }
}

static CLOCK: OnceLock<Arc<WorldClock>> = OnceLock::new();

pub fn set_clock(now_ms: i64) {
    let c = CLOCK.get_or_init(|| {
        let c = Arc::new(WorldClock {
            now_ms: AtomicI64::new(0),
            most: AtomicI64::new(0),
            beside: AtomicI64::new(0),
        });
        let seams = if std::env::var("BESIDE_POOL").is_ok() {
            HostSeams::native()
        } else {
            HostSeams::single_thread()
        };
        seams.with_clock(c.clone()).install();
        c
    });
    c.now_ms.store(now_ms, Ordering::SeqCst);
    c.most.fetch_max(now_ms, Ordering::SeqCst);
}

/// What a store said at a `Mark` step.
#[derive(Clone, Debug)]
pub struct MarkAt {
    /// The step's number.
    pub n: u64,
    /// The open of the store it was made in.
    pub open: u64,
    pub generation: Option<Generation>,
    /// The place in the feed after everything served so far.
    pub cursor: Option<StatementCursor>,
}

impl MarkAt {
    fn to_json(&self) -> Json {
        json!({
            "n": self.n,
            "open": self.open,
            "generation": self.generation.map(|g| (hex::encode(g.token), g.seq)),
            "cursor": self.cursor.map(|c| (c.admitted_us, hex::encode(c.statement_id))),
        })
    }

    fn from_json(v: &Json) -> MarkAt {
        fn array<const N: usize>(v: &Json) -> [u8; N] {
            let mut b = [0u8; N];
            hex::decode_to_slice(v.as_str().expect("hex"), &mut b).expect("hex");
            b
        }
        MarkAt {
            n: v["n"].as_u64().expect("a number"),
            open: v["open"].as_u64().expect("a number"),
            generation: v["generation"].as_array().map(|g| Generation {
                token: array(&g[0]),
                seq: g[1].as_u64().expect("a number"),
            }),
            cursor: v["cursor"].as_array().map(|c| StatementCursor {
                admitted_us: c[0].as_i64().expect("a number"),
                statement_id: array(&c[1]),
            }),
        }
    }
}

pub struct Side {
    url: String,
    signer: Arc<LocalSigner>,
    plant: Option<Plant>,
    pub fired: Arc<AtomicU64>,
    engine: Option<Engine>,
    dir: Option<Arc<dyn FederationDirectory>>,
    planted: Option<Arc<Planted>>,
    pub marks: Vec<MarkAt>,
    /// How often the store was closed and opened (a store in memory counts too,
    /// so that both sides have the same number).
    pub opens: u64,
    /// Say to each new engine which keys this device holds of its own (in most
    /// worlds none). `None`: say nothing.
    tell_keys: Option<BTreeSet<String>>,
    tokens: Mutex<Tokens>,
}

/// What a side remembers of the generations it was given.
#[derive(Default)]
struct Tokens {
    /// The last one asked for in this open.
    last: Option<Generation>,
    /// The last token given, over the opens.
    latest: Option<[u8; 16]>,
    all: BTreeSet<[u8; 16]>,
}

/// From one generation to the next: did the token move, and `seq` by how much.
pub fn moved(from: &Generation, to: &Generation) -> (bool, i128) {
    (
        from.token != to.token,
        i128::from(to.seq) - i128::from(from.seq),
    )
}

/// The node's own key: the same on both sides. It is nobody's device in the
/// world, so what a person withdraws is erased here.
fn node_signer() -> Arc<LocalSigner> {
    let seed = NODE_SEED;
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "beside").expect("signer");
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "beside".into(),
        Some(Arc::new(mldsa)),
        Some("beside".into()),
    ))
}

async fn tell_keys(engine: &Engine, keys: BTreeSet<String>) {
    engine
        .set_local_device_keys(keys)
        .await
        .unwrap_or_else(|e| panic!("device keys: {e}"));
}

impl Side {
    pub async fn open(
        url: &str,
        plant: Option<Plant>,
        genesis: bool,
        tell_keys: Option<BTreeSet<String>>,
    ) -> Side {
        let mut s = Side {
            url: url.to_owned(),
            signer: node_signer(),
            plant,
            fired: Arc::default(),
            engine: None,
            dir: None,
            planted: None,
            marks: Vec::new(),
            opens: 0,
            tell_keys,
            tokens: Mutex::default(),
        };
        s.connect(None).await;
        if genesis {
            // Held already after a kill: then this only names the root again,
            // which the process keeps in memory.
            let c = genesis_of_the_world();
            install_ceremony_v2(s.engine().federation_directory().as_ref(), &c)
                .await
                .unwrap_or_else(|e| panic!("the test's genesis is not taken: {e}"));
            set_test_reader_anchor(c.object_id);
        }
        s
    }

    /// Open the store at its address, or make a new engine over a backend that
    /// stays open.
    async fn connect(&mut self, over: Option<BackendDispatch>) {
        let engine = match over {
            None => Engine::with_signer_pre_genesis(self.signer.clone(), &self.url)
                .await
                .unwrap_or_else(|e| panic!("{} does not open: {e}", self.url)),
            Some(b) => Engine::try_from_shared_with_local(
                b,
                Arc::new(Ed25519SoftwareSigner::from_bytes(&NODE_SEED, "beside").expect("signer")),
                Some(self.signer.clone()),
            )
            .unwrap_or_else(|e| panic!("a new engine: {e}")),
        };
        #[cfg(feature = "ceg-under-test")]
        super::loss::go_on(&engine);
        // Told which keys of its own this device holds: a withdrawal waits
        // for good on a node that was never told.
        // (It runs the withdrawal sweep: a run that leaves the sweep out leaves
        // this out.)
        if let Some(keys) = self.tell_keys.clone() {
            tell_keys(&engine, keys).await;
        }
        let raw = engine.federation_directory();
        self.dir = Some(match &self.plant {
            Some(p) => {
                // The wrapper outlives a close: it remembers what it saw.
                let w = Arc::new(Planted::new(raw, p.clone(), self.fired.clone()));
                if let Some(old) = &self.planted {
                    w.take_memory(old);
                }
                self.planted = Some(w.clone());
                w
            }
            None => raw,
        });
        self.engine = Some(engine);
    }

    /// The keys this device was told that it holds.
    pub fn keys(&self) -> Option<BTreeSet<String>> {
        self.tell_keys.clone()
    }

    pub fn engine(&self) -> &Engine {
        self.engine.as_ref().expect("the side is open")
    }

    pub fn dir(&self) -> &dyn FederationDirectory {
        self.dir.as_deref().expect("the side is open")
    }

    /// A generation was given: how it moved since the last ask of this open. A
    /// token given before is a failure, unless it is the latest one: SQLite
    /// keeps its token over an open.
    pub fn asked(&self, g: Generation) -> String {
        let mut t = self.tokens.lock().expect("no panic");
        if !t.all.insert(g.token) && t.latest != Some(g.token) {
            return TOKEN_TWICE.to_owned();
        }
        t.latest = Some(g.token);
        let was = t.last.replace(g);
        match was {
            None => "the first of this open".to_owned(),
            Some(w) => format!("{:?}", moved(&w, &g)),
        }
    }

    /// For the plant `Untold`.
    fn answers_untold(&self, q: &Read) -> bool {
        let planted = self.plant.as_ref().map(|p| &p.kind);
        matches!(planted, Some(Kind::Untold(of)) if *of == q.name)
    }

    /// For the plant `GateByTombstones`: would such a gate give this row?
    async fn gives_by_tombstones(&self, q: &Read) -> bool {
        let planted = self.plant.as_ref().map(|p| &p.kind);
        if planted != Some(&Kind::GateByTombstones) || q.name != "may_receive" {
            return false;
        }
        let row = &q.r[0];
        let held = self.dir().edition2_voices(row).await;
        let cut = self.dir().purge_tombstoned("attestation", &row.hex()).await;
        held.is_ok_and(|v| !v.is_empty()) && !matches!(cut, Ok(Some(_)))
    }

    /// What the store tells its host of itself; nothing for SQLite.
    #[cfg(feature = "ceg")]
    fn news(&self) -> super::loss::Told {
        super::loss::Told::of(self.engine())
    }

    /// What outlives the process of a side: it is the test's, not the store's.
    fn memory(&self) -> Json {
        let t = self.tokens.lock().expect("no panic");
        json!({
            "marks": self.marks.iter().map(MarkAt::to_json).collect::<Vec<_>>(),
            "opens": self.opens,
            "tokens": t.all.iter().map(hex::encode).collect::<Vec<_>>(),
            "latest": t.latest.map(hex::encode),
        })
    }

    fn remember(&mut self, v: &Json) {
        let Some(marks) = v["marks"].as_array() else {
            return;
        };
        let token = |v: &Json| {
            let mut b = [0u8; 16];
            hex::decode_to_slice(v.as_str()?, &mut b).ok()?;
            Some(b)
        };
        self.marks = marks.iter().map(MarkAt::from_json).collect();
        self.opens = v["opens"].as_u64().expect("a number");
        let t = self.tokens.get_mut().expect("no panic");
        t.all = v["tokens"]
            .as_array()
            .expect("a list")
            .iter()
            .filter_map(token)
            .collect();
        t.latest = token(&v["latest"]);
    }

    /// Do the step here; the answer as a value.
    pub async fn act(&mut self, s: &Step) -> Ans {
        let of_bytes = match bytes::act(self, &s.op).await {
            None => match roots::act(self, &s.op).await {
                None => small::act(self, &s.op).await,
                some => some,
            },
            some => some,
        };
        if let Some(a) = of_bytes {
            if let Some((_, Some(sha))) = s.op.file() {
                let plant = self.plant.as_ref();
                if plant.is_some_and(|p| p.loses(&s.op, &a)) && bytes::lose(self, &sha.0).await {
                    self.fired.fetch_add(1, Ordering::Relaxed);
                }
            }
            return a;
        }
        match &s.op {
            Op::Admit {
                bytes,
                offered,
                door,
            } => {
                let now = u64::try_from(s.now_ms).expect("after 1970");
                let out = match door {
                    Door::Ask => {
                        let dir = self.dir();
                        let concluded = SeatsConcluded::new(dir);
                        format!(
                            "{:?}",
                            admit(dir, bytes, offered.as_ref(), &concluded, now).await
                        )
                    }
                    Door::Put => format!(
                        "{:?}",
                        put_statement(self.dir(), bytes, offered.as_ref(), INGEST_TIER).await
                    ),
                    Door::Peer => {
                        let id = RowId::of_statement(bytes).map(|r| r.0);
                        let offered = offered.or(id).unwrap_or([0; 32]);
                        let taken = self.engine().apply_replicated_statement(bytes, &offered);
                        format!("{:?}", taken.await)
                    }
                    Door::Engine => format!(
                        "{:?}",
                        self.engine().put_edition2_statement(bytes, *offered).await
                    ),
                };
                if let (Some(p), true) = (&self.planted, out.starts_with("Ok(")) {
                    if let Ok(row) = decode_statement(bytes) {
                        p.saw(&row);
                    }
                }
                Ans::Text(out)
            }
            Op::WithdrawalSweep => {
                Ans::Text(format!("{:?}", self.engine().withdrawal_sweep().await))
            }
            Op::Takedown(n) => {
                Ans::Text(format!("{:?}", self.engine().takedown_tombstone(n).await))
            }
            Op::Purge(n, sel) => Ans::Text(format!(
                "{:?}",
                self.engine().steward_purge_execute(n, sel, LOCAL).await
            )),
            Op::Remove(group, report) => {
                let now = ciris_persist::host::clock::now();
                let room = group_id32(group).expect("a room's name");
                let d = self.engine().federation_directory();
                let at = now.timestamp_millis();
                let state = members_report_removed(d.as_ref(), &room, report, at).await;
                let done =
                    members_action_tombstone(d.as_ref(), &room, report, &node_ref(), now).await;
                Ans::Text(format!("{done:?}, the report is {state:?}"))
            }
            Op::TakedownSweep => Ans::Text(format!("{:?}", self.engine().takedown_sweep().await)),
            Op::Finalize(n) => {
                #[allow(unused_mut)]
                let mut said = format!("{:?}", self.engine().purge_finalize(&n.hex()).await);
                // Nothing is damaged here, so neither store has a purge to put away.
                #[cfg(feature = "ceg")]
                {
                    let looked = self.engine().purge_was_looked_at(&n.0).await;
                    said.push_str(&format!(", put away: {looked:?}"));
                }
                Ans::Text(said)
            }
            Op::Mark => self.mark(s.n).await,
            Op::Reopen | Op::Kill => {
                // What a store in memory holds would be gone with it, so there
                // the engine alone is new: what an engine keeps in memory (the
                // statements that wait for a proof) is lost on both sides alike.
                let stays = in_memory(&self.url).then(|| self.engine().backend().clone());
                self.dir = None;
                self.engine = None;
                // A new process has none of the readings kept in memory.
                forget_kept_for_tests();
                self.connect(stays).await;
                self.opens += 1;
                self.tokens.get_mut().expect("no panic").last = None;
                Ans::Text(String::new())
            }
            _ => unreachable!("done above"),
        }
    }

    /// Follow the feed from the last mark to its end: its whole tail is the
    /// answer. The cursors are kept for later reads.
    async fn mark(&mut self, n: u64) -> Ans {
        let mut cursor = self.marks.last().and_then(|m| m.cursor);
        let mut served = Vec::new();
        loop {
            let page = match self
                .dir()
                .edition2_statements_since(cursor.as_ref(), 64)
                .await
            {
                Ok(p) => p,
                Err(e) => return Ans::Text(format!("Err({e:?})")),
            };
            let Some(last) = page.last() else { break };
            if cursor.is_some_and(|c| c >= last.cursor) {
                return Ans::Text(format!("the feed does not go on after {cursor:?}"));
            }
            cursor = Some(last.cursor);
            served.extend(page.into_iter().map(|s| {
                let mut b = s.cursor.admitted_us.to_be_bytes().to_vec();
                b.extend_from_slice(&s.bytes);
                b
            }));
        }
        let generation = match self.dir().edition2_generation().await {
            Ok(g) => g,
            Err(e) => return Ans::Text(format!("Err({e:?})")),
        };
        self.marks.push(MarkAt {
            n,
            open: self.opens,
            generation,
            cursor,
        });
        Ans::Bytes(served)
    }
}

pub fn in_memory(url: &str) -> bool {
    url.contains(":memory:")
}

/// Be a side: answer what comes over `line` until it ends.
///
/// The first message opens the store. Then each message is a step, or a list
/// of reads. An answer is the time it took (µs), then the value.
pub async fn serve(line: &mut TcpStream) {
    let mut side: Option<Side> = None;
    while let Some(m) = receive(line) {
        let v: Json = serde_json::from_slice(&m).expect("a message is JSON");
        let now_ms = v["now_ms"].as_i64().expect("a message says when it is");
        set_clock(now_ms);
        let mut out = Vec::new();
        if let Some(url) = v["open"].as_str() {
            let plant = v["plant"]
                .as_str()
                .map(|p| Plant::parse(p).expect("a plant"));
            let genesis = v["genesis"].as_bool().expect("said");
            let tell_keys = keys_in(&v["tell_keys"]);
            let mut s = Side::open(url, plant, genesis, tell_keys).await;
            s.remember(&v["memory"]);
            side = Some(s);
        } else {
            let side = side.as_mut().expect("the store is open");
            if v["memory_please"].as_bool() == Some(true) {
                Ans::Text(side.memory().to_string()).put(Duration::ZERO, &mut out);
            } else if let Some(keys) = keys_in(&v["device_keys"]) {
                tell_keys(side.engine(), keys).await;
            } else if v["quiet"].as_bool() == Some(true) {
                quiet();
            } else if let Some(what) = v["itself"].as_str() {
                itself(side, what).await.put(Duration::ZERO, &mut out);
            } else if let Some(rows) = v["word_for"].as_array() {
                let rows: Vec<RowId> = rows.iter().filter_map(row_in).collect();
                let word = match v["keep"].as_bool() {
                    Some(true) => Answer::Keep,
                    _ => Answer::Delete,
                };
                let done = side.engine().own_copy_answer(&rows, word).await;
                Ans::Text(format!("{done:?}")).put(Duration::ZERO, &mut out);
            } else if v["opened"].as_bool() == Some(true) {
                side.opens += 1;
                side.tokens.get_mut().expect("no panic").last = None;
            } else if let Some(step) = Step::from_json(&v["step"]) {
                let t = Instant::now();
                let a = side.act(&step).await;
                a.put(t.elapsed(), &mut out);
            } else {
                for q in v["ask"].as_array().expect("reads") {
                    let q = Read::from_json(q).expect("a read");
                    let news = v["news"].as_bool() == Some(true);
                    if news {
                        // What is kept in memory was asked by an earlier read.
                        forget_kept_for_tests();
                    }
                    #[cfg(feature = "ceg")]
                    let before = news.then(|| side.news());
                    let t = Instant::now();
                    let mut a = ask(side, &q, now_ms).await;
                    if side.plant.as_ref().is_some_and(|p| p.spoils(&q, &a)) {
                        side.fired.fetch_add(1, Ordering::Relaxed);
                        a = Ans::Text("another answer".into());
                    }
                    if news && side.answers_untold(&q) {
                        side.fired.fetch_add(1, Ordering::Relaxed);
                        a = Ans::Text("another answer".into());
                    }
                    if news && side.gives_by_tombstones(&q).await {
                        side.fired.fetch_add(1, Ordering::Relaxed);
                        a = Ans::Text("Ok(Yes)".into());
                    }
                    a.put(t.elapsed(), &mut out);
                    #[cfg(feature = "ceg")]
                    if let Some(before) = before {
                        let heard = before.to(&side.news()).text();
                        Ans::Text(heard).put(Duration::ZERO, &mut out);
                    }
                }
            }
        }
        let fired = side.as_ref().map_or(0, |s| s.fired.load(Ordering::Relaxed));
        let mut all = fired.to_be_bytes().to_vec();
        all.extend_from_slice(&out);
        send(line, &all).expect("the test listens");
    }
}

/// Leave the store alone for longer than the new store waits before it writes
/// what it kept in memory. The thread that writes sleeps in real time and looks
/// at the monotonic clock, so both have to pass; the hour of the world stands.
fn quiet() {
    CLOCK
        .get()
        .expect("the clock is set")
        .beside
        .fetch_add(3_000, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(2_600));
}

/// Keys in a message; `None` where it has none.
fn keys_in(v: &Json) -> Option<BTreeSet<String>> {
    let keys = v.as_array()?.iter();
    Some(
        keys.map(|k| k.as_str().expect("a key").to_owned())
            .collect(),
    )
}

fn row_in(v: &Json) -> Option<RowId> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(v.as_str()?, &mut b).ok()?;
    Some(RowId(b))
}

#[cfg(feature = "ceg")]
async fn itself(side: &Side, what: &str) -> Ans {
    super::loss::about_itself(side.engine(), what).await
}

#[cfg(not(feature = "ceg"))]
async fn itself(_: &Side, _: &str) -> Ans {
    Ans::Text(String::new())
}

/// One message: its length, then its bytes.
pub fn send(line: &mut TcpStream, m: &[u8]) -> std::io::Result<()> {
    let n = u32::try_from(m.len()).expect("a message under 4 GiB");
    let mut all = Vec::with_capacity(m.len() + 4);
    all.extend_from_slice(&n.to_be_bytes());
    all.extend_from_slice(m);
    line.write_all(&all)
}

/// The next message; `None` when the other end is gone.
pub fn receive(line: &mut TcpStream) -> Option<Vec<u8>> {
    let mut n = [0u8; 4];
    line.read_exact(&mut n).ok()?;
    let mut m = vec![0u8; u32::from_be_bytes(n) as usize];
    line.read_exact(&mut m).ok()?;
    Some(m)
}
