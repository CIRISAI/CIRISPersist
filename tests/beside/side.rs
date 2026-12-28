//! One of the two stores, behind its address.

use super::planted::{Plant, Planted};
use super::reads::Ans;
use super::world::{Door, Op, Step};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::admit;
use ciris_persist::ask::concluded::SeatsConcluded;
use ciris_persist::ask::rows::{decode_statement, forget_kept_for_tests};
use ciris_persist::federation::edition2::fixture_genesis::install_v2_engine;
use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
use ciris_persist::federation::edition2::store::{Generation, StatementCursor};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::host::clock::{self, Clock};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

/// The one clock of the process, set by the test before every step. All of
/// Persist reads its time through `host::clock`, so both stores, the engine's
/// doors included, read the same instant.
struct WorldClock {
    now_ms: AtomicI64,
    /// The latest instant ever set: the monotonic reading never goes back.
    most: AtomicI64,
}

impl Clock for WorldClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp_millis(self.now_ms.load(Ordering::SeqCst))
            .expect("an instant of the world")
    }
    fn monotonic(&self) -> std::time::Duration {
        let ms = self.most.load(Ordering::SeqCst);
        std::time::Duration::from_millis(u64::try_from(ms).unwrap_or(0))
    }
}

pub fn set_clock(now_ms: i64) {
    static CLOCK: OnceLock<Arc<WorldClock>> = OnceLock::new();
    let c = CLOCK.get_or_init(|| {
        let c = Arc::new(WorldClock {
            now_ms: AtomicI64::new(0),
            most: AtomicI64::new(0),
        });
        clock::install(c.clone());
        c
    });
    c.now_ms.store(now_ms, Ordering::SeqCst);
    c.most.fetch_max(now_ms, Ordering::SeqCst);
}

/// An address that stands for a new, empty store at each [`fresh`].
///
/// `{}` in it stands for a new folder of the test's own, by its whole path. An
/// address of a store in memory is used as it is. Any other address is taken
/// as a place: each store gets a new name under it.
#[derive(Clone, Debug)]
pub struct Base(pub String);

impl Base {
    pub fn in_memory(&self) -> bool {
        self.0.contains(":memory:")
    }

    /// The address of a new, empty store, and the folder to remove after it.
    fn fresh(&self) -> (String, Option<tempfile::TempDir>) {
        if self.in_memory() {
            return (self.0.clone(), None);
        }
        let dir = tempfile::Builder::new()
            .prefix("beside-")
            .tempdir()
            .expect("a folder for a store");
        if self.0.contains("{}") {
            let at = dir.path().display().to_string();
            return (self.0.replace("{}", &at), Some(dir));
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let (scheme, place) = self.0.split_once("://").expect("an address with a scheme");
        let name = format!(
            "{}/{}-{}",
            place.trim_end_matches('/'),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let on_disk = std::path::Path::new("/").join(name.trim_start_matches('/'));
        std::fs::create_dir_all(on_disk.parent().expect("a place")).expect("the place exists");
        (format!("{scheme}://{name}"), None)
    }
}

/// What a store said at a `Mark` step.
#[derive(Clone, Debug)]
pub struct MarkAt {
    /// The step's number.
    pub n: u64,
    pub generation: Option<Generation>,
    /// The place in the feed after everything served so far.
    pub cursor: Option<StatementCursor>,
}

pub struct Side {
    pub name: &'static str,
    base: Base,
    url: String,
    /// Held so that the folder goes when the side does.
    _folder: Option<tempfile::TempDir>,
    signer: Arc<LocalSigner>,
    plant: Option<Plant>,
    pub fired: Arc<AtomicU64>,
    engine: Option<Engine>,
    dir: Option<Arc<dyn FederationDirectory>>,
    planted: Option<Arc<Planted>>,
    pub marks: Vec<MarkAt>,
}

/// The node's own key: the same on both sides. It is nobody in the world, so
/// what a person withdraws is erased here.
fn node_signer() -> Arc<LocalSigner> {
    let seed = [0xBE; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "beside").expect("signer");
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "beside".into(),
        Some(Arc::new(mldsa)),
        Some("beside".into()),
    ))
}

impl Side {
    pub async fn open(
        name: &'static str,
        base: &Base,
        plant: Option<Plant>,
        genesis: bool,
    ) -> Side {
        let (url, folder) = base.fresh();
        let mut s = Side {
            name,
            base: base.clone(),
            url,
            _folder: folder,
            signer: node_signer(),
            plant,
            fired: Arc::default(),
            engine: None,
            dir: None,
            planted: None,
            marks: Vec::new(),
        };
        s.connect().await;
        if genesis {
            install_v2_engine(s.engine())
                .await
                .unwrap_or_else(|e| panic!("side {name}: the test's genesis is not taken: {e}"));
        }
        s
    }

    async fn connect(&mut self) {
        let engine = Engine::with_signer_pre_genesis(self.signer.clone(), &self.url)
            .await
            .unwrap_or_else(|e| panic!("side {}: {} does not open: {e}", self.name, self.url));
        // Told that this device holds no key of its own: a withdrawal waits
        // for good on a node that was never told.
        engine
            .set_local_device_keys(BTreeSet::new())
            .await
            .unwrap_or_else(|e| panic!("side {}: device keys: {e}", self.name));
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

    pub fn engine(&self) -> &Engine {
        self.engine.as_ref().expect("the side is open")
    }

    pub fn dir(&self) -> &dyn FederationDirectory {
        self.dir.as_deref().expect("the side is open")
    }

    /// Do the step here; the answer as a value.
    pub async fn act(&mut self, s: &Step) -> Ans {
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
            Op::TakedownSweep => Ans::Text(format!("{:?}", self.engine().takedown_sweep().await)),
            Op::Finalize(n) => Ans::Text(format!(
                "{:?}",
                self.engine().purge_finalize(&n.hex()).await
            )),
            Op::Mark => self.mark(s.n).await,
            Op::Reopen => {
                if !self.base.in_memory() {
                    self.dir = None;
                    self.engine = None;
                    // A new process has none of the readings kept in memory.
                    forget_kept_for_tests();
                    self.connect().await;
                }
                Ans::Text(String::new())
            }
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
            generation,
            cursor,
        });
        Ans::Bytes(served)
    }
}
