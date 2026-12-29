//! The third backend: Persist's store traits on the CEG store (`ceg-store/`, CIRISPersist#1389, step 2).
//!
//! The store holds three things: signed statements, this device's own facts, and pieces of bytes. This module
//! translates between them and what the traits ask. **It decides nothing**: who may do what is the Kernel's and
//! `src/ask`'s, and no such rule goes in here.
//!
//! # Who writes what
//!
//! | file | what is in it |
//! |---|---|
//! | `traits.rs` | every trait's block, once, each function handing over. Made by a script; nobody changes it by hand |
//! | `settings.rs` | what a host tells a backend and it keeps in memory: its own key, its gate, its caps |
//! | `spaces.rs` | the spaces of this device's facts, one line for each |
//! | `rule.rs` | what a statement is found by, read from its bytes |
//! | `held.rs` | every change of the held statements, the generation, merged receipts ([`CegBackend::statements`]) |
//! | `rows.rs` | statements in and out, the `edition2_*` reads, heads, the generation |
//! | `fold.rs` | fold records and their reads, roster proposals |
//! | `erase.rs` | dropping, tombstones, purge |
//! | `keys.rs` | keys and what is worked out about them, people, families and rooms, attestations, consent |
//! | `sealed.rs` | the content master, the keys of rooms and streams, grants, the seals of private words |
//! | `blobs.rs` | bytes, streams and chunks |
//! | `rest.rs` | everything else |
//! | `footprint.rs` | what the store takes on disk |
//! | `shared.rs` | one open store for a folder in this process |
//! | `lost.rs` | the state "records lost": when "there is none" cannot be believed |
//! | `cuts.rs` | tests: the power goes at every operation on the files |
//! | `on_sim.rs` | tests: a store, and an engine, on the simulated disk |
//! | `for_tests.rs` | what a test may do below every door (feature `ceg-under-test`) |
//! | `watched.rs` | the store as tests see it: which function writes what, with the lock or without (the same feature) |
//! | `agent_records.rs` | the notes about an agent's records, which have no place here yet |
//! | `graph.rs` | the agent's graph (feature `cirisgraph`), which has no place here yet |
//! | `audit.rs` | the audit service (feature `cirisaudit`) |
//!
//! A function that is not written yet answers the error `ceg: not yet: <its name>`. If the environment variable
//! `CIRIS_CEG_NOT_YET` names a file, one line is added to it for each such call ([`not_yet`]).
//!
//! There is one lock for every writer of the backend ([`held::Statements::lock`]).
//!
//! The script and the count are in `design/ceg-store/step2/` and `design/ceg-store/STEP2.md`.

mod files;
mod footprint;
#[cfg(feature = "ceg-under-test")]
pub mod for_tests;
mod held;
mod lost;
mod rule;
mod settings;
mod shared;
mod spaces;
/// The lock under threads. A test may have such a name only in a folder, and the types it needs are this crate's own.
#[cfg(all(test, feature = "ceg-under-test", feature = "sqlite"))]
#[path = "threads/tests.rs"]
mod threads;
mod traits;
#[cfg(feature = "ceg-under-test")]
pub(crate) mod under_test;
#[cfg(feature = "ceg-under-test")]
pub mod watched;

mod agent_records;
#[cfg(feature = "cirisaudit")]
mod audit;
mod blobs;
#[cfg(test)]
mod cuts;
mod erase;
mod fold;
#[cfg(feature = "cirisgraph")]
mod graph;
mod keys;
#[cfg(any(test, feature = "ceg-under-test"))]
pub mod on_sim;
mod rest;
mod rows;
mod sealed;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ceg_store::files::Durability;
use ceg_store::index::RedbIndex;

use files::{HostFiles, TemporaryFolder};
use rule::CegRule;

/// The store as this crate uses it.
#[cfg(feature = "ceg-under-test")]
pub(crate) use watched::CegStore;
/// The store as this crate uses it.
#[cfg(not(feature = "ceg-under-test"))]
pub(crate) type CegStore = ceg_store::store::Store<HostFiles, RedbIndex<HostFiles>, CegRule>;

/// Persist's backend on the CEG store. Open it with an address of [`crate::Engine`]: `ceg://<folder>` or
/// `ceg::memory:`.
pub struct CegBackend {
    /// Shared, so that a blocking piece of work can take it along ([`CegBackend::store`]). It outlives this
    /// backend where such a piece of work is still under way.
    open: Arc<OpenStore>,
    settings: settings::Settings,
}

/// What a host should know of a store that is open, and show. This backend mends none of it by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct News {
    /// **This node opened without a root, and it may have had one.** Its statements are damaged, no genesis can be read, and
    /// what is left does not say that it had the one that is built in. So none was put, and the node trusts nobody by a
    /// root until it has its own again. It is said until the next open. An owner gives the node its root again with
    /// [`Engine::put_genesis_bundle`](crate::Engine::put_genesis_bundle), from the bundle's own statements; or a peer of the
    /// same root offers them. `genesis::import_baked_genesis` puts the one that is built in, if that is the right one.
    pub opened_without_root: Option<WithoutRoot>,
    /// `None`: all is well. A number: this store has lost facts, for good, and nobody knows which. Most reads that find
    /// nothing give an error then, and so many since the open said "none" all the same. The store has to be restored.
    pub records_lost: Option<u64>,
    /// So many statements are served with the receipts they came with, because those that were merged in later are
    /// damaged. A peer that has them mends it.
    pub served_without_merged_receipts: usize,
    /// The files of bytes that nothing names, each with its hash and its length. There are none unless facts were lost.
    /// Such a file may be whole, and the only copy, or one that was never finished. `None`: it could not be found out.
    pub bytes_without_record: Option<Vec<([u8; 32], u64)>>,
    /// What this open found damaged in the log: a file of the store, where in it, how many bytes. An open tells only of
    /// the part it read, so it may be empty at the next one, though nothing was mended.
    pub damage_at_open: Vec<(String, u64, u64)>,
}

/// What is left of a genesis that cannot be read ([`News::opened_without_root`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WithoutRoot {
    /// The bundles of which a voice is held and damaged, by their object ids. The index still names them.
    pub damaged_bundles: Vec<[u8; 32]>,
    /// Statements are damaged and nothing says what they were: a bundle may be among them.
    pub damaged_without_name: bool,
}

/// How much of its index a store keeps in memory, where a test says so (`CIRIS_CEG_INDEX_CACHE`, in bytes).
fn index_cache() -> Option<usize> {
    #[cfg(feature = "ceg-under-test")]
    if let Ok(bytes) = std::env::var("CIRIS_CEG_INDEX_CACHE") {
        return Some(bytes.parse().expect("CIRIS_CEG_INDEX_CACHE is a number"));
    }
    None
}

/// An open store and what has to be let go after it, in this order.
struct OpenStore {
    store: CegStore,
    /// What is kept in memory for the held statements.
    held: held::HeldState,
    /// The files of bytes that no fact names, as the open found them.
    unrecorded: ceg_store::store::Unrecorded,
    /// What it found damaged: the file, where, how many bytes.
    damage: Vec<(String, u64, u64)>,
    /// The engine's start put no genesis, and why ([`News::opened_without_root`]).
    without_root: std::sync::OnceLock<WithoutRoot>,
    /// How long the files of the pieces are together, where the files are the system's.
    pieces: Option<Arc<footprint::PieceBytes>>,
    /// Whether "there is no such fact" can be believed.
    absence: lost::Absence,
    /// The folder's lock, where there is a folder.
    _lock: Option<ceg_store::lock::Lock>,
    /// The folder of a store that is to leave nothing behind.
    folder: Option<TemporaryFolder>,
    /// Where the store is, as the system names it.
    path: PathBuf,
    /// The functions that a test lets fail.
    #[cfg(feature = "ceg-under-test")]
    failing: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Its place in the list of the open ones. The last member, for it goes when all of the above is gone.
    _place: Option<shared::Place>,
}

impl OpenStore {
    /// Open what is in these files; the store and its index each have a handle on them.
    fn on(files: HostFiles, for_index: HostFiles) -> Result<Self, ceg_store::Error> {
        let lock = files.lock()?;
        let pieces = files.pieces();
        let settings = ceg_store::store::Settings {
            index_cache: index_cache(),
            ..Default::default()
        };
        let index = || settings.open_index(for_index);
        let (store, found) = CegStore::open(Arc::new(files), index, CegRule, settings)?;
        for d in &found.damage {
            tracing::warn!(damage = ?d, "ceg: a part of the log cannot be read");
        }
        // before anybody has the store, and this before the others
        let absence = lost::Absence::new(found.facts_lost);
        blobs::at_open(&store, &absence)?;
        erase::at_open(&store)?;
        let held = held::HeldState::open(&store)?;
        Ok(Self {
            store,
            held,
            absence,
            pieces,
            without_root: std::sync::OnceLock::new(),
            unrecorded: found.unrecorded,
            damage: found
                .damage
                .into_iter()
                .map(|d| (d.file, d.at, d.len))
                .collect(),
            _lock: lock,
            folder: None,
            path: PathBuf::new(),
            #[cfg(feature = "ceg-under-test")]
            failing: std::sync::Mutex::default(),
            _place: None,
        })
    }
}

impl CegBackend {
    /// Open the store in `folder`, which is made if it is not there. If this process has it open already, this is a
    /// second backend on the same open store, with settings of its own ([`shared`]). What a call has confirmed is safe against a
    /// power cut, where the system keeps its word about a sync.
    ///
    /// # Errors
    /// The folder cannot be used, another process has it open, or its log is damaged beyond reading.
    pub async fn open(folder: impl Into<PathBuf>) -> Result<Self, crate::store::Error> {
        let folder = folder.into();
        #[cfg(any(test, feature = "ceg-under-test"))]
        if let Some(opened) = Self::open_named(&folder) {
            return opened;
        }
        crate::host::rt::dispatch_blocking(move || {
            Self::open_now(&folder, Durability::Synced, None)
        })
        .await
    }

    /// Open a store that leaves nothing behind: it is in a folder of its own among the system's temporary files,
    /// nothing in it is synced, and the folder is removed when the backend goes.
    ///
    /// Not the crate's files in memory (`ceg_store::sim`): those are a disk for the power-cut tests that records
    /// what is done to it, and they would make a second type of the store, and with it of everything here.
    ///
    /// # Errors
    /// No folder can be made there.
    pub async fn open_in_memory() -> Result<Self, crate::store::Error> {
        crate::host::rt::dispatch_blocking(|| {
            let folder = TemporaryFolder::new();
            let path = folder.path().to_owned();
            Self::open_now(&path, Durability::BestEffort, Some(folder))
        })
        .await
    }

    fn open_now(
        path: &Path,
        durability: Durability,
        folder: Option<TemporaryFolder>,
    ) -> Result<Self, crate::store::Error> {
        let open = |place| {
            let files = HostFiles::new(path, durability)?;
            let index = HostFiles::new(path, durability)?;
            let mut open = OpenStore::on(files, index)?;
            open.folder = folder;
            open.path = path.canonicalize()?;
            open._place = Some(place);
            Ok::<_, ceg_store::Error>(open)
        };
        Ok(Self {
            open: shared::store_of(path, open)
                .map_err(|e| said::<crate::store::Error>("open", &e))?,
            settings: settings::Settings::default(),
        })
    }

    /// Whether `file` is, or would be, in the folder of this store, by whatever name. No other file belongs there.
    #[cfg(feature = "encrypted-kv")]
    pub(crate) fn has_in_its_folder(&self, file: &Path) -> bool {
        // what is not there yet has no name by the system, but some folder above it has
        let known = file.ancestors().find_map(|a| {
            let a = if a.as_os_str().is_empty() {
                Path::new(".")
            } else {
                a
            };
            a.canonicalize().ok()
        });
        known.is_some_and(|known| known.starts_with(&self.open.path))
    }

    /// What the host should know of this store now.
    pub fn news(&self) -> News {
        use ceg_store::store::Unrecorded;
        let absence = &self.open.absence;
        News {
            opened_without_root: self.open.without_root.get().cloned(),
            records_lost: (!absence.sure()).then(|| absence.unsure()),
            served_without_merged_receipts: self.open.held.without_merged_receipts(),
            bytes_without_record: match &self.open.unrecorded {
                Unrecorded::Nothing => Some(vec![]),
                Unrecorded::Files(files) => Some(files.clone()),
                Unrecorded::NotKnown => None,
            },
            damage_at_open: self.open.damage.clone(),
        }
    }

    /// What this store knows of genesis bundles that it cannot read, for the engine's start. It says nothing of what is to be
    /// done. **Of damage without a name it knows what this open found**, and an open reads only a part of the log: the next one
    /// may not know of it.
    pub(crate) async fn unreadable_bundles(&self) -> Result<WithoutRoot, crate::store::Error> {
        let damaged_without_name = self.open.damage.iter().any(|(f, ..)| f.starts_with("log-"));
        self.store("unreadable_bundles", move |store| {
            let typ = rule::Keys::typ(crate::federation::edition2::genesis::GENESIS_BUNDLE_TYP);
            let mut damaged = std::collections::BTreeSet::new();
            for held in store.under(&typ, usize::MAX)? {
                let voice = store.statement(&held.statement)?;
                if voice.is_some_and(|v| v.text == ceg_store::store::Text::Damaged) {
                    damaged.insert(held.row);
                }
            }
            Ok(WithoutRoot {
                damaged_bundles: damaged.into_iter().collect(),
                damaged_without_name,
            })
        })
        .await
    }

    /// The engine's start put no genesis here. It is among the news from now on.
    pub(crate) fn opened_without_root(&self, why: WithoutRoot) {
        _ = self.open.without_root.set(why);
    }

    /// Whether a fact that is not found is really not there. **Ask it wherever "none" would do harm**, right after a look
    /// that found nothing: `absence.is_sure("fold_held")?`. It can be taken along into the work on the store.
    pub(crate) fn absence(&self) -> lost::Absence {
        self.open.absence.clone()
    }

    /// **The one way to the store.** Its calls block (a write waits for a sync), so `work` runs where the SQLite
    /// backend runs its own: on the runtime's threads for blocking work where there is a runtime, else here
    /// ([`crate::host::rt::dispatch_blocking`]).
    ///
    /// What `work` needs it takes along, as with SQLite: nothing borrowed goes to another thread. In it `?` takes
    /// an error of the store and an error of the function's own type ([`Failed`]); what the store said is given
    /// back with the name of the `function`.
    pub(crate) async fn store<T, E, W>(&self, function: &'static str, work: W) -> Result<T, E>
    where
        T: Send + 'static,
        E: BackendError + Send + 'static,
        W: FnOnce(&CegStore) -> Result<T, Failed<E>> + Send + 'static,
    {
        #[cfg(feature = "ceg-under-test")]
        self.for_tests().may_run(function)?;
        let open = Arc::clone(&self.open);
        #[cfg(feature = "ceg-under-test")]
        let number = watched::numbered();
        crate::host::rt::dispatch_blocking(move || {
            #[cfg(feature = "ceg-under-test")]
            let _works = open.store.works(function, number);
            work(&open.store).map_err(|failed| failed.said(function))
        })
        .await
    }

    /// The same with what is kept beside the store for the held statements. **Whoever puts or erases a statement
    /// comes in here**, or the generation does not move ([`held`]).
    async fn statements<T, E, W>(&self, function: &'static str, work: W) -> Result<T, E>
    where
        T: Send + 'static,
        E: BackendError + Send + 'static,
        W: FnOnce(held::Statements) -> Result<T, Failed<E>> + Send + 'static,
    {
        #[cfg(feature = "ceg-under-test")]
        self.for_tests().may_run(function)?;
        let open = Arc::clone(&self.open);
        #[cfg(feature = "ceg-under-test")]
        let number = watched::numbered();
        crate::host::rt::dispatch_blocking(move || {
            #[cfg(feature = "ceg-under-test")]
            let _works = open.store.works(function, number);
            let statements = held::Statements {
                store: &open.store,
                state: &open.held,
            };
            work(statements).map_err(|failed| failed.said(function))
        })
        .await
    }
}

impl Drop for OpenStore {
    /// Flush the index, so that the next open has nothing to read again. Nothing is lost if this fails.
    fn drop(&mut self) {
        // a store that is to leave nothing behind has no next open
        if self.folder.is_none() {
            if let Err(e) = self.store.flush() {
                tracing::debug!(error = %e, "ceg: the index was not flushed at the end");
            }
        }
    }
}

/// The error types of the store traits, which each have a place for what a backend says.
pub(crate) trait BackendError {
    fn backend(said: String) -> Self;
}

macro_rules! backend_errors {
    ($($error:ty),* $(,)?) => {$(
        impl BackendError for $error {
            fn backend(said: String) -> Self {
                <$error>::Backend(said)
            }
        }
    )*};
}
backend_errors!(
    crate::store::Error,
    crate::federation::Error,
    crate::federation::BlobError,
    crate::outbound::Error,
    crate::ceg::Error,
    crate::derived::Error,
    crate::retention::RetentionError,
    crate::maintenance::Error,
);
#[cfg(feature = "cirisaudit")]
backend_errors!(crate::audit::Error);
#[cfg(feature = "cirisgraph")]
backend_errors!(crate::graph::Error);

/// How a piece of work on the store failed: the store did, or the function has something of its own to say.
/// Boxed, because the function's own errors are large and a `Result` of them is passed about at every `?`.
pub(crate) enum Failed<E> {
    Store(ceg_store::Error),
    Own(Box<E>),
}

impl<E: BackendError> Failed<E> {
    /// As the function's own error, with the function's name where the store failed.
    fn said(self, function: &str) -> E {
        match self {
            Self::Store(e) => said(function, &e),
            Self::Own(e) => *e,
        }
    }
}

impl<E> From<ceg_store::Error> for Failed<E> {
    fn from(e: ceg_store::Error) -> Self {
        Self::Store(e)
    }
}

impl<E: BackendError> From<E> for Failed<E> {
    fn from(e: E) -> Self {
        Self::Own(Box::new(e))
    }
}

/// What the store said, in the error type of the function that asked it.
fn said<E: BackendError>(function: &str, e: &ceg_store::Error) -> E {
    let hint = match e {
        // the engine's host shows this to a person
        ceg_store::Error::Newer => {
            ". This folder was written by a newer Persist. Nothing in it is damaged, and nothing was changed: open it \
             with that version or a later one"
        }
        _ => "",
    };
    E::backend(format!("ceg: {function}: {e}{hint}"))
}

/// The answer of a function that is not written yet. The call is noted ([`note`]).
pub(crate) fn not_yet<T, E: BackendError>(function: &'static str) -> Result<T, E> {
    note(function);
    Err(E::backend(format!("ceg: not yet: {function}")))
}

/// The answer of a function over a table that this store does not have and will not get: its rows are no statements of the
/// CEG, and step 5 of CIRISPersist#1389 takes the tables out. It is an error that a host can read and not "none", which
/// would say that somebody looked. `Engine::keeps_tables` says it beforehand. What only removes such rows answers 0,
/// which is true. It is not noted: nobody will write it.
pub(crate) fn not_kept<T, E: BackendError>(function: &str, what: &str) -> Result<T, E> {
    Err(E::backend(format!(
        "ceg: {function}: this store keeps no {what}: such rows are not statements of the CEG (CIRISPersist#1389)"
    )))
}

/// Add a line to the file that `CIRIS_CEG_NOT_YET` names, if it names one: the function, the process, the test it
/// was started for (`--exact <name>`, as nextest starts each), the thread, the program. Tests run in many
/// processes, so each line is one append, and nothing is kept here.
fn note(function: &str) {
    let Some(file) = std::env::var_os("CIRIS_CEG_NOT_YET").filter(|f| !f.is_empty()) else {
        return;
    };
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let test = args
        .iter()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .filter(|_| args.iter().any(|a| a == "--exact"))
        .map_or("?", String::as_str);
    let program = args
        .first()
        .map_or("?", |p| p.rsplit(['/', '\\']).next().unwrap_or(p));
    let thread = std::thread::current();
    let line = format!(
        "{function}\t{}\t{test}\t{}\t{program}\n",
        std::process::id(),
        thread.name().unwrap_or("?"),
    );
    let added = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
        .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
    if let Err(e) = added {
        tracing::warn!(error = %e, "ceg: a call was not noted");
    }
}
