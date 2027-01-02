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
//! | `damaged.rs` | what can still be said of a damaged statement; the halts that are held and not applied |
//! | `fold.rs` | fold records and their reads, roster proposals |
//! | `erase.rs` | dropping, tombstones, purge |
//! | `keys.rs` | keys and what is worked out about them, people, families and rooms, attestations, consent |
//! | `sealed.rs` | the content master, the keys of rooms and streams, grants, the seals of private words |
//! | `blobs.rs` | bytes, streams and chunks |
//! | `rest.rs` | everything else |
//! | `footprint.rs` | what the store takes on disk |
//! | `shared.rs` | one open store for a folder in this process |
//! | `copy.rs` | the store while an older one is being moved into it (step 4) |
//! | `backup.rs` | a copy of the store while the node runs |
//! | `lost.rs` | what is lost or damaged, and how a host hears of it |
//! | `noted.rs` | the store, where a damaged fact that is met is counted |
//! | `cuts.rs` | tests: the power goes at every operation on the files |
//! | `on_sim.rs` | tests: a store, and an engine, on the simulated disk |
//! | `for_tests.rs` | what a test may do below every door (feature `ceg-under-test`) |
//! | `watched.rs` | the store as tests see it: which function writes what, with the lock or without (the same feature) |
//! | `agent_records.rs` | the notes about an agent's records, which have no place here yet |
//! | `graph.rs` | the agent's graph (feature `cirisgraph`), which has no place here yet |
//! | `audit.rs` | the audit service (feature `cirisaudit`) |
//! | `tables/` | the records of a host that are no statements: an agent's tasks, its secrets, .. |
//! | `certs.rs` | the Wise-Authority certificates of a host's sign-in (feature `cirislens_wa_cert`) |
//! | `revoked_tokens.rs` | the revoked service tokens of a host's sign-in (feature `cirislens_service_token_revocation`) |
//!
//! A function that is not written yet answers the error `ceg: not yet: <its name>`. If the environment variable
//! `CIRIS_CEG_NOT_YET` names a file, one line is added to it for each such call ([`not_yet`]).
//!
//! There is one lock for every writer of the backend ([`held::Statements::lock`]).
//!
//! The script and the count are in `design/ceg-store/step2/` and `design/ceg-store/STEP2.md`.

pub(crate) mod copy;
mod files;
mod footprint;
#[cfg(feature = "ceg-under-test")]
pub mod for_tests;
mod held;
mod later;
mod look;
mod lost;
pub(crate) mod moved;
mod not_kept;
mod noted;
mod older;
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
mod unread;
pub use unread::ERASED_BUT_FOR_DAMAGED;
mod upkeep;
#[cfg(feature = "ceg-under-test")]
pub mod watched;

mod agent_records;
mod asks;
#[cfg(feature = "cirisaudit")]
mod audit;
mod backup;
mod blobs;
#[cfg(feature = "cirislens_wa_cert")]
mod certs;
#[cfg(test)]
mod cuts;
mod damaged;
mod erase;
mod fold;
#[cfg(feature = "cirisgraph")]
mod graph;
mod halt_record;
mod keys;
#[cfg(any(test, feature = "ceg-under-test"))]
mod shift;
#[cfg(any(test, feature = "ceg-under-test"))]
pub use shift::shifted;
#[cfg(any(test, feature = "ceg-under-test"))]
pub mod on_sim;
mod own_keys;
mod quiet;
mod rest;
#[cfg(feature = "cirislens_service_token_revocation")]
mod revoked_tokens;
mod rows;
mod sealed;
mod tables;
mod written_back;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;

use ceg_store::files::Durability;
use ceg_store::index::RedbIndex;

pub use backup::{FromACopy, StoreCopy, StoreCopyChecked, WrongInCopy};
pub use blobs::{BytesLeft, WhyLeft};
pub use ceg_store::log::{Between, Harm, Neighbour, Which};
pub use ceg_store::store::{Broke, Halt, IndexNews, Trouble};
pub use copy::LeftAtMove;
pub use damaged::{DamagedStatement, HaltNotApplied};
pub(crate) use erase::for_the_devices_own_reading;
pub use erase::{PurgeRemedy, PurgeToLookAt, PurgeTrouble, WordToAsk, WORD_MAY_BE_LOST};
use files::{HostFiles, TemporaryFolder};
pub use halt_record::UNREADABLE_HALTS;
pub use look::{IndexLook, IndexLooked, Undecided};
pub use lost::{
    Again, Answers, DamagedKind, Errs, EverythingLost, HaltInForceAnew, HaltRecordDamaged,
    HaltRecordNotRead, LogLost, Mended, NewKey, Place, PurgesMadeAgain, Remedy, Signal,
    StoppedForWrites, Unfinished, Waiting,
};
pub use own_keys::{HowMissing, KeyEvidence, KeyMissing, KEY_REMEDY};
use rule::CegRule;

/// The store as this crate uses it.
#[cfg(feature = "ceg-under-test")]
pub(crate) use watched::CegStore;
/// The store as this crate uses it.
#[cfg(not(feature = "ceg-under-test"))]
pub(crate) type CegStore = noted::Noted;

/// Persist's backend on the CEG store. Open it with an address of [`crate::Engine`]: `ceg://<folder>` or
/// `ceg::memory:`.
pub struct CegBackend {
    /// Shared, so that a blocking piece of work can take it along ([`CegBackend::store`]). It outlives this
    /// backend where such a piece of work is still under way.
    open: Arc<OpenStore>,
    settings: settings::Settings,
}

/// **What a host should know of a store that is open**, as data to judge by: what is lost, what is damaged, which answers
/// may be wrong and which way. This backend goes on serving, and mends none of it by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct News {
    /// **This node opened without a root, and it may have had one.** Statements of it are damaged or a whole log of them was lost, no genesis
    /// can be read, and what is left does not say that it had the one that is built in. So none was put, and the node trusts nobody by a
    /// root until it has its own again. It is said at every start, also after the files of a lost log were removed, until one begins with
    /// a root in force. An owner gives the node its root again with
    /// [`Engine::put_genesis_bundle`](crate::Engine::put_genesis_bundle), from the bundle's own statements; or a peer of the
    /// same root offers them. `genesis::import_baked_genesis` puts the one that is built in, if that is the right one.
    pub opened_without_root: Option<WithoutRoot>,
    /// **This store was put back from a copy**, and when ([`crate::Engine::copy_store`]). Every start says it from then on, for good; of several the last one counts.
    /// Nothing is broken by it, but the state is an older one, and [`News::is_well`] is false until the host says that it has judged what that means: [`FromACopy`].
    pub from_a_copy: Option<FromACopy>,
    /// The halts that were held at the open without a latch and are in force since. **Their time counts from then**, and what had
    /// run before is not counted.
    pub halts_in_force_anew: Vec<HaltInForceAnew>,
    /// **A whole log was lost and is begun anew**, now or at an earlier open: which one, what it means, and which files are set aside.
    /// It is named at every open until somebody says that it is judged ([`crate::Engine::remove_files_set_aside`]), also where no file was left.
    pub logs_lost: Vec<LogLost>,
    /// How often the store's index broke since the open, why, and whether it was made again from the log. Where it could not be
    /// (`made_again: Some(false)`), whatever needs it is an error, "the index is broken", and never "not there": make room or change the disk,
    /// then [`crate::Engine::index_try_again`]. While it is made, other calls wait: about 13 seconds with 1,000,000 rows.
    /// `made_again: None`: it is being made just now.
    pub index: Vec<IndexNews>,
    /// **How far this build has looked whether the index has every statement of the log, and what came of it** ([`IndexLook`]). `None`: this build
    /// has put every statement itself, or the store is empty. [`News::is_well`] does not go by a number that could not be decided.
    pub index_look: Option<IndexLook>,
    /// Since when the index is broken, or is being made again. `None`: it is whole.
    pub index_broken_since: Option<chrono::DateTime<chrono::Utc>>,
    /// **The store takes no writes any more until the node is started anew**: since when, and why. Reads go on.
    pub stopped_for_writes: Option<StoppedForWrites>,
    /// **What waits for room on the disk now, and how much it needs.** With `no_index` whatever needs the index is an error until there is room, and
    /// the next call has it back by itself. With `reserve_missing` whatever adds something is refused until there is room, and what erases goes on. Nobody
    /// has to start the node anew for either.
    pub trouble: Trouble,
    /// This open could not use the index that was there, and made it again from the log: why.
    pub index_broke_at_open: Option<Broke>,
    /// **The accords of which this node could not read what it had written down of their halts.** For each a halt stands that only the
    /// host can end ([`HaltRecordDamaged`]).
    pub halt_records_damaged: Vec<HaltRecordDamaged>,
    /// The accords for which the disk gave an error in this open when this node looked for what it had written down of their halts. For each such
    /// question a halt stood ([`HaltRecordNotRead`]).
    pub halt_records_not_read: Vec<HaltRecordNotRead>,
    /// This store has lost facts of its own, for good, and nobody knows which. So it does not know any more what it does
    /// not hold.
    pub records_lost: bool,
    /// When the store first found that, by the time of the file in which it wrote it down.
    pub records_lost_since: Option<chrono::DateTime<chrono::Utc>>,
    /// **What the move from the older store left out**, because it was damaged there and the host said to go on without it, and what nobody had offered
    /// again when this store was opened. With a fact among it, `records_lost` is true.
    pub left_at_move: Vec<LeftAtMove>,
    /// **What is in the file of the older store that this one was moved from.** `Holds`: what was moved is in it still, and why. Each start tries again.
    pub old_file: crate::store::moving::over::OldFile,
    /// Signed statements were lost, for good, and nobody knows which. So a statement or a row that is not found may have been here: ask
    /// others for it. One whose id is known does not count here, for it is named as damaged. No answer in [`News::answers`] goes by this.
    pub statements_lost: bool,
    /// **So many of this device's records and pieces were named by the index that was there, and the log has them no more.** Reading one says "damaged",
    /// and [`crate::Engine::everything_lost`] names them. Each is lost, or was removed since that index was written, if it was put back by hand or
    /// from a copy. Every open says it until the first write that is safe, or an orderly close. It can be there without `records_lost`.
    pub facts_named: usize,
    /// How many losses without a name that makes, of this device's records and of the statements, since the store was begun. They only grow, and
    /// the same loss does not count twice: **more than you saw before means that something more was lost since.**
    pub losses: ceg_store::store::Counts,
    /// **The keys this device made for itself that are missing.** What needs one gives an error until the host has decided
    /// ([`KEY_REMEDY`]); everything else goes on. [`crate::Engine::evidence_of_missing_keys`] has what there is to judge by.
    pub keys_missing: Vec<KeyMissing>,
    /// The new keys that the host ordered in the place of missing ones. What was sealed under an old one stays shut.
    pub new_keys: Vec<NewKey>,
    /// Each read whose "none" can be wrong then: which way it errs, whether what was lost can be made again, and how many
    /// such answers were given since the open. All are here, also those that gave none.
    pub answers: Vec<Answers>,
    /// What this open found damaged in the log. An open tells only of the part it read, so it may be empty at the next
    /// one, though nothing was mended.
    pub damage_at_open: Vec<Place>,
    /// The records that were met since the open, are there, and cannot be read, by their kind. A damaged statement counts as
    /// missing until a peer offers it again.
    pub damaged: Vec<DamagedKind>,
    /// Works over the whole store that did not go through the last time: `withdrawal_sweep`, or a step of the open. What they
    /// were to cut or to end is still there.
    pub unfinished: Vec<Unfinished>,
    /// Deletions for good that wait, because they rest on an answer that may be wrong.
    pub waiting: Vec<Waiting>,
    /// **Purges whose damaged record was made again**, now or at an earlier open: how many, and since when. One whose end the host had asked for is
    /// carried out once more by the takedown sweep, and rows that had come back can go by it. Any other waits for the host to ask: nothing is
    /// deleted, and what it takes down is withheld. [`crate::Engine::purges_to_look_at`] names each and the rows that went. It is told at every
    /// open until the host has asked, or has looked at what was carried out ([`crate::Engine::purge_was_looked_at`]).
    pub purges_made_again: Option<PurgesMadeAgain>,
    /// What the store mended by itself since the open. Nothing is to be done for it.
    pub mended: Vec<Mended>,
    /// So many statements are served with the receipts they came with, because those that were merged in later are
    /// damaged. A peer that has them mends it.
    pub served_without_merged_receipts: usize,
    /// The files of bytes that nothing names, each with its hash and its length. There are none unless facts were lost.
    /// Such a file may be whole, and the only copy, or one that was never finished. `None`: it could not be found out.
    pub bytes_without_record: Option<Vec<([u8; 32], u64)>>,
}

impl News {
    /// Nothing is lost, and nothing damaged was met.
    #[must_use]
    pub fn is_well(&self) -> bool {
        self.opened_without_root.is_none()
            && self.from_a_copy.is_none_or(|from| from.judged)
            && self.halts_in_force_anew.is_empty()
            && self.logs_lost.is_empty()
            && self.index.is_empty()
            && self.stopped_for_writes.is_none()
            && self.halt_records_damaged.is_empty()
            && self.halt_records_not_read.is_empty()
            && self.trouble.no_index.is_none()
            && self.trouble.reserve_missing == 0
            && self.facts_named == 0
            && !self.records_lost
            && self.left_at_move.is_empty()
            && !matches!(self.old_file, crate::store::moving::over::OldFile::Holds(_))
            && !self.statements_lost
            && self.damage_at_open.is_empty()
            && self.damaged.is_empty()
            && self.keys_missing.is_empty()
            && self.new_keys.is_empty()
            && self.unfinished.is_empty()
            && self.waiting.is_empty()
            && self.purges_made_again.is_none()
            && self.served_without_merged_receipts == 0
            && self
                .bytes_without_record
                .as_ref()
                .is_some_and(Vec::is_empty)
    }
}

/// What is left of a genesis that cannot be read ([`News::opened_without_root`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WithoutRoot {
    /// The bundles of which a voice is held and damaged, by their object ids. The index still names them.
    pub damaged_bundles: Vec<[u8; 32]>,
    /// Statements are damaged and nothing says what they were: a bundle may be among them.
    pub damaged_without_name: bool,
    /// The whole log of statements was lost, and a bundle may have been in it.
    pub log_lost: bool,
    /// The first start that found the node so. `None`: this one.
    pub since: Option<chrono::DateTime<chrono::Utc>>,
}

/// What the start writes down of it in `DEVICE`, for an open knows damage without a name only from what it reads itself, and a lost log
/// only while files of it are there.
#[derive(serde::Serialize, serde::Deserialize)]
struct RootLost {
    since: chrono::DateTime<chrono::Utc>,
    bundles: std::collections::BTreeSet<String>,
    without_name: bool,
    log_lost: bool,
}

const ROOT_LOST: &[u8] = b"root lost";

/// How much of its index a store keeps in memory, where a test says so (`CIRIS_CEG_INDEX_CACHE`, in bytes).
fn index_cache() -> Option<usize> {
    #[cfg(feature = "ceg-under-test")]
    if let Ok(bytes) = std::env::var("CIRIS_CEG_INDEX_CACHE") {
        return Some(bytes.parse().expect("CIRIS_CEG_INDEX_CACHE is a number"));
    }
    None
}

/// **The disk takes no write**: it is full, or it failed, or the store has stopped for that. A read does not fail for it, whatever it wanted
/// to note besides its answer (`design/ceg-store/STEP2.md`, "What a read writes").
fn disk_takes_none(e: &ceg_store::Error) -> bool {
    use ceg_store::Error::{Full, Io, Stopped};
    matches!(e, Full | Io(_) | Stopped)
}

/// How the two logs are laid out. A test can say how large their segments are (`CIRIS_CEG_SEGMENTS`, "statements,facts", in bytes).
fn log_settings() -> ceg_store::log::Settings {
    let settings = ceg_store::log::Settings {
        // a node starts also where a whole log is lost. The store sets its files aside, and the host hears of it first
        begin_lost_anew: true,
        ..Default::default()
    };
    #[cfg(any(test, feature = "ceg-under-test"))]
    if let Ok(sizes) = std::env::var("CIRIS_CEG_SEGMENTS") {
        let sizes: Vec<u32> = sizes
            .split(',')
            .map(|n| n.parse().expect("a number"))
            .collect();
        return ceg_store::log::Settings {
            statements: sizes[0],
            facts: sizes[1],
            ..settings
        };
    }
    settings
}

/// An open store and what has to be let go after it, in this order.
struct OpenStore {
    store: CegStore,
    /// What is kept in memory for the held statements.
    held: held::HeldState,
    /// The number of the newest statement at the open. What came later has a higher one.
    newest_at_open: u64,
    /// The words of a person about their own copies that may be lost.
    words: erase::Words,
    /// The bytes whose delete waits.
    waits: blobs::Waits,
    /// How far the upkeep is.
    upkeep: upkeep::Upkeep,
    /// How long the files of the pieces are together, where the files are the system's.
    pieces: Option<Arc<footprint::PieceBytes>>,
    /// The folder's lock, where there is a folder.
    _lock: Option<ceg_store::lock::Lock>,
    /// The folder of a store that is to leave nothing behind.
    folder: Option<TemporaryFolder>,
    /// Whether the index is still to be looked at beside the work ([`look::beside`]).
    look_beside: AtomicBool,
    /// Where the store is, as the system names it.
    path: PathBuf,
    /// The functions that a test lets fail.
    #[cfg(feature = "ceg-under-test")]
    failing: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Its place in the list of the open ones. The last member, for it goes when all of the above is gone.
    _place: Option<shared::Place>,
}

impl OpenStore {
    /// Open what is in these files. `files` gives a handle on them, each time a new one: the store and its index have one each. `folder`: where
    /// they are, if they are on the machine's disk. `as_a_copy`: for whoever moves an older store into it and asks it before the change
    /// ([`CegBackend::open_a_copy`]). Everybody else is refused a copy.
    fn on(
        files: impl Fn() -> Result<HostFiles, ceg_store::Error>,
        folder: Option<&Path>,
        as_a_copy: bool,
    ) -> Result<Self, ceg_store::Error> {
        let lock = files()?.lock()?;
        if lock.as_ref().is_some_and(|lock| !lock.keeps_others_out()) {
            tracing::warn!("ceg: this system gives no lock on a file, so another program that opens this store is not kept out");
        }
        // before anybody has the store, and before its open changes anything in it: a copy that is not finished is none
        if !as_a_copy {
            copy::refuse_a_copy(&files()?)?;
        }
        let (mut store, mut found, mut pieces) =
            Self::store_in(&files, CegRule::default(), folder)?;
        // Is the index what this program would make? Once for each build (`look`). Not on the disk of a test that counts what is done to it
        let due = match folder {
            _ if as_a_copy || found.index_made_again => look::Due::Nothing,
            Some(_) => look::due(&store),
            None => look::Due::Look,
        };
        let lacks = match due {
            look::Due::Nothing => false,
            look::Due::MakeAgain => true,
            look::Due::Look => {
                let seen = look::at_open(&files()?, &store);
                let lacks = seen.and_then(|seen| seen.lacks);
                if let Some((statement, n)) = lacks {
                    tracing::error!(
                        statement = %hex::encode(statement),
                        of_the_sample = n,
                        "ceg: THE INDEX LACKS ENTRIES of statements that are held, so they were not found. It is made again from the log"
                    );
                }
                lacks.is_some()
            }
        };
        if lacks {
            drop(store);
            let rule = CegRule::that_makes_the_index_again();
            (store, found, pieces) = Self::store_in(&files, rule, folder)?;
            store.absence().mended(look::MENDED);
        }
        if folder.is_some() && !as_a_copy && found.index_made_again && store.newest()?.is_some() {
            look::made_again(&store);
        }
        let look_beside = AtomicBool::new(due == look::Due::Look && !lacks);
        // before anybody asks for a fact: what a move left out can say that records are lost. Not in a copy: a store that knows of a loss writes down that it does
        if !as_a_copy {
            copy::at_open(&store, store.absence())?;
        }
        // and this before the others: a new key is the first thing a host hears of
        own_keys::at_open(&store, store.absence())?;
        if found.index_made_again {
            store.absence().mended("the index");
        }
        let waits = blobs::at_open(&store, store.absence())?;
        let words = erase::at_open(&store)?;
        halt_record::at_open(&store)?;
        if !store.absence().sure() {
            let put_right = tables::put_right(&store, tables::ALL)?;
            if put_right > 0 {
                tracing::warn!(
                    put_right,
                    "ceg: facts were lost, and lists of this device's own records were put right"
                );
            }
        }
        let held = held::HeldState::open(&store)?;
        let newest_at_open = store.newest()?.map_or(0, |held| held.number);
        Ok(Self {
            store,
            held,
            newest_at_open,
            words,
            waits,
            upkeep: upkeep::Upkeep::default(),
            pieces,
            _lock: lock,
            folder: None,
            look_beside,
            path: PathBuf::new(),
            #[cfg(feature = "ceg-under-test")]
            failing: std::sync::Mutex::default(),
            _place: None,
        })
    }
}

/// The store, what its open found, and the count of the pieces' bytes.
type Opened = (
    CegStore,
    ceg_store::store::Opening,
    Option<Arc<footprint::PieceBytes>>,
);

impl OpenStore {
    fn store_in(
        files: &impl Fn() -> Result<HostFiles, ceg_store::Error>,
        rule: CegRule,
        folder: Option<&Path>,
    ) -> Result<Opened, ceg_store::Error> {
        let (files, for_index) = (files()?, files()?);
        let pieces = files.pieces();
        let settings = ceg_store::store::Settings {
            index_cache: index_cache(),
            log: log_settings(),
            now: backup::now(),
            ..Default::default()
        };
        let index = || settings.open_index(for_index);
        let (store, found) = CegStore::open(Arc::new(files), index, rule, settings, folder)?;
        Ok((store, found, pieces))
    }

    /// If the index broke during a piece of work, or the store stopped, the host hears of it before the answer goes out.
    fn index_met(&self) {
        self.store.absence().index_met(&self.store.index_news());
        if self.store.is_stopped() {
            self.store.absence().stopped(None);
        }
    }
}

/// Why a folder was not opened.
enum NotOpened {
    Store(ceg_store::Error),
    Move(Box<crate::store::moving::over::Refused>),
}

impl From<ceg_store::Error> for NotOpened {
    fn from(e: ceg_store::Error) -> Self {
        Self::Store(e)
    }
}

impl From<std::io::Error> for NotOpened {
    fn from(e: std::io::Error) -> Self {
        Self::Store(e.into())
    }
}

impl From<Box<crate::store::moving::over::Refused>> for NotOpened {
    fn from(why: Box<crate::store::moving::over::Refused>) -> Self {
        Self::Move(why)
    }
}

impl CegBackend {
    /// A new open of a folder that this test has let go. (Not an `async fn`: those of this type are the store's, and
    /// each has to be in a list of `lost.rs`.)
    #[cfg(test)]
    fn open_anew(
        folder: impl Into<PathBuf>,
    ) -> impl std::future::Future<Output = Result<Self, crate::store::Error>> {
        let folder = folder.into();
        shared::wait_until_closed(&folder);
        Self::open(folder)
    }

    /// Open the store in `folder`, which is made if it is not there. If this process has it open already, this is a
    /// second backend on the same open store, with settings of its own ([`shared`]). What a call has confirmed is safe against a
    /// power cut, where the system keeps its word about a sync.
    ///
    /// # Errors
    /// The folder cannot be used, another process has it open, or its log is damaged beyond reading. Or there is a store of SQLite beside it that could not be moved here:
    /// [`crate::store::Error::NotMoved`] says why, and that store is as it was.
    pub async fn open(folder: impl Into<PathBuf>) -> Result<Self, crate::store::Error> {
        Self::open_with(folder.into(), true).await
    }

    /// The same, also where a store of SQLite is beside the folder. For a test whose address of SQLite stands for this store (`under_test`).
    pub(crate) async fn open_whatever_is_beside(
        folder: PathBuf,
    ) -> Result<Self, crate::store::Error> {
        Self::open_with(folder, false).await
    }

    async fn open_with(folder: PathBuf, moves: bool) -> Result<Self, crate::store::Error> {
        #[cfg(any(test, feature = "ceg-under-test"))]
        if let Some(opened) = Self::open_named(&folder) {
            return opened;
        }
        crate::host::rt::dispatch_blocking(move || {
            Self::open_now(&folder, Durability::Synced, None, moves)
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
            Self::open_now(&path, Durability::BestEffort, Some(folder), false)
        })
        .await
    }

    /// `moves`: a store of SQLite beside the folder is moved here first, and by this process only once, whoever opens it how often.
    fn open_now(
        path: &Path,
        durability: Durability,
        folder: Option<TemporaryFolder>,
        moves: bool,
    ) -> Result<Self, crate::store::Error> {
        let open = |place| {
            let older = match moves {
                true => Some(crate::store::moving::at_open::before(path).map_err(Box::new)?),
                false => None,
            };
            let files = || HostFiles::new(path, durability);
            let mut open = OpenStore::on(files, Some(path), false)?;
            if let Some(older) = older {
                open.store.older().is(older);
            }
            open.folder = folder;
            open.path = path.canonicalize()?;
            open._place = Some(place);
            Ok::<_, NotOpened>(open)
        };
        let open = shared::store_of(path, open);
        let open = open.map_err(|e| match e {
            NotOpened::Store(e) => said::<crate::store::Error>("open", &e),
            NotOpened::Move(why) => crate::store::Error::NotMoved(why),
        })?;
        if durability == Durability::Synced {
            open.store.quiet().begin(&open);
            if open.look_beside.swap(false, SeqCst) {
                let files = HostFiles::new(path, durability);
                let files = files.map_err(|e| said::<crate::store::Error>("open", &e))?;
                look::beside(&open, files);
            }
        }
        Ok(Self {
            open,
            settings: settings::Settings::default(),
        })
    }

    /// **Open a copy that is not in use, to ask it everything before the change** (`crate::store::moving`). Nobody else gets this open, and nothing runs beside it.
    /// What its open finds to be done it does; the comparison that comes behind it sees that.
    pub(crate) fn open_a_copy(folder: &Path) -> Result<Self, ceg_store::Error> {
        let files = || copy::files_of(folder).map(|(files, ..)| files);
        let (.., at) = copy::files_of(folder)?;
        Ok(Self {
            open: Arc::new(OpenStore::on(files, at, true)?),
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
        let around = self.open.held.without_merged_receipts();
        let store = &self.open.store;
        let mut news = store
            .absence()
            .news(around, store.index_news(), store.trouble());
        news.index_look = *store.looked();
        news.old_file = store.older().said();
        news
    }

    /// `work` has run over the store and could not do `left` things; `first` is the first error ([`News::unfinished`]).
    pub(crate) fn unfinished(&self, work: &'static str, left: u64, first: Option<String>) {
        self.open.store.absence().unfinished(work, left, first);
    }

    /// The loss of this log is judged: it is named no longer, and the files that the store has set aside go, for good, if there are any. False:
    /// no such loss is named.
    ///
    /// # Errors
    /// The store's; then some may be left, and the next open names them.
    pub async fn remove_files_set_aside(&self, log: Which) -> Result<bool, crate::store::Error> {
        let absence = self.absence();
        self.store("remove_files_set_aside", move |store| {
            if !absence.aside().iter().any(|l| l.log == log) {
                return Ok(false);
            }
            store.remove_aside(log)?;
            absence.aside().retain(|l| l.log != log);
            Ok(true)
        })
        .await
    }

    /// Something has changed, a disk or its room: an index that was given up is made again by the next call that needs it.
    pub fn index_try_again(&self) {
        self.open.store.index_try_again();
    }

    /// What this store knows of genesis bundles that it cannot read or has lost, for the engine's start: what it finds now, and what an
    /// earlier start wrote down ([`CegBackend::opened_without_root`]). It says nothing of what is to be done.
    ///
    /// **It reads all of the log** ([`CegBackend::everything_lost`]): ask it only where no root is in force.
    pub(crate) async fn unreadable_bundles(&self) -> Result<WithoutRoot, crate::store::Error> {
        let mut damaged_without_name = self.absence().statements_damaged_at_open();
        let logs = self.absence().aside().clone();
        let absence = self.absence();
        let mut log_lost = logs.iter().any(|l| l.log == Which::Statements);
        self.statements("unreadable_bundles", move |s| {
            let store = s.store;
            let typ = rule::Keys::typ(crate::federation::edition2::genesis::GENESIS_BUNDLE_TYP);
            let mut damaged = std::collections::BTreeSet::new();
            for held in store.under(&typ, usize::MAX)? {
                let voice = store.statement(&held.statement)?;
                if voice.is_some_and(|v| v.text == ceg_store::store::Text::Damaged) {
                    damaged.insert(held.row);
                }
            }
            // Damage of which only the open knew that read it: the store finds it at any time. If the index knows the family of a statement, it was
            // no bundle.
            let lost = store.losses()?;
            let ids: Vec<_> = lost.statements.iter().map(|held| held.statement).collect();
            damaged_without_name |= lost.statements_lost
                || lost.no_index
                || s.damaged(&ids)?.iter().any(|d| d.family.is_none());
            let mut since = None;
            match store.fact(spaces::DEVICE, ROOT_LOST) {
                Ok(None) => absence.may_lack("unreadable_bundles"),
                Ok(Some(note)) => {
                    let note: RootLost = fold::decode(&note)?;
                    since = Some(note.since);
                    let ids = note.bundles.iter().filter_map(|b| hex::decode(b).ok());
                    damaged.extend(ids.filter_map(|b| <[u8; 32]>::try_from(b).ok()));
                    damaged_without_name |= note.without_name;
                    log_lost |= note.log_lost;
                }
                // it is there, so the node was without its root
                Err(ceg_store::Error::Damaged { .. }) => damaged_without_name = true,
                Err(e) => return Err(e.into()),
            }
            Ok(WithoutRoot {
                damaged_bundles: damaged.into_iter().collect(),
                damaged_without_name,
                log_lost,
                since,
            })
        })
        .await
    }

    /// The engine's start put no genesis here. It is among the news from now on, the host is told, and it is written down, so that each
    /// later start knows it, until one finds a root in force ([`CegBackend::root_is_in_force`]).
    ///
    /// # Errors
    /// It could not be written down. The host is told all the same.
    pub(crate) async fn opened_without_root(
        &self,
        why: WithoutRoot,
        write_down: bool,
    ) -> Result<(), crate::store::Error> {
        let note = RootLost {
            since: why.since.unwrap_or_else(crate::host::clock::now),
            bundles: why.damaged_bundles.iter().map(hex::encode).collect(),
            without_name: why.damaged_without_name,
            log_lost: why.log_lost,
        };
        self.absence().without_root(why);
        if !write_down {
            return Ok(());
        }
        self.root_lost(Some(note)).await
    }

    /// The engine's start found a root in force: what an earlier one wrote down of a lost root goes.
    pub(crate) async fn root_is_in_force(&self) -> Result<(), crate::store::Error> {
        self.root_lost(None).await
    }

    async fn root_lost(&self, note: Option<RootLost>) -> Result<(), crate::store::Error> {
        self.store("root_lost", move |store| {
            let note = note.as_ref().map(fold::encode).transpose()?;
            match store.fact(spaces::DEVICE, ROOT_LOST) {
                Ok(there) if there == note => return Ok(()),
                // a damaged one is written anew, or goes
                Ok(_) | Err(ceg_store::Error::Damaged { .. }) => {}
                Err(e) => return Err(e.into()),
            }
            Ok(store.change(&[ceg_store::log::Change {
                space: spaces::DEVICE,
                key: ROOT_LOST,
                value: note.as_deref(),
            }])?)
        })
        .await
    }

    /// **Everything that is lost or damaged, as it is now**, by name where a name is left. [`News::damage_at_open`] has only what the open read,
    /// and [`News::damaged`] only what was met; this looks at the whole log and the whole index. It mends nothing.
    ///
    /// Ask when something is said to be damaged, and not at every tick: it reads all of the log, and every change waits
    /// until it is done, about 0.6 s with 1,000,000 statements. Files of bytes are not read.
    ///
    /// # Errors
    /// The disk's.
    pub async fn everything_lost(&self) -> Result<EverythingLost, crate::store::Error> {
        let absence = self.absence();
        self.store("everything_lost", move |store| {
            Ok(absence.everything(store.losses()?))
        })
        .await
    }

    /// The messages to the host, from now on; those that were sent since the open are there at once ([`lost`]).
    pub fn signals(&self) -> tokio::sync::mpsc::UnboundedReceiver<Signal> {
        self.open.store.absence().signals()
    }

    /// Whether a fact that is not found is really not there. **Say it wherever "none" may do harm**, right after a look
    /// that found nothing and before the answer: `absence.may_lack("fold_held")`. It can be taken along into the work on
    /// the store.
    pub(crate) fn absence(&self) -> lost::Absence {
        self.open.store.absence().clone()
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
        asks::is_asked(function);
        #[cfg(feature = "ceg-under-test")]
        self.for_tests().may_run(function)?;
        let open = Arc::clone(&self.open);
        #[cfg(feature = "ceg-under-test")]
        let number = watched::numbered();
        crate::host::rt::dispatch_blocking(move || {
            #[cfg(feature = "ceg-under-test")]
            let _works = open.store.works(function, number);
            let done = work(&open.store);
            open.index_met();
            done.map_err(|failed| failed.said(function))
        })
        .await
    }

    /// **For a read that walks a list**, or that reads several facts which belong together. Between two of its reads somebody may write, and a record that moved to another
    /// place of the list would be missing, or come twice. So where a fact was written meanwhile the work is done once more, and nobody writes then. It may not take the lock itself.
    pub(crate) async fn listing<T, E, W>(&self, function: &'static str, work: W) -> Result<T, E>
    where
        T: Send + 'static,
        E: BackendError + Send + 'static,
        W: Fn(&CegStore) -> Result<T, Failed<E>> + Send + 'static,
    {
        self.statements(function, move |s| {
            if let Some(begun) = s.store.still() {
                let done = work(s.store);
                if s.store.changes() == begun {
                    return done;
                }
            }
            let _alone = s.lock();
            work(s.store)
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
        asks::is_asked(function);
        #[cfg(feature = "ceg-under-test")]
        self.for_tests().may_run(function)?;
        let open = Arc::clone(&self.open);
        #[cfg(feature = "ceg-under-test")]
        let number = watched::numbered();
        // asked here, for the work is done on another thread
        let call = unread::call();
        crate::host::rt::dispatch_blocking(move || {
            #[cfg(feature = "ceg-under-test")]
            let _works = open.store.works(function, number);
            let statements = held::Statements {
                store: &open.store,
                state: &open.held,
            };
            let done = unread::within(call, || work(statements));
            open.index_met();
            done.map_err(|failed| failed.said(function))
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
    ($($(#[$when:meta])* $error:ty),* $(,)?) => {$(
        $(#[$when])*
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
    #[cfg(feature = "cirislens_tasks")]
    crate::tasks::Error,
    #[cfg(feature = "cirislens_thoughts")]
    crate::thoughts::Error,
    #[cfg(feature = "cirislens_tickets")]
    crate::tickets::Error,
    #[cfg(feature = "cirislens_correlations")]
    crate::correlations::Error,
    #[cfg(feature = "cirislens_deferral_reports")]
    crate::deferral_reports::Error,
    #[cfg(feature = "secrets")]
    crate::secrets::SecretsError,
);

/// A record whose columns are not what they should be ([`tables::Unread`]) is what a backend says.
impl<E: BackendError> From<tables::Unread> for Failed<E> {
    fn from(unread: tables::Unread) -> Self {
        Self::Own(Box::new(E::backend(format!("ceg: {}", unread.0))))
    }
}
#[cfg(feature = "cirisaudit")]
backend_errors!(crate::audit::Error);
#[cfg(feature = "cirisgraph")]
backend_errors!(crate::graph::Error);
#[cfg(feature = "cirislens_wa_cert")]
backend_errors!(crate::wa_cert::Error);
#[cfg(feature = "cirislens_service_token_revocation")]
backend_errors!(crate::service_token_revocation::Error);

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
