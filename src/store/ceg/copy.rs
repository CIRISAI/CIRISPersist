//! The new store while an older one is being moved into it (CIRISPersist#1389, step 4; `design/ceg-store/step4/MOVE.md`). It is **a copy and not
//! in use** until the older store has the mark that says "moved".
//!
//! - A file named [`mover::COPY`] in the folder says so from before the first record until after the change. It is the last to go when a copy is wiped, so
//!   a folder that was wiped in part still says what it is.
//! - The fact `move` in the space `DEVICE` says "in use" after the change. It counts for more than the file, which a power cut can bring back.
//!
//! A backend that is opened on a copy is refused ([`refuse_a_copy`]).
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use ceg_store::files::{mover, Durability, File as _, Files as _};
use ceg_store::log::Change;
use ceg_store::store::{Settings, Text};
use ceg_store::types::{Id, Put, Space};
use ceg_store::{Error, Result};

use super::files::HostFiles;
use super::rule::CegRule;
use super::{held, spaces, CegStore};

/// The key of the fact, in the space `DEVICE`.
const MOVE: &[u8] = b"move";
const IN_USE: &[u8] = b"in use";

/// A statement as the older store has it.
pub(crate) struct Moved {
    pub(crate) statement: Id,
    pub(crate) row: Id,
    /// When it was first held, and its place in the feed.
    pub(crate) first_held: i64,
    pub(crate) place: i64,
    pub(crate) bytes: Vec<u8>,
}

/// The new store, being filled. Nobody else has it open.
pub(crate) struct Copy {
    store: CegStore,
    files: Arc<HostFiles>,
    _lock: Option<ceg_store::lock::Lock>,
}

/// Whether the folder says that it is a copy. It opens no store.
pub(crate) fn is_marked(folder: &Path) -> bool {
    folder.join(mover::COPY).exists()
}

/// For the open of a store that is to be used.
pub(super) fn refuse_a_copy(store: &CegStore, files: &HostFiles) -> Result<()> {
    if files.open(mover::COPY, false)?.is_none() || is_in_use(store)? {
        return Ok(());
    }
    Err(Error::Invalid(
        "this folder is a copy of an older store that was not moved to its end. The older one is in use, or the move has to be called again",
    ))
}

fn is_in_use(store: &CegStore) -> Result<bool> {
    Ok(store.fact(spaces::DEVICE, MOVE)?.as_deref() == Some(IN_USE))
}

impl Copy {
    /// Begin a copy in this folder, or go on with one.
    pub(crate) fn open(folder: &Path) -> Result<Self> {
        let files = || HostFiles::new(folder, Durability::Synced);
        Self::on(files()?, files()?, Some(folder), true)
    }

    /// Open one that is perhaps in use. Damage does not stop this: a store in use goes on and tells of it.
    pub(crate) fn open_as_it_is(folder: &Path) -> Result<Self> {
        let files = || HostFiles::new(folder, Durability::Synced);
        Self::on(files()?, files()?, Some(folder), false)
    }

    /// The same on a simulated disk.
    #[cfg(any(test, feature = "ceg-under-test"))]
    pub(crate) fn open_on(disk: &ceg_store::sim::SimFiles) -> Result<Self> {
        let files = || HostFiles::Sim(disk.clone());
        Self::on(files(), files(), None, true)
    }

    fn on(
        files: HostFiles,
        for_index: HostFiles,
        folder: Option<&Path>,
        strict: bool,
    ) -> Result<Self> {
        let lock = files.lock()?;
        // before anything else is in the folder
        let Some(mark) = files.open(mover::COPY, true)? else {
            return Err(Error::Invalid("a file layer that makes no file"));
        };
        mark.sync()?;
        let settings = Settings {
            // counted in puts, and a put is a batch here
            flush_every: 4,
            ..Default::default()
        };
        let index = || settings.open_index(for_index);
        let files = Arc::new(files);
        let (store, found) = CegStore::open(files.clone(), index, CegRule, settings, folder)?;
        if strict && (found.facts_lost || !found.damage.is_empty() || !found.aside.is_empty()) {
            return Err(Error::Invalid("the copy is damaged"));
        }
        Ok(Self {
            store,
            files,
            _lock: lock,
        })
    }

    /// The change has been made in the older store: say so here.
    pub(crate) fn use_it(&self) -> Result<()> {
        if !is_in_use(&self.store)? {
            self.store.change(&[Change {
                space: spaces::DEVICE,
                key: MOVE,
                value: Some(IN_USE),
            }])?;
        }
        self.files.delete(mover::COPY)
    }

    /// Whether it says that it is in use.
    pub(crate) fn is_in_use(&self) -> Result<bool> {
        is_in_use(&self.store)
    }

    /// When this statement was first held here, if it is.
    pub(crate) fn held(&self, statement: &Id) -> Result<Option<i64>> {
        let held = self.store.held(statement)?.filter(|h| !h.erased);
        Ok(held.map(|h| h.first_held as i64))
    }

    /// The time of the last statement that was put.
    pub(crate) fn newest(&self) -> Result<Option<i64>> {
        Ok(self.store.newest()?.map(|h| h.first_held as i64))
    }

    /// Keep these, in this order, and the places of those that were moved in the feed. The places first: a statement that is there is complete.
    pub(crate) fn put(&self, all: &[Moved]) -> Result<()> {
        let places: Vec<(Id, Vec<u8>)> = all
            .iter()
            .filter(|m| m.place != m.first_held)
            .map(|m| (m.statement, place(m)))
            .collect();
        let changes: Vec<Change> = places
            .iter()
            .map(|(id, value)| Change {
                space: spaces::RECEIPTS,
                key: id,
                value: Some(value),
            })
            .collect();
        if !changes.is_empty() {
            self.store.change(&changes)?;
        }
        let puts: Vec<Put> = all
            .iter()
            .map(|m| Put {
                statement: m.statement,
                row: m.row,
                first_held: m.first_held as u64,
                bytes: &m.bytes,
            })
            .collect();
        self.store.put(&puts).map(drop)
    }

    /// Whether this statement is here with all that the older store has of it.
    pub(crate) fn has(&self, m: &Moved) -> Result<bool> {
        let Some(voice) = self.store.statement(&m.statement)? else {
            return Ok(false);
        };
        let expected = (m.place != m.first_held).then(|| place(m));
        Ok(voice.held.row == m.row
            && voice.held.first_held == m.first_held as u64
            && matches!(&voice.text, Text::Whole(bytes) if *bytes == m.bytes)
            && self.store.fact(spaces::RECEIPTS, &m.statement)? == expected)
    }

    /// How many statements are here that are not erased, how many erased ones, and how many facts of each space.
    pub(crate) fn counts(&self) -> Result<(u64, u64, BTreeMap<Space, u64>)> {
        let (mut live, mut erased, mut after) = (0, 0, 0);
        loop {
            let page = self.store.feed(after, 10_000)?;
            let Some(last) = page.last() else { break };
            after = last.number;
            let gone = page.iter().filter(|h| h.erased).count() as u64;
            erased += gone;
            live += page.len() as u64 - gone;
        }
        let mut facts = BTreeMap::new();
        for (_, space) in spaces::ALL {
            let n = self.store.facts(*space, &[], usize::MAX)?.len() as u64;
            if n > 0 {
                facts.insert(*space, n);
            }
        }
        Ok((live, erased, facts))
    }

    /// Close it, so that the next open has nothing to read again.
    pub(crate) fn close(self) -> Result<()> {
        self.store.flush()
    }
}

/// The fact of a statement whose receipts were merged, as `held.rs` writes it.
fn place(m: &Moved) -> Vec<u8> {
    let receipts = crate::federation::edition2::receipts::receipts_of(&m.bytes);
    held::encode(m.place, &receipts)
}

/// The space of [`Moved::place`], for the count.
pub(crate) const PLACES: Space = spaces::RECEIPTS;
