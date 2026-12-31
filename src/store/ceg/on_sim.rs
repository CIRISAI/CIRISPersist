//! **Tests only**: a whole engine on the simulated disk of the store (`ceg_store::sim`), so that a test can cut the power
//! under a door of [`crate::Engine`] and under the engine's own start. The backend alone is cut in `cuts.rs`.
//!
//! A test gives a disk a name, [`put_disk`], and opens `ceg://<name>` as it would open a folder.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ceg_store::sim::SimFiles;

use super::files::HostFiles;
use super::held::Statements;
use super::{settings, spaces, CegBackend, CegStore, OpenStore};

static DISKS: Mutex<Option<HashMap<PathBuf, SimFiles>>> = Mutex::new(None);

fn disks() -> MutexGuard<'static, Option<HashMap<PathBuf, SimFiles>>> {
    DISKS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// From now on `ceg://<name>` is this disk, in this process. Each open is a store of its own: whoever opens it twice at a
/// time has two that know nothing of each other.
///
/// # Panics
/// There is something of this name on the machine's own disk: a slip in a test would hide a real store.
pub fn put_disk(name: &str, disk: &SimFiles) {
    assert!(
        !Path::new(name).exists(),
        "{name} is there, and is no simulated disk"
    );
    let mut disks = disks();
    let disks = disks.get_or_insert_with(HashMap::new);
    disks.insert(name.into(), disk.clone());
}

/// The disk has no name any more. Who has it open keeps it.
pub fn take_disk(name: &str) {
    if let Some(disks) = disks().as_mut() {
        disks.remove(Path::new(name));
    }
}

/// The disk that a test gave this name.
pub(super) fn disk_of(name: &Path) -> Option<SimFiles> {
    disks().as_ref()?.get(name).cloned()
}

impl CegBackend {
    /// Open the store on a simulated disk.
    pub(super) fn open_on(disk: &SimFiles) -> Result<Self, ceg_store::Error> {
        let files = || Ok(HostFiles::Sim(disk.clone()));
        Ok(Self {
            open: Arc::new(OpenStore::on(files, None, false)?),
            settings: settings::Settings::default(),
        })
    }

    /// The store on the disk that a test gave this name, if one did.
    pub(super) fn open_named(name: &Path) -> Option<Result<Self, crate::store::Error>> {
        let disk = disks().as_ref()?.get(name).cloned()?;
        Some(Self::open_on(&disk).map_err(|e| super::said("open", &e)))
    }

    /// All that this store holds, a line for each thing, sorted: `fact <space> <key> <value>`,
    /// `statement <id> <number> of <row> <bytes as they are served> <its place after a merge>`, `piece <hash> <bytes>`.
    ///
    /// # Errors
    /// Something cannot be read.
    pub fn everything(&self) -> Result<Vec<String>, String> {
        let (store, state) = (&self.open.store, &self.open.held);
        let mut lines = lines_of(store, &Statements { store, state })
            .map_err(|e| format!("a look fails: {e}"))?;
        lines.sort_unstable();
        Ok(lines)
    }
}

fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(t) if !t.contains(|c: char| c.is_control()) => t.to_owned(),
        _ => format!("0x{}", hex::encode(bytes)),
    }
}

fn lines_of(store: &CegStore, s: &Statements) -> Result<Vec<String>, ceg_store::Error> {
    let mut lines = vec![];
    for (name, space) in spaces::ALL {
        for key in store.facts(*space, &[], usize::MAX)? {
            let value = store.fact(*space, &key)?.unwrap_or_default();
            let (key, value) = (hex::encode(&key), text(&value));
            lines.push(format!("fact {name} {key} {value}"));
        }
    }
    for h in store.feed(0, usize::MAX)? {
        // one that was erased may be there again under another number
        let bytes = match h.erased {
            true => "erased".into(),
            false => match s.statement(&h.statement)? {
                Some(bytes) => {
                    format!("{} {:?}", hex::encode(bytes), s.merged_time(&h.statement))
                }
                None => "DAMAGED".into(),
            },
        };
        let (id, row) = (hex::encode(h.statement), hex::encode(h.row));
        lines.push(format!("statement {id} {} of {row} {bytes}", h.number));
    }
    for sha in store.pieces(&[0; 32], usize::MAX)? {
        let len = store.piece_len(&sha)?.unwrap_or(0) as usize;
        let bytes = store.read_piece(&sha, 0, len)?;
        let bytes = bytes.map_or("MISSING".into(), hex::encode);
        lines.push(format!("piece {} {bytes}", hex::encode(sha)));
    }
    Ok(lines)
}
