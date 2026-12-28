//! **One process, one open store for a folder.** The folder's lock keeps other processes out. Two engines of this
//! process on one folder, which SQLite allows, get the same open store, and with it the one lock for writers and the
//! one generation.
//!
//! A store stays open as long as somebody uses it. Its place in the list goes last, after the folder's lock, so whoever
//! opens the folder again at that moment waits for it and is not refused.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};

use super::OpenStore;

/// The folders that this process has open. `None`: somebody is opening it, or letting it go.
type Folders = HashMap<PathBuf, Option<Weak<OpenStore>>>;

static OPEN: Mutex<Option<Folders>> = Mutex::new(None);
static MOVED: Condvar = Condvar::new();

fn list() -> MutexGuard<'static, Option<Folders>> {
    OPEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A folder's place in the list. It is given back when this goes.
pub(super) struct Place(PathBuf);

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(folders) = list().as_mut() {
            folders.remove(&self.0);
        }
        MOVED.notify_all();
    }
}

/// The open store of `folder`: the one there is, or the one that `open` makes. `open` is not called twice at the same
/// time for one folder, and other folders do not wait for it.
pub(super) fn store_of<E: From<std::io::Error>>(
    folder: &Path,
    open: impl FnOnce(Place) -> Result<OpenStore, E>,
) -> Result<Arc<OpenStore>, E> {
    // two names of one folder are one folder
    std::fs::create_dir_all(folder)?;
    let folder = folder.canonicalize()?;
    let mut held = list();
    while let Some(entry) = held.get_or_insert_with(Folders::new).get(&folder) {
        if let Some(store) = entry.as_ref().and_then(Weak::upgrade) {
            return Ok(store);
        }
        held = MOVED.wait(held).unwrap_or_else(PoisonError::into_inner);
    }
    held.get_or_insert_with(Folders::new)
        .insert(folder.clone(), None);
    drop(held);
    // from here on the place is given back whatever happens
    let store = Arc::new(open(Place(folder.clone()))?);
    if let Some(folders) = list().as_mut() {
        folders.insert(folder, Some(Arc::downgrade(&store)));
    }
    MOVED.notify_all();
    Ok(store)
}
