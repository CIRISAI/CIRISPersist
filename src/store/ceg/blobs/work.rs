//! Writing and deleting bytes, and what an open does about them. **A blob is held if its row is there**, never because
//! its piece is. So a write puts the pieces first and then the facts, and a delete takes the facts away first.
use std::collections::{BTreeSet, HashMap};

use ceg_store::{Error, Result};

use super::{facts::*, Done, Waits};
use crate::store::ceg::held::{Lock, Statements};
use crate::store::ceg::lost::Absence;
use crate::store::ceg::{spaces, BackendError, CegStore};

/// Before a change of facts about bytes: finish what the notes in `BLOB_GOING` ask for, and take them away with that
/// change. There is seldom one: a delete leaves its own, which says nothing more once the piece has gone, and one stays
/// if the piece could not be removed. An open does the same.
fn settle(store: &CegStore, batch: &mut Batch) -> Result<()> {
    for note in under(store, spaces::BLOB_GOING, &[])? {
        let sha = sha_at(&note, 0)?;
        if !is_held(store, &sha)? {
            if let Err(e) = store.remove_piece(&sha) {
                // whoever writes now has not to answer for it
                tracing::warn!(error = %e, "ceg: bytes that were deleted are still in a file");
                continue;
            }
        }
        batch.delete(spaces::BLOB_GOING, note);
    }
    Ok(())
}

/// Is there a piece without a row that has a note? A delete was cut after its facts. That can be found in a running process
/// too: a panic does not close the one lock, and no open comes to finish the work.
pub(super) fn is_going(store: &CegStore, sha: &Sha) -> Result<bool> {
    let noted = is_there(store, spaces::BLOB_GOING, sha)? && store.has_piece(sha)?;
    Ok(noted && !is_held(store, sha)?)
}

/// Is this blob held?
pub(in crate::store::ceg) fn is_held(store: &CegStore, sha: &Sha) -> Result<bool> {
    is_there(store, spaces::BLOB, sha)
}

pub(super) fn row_of(store: &CegStore, sha: &Sha) -> Result<Option<BlobRow>> {
    get(store, spaces::BLOB, sha)
}

/// `len` bytes from `from` on of a blob whose row was just read. `None`: it was deleted since. The error
/// where the row is held and the bytes are not found: their record is lost, and their file may be whole (`News::bytes_without_record`).
pub(super) fn read<E: BackendError>(
    s: &Statements,
    absence: &Absence,
    counted: impl Fn(),
    sha: &Sha,
    from: u64,
    len: u64,
) -> Done<Option<Vec<u8>>, E> {
    let store = s.store;
    let len = usize::try_from(len).map_err(|_| Error::Invalid("a blob longer than memory"))?;
    if let Some(it) = store.read_piece(sha, from, len)? {
        return Ok(Some(it));
    }
    let _no_changes = s.lock();
    if !is_held(store, sha)? {
        return Ok(None);
    }
    match store.read_piece(sha, from, len)? {
        Some(it) => Ok(Some(it)),
        None => {
            counted();
            let lost = if absence.sure() { "" } else { "records lost: " };
            let why = format!("ceg: {lost}the bytes of {} are not found", hex::encode(sha));
            Err(E::backend(why).into())
        }
    }
}

/// A write of blobs, under the lock: first every look, then [`Write::finish`].
pub(super) struct Write<'a> {
    store: &'a CegStore,
    _alone: Lock<'a>,
    /// The new blobs, with the bytes of those that are kept here.
    new: HashMap<Sha, Option<Vec<u8>>>,
    /// The blobs that this write gives an epoch.
    bound: HashMap<Sha, (String, String, i64)>,
    pub batch: Batch,
    pub now: String,
}

/// A row to be written, with its bytes.
pub(super) struct NewBlob<'a> {
    pub sha: Sha,
    pub kind: &'a str,
    pub bytes: Option<Vec<u8>>,
    pub external: Option<String>,
    pub size: i64,
    pub media: Option<String>,
    pub scope: &'a str,
    pub tier: &'a str,
    pub author: Option<&'a str>,
    pub group: Option<&'a str>,
}

impl<'a> Write<'a> {
    pub fn new(s: &'a Statements) -> Self {
        Self {
            store: s.store,
            _alone: s.lock(),
            new: HashMap::new(),
            bound: HashMap::new(),
            batch: Batch::default(),
            now: crate::host::clock::now().to_rfc3339(),
        }
    }

    /// Keep a blob, if it is not held: the first write of a blob decides its row.
    pub fn blob(&mut self, b: NewBlob<'_>) -> Result<()> {
        if self.new.contains_key(&b.sha) {
            return Ok(());
        }
        if is_held(self.store, &b.sha)? {
            // The row of bytes that are kept here, and the store's record of them is lost: they are put again.
            let here = row_of(self.store, &b.sha);
            let here = or_passed_over(here)?.is_some_and(|r| r.piece.is_some());
            if here && b.bytes.is_some() && !self.store.has_piece(&b.sha)? {
                self.new.insert(b.sha, b.bytes);
            }
            return Ok(());
        }
        let row = BlobRow {
            kind: b.kind.to_owned(),
            piece: b.bytes.as_ref().map(|b| b.len() as u64),
            external: b.external,
            size: b.size,
            media: b.media,
            first_seen: self.now.clone(),
            scope: b.scope.to_owned(),
            tier: b.tier.to_owned(),
            author: b.author.map(str::to_owned),
            group: b.group.map(str::to_owned),
        };
        self.batch.put(spaces::BLOB, b.sha.to_vec(), encode(&row)?);
        self.new.insert(b.sha, b.bytes);
        Ok(())
    }

    /// The epoch a blob is sealed under, if it has one, also one of this write.
    pub fn epoch_of(&self, sha: &Sha) -> Result<Option<(String, String, i64)>> {
        if let Some(bound) = self.bound.get(sha) {
            return Ok(Some(bound.clone()));
        }
        let held: Option<Bound> = get(self.store, spaces::BLOB_EPOCH, sha)?;
        Ok(held.map(|b| (b.community, b.minter, b.epoch)))
    }

    /// Say under which epoch a blob is sealed, if nothing says it yet.
    pub fn bind(&mut self, sha: &Sha, to: &(String, String, i64)) -> Result<()> {
        if self.epoch_of(sha)?.is_some() {
            return Ok(());
        }
        let (community, minter, epoch) = to.clone();
        let made = self.now.clone();
        let bound = encode(&Bound {
            community,
            minter,
            epoch,
            made,
        })?;
        self.batch.put(spaces::BLOB_EPOCH, sha.to_vec(), bound);
        self.bound.insert(*sha, to.clone());
        Ok(())
    }

    /// The pieces, then the facts. After an error nothing of a new blob is held, and its piece is removed if the store
    /// goes on.
    pub fn finish(mut self) -> Result<()> {
        settle(self.store, &mut self.batch)?;
        let store = self.store;
        let put = self
            .new
            .iter()
            .filter_map(|(sha, bytes)| Some((sha, bytes.as_ref()?)))
            .try_for_each(|(sha, bytes)| {
                store.put_piece(sha, bytes.len() as u64, &mut &bytes[..])?;
                #[cfg(test)]
                cut::here(cut::Behind::Piece, sha);
                Ok(())
            });
        match put.and_then(|()| self.batch.write(store)) {
            Ok(()) => Ok(()),
            Err(e) => {
                for sha in self.new.keys() {
                    if !store.is_stopped() && !is_held(store, sha)? {
                        // if this fails the next open removes it
                        _ = store.remove_piece(sha);
                    }
                }
                Err(e)
            }
        }
    }
}

/// Delete a blob, and the children of a root that no other held root has. Was it held, or a delete of it not finished?
///
/// **When this returns its bytes are in no file**, also where no row was there and only a piece, or a file that the store
/// has no record of. Links, places, grants and seals stay, as in SQLite (`delete_blob_guarded`).
pub(super) fn delete(store: &CegStore, _alone: &Lock, sha: &Sha) -> Result<bool> {
    let held = is_held(store, sha)? || is_going(store, sha)?;
    let mut going = BTreeSet::from([*sha]);
    for k in under(store, spaces::ROOT_CHILD, sha)? {
        let Some(child) = store.fact(spaces::ROOT_CHILD, &k)? else {
            continue;
        };
        let child = sha_at(&child, 0)?;
        let mut shared = false;
        for k in under(store, spaces::CHILD_ROOT, &child)? {
            let root = sha_at(&k, 32)?;
            shared |= root != *sha && is_held(store, &root)?;
        }
        if !shared {
            going.insert(child);
        }
    }
    let mut batch = Batch::default();
    settle(store, &mut batch)?;
    for sha in &going {
        for space in [spaces::BLOB, spaces::BLOB_EPOCH] {
            if is_there(store, space, sha)? {
                batch.delete(space, sha.to_vec());
            }
        }
        // under which rows it was received is said of the blob that is held, and goes with it
        for received in under(store, spaces::BLOBS_RECEIVED, sha)? {
            batch.delete(spaces::BLOBS_RECEIVED, received);
        }
        if store.has_piece(sha)? {
            batch.put(spaces::BLOB_GOING, sha.to_vec(), vec![]);
        }
    }
    for room in under(store, spaces::BLOB_ROOM, sha)? {
        batch.delete(spaces::BLOB_ROOM, room);
    }
    batch.write(store)?;
    #[cfg(test)]
    cut::here(cut::Behind::Facts, sha);
    for one in &going {
        store.remove_piece(one)?;
    }
    Ok(held)
}

/// What an open does about bytes before anybody has the store: it removes the pieces that have a note
/// (`BLOB_GOING`) and no row, which finishes a delete that was cut, and the loose ones, which a write left that was
/// cut.
///
/// A piece is loose if it has neither a row nor a note. **After facts were lost nobody can tell a loose piece from one
/// whose row was lost.** So a store in the state "records lost" ([`Absence`]) keeps its loose pieces.
///
/// # Errors
/// Those of the store. Not that the disk is full: the store is open then, and the next upkeep or the next open does the rest.
pub(in crate::store::ceg) fn at_open(store: &CegStore, absence: &Absence) -> Result<Waits> {
    let waits = Waits::default();
    match clear(store, absence) {
        Err(Error::Full) => {
            tracing::warn!("ceg: the disk is full, and bytes that have to go are still in a file");
            waits.open_left_some(absence);
        }
        done => done?,
    }
    Ok(waits)
}

/// Under the writer's lock, or before anybody has the store: else the piece of a write that is under way is loose.
pub(super) fn clear(store: &CegStore, absence: &Absence) -> Result<()> {
    let kept = !absence.sure();
    let mut noted = 0;
    let notes = under(store, spaces::BLOB_GOING, &[])?;
    for note in &notes {
        let sha = sha_at(note, 0)?;
        if !is_held(store, &sha)? && store.remove_piece(&sha)? {
            noted += 1;
        }
    }
    // not before every piece has gone
    let mut batch = Batch::default();
    for note in notes {
        batch.delete(spaces::BLOB_GOING, note);
    }
    batch.write(store)?;

    let loose = loose(store)?;
    if !kept {
        for sha in &loose {
            store.remove_piece(sha)?;
        }
    }
    if noted + loose.len() > 0 {
        let (removed, left) = if kept {
            (0, loose.len())
        } else {
            (loose.len(), 0)
        };
        tracing::warn!(
            noted,
            loose = removed,
            kept = left,
            "ceg: pieces of bytes without a row: removed because they had to go, removed as loose, and kept because \
             facts were damaged"
        );
    }
    Ok(())
}

/// The pieces without a row. Both lists are in order, and nearly the same.
fn loose(store: &CegStore) -> Result<Vec<Sha>> {
    const PAGE: usize = 1024;
    let (mut loose, mut from) = (vec![], [0; 32]);
    loop {
        let pieces = store.pieces(&from, PAGE)?;
        let rows = store.facts(spaces::BLOB, &from, PAGE)?;
        let end = rows.last().filter(|_| rows.len() == PAGE);
        for sha in &pieces {
            // beyond the end of this page of rows the row is asked for by itself
            let has_row = match end {
                Some(end) if sha[..] > end[..] => is_held(store, sha)?,
                _ => rows.binary_search_by(|r| r[..].cmp(&sha[..])).is_ok(),
            };
            if !has_row {
                loose.push(*sha);
            }
        }
        match pieces.last().filter(|_| pieces.len() == PAGE) {
            // the last one comes twice, and is loose or not both times
            Some(last) => from = *last,
            None => break,
        }
    }
    loose.dedup();
    Ok(loose)
}

/// Where a test lets a call panic: behind this step of this blob, once.
#[cfg(test)]
pub(super) mod cut {
    use super::Sha;
    use std::sync::{Mutex, PoisonError};

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum Behind {
        /// A write has put this piece.
        Piece,
        /// A delete has taken the facts away.
        Facts,
    }

    static AT: Mutex<Vec<(Behind, Sha)>> = Mutex::new(vec![]);

    pub fn at(behind: Behind, sha: Sha) {
        let mut at = AT.lock().unwrap_or_else(PoisonError::into_inner);
        at.push((behind, sha));
    }

    pub fn here(behind: Behind, sha: &Sha) {
        let mut at = AT.lock().unwrap_or_else(PoisonError::into_inner);
        let found = at.iter().position(|a| *a == (behind, *sha));
        if let Some(n) = found {
            at.swap_remove(n);
            drop(at);
            panic!("a cut for a test");
        }
    }
}
