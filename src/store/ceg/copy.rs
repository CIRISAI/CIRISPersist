//! The new store while an older one is being moved into it (CIRISPersist#1389, step 4; `design/ceg-store/step4/MOVE.md`). It is **a copy and not
//! in use** until the older store has the mark that says "moved".
//!
//! - A file named [`mover::COPY`] in the folder says so from before the first record until after the change. It is the last to go when a copy is wiped, so
//!   a folder that was wiped in part still says what it is.
//! - The change is told by a second line in that file, synced before the file goes. A power cut can bring the file back, and it says then that the store is in use.
//!
//! So what a folder is can be said without opening the store in it, also of one that is damaged. A backend that is opened on a copy is refused before it opens
//! anything ([`refuse_a_copy`]).
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use ceg_store::files::{mover, Durability, File as _, Files as _};
use ceg_store::log::Change;
use ceg_store::store::{Settings, Text};
use ceg_store::types::{Id, Put, Space};
use ceg_store::{Error, Result};
use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};

use super::files::HostFiles;
use super::lost::Absence;
use super::rule::CegRule;
use super::{held, spaces, CegStore};
use crate::store::moving::facts::{Fact, Piece};

/// What is in the file [`mover::COPY`], and the line that [`use_it`] writes behind it. Nobody writes behind the first before the change was made in the older
/// store. So whatever is longer says that the store is in use, also where a power cut left the second line in pieces.
const A_COPY: &[u8] = b"a copy\n";
const IN_USE: &[u8] = b"in use\n";
/// The space of [`LeftAtMove`], for the count.
pub(crate) const LEFT: Space = spaces::LEFT_AT_MOVE;
const STATEMENTS: &str = "ceg_statements";

/// **A damaged row of the older store that is not here, because the host said to go on without it.** A known loss: its name is known, and what was in it is not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftAtMove {
    /// Its table in the older store.
    pub table: String,
    /// Its key there, in hex.
    pub key: String,
    /// What was wrong with it.
    pub kind: String,
    /// When it was left out.
    pub at: DateTime<Utc>,
}

impl LeftAtMove {
    /// It is one of this device's records, and no signed statement: nobody can offer it again.
    #[must_use]
    pub fn is_a_fact(&self) -> bool {
        self.table != STATEMENTS
    }
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Value {
    kind: String,
    at: i64,
}

fn left_at_move(store: &CegStore) -> Result<Vec<LeftAtMove>> {
    let mut left = vec![];
    for name in store.facts(LEFT, &[], usize::MAX)? {
        // a damaged value takes nothing from the name
        let value = store.fact(LEFT, &name).ok().flatten().unwrap_or_default();
        let value: Value = serde_json::from_slice(&value).unwrap_or_default();
        let name = String::from_utf8_lossy(&name);
        let (table, key) = name.split_once('\0').unwrap_or((&name, ""));
        left.push(LeftAtMove {
            table: table.to_owned(),
            key: key.to_owned(),
            kind: value.kind,
            at: DateTime::from_timestamp_millis(value.at).unwrap_or_default(),
        });
    }
    Ok(left)
}

/// Tell what the move left out and nobody has offered again since. A fact among it means that "there is no such fact" may be wrong here, so this is
/// called before anybody asks for one.
pub(super) fn at_open(store: &CegStore, absence: &Absence) -> Result<()> {
    let mut left = left_at_move(store)?;
    let mut failed = None;
    left.retain(|l| {
        if l.is_a_fact() {
            return true;
        }
        let id = hex::decode(&l.key)
            .ok()
            .and_then(|id| Id::try_from(id).ok());
        match id.map(|id| store.held(&id)) {
            Some(Ok(held)) => held.is_none(),
            Some(Err(e)) => {
                failed = Some(e);
                true
            }
            None => true,
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    let facts = left.iter().filter(|l| l.is_a_fact()).count();
    absence.left_at_move(left, facts);
    Ok(())
}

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
    /// The open found that something is lost or damaged.
    hurt: bool,
    _lock: Option<ceg_store::lock::Lock>,
}

/// What a folder says of itself by the file [`mover::COPY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Says {
    /// The file is not there.
    Nothing,
    /// It is a copy, whole or in part, and nobody has ever used it.
    Copy,
    /// It was told that it is in use.
    InUse,
}

impl Says {
    fn by(length: Option<u64>) -> Self {
        match length {
            None => Self::Nothing,
            Some(n) if n > A_COPY.len() as u64 => Self::InUse,
            Some(_) => Self::Copy,
        }
    }
}

/// What the folder says of itself. It opens no store.
pub(crate) fn says(folder: &Path) -> Result<Says> {
    #[cfg(feature = "ceg-under-test")]
    if let Some(disk) = super::on_sim::disk_of(folder) {
        let file = disk.disk().0.get(mover::COPY).map(|f| f.len() as u64);
        return Ok(Says::by(file));
    }
    match std::fs::metadata(folder.join(mover::COPY)) {
        Ok(m) => Ok(Says::by(Some(m.len()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Says::Nothing),
        Err(e) => Err(e.into()),
    }
}

/// **The change has been made in the older store: say so here.** It opens no store, so that damage in one does not stop it.
pub(crate) fn use_it(folder: &Path) -> Result<()> {
    let (files, ..) = files_of(folder)?;
    let _lock = files.lock()?;
    if let Some(mark) = files.open(mover::COPY, false)? {
        mark.write_at(IN_USE, A_COPY.len() as u64)?;
        mark.sync()?;
    }
    files.delete(mover::COPY)
}

/// The file [`mover::COPY`] of a store that is in use goes: a power cut brought it back. It says "in use", so nothing waits for this.
pub(crate) fn forget_the_file(folder: &Path) {
    let gone = files_of(folder).and_then(|(files, ..)| files.delete(mover::COPY));
    if let Err(e) = gone {
        tracing::warn!(error = %e, "ceg: the file that said that this store was a copy is there again");
    }
}

fn say_a_copy(files: &HostFiles) -> Result<()> {
    let Some(mark) = files.open(mover::COPY, true)? else {
        return Err(Error::Invalid("a file layer that makes no file"));
    };
    if mark.size()? < A_COPY.len() as u64 {
        mark.write_at(A_COPY, 0)?;
    }
    mark.sync()
}

/// Whether there is a store in the folder, or a part of one. A wiped store leaves its lock and the empty folders of its pieces; and files of the host can lie there.
///
/// An empty file is none of a store: a wipe cuts each file to nothing before it deletes it, and a power cut can bring one back after the file that said "a copy" went.
pub(crate) fn has_something(folder: &Path) -> Result<bool> {
    #[cfg(feature = "ceg-under-test")]
    if let Some(disk) = super::on_sim::disk_of(folder) {
        let is_one =
            |(name, file): (&String, &Arc<Vec<u8>>)| mover::is_the_stores(name) && !file.is_empty();
        return Ok(disk.disk().0.iter().any(is_one));
    }
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(mover::is_the_stores) && entry.metadata()?.len() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Wipe the store in the folder. Whether that is for good, and all of it was written over.
pub(crate) fn wipe(folder: &Path) -> Result<bool> {
    #[cfg(feature = "ceg-under-test")]
    if let Some(disk) = super::on_sim::disk_of(folder) {
        return mover::wipe(&disk).map(for_good);
    }
    mover::wipe_folder(folder).map(for_good)
}

/// Wipe what the copy has, so that it can be made once more. The folder goes on saying that it is one: where the older store has the mark already, a folder that says nothing
/// would leave no store to open.
pub(crate) fn wipe_to_begin(folder: &Path) -> Result<()> {
    let (files, ..) = files_of(folder)?;
    let _lock = files.lock()?;
    mover::wipe_to_begin(&files).map(for_good).map(drop)
}

fn for_good(wiped: mover::Wiped) -> bool {
    if !wiped.others.is_empty() {
        tracing::warn!(others = ?wiped.others, "ceg: files that are not the store's lie in its folder, and stay");
    }
    wiped.safe && wiped.not_written_over == 0
}

/// What a test says is free on its disk.
#[cfg(feature = "ceg-under-test")]
pub(crate) fn free_on_a_test_disk(folder: &Path) -> Option<u64> {
    super::on_sim::disk_of(folder)?.free_space().ok()?
}

/// For the open of a store that is to be used, before anything of it is opened: an open can set the files of a damaged log aside and begin it anew.
pub(super) fn refuse_a_copy(files: &HostFiles) -> Result<()> {
    let length = files.open(mover::COPY, false)?.map(|mark| mark.size());
    if Says::by(length.transpose()?) != Says::Copy {
        return Ok(());
    }
    Err(Error::Invalid(
        "this folder is a copy of an older store that was not moved to its end. The older one is in use, or the move has to be called again",
    ))
}

/// The store's handle and the index's, and the folder if there is one.
pub(super) fn files_of(folder: &Path) -> Result<(HostFiles, HostFiles, Option<&Path>)> {
    #[cfg(feature = "ceg-under-test")]
    if let Some(disk) = super::on_sim::disk_of(folder) {
        return Ok((HostFiles::Sim(disk.clone()), HostFiles::Sim(disk), None));
    }
    let files = || HostFiles::new(folder, Durability::Synced);
    Ok((files()?, files()?, Some(folder)))
}

impl Copy {
    /// Begin a copy in this folder, or go on with one. An error where it is damaged.
    pub(crate) fn open(folder: &Path) -> Result<Self> {
        let (files, index, at) = files_of(folder)?;
        let lock = files.lock()?;
        // before anything else is in the folder
        say_a_copy(&files)?;
        let copy = Self::on(files, index, at, lock)?;
        if copy.hurt {
            return Err(Error::Invalid("the copy is damaged"));
        }
        Ok(copy)
    }

    /// Open what is in the folder, a copy or a store in use. Damage does not stop this: [`Self::hurt`].
    pub(crate) fn open_as_it_is(folder: &Path) -> Result<Self> {
        let (files, index, at) = files_of(folder)?;
        let lock = files.lock()?;
        Self::on(files, index, at, lock)
    }

    fn on(
        files: HostFiles,
        for_index: HostFiles,
        folder: Option<&Path>,
        lock: Option<ceg_store::lock::Lock>,
    ) -> Result<Self> {
        let settings = Settings {
            // counted in puts, and a put is a batch here
            flush_every: 4,
            ..Default::default()
        };
        let index = || settings.open_index(for_index);
        let files = Arc::new(files);
        let rule = CegRule::default();
        let (store, found) = CegStore::open(files.clone(), index, rule, settings, folder)?;
        // `facts_named`: the index that was there has them, and the log has them no more
        let lost = found.facts_lost || found.statements_lost || found.facts_named > 0;
        Ok(Self {
            store,
            files,
            hurt: lost || !found.damage.is_empty() || !found.aside.is_empty(),
            _lock: lock,
        })
    }

    /// Whether a sync on this volume is kept, as far as it has shown by now.
    pub(crate) fn keeps_syncs(&self) -> bool {
        self.files.durability() == Durability::Synced
    }

    /// The first thing that is here by its name and does not read, if there is one. It reads all.
    fn what_does_not_read(&self) -> Result<Option<String>> {
        let mut after = 0;
        loop {
            let page = self.store.feed(after, PAGE)?;
            let Some(last) = page.last() else { break };
            after = last.number;
            for h in page.iter().filter(|h| !h.erased) {
                let voice = self.store.statement(&h.statement)?;
                if !voice.is_some_and(|v| matches!(v.text, Text::Whole(_))) {
                    return Ok(Some(format!("the statement {}", hex::encode(h.statement))));
                }
            }
        }
        for (_, space) in spaces::ALL {
            let mut from = vec![];
            loop {
                let page = self.store.facts(*space, &from, PAGE)?;
                let Some(last) = page.last() else { break };
                // the first key behind it
                from = [&last[..], b"\0"].concat();
                for key in &page {
                    if !matches!(self.store.fact(*space, key), Ok(Some(_))) {
                        return Ok(Some(format!("a fact in {}", name_of(*space))));
                    }
                }
            }
        }
        let mut from = [0_u8; 32];
        loop {
            let page = self.store.pieces(&from, PAGE)?;
            let Some(last) = page.last() else { break };
            for hash in &page {
                if self.hash_of_piece(hash)? != Some(*hash) {
                    return Ok(Some(format!("the bytes {}", hex::encode(hash))));
                }
            }
            match behind(last) {
                Some(next) => from = next,
                None => break,
            }
        }
        Ok(None)
    }

    /// The hash of the bytes that are kept under this one. They are read in parts, for they can be long.
    fn hash_of_piece(&self, hash: &Id) -> Result<Option<Id>> {
        const PART: usize = 1 << 20;
        let (mut of_all, mut at) = (Sha256::new(), 0);
        loop {
            let Some(part) = self.store.read_piece(hash, at, PART)? else {
                return Ok(None);
            };
            of_all.update(&part);
            at += part.len() as u64;
            if part.len() < PART {
                return Ok(Some(of_all.finalize().into()));
            }
        }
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

    /// Whether this statement is here and reads, or was erased here.
    pub(crate) fn is_whole(&self, statement: &Id) -> Result<bool> {
        let there = self.store.statement(statement)?;
        Ok(there.is_some_and(|v| !matches!(v.text, Text::Damaged)))
    }

    /// Keep a statement again that was lost here. What was merged into it since stays, where that is not lost too.
    pub(crate) fn take_back(&self, m: &Moved) -> Result<bool> {
        let merged = matches!(self.store.fact(spaces::RECEIPTS, &m.statement), Ok(Some(_)));
        if !merged {
            self.put(std::slice::from_ref(m))?;
            return Ok(true);
        }
        let put = Put {
            statement: m.statement,
            row: m.row,
            first_held: m.first_held as u64,
            bytes: &m.bytes,
        };
        self.store.put(&[put])?;
        Ok(true)
    }

    /// Keep these bytes again, if they are not here as they were.
    pub(crate) fn take_bytes_back(&self, piece: &Piece) -> Result<bool> {
        if self.hash_of_piece(&piece.hash).ok().flatten() == Some(piece.hash) {
            return Ok(false);
        }
        self.store.remove_piece(&piece.hash)?;
        self.put_bytes(piece)?;
        Ok(true)
    }

    /// Keep these facts, but for those that are here already. False: one is here with another value, so this is a copy of another state of the older store.
    pub(crate) fn put_facts(&self, facts: &[Fact]) -> Result<bool> {
        let mut changes = vec![];
        for f in facts {
            match self.store.fact(f.space, &f.key)? {
                Some(there) if there == f.value => {}
                Some(_) => return Ok(false),
                None => changes.push(Change {
                    space: f.space,
                    key: &f.key,
                    value: Some(&f.value),
                }),
            }
        }
        if !changes.is_empty() {
            self.store.change(&changes)?;
        }
        Ok(true)
    }

    /// Keep these bytes under their hash, if they are not here. Before the facts that name them, as every door of the store does it.
    pub(crate) fn put_bytes(&self, piece: &Piece) -> Result<()> {
        let len = piece.bytes.len() as u64;
        let put = self
            .store
            .put_piece(&piece.hash, len, &mut &piece.bytes[..]);
        put.map(drop)
    }

    /// Whether this fact is here just so.
    pub(crate) fn has_fact(&self, f: &Fact) -> Result<bool> {
        Ok(self.store.fact(f.space, &f.key)?.as_ref() == Some(&f.value))
    }

    /// Whether these bytes are here, all of them and no more.
    pub(crate) fn has_bytes(&self, piece: &Piece) -> Result<bool> {
        let len = piece.bytes.len();
        // one more is asked for, so that a longer one is seen
        let there = self.store.read_piece(&piece.hash, 0, len + 1)?;
        Ok(there.as_ref() == Some(&piece.bytes))
    }

    /// Write down what is left out of the older store.
    pub(crate) fn leave_out(&self, left: &[LeftAtMove]) -> Result<()> {
        let facts: Vec<(Vec<u8>, Vec<u8>)> = left
            .iter()
            .map(|l| {
                let value = Value {
                    kind: l.kind.clone(),
                    at: l.at.timestamp_millis(),
                };
                let value = serde_json::to_vec(&value).expect("a word and a number");
                (
                    [l.table.as_bytes(), b"\0", l.key.as_bytes()].concat(),
                    value,
                )
            })
            .collect();
        let changes: Vec<Change> = facts
            .iter()
            .map(|(key, value)| Change {
                space: LEFT,
                key,
                value: Some(value),
            })
            .collect();
        if changes.is_empty() {
            return Ok(());
        }
        self.store.change(&changes).map(drop)
    }

    /// Whether these, and no others, are written down so. `all`: not only no others.
    pub(crate) fn left_out(&self, left: &[LeftAtMove], all: bool) -> Result<bool> {
        let there = left_at_move(&self.store)?;
        let same = |a: &LeftAtMove, b: &LeftAtMove| {
            (&a.table, &a.key, &a.kind) == (&b.table, &b.key, &b.kind)
        };
        let known = there.iter().all(|t| left.iter().any(|l| same(l, t)));
        Ok(known && (!all || there.len() == left.len()))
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

    /// How much is here.
    pub(crate) fn counts(&self) -> Result<Counts> {
        let (mut live, mut erased, mut after) = (0, 0, 0);
        loop {
            let page = self.store.feed(after, PAGE)?;
            let Some(last) = page.last() else { break };
            after = last.number;
            let gone = page.iter().filter(|h| h.erased).count() as u64;
            erased += gone;
            live += page.len() as u64 - gone;
        }
        let mut facts = BTreeMap::new();
        for (_, space) in spaces::ALL {
            let (mut n, mut from) = (0, vec![]);
            loop {
                let page = self.store.facts(*space, &from, PAGE)?;
                n += page.len() as u64;
                let Some(last) = page.last() else { break };
                // the first key behind it
                from = [&last[..], b"\0"].concat();
            }
            if n > 0 {
                facts.insert(*space, n);
            }
        }
        let (mut pieces, mut from) = (0, [0_u8; 32]);
        loop {
            let page = self.store.pieces(&from, PAGE)?;
            pieces += page.len() as u64;
            match page.last().and_then(behind) {
                Some(next) => from = next,
                None => break,
            }
        }
        Ok(Counts {
            statements: live,
            erased,
            facts,
            pieces,
        })
    }

    /// Close it, so that the next open has nothing to read again.
    pub(crate) fn close(self) -> Result<()> {
        self.store.flush()
    }
}

/// What a test does to a copy that nobody has open.
#[cfg(test)]
impl Copy {
    pub(crate) const SPACES: &'static [(&'static str, Space)] = spaces::ALL;

    pub(crate) fn keys(&self, space: Space) -> Vec<Vec<u8>> {
        self.store.facts(space, &[], usize::MAX).expect("the keys")
    }

    pub(crate) fn value(&self, space: Space, key: &[u8]) -> Vec<u8> {
        let value = self.store.fact(space, key).expect("a fact");
        value.expect("it is there")
    }

    pub(crate) fn set(&self, space: Space, key: &[u8], value: Option<&[u8]>) {
        let change = Change { space, key, value };
        self.store.change(&[change]).expect("changed");
    }

    pub(crate) fn pieces(&self) -> Vec<Id> {
        self.store.pieces(&[0; 32], usize::MAX).expect("the pieces")
    }

    pub(crate) fn drop_bytes(&self, hash: &Id) {
        assert!(self.store.remove_piece(hash).expect("removed"));
    }
}

/// So many keys are read at once.
const PAGE: usize = 10_000;

/// The name of a space, for a message.
pub(crate) fn name_of(space: Space) -> &'static str {
    spaces::name_of(space)
}

/// The next number behind this one. Behind the last of all there is none.
fn behind(id: &Id) -> Option<Id> {
    let mut next = *id;
    let grew = next.iter_mut().rev().any(|b| {
        *b = b.wrapping_add(1);
        *b != 0
    });
    grew.then_some(next)
}

/// What [`what_is_wrong`] is to look at.
#[derive(Default)]
pub(crate) struct ToLookAt {
    /// [`Counts::number`] of when all was compared, for a copy that nobody has used since.
    pub(crate) counted: Option<u64>,
    /// Statements that were moved here, each of which has a number for ever, also an erased one.
    pub(crate) moved: Vec<Id>,
    /// Read all, and not only what an open sees.
    pub(crate) all: bool,
}

/// **Is all of it there, and does all of it read?** What is wrong, if something is. For whoever is to empty the older store at a later start than the one that compared
/// them: from then on this is the only place.
pub(crate) fn what_is_wrong(folder: &Path, look: &ToLookAt) -> Result<Option<String>> {
    let copy = Copy::open_as_it_is(folder)?;
    if copy.hurt {
        return Ok(Some("something of it is lost or damaged".into()));
    }
    // what the host went on without was never here
    let left: Vec<String> = left_at_move(&copy.store)?
        .into_iter()
        .filter(|l| l.table == STATEMENTS)
        .map(|l| l.key)
        .collect();
    for id in &look.moved {
        if copy.store.held(id)?.is_none() && !left.contains(&hex::encode(id)) {
            return Ok(Some(format!(
                "it knows nothing of the statement {}",
                hex::encode(id)
            )));
        }
    }
    if let Some(counted) = look.counted {
        if copy.counts()?.number() != counted {
            return Ok(Some(
                "it does not have as much as when it was compared".into(),
            ));
        }
    }
    if !look.all {
        return Ok(None);
    }
    let what = copy.what_does_not_read()?;
    Ok(what.map(|what| format!("{what} does not read")))
}

/// The damaged rows that a copy was made without, as far as it can be read.
pub(crate) fn left_out_of(folder: &Path) -> Vec<LeftAtMove> {
    let left = Copy::open_as_it_is(folder).and_then(|copy| left_at_move(&copy.store));
    left.unwrap_or_default()
}

/// How much there is in a copy.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Counts {
    /// The statements that are not erased.
    pub(crate) statements: u64,
    /// The erased ones. A copy has none.
    pub(crate) erased: u64,
    /// The facts of each space that has some.
    pub(crate) facts: BTreeMap<Space, u64>,
    pub(crate) pieces: u64,
}

impl Counts {
    /// All of them in one number, for the older store to keep beside its mark.
    pub(crate) fn number(&self) -> u64 {
        let mut all = format!("{} {} {}", self.statements, self.erased, self.pieces);
        for (space, n) in &self.facts {
            all += &format!(" {space}:{n}");
        }
        let hash: Id = Sha256::digest(all).into();
        u64::from_be_bytes(std::array::from_fn(|n| hash[n]))
    }
}

/// The fact of a statement whose receipts were merged, as `held.rs` writes it.
fn place(m: &Moved) -> Vec<u8> {
    let receipts = crate::federation::edition2::receipts::receipts_of(&m.bytes);
    held::encode(m.place, &receipts)
}

/// The space of [`Moved::place`], for the count.
pub(crate) const PLACES: Space = spaces::RECEIPTS;

#[cfg(test)]
mod tests {
    use super::*;

    /// A store that was moved here without one row of a table of facts does not believe its own "none", from the first answer on. Without a statement it does.
    #[tokio::test]
    async fn a_left_out_fact_is_told_at_each_open() {
        for (table, is_fact) in [("federation_takedowns", true), (STATEMENTS, false)] {
            let home = tempfile::tempdir().unwrap();
            let left = LeftAtMove {
                table: table.into(),
                key: "ab".repeat(32),
                kind: "unreadable".into(),
                at: DateTime::from_timestamp_millis(7).unwrap(),
            };
            let copy = Copy::open(home.path()).unwrap();
            copy.leave_out(std::slice::from_ref(&left)).unwrap();
            copy.close().unwrap();
            use_it(home.path()).unwrap();
            for _ in 0..2 {
                let news = super::super::CegBackend::open(home.path())
                    .await
                    .unwrap()
                    .news();
                assert_eq!(news.left_at_move, std::slice::from_ref(&left));
                assert_eq!(news.records_lost, is_fact, "{table}");
                assert_eq!(news.records_lost_since, is_fact.then_some(left.at));
            }
        }
    }
}
