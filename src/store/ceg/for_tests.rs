//! **Tests only**: what a test may do to a store below every door. Where a test on SQLite writes a row with SQL,
//! damages one or counts the rows of a table, its twin on this backend uses this.
//!
//! It is behind `ceg-under-test`, the one feature that is never part of a release, and not behind one of its own: a
//! second such feature would be a second thing to keep out of a node's build.
//!
//! Nothing here goes through a function of the backend. What is erased or damaged here moves the generation, as SQL's
//! `DELETE` and `UPDATE` do. What else a part keeps in memory is not told: change a fact before it is first asked for,
//! or open the store again.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ceg_store::log::Change;
use ceg_store::store::Text;
use ceg_store::types::{Put, Space};

use super::watched::{Did, Turn};
use super::{spaces, CegBackend};
use crate::federation::edition2::names::RowId;
use crate::store::Error;

/// What a store holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Statements that are not erased.
    pub statements: usize,
    /// The rows they are voices of.
    pub rows: usize,
    /// Statements that were erased: their numbers stay, their text is gone.
    pub erased: usize,
    /// Pieces of bytes.
    pub pieces: usize,
    /// Facts by the name of their space (`spaces.rs`), spaces with none left out.
    pub facts: BTreeMap<&'static str, usize>,
}

fn space(name: &str) -> Result<Space, Error> {
    spaces::ALL
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, space)| *space)
        .ok_or_else(|| Error::Backend(format!("ceg: no space is called {name}")))
}

/// Below every door, for tests.
pub struct ForTests<'a>(&'a CegBackend);

impl CegBackend {
    /// What a test may do below every door.
    pub fn for_tests(&self) -> ForTests<'_> {
        ForTests(self)
    }
}

impl ForTests<'_> {
    /// The store's folder.
    pub fn folder(&self) -> &Path {
        &self.0.open.path
    }

    /// Put a fact, or replace it. `space` is a name in `spaces.rs`.
    ///
    /// # Errors
    /// No such space; the store's.
    pub async fn put_fact(&self, space_name: &str, key: &[u8], value: &[u8]) -> Result<(), Error> {
        self.change(space_name, key, Some(value)).await
    }

    /// Delete a fact.
    ///
    /// # Errors
    /// No such space; the store's.
    pub async fn delete_fact(&self, space_name: &str, key: &[u8]) -> Result<(), Error> {
        self.change(space_name, key, None).await
    }

    async fn change(&self, name: &str, key: &[u8], value: Option<&[u8]>) -> Result<(), Error> {
        let (space, key, value) = (space(name)?, key.to_vec(), value.map(<[u8]>::to_vec));
        self.0
            .store("for_tests", move |store| {
                let value = value.as_deref();
                let key = &key[..];
                Ok(store.change(&[Change { space, key, value }])?)
            })
            .await
    }

    /// The keys of a space, in order.
    ///
    /// # Errors
    /// No such space; the store's.
    pub async fn fact_keys(&self, space_name: &str) -> Result<Vec<Vec<u8>>, Error> {
        let space = space(space_name)?;
        self.0
            .store("for_tests", move |store| {
                Ok(store.facts(space, &[], usize::MAX)?)
            })
            .await
    }

    /// Read a fact.
    ///
    /// # Errors
    /// No such space; the store's.
    pub async fn fact(&self, space_name: &str, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let (space, key) = (space(space_name)?, key.to_vec());
        self.0
            .store("for_tests", move |store| Ok(store.fact(space, &key)?))
            .await
    }

    /// Erase a row, as SQL's `DELETE` of its statements does in a test on SQLite. How many voices were erased.
    ///
    /// # Errors
    /// The store's.
    pub async fn erase_row(&self, row_id: &[u8; 32]) -> Result<usize, Error> {
        let row = RowId(*row_id);
        self.0
            .statements("for_tests", move |s| Ok(s.erase(&mut s.lock(), &row)?))
            .await
    }

    /// Say that this row was first held so many microseconds later, or earlier with a minus. The log keeps what it was
    /// told once, so the row is erased and put again, and then it is the last in the feed. How many voices it has.
    ///
    /// # Errors
    /// The store's; a voice of it cannot be read.
    pub async fn held_later(&self, row_id: &[u8; 32], by_us: i64) -> Result<usize, Error> {
        let row = RowId(*row_id);
        self.0
            .statements("for_tests", move |s| {
                let mut lock = s.lock();
                let voices: Vec<_> = s.store.voices(&row.0)?;
                let mut again = vec![];
                for v in voices.iter().filter(|v| !v.erased) {
                    let Some(Text::Whole(text)) = s.store.statement(&v.statement)?.map(|v| v.text)
                    else {
                        return Err(Error::Backend("ceg: a voice cannot be read".into()).into());
                    };
                    let time = v.first_held.saturating_add_signed(by_us);
                    again.push((v.statement, time, text));
                }
                s.erase(&mut lock, &row)?;
                let puts: Vec<_> = again
                    .iter()
                    .map(|(statement, first_held, bytes)| Put {
                        statement: *statement,
                        row: row.0,
                        first_held: *first_held,
                        bytes,
                    })
                    .collect();
                s.store.put(&puts)?;
                s.moved([row]);
                Ok(puts.len())
            })
            .await
    }

    /// Say that this blob came so many milliseconds earlier, and under no row that is known: as before the backend
    /// noted that.
    ///
    /// # Errors
    /// It is not held; the store's.
    pub async fn blob_is_older(&self, sha256: &[u8; 32], by_ms: i64) -> Result<(), Error> {
        let sha = *sha256;
        self.0
            .statements("for_tests", move |s| {
                let _lock = s.lock();
                let failed = |what: &str| Error::Backend(format!("ceg: an older blob: {what}"));
                let mut under = s.store.facts(spaces::BLOBS_RECEIVED, &sha, usize::MAX)?;
                under.retain(|key| key.starts_with(&sha));
                let row = s.store.fact(spaces::BLOB, &sha)?;
                let mut row: serde_json::Value = serde_json::from_slice(&row.unwrap_or_default())
                    .map_err(|e| failed(&e.to_string()))?;
                let seen = row["first_seen"].as_str().unwrap_or_default();
                let seen = chrono::DateTime::parse_from_rfc3339(seen)
                    .map_err(|e| failed(&e.to_string()))?;
                let seen = seen.with_timezone(&chrono::Utc) - chrono::Duration::milliseconds(by_ms);
                row["first_seen"] = seen.to_rfc3339().into();
                let row = row.to_string();
                let mut changes = vec![Change {
                    space: spaces::BLOB,
                    key: &sha,
                    value: Some(row.as_bytes()),
                }];
                changes.extend(under.iter().map(|key| Change {
                    space: spaces::BLOBS_RECEIVED,
                    key,
                    value: None,
                }));
                Ok(s.store.change(&changes)?)
            })
            .await
    }

    /// The generation of a copy of this store that went another way since: as long, with another token, and it knows
    /// none of the changes made before.
    pub fn go_another_way(&self) {
        self.0.open.held.go_another_way();
    }

    /// What this device's note says of the look at the index ([`super::look`]), without what waits to be written.
    pub fn index_look(&self) -> String {
        super::look::said(&self.0.open.store)
    }

    /// The next open makes the index again, as where the look at it found an entry missing.
    pub fn next_open_makes_the_index_again(&self) {
        super::look::lacks(&self.0.open.store);
    }

    /// Forget which rows changed, as after more changes than the list holds.
    pub fn forget_changes(&self) {
        self.0.open.held.forget_changes();
    }

    /// Say of every proof kept with a held statement that it was run under these rules. How many there were.
    ///
    /// # Errors
    /// The store's.
    pub async fn proofs_are_of(&self, rules: &str) -> Result<usize, Error> {
        let rules = rules.to_owned();
        self.0
            .store("for_tests", move |store| {
                // those that wait too
                store.flush()?;
                let rules = super::rule::number_of(&[&rules]).to_be_bytes();
                let space = spaces::VOICE_PROOF;
                let old = store.facts(space, &[], usize::MAX)?;
                let new: Vec<Vec<u8>> = old.iter().map(|k| [&rules, &k[8..]].concat()).collect();
                let of = |key, value| Change { space, key, value };
                let mut changes: Vec<Change> = old.iter().map(|k| of(k, None)).collect();
                changes.extend(new.iter().map(|k| of(k, Some(&b""[..]))));
                store.change(&changes)?;
                Ok(old.len())
            })
            .await
    }

    /// Put a piece of bytes that no fact speaks of: what a power cut leaves of a write. Its hash.
    ///
    /// # Errors
    /// The store's.
    pub async fn put_piece(&self, bytes: &[u8]) -> Result<[u8; 32], Error> {
        use sha2::Digest as _;
        let hash: [u8; 32] = sha2::Sha256::digest(bytes).into();
        let bytes = bytes.to_vec();
        self.0
            .store("for_tests", move |store| {
                store.put_piece(&hash, bytes.len() as u64, &mut &bytes[..])?;
                Ok(hash)
            })
            .await
    }

    /// Damage a held statement in the store's file, while the store is open: one byte of its text is changed.
    /// From then on the store calls it damaged, which this makes sure of.
    ///
    /// # Errors
    /// It is not held, or it could not be damaged.
    pub async fn damage_statement(&self, statement_id: &[u8; 32]) -> Result<(), Error> {
        let (id, folder) = (*statement_id, self.folder().to_owned());
        self.0
            .store("for_tests", move |store| {
                let failed = |what: &str| Error::Backend(format!("ceg: damage: {what}"));
                let Some(voice) = store.statement(&id)? else {
                    return Err(failed("the statement is not held").into());
                };
                let Text::Whole(text) = voice.text else {
                    return Err(failed("the statement has no text").into());
                };
                // a segment that was tidied has another name with the same beginning
                let segment = format!("log-{:08}", voice.held.at.segment);
                for file in files_in(&folder).map_err(|e| failed(&e.to_string()))? {
                    let name = file.file_name().unwrap_or_default().to_string_lossy();
                    if name.starts_with(&segment) {
                        damage(&file, voice.held.at.offset, voice.held.at.len, &text)
                            .map_err(|e| failed(&e.to_string()))?;
                    }
                }
                match store.statement(&id)?.map(|v| v.text) {
                    Some(Text::Damaged) => Ok(()),
                    _ => Err(failed("the store still reads it").into()),
                }
            })
            .await
    }

    /// Damage every voice of a held row. How many there were.
    ///
    /// # Errors
    /// As [`ForTests::damage_statement`].
    pub async fn damage_row(&self, row_id: &[u8; 32]) -> Result<usize, Error> {
        let row = *row_id;
        let voices: Result<_, Error> = self
            .0
            .store("for_tests", move |store| Ok(store.voices(&row)?))
            .await;
        let voices = voices?;
        for voice in &voices {
            self.damage_statement(&voice.statement).await?;
        }
        // as SQL's `UPDATE` does. A disk that goes bad by itself moves nothing
        let moved: Result<(), Error> = self
            .0
            .statements("for_tests", move |s| {
                s.moved([RowId(row)]);
                Ok(())
            })
            .await;
        moved?;
        Ok(voices.len())
    }

    /// Note from now on what each function does with the store ([`ForTests::seen`]).
    pub fn watch(&self) {
        self.0.open.store.watch();
    }

    /// What the functions did since [`ForTests::watch`], in the order in which they ended.
    pub fn calls(&self) -> Vec<(&'static str, Did)> {
        self.0.open.store.calls()
    }

    /// The kinds of facts that were read since [`ForTests::watch`], by the function that read them.
    pub fn facts_read(&self) -> BTreeMap<&'static str, BTreeSet<&'static str>> {
        let read = self.0.open.store.facts_read().into_iter();
        let named = |all: BTreeSet<_>| all.into_iter().map(spaces::name_of).collect();
        read.map(|(function, all)| (function, named(all))).collect()
    }

    /// Those of these kinds of which the list of changed facts does not know that a gate reads them ([`super::changed`]).
    pub fn not_told_of<'a>(&self, kinds: impl IntoIterator<Item = &'a str>) -> BTreeSet<&'a str> {
        let mut kinds: BTreeSet<&str> = kinds.into_iter().collect();
        kinds.retain(|kind| {
            let space = spaces::ALL.iter().find(|(name, _)| name == kind);
            space.is_none_or(|(_, s)| super::changed::is_unread(*s))
        });
        kinds
    }

    /// The same by the name of each function: its different ways, with how many calls went so.
    pub fn seen(&self) -> BTreeMap<&'static str, BTreeMap<Did, usize>> {
        let mut seen: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
        for (function, did) in self.calls() {
            *seen.entry(function).or_default().entry(did).or_default() += 1;
        }
        seen
    }

    /// The turns with the lock of the calls that had a number ([`super::watched::number`]).
    pub fn turns(&self) -> Vec<Turn> {
        self.0.open.store.turns()
    }

    /// The next call of this function that makes so many writes panics behind the last of them, with what it holds then.
    pub fn panics_behind(&self, function: &'static str, write: usize) {
        self.0.open.store.panics_behind(function, write);
    }

    /// From now on a read of bytes waits so long before it reads them, after it has looked at their row.
    pub fn pause_before_bytes(&self, micros: u64) {
        self.0.open.store.pause_before_bytes(micros);
    }

    /// The next read of bytes does this first, after it has looked at their row and with no lock. It is on a thread for
    /// blocking work, so it may wait for this backend.
    pub fn before_bytes(&self, todo: impl FnOnce() + Send + 'static) {
        self.0.open.store.before_bytes(Box::new(todo));
    }

    /// From now on each write is refused as by a full disk, and nothing of it is done; or no more. The store itself does not stop for it.
    pub fn disk_is_full(&self, full: bool) {
        self.0.open.store.is_full(full);
    }

    /// From now on the removal of bytes alone is refused, as where room comes just after it; or no more.
    pub fn bytes_stay(&self, stay: bool) {
        self.0.open.store.bytes_stay(stay);
    }

    /// Is a panic still planted, that no call came to?
    pub fn is_to_panic(&self) -> bool {
        self.0.open.store.is_to_panic()
    }

    /// From now on this function of the backend fails before it has done anything, until [`ForTests::works_again`]. It is
    /// the name with which the function asks for the store, which is its own name.
    pub fn fails(&self, function: &str) {
        self.failing().insert(function.to_owned());
    }

    /// Nothing fails any more by [`ForTests::fails`].
    pub fn works_again(&self) {
        self.failing().clear();
    }

    fn failing(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        let failing = &self.0.open.failing;
        failing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn may_run<E: super::BackendError>(&self, function: &str) -> Result<(), E> {
        if self.failing().contains(function) {
            return Err(E::backend(format!("ceg: {function}: a test lets it fail")));
        }
        Ok(())
    }

    /// Where `text` is held: the names of the spaces that have a fact with it in the key or the value, and
    /// `statements` or `pieces`.
    ///
    /// # Errors
    /// The store's; a fact cannot be read.
    pub async fn places_with(&self, text: &str) -> Result<BTreeSet<&'static str>, Error> {
        let text = text.as_bytes().to_vec();
        self.0
            .store("for_tests", move |store| {
                let has = |bytes: &[u8]| bytes.windows(text.len()).any(|w| w == text);
                let mut places = BTreeSet::new();
                for (name, space) in spaces::ALL {
                    for key in store.facts(*space, &[], usize::MAX)? {
                        let value = store.fact(*space, &key)?.unwrap_or_default();
                        if has(&key) || has(&value) {
                            places.insert(*name);
                        }
                    }
                }
                for held in store.feed(0, usize::MAX)? {
                    if let Some(Text::Whole(bytes)) =
                        store.statement(&held.statement)?.map(|v| v.text)
                    {
                        if has(&bytes) {
                            places.insert("statements");
                        }
                    }
                }
                for sha in store.pieces(&[0; 32], usize::MAX)? {
                    let len = store.piece_len(&sha)?.unwrap_or(0);
                    if store
                        .read_piece(&sha, 0, len as usize)?
                        .is_some_and(|b| has(&b))
                    {
                        places.insert("pieces");
                    }
                }
                Ok(places)
            })
            .await
    }

    /// Whether the backend is sure that a fact it does not find is not there (`lost.rs`).
    pub fn absence_is_sure(&self) -> bool {
        self.0.absence().sure()
    }

    /// From now on one more loss of facts is counted, as when the index breaks while the store runs. None is lost by this.
    pub fn count_one_more_loss(&self) {
        self.0.absence().count_one_more_loss();
    }

    /// How many answers of this read may have been wrong since the open.
    pub fn may_have_lacked(&self, read: &str) -> u64 {
        self.0.absence().given(read)
    }

    /// Count what the store holds. It is counted from the index and not from the files.
    ///
    /// # Errors
    /// The store's.
    pub async fn counts(&self) -> Result<Counts, Error> {
        self.0
            .store("for_tests", |store| {
                let mut counts = Counts::default();
                let mut rows = BTreeSet::new();
                for held in store.feed(0, usize::MAX)? {
                    if held.erased {
                        counts.erased += 1;
                    } else {
                        counts.statements += 1;
                        rows.insert(held.row);
                    }
                }
                counts.rows = rows.len();
                counts.pieces = store.pieces(&[0; 32], usize::MAX)?.len();
                for (name, space) in spaces::ALL {
                    let n = store.facts(*space, &[], usize::MAX)?.len();
                    if n > 0 {
                        counts.facts.insert(name, n);
                    }
                }
                Ok(counts)
            })
            .await
    }
}

/// Lose the fact with this key from the store in `folder`, which nobody has open: its record cannot be read any more, not
/// even whose it was, and the index is gone, so that the next open has to read the log. `key` has to be long enough to be
/// found by itself. In how many places it stood.
///
/// # Errors
/// The files'.
pub fn lose_fact(folder: &Path, key: &[u8]) -> std::io::Result<usize> {
    let mut places = 0;
    for file in files_in(folder)? {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        if !name.starts_with("own-") {
            continue;
        }
        let mut bytes = std::fs::read(&file)?;
        let at: Vec<usize> = (0..bytes.len().saturating_sub(key.len()))
            .filter(|at| bytes[*at..].starts_with(key))
            .collect();
        places += at.len();
        at.into_iter().for_each(|at| bytes[at] ^= 1);
        std::fs::write(&file, bytes)?;
    }
    std::fs::remove_file(folder.join("index"))?;
    Ok(places)
}

/// From now on, and also in later opens, the disk gives an error for every fact of this kind in the store in `folder`, until the same is
/// said with `false`. Nothing is damaged by it.
///
/// # Panics
/// No such space.
pub fn disk_gives_an_error(folder: &Path, space_name: &str, now: bool) {
    disk_gives_errors(folder, space_name, if now { usize::MAX } else { 0 });
}

/// The same for so many reads of a fact that is there, and then no more. How many of the errors that were ordered before nobody has met.
///
/// # Panics
/// No such space.
pub fn disk_gives_errors(folder: &Path, space_name: &str, times: usize) -> usize {
    let space = space(space_name).expect("a space");
    super::watched::cannot_read(folder, space, times)
}

/// Say of the store in `folder`, which nobody has open, that it lost facts and nobody knows which. None is lost by this.
///
/// # Errors
/// The file cannot be written.
pub fn say_facts_were_lost(folder: &Path) -> std::io::Result<()> {
    super::lost::say(folder)
}

/// Every file under `folder`.
fn files_in(folder: &Path) -> std::io::Result<Vec<PathBuf>> {
    let (mut files, mut folders) = (vec![], vec![folder.to_owned()]);
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else {
                files.push(path);
            }
        }
    }
    Ok(files)
}

/// Change one byte of `text` where it stands in the record at `offset`, if it is there.
fn damage(file: &Path, offset: u32, len: u32, text: &[u8]) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(file)?;
    let mut record = vec![0; len as usize];
    f.seek(SeekFrom::Start(offset.into()))?;
    if f.read_exact(&mut record).is_err() || text.is_empty() {
        return Ok(());
    }
    if let Some(at) = record.windows(text.len()).position(|w| w == text) {
        let byte = at + text.len() / 2;
        f.seek(SeekFrom::Start(u64::from(offset) + byte as u64))?;
        f.write_all(&[record[byte] ^ 1])?;
    }
    Ok(())
}
