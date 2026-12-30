//! Dropping, tombstones and purge. The map is `design/ceg-store/step2/ERASE.md`.
//!
//! Headers, tombstones and stubs are facts of this device. Each write of them is one [`CegStore::change`], so a power
//! cut leaves all of it or nothing. A key holds hashes and numbers only, since it stays readable after a delete: the name
//! of a record can be text that somebody else chose.
#![allow(unused_variables)] // until the last "not yet" here has gone
use std::collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Mutex, OnceLock, PoisonError};

use ceg_store::log::Change;
use ceg_store::types::{Id, Space};
use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::fold::before;
use super::held::Statements;
use super::rule::Keys;
use super::spaces::{
    ATTESTATIONS, PURGE_NOTICES, PURGE_ORDER, ROWS_DROPPING, ROW_STUBS, TOMBSTONED, TOMBSTONES,
};
use super::{disk_takes_none, not_yet, BackendError, CegBackend, CegStore, Failed};
use crate::ask::rows::decode_statement;
use crate::ask::takedown::TakedownFinalized;
use crate::federation::edition2::emit::family_of_statement;
use crate::federation::edition2::names::RowId;
use crate::federation::steward_purge::{
    PurgeExecution, PurgePlane, PurgePutOutcome, PurgeTombstone,
};
use crate::federation::Error;

type Answer<T> = Result<T, Failed<Error>>;

/// In [`PURGE_NOTICES`], beside the headers: the newest place in their order. No notice has a key of this length.
const LAST: &[u8] = b"last";
/// In [`PURGE_NOTICES`] too: up to where a person's word may be lost ([`LostAfter`]).
const LOST_AFTER: &[u8] = b"lost";
/// In [`PURGE_NOTICES`] too, with a notice's id behind it: its header was damaged and is made again as "not finished", so the
/// purge is carried out once more. The value: the rows that went then ([`Again`]).
const AGAIN: &[u8] = b"again";
/// In [`PURGE_NOTICES`] too, with a notice's id behind it: **the host asked for the end of this purge and was let** ([`ENDING`]). It is written
/// before the first delete and stays as long as the header. A sweep ends only a purge that has it, whether it stayed open or its header was
/// damaged: to wait is not for ever, and to delete is. It goes when the host asks again and is refused ([`note_refused`]). Without a value; it says all by being there, also where it is damaged.
const ASKED: &[u8] = b"asked";

tokio::task_local! {
    /// The purge whose end the host asks for in this task. `src/ask` judges it first and then reads its tombstones to carry it out, so **the first
    /// read of the tombstones of this notice is the word that it was let** ([`CegBackend::purge_tombstones_of`]).
    static ENDING: Id;
}

/// Does the host ask for the end of this one here?
fn is_asked_for(id: &Id) -> bool {
    ENDING.try_with(|of| of == id).unwrap_or(false)
}
/// In [`PURGE_NOTICES`] too, with a notice's id behind it: **its header said "final" when it was written, and its bytes were deleted only after
/// that**, as `execute_cut` in `src/ask/disclosures.rs` does for a withdrawal. Written with the header, in the same change, so a node that
/// ended between the two knows it. Which of the bytes go is decided there, for another row can have the same; so the store takes none by
/// itself, and the next sweep of withdrawals does it. Without a value.
const CUT: &[u8] = b"cut";
/// The names in `News::unfinished`.
const NOT_NOTED: &str =
    "noting that withdrawals are carried out: the next withdrawal sweep does it";
const CUTS: &str = "withdrawals whose bytes were not deleted yet: the withdrawal sweep does it";
/// So many keys are read at once.
const PAGE: usize = 256;

/// A tombstone as it is kept.
#[derive(Serialize, Deserialize)]
struct Kept {
    /// As which one of its notice it was kept: SQLite gives two with one ordinal in that order.
    nth: u64,
    tombstone: PurgeTombstone,
}

/// The stub of a row as it is kept.
#[derive(Serialize, Deserialize)]
struct Stub {
    notice_id: String,
    stub: String,
}

/// What is noted under [`AGAIN`]. Ids, never text.
#[derive(Default, Serialize, Deserialize)]
struct Again {
    /// Since when. `None`: the note could not be read.
    since: Option<DateTime<Utc>>,
    rows: BTreeSet<String>,
}

/// What SQLite's columns refuse, and what cannot be read.
fn refused<T>(said: impl std::fmt::Display) -> Answer<T> {
    Err(Error::backend(format!("ceg: {said}")).into())
}

/// An id as SQLite's columns take one: 64 hex digits, no capitals.
fn id_of(hexed: &str) -> Option<Id> {
    let mut id = [0; 32];
    let small = !hexed.bytes().any(|b| b.is_ascii_uppercase());
    (small && hex::decode_to_slice(hexed, &mut id).is_ok()).then_some(id)
}

/// A record in a key: a hash of its plane and its name.
fn record_of(plane: &str, name: &str) -> Id {
    let mut h = Sha256::new();
    for part in [plane, name] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// SQLite keeps instants of this plane in microseconds.
fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap_or(t)
}

/// The largest number an SQL integer has.
fn sql_number(n: u64) -> u64 {
    n.min(i64::MAX as u64)
}

fn written<T: Serialize>(value: &T) -> Answer<Vec<u8>> {
    serde_json::to_vec(value).or_else(|e| refused(format!("a fact cannot be written: {e}")))
}

fn read<T: for<'a> Deserialize<'a>>(
    store: &CegStore,
    space: Space,
    key: &[u8],
) -> Answer<Option<T>> {
    let Some(bytes) = store.fact(space, key)? else {
        return Ok(None);
    };
    match serde_json::from_slice(&bytes) {
        Ok(value) => Ok(Some(value)),
        Err(e) => refused(format!("a fact of the space {space} cannot be read: {e}")),
    }
}

/// Is there a fact under this key? Its value is not looked at, so one that is damaged is there too.
fn has(store: &CegStore, space: Space, key: &[u8]) -> Answer<bool> {
    let first = store.facts(space, key, 1)?;
    Ok(first.first().is_some_and(|k| k == key))
}

/// What the keys that begin with this id have after it, in order.
fn after_id(store: &CegStore, space: Space, id: &Id, limit: usize) -> Answer<Vec<Id>> {
    let (mut found, mut from) = (Vec::new(), id.to_vec());
    loop {
        let page = store.facts(space, &from, PAGE.min(limit - found.len()))?;
        let full = page.len();
        for key in &page {
            let Some(rest) = key.strip_prefix(&id[..]) else {
                return Ok(found);
            };
            match rest.try_into() {
                Ok(rest) => found.push(rest),
                Err(_) => return refused(format!("a key of the space {space} has another length")),
            }
        }
        match page.last() {
            Some(last) if found.len() < limit && full == PAGE => {
                from.clone_from(last);
                from.push(0);
            }
            _ => return Ok(found),
        }
    }
}

/// The notices whose tombstone names this record, sorted, at most `limit`. Whoever takes an empty answer for "not taken
/// down" says so to [`super::lost::Absence::may_lack`] first: that is not done here.
pub(super) fn notices_of(
    store: &CegStore,
    plane: &str,
    record: &str,
    limit: usize,
) -> Answer<Vec<String>> {
    let notices = after_id(store, TOMBSTONED, &record_of(plane, record), limit)?;
    Ok(notices.into_iter().map(hex::encode).collect())
}

/// The tombstones of this notice that can be read, in their order.
fn tombstones_of(store: &CegStore, notice: &Id) -> Answer<Vec<PurgeTombstone>> {
    let mut all = Vec::new();
    for record in after_id(store, TOMBSTONES, notice, usize::MAX)? {
        all.extend(read::<Kept>(
            store,
            TOMBSTONES,
            &[*notice, record].concat(),
        )?);
    }
    all.sort_by_key(|kept| (kept.tombstone.ordinal, kept.nth));
    Ok(all.into_iter().map(|kept| kept.tombstone).collect())
}

/// This notice's header. `None`: there is none, or it cannot be read.
pub(super) fn header_of(store: &CegStore, notice: &str) -> Answer<Option<PurgeExecution>> {
    let Some(id) = id_of(notice) else {
        return Ok(None);
    };
    match read(store, PURGE_NOTICES, &id) {
        Err(super::Failed::Store(StoreError::Damaged { .. })) => Ok(None),
        header => header,
    }
}

/// The newest place in the order of the headers. If the fact that says it is damaged, the order itself says it: without
/// this no header could be written any more.
fn newest_place(store: &CegStore) -> Answer<Option<DateTime<Utc>>> {
    match store.fact(PURGE_NOTICES, LAST) {
        Err(StoreError::Damaged { .. }) => {
            let order = store.facts(PURGE_ORDER, &[], usize::MAX)?;
            let newest = order.last().and_then(|key| key.first_chunk::<8>());
            let micros = newest.and_then(|n| i64::try_from(u64::from_be_bytes(*n)).ok());
            Ok(micros.and_then(DateTime::from_timestamp_micros))
        }
        Err(e) => Err(e.into()),
        Ok(_) => read(store, PURGE_NOTICES, LAST),
    }
}

/// The place that a header has in the order, if it has one.
fn place_of(store: &CegStore, notice: &Id) -> Answer<Option<DateTime<Utc>>> {
    let order = store.facts(PURGE_ORDER, &[], usize::MAX)?;
    let place = order.iter().find_map(|key| {
        let (at, of) = key.split_first_chunk::<8>()?;
        (of == notice).then(|| u64::from_be_bytes(*at))
    });
    let place = place.and_then(|at| i64::try_from(at).ok());
    Ok(place.and_then(DateTime::from_timestamp_micros))
}

/// The headers behind this place, in order of the place and then of the notice's id, at most `limit`. The place is cut
/// to microseconds as SQLite cuts it, and the id is any text, compared with the ids as hex.
fn headers_since(
    s: &Statements,
    node: Option<&str>,
    since: Option<&(DateTime<Utc>, String)>,
    limit: usize,
) -> Answer<Vec<PurgeExecution>> {
    let store = s.store;
    let since = since.map(|(at, id)| {
        let at = u64::try_from(at.timestamp_micros()).unwrap_or_default();
        (at.to_be_bytes(), id.as_str())
    });
    let mut from = since.map_or(Vec::new(), |(at, _)| at.to_vec());
    let mut found = Vec::new();
    while found.len() < limit {
        let page = store.facts(PURGE_ORDER, &from, PAGE)?;
        for key in &page {
            let Some((at, notice)) = key.split_first_chunk::<8>() else {
                return refused("a key of the order of purge headers has another length");
            };
            if since.is_some_and(|(s, id)| *at == s && hex::encode(notice).as_str() <= id) {
                continue;
            }
            if found.len() == limit {
                break;
            }
            let Ok(notice) = Id::try_from(notice) else {
                return refused("a key of the order of purge headers has another length");
            };
            match header(s, node, &notice)? {
                Some(header) => found.push(header),
                None => return refused("a purge header that its order names is not there"),
            }
        }
        match page.last() {
            Some(last) if page.len() == PAGE => {
                from.clone_from(last);
                from.push(0);
            }
            _ => break,
        }
    }
    Ok(found)
}

/// What one [`CegStore::change`] is to do. It owns its keys and values.
#[derive(Default)]
struct Changes(Vec<(Space, Vec<u8>, Option<Vec<u8>>)>);

impl Changes {
    fn put(&mut self, space: Space, key: &[&[u8]], value: Vec<u8>) {
        self.0.push((space, key.concat(), Some(value)));
    }

    fn delete(&mut self, space: Space, key: &[u8]) {
        self.0.push((space, key.to_vec(), None));
    }

    fn done(self, store: &CegStore) -> Answer<()> {
        let changes = self.0.iter().map(|(space, key, value)| Change {
            space: *space,
            key,
            value: value.as_deref(),
        });
        Ok(store.change(&changes.collect::<Vec<_>>())?)
    }
}

/// A stub for a row that has none yet goes into `changes`. A row that has one keeps it, and no stub is ever deleted. Whoever calls this
/// drops the row next: a row that is not held gets none.
fn stub_for(
    store: &CegStore,
    changes: &mut Changes,
    row: &RowId,
    notice_id: String,
    stub: String,
) -> Answer<()> {
    if id_of(&notice_id).is_none() || stub.is_empty() {
        return refused("a stub that is empty, or whose notice id is not 64 lowercase hex");
    }
    // one that is damaged is written anew: the row is still here to make it from, and it must not keep the row alive
    if before(store.fact(ROW_STUBS, &row.0))?.is_none() {
        changes.put(ROW_STUBS, &[&row.0], written(&Stub { notice_id, stub })?);
    }
    Ok(())
}

/// The numbers of the voices of a row that are not erased.
fn numbers_left(store: &CegStore, row: &RowId) -> Answer<Vec<u64>> {
    let voices = store.voices(&row.0)?;
    Ok(voices
        .iter()
        .filter(|v| !v.erased)
        .map(|v| v.number)
        .collect())
}

/// The last step of `drop_held_row`, once the row has no text any more: its fold record goes, and the note with it.
fn dropped(store: &CegStore, row: &RowId) -> Answer<()> {
    let mut changes = Changes::default();
    let record = super::fold::forget(row);
    for (space, key) in [(record.space, record.key), (ROWS_DROPPING, &row.0[..])] {
        if has(store, space, key)? {
            changes.delete(space, key);
        }
    }
    changes.done(store)
}

/// Finish what a cut left of `drop_held_row`, before anybody has the store and before the merged receipts are looked at.
///
/// No order of its two calls is mended by calling it again: without its fold record a held row reads as concluded, and
/// a fold record without its row stays for ever. So the row is noted first, with the numbers of the voices that are to
/// go. The note is no order that lasts: if the row has other voices now, or waits no more, it is an old one, left by a
/// read that failed and did not stop the store, and only the note goes.
pub(super) fn at_open(store: &CegStore) -> Result<Words, StoreError> {
    let words = Words {
        noted: note_of_the_loss(store)?,
        ..Words::default()
    };
    for (notice, note, finished) in made_again_before(store)? {
        let since = note.since.unwrap_or(DateTime::UNIX_EPOCH);
        let by_a_sweep = finished || is_ended_by_a_sweep(store, &notice, None).unwrap_or(false);
        let absence = store.absence();
        absence.purge_made_again(notice, since, finished, by_a_sweep);
    }
    match tell_of_cuts(store) {
        // a fact that cannot be read stops no open
        Err(Failed::Store(e)) if !matches!(e, StoreError::Damaged { .. }) => return Err(e),
        told => told.unwrap_or_else(|_| {
            tracing::warn!("ceg: the withdrawals whose bytes are to go could not be counted");
        }),
    }
    let finish = |key: &[u8]| -> Answer<()> {
        let mut note = Changes::default();
        note.delete(ROWS_DROPPING, key);
        let Ok(row) = Id::try_from(key).map(RowId) else {
            return note.done(store);
        };
        let left = numbers_left(store, &row)?;
        if left.is_empty() {
            return dropped(store, &row);
        }
        let noted: Option<Vec<u64>> = before(store.fact(ROWS_DROPPING, key))?
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let still = noted == Some(left)
            && super::fold::waits(store, &row)?
            && !has(store, ATTESTATIONS, row.hex().as_bytes())?;
        if !still {
            return note.done(store);
        }
        store.erase(&row.0)?;
        dropped(store, &row)
    };
    let (mut left, mut first) = (0, None);
    for key in store.facts(ROWS_DROPPING, &[], usize::MAX)? {
        match finish(&key) {
            Ok(()) => {}
            Err(Failed::Store(e)) if store.is_stopped() => return Err(e),
            // a damaged fold record, say: the row stays as it is, and the note for the next open
            Err(Failed::Store(e)) => {
                left += 1;
                first.get_or_insert(e.to_string());
                tracing::warn!(error = %e, "ceg: a held row was not dropped to the end")
            }
            Err(Failed::Own(e)) => {
                left += 1;
                first.get_or_insert(e.to_string());
                tracing::warn!(error = %e, "ceg: a held row was not dropped to the end")
            }
        }
    }
    store
        .absence()
        .unfinished("drop_held_row, at the open", left, first);
    Ok(words)
}

/// What is noted under [`LOST_AFTER`]: up to which statement a word about a withdrawal may be lost.
#[derive(Clone, Copy)]
struct LostAfter {
    /// The number of the newest statement when the loss was found. A word about a later one is not among the lost.
    newest: u64,
    /// How many losses were counted by then. More than that: something was lost since, and it may be a word that was said since.
    counted: u64,
}

/// What the fact under [`LOST_AFTER`] says, if it can be read.
fn lost_after(store: &CegStore) -> Result<Option<LostAfter>, StoreError> {
    let said = match store.fact(PURGE_NOTICES, LOST_AFTER) {
        Err(StoreError::Damaged { .. }) => None,
        other => other?,
    };
    let said: Option<[[u8; 8]; 2]> = said.and_then(|b| {
        let (newest, counted) = b.split_first_chunk()?;
        Some([*newest, counted.try_into().ok()?])
    });
    Ok(said
        .map(|two| two.map(u64::from_be_bytes))
        .map(|[newest, counted]| LostAfter { newest, counted }))
}

/// How many losses of facts there are now.
fn counted(store: &CegStore) -> u64 {
    store.absence().facts_counted() as u64
}

/// Up to where a word may be lost, as this open finds it. `None`: nothing is lost that has no name.
///
/// An open that finds nothing more keeps the note of the one before: the words that a withdrawal got since are not among the lost
/// ones. A new one goes to the disk with the next change ([`super::noted::Noted::later`]), so that a node with a full disk starts
/// all the same. If a crash takes it, the next open notes the loss again and has more withdrawals in it, which is the safe side.
fn note_of_the_loss(store: &CegStore) -> Result<Option<LostAfter>, StoreError> {
    let (absence, counted) = (store.absence(), counted(store));
    if absence.sure() {
        return Ok(None);
    }
    let noted = lost_after(store)?.filter(|n| n.counted >= counted);
    // the number has an end (131,069 losses), and the open tells of a new one all the same
    if noted.is_some() && !absence.may_have_lost_more() {
        return Ok(noted);
    }
    let newest = store.newest()?.map_or(0, |held| held.number);
    store.later(&[Change {
        space: PURGE_NOTICES,
        key: LOST_AFTER,
        value: Some(&[newest.to_be_bytes(), counted.to_be_bytes()].concat()),
    }])?;
    Ok(Some(LostAfter { newest, counted }))
}

/// How the error begins with which `purge_execution` answers instead of a "none" that would cut a person's own copy for good.
pub const WORD_MAY_BE_LOST: &str =
    "a person's own copy is not cut: their word to keep it may be lost";

/// **A deletion for good that rests on an answer which may be wrong waits.** There is one here. A withdrawal by the author
/// spares the copy on a device of theirs, and once that is decided the word "keep" is noted as a header. It is in no
/// statement. If it is lost and the device has left the person's list since, a "none" cuts the person's own words.
///
/// **Only the deletion waits.** To give the row to nobody deletes nothing, so that is done at once ([`Words::waits`]).
#[derive(Default)]
pub(super) struct Words {
    /// The loss that the open found.
    noted: Option<LostAfter>,
    /// What a lost word can have been about by that: the withdrawals that were held then. Made at the first question.
    before_the_loss: OnceLock<Withdrawn>,
    /// The damaged headers of members' removals were looked for since the open ([`CegBackend::purges_to_carry_out_again`]).
    looked: std::sync::atomic::AtomicBool,
    /// The rows for which the rule asked since the open and heard that the word may be lost.
    asked: Mutex<BTreeSet<Id>>,
}

/// Rows that a held withdrawal names.
#[derive(Default)]
struct Withdrawn {
    /// Each with its withdrawals.
    rows: BTreeMap<Id, Vec<RowId>>,
    /// The ids of the headers that a word about them would have.
    words: HashMap<Id, RowId>,
}

/// The two words there are, as `kind_of` in `src/ask/own_copy.rs` says them.
const KEPT: &str = "kept";
const DELETED: &str = "deleted";

/// The header that notes this word for this row. The form of the text is `header` in `src/ask/own_copy.rs`, which is private
/// there; the tests hold the two together.
fn word_text(word: &str, row: &RowId) -> String {
    serde_json::json!({ "own_copy": word, "target": row.hex() }).to_string()
}

fn word_id(word: &str, row: &RowId) -> Id {
    Sha256::digest(word_text(word, row).as_bytes()).into()
}

/// A word is there. All that it says is in its key, so one that cannot be read is there too.
fn has_a_word(store: &CegStore, row: &RowId) -> Answer<bool> {
    Ok(has(store, PURGE_NOTICES, &word_id(KEPT, row))?
        || has(store, PURGE_NOTICES, &word_id(DELETED, row))?)
}

/// The targets of the withdrawals that were held up to this statement.
fn withdrawn_up_to(s: &Statements, newest: u64) -> Answer<Withdrawn> {
    let mut found = Withdrawn::default();
    for held in s.store.under(&Keys::targets(), usize::MAX)? {
        if held.erased || held.number > newest {
            continue;
        }
        let Some(bytes) = s.statement(&held.statement)? else {
            continue;
        };
        if !family_of_statement(&bytes).is_some_and(|(_, typ)| typ == "withdraws") {
            continue;
        }
        let Ok(statement) = decode_statement(&bytes) else {
            continue;
        };
        for target in statement.names.iter().filter(|n| n.role == "target") {
            let by = found.rows.entry(target.row.0).or_default();
            by.push(RowId(held.row));
            for word in [KEPT, DELETED] {
                found.words.insert(word_id(word, &target.row), target.row);
            }
        }
    }
    Ok(found)
}

/// This key, and each person a held row says it is or was a device of. A device that has left the list is still in it: the row
/// that added it is a statement, and so is the one that took it away.
fn persons_of(s: &Statements, key: &str, into: &mut BTreeSet<String>) -> Answer<()> {
    into.insert(key.to_owned());
    for held in s.store.under(&Keys::occurrence(key), usize::MAX)? {
        let Some(bytes) = s.statement(&held.statement)? else {
            continue;
        };
        let Ok(row) = decode_statement(&bytes) else {
            continue;
        };
        let said = |member| row.payload.get_text(member).and_then(|v| v.as_text());
        if said("occurrence_key_id") == Some(key) {
            into.extend(said("identity_key_id").map(str::to_owned));
        }
    }
    Ok(())
}

/// Whom a held row is of: its author, who signed it, whom it is about, and the persons of each. `None`: it has no text here.
fn persons_of_row(s: &Statements, row: &RowId) -> Answer<Option<BTreeSet<String>>> {
    let mut persons = BTreeSet::new();
    for voice in s.store.voices(&row.0)? {
        if voice.erased {
            continue;
        }
        let Some(bytes) = s.statement(&voice.statement)? else {
            continue;
        };
        let Ok(voice) = decode_statement(&bytes) else {
            continue;
        };
        for key in voice.author.iter().chain([&voice.iss, &voice.sub]) {
            if !persons.contains(key) {
                persons_of(s, key, &mut persons)?;
            }
        }
    }
    Ok((!persons.is_empty()).then_some(persons))
}

type DeviceKeys = Option<std::sync::Arc<BTreeSet<String>>>;

impl Words {
    /// Do this with what was withdrawn before the loss. `None` where nothing is lost that has no name.
    fn before_the_loss<T>(
        &self,
        s: &Statements,
        look: impl FnOnce(&Withdrawn) -> Answer<Option<T>>,
    ) -> Answer<Option<T>> {
        if s.store.absence().sure() {
            return Ok(None);
        }
        match self.noted.filter(|n| n.counted >= counted(s.store)) {
            Some(n) => match self.before_the_loss.get() {
                Some(made) => look(made),
                None => {
                    let made = withdrawn_up_to(s, n.newest)?;
                    look(self.before_the_loss.get_or_init(|| made))
                }
            },
            // something was lost since the open, and it may be any word up to now. The next open notes it
            None => look(&withdrawn_up_to(s, u64::MAX)?),
        }
    }

    /// The word about this row may be lost, and it is one that this device can have had: the row is, or was, its own person's.
    /// On any other node there is no such word, and "none" is true. A device that was not told its keys yet takes the row for
    /// its own.
    fn may_be_lost(&self, s: &Statements, keys: &DeviceKeys, row: &RowId) -> Answer<bool> {
        if has_a_word(s.store, row)? {
            return Ok(false);
        }
        let Some(of) = persons_of_row(s, row)? else {
            return Ok(false);
        };
        let Some(keys) = keys else {
            return Ok(true);
        };
        let mut mine = BTreeSet::new();
        for key in keys.iter() {
            persons_of(s, key, &mut mine)?;
        }
        Ok(!mine.is_disjoint(&of))
    }

    /// The rule asked for a word with this id, and there is none.
    fn asked_for(&self, s: &Statements, keys: &DeviceKeys, id: &Id) -> Answer<bool> {
        let row = self.before_the_loss(s, |w| Ok(w.words.get(id).copied()))?;
        let Some(row) = row else {
            return Ok(false);
        };
        let lost = self.may_be_lost(s, keys, &row)?;
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        if lost {
            asked.insert(row.0);
        } else {
            asked.remove(&row.0);
        }
        Ok(lost)
    }

    /// The withdrawal for which this row waits for a word, if it does. The rule says whose withdrawal counts, and it is not
    /// asked here; so before it has asked for the word itself, a withdrawal counts that is by a person the row is of. A
    /// stranger's takes no row away from anybody.
    fn waits(&self, s: &Statements, keys: &DeviceKeys, row: &RowId) -> Answer<Option<RowId>> {
        let by = self.before_the_loss(s, |w| Ok(w.rows.get(&row.0).cloned()))?;
        let Some(by) = by else {
            return Ok(None);
        };
        if !self.may_be_lost(s, keys, row)? {
            return Ok(None);
        }
        let asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        if asked.contains(&row.0) {
            return Ok(by.first().copied());
        }
        drop(asked);
        let of = persons_of_row(s, row)?.unwrap_or_default();
        for withdrawal in by {
            let persons = persons_of_row(s, &withdrawal)?;
            if persons.is_some_and(|p| !p.is_disjoint(&of)) {
                return Ok(Some(withdrawal));
            }
        }
        Ok(None)
    }

    /// The mark by which the reads of others hear that a waiting row is withheld. It is no notice's id, so it reads as one that
    /// stands.
    fn mark(row: &RowId) -> String {
        hex::encode(word_id("waits for a word", row))
    }
}

tokio::task_local! {
    static OWN_READING: ();
}

/// What is read in `f` is for the person at this device: a row that waits for their word is not withheld from them
/// ([`CegBackend::words_to_ask`]). **Never put a door in it that gives something to anybody else.** Whatever is not in it is
/// withheld.
pub(crate) async fn for_the_devices_own_reading<F: std::future::Future>(f: F) -> F::Output {
    OWN_READING.scope((), f).await
}

/// The text of the header that notes the cut of `row` for this withdrawal, as `execute_cut` in `src/ask/disclosures.rs` writes
/// it.
fn cut_text(row: &RowId, withdrawal: &RowId) -> String {
    serde_json::json!({ "target": row.hex(), "withdraws": withdrawal.hex() }).to_string()
}

/// The header under this id cannot be read. A person's word and the cut of a withdrawal are made again: their id is the hash of
/// a text that says all, and the withdrawal it names is held. Only when it was written is not known any more, and by which key.
/// `None`: the withdrawal or the notice is not held, or this node's own key is not known here.
fn made_again(s: &Statements, node: Option<&str>, id: &Id) -> Answer<Option<PurgeExecution>> {
    if let Some(header) = of_a_notice(s, node, id)? {
        return Ok(Some(header));
    }
    let mut withdrawn = withdrawn_up_to(s, u64::MAX)?;
    let (text, basis, count) = if let Some(row) = withdrawn.words.remove(id) {
        let word = match *id == word_id(KEPT, &row) {
            true => KEPT,
            false => DELETED,
        };
        let basis = crate::ask::own_copy::OWN_COPY_BASIS;
        (word_text(word, &row), basis, 0)
    } else {
        let mut texts = withdrawn
            .rows
            .iter()
            .flat_map(|(row, by)| by.iter().map(|w| cut_text(&RowId(*row), w)));
        let Some(text) = texts.find(|t| Id::from(Sha256::digest(t.as_bytes())) == *id) else {
            return Ok(None);
        };
        let count = after_id(s.store, TOMBSTONES, id, usize::MAX)?.len() as u64;
        let basis = crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS;
        (text, basis, count)
    };
    let at = place_of(s.store, id)?.unwrap_or(DateTime::UNIX_EPOCH);
    Ok(Some(PurgeExecution {
        notice_id: hex::encode(id),
        selection_digest: crate::federation::steward_purge::selection_digest(&[] as &[&str]),
        claimant_key_id: String::new(),
        legal_basis: basis.to_owned(),
        record_count: count,
        notice_jcs: text,
        cosignatures_json: "[]".to_owned(),
        executed_by: String::new(),
        origin: crate::federation::steward_purge::origin::LOCAL.to_owned(),
        executed_at: at,
        admitted_at: at,
        finalized_at: Some(at),
    }))
}

/// The family of a report, as `src/ask/moderation.rs` has it.
const REPORT_PREFIX: &str = "content_class:{class}";

/// The header of a takedown, a steward's purge or a members' removal that cannot be read, made again from its notice, which is a
/// held row (of a removal the report), as `execute` in `src/ask/takedown.rs` and `src/ask/steward.rs` and
/// `members_action_tombstone` in `src/ask/moderation.rs` write it. **It says "not finished"**: whether the purge was carried
/// out to its end is not known, and that it is owed is asked again by who carries it out.
///
/// `None`: no such notice is held here, or this node was not told its own key: whose copy may stay is asked with it.
fn of_a_notice(s: &Statements, node: Option<&str>, id: &Id) -> Answer<Option<PurgeExecution>> {
    use crate::federation::edition2::typed::TAKEDOWN_PREFIX;
    use crate::federation::steward_purge as sp;
    use ciris_verify_core::namespace_match::family_id;
    let mut voices = Vec::new();
    for voice in s.store.voices(id)? {
        if voice.erased {
            continue;
        }
        let bytes = s.statement(&voice.statement)?;
        voices.extend(bytes.and_then(|b| decode_statement(&b).ok()));
    }
    let Ok(row) = crate::present::PRow::from_voices(&voices, &vec![None; voices.len()]) else {
        return Ok(None);
    };
    // a removal says nothing of a basis, and there is one: no other header has a report's id
    let removal = row.family == family_id(REPORT_PREFIX);
    let of_the_notice = |member| {
        let is_one = row.family == family_id(TAKEDOWN_PREFIX);
        row.payload.as_ref()?.get_text(member).filter(|_| is_one)
    };
    let basis = match removal {
        true => Some(crate::ask::moderation::MEMBERS_ACTION_BASIS),
        false => of_the_notice("legal_basis").and_then(|b| b.as_text()),
    };
    let (Some(basis), Some(node), Some(at)) = (basis, node, place_of(s.store, id)?) else {
        return Ok(None);
    };
    let (mut count, mut marks) = (0, Vec::new());
    for record in after_id(s.store, TOMBSTONES, id, usize::MAX)? {
        // one that cannot be read counts, and its record is named nowhere else
        let mark = match read::<Kept>(s.store, TOMBSTONES, &[*id, record].concat()) {
            Err(Failed::Store(StoreError::Damaged { .. })) => None,
            mark => mark?,
        };
        (count, marks) = (count + 1, marks.into_iter().chain(mark).collect());
    }
    marks.sort_by_key(|kept| (kept.tombstone.ordinal, kept.nth));
    let steward = basis == sp::STEWARD_PURGE_BASIS;
    // a steward's names its list itself, so a mark that cannot be read takes nothing from it
    let digest = of_the_notice("content_sha256").and_then(|d| d.as_array()?.get(1)?.as_bytes());
    let selection = match digest.filter(|_| steward) {
        Some(digest) => hex::encode(digest),
        None => {
            let records: Vec<String> = marks.iter().map(|m| m.tombstone.record_id()).collect();
            sp::selection_digest(&records)
        }
    };
    let signers: Vec<&String> = row
        .voices
        .iter()
        .map(|v| &v.key)
        .filter(|_| steward)
        .collect();
    let mut statements = Vec::new();
    for voice in &row.voices {
        statements.extend(s.statement(&voice.statement_id)?);
    }
    Ok(Some(PurgeExecution {
        notice_id: hex::encode(id),
        selection_digest: selection,
        claimant_key_id: if steward {
            row.sub.clone()
        } else {
            row.signer.clone()
        },
        legal_basis: basis.to_owned(),
        record_count: count,
        notice_jcs: match removal {
            true => String::new(),
            false => sp::edition2_notice_envelope(&statements).to_string(),
        },
        cosignatures_json: String::from_utf8(written(&signers)?).unwrap_or_default(),
        executed_by: node.to_owned(),
        // which of the two is not known; a peer's notice is the common one. A removal is each node's own
        origin: match removal {
            true => sp::origin::LOCAL.to_owned(),
            false => sp::origin::REPLICATED.to_owned(),
        },
        executed_at: at,
        admitted_at: at,
        finalized_at: None,
    }))
}

/// This notice's header, made again if it cannot be read and can be ([`made_again`]).
fn header(s: &Statements, node: Option<&str>, id: &Id) -> Answer<Option<PurgeExecution>> {
    match read(s.store, PURGE_NOTICES, id) {
        Err(Failed::Store(e @ StoreError::Damaged { .. })) => match made_again(s, node, id)? {
            Some(header) => Ok(Some(header)),
            None => Err(Failed::Store(e)),
        },
        header => header,
    }
}

/// [`header`], and one of a notice that was made again is written, with the note that it was: else a finalize could not close it.
///
/// **Call it with the backend's lock held.**
fn header_to_stay(s: &Statements, node: Option<&str>, id: &Id) -> Answer<Option<PurgeExecution>> {
    let there = header(s, node, id)?;
    let (Some(header), true) = (&there, is_damaged(s.store, id)?) else {
        return Ok(there);
    };
    if header.finalized_at.is_none() {
        let mut changes = Changes::default();
        changes.put(PURGE_NOTICES, &[id], written(header)?);
        let note = [AGAIN, id].concat();
        // one that is there has the rows of the time before
        let since = match again(s.store, id)?.and_then(|note| note.since) {
            Some(since) => since,
            None => {
                let (since, rows) = (crate::host::clock::now(), BTreeSet::new());
                let new = Again {
                    since: Some(since),
                    rows,
                };
                changes.put(PURGE_NOTICES, &[&note], written(&new)?);
                since
            }
        };
        changes.done(s.store)?;
        let by_a_sweep = is_ended_by_a_sweep(s.store, id, Some(header))?;
        let absence = s.store.absence();
        absence.purge_made_again(*id, since, false, by_a_sweep);
    }
    Ok(there)
}

/// Whether a sweep ends this open purge: somebody asked for that, or it is of a kind that `src/ask` ends by itself. Else the host has to ask.
fn is_ended_by_a_sweep(store: &CegStore, id: &Id, header: Option<&PurgeExecution>) -> Answer<bool> {
    let basis = match header {
        Some(header) => Some(header.legal_basis.clone()),
        None => header_of(store, &hex::encode(id))?.map(|h| h.legal_basis),
    };
    Ok(basis.is_some_and(|b| ends_at_once(&b)) || was_asked(store, id)?)
}

fn is_damaged(store: &CegStore, id: &Id) -> Answer<bool> {
    match store.fact(PURGE_NOTICES, id) {
        Err(StoreError::Damaged { .. }) => Ok(true),
        there => Ok(there.map(|_| false)?),
    }
}

/// The purges that are noted as made again: what is noted, and whether each is carried out to its end since. One whose header is damaged
/// once more is not: asking for it makes it again.
fn made_again_before(store: &CegStore) -> Result<Vec<(Id, Again, bool)>, StoreError> {
    let read = |key: &[u8]| match store.fact(PURGE_NOTICES, key) {
        Err(StoreError::Damaged { .. }) => Ok(None),
        there => there,
    };
    let mut all = Vec::new();
    for key in store.facts(PURGE_NOTICES, AGAIN, usize::MAX)? {
        let Some(notice) = key.strip_prefix(AGAIN) else {
            break;
        };
        let Ok(notice) = Id::try_from(notice) else {
            continue;
        };
        let note = read(&key)?.and_then(|b| serde_json::from_slice(&b).ok());
        let header = read(&notice)?.and_then(|b| serde_json::from_slice::<PurgeExecution>(&b).ok());
        let finished = header.is_some_and(|h| h.finalized_at.is_some());
        all.push((notice, note.unwrap_or_default(), finished));
    }
    Ok(all)
}

/// What is noted of a purge that is carried out once more. A note that cannot be read is there, and its rows are not known.
fn again(store: &CegStore, id: &Id) -> Answer<Option<Again>> {
    let key = [AGAIN, id].concat();
    match read(store, PURGE_NOTICES, &key) {
        Err(Failed::Store(StoreError::Damaged { .. })) => Ok(Some(Again::default())),
        note => note,
    }
}

/// The headers with a [`CUT`] behind them.
fn cuts(store: &CegStore) -> Result<Vec<Id>, StoreError> {
    let mut all = Vec::new();
    for key in store.facts(PURGE_NOTICES, CUT, usize::MAX)? {
        let Some(id) = key.strip_prefix(CUT) else {
            break;
        };
        all.extend(Id::try_from(id).ok());
    }
    Ok(all)
}

/// The act that a header carries out, as its tombstones say it.
fn act_of(store: &CegStore, notice: &Id) -> Answer<Option<RowId>> {
    for record in after_id(store, TOMBSTONES, notice, usize::MAX)? {
        let kept = match read::<Kept>(store, TOMBSTONES, &[*notice, record].concat()) {
            Err(Failed::Store(StoreError::Damaged { .. })) => continue,
            kept => kept?,
        };
        let act = kept.and_then(|k| id_of(&k.tombstone.derived_from?));
        if act.is_some() {
            return Ok(act.map(RowId));
        }
    }
    Ok(None)
}

/// The bytes that this notice's tombstones name. One that is damaged is passed over.
fn blobs_named(store: &CegStore, notice: &Id) -> Answer<Vec<Id>> {
    let mut named = Vec::new();
    for record in after_id(store, TOMBSTONES, notice, usize::MAX)? {
        let kept = match read::<Kept>(store, TOMBSTONES, &[*notice, record].concat()) {
            Err(Failed::Store(StoreError::Damaged { .. })) => None,
            kept => kept?,
        };
        let of_bytes = kept.filter(|k| k.tombstone.plane == PurgePlane::Blob);
        named.extend(of_bytes.and_then(|k| id_of(&k.tombstone.record_ref)));
    }
    Ok(named)
}

/// Tell the host of the cuts that an earlier process may have left undone: those of which bytes are held.
fn tell_of_cuts(store: &CegStore) -> Answer<()> {
    let mut undone = Vec::new();
    for id in cuts(store)? {
        for sha in blobs_named(store, &id)? {
            if super::blobs::is_held(store, &sha)? {
                undone.push(id);
                break;
            }
        }
    }
    let first = undone.first().map(hex::encode);
    let left = undone.len() as u64;
    store.absence().unfinished(CUTS, left, first);
    Ok(())
}

impl CegBackend {
    /// The headers whose bytes were to be deleted after them, each with the withdrawal that it carries out, for a sweep that begins. `None`:
    /// that cannot be read any more.
    pub(crate) async fn cuts_to_do(&self) -> Result<Vec<(Id, Option<RowId>)>, Error> {
        self.store("cuts_to_do", |store| {
            let mut all = Vec::new();
            for id in cuts(store)? {
                all.push((id, act_of(store, &id)?));
            }
            Ok(all)
        })
        .await
    }

    /// These are carried out: the sweep went over the withdrawal of each and settled it, so bytes of it that are held still are another
    /// row's. The host is told of those that are left.
    pub(crate) async fn cuts_are_done(&self, done: Vec<Id>) -> Result<(), Error> {
        self.statements("cuts_are_done", move |s| {
            let _lock = s.lock();
            let mut changes = Changes::default();
            let left = done.len() as u64;
            for id in done {
                changes.delete(PURGE_NOTICES, &[CUT, &id].concat());
            }
            let noted = changes.done(s.store);
            // A sweep settles a withdrawal each time, so the next one asks for the same notes again.
            let (left, why) = match &noted {
                Ok(()) => (0, None),
                Err(Failed::Store(e)) => (left, Some(e.to_string())),
                Err(Failed::Own(e)) => (left, Some(e.to_string())),
            };
            s.store.absence().unfinished(NOT_NOTED, left, why);
            noted?;
            tell_of_cuts(s.store)
        })
        .await
    }
}

/// Was the end of this purge asked for, and let? What only waits to be written counts.
fn was_asked(store: &CegStore, id: &Id) -> Answer<bool> {
    let key = [ASKED, id].concat();
    let waits = store.waiting(PURGE_NOTICES);
    match waits.iter().find(|(of, _)| *of == key) {
        Some((_, there)) => Ok(*there),
        None => Ok(has(store, PURGE_NOTICES, &key)?),
    }
}

/// The host asked for the end of this purge again and `src/ask` said no, and the purge stays open. **The newest answer counts:** what the host was
/// let before is forgotten, so no sweep ends the purge if the act comes into force again; the host has to ask then. If the disk takes no
/// write that is an error, as in [`note_asked`].
///
/// **Call it with the backend's lock held.**
fn note_refused(store: &CegStore, id: &Id) -> Answer<()> {
    let header = header_of(store, &hex::encode(id))?;
    // one that cannot be read, and that a full disk kept from being made again, is not known to be final
    let is_open = header.is_none_or(|h| h.finalized_at.is_none());
    if !is_open || !was_asked(store, id)? {
        return Ok(());
    }
    let key = [ASKED, id].concat();
    let change = [Change {
        space: PURGE_NOTICES,
        key: &key,
        value: None,
    }];
    let done = store.change(&change);
    if done.as_ref().is_err_and(disk_takes_none) {
        _ = store.later(&change);
    }
    done?;
    store.absence().purge_waits_for_the_host(id);
    Ok(())
}

/// Write down that it was. What was said of a header that was made again goes with it: the host has decided now. If the disk takes no write
/// that is an error, so nothing is deleted; the record waits in memory for the next change of facts, and the next sweep ends the purge.
///
/// **Call it with the backend's lock held.**
fn note_asked(store: &CegStore, id: &Id) -> Answer<()> {
    if was_asked(store, id)? {
        return Ok(());
    }
    let (key, again) = ([ASKED, id].concat(), [AGAIN, id].concat());
    let mut changes = vec![Change {
        space: PURGE_NOTICES,
        key: &key,
        value: Some(&[]),
    }];
    if has(store, PURGE_NOTICES, &again)? {
        changes.push(Change {
            space: PURGE_NOTICES,
            key: &again,
            value: None,
        });
    }
    let done = store.change(&changes);
    if done.as_ref().is_err_and(disk_takes_none) {
        // it goes on waiting where that cannot be written either
        _ = store.later(&changes);
    }
    done?;
    store.absence().purge_is_looked_at(id);
    Ok(())
}

/// Does `src/ask` end an act on this basis by itself, at each sweep? Then nobody need ask for it.
fn ends_at_once(basis: &str) -> bool {
    use crate::federation::takedown_tombstone::{basis_disposition, TakedownDisposition};
    basis_disposition(basis) == Some(TakedownDisposition::DestroyOnReceipt)
}

/// The purges whose end was asked for and that are not final: the disk refused something on the way, or the header was damaged since.
fn asked_and_open(store: &CegStore) -> Result<Vec<Id>, StoreError> {
    // first what waits: what is written between the two is then in the store
    let mut keys = BTreeMap::new();
    let waiting = store.waiting(PURGE_NOTICES);
    let kept = store.facts(PURGE_NOTICES, ASKED, usize::MAX)?;
    keys.extend(kept.into_iter().map(|key| (key, true)));
    keys.extend(waiting);
    let mut open = Vec::new();
    for (key, there) in keys {
        let id = key.strip_prefix(ASKED).map(Id::try_from);
        let Some(Ok(id)) = id.filter(|_| there) else {
            continue;
        };
        let header = match store.fact(PURGE_NOTICES, &id) {
            Err(StoreError::Damaged { .. }) => None,
            header => header?,
        };
        let header = header.and_then(|b| serde_json::from_slice::<PurgeExecution>(&b).ok());
        if header.is_none_or(|h| h.finalized_at.is_none()) {
            open.push(id);
        }
    }
    Ok(open)
}

impl CegBackend {
    /// `end` is what the host asks for with [`crate::Engine::purge_finalize`]: the end of this purge. Where it was let, that is written before
    /// anything is deleted ([`note_asked`]), and where it is refused it counts no more that it was let before ([`note_refused`]).
    pub(crate) async fn asked_to_end(
        &self,
        notice: &RowId,
        end: impl std::future::Future<Output = Result<TakedownFinalized, Error>>,
    ) -> Result<TakedownFinalized, Error> {
        let done = ENDING.scope(notice.0, end).await?;
        if done.voided {
            let id = notice.0;
            self.statements("asked_to_end", move |s| {
                let _lock = s.lock();
                note_refused(s.store, &id)
            })
            .await?;
        }
        Ok(done)
    }
}

/// A row that its author withdrew and that is not cut here, for the person's word to keep their own copy may be lost
/// ([`CegBackend::words_to_ask`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WordToAsk {
    /// The withdrawn row.
    pub row: [u8; 32],
    /// A withdrawal of it.
    pub withdrawal: [u8; 32],
    /// What ends the wait.
    pub remedy: &'static str,
}

/// The columns of a header, as SQLite's table takes them.
fn check_header(e: &PurgeExecution) -> Answer<Id> {
    let Some(notice) = id_of(&e.notice_id) else {
        return refused("a purge header whose notice id is not 64 lowercase hex");
    };
    for (bad, what) in [
        (
            id_of(&e.selection_digest).is_none(),
            "whose digest is not 64 lowercase hex",
        ),
        (e.claimant_key_id.is_empty(), "without a claimant"),
        (
            !matches!(e.origin.as_str(), "local" | "replicated"),
            "of an unknown origin",
        ),
        (e.legal_basis.is_empty(), "without a legal basis"),
    ] {
        if bad {
            return refused(format!("a purge header {what}"));
        }
    }
    Ok(notice)
}

/// Keep a header, if it is not held or cannot be read, and each tombstone that is not held: all in one commit. Was the header new, and
/// which tombstones were?
///
/// **Call it with the backend's lock held** ([`super::held::Statements::lock`]). A write of bytes looks for a tombstone
/// under it: without it the bytes could be kept after the takedown has already heard "not held".
///
/// [`CegStore::change`] compares each fact with all later ones, and a tombstone is two facts: a purge of about 14,000
/// records takes a second (between two measured sizes), one of 40,000 takes 11 (measured, optimised; the change that is to take the square away is
/// B14 in `ceg-store/`, and this sentence goes with it). It cannot be split, since the set has to be there whole.
fn keep(
    store: &CegStore,
    header: &PurgeExecution,
    tombstones: &[PurgeTombstone],
) -> Answer<PurgePutOutcome> {
    let held = |id: Id| store.fact(PURGE_NOTICES, &id);
    let notice = id_of(&header.notice_id);
    // One that cannot be read is written anew, at the place it has: else what it notes could never be done again.
    let (new, damaged) = match notice.map(held) {
        Some(Err(StoreError::Damaged { .. })) => (false, true),
        Some(there) => (there?.is_none(), false),
        None => (true, false),
    };
    let mut changes = Changes::default();
    if new || damaged {
        let notice = check_header(header)?;
        let its_place = match damaged {
            true => place_of(store, &notice)?,
            false => None,
        };
        let last = newest_place(store)?;
        // as SQLite asks for it: rising against the places in the table, then cut to microseconds
        let place = its_place.unwrap_or_else(|| {
            let now = crate::host::clock::now();
            micros(crate::federation::types::monotonic_admission_instant(
                now, last,
            ))
        });
        let kept = PurgeExecution {
            record_count: sql_number(header.record_count),
            executed_at: micros(header.executed_at),
            admitted_at: place,
            finalized_at: header.finalized_at.map(micros),
            ..header.clone()
        };
        let number = u64::try_from(place.timestamp_micros()).unwrap_or_default();
        changes.put(PURGE_NOTICES, &[&notice], written(&kept)?);
        changes.put(
            PURGE_NOTICES,
            &[LAST],
            written(&place.max(last.unwrap_or(place)))?,
        );
        changes.put(PURGE_ORDER, &[&number.to_be_bytes(), &notice], Vec::new());
        let of_bytes = tombstones.iter().any(|t| t.plane == PurgePlane::Blob);
        if header.finalized_at.is_some() && of_bytes {
            changes.put(PURGE_NOTICES, &[CUT, &notice], Vec::new());
        }
    }

    // What each notice named here has already. Nearly always there is one notice, and it is new.
    let mut records: HashMap<Id, HashSet<Id>> = HashMap::new();
    let mut inserted = Vec::with_capacity(tombstones.len());
    for t in tombstones {
        if t.record_ref.is_empty() {
            return refused("a purge tombstone that names no record");
        }
        let Some(id) = id_of(&t.notice_id) else {
            return refused("a purge tombstone of a notice that is not held");
        };
        if let Entry::Vacant(first) = records.entry(id) {
            let its_own = new && notice == Some(id);
            let rewritten = damaged && notice == Some(id);
            if !its_own && !rewritten && held(id)?.is_none() {
                return refused("a purge tombstone of a notice that is not held");
            }
            let there = match its_own {
                true => HashSet::new(),
                false => after_id(store, TOMBSTONES, &id, usize::MAX)?
                    .into_iter()
                    .collect(),
            };
            first.insert(there);
        }
        let there = records.entry(id).or_default();
        let record = record_of(t.plane.as_str(), &t.record_ref);
        let nth = there.len() as u64;
        let is_new = there.insert(record);
        inserted.push(is_new);
        if is_new {
            let tombstone = PurgeTombstone {
                ordinal: sql_number(t.ordinal),
                ..t.clone()
            };
            changes.put(
                TOMBSTONES,
                &[&id, &record],
                written(&Kept { nth, tombstone })?,
            );
            changes.put(TOMBSTONED, &[&record, &id], Vec::new());
        }
    }
    changes.done(store)?;
    Ok(PurgePutOutcome {
        header_inserted: new,
        tombstones_inserted: inserted,
    })
}

/// What is wrong with a purge that a host should look at ([`CegBackend::purges_to_look_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgeTrouble {
    /// Its header is held and says `said` tombstones; `held` are there. A row or bytes that a missing one names are taken in
    /// again if a peer offers them, and nothing mends it by itself: the header means "done".
    TombstonesMissing {
        /// What the header says.
        said: u64,
        /// How many there are.
        held: u64,
    },
    /// Its header is held and cannot be read. What it says is not known.
    HeaderDamaged,
    /// Its header could not be read. It is made again from the notice, and since its end had been asked for and nobody knew whether it was
    /// carried out, it is carried out once more. Where it had been, that deletes only what came back meanwhile.
    CarriedOutAgain {
        /// It is done. `false`: its window is not over, or it waits for something.
        finished: bool,
    },
    /// Its header could not be read and is made again from the notice as "not final". **No record says that the host asked for its end, so no sweep
    /// ends it** and nothing is deleted. What it takes down is withheld all the while.
    OpenAgain {
        /// Records of this device were lost, and the one that would say it can be among them: the purge may have been carried out before, and
        /// what came back since is only withheld. `false`: nobody asked, or the newest answer to it was no.
        may_have_ended: bool,
    },
    /// The notice is held as a statement and has no header here. Either it was never carried out here (it may not be in
    /// force), or the header is lost.
    NoHeader,
}

/// What can be done about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgeRemedy {
    /// `Engine::takedown_sweep` carries out what is in force, and passes over what is not.
    RunTheTakedownSweep,
    /// `Engine::purge_finalize` with this notice, once its window is over, if the host wants it ended. It is judged then as any other.
    AskForItsEnd,
    /// A steward's purge is carried out with its list of records. Get it again from who ordered the purge. The notice has the
    /// list's hash as its `content_sha256`, which proves it.
    GetTheListAgain,
    /// The withdrawal that ordered it is a statement and is held. It is asked for itself, so nothing need be done. A person's
    /// word about their own copy whose header cannot be read is told so too: its key says it.
    TheWithdrawalHolds,
    /// The host asks for the members' removal of the report again (`members_action_tombstone`), and what it names is
    /// withheld again. If the purge was closed already, text that came back stays in a file: its header says "done".
    AskForTheRemovalAgain,
    /// Nothing need be. If the act ends later, a row in [`PurgeToLookAt::deleted_again`] is not here: ask a peer for it.
    AskAPeerForTheRows,
    /// No door does it today.
    NoDoorToday,
}

/// One purge that a host should look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeToLookAt {
    /// The notice's id: that of its row for a takedown and a steward's purge.
    pub notice: [u8; 32],
    /// What ordered it, as the header or the notice says. `None` if neither can be read.
    pub legal_basis: Option<String>,
    /// What is wrong.
    pub trouble: PurgeTrouble,
    /// What can be done.
    pub remedy: PurgeRemedy,
    /// The rows that went when the purge was carried out once more ([`PurgeTrouble::CarriedOutAgain`]), by their ids. Of a row
    /// that stays while its bytes go, nothing is here: the purge's tombstones name them.
    pub deleted_again: Vec<[u8; 32]>,
}

/// The headers that do not fit their tombstones, and the notices that have a header. The tombstones are counted by their
/// keys, so a damaged one counts as there.
fn headers_in_trouble(
    s: &Statements,
    node: Option<&str>,
) -> Answer<(Vec<PurgeToLookAt>, HashSet<Id>)> {
    use crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS;
    let store = s.store;
    let (mut found, mut have) = (Vec::new(), HashSet::new());
    for key in store.facts(PURGE_NOTICES, &[], usize::MAX)? {
        // one key there is no notice's
        let Ok(notice) = Id::try_from(&key[..]) else {
            continue;
        };
        have.insert(notice);
        let look = |legal_basis, trouble, remedy| PurgeToLookAt {
            notice,
            legal_basis,
            trouble,
            remedy,
            deleted_again: Vec::new(),
        };
        let header = match store.fact(PURGE_NOTICES, &key) {
            Err(StoreError::Damaged { .. }) => None,
            other => other?.and_then(|b| serde_json::from_slice::<PurgeExecution>(&b).ok()),
        };
        let Some(header) = header else {
            let again = made_again(s, node, &notice)?;
            let remedy = match &again {
                Some(h) if h.finalized_at.is_none() => {
                    match is_ended_by_a_sweep(store, &notice, Some(h))? {
                        true => PurgeRemedy::RunTheTakedownSweep,
                        false => PurgeRemedy::AskForItsEnd,
                    }
                }
                Some(_) => PurgeRemedy::TheWithdrawalHolds,
                None => PurgeRemedy::NoDoorToday,
            };
            let basis = again.map(|h| h.legal_basis);
            found.push(look(basis, PurgeTrouble::HeaderDamaged, remedy));
            continue;
        };
        if let Some(note) = again(store, &notice)? {
            let finished = header.finalized_at.is_some();
            let by_a_sweep = is_ended_by_a_sweep(store, &notice, Some(&header))?;
            let (trouble, remedy) = match (finished, by_a_sweep) {
                (true, _) => (
                    PurgeTrouble::CarriedOutAgain { finished },
                    PurgeRemedy::AskAPeerForTheRows,
                ),
                (false, true) => (
                    PurgeTrouble::CarriedOutAgain { finished },
                    PurgeRemedy::RunTheTakedownSweep,
                ),
                (false, false) => (
                    PurgeTrouble::OpenAgain {
                        may_have_ended: !store.absence().sure(),
                    },
                    PurgeRemedy::AskForItsEnd,
                ),
            };
            found.push(PurgeToLookAt {
                deleted_again: note.rows.iter().filter_map(|row| id_of(row)).collect(),
                ..look(Some(header.legal_basis), trouble, remedy)
            });
            continue;
        }
        let said = header.record_count;
        let held = after_id(store, TOMBSTONES, &notice, usize::MAX)?.len() as u64;
        if held < said {
            let remedy = if header.legal_basis == WITHDRAWAL_DESCENT_BASIS {
                PurgeRemedy::TheWithdrawalHolds
            } else if header.notice_jcs.is_empty() {
                // only a members' removal has a header without a notice's text
                PurgeRemedy::AskForTheRemovalAgain
            } else {
                PurgeRemedy::NoDoorToday
            };
            let trouble = PurgeTrouble::TombstonesMissing { said, held };
            found.push(look(Some(header.legal_basis), trouble, remedy));
        }
    }
    Ok((found, have))
}

impl CegBackend {
    /// **The rows that wait for the person's word**: their author withdrew them, records were lost, and the word to keep the
    /// person's own copy on this device may be among those. Only their deletion waits: from the open on nobody is given them.
    /// Until the host has told this device's keys nobody knows whose rows they are, and other persons' rows are in it too.
    ///
    /// `Engine::own_copy_answer` ends it, with keep or with delete. `Engine::own_copies_waiting` cannot name them.
    ///
    /// # Errors
    /// The store's.
    pub async fn words_to_ask(&self) -> Result<Vec<WordToAsk>, crate::federation::Error> {
        let (open, keys) = (std::sync::Arc::clone(&self.open), self.device_keys());
        self.statements("words_to_ask", move |s| {
            let remedy = match keys.is_some() {
                true => "Engine::own_copy_answer, with what the person says",
                false => "Engine::set_local_device_keys: then it is known whose rows wait. Or Engine::own_copy_answer",
            };
            let rows = |w: &Withdrawn| Ok(Some(w.rows.keys().copied().collect::<Vec<_>>()));
            let rows = open.words.before_the_loss(&s, rows)?;
            let mut found = Vec::new();
            for row in rows.unwrap_or_default() {
                if let Some(withdrawal) = open.words.waits(&s, &keys, &RowId(row))? {
                    found.push(WordToAsk {
                        row,
                        withdrawal: withdrawal.0,
                        remedy,
                    });
                }
            }
            Ok(found)
        })
        .await
    }

    /// The host has looked at a purge whose header was made again, so nothing names it any more. `false`: it is none, or a sweep is still to end
    /// it, and it stays. One that no sweep ends can be put away while it is open: it is then as any purge whose end nobody asked for.
    ///
    /// # Errors
    /// The store's.
    pub async fn purge_was_looked_at(&self, notice: &Id) -> Result<bool, crate::federation::Error> {
        let notice = *notice;
        self.statements("purge_was_looked_at", move |s| {
            let _lock = s.lock();
            let mut again = made_again_before(s.store)?.into_iter();
            let can_be_put_away = match again.find(|p| p.0 == notice) {
                Some((_, _, finished)) => finished || !is_ended_by_a_sweep(s.store, &notice, None)?,
                None => false,
            };
            if can_be_put_away {
                let mut changes = Changes::default();
                changes.delete(PURGE_NOTICES, &[AGAIN, &notice].concat());
                changes.done(s.store)?;
                s.store.absence().purge_is_looked_at(&notice);
            }
            Ok(can_be_put_away)
        })
        .await
    }

    /// The purges whose end the host asked for, and was let, and that are not final: they stayed open, for the disk refused something, or their
    /// header was damaged since. The takedown sweep asks for the end of each again, by the same function as the host, so a notice that was lifted since is
    /// judged there and not here. **The store writes "final" for none by itself.**
    ///
    /// The first call of an open also looks for the damaged headers of members' removals, for nobody may have asked for them yet:
    /// the sweep reads those of takedowns and stewards' purges, and none of these. They are found by their reports. After that
    /// each is made again by the read that meets it.
    pub(crate) async fn purges_to_carry_out_again(
        &self,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        use std::sync::atomic::Ordering::Relaxed;
        let (open, node) = (std::sync::Arc::clone(&self.open), self.node_key_id());
        let reports = match open.words.looked.load(Relaxed) {
            true => Vec::new(),
            false => {
                let reports = ciris_verify_core::namespace_match::family_id(REPORT_PREFIX);
                self.edition2_rows_of_family(&reports).await?
            }
        };
        self.statements("purges_to_carry_out_again", move |s| {
            // once done it stays done: a later call has no reports
            let mut all_kept = true;
            for report in reports {
                // one that has no header is told by the index alone
                if has(s.store, PURGE_NOTICES, &report.0)? && is_damaged(s.store, &report.0)? {
                    let _lock = s.lock();
                    match header_to_stay(&s, node.as_deref(), &report.0) {
                        // nothing makes it again, and `purges_to_look_at` tells of it
                        Err(Failed::Store(StoreError::Damaged { .. })) => {}
                        // the next call looks again
                        Err(Failed::Store(e)) if disk_takes_none(&e) => all_kept = false,
                        done => _ = done?,
                    }
                }
            }
            open.words.looked.store(all_kept, Relaxed);
            let left = asked_and_open(s.store)?;
            Ok(left.into_iter().map(RowId).collect())
        })
        .await
    }

    /// Whether this row waits for the person's word ([`Self::words_to_ask`]) and so is given to nobody. For a door that hands
    /// out a row without asking who may have it.
    pub(crate) async fn is_withheld_for_a_word(
        &self,
        row: &RowId,
    ) -> Result<bool, crate::federation::Error> {
        let (open, keys, row) = (std::sync::Arc::clone(&self.open), self.device_keys(), *row);
        self.statements("is_withheld_for_a_word", move |s| {
            Ok(open.words.waits(&s, &keys, &row)?.is_some())
        })
        .await
    }

    /// **The purges a host should look at after records were lost**: those whose header does not fit their tombstones, and
    /// the held notices of a takedown or a steward's purge that have no header here. It reads every header, so ask it when
    /// the store has news and once at each start, not at each turn.
    ///
    /// It cannot tell of the members' removal of a report whose header is lost, nor of a person's word about their own
    /// copy: no held statement says that there was one.
    ///
    /// # Errors
    /// The store's.
    pub async fn purges_to_look_at(&self) -> Result<Vec<PurgeToLookAt>, crate::federation::Error> {
        use crate::federation::edition2::typed::TAKEDOWN_PREFIX;
        use crate::federation::steward_purge::STEWARD_PURGE_BASIS;
        // a takedown's and a steward's purge's alike
        let notices = ciris_verify_core::namespace_match::family_id(TAKEDOWN_PREFIX);
        let (mut found, have) = {
            let node = self.node_key_id();
            let look = move |s: Statements<'_>| headers_in_trouble(&s, node.as_deref());
            self.statements("purges_to_look_at", look).await?
        };
        for row in self.edition2_rows_of_family(&notices).await? {
            if have.contains(&row.0) {
                continue;
            }
            // each voice of a row says the same
            let voices = self.edition2_voices(&row).await?;
            let legal_basis = voices.first().and_then(|bytes| {
                let said = crate::ask::rows::decode_statement(bytes).ok()?;
                let basis = said.payload.get_text("legal_basis")?.as_text()?;
                Some(basis.to_owned())
            });
            let remedy = match legal_basis.as_deref() == Some(STEWARD_PURGE_BASIS) {
                true => PurgeRemedy::GetTheListAgain,
                false => PurgeRemedy::RunTheTakedownSweep,
            };
            found.push(PurgeToLookAt {
                notice: row.0,
                legal_basis,
                trouble: PurgeTrouble::NoHeader,
                remedy,
                deleted_again: Vec::new(),
            });
        }
        Ok(found)
    }

    // Backend

    pub(crate) async fn delete_traces_for_agent_id_hash(
        &self,
        agent_id_hash: &str,
    ) -> Result<crate::store::types::ErasureSummary, crate::store::Error> {
        // The door has dropped the bodies of the agent's traces before it comes here, and the signed rows stay, on
        // SQLite too. What is counted here is rows of the trace tables, and this store has none.
        Ok(crate::store::types::ErasureSummary {
            erased_at: crate::host::clock::now(),
            ..Default::default()
        })
    }

    // FederationDirectory

    pub(crate) async fn drop_erased_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        withdrawal: &crate::federation::edition2::names::RowId,
        stub: &str,
    ) -> Result<u64, crate::federation::Error> {
        let (row, withdrawal, stub) = (*row_id, withdrawal.hex(), stub.to_owned());
        let call = super::unread::call();
        self.statements("drop_erased_row", move |s| {
            super::unread::a_cut_may_go_on(&s, call.as_ref())?;
            let mut lock = s.lock();
            // the door's own gate: another held row names this one as its target, and no attestation has its id
            if s.naming_as(&row, "target")?.is_empty()
                || has(s.store, ATTESTATIONS, row.hex().as_bytes())?
            {
                return Ok(0);
            }
            // What cannot be read from the statements goes first: after a cut the row is still held, and the same
            // call does the rest.
            let mut changes = Changes::default();
            if s.store.voices(&row.0)?.iter().any(|v| !v.erased) {
                stub_for(s.store, &mut changes, &row, withdrawal, stub)?;
            }
            // also where no voice is held, as SQLite does
            let record = super::fold::forget(&row);
            if has(s.store, record.space, record.key)? {
                changes.delete(record.space, record.key);
            }
            changes.done(s.store)?;
            #[cfg(feature = "ceg-under-test")]
            between_calls::now(s.store, &row);
            Ok(s.erase(&mut lock, &row)? as u64)
        })
        .await
    }

    pub(crate) async fn drop_held_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<u64, crate::federation::Error> {
        let row = *row_id;
        self.statements("drop_held_row", move |s| {
            let mut lock = s.lock();
            // the door's own gate: the row is held and waits, and no attestation has its id
            if !super::fold::waits(s.store, &row)?
                || has(s.store, ATTESTATIONS, row.hex().as_bytes())?
            {
                return Ok(0);
            }
            // It waits for more voices, and one that came is damaged: the count may have been reached. So it goes on waiting, and the host is told.
            if s.has_a_damaged_voice(&row)? {
                s.store.absence().deletion_waits(super::unread::A_LAPSE);
                return Ok(0);
            }
            let left = numbers_left(s.store, &row)?;
            if !left.is_empty() {
                let mut note = Changes::default();
                note.put(ROWS_DROPPING, &[&row.0], written(&left)?);
                note.done(s.store)?;
            }
            #[cfg(feature = "ceg-under-test")]
            between_calls::now(s.store, &row);
            let erased = s.erase(&mut lock, &row)? as u64;
            #[cfg(feature = "ceg-under-test")]
            between_calls::now(s.store, &row);
            dropped(s.store, &row)?;
            Ok(erased)
        })
        .await
    }

    pub(crate) async fn purge_scan_attestations(
        &self,
        after_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("purge_scan_attestations")
    }

    pub(crate) async fn purge_trace_ids_for_llm_model(
        &self,
        model: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("purge_trace_ids_for_llm_model")
    }

    pub(crate) async fn purge_trace_ids_signed_by(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("purge_trace_ids_signed_by")
    }

    pub(crate) async fn purge_trace_row_counts(
        &self,
        trace_ids: &[String],
    ) -> Result<(u64, u64), crate::federation::Error> {
        not_yet("purge_trace_row_counts")
    }

    pub(crate) async fn purge_put_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        crate::federation::directory_admit::purge_put_execution_planned(self, execution, tombstones)
            .await
    }

    pub(crate) async fn purge_drop_tombstoned_row(
        &self,
        row_id: &[u8; 32],
        plane: &str,
        record_ref: &str,
        notice_id: &str,
        stub: Option<&str>,
    ) -> Result<u64, crate::federation::Error> {
        let row = RowId(*row_id);
        let (plane, record) = (plane.to_owned(), record_ref.to_owned());
        let stub = stub.map(|stub| (notice_id.to_owned(), stub.to_owned()));
        let notice = id_of(notice_id);
        let absence = self.absence();
        self.statements("purge_drop_tombstoned_row", move |s| {
            let mut lock = s.lock();
            // the door's own gate
            if notices_of(s.store, &plane, &record, 1)?.is_empty() {
                // with a 0 a finalize would go on and close the purge, with the row still held
                absence.may_lack("purge_drop_tombstoned_row");
                return Ok(0);
            }
            let mut changes = Changes::default();
            // Only of a row that goes. For one that is not held no generation moves, so a reading that is kept and left this row out
            // would not hear that there is a stub now.
            let goes = s.store.voices(&row.0)?.iter().any(|v| !v.erased);
            if let Some((notice, stub)) = stub.filter(|_| goes) {
                stub_for(s.store, &mut changes, &row, notice, stub)?;
            }
            // noted before the text goes: after a cut the same call does the rest
            if let Some(notice) = notice.filter(|_| goes) {
                if let Some(mut note) = again(s.store, &notice)? {
                    note.rows.insert(row.hex());
                    changes.put(PURGE_NOTICES, &[AGAIN, &notice], written(&note)?);
                }
            }
            changes.done(s.store)?;
            #[cfg(feature = "ceg-under-test")]
            between_calls::now(s.store, &row);
            Ok(s.erase(&mut lock, &row)? as u64)
        })
        .await
    }

    pub(crate) async fn purge_row_stub(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let Some(id) = id_of(row_id_hex) else {
            return Ok(None);
        };
        let absence = self.absence();
        self.store("purge_row_stub", move |store| {
            let kept = read::<Stub>(store, ROW_STUBS, &id)?;
            if kept.is_none() {
                absence.may_lack("purge_row_stub");
            }
            Ok(kept.map(|kept| kept.stub))
        })
        .await
    }

    pub(crate) async fn purge_execution(
        &self,
        notice_id: &str,
    ) -> Result<Option<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        let Some(id) = id_of(notice_id) else {
            return Ok(None);
        };
        let (open, keys) = (std::sync::Arc::clone(&self.open), self.device_keys());
        let node = self.node_key_id();
        // who judges an act reads its header first
        let judged = super::unread::call();
        if let Some(call) = &judged {
            call.begins(id);
        }
        self.statements("purge_execution", move |s| {
            if judged.is_some() {
                s.damaged_rows_are_read_again()?;
            }
            let header = match read(s.store, PURGE_NOTICES, &id) {
                Err(Failed::Store(StoreError::Damaged { .. })) => {
                    let _lock = s.lock();
                    match header_to_stay(&s, node.as_deref(), &id) {
                        // made again, and not kept: the next one who asks tries once more
                        Err(Failed::Store(e)) if disk_takes_none(&e) => {
                            header(&s, node.as_deref(), &id)?
                        }
                        header => header?,
                    }
                }
                header => header?,
            };
            if header.is_none() && !s.store.absence().sure() {
                if open.words.asked_for(&s, &keys, &id)? {
                    // the host is told that a cut waits; the error is this part's own
                    _ = s.store.absence().may_delete::<Error>("purge_execution");
                    return refused(WORD_MAY_BE_LOST);
                }
                s.store.absence().may_lack("purge_execution");
            }
            Ok(header)
        })
        .await
    }

    pub(crate) async fn purge_tombstones_of(
        &self,
        notice_id: &str,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeTombstone>, crate::federation::Error>
    {
        let Some(id) = id_of(notice_id) else {
            return Ok(Vec::new());
        };
        let (absence, node) = (self.absence(), self.node_key_id());
        let let_go = is_asked_for(&id);
        let call = super::unread::call();
        self.statements("purge_tombstones_of", move |s| {
            let store = s.store;
            // it is judged, and the first delete comes next
            if let Some(call) = &call {
                super::unread::no_loss_is_unseen(&s, &id)?;
                call.keeps_from_deleting(&s, &id)?;
            }
            if let_go {
                let _lock = s.lock();
                note_asked(store, &id)?;
            }
            let all = tombstones_of(store, &id)?;
            // whole if there are as many as the header says; a finalize that hears of too few closes the purge
            let header = header(&s, node.as_deref(), &id)?;
            if header.is_none_or(|h| h.record_count != all.len() as u64) {
                absence.may_lack("purge_tombstones_of");
            }
            Ok(all)
        })
        .await
    }

    pub(crate) async fn put_erasure_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<(), crate::federation::Error> {
        let (header, tombstones) = (execution.clone(), tombstones.to_vec());
        let call = super::unread::call();
        self.statements("put_erasure_execution", move |s| {
            super::unread::a_cut_may_go_on(&s, call.as_ref())?;
            let _lock = s.lock();
            // SQLite looks at the columns also of a header it holds already
            check_header(&header)?;
            keep(s.store, &header, &tombstones).map(|_| ())
        })
        .await
    }

    pub(crate) async fn purge_tombstoned(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let (plane, record) = (plane.to_owned(), record_ref.to_owned());
        let absence = self.absence();
        self.store("purge_tombstoned", move |store| {
            let first = notices_of(store, &plane, &record, 1)?.pop();
            if first.is_none() {
                absence.may_lack("purge_tombstoned");
            }
            Ok(first)
        })
        .await
    }

    pub(crate) async fn purge_tombstone_notices(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let (plane, record) = (plane.to_owned(), record_ref.to_owned());
        let (open, keys) = (std::sync::Arc::clone(&self.open), self.device_keys());
        // asked here, for the read itself runs on another thread
        let own_reading = OWN_READING.try_with(|()| ()).is_ok();
        self.statements("purge_tombstone_notices", move |s| {
            // also where there are some: whoever asks looks at each of them, whether it still stands
            s.store.absence().may_lack("purge_tombstone_notices");
            let mut notices = notices_of(s.store, &plane, &record, usize::MAX)?;
            if plane == PurgePlane::Attestation.as_str() && !own_reading {
                if let Some(row) = id_of(&record).map(RowId) {
                    if open.words.waits(&s, &keys, &row)?.is_some() {
                        notices.push(Words::mark(&row));
                    }
                }
            }
            Ok(notices)
        })
        .await
    }

    pub(crate) async fn list_purge_executions_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        let (absence, node) = (self.absence(), self.node_key_id());
        self.statements("list_purge_executions_since", move |s| {
            // a peer that is given a page with a gap goes on behind it, and never hears of the one that is missing
            absence.may_lack("list_purge_executions_since");
            headers_since(&s, node.as_deref(), since.as_ref(), limit as usize)
        })
        .await
    }

    pub(crate) async fn purge_delete_tombstoned_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("purge_delete_tombstoned_attestation")
    }

    pub(crate) async fn list_withdrawals_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        not_yet("list_withdrawals_since")
    }

    pub(crate) async fn purge_delete_tombstoned_statements(
        &self,
        attestation_id: &str,
    ) -> Result<u64, crate::federation::Error> {
        not_yet("purge_delete_tombstoned_statements")
    }

    pub(crate) async fn purge_delete_tombstoned_trace(
        &self,
        trace_id: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        // it keeps none (`insert_trace_events_batch`), so there is none to delete. No error: that would stop a purge's
        // finalize, which deletes its other records too and does not look at the numbers
        Ok((0, 0))
    }

    pub(crate) async fn purge_mark_finalized(
        &self,
        notice_id: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        let Some(id) = id_of(notice_id) else {
            return Ok(false);
        };
        let (open, node) = (std::sync::Arc::clone(&self.open), self.node_key_id());
        let (asked, mut over) = (is_asked_for(&id), false);
        let call = super::unread::call();
        self.statements("purge_mark_finalized", move |s| {
            // It is carried out, but for what a row that cannot be read had; or it was judged to be over without that row. So it stays open.
            if let Some(call) = &call {
                call.keeps_from_deleting(&s, &id)?;
            }
            let _lock = s.lock();
            let Some(header) = header_to_stay(&s, node.as_deref(), &id)? else {
                return Ok(false);
            };
            if header.finalized_at.is_some() {
                return Ok(false);
            }
            // "Final" says that the bytes are gone. While they lie in a file the purge stays open, for the next who asks.
            // One that is damaged is passed over: who carries an act out has read them all by now and heard of it (`purge_tombstones_of`), and
            // an act that is over is closed without them, and could not be else.
            let named = blobs_named(s.store, &id)?;
            let left = open
                .waits
                .nothing_is_left(&s, open.pieces.as_deref(), &named);
            let nothing_is_left = left.map_err(|e| match e {
                Failed::Store(e) => Failed::Store(e),
                Failed::Own(e) => Error::Backend(e.to_string()).into(),
            })?;
            if !nothing_is_left {
                return Ok(false);
            }
            let closed = PurgeExecution {
                finalized_at: Some(micros(at)),
                ..header
            };
            let mut changes = Changes::default();
            changes.put(PURGE_NOTICES, &[&id], written(&closed)?);
            if asked && !was_asked(s.store, &id)? {
                // the host asked, and it is over without a delete: there is nothing more to say of a header that was made again
                let note = [AGAIN, &id].concat();
                if has(s.store, PURGE_NOTICES, &note)? {
                    changes.delete(PURGE_NOTICES, &note);
                }
                over = true;
            }
            changes.done(s.store)?;
            s.store.absence().purge_is_finished(&id);
            if over {
                s.store.absence().purge_is_looked_at(&id);
            }
            Ok(true)
        })
        .await
    }

    // GroupPlaneStore

    pub(crate) async fn drop_group_projection_row(
        &self,
        link: crate::federation::group_plane::GroupRowLink,
        attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("drop_group_projection_row")
    }

    // DirectoryStore

    pub(crate) async fn store_purge_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        // a purge is never final when it is written
        let header = PurgeExecution {
            finalized_at: None,
            ..execution.clone()
        };
        let tombstones = tombstones.to_vec();
        self.statements("purge_put_execution", move |s| {
            let _lock = s.lock();
            keep(s.store, &header, &tombstones)
        })
        .await
    }
}

/// **Tests only**: what a test does between the two calls of a drop, where a cut leaves a row held and its stub kept.
#[cfg(feature = "ceg-under-test")]
mod between_calls {
    use super::{CegBackend, CegStore, Id, RowId};
    use std::sync::{Mutex, PoisonError};

    type Todo = (usize, Id, Box<dyn FnOnce() + Send>);
    /// For which store (its place in memory) and which row.
    static TODO: Mutex<Vec<Todo>> = Mutex::new(Vec::new());

    fn place(store: &CegStore) -> usize {
        std::ptr::from_ref(store) as usize
    }

    impl CegBackend {
        /// Do this once, in the next drop of this row, after its facts are changed and before its text is erased.
        /// Given twice, `drop_held_row` does the second after the text is erased and before the last change. It
        /// must not ask this backend anything: the lock is held.
        pub fn between_the_calls_of_a_drop(
            &self,
            row: &RowId,
            todo: impl FnOnce() + Send + 'static,
        ) {
            let mut all = TODO.lock().unwrap_or_else(PoisonError::into_inner);
            all.push((place(&self.open.store), row.0, Box::new(todo)));
        }

        /// The first of the two calls that erase a row, and no more: its text goes, the receipts that were merged into
        /// it stay. A cut there leaves this. How many voices were erased.
        ///
        /// # Errors
        /// The store's.
        pub async fn erase_only_the_text(&self, row: &RowId) -> Result<usize, crate::store::Error> {
            let row = row.0;
            self.store("for_tests", move |store| Ok(store.erase(&row)?))
                .await
        }

        /// The tombstones of this notice go, and its header with them if `header`: what a store that lost these records
        /// no longer knows.
        ///
        /// # Errors
        /// The store's; no notice has such an id.
        pub async fn lose_a_purge(
            &self,
            notice: &str,
            header: bool,
        ) -> Result<(), crate::federation::Error> {
            let Some(id) = super::id_of(notice) else {
                return Err(crate::federation::Error::Backend(
                    "no id of a notice".into(),
                ));
            };
            self.store("for_tests", move |store| {
                let mut changes = super::Changes::default();
                for record in super::after_id(store, super::TOMBSTONES, &id, usize::MAX)? {
                    changes.delete(super::TOMBSTONES, &[id, record].concat());
                    changes.delete(super::TOMBSTONED, &[record, id].concat());
                }
                if header {
                    changes.delete(super::PURGE_NOTICES, &id);
                    for key in store.facts(super::PURGE_ORDER, &[], usize::MAX)? {
                        if key.ends_with(&id) {
                            changes.delete(super::PURGE_ORDER, &key);
                        }
                    }
                }
                changes.done(store)
            })
            .await
        }
    }

    pub(super) fn now(store: &CegStore, row: &RowId) {
        let found = {
            let mut all = TODO.lock().unwrap_or_else(PoisonError::into_inner);
            let at = all
                .iter()
                .position(|(s, r, _)| (*s, *r) == (place(store), row.0));
            at.map(|at| all.remove(at).2)
        };
        if let Some(todo) = found {
            todo();
        }
    }
}
