//! What a node notes beside the statements about an agent's records (`ask::agent_record_notes`): which versions it has
//! opened, what the agent's graph shows of them, where the records began, how far they are read. On SQLite these are the
//! tables of V319. `design/ceg-store/step2/AGENT.md` says which of it can be worked out again, and why each key is as it is.
//!
//! - Each write is one change of facts under the one writer's lock, so a cut or a panic leaves all of it or nothing.
//! - **A record's name is a text about somebody.** It is in the value of a note and in no key.
//! - A damaged fact of these is met by [`super::noted`], which tells the host. What is served then is in section 13 there: a
//!   list serves the rest; the versions of a record are an error; what a sync or a put writes anew counts as not there.
//!
//! `shell.py` does not write this trait, because it has a constant beside its functions. A new function is added here by
//! hand.
use std::collections::BTreeMap;

use ceg_store::types::Space;
use ceg_store::Error as StoreError;
use ciris_verify_core::cde::{self, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::blobs::facts::{encode, get, hash, is_there, key, sha_at, under, Batch, Sha};
use super::fold::before;
use super::{spaces, CegBackend, CegStore, Failed};
use crate::ask::agent_record_notes::{
    AgentRecordNotes, Heard, NameKey, Note, Origin, Seen, StoreMark, View, Writer,
};
use crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::Error;

type Kept<T> = Result<T, StoreError>;

/// In the place of the set for a version whose key was given to none yet.
const TO_NONE: Sha = [0; 32];

/// The value of a note. What is no text is in hex: the row is in the key, the rest in the encoding of SQLite's columns.
#[derive(Serialize, Deserialize)]
pub(super) struct Noted {
    pub(super) agent: String,
    pub(super) name_key: String,
    pub(super) name: Option<String>,
    pub(super) signer: String,
    pub(super) store: String,
    pub(super) seen: String,
    pub(super) origin: Option<String>,
    pub(super) given: Option<String>,
}

/// What the graph shows of a record: the rows one behind the other, in hex.
#[derive(Serialize, Deserialize)]
pub(super) struct Shown {
    pub(super) rows: String,
    pub(super) graph_version: i32,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Began {
    pub(super) origin: String,
    pub(super) heard_us: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ReadTo {
    pub(super) agent: String,
    pub(super) admitted_us: i64,
    pub(super) statement: String,
}

pub(super) fn hex_of(v: &Value) -> String {
    hex::encode(cde::encode(v))
}

/// Nothing of the value is in the error.
fn read<T>(text: &str, of: fn(&Value) -> Option<T>) -> Kept<T> {
    let bytes = hex::decode(text).ok();
    let value = bytes.and_then(|b| cde::decode(&b).ok());
    value.as_ref().and_then(of).ok_or_else(unreadable)
}

fn sha(text: &str) -> Kept<Sha> {
    let bytes = hex::decode(text).map_err(|_| unreadable())?;
    bytes.try_into().map_err(|_| unreadable())
}

fn unreadable() -> StoreError {
    StoreError::Invalid("a fact about an agent's records that cannot be read")
}

/// A writer in a key. The mark has one length, so no two writers run together.
fn hash_of(store: &str, signer: &str) -> Sha {
    let mut h = Sha256::new();
    h.update(store);
    h.update(signer);
    h.finalize().into()
}

impl Noted {
    pub(super) fn of(agent: &str, n: &Note) -> Self {
        Self {
            agent: agent.to_owned(),
            name_key: hex::encode(n.name_key),
            name: n.name.clone(),
            signer: n.by.key.clone(),
            store: hex_of(&n.by.store.value()),
            seen: hex_of(&n.seen.value()),
            origin: n.origin.map(|o| hex_of(&o.value())),
            given: None,
        }
    }

    fn writer(&self) -> Kept<Writer> {
        Ok(Writer {
            key: self.signer.clone(),
            store: read(&self.store, StoreMark::of_value)?,
        })
    }

    fn note(&self, row: Sha) -> Kept<Note> {
        let origin = self.origin.as_deref();
        Ok(Note {
            row: RowId(row),
            name_key: sha(&self.name_key)?,
            name: self.name.clone(),
            by: self.writer()?,
            seen: read(&self.seen, Seen::of_value)?,
            origin: origin.map(|o| read(o, Origin::of_value)).transpose()?,
        })
    }

    pub(super) fn named_key(&self, row: &Sha) -> Kept<Vec<u8>> {
        Ok(key(&[&hash(&self.agent), &sha(&self.name_key)?, row]))
    }

    pub(super) fn given_key(&self, row: &Sha) -> Kept<Vec<u8>> {
        let given = self.given.as_deref().map(sha).transpose()?;
        let by = hash_of(&self.store, &self.signer);
        let given = given.unwrap_or(TO_NONE);
        Ok(key(&[&hash(&self.agent), &by, &given, row]))
    }

    fn put(&self, batch: &mut Batch, row: &Sha) -> Kept<()> {
        batch.put(spaces::AGENT_NOTES, row.to_vec(), encode(self)?);
        batch.put(spaces::AGENT_NOTES_NAMED, self.named_key(row)?, vec![]);
        batch.put(spaces::AGENT_NOTES_GIVEN, self.given_key(row)?, vec![]);
        Ok(())
    }
}

/// The note of `row` goes, with the keys it is found by. One that cannot be read has to go too, for a name may be in it:
/// then its keys are looked for by the row.
fn forget(store: &CegStore, batch: &mut Batch, row: &Sha) -> Kept<()> {
    let keys = |n: &Noted| Ok((n.named_key(row)?, n.given_key(row)?));
    let held = get::<Noted>(store, spaces::AGENT_NOTES, row).and_then(|n| {
        let keys: Option<Kept<_>> = n.as_ref().map(keys);
        keys.transpose()
    });
    match held {
        Ok(None) => return Ok(()),
        Ok(Some((named, given))) => {
            batch.delete(spaces::AGENT_NOTES_NAMED, named);
            batch.delete(spaces::AGENT_NOTES_GIVEN, given);
        }
        Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
            for space in [spaces::AGENT_NOTES_NAMED, spaces::AGENT_NOTES_GIVEN] {
                let of_row = under(store, space, &[])?;
                for key in of_row.into_iter().filter(|k| k.ends_with(row)) {
                    batch.delete(space, key);
                }
            }
        }
        Err(e) => return Err(e),
    }
    batch.delete(spaces::AGENT_NOTES, row.to_vec());
    Ok(())
}

fn is_damaged<T>(found: &Kept<T>) -> bool {
    matches!(found, Err(StoreError::Damaged { .. }))
}

/// The note of this row.
fn note_of(store: &CegStore, row: Sha) -> Kept<Option<Note>> {
    let noted = get::<Noted>(store, spaces::AGENT_NOTES, &row)?;
    noted.map(|n| n.note(row)).transpose()
}

/// The notes of these rows, in their order, at most `limit`. One that went since its key was read is left out, for reads
/// take no lock, and so is a damaged one: a full sync opens its row again and writes it anew.
///
/// `left_out` says a damaged one, each time.
fn notes(store: &CegStore, rows: Vec<Sha>, limit: usize, left_out: impl Fn()) -> Kept<Vec<Note>> {
    let notes = rows.into_iter().map(|row| {
        let note = note_of(store, row);
        if is_damaged(&note) {
            left_out();
            return Ok(None);
        }
        note
    });
    notes.filter_map(Result::transpose).take(limit).collect()
}

/// The keys of `space` that begin with `prefix`, but for those that begin with `prefix` and `but`, which are jumped over.
fn under_but(store: &CegStore, space: Space, prefix: &[u8], but: &[u8]) -> Kept<Vec<Vec<u8>>> {
    const PAGE: usize = 256;
    let skipped = key(&[prefix, but]);
    let (mut out, mut from) = (vec![], prefix.to_vec());
    loop {
        let page = store.facts(space, &from, PAGE)?;
        let more = page.len() == PAGE;
        for k in page {
            if !k.starts_with(prefix) {
                return Ok(out);
            }
            from.clone_from(&k);
            if !k.starts_with(&skipped) {
                out.push(k);
            }
        }
        if !more {
            return Ok(out);
        }
        if from.starts_with(&skipped) {
            from = behind(&skipped);
        } else {
            from.push(0);
        }
    }
}

/// A key behind all that begin with `prefix`; none is longer than four hashes.
fn behind(prefix: &[u8]) -> Vec<u8> {
    key(&[prefix, &[0xff; 129]])
}

/// Write the fact, unless it is there like this. One that is damaged is written anew.
fn keep<T: Serialize>(store: &CegStore, space: Space, at: Vec<u8>, value: &T) -> Kept<()> {
    let value = encode(value)?;
    match store.fact(space, &at) {
        Ok(Some(held)) if held == value => return Ok(()),
        Ok(_) | Err(StoreError::Damaged { .. }) => {}
        Err(e) => return Err(e),
    }
    let mut batch = Batch::default();
    batch.put(space, at, value);
    batch.write(store)
}

/// The name of a record under `master`, as `ask::agent_records::name_key` makes it.
fn name_under(master: &[u8; 32], agent: &str, name: &str) -> NameKey {
    let of = |m: &[u8]| {
        Sha256::new()
            .chain_update(master)
            .chain_update(m)
            .finalize()
    };
    of(&of(&crate::ask::agent_records::name_digest(agent, name))).into()
}

/// What [`rename_all`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Renamed {
    /// The records that have their new name.
    pub records: usize,
    /// The forgettings whose record's name nobody knows here any more. Their notes went: a sync opens the rows again, as soon as
    /// another place of the agent has given their keys. Until then a version that had not heard of one counts.
    pub nameless: usize,
}

/// **Every record of an agent gets the name it has under `master`**, with what is shown of it and whether another agent forgot it.
/// As [`super::graph::rename_all`]: before the new master is kept, under the caller's lock, and again if it was cut. Each record
/// is one change, so its forgettings, which do not say the name themselves, stay with the versions that do.
///
/// A damaged note keeps its old name, and a full sync tries its row again.
pub(super) fn rename_all(store: &CegStore, master: &[u8; 32]) -> Kept<Renamed> {
    let mut records: BTreeMap<Vec<u8>, Vec<(Sha, Noted)>> = BTreeMap::new();
    for at in under(store, spaces::AGENT_NOTES, &[])? {
        let row = sha_at(&at, 0)?;
        if let Some(n) = before(get::<Noted>(store, spaces::AGENT_NOTES, &at))? {
            let of = key(&[&hash(&n.agent), &sha(&n.name_key)?]);
            records.entry(of).or_default().push((row, n));
        }
    }
    let mut done = Renamed::default();
    for (old, notes) in records {
        let mut batch = Batch::default();
        let named = notes
            .iter()
            .find_map(|(_, n)| Some((&n.agent, n.name.as_ref()?)));
        let Some((agent, name)) = named else {
            for (row, _) in &notes {
                forget(store, &mut batch, row)?;
            }
            batch.write(store)?;
            done.nameless += notes.len();
            continue;
        };
        let new = name_under(master, agent, name);
        let at = view_key(agent, &new);
        if at == old {
            continue;
        }
        for (row, mut n) in notes {
            batch.delete(spaces::AGENT_NOTES_NAMED, n.named_key(&row)?);
            n.name_key = hex::encode(new);
            n.put(&mut batch, &row)?;
        }
        let beside = is_there(store, spaces::AGENT_BESIDE, &old)?;
        let view = match store.fact(spaces::AGENT_VIEWS, &old) {
            // what the key beside it says is not lost with the value
            Err(StoreError::Damaged { .. }) if beside => Some(encode(&Shown {
                rows: String::new(),
                graph_version: View::FORGOTTEN_BESIDE,
            })?),
            view => before(view)?,
        };
        if let Some(view) = view {
            batch.delete(spaces::AGENT_VIEWS, old.clone());
            batch.put(spaces::AGENT_VIEWS, at.clone(), view);
        }
        if beside {
            batch.delete(spaces::AGENT_BESIDE, old);
            batch.put(spaces::AGENT_BESIDE, at, vec![]);
        }
        batch.write(store)?;
        done.records += 1;
    }
    Ok(done)
}

pub(super) fn view_key(agent: &str, name: &NameKey) -> Vec<u8> {
    key(&[&hash(agent), name])
}

#[async_trait::async_trait]
impl AgentRecordNotes for CegBackend {
    /// Writes are one after the other, under the one writer's lock.
    const LATE_US: i64 = 0;

    async fn agent_record_note(&self, agent: &str, note: &Note) -> Result<(), Error> {
        let (row, noted) = (note.row.0, Noted::of(agent, note));
        self.statements("agent_record_note", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            match store.fact(spaces::AGENT_NOTES, &row) {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {}
                Err(StoreError::Damaged { .. }) => forget(store, &mut batch, &row)?,
                Err(e) => return Err(e.into()),
            }
            // of two changes of one key in a commit the last one counts
            noted.put(&mut batch, &row)?;
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn agent_record_noted(&self, row: &RowId) -> Result<Option<Note>, Error> {
        let (row, absence) = (row.0, self.absence());
        self.store("agent_record_noted", move |store| {
            let note = note_of(store, row);
            if is_damaged(&note) {
                // whoever asks opens the row then, and writes the note anew
                absence.left_out("agent_record_noted");
                return Ok(None);
            }
            let note = note?;
            if note.is_none() {
                absence.may_lack("agent_record_noted");
            }
            Ok(note)
        })
        .await
    }

    async fn agent_record_versions(&self, agent: &str, name: &NameKey) -> Result<Vec<Note>, Error> {
        let (prefix, absence) = (view_key(agent, name), self.absence());
        self.store("agent_record_versions", move |store| {
            super::own_keys::all_named(store)?.map_err(Error::Backend)?;
            absence.may_lack("agent_record_versions");
            let keys = under(store, spaces::AGENT_NOTES_NAMED, &prefix)?;
            // A damaged one is an error here: it may be a forgetting, and without it an older version would count again. So it
            // is too where its row is gone and no sync can write it anew.
            let versions = keys.iter().map(|k| note_of(store, sha_at(k, 64)?));
            Ok(versions
                .filter_map(Result::transpose)
                .collect::<Kept<_>>()?)
        })
        .await
    }

    async fn agent_records_noted(&self, agent: &str) -> Result<Vec<Note>, Error> {
        let (agent, absence) = (hash(agent), self.absence());
        self.store("agent_records_noted", move |store| {
            absence.may_lack("agent_records_noted");
            let keys = under(store, spaces::AGENT_NOTES_NAMED, &agent)?;
            let mut rows: Vec<Sha> = keys.iter().map(|k| sha_at(k, 64)).collect::<Kept<_>>()?;
            rows.sort_unstable();
            Ok(notes(store, rows, usize::MAX, || {
                absence.left_out("agent_records_noted")
            })?)
        })
        .await
    }

    async fn agent_record_gone(
        &self,
        row: &RowId,
        address: Option<&[u8; 32]>,
    ) -> Result<(), Error> {
        let (row, address) = (row.0, address.copied());
        self.statements("agent_record_gone", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            if let Some(at) = address {
                let grant = super::sealed::grant_key(&at, PERSIST_SELF_RECIPIENT);
                if is_there(store, spaces::BLOB_GRANT, &grant)? {
                    batch.delete(spaces::BLOB_GRANT, grant);
                }
            }
            forget(store, &mut batch, &row)?;
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn agent_record_writers(&self, agent: &str) -> Result<Vec<Writer>, Error> {
        let (agent, absence) = (hash(agent), self.absence());
        self.store("agent_record_writers", move |store| {
            absence.may_lack("agent_record_writers");
            let (mut out, mut from) = (vec![], agent.to_vec());
            while let Some(k) = store
                .facts(spaces::AGENT_NOTES_GIVEN, &from, 1)?
                .into_iter()
                .find(|k| k.starts_with(&agent))
            {
                let row = sha_at(&k, 96)?;
                let noted = get::<Noted>(store, spaces::AGENT_NOTES, &row);
                if is_damaged(&noted) {
                    absence.left_out("agent_record_writers");
                }
                from = match before(noted)? {
                    Some(n) => {
                        out.push(n.writer()?);
                        behind(&k[..64])
                    }
                    // it went since its key was read, or is damaged: the next of this writer
                    None => key(&[&k, &[0]]),
                };
            }
            out.sort();
            Ok(out)
        })
        .await
    }

    async fn agent_records_to_grant(
        &self,
        agent: &str,
        writer: &Writer,
        set: &[u8; 32],
        limit: u32,
    ) -> Result<Vec<Note>, Error> {
        let by = hash_of(&hex_of(&writer.store.value()), &writer.key);
        let (prefix, set) = (key(&[&hash(agent), &by]), *set);
        let absence = self.absence();
        self.store("agent_records_to_grant", move |store| {
            absence.may_lack("agent_records_to_grant");
            let keys = under_but(store, spaces::AGENT_NOTES_GIVEN, &prefix, &set)?;
            let mut rows: Vec<Sha> = keys.iter().map(|k| sha_at(k, 96)).collect::<Kept<_>>()?;
            rows.sort_unstable();
            Ok(notes(store, rows, limit as usize, || {
                absence.left_out("agent_records_to_grant")
            })?)
        })
        .await
    }

    async fn agent_record_granted(&self, row: &RowId, set: &[u8; 32]) -> Result<(), Error> {
        let (row, set) = (row.0, hex::encode(set));
        self.statements("agent_record_granted", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let Some(mut n) = get::<Noted>(store, spaces::AGENT_NOTES, &row)? else {
                return Ok(());
            };
            if n.given.as_ref() == Some(&set) {
                return Ok(());
            }
            let mut batch = Batch::default();
            batch.delete(spaces::AGENT_NOTES_GIVEN, n.given_key(&row)?);
            n.given = Some(set);
            batch.put(spaces::AGENT_NOTES_GIVEN, n.given_key(&row)?, vec![]);
            batch.put(spaces::AGENT_NOTES, row.to_vec(), encode(&n)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn agent_record_view(&self, agent: &str, name: &NameKey) -> Result<Option<View>, Error> {
        let (at, absence) = (view_key(agent, name), self.absence());
        self.store("agent_record_view", move |store| {
            super::own_keys::all_named(store)?.map_err(Error::Backend)?;
            let view = get::<Shown>(store, spaces::AGENT_VIEWS, &at);
            // An error would keep the agent from changing the node and from forgetting it, for nothing writes a view
            // without reading it first. That another agent forgot the record is known without the value.
            let damaged = is_damaged(&view);
            if damaged && is_there(store, spaces::AGENT_BESIDE, &at)? {
                return Ok(Some(View {
                    shown: vec![],
                    graph_version: View::FORGOTTEN_BESIDE,
                }));
            }
            if damaged {
                absence.left_out("agent_record_view");
                return Ok(None);
            }
            let Some(v) = view? else {
                absence.may_lack("agent_record_view");
                return Ok(None);
            };
            let rows = hex::decode(&v.rows).map_err(|_| unreadable())?;
            let rows = rows.chunks(32).map(|r| {
                let row = Sha::try_from(r).map_err(|_| unreadable())?;
                Ok(RowId(row))
            });
            Ok(Some(View {
                shown: rows.collect::<Kept<_>>()?,
                graph_version: v.graph_version,
            }))
        })
        .await
    }

    async fn set_agent_record_view(
        &self,
        agent: &str,
        name: &NameKey,
        view: Option<&View>,
    ) -> Result<(), Error> {
        let at = view_key(agent, name);
        let beside = view.is_some_and(View::is_forgotten_beside);
        let shown = view.map(|v| Shown {
            rows: v.shown.iter().map(|r| hex::encode(r.0)).collect(),
            graph_version: v.graph_version,
        });
        self.statements("set_agent_record_view", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            match shown {
                Some(v) => batch.put(spaces::AGENT_VIEWS, at.clone(), encode(&v)?),
                None if is_there(store, spaces::AGENT_VIEWS, &at)? => {
                    batch.delete(spaces::AGENT_VIEWS, at.clone());
                }
                None => {}
            }
            match (beside, is_there(store, spaces::AGENT_BESIDE, &at)?) {
                (true, false) => batch.put(spaces::AGENT_BESIDE, at, vec![]),
                (false, true) => batch.delete(spaces::AGENT_BESIDE, at),
                _ => {}
            }
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn agent_records_forgotten_beside(&self, agent: &str) -> Result<Vec<NameKey>, Error> {
        let (agent, absence) = (hash(agent), self.absence());
        self.store("agent_records_forgotten_beside", move |store| {
            super::own_keys::all_named(store)?.map_err(Error::Backend)?;
            absence.may_lack("agent_records_forgotten_beside");
            let keys = under(store, spaces::AGENT_BESIDE, &agent)?;
            Ok(keys.iter().map(|k| sha_at(k, 32)).collect::<Kept<_>>()?)
        })
        .await
    }

    async fn agent_record_origin(&self, agent: &str) -> Result<Option<Heard>, Error> {
        let (agent, absence) = (hash(agent), self.absence());
        self.store("agent_record_origin", move |store| {
            let began = get::<Began>(store, spaces::AGENT_ORIGIN, &agent);
            if is_damaged(&began) {
                absence.left_out("agent_record_origin");
                return Ok(None);
            }
            let Some(b) = began? else {
                absence.may_lack("agent_record_origin");
                return Ok(None);
            };
            Ok(Some(Heard {
                origin: read(&b.origin, Origin::of_value)?,
                at_us: b.heard_us,
            }))
        })
        .await
    }

    async fn set_agent_record_origin(&self, agent: &str, heard: &Heard) -> Result<(), Error> {
        let at = hash(agent).to_vec();
        let began = Began {
            origin: hex_of(&heard.origin.value()),
            heard_us: heard.at_us,
        };
        self.statements("set_agent_record_origin", move |s| {
            let _alone = s.lock();
            Ok(keep(s.store, spaces::AGENT_ORIGIN, at, &began)?)
        })
        .await
    }

    async fn agent_record_feed(&self, agent: &str) -> Result<Option<StatementCursor>, Error> {
        let (agent, absence) = (hash(agent), self.absence());
        self.store("agent_record_feed", move |store| {
            let read_to = get::<ReadTo>(store, spaces::AGENT_FEED, &agent);
            if is_damaged(&read_to) {
                absence.left_out("agent_record_feed");
                return Ok(None);
            }
            let Some(r) = read_to? else {
                absence.may_lack("agent_record_feed");
                return Ok(None);
            };
            Ok(Some(StatementCursor {
                admitted_us: r.admitted_us,
                statement_id: sha(&r.statement)?,
            }))
        })
        .await
    }

    async fn set_agent_record_feed(&self, agent: &str, at: &StatementCursor) -> Result<(), Error> {
        let read_to = ReadTo {
            agent: agent.to_owned(),
            admitted_us: at.admitted_us,
            statement: hex::encode(at.statement_id),
        };
        self.statements("set_agent_record_feed", move |s| {
            let _alone = s.lock();
            let at = hash(&read_to.agent).to_vec();
            Ok(keep(s.store, spaces::AGENT_FEED, at, &read_to)?)
        })
        .await
    }

    async fn agent_record_readers(&self) -> Result<Vec<String>, Error> {
        let absence = self.absence();
        self.store("agent_record_readers", move |store| {
            absence.may_lack("agent_record_readers");
            let mut out = vec![];
            for k in under(store, spaces::AGENT_FEED, &[])? {
                let reads = get::<ReadTo>(store, spaces::AGENT_FEED, &k);
                if is_damaged(&reads) {
                    absence.left_out("agent_record_readers");
                }
                out.extend(before(reads)?.map(|r| r.agent));
            }
            out.sort();
            Ok::<_, Failed<Error>>(out)
        })
        .await
    }
}

#[cfg(all(test, feature = "cirisgraph"))]
#[path = "agent_tests.rs"]
mod tests;
