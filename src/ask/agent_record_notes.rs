//! v63.8.0 -- **what this node has read of an agent's durable records**
//! (`local_agent_records`, `local_agent_record_views`,
//! `local_agent_record_origins`, `local_agent_record_feed`, V319). Local to the
//! node: never a row of the federation, never replicated. A record's name is inside its sealed bytes
//! ([`super::agent_records`]); it is kept here once it has been opened, so the
//! versions of a record are found without opening every row again.

use crate::federation::edition2::emit::sorted_map;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::Error;
use crate::present::Key;
use ciris_verify_core::cde::{self, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// What the versions of one record are found by: a digest of its name.
pub(crate) type NameKey = [u8; 32];

/// **A store the agent keeps its records in**, by the content keys it made when
/// it was new: the first bytes of a digest of them. The owner states those keys
/// for the agent's key that lives there, so every place can tell which store a
/// key lives in now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StoreMark([u8; 8]);

impl StoreMark {
    /// The store with these content keys (base64).
    pub(crate) fn of(x25519: &str, ml_kem_768: &str) -> Self {
        let digest = Sha256::digest(format!("ciris:agent-store:v1 {x25519} {ml_kem_768}"));
        let mut mark = [0; 8];
        mark.copy_from_slice(&digest[..8]);
        Self(mark)
    }

    pub(crate) fn value(&self) -> Value {
        Value::Bytes(self.0.to_vec())
    }

    pub(crate) fn of_value(v: &Value) -> Option<Self> {
        v.as_bytes()?.try_into().ok().map(Self)
    }
}

/// **Who writes versions**: a key of the agent's in one store. Where the key
/// comes to another store (its home was started over, or was given another
/// database) it is another writer: it has read nothing of what it wrote before.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Writer {
    pub(crate) key: Key,
    pub(crate) store: StoreMark,
}

/// **Where the agent's records began**, as far as who says it knew: the store of
/// the agent's first key that wrote the first of them, and when that was, POSIX
/// ms. Of two that are said the earlier is it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Origin {
    pub(crate) since_ms: u64,
    pub(crate) store: StoreMark,
}

impl Origin {
    pub(crate) fn value(&self) -> Value {
        Value::Array(vec![Value::Uint(self.since_ms), self.store.value()])
    }

    pub(crate) fn of_value(v: &Value) -> Option<Self> {
        let [since, store] = v.as_array()? else {
            return None;
        };
        Some(Self {
            since_ms: since.as_u64()?,
            store: StoreMark::of_value(store)?,
        })
    }
}

/// An [`Origin`], and since when this node knows it, by its own clock (µs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Heard {
    pub(crate) origin: Origin,
    pub(crate) at_us: i64,
}

/// **How far a place had read what each writer wrote of a record** (a version
/// vector): of each the number of its last version there. The numbers of one
/// writer only go up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Seen(BTreeMap<Writer, u64>);

impl Seen {
    /// The number of the last version of `writer`'s; 0 for none.
    pub(crate) fn of(&self, writer: &Writer) -> u64 {
        self.0.get(writer).copied().unwrap_or(0)
    }

    /// What `other` had read is read too.
    pub(crate) fn join(&mut self, other: &Self) {
        for (writer, n) in &other.0 {
            let mine = self.0.entry(writer.clone()).or_default();
            *mine = (*mine).max(*n);
        }
    }

    /// The next version of `writer`'s, written at `now_ms`, is counted in. Its
    /// number is that time where the clock has not gone back: a place that was
    /// brought back from a copy of its store numbers on from there.
    pub(crate) fn count_in(&mut self, writer: &Writer, now_ms: u64) {
        let last = self.0.entry(writer.clone()).or_default();
        *last = last.saturating_add(1).max(now_ms);
    }

    /// Of two of which one had read the other, that one's is more.
    pub(crate) fn total(&self) -> u128 {
        self.0.values().map(|n| u128::from(*n)).sum()
    }

    /// A map of keys to maps of stores to numbers.
    pub(crate) fn value(&self) -> Value {
        let mut of_keys: BTreeMap<&Key, Vec<(Value, Value)>> = BTreeMap::new();
        for (w, n) in &self.0 {
            let numbers = of_keys.entry(&w.key).or_default();
            numbers.push((w.store.value(), Value::Uint(*n)));
        }
        let entry = |(k, numbers): (&Key, _)| (Value::Text(k.clone()), sorted_map(numbers));
        sorted_map(of_keys.into_iter().map(entry).collect())
    }

    pub(crate) fn of_value(v: &Value) -> Option<Self> {
        let mut seen = BTreeMap::new();
        for (key, numbers) in v.as_map()? {
            for (store, n) in numbers.as_map()? {
                let writer = Writer {
                    key: key.as_text()?.to_owned(),
                    store: StoreMark::of_value(store)?,
                };
                seen.insert(writer, n.as_u64()?);
            }
        }
        Some(Self(seen))
    }
}

/// One version of a record this node has opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Note {
    /// The `file:v1` row.
    pub(crate) row: RowId,
    /// Which record it is a version of.
    pub(crate) name_key: NameKey,
    /// The record's name; `None` for a version that says the agent forgot it.
    pub(crate) name: Option<String>,
    /// Who wrote it.
    pub(crate) by: Writer,
    /// How far its writer had read the record, this version counted in.
    pub(crate) seen: Seen,
    /// Where the agent's records began, as far as its writer knew.
    pub(crate) origin: Option<Origin>,
}

impl Note {
    /// Its number among those of its writer.
    pub(crate) fn number(&self) -> u64 {
        self.seen.of(&self.by)
    }

    /// Whether whoever wrote this version had read `other`. A writer had read
    /// all it wrote before; of two versions of one writer and one number (a
    /// home that was copied, and runs twice) one had read the other in every
    /// place.
    pub(crate) fn had_read(&self, other: &Self) -> bool {
        let read = self.seen.of(&other.by);
        let same = self.by == other.by;
        read > other.number() || (read == other.number() && (!same || self.row > other.row))
    }
}

/// What the agent's graph on this node shows of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct View {
    /// The versions it was written from, in order.
    pub(crate) shown: Vec<RowId>,
    /// The graph node's own version then, or [`View::FORGOTTEN_BESIDE`].
    pub(crate) graph_version: i32,
}

impl View {
    /// Another agent forgot what the record is about, and the graph the two
    /// share lost it: this one still has to forget it.
    pub(crate) const FORGOTTEN_BESIDE: i32 = -1;

    pub(crate) fn is_forgotten_beside(&self) -> bool {
        self.graph_version == Self::FORGOTTEN_BESIDE
    }
}

/// How old the last statement read is, in microseconds, when nothing lands
/// behind it any more, however far apart the clocks are of the processes that
/// write to one store.
const SETTLED_US: i64 = 60_000_000;

/// The statement id of a reading's end that is not settled.
const OPEN: [u8; 32] = [0; 32];

/// Where to go on from the end that was kept, `late_us` being the store's
/// [`AgentRecordNotes::LATE_US`].
pub(crate) fn go_on_from(kept: StatementCursor, late_us: i64) -> StatementCursor {
    if late_us == 0 || kept.statement_id != OPEN {
        return kept;
    }
    StatementCursor {
        admitted_us: kept.admitted_us.saturating_sub(late_us),
        statement_id: OPEN,
    }
}

/// The end to keep of a reading that went on from `kept` at `now_us` and came
/// to `end`.
pub(crate) fn read_up_to(
    end: StatementCursor,
    kept: Option<StatementCursor>,
    now_us: i64,
    late_us: i64,
) -> StatementCursor {
    // Nothing read is no way back.
    let end = kept.map_or(end, |k| k.max(end));
    if late_us == 0 || now_us.saturating_sub(end.admitted_us) >= SETTLED_US {
        return end;
    }
    StatementCursor {
        statement_id: OPEN,
        ..end
    }
}

/// The store of the notes.
#[async_trait::async_trait]
pub(crate) trait AgentRecordNotes: Send + Sync {
    /// How far, in microseconds, a statement can still land BEHIND the newest
    /// one served: a reader of the feed goes back that far ([`go_on_from`]).
    /// None where writes are one after the other.
    const LATE_US: i64;
    /// Keep `note` (idempotent).
    async fn agent_record_note(&self, agent: &str, note: &Note) -> Result<(), Error>;
    /// The note of `row`.
    async fn agent_record_noted(&self, row: &RowId) -> Result<Option<Note>, Error>;
    /// The versions of one record.
    async fn agent_record_versions(&self, agent: &str, key: &NameKey) -> Result<Vec<Note>, Error>;
    /// The versions of every record of the agent's.
    async fn agent_records_noted(&self, agent: &str) -> Result<Vec<Note>, Error>;
    /// The note of the version `row` goes, and the key of its bytes where their
    /// `address` is known.
    async fn agent_record_gone(&self, row: &RowId, address: Option<&[u8; 32]>)
        -> Result<(), Error>;
    /// Who wrote the versions noted here.
    async fn agent_record_writers(&self, agent: &str) -> Result<Vec<Writer>, Error>;
    /// The versions by `writer` whose key this node has not seen given to every
    /// key of `set`. At most `limit`.
    async fn agent_records_to_grant(
        &self,
        agent: &str,
        writer: &Writer,
        set: &[u8; 32],
        limit: u32,
    ) -> Result<Vec<Note>, Error>;
    /// The key of `row` has been given to every key of `set`.
    async fn agent_record_granted(&self, row: &RowId, set: &[u8; 32]) -> Result<(), Error>;
    /// What the graph shows of a record.
    async fn agent_record_view(&self, agent: &str, key: &NameKey) -> Result<Option<View>, Error>;
    /// The graph shows this of it now; `None`: nothing.
    async fn set_agent_record_view(
        &self,
        agent: &str,
        key: &NameKey,
        view: Option<&View>,
    ) -> Result<(), Error>;
    /// The records with a view that [`View::is_forgotten_beside`].
    async fn agent_records_forgotten_beside(&self, agent: &str) -> Result<Vec<NameKey>, Error>;
    /// Where the agent's records began, as far as this node knows.
    async fn agent_record_origin(&self, agent: &str) -> Result<Option<Heard>, Error>;
    /// This node knows that they began there.
    async fn set_agent_record_origin(&self, agent: &str, heard: &Heard) -> Result<(), Error>;
    /// Where the reading of this node's statements goes on.
    async fn agent_record_feed(&self, agent: &str) -> Result<Option<StatementCursor>, Error>;
    /// The reading has come this far.
    async fn set_agent_record_feed(&self, agent: &str, at: &StatementCursor) -> Result<(), Error>;
    /// Every agent that reads this node's statements for its records.
    async fn agent_record_readers(&self) -> Result<Vec<Key>, Error>;
}

fn id32(bytes: &[u8], what: &str) -> Result<[u8; 32], Error> {
    <[u8; 32]>::try_from(bytes).map_err(|_| Error::Backend(format!("{what}: not 32 bytes")))
}

/// A value as its column holds it.
fn read_as<T>(bytes: &[u8], of: fn(&Value) -> Option<T>, what: &str) -> Result<T, Error> {
    let read = cde::decode(bytes).ok().as_ref().and_then(of);
    read.ok_or_else(|| Error::Backend(format!("{what}: not what is kept there")))
}

/// Who wrote a version, as the tables hold it: the key, and the store's mark.
type WriterParts = (String, Vec<u8>);

fn writer_of((key, store): WriterParts) -> Result<Writer, Error> {
    let store = <[u8; 8]>::try_from(store)
        .map_err(|_| Error::Backend("local_agent_records.store: not 8 bytes".into()))?;
    Ok(Writer {
        key,
        store: StoreMark(store),
    })
}

/// The columns of a note, in the order of [`Parts`].
macro_rules! notes_in {
    ($table:literal, $where:literal) => {
        concat!(
            "SELECT row_id, name_key, name, signer, store, seen, origin FROM ",
            $table,
            " WHERE ",
            $where
        )
    };
}

/// A note as the tables hold it.
struct Parts {
    row: Vec<u8>,
    name_key: Vec<u8>,
    name: Option<String>,
    by: WriterParts,
    seen: Vec<u8>,
    origin: Option<Vec<u8>>,
}

impl Parts {
    fn note(self) -> Result<Note, Error> {
        let origin = |o: Vec<u8>| read_as(&o, Origin::of_value, "local_agent_records.origin");
        Ok(Note {
            row: RowId(id32(&self.row, "local_agent_records.row_id")?),
            name_key: id32(&self.name_key, "local_agent_records.name_key")?,
            name: self.name,
            by: writer_of(self.by)?,
            seen: read_as(&self.seen, Seen::of_value, "local_agent_records.seen")?,
            origin: self.origin.map(origin).transpose()?,
        })
    }
}

fn heard_of((origin, at_us): (Vec<u8>, i64)) -> Result<Heard, Error> {
    Ok(Heard {
        origin: read_as(
            &origin,
            Origin::of_value,
            "local_agent_record_origins.origin",
        )?,
        at_us,
    })
}

fn view_of((shown, graph_version): (Vec<u8>, i32)) -> Result<View, Error> {
    let rows = shown.chunks(32);
    let rows = rows.map(|r| id32(r, "local_agent_record_views.shown").map(RowId));
    Ok(View {
        shown: rows.collect::<Result<_, _>>()?,
        graph_version,
    })
}

/// The rows a view was written from, one after another.
fn shown_bytes(v: &View) -> Vec<u8> {
    v.shown.iter().flat_map(|r| r.0).collect()
}

fn cursor_of((admitted_us, id): (i64, Vec<u8>)) -> Result<StatementCursor, Error> {
    Ok(StatementCursor {
        admitted_us,
        statement_id: id32(&id, "local_agent_record_feed.statement_id")?,
    })
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
    use rusqlite::{params, OptionalExtension as _, Params};

    fn failed(e: rusqlite::Error) -> Error {
        Error::Backend(format!("an agent's record notes: {e}"))
    }

    impl crate::store::sqlite::SqliteBackend {
        /// The notes `sql` answers.
        async fn notes_of<P>(&self, sql: &'static str, p: P) -> Result<Vec<Note>, Error>
        where
            P: Params + Send + 'static,
        {
            let found: Result<Vec<Parts>, rusqlite::Error> = self
                .read(move |c| {
                    c.prepare_cached(sql)?
                        .query_map(p, |r| {
                            Ok(Parts {
                                row: r.get(0)?,
                                name_key: r.get(1)?,
                                name: r.get(2)?,
                                by: (r.get(3)?, r.get(4)?),
                                seen: r.get(5)?,
                                origin: r.get(6)?,
                            })
                        })?
                        .collect()
                })
                .await;
            found
                .map_err(failed)?
                .into_iter()
                .map(Parts::note)
                .collect()
        }

        /// One statement that writes.
        async fn note_down<P>(&self, sql: &'static str, p: P) -> Result<(), Error>
        where
            P: Params + Send + 'static,
        {
            self.write(move |c| c.execute(sql, p).map(|_| ()))
                .await
                .map_err(failed)
        }
    }

    #[async_trait::async_trait]
    impl AgentRecordNotes for crate::store::sqlite::SqliteBackend {
        // Every write takes the store's one write transaction.
        const LATE_US: i64 = 0;

        async fn agent_record_note(&self, agent: &str, note: &Note) -> Result<(), Error> {
            let n = note.clone();
            self.note_down(
                "INSERT INTO local_agent_records \
                 (row_id, agent, name_key, name, signer, store, seen, origin) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(row_id) DO NOTHING",
                (
                    n.row.0,
                    agent.to_owned(),
                    n.name_key,
                    n.name,
                    n.by.key,
                    n.by.store.0,
                    cde::encode(&n.seen.value()),
                    n.origin.map(|o| cde::encode(&o.value())),
                ),
            )
            .await
        }

        async fn agent_record_noted(&self, row: &RowId) -> Result<Option<Note>, Error> {
            let sql = notes_in!("local_agent_records", "row_id = ?1");
            Ok(self.notes_of(sql, (row.0,)).await?.pop())
        }

        async fn agent_record_versions(
            &self,
            agent: &str,
            key: &NameKey,
        ) -> Result<Vec<Note>, Error> {
            let sql = notes_in!(
                "local_agent_records",
                "agent = ?1 AND name_key = ?2 ORDER BY row_id"
            );
            self.notes_of(sql, (agent.to_owned(), *key)).await
        }

        async fn agent_records_noted(&self, agent: &str) -> Result<Vec<Note>, Error> {
            let sql = notes_in!("local_agent_records", "agent = ?1 ORDER BY row_id");
            self.notes_of(sql, (agent.to_owned(),)).await
        }

        async fn agent_record_gone(
            &self,
            row: &RowId,
            address: Option<&[u8; 32]>,
        ) -> Result<(), Error> {
            let (id, address) = (row.0, address.copied());
            self.write_erasing(move |c| {
                c.execute(
                    "DELETE FROM federation_blob_key_grants \
                     WHERE at_rest_sha256 = ?1 AND recipient_key_id = ?2",
                    params![address, PERSIST_SELF_RECIPIENT],
                )?;
                c.execute(
                    "DELETE FROM local_agent_records WHERE row_id = ?1",
                    params![id],
                )
                .map(|_| ())
            })
            .await
            .map_err(failed)
        }

        async fn agent_record_writers(&self, agent: &str) -> Result<Vec<Writer>, Error> {
            let agent = agent.to_owned();
            let found: Result<Vec<WriterParts>, rusqlite::Error> = self
                .read(move |c| {
                    c.prepare_cached(
                        "SELECT DISTINCT signer, store FROM local_agent_records \
                         WHERE agent = ?1 ORDER BY signer, store",
                    )?
                    .query_map(params![agent], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect()
                })
                .await;
            found.map_err(failed)?.into_iter().map(writer_of).collect()
        }

        async fn agent_records_to_grant(
            &self,
            agent: &str,
            writer: &Writer,
            set: &[u8; 32],
            limit: u32,
        ) -> Result<Vec<Note>, Error> {
            let sql = notes_in!(
                "local_agent_records",
                "agent = ?1 AND signer = ?2 AND store = ?3 AND granted_to IS NOT ?4 \
                 ORDER BY row_id LIMIT ?5"
            );
            let by = writer.clone();
            let p = (agent.to_owned(), by.key, by.store.0, *set, limit);
            self.notes_of(sql, p).await
        }

        async fn agent_record_granted(&self, row: &RowId, set: &[u8; 32]) -> Result<(), Error> {
            self.note_down(
                "UPDATE local_agent_records SET granted_to = ?2 WHERE row_id = ?1",
                (row.0, *set),
            )
            .await
        }

        async fn agent_record_view(
            &self,
            agent: &str,
            key: &NameKey,
        ) -> Result<Option<View>, Error> {
            let (agent, key) = (agent.to_owned(), *key);
            self.read(move |c| {
                c.query_row(
                    "SELECT shown, graph_version FROM local_agent_record_views \
                     WHERE agent = ?1 AND name_key = ?2",
                    params![agent, key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            })
            .await
            .map_err(failed)?
            .map(view_of)
            .transpose()
        }

        async fn set_agent_record_view(
            &self,
            agent: &str,
            key: &NameKey,
            view: Option<&View>,
        ) -> Result<(), Error> {
            let agent = agent.to_owned();
            match view {
                Some(v) => {
                    self.note_down(
                        "INSERT INTO local_agent_record_views \
                         (agent, name_key, shown, graph_version) VALUES (?1, ?2, ?3, ?4) \
                         ON CONFLICT(agent, name_key) DO UPDATE SET shown = excluded.shown, \
                         graph_version = excluded.graph_version",
                        (agent, *key, shown_bytes(v), v.graph_version),
                    )
                    .await
                }
                None => {
                    self.note_down(
                        "DELETE FROM local_agent_record_views \
                         WHERE agent = ?1 AND name_key = ?2",
                        (agent, *key),
                    )
                    .await
                }
            }
        }

        async fn agent_records_forgotten_beside(&self, agent: &str) -> Result<Vec<NameKey>, Error> {
            let agent = agent.to_owned();
            let found: Result<Vec<Vec<u8>>, rusqlite::Error> = self
                .read(move |c| {
                    c.prepare_cached(
                        "SELECT name_key FROM local_agent_record_views \
                         WHERE agent = ?1 AND graph_version = ?2 ORDER BY name_key",
                    )?
                    .query_map(params![agent, View::FORGOTTEN_BESIDE], |r| r.get(0))?
                    .collect()
                })
                .await;
            let keys = found.map_err(failed)?;
            keys.iter()
                .map(|k| id32(k, "local_agent_record_views.name_key"))
                .collect()
        }

        async fn agent_record_origin(&self, agent: &str) -> Result<Option<Heard>, Error> {
            let agent = agent.to_owned();
            self.read(move |c| {
                c.query_row(
                    "SELECT origin, heard_us FROM local_agent_record_origins WHERE agent = ?1",
                    params![agent],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            })
            .await
            .map_err(failed)?
            .map(heard_of)
            .transpose()
        }

        async fn set_agent_record_origin(&self, agent: &str, heard: &Heard) -> Result<(), Error> {
            self.note_down(
                "INSERT INTO local_agent_record_origins (agent, origin, heard_us) \
                 VALUES (?1, ?2, ?3) ON CONFLICT(agent) DO UPDATE SET \
                 origin = excluded.origin, heard_us = excluded.heard_us",
                (
                    agent.to_owned(),
                    cde::encode(&heard.origin.value()),
                    heard.at_us,
                ),
            )
            .await
        }

        async fn agent_record_feed(&self, agent: &str) -> Result<Option<StatementCursor>, Error> {
            let agent = agent.to_owned();
            self.read(move |c| {
                c.query_row(
                    "SELECT admitted_us, statement_id FROM local_agent_record_feed \
                     WHERE agent = ?1",
                    params![agent],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            })
            .await
            .map_err(failed)?
            .map(cursor_of)
            .transpose()
        }

        async fn set_agent_record_feed(
            &self,
            agent: &str,
            at: &StatementCursor,
        ) -> Result<(), Error> {
            self.note_down(
                "INSERT INTO local_agent_record_feed (agent, admitted_us, statement_id) \
                 VALUES (?1, ?2, ?3) ON CONFLICT(agent) DO UPDATE SET \
                 admitted_us = excluded.admitted_us, statement_id = excluded.statement_id",
                (agent.to_owned(), at.admitted_us, at.statement_id),
            )
            .await
        }

        async fn agent_record_readers(&self) -> Result<Vec<Key>, Error> {
            let found: Result<Vec<Key>, rusqlite::Error> = self
                .read(|c| {
                    c.prepare_cached("SELECT agent FROM local_agent_record_feed ORDER BY agent")?
                        .query_map([], |r| r.get(0))?
                        .collect()
                })
                .await;
            found.map_err(failed)
        }
    }
}

#[cfg(feature = "postgres")]
mod postgres {
    use super::*;
    use crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
    use tokio_postgres::types::ToSql;
    use tokio_postgres::Row;

    type Params<'a> = &'a [&'a (dyn ToSql + Sync)];

    fn failed(e: tokio_postgres::Error) -> Error {
        Error::Backend(format!("an agent's record notes: {e}"))
    }

    impl crate::store::postgres::PostgresBackend {
        async fn note_rows(&self, sql: &str, p: Params<'_>) -> Result<Vec<Row>, Error> {
            let client = self
                .get_client()
                .await
                .map_err(|e| Error::Backend(format!("pool get: {e}")))?;
            client.query(sql, p).await.map_err(failed)
        }

        /// The notes `sql` answers.
        async fn notes_of(&self, sql: &str, p: Params<'_>) -> Result<Vec<Note>, Error> {
            let parts = |r: &Row| {
                Ok(Parts {
                    row: r.try_get(0)?,
                    name_key: r.try_get(1)?,
                    name: r.try_get(2)?,
                    by: (r.try_get(3)?, r.try_get(4)?),
                    seen: r.try_get(5)?,
                    origin: r.try_get(6)?,
                })
            };
            let rows = self.note_rows(sql, p).await?;
            rows.iter()
                .map(|r| parts(r).map_err(failed)?.note())
                .collect()
        }

        /// One statement that writes.
        async fn note_down(&self, sql: &str, p: Params<'_>) -> Result<(), Error> {
            self.note_rows(sql, p).await.map(|_| ())
        }
    }

    #[async_trait::async_trait]
    impl AgentRecordNotes for crate::store::postgres::PostgresBackend {
        // A position is taken inside a transaction that can commit after a
        // later one has.
        const LATE_US: i64 = 5_000_000;

        async fn agent_record_note(&self, agent: &str, note: &Note) -> Result<(), Error> {
            self.note_down(
                "INSERT INTO cirislens.local_agent_records \
                 (row_id, agent, name_key, name, signer, store, seen, origin) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (row_id) DO NOTHING",
                &[
                    &note.row.0.to_vec(),
                    &agent,
                    &note.name_key.to_vec(),
                    &note.name,
                    &note.by.key,
                    &note.by.store.0.to_vec(),
                    &cde::encode(&note.seen.value()),
                    &note.origin.map(|o| cde::encode(&o.value())),
                ],
            )
            .await
        }

        async fn agent_record_noted(&self, row: &RowId) -> Result<Option<Note>, Error> {
            let sql = notes_in!("cirislens.local_agent_records", "row_id = $1");
            Ok(self.notes_of(sql, &[&row.0.to_vec()]).await?.pop())
        }

        async fn agent_record_versions(
            &self,
            agent: &str,
            key: &NameKey,
        ) -> Result<Vec<Note>, Error> {
            let sql = notes_in!(
                "cirislens.local_agent_records",
                "agent = $1 AND name_key = $2 ORDER BY row_id"
            );
            self.notes_of(sql, &[&agent, &key.to_vec()]).await
        }

        async fn agent_records_noted(&self, agent: &str) -> Result<Vec<Note>, Error> {
            let sql = notes_in!(
                "cirislens.local_agent_records",
                "agent = $1 ORDER BY row_id"
            );
            self.notes_of(sql, &[&agent]).await
        }

        async fn agent_record_gone(
            &self,
            row: &RowId,
            address: Option<&[u8; 32]>,
        ) -> Result<(), Error> {
            self.note_down(
                "DELETE FROM cirislens.federation_blob_key_grants \
                 WHERE at_rest_sha256 = $1 AND recipient_key_id = $2",
                &[&address.map(|a| a.to_vec()), &PERSIST_SELF_RECIPIENT],
            )
            .await?;
            self.note_down(
                "DELETE FROM cirislens.local_agent_records WHERE row_id = $1",
                &[&row.0.to_vec()],
            )
            .await
        }

        async fn agent_record_writers(&self, agent: &str) -> Result<Vec<Writer>, Error> {
            let sql = "SELECT DISTINCT signer, store FROM cirislens.local_agent_records \
                       WHERE agent = $1 ORDER BY signer, store";
            let rows = self.note_rows(sql, &[&agent]).await?;
            rows.iter()
                .map(|r| writer_of((r.try_get(0).map_err(failed)?, r.try_get(1).map_err(failed)?)))
                .collect()
        }

        async fn agent_records_to_grant(
            &self,
            agent: &str,
            writer: &Writer,
            set: &[u8; 32],
            limit: u32,
        ) -> Result<Vec<Note>, Error> {
            let sql = notes_in!(
                "cirislens.local_agent_records",
                "agent = $1 AND signer = $2 AND store = $3 AND granted_to IS DISTINCT FROM $4 \
                 ORDER BY row_id LIMIT $5"
            );
            let (store, set, limit) = (writer.store.0.to_vec(), set.to_vec(), i64::from(limit));
            self.notes_of(sql, &[&agent, &writer.key, &store, &set, &limit])
                .await
        }

        async fn agent_record_granted(&self, row: &RowId, set: &[u8; 32]) -> Result<(), Error> {
            self.note_down(
                "UPDATE cirislens.local_agent_records SET granted_to = $2 WHERE row_id = $1",
                &[&row.0.to_vec(), &set.to_vec()],
            )
            .await
        }

        async fn agent_record_view(
            &self,
            agent: &str,
            key: &NameKey,
        ) -> Result<Option<View>, Error> {
            let sql = "SELECT shown, graph_version FROM cirislens.local_agent_record_views \
                       WHERE agent = $1 AND name_key = $2";
            let rows = self.note_rows(sql, &[&agent, &key.to_vec()]).await?;
            rows.first()
                .map(|r| view_of((r.try_get(0).map_err(failed)?, r.try_get(1).map_err(failed)?)))
                .transpose()
        }

        async fn set_agent_record_view(
            &self,
            agent: &str,
            key: &NameKey,
            view: Option<&View>,
        ) -> Result<(), Error> {
            match view {
                Some(v) => {
                    self.note_down(
                        "INSERT INTO cirislens.local_agent_record_views \
                         (agent, name_key, shown, graph_version) VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (agent, name_key) DO UPDATE SET shown = excluded.shown, \
                         graph_version = excluded.graph_version",
                        &[&agent, &key.to_vec(), &shown_bytes(v), &v.graph_version],
                    )
                    .await
                }
                None => {
                    self.note_down(
                        "DELETE FROM cirislens.local_agent_record_views \
                         WHERE agent = $1 AND name_key = $2",
                        &[&agent, &key.to_vec()],
                    )
                    .await
                }
            }
        }

        async fn agent_records_forgotten_beside(&self, agent: &str) -> Result<Vec<NameKey>, Error> {
            let sql = "SELECT name_key FROM cirislens.local_agent_record_views \
                       WHERE agent = $1 AND graph_version = $2 ORDER BY name_key";
            let rows = self
                .note_rows(sql, &[&agent, &View::FORGOTTEN_BESIDE])
                .await?;
            let key = |r: &Row| {
                let k: Vec<u8> = r.try_get(0).map_err(failed)?;
                id32(&k, "local_agent_record_views.name_key")
            };
            rows.iter().map(key).collect()
        }

        async fn agent_record_origin(&self, agent: &str) -> Result<Option<Heard>, Error> {
            let sql = "SELECT origin, heard_us FROM cirislens.local_agent_record_origins \
                       WHERE agent = $1";
            let rows = self.note_rows(sql, &[&agent]).await?;
            rows.first()
                .map(|r| heard_of((r.try_get(0).map_err(failed)?, r.try_get(1).map_err(failed)?)))
                .transpose()
        }

        async fn set_agent_record_origin(&self, agent: &str, heard: &Heard) -> Result<(), Error> {
            self.note_down(
                "INSERT INTO cirislens.local_agent_record_origins (agent, origin, heard_us) \
                 VALUES ($1, $2, $3) ON CONFLICT (agent) DO UPDATE SET \
                 origin = excluded.origin, heard_us = excluded.heard_us",
                &[&agent, &cde::encode(&heard.origin.value()), &heard.at_us],
            )
            .await
        }

        async fn agent_record_feed(&self, agent: &str) -> Result<Option<StatementCursor>, Error> {
            let sql = "SELECT admitted_us, statement_id FROM cirislens.local_agent_record_feed \
                       WHERE agent = $1";
            let rows = self.note_rows(sql, &[&agent]).await?;
            rows.first()
                .map(|r| cursor_of((r.try_get(0).map_err(failed)?, r.try_get(1).map_err(failed)?)))
                .transpose()
        }

        async fn set_agent_record_feed(
            &self,
            agent: &str,
            at: &StatementCursor,
        ) -> Result<(), Error> {
            self.note_down(
                "INSERT INTO cirislens.local_agent_record_feed \
                 (agent, admitted_us, statement_id) VALUES ($1, $2, $3) \
                 ON CONFLICT (agent) DO UPDATE SET admitted_us = excluded.admitted_us, \
                 statement_id = excluded.statement_id",
                &[&agent, &at.admitted_us, &at.statement_id.to_vec()],
            )
            .await
        }

        async fn agent_record_readers(&self) -> Result<Vec<Key>, Error> {
            let sql = "SELECT agent FROM cirislens.local_agent_record_feed ORDER BY agent";
            let rows = self.note_rows(sql, &[]).await?;
            rows.iter().map(|r| r.try_get(0).map_err(failed)).collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where statements can land behind the last one read, a reader goes back
    /// for them until none can; then it goes on after it, and reads nothing
    /// twice.
    #[test]
    fn a_reader_goes_back_until_nothing_lands_behind() {
        const LATE: i64 = 5_000_000;
        let at = |admitted_us, id| StatementCursor {
            admitted_us,
            statement_id: [id; 32],
        };
        let last = at(100_000_000, 7);
        for soon in [0, 1, SETTLED_US - 1] {
            let kept = read_up_to(last, None, last.admitted_us + soon, LATE);
            assert_eq!(go_on_from(kept, LATE), at(95_000_000, 0));
            // It goes back no further where the statement has gone meanwhile.
            let gone = go_on_from(kept, LATE);
            assert_eq!(
                read_up_to(gone, Some(kept), last.admitted_us + soon, LATE),
                kept
            );
        }
        let kept = read_up_to(last, None, last.admitted_us + SETTLED_US, LATE);
        assert_eq!(kept, last);
        assert_eq!(go_on_from(kept, LATE), last);
        // Another one comes, and it goes back again.
        let next = at(170_000_000, 1);
        let kept = read_up_to(next, Some(kept), next.admitted_us, LATE);
        assert_eq!(go_on_from(kept, LATE), at(165_000_000, 0));
        // Where writes are one after the other nothing lands behind.
        assert_eq!(go_on_from(read_up_to(last, None, 0, 0), 0), last);
    }

    /// The writer `name` says: its key, and after a `/` the number of its store.
    fn writer(name: &str) -> Writer {
        let (key, store) = name.split_once('/').unwrap_or((name, "0"));
        Writer {
            key: key.to_owned(),
            store: StoreMark([store.parse().expect("a number"); 8]),
        }
    }

    fn note(row: u8, by: &str, seen: &[(&str, u64)]) -> Note {
        Note {
            row: RowId([row; 32]),
            name_key: [0; 32],
            name: None,
            by: writer(by),
            seen: Seen(seen.iter().map(|(w, n)| (writer(w), *n)).collect()),
            origin: None,
        }
    }

    /// Of two versions the later has read the earlier, or neither the other.
    #[test]
    fn a_version_had_read_what_its_writer_had() {
        let first = note(1, "a", &[("a", 10)]);
        let next = note(2, "a", &[("a", 11)]);
        let over_first = note(3, "b", &[("a", 10), ("b", 5)]);
        let over_all = note(4, "a", &[("a", 12), ("b", 5)]);
        for (later, earlier) in [
            (&next, &first),
            (&over_first, &first),
            (&over_all, &first),
            (&over_all, &next),
            (&over_all, &over_first),
        ] {
            assert!(later.had_read(earlier), "{later:?} {earlier:?}");
            assert!(!earlier.had_read(later), "{earlier:?} {later:?}");
            assert!(later.seen.total() > earlier.seen.total());
        }
        assert!(!next.had_read(&over_first) && !over_first.had_read(&next));
    }

    /// A key that comes to an empty store has read nothing of what it wrote,
    /// however much later its numbers are.
    #[test]
    fn a_key_in_another_store_is_another_writer() {
        let before = note(1, "a", &[("a", 10)]);
        let again = note(2, "a/1", &[("a/1", 500)]);
        assert!(!again.had_read(&before) && !before.had_read(&again));
        let over_both = note(3, "a/1", &[("a", 10), ("a/1", 501)]);
        assert!(over_both.had_read(&before) && over_both.had_read(&again));
    }

    /// A home in two places that wrote one number twice: every place takes the
    /// same of the two for the later one.
    #[test]
    fn one_number_twice_is_put_in_order() {
        let (one, two) = (note(1, "a", &[("a", 10)]), note(2, "a", &[("a", 10)]));
        assert!(two.had_read(&one) && !one.had_read(&two));
    }

    #[test]
    fn numbers_go_up_whatever_the_clock_does() {
        let (a, b, mut seen) = (writer("a"), writer("b"), Seen::default());
        let mut last = 0;
        for now in [100, 100, 40, 200] {
            seen.count_in(&a, now);
            assert!(seen.of(&a) > last && seen.of(&a) >= now);
            last = seen.of(&a);
        }
        assert_eq!(seen.of(&b), 0);
        let mut both = note(1, "b", &[("a", 7), ("a/1", 8), ("b", 9)]).seen;
        both.join(&seen);
        let numbers = [&a, &writer("a/1"), &b].map(|w| both.of(w));
        assert_eq!(numbers, [last, 8, 9]);
        assert_eq!(Seen::of_value(&both.value()), Some(both));
    }

    #[test]
    fn the_earlier_origin_is_the_agents() {
        let origin = |since_ms, store: &str| Origin {
            since_ms,
            store: writer(store).store,
        };
        assert!(origin(5, "a/9") < origin(6, "a/1"));
        assert!(origin(5, "a/1") < origin(5, "a/9"));
        let it = origin(5, "a/1");
        assert_eq!(Origin::of_value(&it.value()), Some(it));
        for no in [
            Value::Uint(5),
            Value::Array(vec![Value::Uint(5)]),
            Value::Array(vec![Value::Uint(5), Value::Bytes(vec![1; 7])]),
        ] {
            assert_eq!(Origin::of_value(&no), None, "{no:?}");
        }
    }

    #[test]
    fn a_store_is_known_by_its_content_keys() {
        let it = StoreMark::of("x", "m");
        assert_eq!(it, StoreMark::of("x", "m"));
        assert_ne!(it, StoreMark::of("y", "m"));
        assert_ne!(it, StoreMark::of("x", "n"));
    }
}
