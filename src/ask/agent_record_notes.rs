//! v63.7.0 -- **what this node has read of an agent's durable records**
//! (`local_agent_records`, `local_agent_record_views`,
//! `local_agent_record_feed`, V318). Local to the node: never a row of the
//! federation, never replicated. A record's name is inside its sealed bytes
//! ([`super::agent_records`]); it is kept here once it has been opened, so the
//! versions of a record are found without opening every row again.

use crate::federation::edition2::emit::sorted_map;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::Error;
use crate::present::Key;
use ciris_verify_core::cde::{self, Value};
use std::collections::BTreeMap;

/// What the versions of one record are found by: a digest of its name.
pub(crate) type NameKey = [u8; 32];

/// **How far a place had read what each of the agent's keys wrote of a
/// record** (a version vector): of each key the number of its last version
/// there. The numbers of one key only go up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Seen(BTreeMap<Key, u64>);

impl Seen {
    /// The number of the last version of `key`'s; 0 for none.
    pub(crate) fn of(&self, key: &Key) -> u64 {
        self.0.get(key).copied().unwrap_or(0)
    }

    /// What `other` had read is read too.
    pub(crate) fn join(&mut self, other: &Self) {
        for (key, n) in &other.0 {
            let mine = self.0.entry(key.clone()).or_default();
            *mine = (*mine).max(*n);
        }
    }

    /// The next version of `key`'s, written at `now_ms`, is counted in. Its
    /// number is that time where the key's clock has not gone back: a place
    /// that lost what it had numbers on from there.
    pub(crate) fn count_in(&mut self, key: &Key, now_ms: u64) {
        let last = self.0.entry(key.clone()).or_default();
        *last = last.saturating_add(1).max(now_ms);
    }

    /// Of two of which one had read the other, that one's is more.
    pub(crate) fn total(&self) -> u128 {
        self.0.values().map(|n| u128::from(*n)).sum()
    }

    pub(crate) fn value(&self) -> Value {
        let entry = |(k, n): (&Key, &u64)| (Value::Text(k.clone()), Value::Uint(*n));
        sorted_map(self.0.iter().map(entry).collect())
    }

    pub(crate) fn of_value(v: &Value) -> Option<Self> {
        let entry = |(k, n): &(Value, Value)| Some((k.as_text()?.to_owned(), n.as_u64()?));
        v.as_map()?
            .iter()
            .map(entry)
            .collect::<Option<_>>()
            .map(Self)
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
    /// The key that signed it.
    pub(crate) signer: Key,
    /// How far its writer had read the record, this version counted in.
    pub(crate) seen: Seen,
}

impl Note {
    /// Its number among those of its key.
    pub(crate) fn number(&self) -> u64 {
        self.seen.of(&self.signer)
    }

    /// Whether whoever wrote this version had read `other`. A key had read all
    /// it wrote before; of two versions of one key and one number (a key in
    /// two places) one had read the other in every place.
    pub(crate) fn had_read(&self, other: &Self) -> bool {
        let read = self.seen.of(&other.signer);
        let same_key = self.signer == other.signer;
        read > other.number() || (read == other.number() && (!same_key || self.row > other.row))
    }
}

/// What the agent's graph on this node shows of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct View {
    /// The versions it was written from, in order.
    pub(crate) shown: Vec<RowId>,
    /// The graph node's own version then.
    pub(crate) graph_version: i32,
}

/// The store of the notes.
#[async_trait::async_trait]
pub(crate) trait AgentRecordNotes: Send + Sync {
    /// How far, in microseconds, a statement can still land BEHIND the newest
    /// one served: a reader of the feed goes back that far. None where writes
    /// are one after the other.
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
    /// The versions whose key this node has not seen given to every key of the
    /// set it goes by: `own` for those `signer` signed, `others` for the rest.
    /// At most `limit`.
    async fn agent_records_to_grant(
        &self,
        agent: &str,
        signer: &str,
        own: &[u8; 32],
        others: &[u8; 32],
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
    /// Where the reading of this node's statements goes on.
    async fn agent_record_feed(&self, agent: &str) -> Result<Option<StatementCursor>, Error>;
    /// The reading has come this far.
    async fn set_agent_record_feed(&self, agent: &str, at: &StatementCursor) -> Result<(), Error>;
}

fn id32(bytes: &[u8], what: &str) -> Result<[u8; 32], Error> {
    <[u8; 32]>::try_from(bytes).map_err(|_| Error::Backend(format!("{what}: not 32 bytes")))
}

/// A note as the tables hold it.
type Parts = (Vec<u8>, Vec<u8>, Option<String>, String, Vec<u8>);

fn note_of((row, name_key, name, signer, seen): Parts) -> Result<Note, Error> {
    let seen = cde::decode(&seen).ok().as_ref().and_then(Seen::of_value);
    Ok(Note {
        row: RowId(id32(&row, "local_agent_records.row_id")?),
        name_key: id32(&name_key, "local_agent_records.name_key")?,
        name,
        signer,
        seen: seen.ok_or_else(|| {
            Error::Backend("local_agent_records.seen: not a map of keys to numbers".into())
        })?,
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
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                        })?
                        .collect()
                })
                .await;
            found.map_err(failed)?.into_iter().map(note_of).collect()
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
            let seen = cde::encode(&n.seen.value());
            self.note_down(
                "INSERT INTO local_agent_records (row_id, agent, name_key, name, signer, seen) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(row_id) DO NOTHING",
                (
                    n.row.0,
                    agent.to_owned(),
                    n.name_key,
                    n.name,
                    n.signer,
                    seen,
                ),
            )
            .await
        }

        async fn agent_record_noted(&self, row: &RowId) -> Result<Option<Note>, Error> {
            let sql = "SELECT row_id, name_key, name, signer, seen FROM local_agent_records \
                       WHERE row_id = ?1";
            Ok(self.notes_of(sql, (row.0,)).await?.pop())
        }

        async fn agent_record_versions(
            &self,
            agent: &str,
            key: &NameKey,
        ) -> Result<Vec<Note>, Error> {
            let sql = "SELECT row_id, name_key, name, signer, seen FROM local_agent_records \
                       WHERE agent = ?1 AND name_key = ?2 ORDER BY row_id";
            self.notes_of(sql, (agent.to_owned(), *key)).await
        }

        async fn agent_records_noted(&self, agent: &str) -> Result<Vec<Note>, Error> {
            let sql = "SELECT row_id, name_key, name, signer, seen FROM local_agent_records \
                       WHERE agent = ?1 ORDER BY row_id";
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

        async fn agent_records_to_grant(
            &self,
            agent: &str,
            signer: &str,
            own: &[u8; 32],
            others: &[u8; 32],
            limit: u32,
        ) -> Result<Vec<Note>, Error> {
            let sql = "SELECT row_id, name_key, name, signer, seen FROM local_agent_records \
                       WHERE agent = ?1 \
                       AND granted_to IS NOT (CASE WHEN signer = ?2 THEN ?3 ELSE ?4 END) \
                       ORDER BY row_id LIMIT ?5";
            let p = (agent.to_owned(), signer.to_owned(), *own, *others, limit);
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
            self.note_rows(sql, p)
                .await?
                .iter()
                .map(|r| {
                    note_of((
                        r.try_get(0).map_err(failed)?,
                        r.try_get(1).map_err(failed)?,
                        r.try_get(2).map_err(failed)?,
                        r.try_get(3).map_err(failed)?,
                        r.try_get(4).map_err(failed)?,
                    ))
                })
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
                 (row_id, agent, name_key, name, signer, seen) \
                 VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (row_id) DO NOTHING",
                &[
                    &note.row.0.to_vec(),
                    &agent,
                    &note.name_key.to_vec(),
                    &note.name,
                    &note.signer,
                    &cde::encode(&note.seen.value()),
                ],
            )
            .await
        }

        async fn agent_record_noted(&self, row: &RowId) -> Result<Option<Note>, Error> {
            let sql =
                "SELECT row_id, name_key, name, signer, seen FROM cirislens.local_agent_records \
                       WHERE row_id = $1";
            Ok(self.notes_of(sql, &[&row.0.to_vec()]).await?.pop())
        }

        async fn agent_record_versions(
            &self,
            agent: &str,
            key: &NameKey,
        ) -> Result<Vec<Note>, Error> {
            let sql =
                "SELECT row_id, name_key, name, signer, seen FROM cirislens.local_agent_records \
                       WHERE agent = $1 AND name_key = $2 ORDER BY row_id";
            self.notes_of(sql, &[&agent, &key.to_vec()]).await
        }

        async fn agent_records_noted(&self, agent: &str) -> Result<Vec<Note>, Error> {
            let sql =
                "SELECT row_id, name_key, name, signer, seen FROM cirislens.local_agent_records \
                       WHERE agent = $1 ORDER BY row_id";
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

        async fn agent_records_to_grant(
            &self,
            agent: &str,
            signer: &str,
            own: &[u8; 32],
            others: &[u8; 32],
            limit: u32,
        ) -> Result<Vec<Note>, Error> {
            let sql =
                "SELECT row_id, name_key, name, signer, seen FROM cirislens.local_agent_records \
                       WHERE agent = $1 AND granted_to IS DISTINCT FROM \
                       (CASE WHEN signer = $2 THEN $3::bytea ELSE $4::bytea END) \
                       ORDER BY row_id LIMIT $5";
            let (own, others, limit) = (own.to_vec(), others.to_vec(), i64::from(limit));
            self.notes_of(sql, &[&agent, &signer, &own, &others, &limit])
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(row: u8, signer: &str, seen: &[(&str, u64)]) -> Note {
        let seen = seen.iter().map(|(k, n)| ((*k).to_owned(), *n));
        Note {
            row: RowId([row; 32]),
            name_key: [0; 32],
            name: None,
            signer: signer.into(),
            seen: Seen(seen.collect()),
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

    /// A key in two places that wrote one number twice: every place takes the
    /// same of the two for the later one.
    #[test]
    fn one_number_twice_is_put_in_order() {
        let (one, two) = (note(1, "a", &[("a", 10)]), note(2, "a", &[("a", 10)]));
        assert!(two.had_read(&one) && !one.had_read(&two));
    }

    #[test]
    fn numbers_go_up_whatever_the_clock_does() {
        let (a, mut seen) = ("a".to_owned(), Seen::default());
        let mut last = 0;
        for now in [100, 100, 40, 200] {
            seen.count_in(&a, now);
            assert!(seen.of(&a) > last && seen.of(&a) >= now);
            last = seen.of(&a);
        }
        assert_eq!(seen.of(&"b".to_owned()), 0);
        let mut both = note(1, "b", &[("a", 7), ("b", 9)]).seen;
        both.join(&seen);
        assert_eq!((both.of(&a), both.of(&"b".to_owned())), (last, 9));
        assert_eq!(Seen::of_value(&both.value()), Some(both));
    }
}
