//! v63.8.0 -- **an agent's durable records and its graph**, the Engine's verbs
//! over [`crate::ask::agent_records`]. The nodes and edges the agent keeps are
//! records, and the graph tables show them: the agent reads its graph as
//! before, in every place it runs in. A record that is no node or edge has a
//! name of the host's own.
//!
//! WHO WRITES. The engine's own key, as the agent it is a key of. An engine
//! whose key signs as no agent, or as one nobody owns, writes no records; its
//! graph works as before and says so ([`AgentPut::reason`]).
//!
//! THE GRAPH SHOWS THE RECORDS. A node here is one of: written from the
//! versions of its record (then it follows them), or changed on this node
//! without a record (then it is left as it is until it is put again). The
//! host's one-time move of an existing graph is that: put every node it keeps
//! again.
//!
//! WHAT A NEW PLACE HAD. A place that is being set up writes a graph of its own
//! before it is one of the agent's: the first settings, an identity as new.
//! Those are later than what the agent keeps and say nothing of it. So nothing
//! of such a node stands against what the agent says; what the agent says
//! nothing of is added. Such a node is
//!
//! - one the host wrote before the agent's owner added the key, and puts now
//!   ([`Hand::is_from_before`]);
//! - one a new place makes while it has read nothing of the agent's, or not all
//!   yet ([`Hand::lacks`]). What it changes of a node it has is a change like
//!   any other;
//! - one of a home that starts again with the agent's own first key, whatever it
//!   did to it before it heard of the agent: it took itself for a new one
//!   ([`crate::ask::agent_records`]).
//!
//! A place that was an agent of its own has records of that agent, which nobody
//! reads now: the sync withdraws them ([`Records::leave_its_own`]), so that
//! what the agent is asked to forget does not go on in them.
//!
//! TWO PROCESSES ON ONE DATABASE have a key each, and until the agent's owner
//! adds one to the other they are two agents on one graph. Each keeps records of
//! its own. What one changes in the graph is, for the other, a change made here
//! without a record, and goes into its record when it puts the node again. What
//! one forgets is gone from the graph of both, so the other forgets it too
//! ([`lost_beside`]).
//!
//! A PLACE THAT IS TAKEN OUT of the agent goes on with the graph it had, as an
//! agent of its own. What it changes and forgets then is nothing the agent did:
//! if it is added again, it is as new as it was the first time.

use super::{BackendDispatch, Engine};
use crate::ask::agent_keys::{self, ContentKey, Reader};
use crate::ask::agent_record_notes::{self as notes, NameKey, Note, Origin, View, Writer};
use crate::ask::agent_records::{
    self as records, Hand, Lacks, NotReady, Record, RecordStore, Says, Standing, Versions,
};
use crate::ask::produce::Pen;
use crate::ask::wait_error;
use crate::federation::edition2::emit::Draft;
use crate::federation::edition2::ingest::StatementOutcome;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::Error;
use crate::graph::records::{
    canonical_edge_uuid, merge, DropEdge, EdgeContent, Item, NodeContent, KNOWING_NOTHING,
    WHILE_NEW,
};
use crate::graph::{EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService};
use crate::present::Key;
use chrono::{DateTime, Utc};

/// One write or one showing at a time: two writers of one record that read the
/// same versions would each write a version the other does not know.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A key of the agent's whose owner stated its content keys less than this ago
/// is given the records' keys only by the places that wrote them, those that
/// still write. After it, by any: such a place can be off.
const OTHERS_GIVE_AFTER_MS: u64 = records::NEW_FOR_MS;

/// The most pages of statements one sync reads.
const PAGES: usize = 8;
/// The most versions one sync looks at for keys they lack.
const GIVEN_AT_ONCE: u32 = 500;
/// The most versions one sync withdraws of what the place kept as an agent of
/// its own.
const LEFT_AT_ONCE: usize = 100;

/// Counts the rows [`Records::sign_and_put`] wrote.
static WRITTEN: std::sync::LazyLock<tokio::sync::watch::Sender<u64>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(0));

/// **A receiver whose value changes each time a row of an agent's records was
/// written by this process**, on any engine of it: by the host that keeps
/// something, or by a sync that gives a key. A row written straight to the store
/// waits for the mesh's next pass, so a host that runs the mesh wakes it on
/// this.
#[must_use]
pub fn agent_rows_written() -> tokio::sync::watch::Receiver<u64> {
    WRITTEN.subscribe()
}

/// Why a verb over the agent's records or its graph did not do it.
#[derive(Debug, thiserror::Error)]
pub enum AgentRecordsError {
    /// It has changed since the caller read it, here or in another place of the
    /// agent's: read it and write it again.
    #[error("agent_record_changed: {0}")]
    Changed(&'static str),
    /// This place cannot sign for the agent now, so it writes no record and
    /// takes none back.
    #[error("{}: this place writes no records of the agent's now", .0.token())]
    NotReady(NotReady),
    /// More than one row carries ([`records::RECORD_BYTES_MAX`]).
    #[error(
        "agent_record_too_large: a row carries {} bytes of a record",
        records::RECORD_BYTES_MAX
    )]
    TooLarge,
    /// A name that begins with `graph/`: those are of nodes and edges.
    #[error("agent_record_name: `graph/` names are the graph's own")]
    GraphsOwnName,
    /// The store of the records, or a wait.
    #[error(transparent)]
    Records(Box<Error>),
    /// The graph.
    #[error(transparent)]
    Graph(#[from] crate::graph::Error),
}

impl From<Error> for AgentRecordsError {
    fn from(e: Error) -> Self {
        Self::Records(Box::new(e))
    }
}

impl AgentRecordsError {
    /// Whether reading it and writing it again is what helps.
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        matches!(
            self,
            Self::Changed(_) | Self::Graph(crate::graph::Error::Conflict(_))
        )
    }
}

/// What became of a node or an edge the agent put.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AgentPut {
    /// The graph node's version now; 0 for an edge.
    pub version: i32,
    /// Whether a record says so: then it comes to every place the agent runs
    /// in. Else it is on this node only.
    pub recorded: bool,
    /// Why it is not recorded: `not_an_agent`, `agent_without_owner`,
    /// `key_record_ended` (the engine's key has to renew its record), `waiting`
    /// (who owns the agent cannot be told yet), `too_large`, `newer_form` (the
    /// record was written by a later version of this software), or
    /// `node_forgotten` (an edge of a node the agent has forgotten, which is
    /// not written at all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// A node of the agent's graph.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct GraphNodeAt {
    /// Its scope.
    pub scope: GraphScope,
    /// Its id in that scope.
    pub node_id: String,
}

/// What one [`Engine::agent_graph_sync`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct AgentSync {
    /// Why nothing was read; as [`AgentPut::reason`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_ready: Option<&'static str>,
    /// The agent whose records these are; `None` where nothing was read. A host
    /// that has not put the nodes it keeps as this agent does so now: the first
    /// time there is one, and when it is another than before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<Key>,
    /// The nodes this call wrote or deleted, also where something failed. A host
    /// that keeps what it read of one reads it again: no later call names it.
    pub nodes: Vec<GraphNodeAt>,
    /// Nodes and edges written from what came.
    pub shown: u64,
    /// Nodes and edges deleted: the agent forgot them, or an end of a key holds
    /// what it wrote of them no longer good.
    pub deleted: u64,
    /// Records written again by this place, whose last version no other place
    /// would go by ([`Versions::only_here`]).
    pub taken_over: u64,
    /// Versions this place let go because somebody else owned the agent when
    /// they were written, with what the graph had of them (`nodes` has those).
    /// More than none says that the agent has another owner now: what the host
    /// kept of the agent's outside these records is the former owner's too.
    pub of_another_owner: u64,
    /// Nodes changed on this node without a record, and left as they are.
    pub unrecorded: u64,
    /// Versions this node has no key for yet.
    pub sealed: u64,
    /// Keys of records given to the agent's other keys and its owner's devices.
    pub given: u64,
    /// The agent's keys that count now, this node's among them: one for each
    /// place it runs in. `None` where that is not known: nothing was read, or
    /// reading it failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub places: Option<u64>,
    /// Those of them the owner states no content keys for: they read nothing
    /// another place writes. `None` as `places`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyless: Option<u64>,
    /// Records that could not be dealt with, and steps after them that failed; a
    /// full sync tries them again.
    pub failed: u64,
    /// More is there to do: call again.
    pub more: bool,
}

impl AgentSync {
    /// What `done` came to. A failure is counted and said, and what this call
    /// wrote is told all the same.
    fn unless_failed<T>(&mut self, what: &str, done: Result<T, Error>) -> Option<T> {
        done.map_err(|e| {
            tracing::warn!(error = %e, "{what}");
            self.failed += 1;
        })
        .ok()
    }
}

/// What bringing the graph to one record came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Brought {
    /// Nothing to do: it is as the record says, or nothing can be told.
    AsItIs,
    Written,
    Deleted,
    TakenOver,
    /// Changed on this node without a record.
    Unrecorded,
}

macro_rules! on_graph {
    ($s:expr, $b:ident, $g:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                let $g = &crate::graph::sqlite::SqliteGraphBackend::new(arc.conn_handle());
                $e
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
                let $b = arc.as_ref();
                let $g = &crate::graph::sqlite::SqliteGraphBackend::new(arc.conn_handle());
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc.as_ref();
                let $g = $b;
                $e
            }
        }
    };
}

fn graphs_own(name: &str) -> Result<(), AgentRecordsError> {
    if name.starts_with("graph/") {
        return Err(AgentRecordsError::GraphsOwnName);
    }
    Ok(())
}

// --------------------------------------------------------------- the records

/// The keys the records' keys are given to.
struct Recipients {
    /// The agent's live keys, but for those in `keyless`.
    all: Vec<ContentKey>,
    /// Those with no content keys stated.
    keyless: Vec<Key>,
    /// The devices of the agent's owner. They write nothing.
    owners: Vec<Reader>,
    /// The agent.
    agent: Key,
    /// What was stated before this is stated a while ago
    /// ([`OTHERS_GIVE_AFTER_MS`]), POSIX ms.
    settled_before_ms: u64,
}

impl Recipients {
    /// Whether `writer` writes no more: its key speaks for the agent no longer,
    /// or lives in another store now.
    fn is_gone(&self, writer: &Writer) -> bool {
        match self.all.iter().find(|k| k.key == writer.key) {
            Some(k) => k.store() != writer.store,
            None => !self.keyless.contains(&writer.key),
        }
    }

    /// The keys the place `here` gives the keys of `writer`'s versions to: the
    /// agent's other keys, and its owner's devices.
    fn of(&self, writer: &Writer, here: &Writer) -> Vec<Reader> {
        let to_all = writer == here || self.is_gone(writer);
        let agents = self.all.iter().map(|k| Reader::of_agent(&self.agent, k));
        agents
            .chain(self.owners.iter().cloned())
            .filter(|r| to_all || r.key.stated_at_ms < self.settled_before_ms)
            .collect()
    }
}

/// A record as this place has it.
struct Looked {
    key: NameKey,
    /// What the graph shows of it; for another record, and for a node or edge
    /// that is forgotten, what this place went by when it last looked at it.
    view: Option<View>,
    versions: Versions,
}

impl Looked {
    /// Whether this place goes by what the record says now.
    fn is_current(&self) -> bool {
        let shown = self.view.as_ref().map(|v| &v.shown);
        shown == Some(&self.versions.gone_by()) && !self.is_forgotten_beside()
    }

    /// Whether another agent on this store forgot what the record is about, and
    /// this one has not yet.
    fn is_forgotten_beside(&self) -> bool {
        self.view.as_ref().is_some_and(View::is_forgotten_beside)
    }

    /// Whether the graph's node, where there is one, is as the record had it.
    fn is_followed_by(&self, node: Option<&GraphNode>) -> bool {
        match (node, &self.view) {
            (Some(n), Some(v)) => v.graph_version == n.version,
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// Whether the graph's node has to change for what the record says now.
    fn is_ahead_of(&self, node: Option<&GraphNode>) -> bool {
        match (self.versions.standing, node) {
            (Standing::Unknown, _) => false,
            (Standing::Counts, None) => true,
            (Standing::Counts, _) => self.is_followed_by(node) && !self.is_current(),
            (Standing::Forgotten | Standing::Void, None) => false,
            // Whatever was done to it here since the record said so. One this
            // place never had a record of goes too, unless it was written later.
            (Standing::Forgotten, Some(n)) => {
                let had_it = self.view.is_some() && !self.is_current();
                let written = n.updated_at.timestamp_millis();
                had_it || Some(written) <= self.versions.forgotten_at_ms()
            }
            // Only as the record had it.
            (Standing::Void, _) => self.view.is_some() && self.is_followed_by(node),
        }
    }
}

/// What this node knows of the record `name` of the agent the engine is a key
/// of, whether or not it can sign for it now.
async fn known<S: RecordStore>(engine: &Engine, store: &S, name: &str) -> Result<Versions, Error> {
    let Some(pen) = engine.own_pen_if_composite("agent_records").await? else {
        return Ok(Versions::default());
    };
    let key = records::name_key(store, &records::name_digest(&pen.iss, name)).await?;
    let view = store.agent_record_view(&pen.iss, &key).await?;
    let shown: &[RowId] = view.as_ref().map_or(&[], |v| &v.shown);
    let notes = store.agent_record_versions(&pen.iss, &key).await?;
    if !records::of_another_owner(store, &pen.iss, notes)
        .await?
        .is_empty()
    {
        // The next sync takes it out.
        return Ok(Versions::default());
    }
    records::read(store, &pen.iss, &key, shown).await
}

/// The door a row goes in by, its type closed off: whoever spawns a verb of
/// this module would have the compiler look through all of it.
type PutFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<StatementOutcome, Error>> + Send + 'a>,
>;

fn now_ms() -> u64 {
    u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0)
}

/// The agent's records on one store, and who writes them here.
struct Records<'a, S> {
    engine: &'a Engine,
    store: &'a S,
    hand: Hand,
    now_ms: u64,
}

impl<'a, S: RecordStore> Records<'a, S> {
    /// # Errors
    /// A wait where it cannot be told yet who the engine writes as; read
    /// failures.
    async fn open(engine: &'a Engine, store: &'a S) -> Result<Result<Self, NotReady>, Error> {
        let Some(pen) = engine.own_pen_if_composite("agent_records").await? else {
            return Ok(Err(NotReady::NotAnAgent));
        };
        let now_ms = now_ms();
        Ok(Hand::of(store, pen, now_ms).await?.map(|hand| Self {
            engine,
            store,
            hand,
            now_ms,
        }))
    }

    /// [`Self::open`], or the word for why not; that it cannot be told yet is
    /// one of them.
    async fn ready(engine: &'a Engine, store: &'a S) -> Result<Result<Self, &'static str>, Error> {
        match Self::open(engine, store).await {
            Ok(r) => Ok(r.map_err(NotReady::token)),
            Err(e) if e.is_wait() => Ok(Err("waiting")),
            Err(e) => Err(e),
        }
    }

    /// # Errors
    /// Where a record `name` is held here and this node cannot sign for the
    /// agent now: deleting it here alone would let it come back.
    async fn refuse_to_forget(
        engine: &Engine,
        store: &S,
        name: &str,
        why: NotReady,
    ) -> Result<(), AgentRecordsError> {
        if known(engine, store, name).await?.is_to_forget() {
            return Err(AgentRecordsError::NotReady(why));
        }
        Ok(())
    }

    fn agent(&self) -> &Key {
        self.hand.agent()
    }

    /// [`others_here`] beside the agent.
    async fn others_here(&self) -> Result<Vec<(Key, bool)>, Error> {
        others_here(self.store, Some(self.agent()), self.now_ms).await
    }

    async fn look(&self, name: &str) -> Result<Looked, Error> {
        let digest = records::name_digest(self.agent(), name);
        self.look_at(records::name_key(self.store, &digest).await?)
            .await
    }

    async fn look_at(&self, key: NameKey) -> Result<Looked, Error> {
        let view = self.store.agent_record_view(self.agent(), &key).await?;
        let shown: &[RowId] = view.as_ref().map_or(&[], |v| &v.shown);
        let mut versions = records::read(self.store, self.agent(), &key, shown).await?;
        self.hand.note_what_stays(self.store, &mut versions).await?;
        Ok(Looked {
            key,
            view,
            versions,
        })
    }

    async fn set_view(&self, key: &NameKey, view: Option<View>) -> Result<(), Error> {
        self.store
            .set_agent_record_view(self.agent(), key, view.as_ref())
            .await
    }

    async fn sign_and_put(&self, draft: &Draft) -> Result<RowId, Error> {
        let failed = |e: &dyn std::fmt::Display| Error::Backend(format!("agent_records: {e}"));
        let statement = self
            .engine
            .sign_draft(draft)
            .await
            .map_err(|e| failed(&e))?;
        let put: PutFuture<'_> = Box::pin(self.engine.put_edition2_statement(&statement, None));
        match put.await? {
            StatementOutcome::Row { row_id, .. } => {
                WRITTEN.send_modify(|n| *n = n.wrapping_add(1));
                Ok(row_id)
            }
            other => Err(failed(&format_args!("a row does not stand: {other:?}"))),
        }
    }

    async fn recipients(&self) -> Result<Recipients, Error> {
        let keys = agent_keys::content_keys_of_agent(self.store, self.agent(), self.now_ms)
            .await
            .map_err(|e| wait_error::federation_error(e, "ask:agent_records", "content keys"))?;
        let owners = agent_keys::devices_of_owner(self.store, self.agent())
            .await
            .map_err(|e| wait_error::federation_error(e, "ask:agent_records", "its owner"))?;
        Ok(Recipients {
            owners,
            agent: self.agent().clone(),
            settled_before_ms: self.now_ms.saturating_sub(OTHERS_GIVE_AFTER_MS),
            keyless: keys.keyless,
            all: keys.keys,
        })
    }

    /// Give the key of the version `note` to the agent's other keys and to its
    /// owner's devices that lack it; with `is_new`, one written just now, also to
    /// a device that has returned. How many were given it.
    async fn give(&self, note: &Note, to: &Recipients, is_new: bool) -> Result<u64, Error> {
        let mut keys = to.of(&note.by, &self.hand.writer);
        keys.retain(|r| is_new || !r.returned);
        let owed = self.hand.grants_owed(self.store, note, &keys, self.now_ms);
        let Some(owed) = owed.await? else {
            return Ok(0);
        };
        for grant in &owed {
            self.sign_and_put(grant).await?;
        }
        let set = records::digest_of_keys(keys.iter().filter(|r| !r.returned));
        self.store.agent_record_granted(&note.row, &set).await?;
        Ok(owed.len() as u64)
    }

    /// The next version of the record `at`. `None` for more than one row
    /// carries.
    async fn write(&self, says: &Says, at: &Looked) -> Result<Option<RowId>, Error> {
        let next = self
            .hand
            .version(self.store, says, &at.versions, self.now_ms);
        let Some(next) = next.await? else {
            return Ok(None);
        };
        records::keep_key(self.store, &next.address, &next.dek).await?;
        let row = self.sign_and_put(&next.draft).await?;
        let note = Note {
            row,
            name_key: at.key,
            name: match says {
                Says::Is(r) => Some(r.name.clone()),
                Says::Forgotten(_) => None,
            },
            by: self.hand.writer.clone(),
            seen: next.by.seen,
            origin: next.by.origin,
        };
        self.store.agent_record_note(self.agent(), &note).await?;
        // The version stands. A grant that fails is given by the next sync.
        let given = async { self.give(&note, &self.recipients().await?, true).await };
        if let Err(e) = given.await {
            tracing::warn!(error = %e, "a record's key is not given yet");
        }
        Ok(Some(row))
    }

    /// Withdraw the held versions `rows`; how many.
    async fn withdraw(&self, rows: &[RowId]) -> Result<u64, Error> {
        let mut n = 0;
        for row in rows {
            let it = self.hand.withdrawal(self.store, row, self.now_ms);
            if let Some(w) = it.await? {
                self.sign_and_put(&w).await?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// **Forget the record `name`**, which is `at`: say so, where it is not said
    /// yet, and withdraw every version held. In that order: what goes is then
    /// known to be forgotten wherever it goes. Whether it was said, and how
    /// many versions were withdrawn.
    async fn forget(&self, name: &str, at: &Looked) -> Result<(bool, u64), AgentRecordsError> {
        let says = at.versions.is_to_forget();
        if says {
            let of = records::name_digest(self.agent(), name);
            let row = self.write(&Says::Forgotten(of), at).await?;
            row.ok_or(AgentRecordsError::TooLarge)?;
        }
        Ok((says, self.withdraw(&at.versions.held()).await?))
    }

    /// **What this place kept as an agent of its own**, before its key was added
    /// to this one, is withdrawn under the key's own name, and its keys go. The
    /// graph has what it said, and the host puts that again as this agent's.
    /// Whether there is more of it.
    async fn leave_its_own(&self) -> Result<bool, Error> {
        if self.hand.is_first() {
            return Ok(false);
        }
        let own = &self.hand.writer.key;
        let mut kept = self.store.agent_records_noted(own).await?;
        // A forgetting has no content.
        kept.retain(|n| n.name.is_some());
        if kept.is_empty() {
            return Ok(false);
        }
        let pen = Pen {
            iss: own.clone(),
            ..self.hand.pen.clone()
        };
        // Without an owner of its own its rows go nowhere, and only the keys go.
        let itself = Hand::of(self.store, pen, self.now_ms).await?.ok();
        let itself = itself.map(|hand| Self {
            engine: self.engine,
            store: self.store,
            hand,
            now_ms: self.now_ms,
        });
        for n in kept.iter().take(LEFT_AT_ONCE) {
            let address = records::address_of(self.store, &n.row).await?;
            if let Some(itself) = &itself {
                itself.withdraw(&[n.row]).await?;
            }
            self.store
                .set_agent_record_view(own, &n.name_key, None)
                .await?;
            self.store
                .agent_record_gone(&n.row, address.as_ref())
                .await?;
        }
        Ok(kept.len() > LEFT_AT_ONCE)
    }

    /// Clear what was replaced a while ago ([`Versions::to_clear`]), and what
    /// is left here of it.
    async fn clear(&self, at: &Looked) -> Result<(), Error> {
        let due = at.versions.to_clear(&self.hand.writer.key, self.now_ms);
        if due.is_empty() {
            return Ok(());
        }
        self.withdraw(&due).await?;
        records::settle(self.store, &self.look_at(at.key).await?.versions, false).await
    }

    /// What the rows that came since the last time changed; everything with
    /// `full`, or where nothing was read before. The second is where the next
    /// time goes on, to keep once the changes are dealt with; the third,
    /// whether more is there to read.
    async fn changes(
        &self,
        full: bool,
    ) -> Result<(records::Changes, StatementCursor, bool), Error> {
        let mut changes = records::Changes::default();
        let kept = self.store.agent_record_feed(self.agent()).await?;
        let now_us = i64::try_from(self.now_ms).unwrap_or(0) * 1000;
        let mut at = match kept {
            Some(at) => notes::go_on_from(at, S::LATE_US),
            None => StatementCursor {
                admitted_us: now_us,
                statement_id: [0; 32],
            },
        };
        let whose = agent_keys::decided_by(self.store, self.agent())
            .await
            .map_err(|e| wait_error::federation_error(e.into(), "ask:agent_records", "its keys"))?;
        let mut more = false;
        for _ in 0..PAGES {
            let (page, end, full_page) = records::next_page(self.store, &at).await?;
            records::changes_in(self.store, self.agent(), &whose, &page, &mut changes).await?;
            at = end;
            more = full_page;
            if !more {
                break;
            }
        }
        changes.standing |= full || kept.is_none();
        if changes.standing {
            records::all_records(self.store, self.agent(), &mut changes).await?;
        }
        for key in self
            .store
            .agent_records_forgotten_beside(self.agent())
            .await?
        {
            changes.records.entry(key).or_default();
        }
        let end = notes::read_up_to(at, kept, now_us, S::LATE_US);
        Ok((changes, end, more))
    }

    /// Give the agent's other keys what they lack, at most [`GIVEN_AT_ONCE`]
    /// versions; how many keys were given, and whether more may be owed.
    async fn give_owed(&self, to: &Recipients) -> Result<(u64, bool), Error> {
        let (mut given, mut left) = (0, GIVEN_AT_ONCE);
        for writer in self.store.agent_record_writers(self.agent()).await? {
            let keys = to.of(&writer, &self.hand.writer);
            let set = records::digest_of_keys(keys.iter().filter(|r| !r.returned));
            let owed = self
                .store
                .agent_records_to_grant(self.agent(), &writer, &set, left)
                .await?;
            for note in &owed {
                let _one = ONE_AT_A_TIME.lock().await;
                given += self.give(note, to, false).await?;
            }
            left = left.saturating_sub(u32::try_from(owed.len()).unwrap_or(left));
            if left == 0 {
                return Ok((given, true));
            }
        }
        Ok((given, false))
    }
}

// ----------------------------------------------------------------- the graph

/// The versions that count of an edge's record; `None` where one is of a form
/// this software does not know.
fn said_of_edge(versions: &Versions) -> Option<Vec<EdgeContent>> {
    let heads = versions.heads.iter();
    heads.map(|v| EdgeContent::decode(&v.content)).collect()
}

/// The versions that count of a node's record, as [`said_of_edge`]; each as
/// what it counts for beside the others.
fn said_of_node(versions: &Versions) -> Option<Vec<NodeContent>> {
    let origin = versions.origin();
    let read = |v: &records::Version| {
        let said = NodeContent::decode(&v.content)?;
        if v.knew_nothing(origin) {
            return Some(said.counting_from(KNOWING_NOTHING));
        }
        Some(said)
    };
    versions.heads.iter().map(read).collect()
}

/// Write the node on this node only, as `cirisgraph_upsert_node` does.
async fn put_here<G: GraphService>(
    graph: &G,
    mut node: GraphNode,
    expected_version: i32,
    why: &'static str,
) -> Result<AgentPut, crate::graph::Error> {
    let version = expected_version + 1;
    node.version = version;
    graph.upsert_node(node, expected_version, false).await?;
    Ok(AgentPut {
        version,
        recorded: false,
        reason: Some(why),
    })
}

/// **The other agents this store has records of**, beside `agent` (`None`: one
/// that keeps no records), each with whether it is at work here. Two processes
/// on one database are two agents on one graph until their owner makes them one,
/// each with records of its own. And a device that was a place of an agent's
/// once has the graph it had then. Asked before anything is forgotten. One it
/// cannot be told of yet counts as at work: nothing is to come back of what a
/// person had forgotten, and nothing is to keep them from it.
///
/// # Errors
/// Read failures.
async fn others_here<S: RecordStore>(
    store: &S,
    agent: Option<&Key>,
    now_ms: u64,
) -> Result<Vec<(Key, bool)>, Error> {
    let mut out = Vec::new();
    for other in store.agent_record_readers().await? {
        if Some(&other) != agent {
            let at_work = match records::is_at_work(store, &other, now_ms).await {
                Err(e) if e.is_wait() => true,
                told => told?,
            };
            out.push((other, at_work));
        }
    }
    Ok(out)
}

/// **The graph of this store lost the `items`** to a forgetting of another
/// agent than `others` ([`others_here`]). One that is at work here forgets them
/// too: else its next look at everything would bring them back. Of one that is
/// not, nothing is forgotten: they are only shown here no more, until this
/// place is added to it again.
async fn lost_beside<S: RecordStore>(
    store: &S,
    others: &[(Key, bool)],
    items: &[String],
) -> Result<(), Error> {
    for (other, at_work) in others {
        for name in items {
            let digest = records::name_digest(other, name);
            let key = records::name_key(store, &digest).await?;
            let Some(mut view) = store.agent_record_view(other, &key).await? else {
                continue;
            };
            view.graph_version = View::FORGOTTEN_BESIDE;
            store
                .set_agent_record_view(other, &key, at_work.then_some(&view))
                .await?;
        }
    }
    Ok(())
}

/// The names of the node's record and of those of its edges, as the graph has
/// them.
async fn node_and_edges<G: GraphService>(
    graph: &G,
    scope: GraphScope,
    id: &str,
) -> Result<Vec<String>, crate::graph::Error> {
    let either = EdgeDirection::Both;
    let edges = graph.get_edges_for_node(id, scope, either, None).await?;
    let edges = edges.iter().map(|e| Item::edge(scope, &e.edge_id).name());
    let mut names: Vec<String> = edges.collect();
    names.push(Item::Node(scope, id.to_owned()).name());
    Ok(names)
}

/// The agent's records and its graph on one store.
struct Place<'a, S, G> {
    records: Records<'a, S>,
    graph: &'a G,
    /// Every record is looked at, not only what changed.
    full: bool,
}

impl<S: RecordStore, G: GraphService + DropEdge> Place<'_, S, G> {
    /// Whether this place writes again what no other place would go by: the one
    /// with the agent's first key, at once; another when it looks at
    /// everything, in case that one is gone.
    fn takes_over(&self, versions: &Versions) -> bool {
        !versions.only_here.is_empty() && (self.full || self.records.hand.is_first())
    }

    /// Withdraw what is left over of the record `at`, wherever it stands.
    async fn withdraw_left_over(&self, at: &Looked) -> Result<(), Error> {
        let rows = at.versions.left_over(self.full);
        self.records.withdraw(&rows).await.map(|_| ())
    }

    /// The record `at` is forgotten, and nothing here shows it: this place goes
    /// by that from now on. It says so again where that is its to do; whether
    /// it did.
    async fn go_by_forgetting(&self, at: &Looked) -> Result<bool, AgentRecordsError> {
        let mut shown = at.versions.gone_by();
        let again = at
            .versions
            .forgetting()
            .filter(|_| self.takes_over(&at.versions));
        if let Some(says) = &again {
            let row = self.records.write(says, at).await?;
            shown = vec![row.ok_or(AgentRecordsError::TooLarge)?];
        }
        if again.is_some() || !at.is_current() {
            let view = View {
                shown,
                graph_version: 0,
            };
            self.records.set_view(&at.key, Some(view)).await?;
        }
        Ok(again.is_some())
    }

    /// The record `at` says nothing of what the graph had by it, and the graph
    /// has it no more: what is left here of the record goes too.
    async fn let_go(&self, at: &Looked) -> Result<bool, AgentRecordsError> {
        let again = if at.versions.standing == Standing::Forgotten {
            self.go_by_forgetting(at).await?
        } else {
            if at.view.is_some() {
                self.records.set_view(&at.key, None).await?;
            }
            false
        };
        records::settle(self.records.store, &at.versions, true).await?;
        Ok(again)
    }

    /// Write the graph's node from `content`, which the versions `from` say.
    /// The node's version.
    async fn show_node(
        &self,
        at: (GraphScope, &str),
        content: &NodeContent,
        from: Vec<RowId>,
        key: &NameKey,
        before: Option<&GraphNode>,
    ) -> Result<i32, AgentRecordsError> {
        let had = before.map_or(0, |n| n.version);
        let version = had + 1;
        let node = content.node(at.0, at.1, version)?;
        self.graph.upsert_node(node, had, true).await?;
        let view = View {
            shown: from,
            graph_version: version,
        };
        self.records.set_view(key, Some(view)).await?;
        Ok(version)
    }

    /// Delete the graph's node, with its edges. The edges' own records are
    /// looked at again.
    async fn delete_node(&self, scope: GraphScope, id: &str) -> Result<bool, AgentRecordsError> {
        let edges = self
            .graph
            .get_edges_for_node(id, scope, EdgeDirection::Both, None)
            .await?;
        let there = self.graph.delete_node(id, scope, true).await?;
        for e in edges {
            let id = canonical_edge_uuid(&e.edge_id);
            let name = Item::Edge(scope, id.clone()).name();
            let mut at = self.records.look(&name).await?;
            if at.view.take().is_some() {
                self.records.set_view(&at.key, None).await?;
            }
            self.bring_edge(scope, &id, &name, at).await?;
        }
        Ok(there)
    }

    /// **Bring the graph's node to what its record says.**
    async fn bring_node(
        &self,
        scope: GraphScope,
        id: &str,
        name: &str,
        at: Looked,
    ) -> Result<Brought, AgentRecordsError> {
        let node = self.graph.get_node(id, scope).await?;
        self.withdraw_left_over(&at).await?;
        let ahead = at.is_ahead_of(node.as_ref());
        match at.versions.standing {
            Standing::Unknown => {
                let nothing = at.view.is_none();
                records::settle(self.records.store, &at.versions, nothing).await?;
                return Ok(Brought::AsItIs);
            }
            Standing::Forgotten | Standing::Void => {
                let (mut lost, mut others) = (Vec::new(), Vec::new());
                if ahead && at.versions.standing == Standing::Forgotten {
                    lost = node_and_edges(self.graph, scope, id).await?;
                    others = self.records.others_here().await?;
                }
                let deleted = ahead && self.delete_node(scope, id).await?;
                lost_beside(self.records.store, &others, &lost).await?;
                let again = self.let_go(&at).await?;
                return Ok(match (deleted, again) {
                    (true, _) => Brought::Deleted,
                    (false, true) => Brought::TakenOver,
                    (false, false) => Brought::AsItIs,
                });
            }
            Standing::Counts => {}
        }
        records::settle(self.records.store, &at.versions, false).await?;
        if !at.is_followed_by(node.as_ref()) {
            return Ok(Brought::Unrecorded);
        }
        let take = self.takes_over(&at.versions);
        if !ahead && !take {
            return Ok(Brought::AsItIs);
        }
        let Some(content) = said_of_node(&at.versions).and_then(|c| merge(&c)) else {
            return Ok(Brought::AsItIs);
        };
        let mut from = at.versions.head_ids();
        if take {
            from = vec![self.write_version(name, content.encode()?, &at).await?];
        }
        match (&at.view, ahead) {
            // The same node, by another version.
            (Some(v), false) => {
                let view = View {
                    shown: from,
                    graph_version: v.graph_version,
                };
                self.records.set_view(&at.key, Some(view)).await?;
            }
            _ => {
                self.show_node((scope, id), &content, from, &at.key, node.as_ref())
                    .await?;
            }
        }
        Ok(if take {
            Brought::TakenOver
        } else {
            Brought::Written
        })
    }

    /// **What the agent kept under another owner goes from this place** (see
    /// [`crate::ask::agent_records`]): of `kept`, those versions, with their
    /// keys and names, and the graph's nodes and edges that were written from
    /// them, whatever was changed of those here since. Nothing is withdrawn.
    /// The nodes that went; and how many versions did. Asked with the one-at-a-time
    /// lock held.
    async fn leave_another_owners(
        &self,
        kept: Vec<Note>,
    ) -> Result<(Vec<GraphNodeAt>, u64), AgentRecordsError> {
        let (store, agent) = (self.records.store, self.records.agent());
        let theirs = records::of_another_owner(store, agent, kept).await?;
        let mut by_record: std::collections::BTreeMap<NameKey, Vec<Note>> =
            std::collections::BTreeMap::new();
        for n in theirs {
            by_record.entry(n.name_key).or_default().push(n);
        }
        // Edges before nodes: a node that goes has its edges looked at again.
        let mut nodes = Vec::new();
        let mut last = Vec::new();
        let mut gone = 0;
        for (key, notes) in by_record {
            let named = notes.iter().find_map(|n| n.name.as_deref());
            let item = named.and_then(Item::of_name);
            if let Some(Item::Node(scope, id)) = item {
                last.push((key, notes, scope, id));
                continue;
            }
            let shown = self.is_shown(&key, &notes).await?;
            if let Some(Item::Edge(_, id)) = item.filter(|_| shown) {
                self.graph.drop_edge(&id).await?;
            }
            gone += self.let_versions_go(&key, &notes, shown).await?;
        }
        for (key, notes, scope, id) in last {
            let shown = self.is_shown(&key, &notes).await?;
            if shown && self.delete_node(scope, &id).await? {
                nodes.push(GraphNodeAt { scope, node_id: id });
            }
            gone += self.let_versions_go(&key, &notes, shown).await?;
        }
        Ok((nodes, gone))
    }

    /// Whether what this place goes by of the record `key` is one of `notes`.
    async fn is_shown(&self, key: &NameKey, notes: &[Note]) -> Result<bool, Error> {
        let view = self
            .records
            .store
            .agent_record_view(self.records.agent(), key);
        let view = view.await?;
        Ok(view.is_some_and(|v| notes.iter().any(|n| v.shown.contains(&n.row))))
    }

    /// The keys and names of the versions `notes` of the record `key` go, and
    /// with `shown` what this place goes by. How many.
    async fn let_versions_go(
        &self,
        key: &NameKey,
        notes: &[Note],
        shown: bool,
    ) -> Result<u64, Error> {
        if shown {
            self.records.set_view(key, None).await?;
        }
        let store = self.records.store;
        for n in notes {
            let address = records::address_of(store, &n.row).await?;
            store.agent_record_gone(&n.row, address.as_ref()).await?;
        }
        Ok(notes.len() as u64)
    }

    /// [`Self::leave_another_owners`] of the one record `name`, before a verb
    /// reads it: the owner can have changed since the last sync.
    async fn leave_if_another_owners(&self, name: &str) -> Result<(), AgentRecordsError> {
        let (store, agent) = (self.records.store, self.records.agent());
        let digest = records::name_digest(agent, name);
        let key = records::name_key(store, &digest).await?;
        let kept = store.agent_record_versions(agent, &key).await?;
        self.leave_another_owners(kept).await.map(|_| ())
    }

    /// The next version of the record `at`, with this content.
    async fn write_version(
        &self,
        name: &str,
        content: Vec<u8>,
        at: &Looked,
    ) -> Result<RowId, AgentRecordsError> {
        let record = Record {
            name: name.to_owned(),
            content,
        };
        let row = self.records.write(&Says::Is(record), at).await?;
        row.ok_or(AgentRecordsError::TooLarge)
    }

    /// Whether the agent forgot the node, and has not written it again.
    async fn node_forgotten(&self, scope: GraphScope, id: &str) -> Result<bool, AgentRecordsError> {
        let name = Item::Node(scope, id.to_owned()).name();
        let node = self.records.look(&name).await?;
        Ok(node.versions.standing == Standing::Forgotten
            && self.graph.get_node(id, scope).await?.is_none())
    }

    /// **Bring the graph's edge to what its record says.** An edge of a node
    /// the agent forgot is forgotten with it, wherever it was written. The
    /// node's record says so; the edge's versions are only withdrawn.
    async fn bring_edge(
        &self,
        scope: GraphScope,
        id: &str,
        name: &str,
        at: Looked,
    ) -> Result<Brought, AgentRecordsError> {
        self.withdraw_left_over(&at).await?;
        let deleted = if at.view.is_some() {
            Brought::Deleted
        } else {
            Brought::AsItIs
        };
        match at.versions.standing {
            Standing::Unknown if !at.versions.waiting.is_empty() => {
                return Ok(Brought::AsItIs);
            }
            // The agent has withdrawn it. An edge never changes, so that was
            // for its node; where another version is still to come after all,
            // that one shows it again.
            Standing::Unknown | Standing::Forgotten | Standing::Void => {
                self.graph.drop_edge(id).await?;
                self.let_go(&at).await?;
                return Ok(deleted);
            }
            Standing::Counts => {}
        }
        records::settle(self.records.store, &at.versions, false).await?;
        let (current, take) = (at.is_current(), self.takes_over(&at.versions));
        if current && !take {
            return Ok(Brought::AsItIs);
        }
        let Some(edge) = said_of_edge(&at.versions).and_then(EdgeContent::latest) else {
            return Ok(Brought::AsItIs);
        };
        for end in [&edge.from, &edge.to] {
            if self.node_forgotten(scope, end).await? {
                self.records.withdraw(&at.versions.held()).await?;
                self.graph.drop_edge(id).await?;
                self.let_go(&self.records.look(name).await?).await?;
                return Ok(Brought::Deleted);
            }
        }
        let mut shown = at.versions.head_ids();
        if take {
            shown = vec![self.write_version(name, edge.encode()?, &at).await?];
        }
        if !current {
            self.graph.drop_edge(id).await?;
            self.graph.upsert_edge(edge.edge(scope, id)?, true).await?;
        }
        let view = View {
            shown,
            graph_version: 0,
        };
        self.records.set_view(&at.key, Some(view)).await?;
        Ok(if take {
            Brought::TakenOver
        } else {
            Brought::Written
        })
    }

    /// A record the graph shows nothing of: one of the host's own, or one the
    /// agent forgot before this place had it. What this place goes by is noted.
    async fn bring_other(
        &self,
        name: Option<&str>,
        at: Looked,
    ) -> Result<Brought, AgentRecordsError> {
        self.withdraw_left_over(&at).await?;
        if at.versions.standing != Standing::Counts {
            // What is still to come is waited for.
            let waits = at.versions.standing == Standing::Unknown && at.view.is_some();
            let again = !waits && self.let_go(&at).await?;
            return Ok(if again {
                Brought::TakenOver
            } else {
                Brought::AsItIs
            });
        }
        records::settle(self.records.store, &at.versions, false).await?;
        let mut shown = at.versions.head_ids();
        // Of several only the host can say what they come to.
        let only = match &at.versions.heads[..] {
            [only] if self.takes_over(&at.versions) => name.map(|n| (n, only.content.clone())),
            _ => None,
        };
        let take = only.is_some();
        if let Some((name, content)) = only {
            shown = vec![self.write_version(name, content, &at).await?];
        }
        if take || !at.is_current() {
            let view = View {
                shown,
                graph_version: 0,
            };
            self.records.set_view(&at.key, Some(view)).await?;
        }
        Ok(if take {
            Brought::TakenOver
        } else {
            Brought::AsItIs
        })
    }

    /// Bring what the record found by `key` is about to what it says. The node
    /// that was written or deleted for it, where it is one's. What its versions
    /// say of where the agent's records began goes into `began`.
    async fn bring(
        &self,
        key: NameKey,
        began: &mut Option<Origin>,
    ) -> Result<(Brought, Option<GraphNodeAt>), AgentRecordsError> {
        let mut at = self.records.look_at(key).await?;
        if let Some(name) = at.versions.name.clone().filter(|_| at.versions.taken_away) {
            // The owner took it away. Said as a forgetting, it reaches what a
            // place writes that has not heard of it.
            self.records.forget(&name, &at).await?;
            at = self.records.look_at(key).await?;
        }
        *began = began.iter().copied().chain(at.versions.origin()).min();
        if self.full {
            self.records.clear(&at).await?;
        }
        let name = at.versions.name.clone();
        let item = name.as_deref().and_then(Item::of_name);
        if let Some(item) = item.filter(|_| at.is_forgotten_beside()) {
            self.forget_too(&item, &at).await?;
            let node = match item {
                Item::Node(scope, node_id) => Some(GraphNodeAt { scope, node_id }),
                Item::Edge(..) => None,
            };
            return Ok((Brought::Deleted, node));
        }
        let brought = match name.as_deref().map(|n| (n, Item::of_name(n))) {
            Some((n, Some(Item::Node(scope, node_id)))) => {
                let brought = self.bring_node(scope, &node_id, n, at).await?;
                let changed = !matches!(brought, Brought::AsItIs | Brought::Unrecorded);
                return Ok((brought, changed.then_some(GraphNodeAt { scope, node_id })));
            }
            Some((n, Some(Item::Edge(scope, id)))) => self.bring_edge(scope, &id, n, at).await?,
            _ => self.bring_other(name.as_deref(), at).await?,
        };
        Ok((brought, None))
    }

    async fn put_node(
        &self,
        given: GraphNode,
        expected_version: i32,
    ) -> Result<AgentPut, AgentRecordsError> {
        let (scope, id) = (given.scope, given.node_id.clone());
        let name = Item::Node(scope, id.clone()).name();
        self.leave_if_another_owners(&name).await?;
        let node = self.graph.get_node(&id, scope).await?;
        if node.as_ref().map_or(0, |n| n.version) != expected_version {
            return Err(AgentRecordsError::Changed("the node, since it was read"));
        }
        let mut at = self.records.look(&name).await?;
        if at.is_forgotten_beside() {
            self.forget_too(&Item::Node(scope, id.clone()), &at).await?;
            if node.is_some() {
                return Err(AgentRecordsError::Changed("the node, for its record"));
            }
            at = self.records.look(&name).await?;
        }
        if at.is_ahead_of(node.as_ref()) {
            self.bring_node(scope, &id, &name, at).await?;
            return Err(AgentRecordsError::Changed(
                "the node, in another place of the agent's",
            ));
        }
        self.record_node(given, node, &name, &at).await
    }

    /// Another agent on this store forgot what the record `at` is about, and the
    /// graph lost it then: this one forgets it too, an edge with its node. A
    /// node that was made again since is a new one.
    async fn forget_too(&self, item: &Item, at: &Looked) -> Result<(), AgentRecordsError> {
        let name = item.name();
        let node = match item {
            Item::Edge(..) => {
                self.records.withdraw(&at.versions.held()).await?;
                None
            }
            Item::Node(scope, id) => {
                self.records.forget(&name, at).await?;
                self.graph.get_node(id, *scope).await?
            }
        };
        self.let_go(&self.records.look(&name).await?).await?;
        if let Some(n) = node {
            let at = self.records.look(&name).await?;
            self.record_node(n.clone(), Some(n), &name, &at).await?;
        }
        Ok(())
    }

    /// Write the node `given` over `node`, which the graph has, and into the
    /// record `at`, which has nothing the graph lacks.
    async fn record_node(
        &self,
        given: GraphNode,
        node: Option<GraphNode>,
        name: &str,
        at: &Looked,
    ) -> Result<AgentPut, AgentRecordsError> {
        let (scope, id) = (given.scope, given.node_id.clone());
        let had = node.as_ref().map_or(0, |n| n.version);
        let Some(said) = said_of_node(&at.versions) else {
            return Ok(put_here(self.graph, given, had, "newer_form").await?);
        };
        let now = i64::try_from(self.records.now_ms).unwrap_or(i64::MAX);
        let now = DateTime::from_timestamp_millis(now).unwrap_or(DateTime::<Utc>::MAX_UTC);
        let written_us = node.as_ref().map(|n| n.updated_at.timestamp_micros());
        let from_before = written_us.is_some_and(|us| self.records.hand.is_from_before(us));
        // What the node given is an edit of: what the record says, where the
        // graph's node was written from that and only changed here since, as
        // this agent; else the graph's node.
        let of_record = at.is_current() && (!from_before || at.is_followed_by(node.as_ref()));
        let mut next = NodeContent::of(&given, now)?;
        let said = merge(&said);
        match (&said, &node) {
            (Some(before), Some(_)) if of_record => next = next.edited_from(before),
            (_, Some(n)) => {
                let mut had = NodeContent::of(n, now)?;
                if from_before {
                    had = had.counting_from(KNOWING_NOTHING);
                }
                next = next.edited_from(&had);
            }
            // The agent may have it already.
            _ => match self.records.hand.lacks(self.records.now_ms) {
                Lacks::Everything => next = next.counting_from(KNOWING_NOTHING),
                Lacks::Some => next = next.counting_from(WHILE_NEW),
                Lacks::Nothing => {}
            },
        }
        if let Some(other) = said.as_ref().filter(|_| !of_record) {
            next = next.beside(other);
        }
        let recorded = |version| AgentPut {
            version,
            recorded: true,
            reason: None,
        };
        let heads = at.versions.head_ids();
        let to = (scope, id.as_str());
        let settled = heads.len() == 1 && at.versions.only_here.is_empty();
        if settled && said.as_ref() == Some(&next) {
            // Nothing the record does not say already.
            let version = match &node {
                Some(n) if at.is_followed_by(Some(n)) => n.version,
                _ => {
                    self.show_node(to, &next, heads, &at.key, node.as_ref())
                        .await?
                }
            };
            return Ok(recorded(version));
        }
        let record = Record {
            name: name.to_owned(),
            content: next.encode()?,
        };
        let Some(row) = self.records.write(&Says::Is(record), at).await? else {
            return Ok(put_here(self.graph, given, had, "too_large").await?);
        };
        let version = self
            .show_node(to, &next, vec![row], &at.key, node.as_ref())
            .await?;
        self.records.clear(at).await?;
        Ok(recorded(version))
    }

    async fn put_edge(&self, given: GraphEdge) -> Result<AgentPut, AgentRecordsError> {
        let answer = |recorded, reason| AgentPut {
            version: 0,
            recorded,
            reason,
        };
        let (scope, id) = (given.scope, given.edge_id.clone());
        let name = Item::Edge(scope, id.clone()).name();
        self.leave_if_another_owners(&name).await?;
        for end in [&given.source_node_id, &given.target_node_id] {
            if self.node_forgotten(scope, end).await? {
                return Ok(answer(false, Some("node_forgotten")));
            }
        }
        let at = self.records.look(&name).await?;
        if at.versions.standing == Standing::Counts {
            // It has a record, and an edge never changes.
            self.bring_edge(scope, &id, &name, at).await?;
            return Ok(answer(true, None));
        }
        let record = Record {
            name,
            content: EdgeContent::of(&given).encode()?,
        };
        // The graph refuses an edge it cannot hold before a record is made.
        self.graph.drop_edge(&id).await?;
        self.graph.upsert_edge(given, false).await?;
        let Some(row) = self.records.write(&Says::Is(record), &at).await? else {
            return Ok(answer(false, Some("too_large")));
        };
        let view = View {
            shown: vec![row],
            graph_version: 0,
        };
        self.records.set_view(&at.key, Some(view)).await?;
        Ok(answer(true, None))
    }

    /// Write a record that is no node or edge, over exactly the versions
    /// `expect`.
    async fn put_other(
        &self,
        name: &str,
        content: &[u8],
        expect: &[RowId],
    ) -> Result<RowId, AgentRecordsError> {
        self.leave_if_another_owners(name).await?;
        let at = self.records.look(name).await?;
        let mut expect = expect.to_vec();
        expect.sort_unstable();
        if at.versions.head_ids() != expect {
            return Err(AgentRecordsError::Changed("the record, since it was read"));
        }
        let row = self.write_version(name, content.to_vec(), &at).await?;
        let view = View {
            shown: vec![row],
            graph_version: 0,
        };
        self.records.set_view(&at.key, Some(view)).await?;
        self.records.clear(&at).await?;
        Ok(row)
    }

    /// Forget a record that is no node or edge. Whether there was anything.
    async fn forget_other(&self, name: &str) -> Result<bool, AgentRecordsError> {
        self.leave_if_another_owners(name).await?;
        let at = self.records.look(name).await?;
        let (said, withdrawn) = self.records.forget(name, &at).await?;
        self.let_go(&self.records.look(name).await?).await?;
        Ok(said || withdrawn > 0)
    }

    /// The node's record says that it is forgotten, for its edges too: theirs
    /// are only withdrawn.
    async fn forget_node(&self, scope: GraphScope, id: &str) -> Result<bool, AgentRecordsError> {
        let others = self.records.others_here().await?;
        let all = node_and_edges(self.graph, scope, id).await?;
        let name = Item::Node(scope, id.to_owned()).name();
        for it in &all {
            self.leave_if_another_owners(it).await?;
        }
        let mut with_it: Vec<RowId> = Vec::new();
        for edge in all.iter().filter(|n| **n != name) {
            with_it.extend(self.records.look(edge).await?.versions.held());
        }
        let at = self.records.look(&name).await?;
        let (mut said, mut withdrawn) = self.records.forget(&name, &at).await?;
        if !with_it.is_empty() {
            if !said && at.versions.standing != Standing::Forgotten {
                // The node never was a record, and other places have its edges.
                let of = records::name_digest(self.records.agent(), &name);
                self.records.write(&Says::Forgotten(of), &at).await?;
                said = true;
            }
            withdrawn += self.records.withdraw(&with_it).await?;
        }
        let there = self.graph.delete_node(id, scope, true).await?;
        for name in &all {
            let at = self.records.look(name).await?;
            self.let_go(&at).await?;
        }
        lost_beside(self.records.store, &others, &all).await?;
        Ok(there || said || withdrawn > 0)
    }

    async fn sync(&self) -> Result<AgentSync, AgentRecordsError> {
        let (changes, at, mut more) = self.records.changes(self.full).await?;
        let mut out = AgentSync {
            sealed: changes.sealed,
            ..AgentSync::default()
        };
        if changes.standing {
            // Before anything is shown, written again or given.
            let _one = ONE_AT_A_TIME.lock().await;
            let kept = self.records.store;
            let kept = kept.agent_records_noted(self.records.agent()).await?;
            (out.nodes, out.of_another_owner) = self.leave_another_owners(kept).await?;
        }
        // Nodes before edges: an edge asks after its nodes.
        let is_edge = |(_, name): &(&NameKey, &Option<String>)| {
            let item = name.as_deref().and_then(Item::of_name);
            matches!(item, Some(Item::Edge(..)))
        };
        let (edges, rest): (Vec<_>, Vec<_>) = changes.records.iter().partition(is_edge);
        let mut began = None;
        for (key, name) in rest.into_iter().chain(edges) {
            let _one = ONE_AT_A_TIME.lock().await;
            let brought = match self.bring(*key, &mut began).await {
                Ok((brought, node)) => {
                    out.nodes.extend(node);
                    brought
                }
                Err(e) => {
                    tracing::warn!(error = %e, "a record of the agent's is not shown");
                    out.failed += 1;
                    // The graph may have been changed before it failed.
                    let item = name.as_deref().and_then(Item::of_name);
                    if let Some(Item::Node(scope, node_id)) = item {
                        out.nodes.push(GraphNodeAt { scope, node_id });
                    }
                    continue;
                }
            };
            match brought {
                Brought::AsItIs => {}
                Brought::Written => out.shown += 1,
                Brought::Deleted => out.deleted += 1,
                Brought::TakenOver => out.taken_over += 1,
                Brought::Unrecorded => out.unrecorded += 1,
            }
        }
        // The graph is written. What comes now may fail, and is tried again by a
        // later call; what was written is told by this one or never.
        let (store, agent) = (self.records.store, self.records.agent());
        out.agent = Some(agent.clone());
        let heard = match began {
            Some(origin) => {
                let _one = ONE_AT_A_TIME.lock().await;
                let hand = &self.records.hand;
                hand.hear(store, origin, self.records.now_ms).await
            }
            None => Ok(()),
        };
        let read = match heard {
            Ok(()) => store.set_agent_record_feed(agent, &at).await,
            Err(e) => Err(e),
        };
        // Else the next call reads the same again: not at once.
        let read = out.unless_failed("how far the agent's rows are read is not noted", read);
        more &= read.is_some();
        let left = self.records.leave_its_own().await;
        let left = out.unless_failed("what this place kept as itself is not withdrawn", left);
        more |= left.unwrap_or(false);
        let to = self.records.recipients().await;
        if let Some(to) = out.unless_failed("the agent's keys are not read", to) {
            out.places = Some((to.all.len() + to.keyless.len()) as u64);
            out.keyless = Some(to.keyless.len() as u64);
            let given = self.records.give_owed(&to).await;
            let given =
                out.unless_failed("the agent's records are not given to all its keys", given);
            if let Some((given, owed)) = given {
                out.given = given;
                more |= owed;
            }
        }
        out.more = more;
        Ok(out)
    }
}

// ----------------------------------------------------------------- the verbs

impl Engine {
    /// **Put a node the agent keeps** into its graph, and into its records: it
    /// comes to every place the agent runs in. As `cirisgraph_upsert_node` with
    /// its `expected_version`: the version the caller read, 0 for a new node.
    /// An attribute that is missing is taken away.
    ///
    /// Where no record can be made the node is written on this node only, and
    /// [`AgentPut::reason`] says why.
    ///
    /// # Errors
    /// `Conflict` where the node has changed since it was read, here or in
    /// another place (the graph then has the change): read it and put it again.
    pub async fn agent_graph_put_node(
        &self,
        node: GraphNode,
        expected_version: i32,
    ) -> Result<AgentPut, AgentRecordsError> {
        let _one = ONE_AT_A_TIME.lock().await;
        on_graph!(self, store, graph => match Records::ready(self, store).await? {
            Ok(records) => {
                let place = Place { records, graph, full: false };
                Box::pin(place.put_node(node, expected_version)).await
            }
            Err(why) => Ok(put_here(graph, node, expected_version, why).await?),
        })
    }

    /// **Put an edge between nodes the agent keeps**, into its graph and its
    /// records. An edge that has a record never changes: it stays as it is.
    ///
    /// Its id becomes a UUID, the same in every place and in either kind of
    /// store: one that is none already is mapped to one, as
    /// `run_legacy_graph_migration` does. An edge the graph has by the id given
    /// is moved to that.
    ///
    /// # Errors
    /// As the graph's own `upsert_edge`; a failure to write the record.
    pub async fn agent_graph_put_edge(
        &self,
        mut edge: GraphEdge,
    ) -> Result<AgentPut, AgentRecordsError> {
        let id = canonical_edge_uuid(&edge.edge_id);
        let given = std::mem::replace(&mut edge.edge_id, id.clone());
        let _one = ONE_AT_A_TIME.lock().await;
        on_graph!(self, store, graph => {
            let put = match Records::ready(self, store).await? {
                Ok(records) => {
                    let place = Place { records, graph, full: false };
                    Box::pin(place.put_edge(edge)).await?
                }
                Err(why) => {
                    graph.upsert_edge(edge, false).await?;
                    AgentPut { version: 0, recorded: false, reason: Some(why) }
                }
            };
            if given != id {
                graph.drop_edge(&given).await?;
            }
            Ok(put)
        })
    }

    /// **Forget a node**, its edges and every version of their records: the
    /// content goes from every place the agent runs in, with whatever was
    /// written of the node without knowing. Whether there was anything. A node
    /// another place wrote and this one has not heard of is not forgotten by
    /// it.
    ///
    /// # Errors
    /// A failure to withdraw or to delete, and `InvalidArgument` where the node
    /// has a record and this place cannot sign for the agent now: then it is
    /// not all gone, and the caller asks again.
    pub async fn agent_graph_forget_node(
        &self,
        node_id: &str,
        scope: GraphScope,
    ) -> Result<bool, AgentRecordsError> {
        let _one = ONE_AT_A_TIME.lock().await;
        on_graph!(self, store, graph => match Records::open(self, store).await? {
            Ok(records) => {
                let place = Place { records, graph, full: false };
                Box::pin(place.forget_node(scope, node_id)).await
            }
            Err(why) => {
                let name = Item::Node(scope, node_id.to_owned()).name();
                Records::refuse_to_forget(self, store, &name, why).await?;
                let others = others_here(store, None, now_ms()).await?;
                let all = node_and_edges(graph, scope, node_id).await?;
                let there = graph.delete_node(node_id, scope, true).await?;
                lost_beside(store, &others, &all).await?;
                Ok(there)
            }
        })
    }

    /// **Bring the agent's graph on this node to its records**: what other
    /// places wrote and forgot since the last call, and the keys of records
    /// other places lack. The host calls it when rows came in, or every few
    /// seconds, and again at once while [`AgentSync::more`] says so. With
    /// `full` it looks at every record: when the host starts, and some time
    /// after a call that had [`AgentSync::failed`].
    ///
    /// # Errors
    /// Read and write failures. Nothing is lost by one: the next call reads
    /// from the same place.
    pub async fn agent_graph_sync(&self, full: bool) -> Result<AgentSync, AgentRecordsError> {
        on_graph!(self, store, graph => match Records::ready(self, store).await? {
            Ok(records) => Box::pin(Place { records, graph, full }.sync()).await,
            Err(why) => Ok(AgentSync { not_ready: Some(why), ..AgentSync::default() }),
        })
    }

    /// **Write a record of the agent's that is no node or edge**
    /// ([`crate::ask::agent_records`]), over the versions that count, which
    /// must be exactly `expect` (what the caller read: none for a record that is
    /// new). The row.
    ///
    /// # Errors
    /// [`AgentRecordsError::Changed`] where other versions count here,
    /// [`AgentRecordsError::NotReady`], [`AgentRecordsError::TooLarge`],
    /// [`AgentRecordsError::GraphsOwnName`]; a wait where it cannot be told yet
    /// who the engine writes as.
    pub async fn agent_record_put(
        &self,
        name: &str,
        content: &[u8],
        expect: &[RowId],
    ) -> Result<RowId, AgentRecordsError> {
        graphs_own(name)?;
        let _one = ONE_AT_A_TIME.lock().await;
        on_graph!(self, store, graph => {
            let records = Records::open(self, store).await?;
            let records = records.map_err(AgentRecordsError::NotReady)?;
            let place = Place { records, graph, full: false };
            Box::pin(place.put_other(name, content, expect)).await
        })
    }

    /// **What this node knows of a record of the agent's**, as of the last
    /// [`Self::agent_graph_sync`]. Nothing where the engine writes as no agent.
    ///
    /// # Errors
    /// A wait where that cannot be told yet; read failures.
    pub async fn agent_record_read(&self, name: &str) -> Result<Versions, AgentRecordsError> {
        on_graph!(self, store, _graph => Ok(known(self, store, name).await?))
    }

    /// **Forget a record of the agent's that is no node or edge**: every version
    /// held is withdrawn, and its content goes from every place the agent runs
    /// in, with whatever was written of it without knowing. Whether there was
    /// anything.
    ///
    /// # Errors
    /// [`AgentRecordsError::NotReady`], [`AgentRecordsError::GraphsOwnName`];
    /// a wait where it cannot be told yet who the engine writes as.
    pub async fn agent_record_forget(&self, name: &str) -> Result<bool, AgentRecordsError> {
        graphs_own(name)?;
        let _one = ONE_AT_A_TIME.lock().await;
        on_graph!(self, store, graph => {
            let records = Records::open(self, store).await?;
            let records = records.map_err(AgentRecordsError::NotReady)?;
            let place = Place { records, graph, full: false };
            Box::pin(place.forget_other(name)).await
        })
    }

    /// **What an agent of this engine's person keeps, for the person to read**:
    /// on a device of the agent's owner, or on the owner's first key. The
    /// records of `agent` this device holds and can open, by name, and how many
    /// versions it has no key for yet. Nothing is changed, and nothing of the
    /// reading is kept. Empty for an agent that is not theirs.
    ///
    /// It opens every version held of the agent's each time.
    ///
    /// # Errors
    /// A wait where it cannot be told yet whose a record is; read failures.
    pub async fn owner_agent_records(
        &self,
        agent: &str,
    ) -> Result<records::OwnersRecords, AgentRecordsError> {
        self.owners_records(agent, None).await
    }

    /// [`Self::owner_agent_records`] of the one record `name`.
    ///
    /// # Errors
    /// As [`Self::owner_agent_records`].
    pub async fn owner_agent_record_read(
        &self,
        agent: &str,
        name: &str,
    ) -> Result<Versions, AgentRecordsError> {
        let read = self.owners_records(agent, Some(name)).await?;
        Ok(read
            .records
            .into_iter()
            .next()
            .map(|r| r.1)
            .unwrap_or_default())
    }

    async fn owners_records(
        &self,
        agent: &str,
        name: Option<&str>,
    ) -> Result<records::OwnersRecords, AgentRecordsError> {
        let Some(pen) = self.own_pen_if_composite("owner_agent_records").await? else {
            return Ok(records::OwnersRecords::default());
        };
        let agent = agent.to_owned();
        on_graph!(self, store, _graph => {
            Ok(Box::pin(records::owners_records(store, &agent, &pen.iss, name)).await?)
        })
    }

    /// **The owner takes away what their agent keeps under `name`** (CC 2.4.1.1
    /// rule 5): every version held here is withdrawn, and each place of the
    /// agent's forgets the record with its next sync, with whatever another
    /// place wrote of it meanwhile. How many versions were withdrawn. The owner
    /// changes nothing the agent keeps: they read it, and take it away.
    ///
    /// # Errors
    /// As [`Self::owner_agent_records`]; a failure to withdraw: then not all is
    /// gone, and the caller asks again.
    pub async fn owner_agent_record_withdraw(
        &self,
        agent: &str,
        name: &str,
    ) -> Result<u64, AgentRecordsError> {
        let versions = self.owner_agent_record_read(agent, name).await?;
        let Some(pen) = self.own_pen_if_composite("owner_agent_records").await? else {
            return Ok(0);
        };
        let drafts = on_graph!(self, store, _graph => {
            Ok::<_, AgentRecordsError>(
                records::owners_withdrawals(store, &pen, &versions, now_ms()).await?,
            )
        })?;
        for draft in &drafts {
            let failed = |e: &dyn std::fmt::Display| Error::Backend(format!("agent_records: {e}"));
            let statement = self.sign_draft(draft).await.map_err(|e| failed(&e))?;
            let put: PutFuture<'_> = Box::pin(self.put_edition2_statement(&statement, None));
            put.await?;
        }
        Ok(drafts.len() as u64)
    }
}
