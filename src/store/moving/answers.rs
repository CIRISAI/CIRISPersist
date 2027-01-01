//! **Every read of the store, asked of both stores before the change** (`design/ceg-store/step4/MOVE.md`, section 3).
//!
//! The comparison line by line goes through the new store's own encoders, so a mistake in one of them passes it. Here both stores are asked as Persist asks
//! them: each read about everything that it can be asked about, and once about something that neither store has. A difference stops the move, and names the read
//! and what it was asked about, never an answer.
//!
//! **What is not asked:** a read that writes in the old store, be it only that it was asked, for before the change nothing is written there. Their facts and bytes are
//! compared line by line. And what the host's own tables answer is no matter of the move.
//!
//! **What is asked a few times only:** a read that goes through a large part of the store at each call. Asked about everything it takes the square of the store, and a
//! phone would sit for hours. A walk over names (`Past`, `Over`) is asked from some [`FEW`] rows, and each step of a walk is a question that is asked about every row. Which
//! row states a digest is looked for in the bytes of all statements, and those are asked for one by one; so it is asked about some [`FEW`] digests.
//!
//! `every_read_is_asked_or_named` (`tests.rs`) holds this list to what the new store answers.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Display, Write as _};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;

use rusqlite::types::FromSql;
use rusqlite::Connection;
use sha2::{Digest as _, Sha256};

use super::old::Old;
use super::over::{At, Broken, Refused};
use crate::ask::agent_record_notes::AgentRecordNotes as _;
use crate::ask::removal_ack::RemovalAckStore as _;
use crate::ask::rows::decode_statement;
use crate::ask::tree_cache::TreeCacheStore as _;
use crate::federation::blob_admit::BlobFloorStore as _;
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::{placement_of, ROW_TYP};
use crate::federation::types::Revocation;
use crate::federation::{BlackholeRules as _, BlobStorage as _, FederationDirectory as _};
use crate::store::ceg::CegBackend;
use crate::store::sqlite::SqliteBackend;

type Id = [u8; 32];

/// So often a read is asked that goes through the store each time.
const FEW: usize = 24;
/// So many lines of a list are asked for at once.
const PAGE: u32 = 500;
/// As a thread of the host's blocking work has it.
const STACK: usize = 8 << 20;
/// An id that no store has.
const NOBODYS: Id = [0xa5; 32];
/// And a name.
const NO_NAME: &str = "nobody has this name";

/// What there is to ask about, from the old store. Each list ends with something that neither store has.
struct About {
    rows: Vec<Id>,
    statements: Vec<Id>,
    /// A row that is named, and the role.
    named: Vec<(Id, String)>,
    /// Where a walk begins.
    starts: Vec<Id>,
    rooms: Vec<Id>,
    types: Vec<String>,
    families: Vec<String>,
    /// A family with a `sub` in it.
    subs: Vec<(String, String)>,
    authors: Vec<(String, String)>,
    addresses: Vec<(String, String)>,
    /// Whoever signs, is spoken of or is spoken to.
    keys: Vec<String>,
    key_types: Vec<String>,
    /// The keys that were revoked, by the hash of the key.
    revoked: Vec<String>,
    /// The rows of which a stub is kept.
    stubs: Vec<String>,
    /// The hashes under which bytes can be: those of blobs, of their parts, of seals, and those that a tombstone names.
    bytes: Vec<Id>,
    streams: Vec<String>,
    /// Who was given the key of which bytes.
    grants: Vec<(Id, String)>,
    notices: Vec<String>,
    /// A plane and the name of a record in it.
    records: Vec<(String, String)>,
    accords: Vec<String>,
    nodes: Vec<String>,
    /// The rules under which a voice was proven.
    rules: Vec<String>,
    slots: Vec<String>,
    /// An agent, and one of its records.
    agents: Vec<String>,
    agents_records: Vec<(String, Id)>,
    /// An agent, and a set of keys that some of its records were given to.
    given: Vec<(String, Id)>,
    /// A node of the graph, and its scope. None where there is no content master: the new store would make one to answer, and there is no graph then.
    #[cfg(feature = "cirisgraph")]
    graph: Vec<(String, String)>,
    /// The ids of the certificates, their kids, and their pairs of a provider and a name there.
    #[cfg(feature = "cirislens_wa_cert")]
    certificates: [Vec<String>; 2],
    #[cfg(feature = "cirislens_wa_cert")]
    sign_ins: Vec<(String, String)>,
    #[cfg(feature = "cirislens_service_token_revocation")]
    tokens: Vec<String>,
    /// Those of them that stay behind with their edges.
    #[cfg(feature = "cirisgraph")]
    graph_left: std::collections::BTreeSet<(String, String)>,
}

/// A value that does not read is in a row that the host goes on without, for all rows were looked at before. Nobody can ask about it.
fn that_reads<T>(value: rusqlite::Result<T>) -> Option<rusqlite::Result<T>> {
    use rusqlite::Error::{FromSqlConversionFailure, InvalidColumnType, Utf8Error};
    let reads = !matches!(
        value,
        Err(FromSqlConversionFailure(..) | InvalidColumnType(..) | Utf8Error(..))
    );
    reads.then_some(value)
}

fn list<T: FromSql>(c: &Connection, sql: &str, nobodys: T) -> rusqlite::Result<Vec<T>> {
    let mut all: Vec<T> = c
        .prepare(sql)?
        .query_map([], |r| r.get(0))?
        .filter_map(that_reads)
        .collect::<Result<_, _>>()?;
    all.push(nobodys);
    Ok(all)
}

fn pairs<A: FromSql, B: FromSql>(
    c: &Connection,
    sql: &str,
    nobodys: (A, B),
) -> rusqlite::Result<Vec<(A, B)>> {
    let mut all: Vec<(A, B)> = c
        .prepare(sql)?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .filter_map(that_reads)
        .collect::<Result<_, _>>()?;
    all.push(nobodys);
    Ok(all)
}

/// So many of them, or one more, from all over the list and with its last, which neither store has.
fn some_of(all: &[Id], so_many: usize) -> Vec<Id> {
    let step = 1 + all.len().saturating_sub(1) / so_many;
    let (last, mut some) = (
        all.last(),
        all.iter().step_by(step).copied().collect::<Vec<_>>(),
    );
    if some.last() != last {
        some.extend(last);
    }
    some
}

impl About {
    fn of(c: &Connection) -> rusqlite::Result<Self> {
        let no_name = || NO_NAME.to_owned();
        let rows = list(
            c,
            // a row need not be held to be named by a record of this device
            "SELECT row_id FROM ceg_statements UNION SELECT named_row_id FROM ceg_row_names \
             UNION SELECT row_id FROM ceg_fold_state UNION SELECT edge_row_id FROM local_root_edges_carried \
             UNION SELECT request_id FROM local_removal_acks UNION SELECT row_id FROM local_agent_records",
            NOBODYS,
        )?;
        // the widest first: whoever is named most often, and whoever names most
        let mut starts: Vec<Id> = vec![];
        for of in ["named_row_id", "row_id"] {
            let sql = format!(
                "SELECT {of} FROM ceg_row_names GROUP BY {of} ORDER BY count(*) DESC, {of} LIMIT {}",
                FEW / 4
            );
            starts.extend(list(c, &sql, NOBODYS)?);
        }
        starts.extend(some_of(&rows, FEW / 2));
        Ok(Self {
            rows,
            starts,
            statements: list(c, "SELECT statement_id FROM ceg_statements", NOBODYS)?,
            named: pairs(
                c,
                "SELECT DISTINCT named_row_id, role FROM ceg_row_names",
                (NOBODYS, no_name()),
            )?,
            rooms: list(c, "SELECT DISTINCT group_id FROM ceg_room_rows", NOBODYS)?,
            types: list(
                c,
                "SELECT DISTINCT typ FROM ceg_statements WHERE typ IS NOT NULL",
                no_name(),
            )?,
            families: list(
                c,
                "SELECT DISTINCT family FROM ceg_statements WHERE family IS NOT NULL",
                no_name(),
            )?,
            subs: pairs(
                c,
                "SELECT DISTINCT family, sub FROM ceg_statements WHERE family IS NOT NULL AND sub IS NOT NULL",
                (no_name(), no_name()),
            )?,
            authors: pairs(
                c,
                "SELECT DISTINCT family, author FROM ceg_statements WHERE family IS NOT NULL AND author IS NOT NULL",
                (no_name(), no_name()),
            )?,
            addresses: pairs(
                c,
                "SELECT DISTINCT family, address FROM ceg_statements WHERE family IS NOT NULL AND address IS NOT NULL",
                (no_name(), no_name()),
            )?,
            keys: list(
                c,
                "SELECT iss FROM ceg_statements WHERE iss IS NOT NULL \
                 UNION SELECT sub FROM ceg_statements WHERE sub IS NOT NULL \
                 UNION SELECT author FROM ceg_statements WHERE author IS NOT NULL \
                 UNION SELECT recipient FROM ceg_statements WHERE recipient IS NOT NULL \
                 UNION SELECT identity_key_id FROM ceg_statements WHERE identity_key_id IS NOT NULL \
                 UNION SELECT occurrence_key_id FROM ceg_statements WHERE occurrence_key_id IS NOT NULL \
                 UNION SELECT key_id FROM federation_keys UNION SELECT revoked_key_id FROM federation_revocations",
                no_name(),
            )?,
            key_types: list(
                c,
                "SELECT DISTINCT identity_type FROM federation_keys",
                no_name(),
            )?,
            revoked: list(
                c,
                "SELECT DISTINCT revoked_key_sha256_ed25519_raw FROM federation_revocations \
                 WHERE revoked_key_sha256_ed25519_raw IS NOT NULL",
                hex::encode(NOBODYS),
            )?,
            stubs: list(
                c,
                "SELECT row_id FROM purge_row_stubs",
                hex::encode(NOBODYS),
            )?,
            bytes: list(
                c,
                "SELECT sha256 FROM federation_blobs \
                 UNION SELECT manifest_sha256 FROM federation_dag_chunks UNION SELECT chunk_sha256 FROM federation_dag_chunks \
                 UNION SELECT root_sha256 FROM federation_manifest_children UNION SELECT child_sha256 FROM federation_manifest_children \
                 UNION SELECT chunk_sha FROM federation_stream_chunks UNION SELECT at_rest_sha256 FROM federation_blob_key_grants \
                 UNION SELECT digest FROM disclosure_seals UNION SELECT at_rest_sha256 FROM disclosure_seals \
                 UNION SELECT sha256 FROM local_blob_received UNION SELECT sha256 FROM file_tree_cache \
                 UNION SELECT at_rest_sha256 FROM federation_community_blob_epoch UNION SELECT sha256 FROM federation_blob_associations \
                 UNION SELECT hash_in_hex(record_ref) FROM purge_tombstones WHERE plane = 'blob' AND hash_in_hex(record_ref) IS NOT NULL",
                NOBODYS,
            )?,
            streams: list(
                c,
                "SELECT stream_id FROM federation_streams UNION SELECT stream_id FROM federation_stream_chunks \
                 UNION SELECT stream_id FROM federation_dag_chunks UNION SELECT stream_id FROM federation_stream_sth",
                no_name(),
            )?,
            grants: pairs(
                c,
                "SELECT at_rest_sha256, recipient_key_id FROM federation_blob_key_grants",
                (NOBODYS, no_name()),
            )?,
            notices: list(
                c,
                "SELECT notice_id FROM purge_executions UNION SELECT notice_id FROM purge_tombstones",
                hex::encode(NOBODYS),
            )?,
            records: pairs(
                c,
                "SELECT DISTINCT plane, record_ref FROM purge_tombstones",
                ("blob".to_owned(), no_name()),
            )?,
            accords: list(c, "SELECT family_key_id FROM accord_active_halt", no_name())?,
            nodes: list(c, "SELECT node FROM ceg_dial_hints", no_name())?,
            rules: list(c, "SELECT DISTINCT rules FROM local_voice_proofs", no_name())?,
            slots: list(
                c,
                "SELECT DISTINCT slot FROM ceg_fold_state",
                no_name(),
            )?,
            agents: list(
                c,
                "SELECT agent FROM local_agent_records UNION SELECT agent FROM local_agent_record_views \
                 UNION SELECT agent FROM local_agent_record_origins UNION SELECT agent FROM local_agent_record_feed",
                no_name(),
            )?,
            #[cfg(feature = "cirisgraph")]
            graph: match c.query_row(
                "SELECT EXISTS (SELECT 1 FROM federation_content_master)",
                [],
                |r| r.get(0),
            )? {
                false => vec![],
                true => pairs(
                    c,
                    "SELECT node_id, scope FROM cirisgraph_nodes UNION SELECT source_node_id, scope FROM cirisgraph_edges \
                     UNION SELECT target_node_id, scope FROM cirisgraph_edges",
                    (no_name(), "LOCAL".to_owned()),
                )?,
            },
            #[cfg(feature = "cirisgraph")]
            graph_left: pairs(
                c,
                &format!(
                    "SELECT node_id, scope FROM cirisgraph_nodes WHERE {}",
                    super::look::nodes_left()
                ),
                (no_name(), "LOCAL".to_owned()),
            )?
            .into_iter()
            .collect(),
            #[cfg(feature = "cirislens_wa_cert")]
            certificates: [
                list(c, "SELECT wa_id FROM cirislens_wa_cert", no_name())?,
                list(c, "SELECT jwt_kid FROM cirislens_wa_cert", no_name())?,
            ],
            #[cfg(feature = "cirislens_wa_cert")]
            sign_ins: pairs(
                c,
                "SELECT DISTINCT oauth_provider, oauth_external_id FROM cirislens_wa_cert \
                 WHERE oauth_provider IS NOT NULL AND oauth_external_id IS NOT NULL",
                (no_name(), no_name()),
            )?,
            #[cfg(feature = "cirislens_service_token_revocation")]
            tokens: list(
                c,
                "SELECT token_hash FROM cirislens_revoked_service_tokens",
                no_name(),
            )?,
            agents_records: pairs(
                c,
                "SELECT agent, name_key FROM local_agent_records UNION SELECT agent, name_key FROM local_agent_record_views",
                (no_name(), NOBODYS),
            )?,
            given: pairs(
                c,
                "SELECT DISTINCT agent, granted_to FROM local_agent_records WHERE granted_to IS NOT NULL",
                (no_name(), NOBODYS),
            )?,
        })
    }
}

#[cfg(feature = "ceg-under-test")]
impl About {
    /// **Tests only**: a few rows are enough where a store is moved hundreds of times, to stop it somewhere.
    fn few(&mut self) {
        for ids in [&mut self.rows, &mut self.statements, &mut self.starts] {
            ids.truncate(3);
        }
        self.named.truncate(3);
    }
}

/// **What SQLite does not know of the rows that it held before v62.0.3.** Its columns `placement` and `recipient` came with V305, and nothing filled them for the
/// rows that were there. So it gives such a row that states `self` as one that is open, and does not find one that is addressed to somebody. The new store reads both
/// from the bytes. Here they are read so for SQLite too, and its two answers are taken as they are with the columns filled.
#[derive(Default)]
struct Unplaced {
    /// The rows that state `self`.
    own: BTreeSet<RowId>,
    /// To whom a row is addressed.
    addressed: BTreeMap<String, BTreeSet<RowId>>,
}

impl Unplaced {
    fn of(c: &Connection) -> rusqlite::Result<Self> {
        let mut unplaced = Self::default();
        let mut st = c.prepare(
            "SELECT row_id, bytes FROM ceg_statements WHERE typ = ?1 AND placement IS NULL",
        )?;
        let mut rows = st.query([ROW_TYP])?;
        while let Some(row) = rows.next()? {
            let id = RowId(row.get(0)?);
            let Ok(row) = decode_statement(&row.get::<_, Vec<u8>>(1)?) else {
                continue;
            };
            let (placement, recipient) = placement_of(&row);
            if placement.as_deref() == Some("self") {
                unplaced.own.insert(id);
            }
            if let Some(who) = recipient {
                unplaced.addressed.entry(who).or_default().insert(id);
            }
        }
        Ok(unplaced)
    }
}

/// Both stores, and how far the questions are.
struct Both<'a> {
    old: SqliteBackend,
    unplaced: Unplaced,
    new: CegBackend,
    /// So many were asked: the host hears of it, and says whether to go on.
    said: Sender<u64>,
    stops: &'a AtomicBool,
    asked: u64,
    answers: Answers,
}

/// What came of the questions.
#[derive(Default)]
pub(super) struct Answers {
    /// The reads that gave an answer, and not an error on both.
    pub(super) given: BTreeSet<&'static str>,
    /// Those with an answer that no two reads of one store give the same. It is compared line by line alone.
    pub(super) by_the_clock: BTreeSet<&'static str>,
}

/// One read of both stores. An error is an error: its words are each store's own.
macro_rules! ask {
    ($s:ident . $read:ident($($arg:expr),*)) => {(
        $s.old.$read($($arg),*).await.map_err(drop),
        $s.new.$read($($arg),*).await.map_err(drop),
    )};
}

/// These reads of both stores, each of which has to say the same.
macro_rules! both {
    ($s:ident, $about:expr; $($read:ident($($arg:expr),* $(,)?)),+ $(,)?) => {$(
        let (old, new) = ask!($s.$read($($arg),*));
        let (said, says) = (print(&old), print(&new));
        // What the old store itself says otherwise at once goes by the clock: a time after the year 9999 is read back as the time of the read, by both stores
        if said != says && said != print(&$s.old.$read($($arg),*).await.map_err(drop)) {
            $s.by_the_clock(stringify!($read), &$about);
        } else if said != says {
            $s.differ(stringify!($read), &$about, &old, &new)?;
        } else {
            $s.answered(stringify!($read), old.is_ok())?;
        }
    )+};
}

/// The same of reads that answer with the bytes of statements. Those are compared as they are: written out as a text they are four times as long, and that took a
/// fifth of the whole move.
macro_rules! both_bytes {
    ($s:ident, $about:expr; $($read:ident($($arg:expr),* $(,)?)),+ $(,)?) => {$(
        let (old, new) = ask!($s.$read($($arg),*));
        if old == new {
            $s.answered(stringify!($read), old.is_ok())?;
        } else {
            $s.differ(stringify!($read), &$about, &old, &new)?;
        }
    )+};
}

/// What an answer says, as a hash. It can be long, so it is not held.
fn print(answer: &dyn Debug) -> Id {
    struct Said(Sha256);
    impl fmt::Write for Said {
        fn write_str(&mut self, part: &str) -> fmt::Result {
            self.0.update(part);
            Ok(())
        }
    }
    let mut said = Said(Sha256::new());
    // it fails only where a type fails to say itself, and then both do
    let _ = write!(said, "{answer:?}");
    said.0.finalize().into()
}

/// A name in a message: it can be somebody's words.
fn hashed(name: &str) -> String {
    format!("the name {}", hex::encode(&Sha256::digest(name)[..8]))
}

/// A family in a message. Whoever signs a row writes it, so only one that the Constitution has is said as it is.
pub(super) fn family_said(family: &str) -> String {
    use crate::federation::namespace::family_table::row_types_allowed;
    match row_types_allowed(family) {
        Some(_) => family.to_owned(),
        None => hashed(family),
    }
}

impl Both<'_> {
    fn same<T: Debug>(
        &mut self,
        read: &'static str,
        about: &dyn Display,
        old: &Result<T, ()>,
        new: &Result<T, ()>,
    ) -> Result<(), Refused> {
        if print(old) != print(new) {
            return self.differ(read, about, old, new);
        }
        self.answered(read, old.is_ok())
    }

    fn differ<T: Debug>(
        &self,
        read: &'static str,
        about: &dyn Display,
        old: &Result<T, ()>,
        new: &Result<T, ()>,
    ) -> Result<(), Refused> {
        #[cfg(test)]
        if std::env::var_os("CIRIS_MOVE_ASK_ALL").is_some() {
            eprintln!("{read} about {about}:\n  {old:?}\n  {new:?}");
            return Ok(());
        }
        let _ = (old, new);
        Err(Refused::Differs(read, about.to_string()))
    }

    /// Both said the same: an answer, or that there is an error.
    fn answered(&mut self, read: &'static str, is_an_answer: bool) -> Result<(), Refused> {
        if is_an_answer {
            self.answers.given.insert(read);
        }
        self.asked += 1;
        if self.asked.is_multiple_of(4096) {
            self.told()?;
        }
        Ok(())
    }

    fn by_the_clock(&mut self, read: &'static str, about: &dyn Display) {
        tracing::warn!(read, %about, "an answer of the old store changes with the clock, and is not compared");
        self.answers.by_the_clock.insert(read);
    }

    fn told(&self) -> Result<(), Refused> {
        // nobody hears it only where the other end is gone, and then this is, too
        _ = self.said.send(self.asked);
        if self.stops.load(Relaxed) {
            Err(Refused::Stopped)
        } else {
            Ok(())
        }
    }

    /// A selector's debug form names ids and keys, so the caller says what it was about.
    async fn rows_where(&mut self, about: &str, by: RowSelector) -> Result<(), Refused> {
        both!(self, about; edition2_rows_where(&by));
        Ok(())
    }

    async fn ask(
        mut self,
        held: &Old,
        about: &About,
        without: &[Broken],
    ) -> Result<Answers, Refused> {
        self.the_rows(about).await?;
        self.the_index(about).await?;
        self.the_lists().await?;
        self.the_bytes(about).await?;
        self.the_records(about).await?;
        #[cfg(feature = "cirislens_wa_cert")]
        self.the_certificates(held, about, without).await?;
        #[cfg(feature = "cirislens_service_token_revocation")]
        self.the_revoked_tokens(held, about).await?;
        let _ = without;
        #[cfg(feature = "cirisgraph")]
        self.the_graph(held, about).await?;
        #[cfg(not(feature = "cirisgraph"))]
        let _ = held;
        self.told()?;
        Ok(self.answers)
    }

    async fn the_rows(&mut self, about: &About) -> Result<(), Refused> {
        for id in &about.rows {
            let (row, name) = (RowId(*id), hex::encode(id));
            both_bytes!(self, name; edition2_voices(&row));
            both!(
                self, name;
                edition2_first_held_each(&row),
                edition2_first_held_us(&row),
                edition2_row_heads(&[row]),
                root_edges_carried(&[row]),
                removal_acks_among(&[row]),
                fold_held(&row),
                fold_state(&row),
                agent_record_noted(&row),
            );
            self.rows_where(&name, RowSelector::Naming(row)).await?;
            self.rows_where(&name, RowSelector::TargetedByRecord(row))
                .await?;
        }
        for id in &about.statements {
            both_bytes!(self, hex::encode(id); edition2_statement(id));
        }
        for (id, role) in &about.named {
            both!(self, format!("{} by {}", hex::encode(id), hashed(role)); edition2_rows_naming(&RowId(*id), role));
        }
        for id in &about.starts {
            let (row, name) = (RowId(*id), hex::encode(id));
            both!(self, name; edition2_rows_behind(&[row], 1_000));
            let families = about.families.iter().take(3).cloned().collect();
            for by in [
                RowSelector::Past(vec![row]),
                RowSelector::Over(vec![row]),
                RowSelector::OverIn(vec![row], families),
            ] {
                self.rows_where(&name, by).await?;
            }
        }
        Ok(())
    }

    async fn the_index(&mut self, about: &About) -> Result<(), Refused> {
        self.rows_where("all", RowSelector::Targeting).await?;
        for room in &about.rooms {
            self.rows_where(&hex::encode(room), RowSelector::RoomRoster(*room))
                .await?;
        }
        // Not of the rows: the answer is every statement there is, from both stores at once. Each of them is asked for by its id.
        for typ in about.types.iter().filter(|t| *t != ROW_TYP) {
            both_bytes!(self, hashed(typ); edition2_objects(typ));
        }
        for family in &about.families {
            let name = family_said(family);
            both!(self, name; edition2_rows_of_family(family));
            let mut after: Option<String> = None;
            loop {
                let limit = PAGE as usize;
                let (old, new) =
                    ask!(self.edition2_subs_of_family(family, after.as_deref(), limit));
                self.same("edition2_subs_of_family", &name, &old, &new)?;
                after = old.ok().and_then(|page| page.last().cloned());
                if after.is_none() {
                    break;
                }
            }
        }
        for (family, sub) in &about.subs {
            both_bytes!(self, format!("{}, {}", family_said(family), hashed(sub)); edition2_statements_about(family, sub));
        }
        for (family, author) in &about.authors {
            both!(self, format!("{}, {}", family_said(family), hashed(author)); edition2_rows_authored_in_family(family, author));
        }
        for (family, address) in &about.addresses {
            both!(self, format!("{}, {}", family_said(family), hashed(address)); edition2_rows_at_address(family, address));
        }
        let of_old_rows: Vec<String> = self.unplaced.addressed.keys().cloned().collect();
        for key in about.keys.iter().chain(&of_old_rows) {
            let name = hashed(key);
            for by in [
                RowSelector::Sub(key.clone()),
                RowSelector::Signer(key.clone()),
                RowSelector::OccurrenceKey(key.clone()),
                RowSelector::LaneRows(key.clone()),
            ] {
                self.rows_where(&name, by).await?;
            }
            both!(
                self, name;
                edition2_rows_of_key(key, None, usize::MAX),
                lookup_public_key(key),
                list_open_edition2_roster_proposals(Some(key)),
                list_settled_edition2_roster_proposals(key),
            );
            let (mut old, new) = ask!(self.edition2_rows_open_of_key(key, None, usize::MAX));
            if let Ok(old) = &mut old {
                old.retain(|row| !self.unplaced.own.contains(row));
            }
            self.same("edition2_rows_open_of_key", &name, &old, &new)?;
            let (mut old, new) = ask!(self.edition2_rows_addressed_to(key, None, usize::MAX));
            if let (Ok(old), Some(more)) = (&mut old, self.unplaced.addressed.get(key)) {
                old.extend(more);
                old.sort();
                old.dedup();
            }
            self.same("edition2_rows_addressed_to", &name, &old, &new)?;
        }
        for of in &about.key_types {
            both!(self, hashed(of); list_keys_by_identity_type(of));
        }
        for key in &about.revoked {
            let (old, new) = ask!(self.revocations_for_subject(key));
            let again = self.old.revocations_for_subject(key).await.map_err(drop);
            if print(&old) == print(&again) {
                self.same("revocations_for_subject", key, &old, &new)?;
                continue;
            }
            // One of them goes by the clock: a time after the year 9999. Which there are, and in which order, does not
            self.by_the_clock("revocations_for_subject", key);
            let ids = |all: Result<Vec<Revocation>, ()>| {
                all.map(|all| all.into_iter().map(|r| r.revocation_id).collect::<Vec<_>>())
            };
            self.same("revocations_for_subject", key, &ids(old), &ids(new))?;
        }
        Ok(())
    }

    /// What is asked for once, or page by page.
    async fn the_lists(&mut self) -> Result<(), Refused> {
        let once = "all";
        both!(
            self, once;
            accord_skips(),
            list_dial_hints(),
            list_announced_peers(),
            list_disclosure_seals(),
            list_hard_case_events(crate::federation::HardCaseFilter::default()),
            list_open_edition2_roster_proposals(None),
            blackhole_list(),
            agent_record_readers(),
        );
        // SQLite says them in no order, and whoever asks sorts them
        let (mut old, mut new) = ask!(self.tree_cache_entries());
        for all in [&mut old, &mut new].into_iter().flatten() {
            all.sort_by_key(|e| e.sha256);
        }
        self.same("tree_cache_entries", &once, &old, &new)?;
        let mut after = None;
        loop {
            let (old, new) = ask!(self.edition2_statements_since(after.as_ref(), PAGE));
            if old == new {
                self.answered("edition2_statements_since", old.is_ok())?;
            } else {
                self.differ("edition2_statements_since", &"a page", &old, &new)?;
            }
            match old.ok().and_then(|page| page.last().map(|s| s.cursor)) {
                Some(last) => after = Some(last),
                None => break,
            }
        }
        let mut after: Option<Id> = None;
        loop {
            let (old, new) = ask!(self.edition2_statement_ids_since(after.as_ref(), PAGE));
            self.same("edition2_statement_ids_since", &"a page", &old, &new)?;
            let last = old.ok().and_then(|page| page.last().cloned());
            let last = last.and_then(|id| hex::decode(id).ok()?.try_into().ok());
            match last {
                Some(last) => after = Some(last),
                None => break,
            }
        }
        let mut after = None;
        loop {
            let (old, new) = ask!(self.fold_held_page(after.as_ref(), PAGE));
            self.same("fold_held_page", &"a page", &old, &new)?;
            match old.ok().and_then(|page| page.last().map(|h| h.row_id)) {
                Some(last) => after = Some(last),
                None => break,
            }
        }
        let mut since = None;
        loop {
            let (old, new) = ask!(self.list_purge_executions_since(since.clone(), PAGE));
            self.same("list_purge_executions_since", &"a page", &old, &new)?;
            let last = old.ok().and_then(|page| {
                let last = page.last()?;
                Some((last.admitted_at, last.notice_id.clone()))
            });
            match last {
                Some(last) => since = Some(last),
                None => return Ok(()),
            }
        }
    }

    async fn the_bytes(&mut self, about: &About) -> Result<(), Refused> {
        for sha in &about.bytes {
            both!(
                self, hex::encode(sha);
                holds_blob(sha),
                blob_head(sha),
                blob_provenance(sha),
                blob_cohort_scope(sha),
                blob_first_seen_ms(sha),
                blob_received_under(sha),
                chunk_manifest(sha),
                held_blob_is_a_disclosure(sha),
                disclosure_seal_of(sha),
                disclosure_seal_rows_at(sha),
                dag_streams_naming(sha),
                dag_manifests_of_chunk(sha),
                streams_of_manifest(sha),
                stream_positions_of_chunk(sha),
                list_at_rest_grant_recipients(sha),
            );
        }
        for sha in some_of(&about.bytes, FEW) {
            both!(self, hex::encode(sha); first_row_stating(&sha));
        }
        for (sha, who) in &about.grants {
            let name = format!("{}, {}", hex::encode(sha), hashed(who));
            both!(self, name; get_at_rest_grant(sha, who), get_at_rest_grant_row(sha, who));
        }
        for stream in &about.streams {
            both!(
                self, hashed(stream);
                stream_chunks(stream),
                stream_chunk_at(stream, 0),
                stream_named_digests(stream),
                latest_stream_sth(stream),
                stream_manifests(stream),
                stream_producer(stream),
            );
        }
        Ok(())
    }

    /// The nodes of the graph, each with its edges both ways.
    #[cfg(feature = "cirisgraph")]
    async fn the_graph(&mut self, held: &Old, about: &About) -> Result<(), Refused> {
        use crate::graph::{EdgeDirection, GraphScope, GraphService as _};
        let graph = held.as_a_graph();
        for (id, scope_word) in &about.graph {
            let Some(scope) = GraphScope::from_sql_str(scope_word) else {
                continue;
            };
            let name = hashed(id);
            let is_left = |id: &String| {
                let node = (id.clone(), scope_word.clone());
                about.graph_left.contains(&node)
            };
            let (mut old, new) = (
                graph.get_node(id, scope).await.map_err(drop),
                self.new.get_node(id, scope).await.map_err(drop),
            );
            if is_left(id) {
                old = Ok(None);
            }
            self.same("get_node", &name, &old, &new)?;
            let both = EdgeDirection::Both;
            let (mut old, mut new) = (
                graph
                    .get_edges_for_node(id, scope, both, None)
                    .await
                    .map_err(drop),
                self.new
                    .get_edges_for_node(id, scope, both, None)
                    .await
                    .map_err(drop),
            );
            if let Ok(all) = &mut old {
                all.retain(|e| !is_left(&e.source_node_id) && !is_left(&e.target_node_id));
            }
            // SQLite leaves open in which order two of one instant come
            for all in [&mut old, &mut new].into_iter().flatten() {
                all.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
            }
            self.same("get_edges_for_node", &name, &old, &new)?;
        }
        Ok(())
    }

    /// The certificates of the host's sign-in. A damaged one is an error for both where it is asked for. Where several are read, SQLite gives the error only if
    /// the damaged one is among the answers, and the new store always: so that is asked only where none is damaged.
    #[cfg(feature = "cirislens_wa_cert")]
    async fn the_certificates(
        &mut self,
        held: &Old,
        about: &About,
        without: &[Broken],
    ) -> Result<(), Refused> {
        use crate::wa_cert::{WaCertService as _, WaRole};
        let before = held.as_certificates();
        let [ids, kids] = &about.certificates;
        for id in ids {
            let old = before.get_wa_cert(id).await.map_err(drop);
            let new = self.new.get_wa_cert(id).await.map_err(drop);
            self.same("get_wa_cert", &hashed(id), &old, &new)?;
        }
        for kid in kids {
            let old = before.get_by_kid(kid).await.map_err(drop);
            let new = self.new.get_by_kid(kid).await.map_err(drop);
            self.same("get_by_kid", &hashed(kid), &old, &new)?;
        }
        if without.iter().any(|b| b.table == "cirislens_wa_cert") {
            return Ok(());
        }
        for (provider, name) in &about.sign_ins {
            let old = before.get_by_oauth(provider, name).await.map_err(drop);
            let new = self.new.get_by_oauth(provider, name).await.map_err(drop);
            self.same("get_by_oauth", &hashed(name), &old, &new)?;
        }
        for role in [WaRole::Root, WaRole::Authority, WaRole::Observer] {
            let old = before.list_by_role(role, 10_000).await.map_err(drop);
            let new = self.new.list_by_role(role, 10_000).await.map_err(drop);
            self.same("list_by_role", &role.as_sql_str(), &old, &new)?;
        }
        Ok(())
    }

    /// The service tokens that the host revoked. A damaged line is an error for both.
    #[cfg(feature = "cirislens_service_token_revocation")]
    async fn the_revoked_tokens(&mut self, held: &Old, about: &About) -> Result<(), Refused> {
        use crate::service_token_revocation::ServiceTokenRevocationService as Tokens;
        let before = held.as_revoked_tokens();
        for token in &about.tokens {
            let old = before.check_revocation(token).await.map_err(drop);
            let new = self.new.check_revocation(token).await.map_err(drop);
            self.same("check_revocation", &hashed(token), &old, &new)?;
        }
        let mut old = before.list_revocations().await.map_err(drop);
        let mut new = Tokens::list_revocations(&self.new).await.map_err(drop);
        // SQLite says them in no order
        for all in [&mut old, &mut new].into_iter().flatten() {
            all.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
        }
        self.same("list_revocations", &"all", &old, &new)
    }

    /// Purges, halts, contacts, an agent's records.
    async fn the_records(&mut self, about: &About) -> Result<(), Refused> {
        for row in &about.stubs {
            both!(self, row; purge_row_stub(row));
        }
        for notice in &about.notices {
            both!(self, notice; purge_execution(notice), purge_tombstones_of(notice));
        }
        for (plane, record) in &about.records {
            both!(
                self, format!("{plane}, {}", hashed(record));
                purge_tombstoned(plane, record),
                purge_tombstone_notices(plane, record),
            );
        }
        for accord in &about.accords {
            both!(self, hashed(accord); get_active_halt(accord), get_halt_latch(accord));
        }
        for node in &about.nodes {
            both!(self, hashed(node); dial_hints_for(node));
        }
        for rules in &about.rules {
            both!(self, hashed(rules); voice_proofs(rules));
        }
        for slot in &about.slots {
            both!(self, hashed(slot); fold_slot_rows(slot), fold_slot_held(slot));
        }
        for agent in &about.agents {
            let name = hashed(agent);
            both!(
                self, name;
                agent_records_noted(agent),
                agent_record_writers(agent),
                agent_records_forgotten_beside(agent),
                agent_record_origin(agent),
                agent_record_feed(agent),
            );
            // the same writers on both, as was just seen
            for writer in self
                .old
                .agent_record_writers(agent)
                .await
                .unwrap_or_default()
            {
                // those that were not given to this set: with one that nobody has that is every record
                let sets = about.given.iter().filter(|(of, _)| of == agent);
                for to in sets.map(|(_, to)| to).chain([&NOBODYS]) {
                    both!(self, name; agent_records_to_grant(agent, &writer, to, u32::MAX));
                }
            }
        }
        for (agent, key) in &about.agents_records {
            both!(
                self, format!("{}, {}", hashed(agent), hex::encode(key));
                agent_record_versions(agent, key),
                agent_record_view(agent, key),
            );
        }
        Ok(())
    }
}

/// Ask both, the old one without the damaged rows that the host goes on without. The copy is closed again when this returns.
///
/// **On a thread of its own, which is in no runtime:** there each read does its work where it is asked. Among the host's blocking work each would wait for a
/// thread twice, and tokio lets a task poll only so many times before it has to give way, which one that waits like this never does.
pub(super) fn the_same(
    held: &Old,
    new: &Path,
    without: &[Broken],
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Answers, Refused> {
    // also about the rows that the host goes on without: then both have to say "none"
    #[allow(unused_mut)]
    let mut about = held.with(About::of)?;
    #[cfg(feature = "ceg-under-test")]
    if std::env::var_os("CIRIS_MOVE_ASKS_FEW").is_some() {
        about.few();
    }
    let asked = held
        .show_as_moved(without)
        .and_then(|()| ask_all(held, new, &about, without, tell));
    held.as_it_is()?;
    asked
}

fn ask_all(
    held: &Old,
    new: &Path,
    about: &About,
    without: &[Broken],
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Answers, Refused> {
    let unplaced = held.with(Unplaced::of)?;
    let new = CegBackend::open_a_copy(new)?;
    let (said, hears) = channel();
    let stops = AtomicBool::new(false);
    let both = Both {
        old: held.as_a_backend(),
        unplaced,
        new,
        said,
        stops: &stops,
        asked: 0,
        answers: Answers::default(),
    };
    let answers = std::thread::scope(|threads| {
        let asks = std::thread::Builder::new()
            .name("ceg-move-asks".into())
            .stack_size(STACK)
            .spawn_scoped(threads, || to_the_end(both.ask(held, about, without)))
            .map_err(ceg_store::Error::from)?;
        // until the other end goes with the last question
        for asked in hears {
            if tell(At::Asked(asked)).is_break() {
                stops.store(true, Relaxed);
            }
        }
        asks.join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    });
    if stops.load(Relaxed) {
        return Err(Refused::Stopped);
    }
    answers
}

/// Run this on the thread that is here. The stores' reads do their work on it, or among the host's blocking work.
fn to_the_end<T>(work: impl std::future::Future<Output = T>) -> T {
    use std::task::{Context, Poll};
    struct Sleeper(std::thread::Thread);
    impl std::task::Wake for Sleeper {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Arc::new(Sleeper(std::thread::current())).into();
    let mut work = std::pin::pin!(work);
    loop {
        match work.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(done) => return done,
            Poll::Pending => std::thread::park(),
        }
    }
}
