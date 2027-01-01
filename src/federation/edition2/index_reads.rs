//! v62.7.0 (CIRISPersist#1330) — **the lookups the seat and the audience make,
//! served by the store's own indexes** (SQL on sqlite and postgres), so that
//! nothing holds one entry per held row in memory.
//!
//! Until v62.6.1 the seat lane read a whole-store scan (`ask::rows::Scan`):
//! every held row's summary and six reverse indexes, kept in memory, copied
//! (spines) at each change. Here a lookup asks the store:
//!
//! - [`RowHead`] — what a lookup needs of one row (its family, `sub`, author,
//!   names, signing keys, targets and the two payload key members), for the
//!   rows asked about, from `ceg_statements` and `ceg_row_names`;
//! - [`RowSelector`] — the rows a selector finds: by `sub`, by signer, by
//!   occurrence key, the rows naming one, the key records targeting one, and
//!   the two reachability closures (the past of some rows, and the rows over
//!   some rows), each one recursive query over `ceg_row_names`.
//!
//! The directory trait ([`crate::federation::FederationDirectory`]) carries
//! both as `edition2_row_heads` and `edition2_rows_where`; the defaults read
//! a whole scan (for a directory with no index: the capsule proxy), and
//! sqlite and postgres override them with the SQL here.
//!
//! The columns a head needs that the baseline did not store
//! (`identity_key_id`, `occurrence_key_id`) are V309's, written at insert by
//! [`scan_columns_of`]; a row's `attached_head_digest` is stored as one more
//! `ceg_row_names` row under [`ATTACHED_ROLE`], so that "the rows that name X"
//! is one table. A row held before V309 is read for them at the open
//! (`backfill_sqlite`, `backfill_postgres`).

use super::door::AdmittedRow;
use super::names::RowId;
use crate::federation::Error;
use std::collections::{BTreeMap, BTreeSet};

/// The `ceg_row_names` role under which a row's `attached_head_digest` is
/// stored (v62.7.0). The role is persist's own, not a `refs` member: a `refs`
/// member or `also:` role is a lowercase identifier (the closed role lists of
/// `edition2::payloads`), which never starts with `~`, so no name of a signed
/// `refs` can be stored under it.
pub const ATTACHED_ROLE: &str = "~attached_head_digest";

/// The most ids one statement is asked about; a longer list is asked in
/// chunks and the answers are united (each closure of a union of seeds is the
/// union of the closures).
pub const CHUNK: usize = 400;

/// What a lookup needs of one held row, read from the store's columns: the
/// scan's `ScanRow` without the statement ids and the route's destination.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RowHead {
    /// The family id, as written.
    pub family: String,
    /// The CWT `sub`.
    pub sub: String,
    /// The payload's `author`.
    pub author: Option<String>,
    /// Every row id the row names (any `refs` member, and its
    /// `attached_head_digest`).
    pub names: BTreeSet<RowId>,
    /// The identity reference of each signing key held.
    pub keys: BTreeSet<String>,
    /// The payload's `identity_key_id`.
    pub identity_key_id: Option<String>,
    /// The payload's `occurrence_key_id`.
    pub occurrence_key_id: Option<String>,
    /// The rows named under `refs.target`.
    pub targets: BTreeSet<RowId>,
}

impl RowHead {
    /// An estimate of what this head holds in memory: a gauge and an eviction
    /// weight of the head cache, not a measurement.
    #[must_use]
    pub fn weight(&self) -> usize {
        const ENTRY: usize = 256;
        let text = |t: &Option<String>| t.as_ref().map_or(0, String::len);
        ENTRY
            + self.family.len()
            + self.sub.len()
            + text(&self.author)
            + text(&self.identity_key_id)
            + text(&self.occurrence_key_id)
            + 48 * (self.names.len() + self.targets.len())
            + self.keys.iter().map(|k| 48 + k.len()).sum::<usize>()
    }
}

/// A selector over the held rows. Every answer is the set of row ids,
/// ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowSelector {
    /// The rows whose CWT `sub` is this, in any family.
    Sub(String),
    /// The rows a statement of which is signed by this key (an identity
    /// reference).
    Signer(String),
    /// The `identity:occurrence` and `identity:occurrence_revocation` rows
    /// whose `identity_key_id` or `occurrence_key_id` is this key.
    OccurrenceKey(String),
    /// The rows a key lane looks at when it learns this key: the
    /// `key:record`, `key:revocation`, `identity:occurrence` and
    /// `identity:occurrence_revocation` rows whose `sub` is it, and the two
    /// occurrence families' rows whose `identity_key_id` or
    /// `occurrence_key_id` is it.
    LaneRows(String),
    /// The rows that name this row in any member of their signed refs, or
    /// as their `attached_head_digest`.
    Naming(RowId),
    /// The `key:record` rows that name this row under `refs.target`.
    TargetedByRecord(RowId),
    /// Every held row that names a row under `refs.target` (a withdrawal, a
    /// ruling, a notice, ...).
    Targeting,
    /// These rows, and every row named by them or by a row they reach
    /// (the closure of "names", forward; [`is_past_name`] says which names). A row named and not held is in it;
    /// it names nothing.
    Past(Vec<RowId>),
    /// The held rows among these, and every row whose past contains one of
    /// them (the closure of "names", reversed). The walk ends where the rows
    /// do: a row is visited once, so a cycle terminates it, and there is no
    /// depth bound.
    Over(Vec<RowId>),
    /// [`RowSelector::Over`], kept to the rows of the given families (family
    /// ids as written). The walk goes through every row; only the answer is
    /// narrowed, in the query.
    OverIn(Vec<RowId>, Vec<String>),
    /// v63.7.0 (V318) — the membership records of the room of this group id:
    /// the `group:roster` and `membership:*` rows whose payload states it.
    /// Never the room's content.
    RoomRoster([u8; 32]),
}

/// The columns of a row the V309 reads select on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanColumns {
    /// The payload's `identity_key_id`.
    pub identity_key_id: Option<String>,
    /// The payload's `occurrence_key_id`.
    pub occurrence_key_id: Option<String>,
    /// The payload's `attached_head_digest`, as one row id.
    pub attached: Option<RowId>,
}

/// The V309 columns of an admitted row, read from its decoded payload (the
/// members `ask::rows::Scan` read from the bytes).
#[must_use]
pub fn scan_columns_of(row: &AdmittedRow) -> ScanColumns {
    ScanColumns {
        identity_key_id: crate::ask::rows::payload_text(&row.payload, "identity_key_id"),
        occurrence_key_id: crate::ask::rows::payload_text(&row.payload, "occurrence_key_id"),
        attached: crate::ask::rows::attached_digest(&row.payload),
    }
}

/// v63.7.0 (V318) — the families whose rows are a room's membership records.
#[must_use]
pub fn room_families() -> [String; 2] {
    use ciris_verify_core::namespace_match::family_id;
    [family_id("group:roster"), family_id("membership:{stage}")]
}

/// The group id a membership record states (`group`), as its 32 bytes.
/// `None` for a row of another family, or one that states none that reads.
#[must_use]
pub fn room_of(family: &str, payload: &ciris_verify_core::cde::Value) -> Option<[u8; 32]> {
    if !room_families().iter().any(|f| f == family) {
        return None;
    }
    crate::ask::rows::payload_text(payload, "group")
        .and_then(|g| crate::present::seat::group_id_bytes(&g))
        .map(|r| r.0)
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn backend(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Backend(format!("{what}: {e}"))
}

/// v63.7.0 (CC 3.1.3.2; CIRISPersist#1381) — **is a row named under `role` part
/// of the past of a row of `family`?** Every name is, but three of the five
/// namings that "make no row wait" (CC 2.7.3):
/// - a content row's own series, `prev` and `further_prev` ("A content row does
///   not wait for a row it names this way"): somebody let into a room does not
///   hold what was said before. A FILE names under `prev` the file it revises,
///   never its author's last word, and the reading of a file's revisions stands
///   on that name: it stays in a file's past;
/// - `answers` on a content row, the message a reply or a reaction answers. A
///   vote, an acceptance, a decline or a ballot waits for what it answers;
/// - the tips a removal, a resignation or a keeps row holds good
///   (`trusted_through`: "Neither row waits for a tip").
///
/// They stay in the row's `refs`, where the reading of a room's content takes
/// them from. The other two are read elsewhere: a held window row's citations
/// (`present::window`), and the trusted rows of a key's end, which the seat
/// readings take out of the set (`ask::seats::trusted_names`).
#[must_use]
pub fn is_past_name(family: &str, role: &str) -> bool {
    match role {
        "prev" | "further_prev" | "answers" => !series_families().iter().any(|f| f == family),
        "trusted_through" => family != membership_family(),
        _ => true,
    }
}

/// The families whose rows are a room's content and name their author's last
/// row under `prev`, by family alone: a room's content but its files.
fn series_families() -> &'static [String] {
    static FAMILIES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    FAMILIES.get_or_init(|| {
        super::room_content::ROOM_CONTENT
            .iter()
            .filter(|(p, _)| *p != "file:{version}")
            .map(|(p, _)| ciris_verify_core::namespace_match::family_id(p))
            .collect()
    })
}

fn membership_family() -> &'static str {
    static FAMILY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    FAMILY.get_or_init(|| ciris_verify_core::namespace_match::family_id("membership:{stage}"))
}

/// [`is_past_name`] over the held row `h` that names under `n`, in SQL. The
/// families are the registry's own spellings, never input.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn past_name_sql() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| {
        let content: Vec<String> = series_families().iter().map(|f| format!("'{f}'")).collect();
        format!(
            "NOT (n.role IN ('prev', 'further_prev', 'answers') AND h.family IN ({})) \
             AND NOT (n.role = 'trusted_through' AND h.family = '{}')",
            content.join(", "),
            membership_family()
        )
    })
}

/// v62.7.0 — the naming row of a `ceg_row_names` row `n` is held: a name
/// walk follows only rows still held (a purged row's names drop out, as the
/// whole-store scan, which indexed held rows only, had it).
#[cfg(feature = "sqlite")]
const HELD_N: &str = "EXISTS (SELECT 1 FROM ceg_statements h WHERE h.row_id = n.row_id \
                      AND h.row_type IS NOT NULL)";

/// [`HELD_N`] on postgres.
#[cfg(feature = "postgres")]
const HELD_N_PG: &str = "EXISTS (SELECT 1 FROM cirislens.ceg_statements h \
                         WHERE h.row_id = n.row_id AND h.row_type IS NOT NULL)";

#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn row_id_of(b: &[u8], what: &str) -> Result<RowId, Error> {
    <[u8; 32]>::try_from(b)
        .map(RowId)
        .map_err(|_| Error::Backend(format!("{what}: row id length")))
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// Fold the two reads of [`RowHead`]s: the statements' columns, then the
/// names.
struct Heads(BTreeMap<RowId, RowHead>);

#[cfg(any(feature = "sqlite", feature = "postgres"))]
impl Heads {
    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        id: RowId,
        family: String,
        sub: String,
        author: Option<String>,
        kid: &[u8],
        identity_key_id: Option<String>,
        occurrence_key_id: Option<String>,
    ) -> Result<(), Error> {
        let kid = <[u8; 32]>::try_from(kid).map_err(|_| backend("ceg_statements", "kid length"))?;
        let h = self.0.entry(id).or_insert_with(|| RowHead {
            family,
            sub,
            author,
            identity_key_id,
            occurrence_key_id,
            ..RowHead::default()
        });
        h.keys
            .insert(ciris_verify_core::edition2::identity_ref(&kid));
        Ok(())
    }

    fn name(&mut self, id: &RowId, named: RowId, role: &str) {
        if let Some(h) = self.0.get_mut(id) {
            h.names.insert(named);
            if role == "target" {
                h.targets.insert(named);
            }
        }
    }
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// The families an occurrence key is read of.
fn occurrence_families() -> [String; 2] {
    use ciris_verify_core::namespace_match::family_id;
    [
        family_id("identity:occurrence"),
        family_id("identity:occurrence_revocation"),
    ]
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// The family of a key record.
fn record_family() -> String {
    ciris_verify_core::namespace_match::family_id("key:record")
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// The four families a key lane reads: records, revocations, and the two
/// occurrence families.
fn lane_families() -> [String; 4] {
    use ciris_verify_core::namespace_match::family_id;
    [
        family_id("key:record"),
        family_id("key:revocation"),
        family_id("identity:occurrence"),
        family_id("identity:occurrence_revocation"),
    ]
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// The kid a signer's identity reference names, or `None` where it names no
/// key (no statement is signed by it).
fn kid_of(signer: &str) -> Option<[u8; 32]> {
    ciris_verify_core::edition2::identity_ref_thumbprint(signer)
}

// ---- sqlite -----------------------------------------------------------------

/// `?,?,...` for `n` bound values.
#[cfg(feature = "sqlite")]
fn marks(n: usize) -> String {
    vec!["?"; n].join(",")
}

/// sqlite: the [`RowHead`] of each held row among `ids` (a row not held has
/// none), by the `row_id` index of `ceg_statements` and the key of
/// `ceg_row_names`.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn row_heads_sqlite(
    conn: &rusqlite::Connection,
    ids: &[RowId],
) -> Result<BTreeMap<RowId, RowHead>, Error> {
    let mut heads = Heads(BTreeMap::new());
    for chunk in ids.chunks(CHUNK) {
        let params = || rusqlite::params_from_iter(chunk.iter().map(|i| &i.0[..]));
        let mut st = conn
            .prepare_cached(&format!(
                "SELECT row_id, family, sub, author, kid, identity_key_id, occurrence_key_id \
                 FROM ceg_statements WHERE row_id IN ({}) AND row_type IS NOT NULL \
                 ORDER BY statement_id",
                marks(chunk.len())
            ))
            .map_err(|e| backend("ceg_statements", e))?;
        let rows = st
            .query_map(params(), |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(|e| backend("ceg_statements", e))?;
        for r in rows {
            let (id, family, sub, author, kid, ik, ok) =
                r.map_err(|e| backend("ceg_statements", e))?;
            heads.statement(
                row_id_of(&id, "ceg_statements")?,
                family,
                sub,
                author,
                &kid,
                ik,
                ok,
            )?;
        }
        let mut st = conn
            .prepare_cached(&format!(
                "SELECT row_id, named_row_id, role FROM ceg_row_names WHERE row_id IN ({})",
                marks(chunk.len())
            ))
            .map_err(|e| backend("ceg_row_names", e))?;
        let names = st
            .query_map(params(), |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| backend("ceg_row_names", e))?;
        for n in names {
            let (id, named, role) = n.map_err(|e| backend("ceg_row_names", e))?;
            heads.name(
                &row_id_of(&id, "ceg_row_names")?,
                row_id_of(&named, "ceg_row_names")?,
                &role,
            );
        }
    }
    Ok(heads.0)
}

#[cfg(feature = "sqlite")]
fn ids_where_sqlite(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> Result<BTreeSet<RowId>, Error> {
    super::store::ids_sqlite(conn, sql, params).map(|v| v.into_iter().collect())
}

/// v63.4.0 -- the most rows of the asked families the store may hold for an
/// "over" read to start from THEM and not from its seeds ([`FewOver`]).
#[cfg(any(feature = "sqlite", feature = "postgres"))]
const FEW: usize = 256;

/// v63.4.0 -- **which of a few candidate rows lie over the seeds, read from the
/// candidates up.**
///
/// The rows over a member's key record are everything the member ever wrote, in
/// every room, so a read from the seeds down walked every message of the store
/// for each room, to find the few votes and window rows among them. A store
/// holds few rows of those families. From each, the rows it names are
/// followed (only a held row's names, as the walk down does) until none is
/// new; a candidate is over the seeds where it reaches one. The answer is the
/// walk down's: "`c` is over `s`" and "`s` is in the past of `c`" are one
/// relation.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[derive(Default)]
struct FewOver {
    /// For each row id, the held rows found naming it.
    named_by: BTreeMap<RowId, Vec<RowId>>,
    seen: BTreeSet<RowId>,
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
impl FewOver {
    /// The rows of `ids` not followed yet, each to be asked for its names. A
    /// seed is not followed: a row that reached it is over the seeds already.
    fn next(
        &mut self,
        ids: impl IntoIterator<Item = RowId>,
        seeds: &BTreeSet<RowId>,
    ) -> Vec<RowId> {
        ids.into_iter()
            .filter(|i| self.seen.insert(*i) && !seeds.contains(i))
            .collect()
    }

    /// `row` names `named`.
    fn names(&mut self, row: RowId, named: RowId) {
        self.named_by.entry(named).or_default().push(row);
    }

    /// The candidates that reach a seed, and those that are one.
    fn over(self, candidates: &BTreeSet<RowId>, seeds: &BTreeSet<RowId>) -> BTreeSet<RowId> {
        let mut reach: BTreeSet<RowId> = BTreeSet::new();
        let mut todo: Vec<RowId> = seeds.iter().copied().collect();
        while let Some(x) = todo.pop() {
            for r in self.named_by.get(&x).into_iter().flatten() {
                if reach.insert(*r) {
                    todo.push(*r);
                }
            }
        }
        candidates
            .iter()
            .filter(|c| reach.contains(c) || seeds.contains(c))
            .copied()
            .collect()
    }
}

/// sqlite: [`FewOver`]'s answer, `None` where the store holds more than
/// [`FEW`] rows of `families`.
#[cfg(feature = "sqlite")]
fn few_over_sqlite(
    conn: &rusqlite::Connection,
    seeds: &[RowId],
    families: &[String],
) -> Result<Option<BTreeSet<RowId>>, Error> {
    let be = |e: rusqlite::Error| backend("ceg_statements over", e);
    let params: Vec<&dyn rusqlite::ToSql> =
        families.iter().map(|f| f as &dyn rusqlite::ToSql).collect();
    let candidates = ids_where_sqlite(
        conn,
        &format!(
            "SELECT DISTINCT row_id FROM ceg_statements INDEXED BY ceg_statements_family_row \
             WHERE family IN ({}) LIMIT {}",
            marks(families.len()),
            FEW + 1
        ),
        &params,
    )?;
    if candidates.len() > FEW {
        return Ok(None);
    }
    let seeds: BTreeSet<RowId> = seeds.iter().copied().collect();
    let mut walk = FewOver::default();
    let mut frontier = walk.next(candidates.iter().copied(), &seeds);
    while !frontier.is_empty() {
        let mut named = Vec::new();
        for chunk in frontier.chunks(CHUNK) {
            let mut st = conn
                .prepare_cached(&format!(
                    "SELECT n.row_id, n.named_row_id FROM ceg_row_names n \
                     WHERE n.row_id IN ({}) AND {HELD_N}",
                    marks(chunk.len())
                ))
                .map_err(be)?;
            let mut rows = st
                .query(rusqlite::params_from_iter(chunk.iter().map(|i| &i.0[..])))
                .map_err(be)?;
            while let Some(r) = rows.next().map_err(be)? {
                let row = row_id_of(&r.get::<_, Vec<u8>>(0).map_err(be)?, "over")?;
                let to = row_id_of(&r.get::<_, Vec<u8>>(1).map_err(be)?, "over")?;
                walk.names(row, to);
                named.push(to);
            }
        }
        frontier = walk.next(named, &seeds);
    }
    Ok(Some(walk.over(&candidates, &seeds)))
}

/// sqlite: the held seeds and the rows over them, kept to `families` when
/// any are given.
#[cfg(feature = "sqlite")]
fn over_sqlite(
    conn: &rusqlite::Connection,
    seeds: &[RowId],
    families: &[String],
) -> Result<BTreeSet<RowId>, Error> {
    if !families.is_empty() {
        if let Some(few) = few_over_sqlite(conn, seeds, families)? {
            return Ok(few);
        }
    }
    let mut out = BTreeSet::new();
    let narrow = if families.is_empty() {
        String::new()
    } else {
        format!(" AND s.family IN ({})", marks(families.len()))
    };
    for chunk in seeds.chunks(CHUNK) {
        let blobs: Vec<&[u8]> = chunk.iter().map(|i| &i.0[..]).collect();
        let mut params: Vec<&dyn rusqlite::ToSql> =
            blobs.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
        params.extend(families.iter().map(|f| f as &dyn rusqlite::ToSql));
        // The held seeds, and the rows over them.
        out.extend(ids_where_sqlite(
            conn,
            &format!(
                "SELECT DISTINCT s.row_id FROM ceg_statements s WHERE s.row_id IN ({}) \
                 AND s.row_type IS NOT NULL{narrow}",
                marks(chunk.len())
            ),
            &params,
        )?);
        out.extend(ids_where_sqlite(
            conn,
            &format!(
                "WITH RECURSIVE d(id) AS (SELECT n.row_id FROM ceg_row_names n \
                 WHERE n.named_row_id IN ({}) AND {HELD_N} UNION SELECT n.row_id FROM d \
                 JOIN ceg_row_names n ON n.named_row_id = d.id WHERE {HELD_N}) \
                 SELECT DISTINCT s.row_id FROM d CROSS JOIN ceg_statements s \
                 INDEXED BY ceg_statements_row_id ON s.row_id = d.id \
                 WHERE s.row_type IS NOT NULL{narrow}",
                marks(chunk.len())
            ),
            &params,
        )?);
    }
    Ok(out)
}

/// sqlite: `ids` and every row behind them, by any name through held rows; `None` where that is
/// more than `most`.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_behind_sqlite(
    conn: &rusqlite::Connection,
    ids: &[RowId],
    most: usize,
) -> Result<Option<BTreeSet<RowId>>, Error> {
    let mut out: BTreeSet<RowId> = ids.iter().copied().collect();
    for chunk in ids.chunks(CHUNK) {
        let sql = format!(
            "WITH RECURSIVE p(id) AS (SELECT n.named_row_id FROM ceg_row_names n \
             WHERE n.row_id IN ({}) AND {HELD_N} UNION SELECT n.named_row_id FROM p \
             JOIN ceg_row_names n ON n.row_id = p.id WHERE {HELD_N}) \
             SELECT id FROM p LIMIT {}",
            marks(chunk.len()),
            most.saturating_add(1)
        );
        let blobs: Vec<&[u8]> = chunk.iter().map(|i| &i.0[..]).collect();
        let params: Vec<&dyn rusqlite::ToSql> =
            blobs.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
        out.extend(ids_where_sqlite(conn, &sql, &params)?);
        if out.len() > most {
            return Ok(None);
        }
    }
    Ok(Some(out))
}

/// postgres: [`rows_behind_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_behind_postgres<C>(
    client: &C,
    ids: &[RowId],
    most: usize,
) -> Result<Option<BTreeSet<RowId>>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let mut out: BTreeSet<RowId> = ids.iter().copied().collect();
    for chunk in ids.chunks(CHUNK) {
        let sql = format!(
            "WITH RECURSIVE p(id) AS (SELECT n.named_row_id FROM cirislens.ceg_row_names n \
             WHERE n.row_id = ANY($1) AND {HELD_N_PG} UNION SELECT n.named_row_id FROM p \
             JOIN cirislens.ceg_row_names n ON n.row_id = p.id WHERE {HELD_N_PG}) \
             SELECT id FROM p LIMIT {}",
            most.saturating_add(1)
        );
        out.extend(ids_where_postgres(client, &sql, &[&byte_list(chunk)]).await?);
        if out.len() > most {
            return Ok(None);
        }
    }
    Ok(Some(out))
}

/// sqlite: the rows a [`RowSelector`] finds, ascending.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_where_sqlite(
    conn: &rusqlite::Connection,
    selector: &RowSelector,
) -> Result<Vec<RowId>, Error> {
    let out: BTreeSet<RowId> = match selector {
        RowSelector::Sub(sub) => ids_where_sqlite(
            conn,
            "SELECT DISTINCT row_id FROM ceg_statements WHERE sub = ?1 AND row_type IS NOT NULL",
            &[sub],
        )?,
        RowSelector::Signer(signer) => match kid_of(signer) {
            Some(kid) => ids_where_sqlite(
                conn,
                "SELECT DISTINCT row_id FROM ceg_statements WHERE kid = ?1 \
                 AND row_type IS NOT NULL",
                &[&&kid[..]],
            )?,
            None => BTreeSet::new(),
        },
        RowSelector::OccurrenceKey(key) => {
            let [a, b] = occurrence_families();
            ids_where_sqlite(
                conn,
                "SELECT row_id FROM ceg_statements INDEXED BY ceg_statements_identity_key \
                 WHERE identity_key_id = ?1 AND family IN (?2, ?3) \
                 UNION SELECT row_id FROM ceg_statements \
                 INDEXED BY ceg_statements_occurrence_key \
                 WHERE occurrence_key_id = ?1 AND family IN (?2, ?3)",
                &[key, &a, &b],
            )?
        }
        RowSelector::LaneRows(key) => {
            let [r, v, a, b] = lane_families();
            ids_where_sqlite(
                conn,
                "SELECT row_id FROM ceg_statements INDEXED BY ceg_statements_sub_family_row \
                 WHERE sub = ?1 AND family IN (?2, ?3, ?4, ?5) \
                 UNION SELECT row_id FROM ceg_statements \
                 INDEXED BY ceg_statements_identity_key \
                 WHERE identity_key_id = ?1 AND family IN (?4, ?5) \
                 UNION SELECT row_id FROM ceg_statements \
                 INDEXED BY ceg_statements_occurrence_key \
                 WHERE occurrence_key_id = ?1 AND family IN (?4, ?5)",
                &[key, &r, &v, &a, &b],
            )?
        }
        RowSelector::Naming(id) => ids_where_sqlite(
            conn,
            "SELECT DISTINCT n.row_id FROM ceg_row_names n WHERE n.named_row_id = ?1 AND EXISTS \
             (SELECT 1 FROM ceg_statements h WHERE h.row_id = n.row_id \
              AND h.row_type IS NOT NULL)",
            &[&&id.0[..]],
        )?,
        RowSelector::TargetedByRecord(id) => ids_where_sqlite(
            conn,
            // CROSS JOIN: from the rows that name `id`, never from every
            // `key:record` the store holds (v63.4.0).
            "SELECT DISTINCT n.row_id FROM ceg_row_names n CROSS JOIN ceg_statements s \
             ON s.row_id = n.row_id WHERE n.named_row_id = ?1 AND n.role = 'target' \
             AND s.family = ?2",
            &[&&id.0[..], &record_family()],
        )?,
        RowSelector::Targeting => ids_where_sqlite(
            conn,
            &format!(
                "SELECT DISTINCT n.row_id FROM ceg_row_names n WHERE n.role = 'target' \
                 AND {HELD_N}"
            ),
            &[],
        )?,
        RowSelector::Past(seeds) => {
            let mut out: BTreeSet<RowId> = seeds.iter().copied().collect();
            let held = format!(
                "EXISTS (SELECT 1 FROM ceg_statements h WHERE h.row_id = n.row_id \
                 AND h.row_type IS NOT NULL AND {})",
                past_name_sql()
            );
            for chunk in seeds.chunks(CHUNK) {
                let sql = format!(
                    "WITH RECURSIVE p(id) AS (SELECT n.named_row_id FROM ceg_row_names n \
                     WHERE n.row_id IN ({}) AND {held} UNION SELECT n.named_row_id FROM p \
                     JOIN ceg_row_names n ON n.row_id = p.id WHERE {held}) SELECT id FROM p",
                    marks(chunk.len())
                );
                let blobs: Vec<&[u8]> = chunk.iter().map(|i| &i.0[..]).collect();
                let params: Vec<&dyn rusqlite::ToSql> =
                    blobs.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
                out.extend(ids_where_sqlite(conn, &sql, &params)?);
            }
            out
        }
        RowSelector::Over(seeds) => over_sqlite(conn, seeds, &[])?,
        RowSelector::OverIn(seeds, families) => over_sqlite(conn, seeds, families)?,
        RowSelector::RoomRoster(group) => ids_where_sqlite(
            conn,
            // CROSS JOIN: from the room's entries, never from the statements.
            "SELECT DISTINCT s.row_id FROM ceg_room_rows r CROSS JOIN ceg_statements s \
             ON s.statement_id = r.statement_id WHERE r.group_id = ?1 \
             AND s.row_type IS NOT NULL",
            &[&&group[..]],
        )?,
    };
    Ok(out.into_iter().collect())
}

/// How many statements one backfill batch reads.
const BATCH: i64 = 500;

/// sqlite: read every statement still at `index_v = 0` for the V309 columns
/// and the attached-head name, and mark it. Idempotent and batched; one
/// empty-index probe where nothing is left. Returns the statements read.
///
/// # Errors
/// sqlite errors.
#[cfg(any(feature = "sqlite", feature = "ceg"))]
pub fn backfill_sqlite(conn: &mut rusqlite::Connection) -> Result<u64, Error> {
    let be = |e: rusqlite::Error| backend("ceg_statements index backfill", e);
    let mut total = 0u64;
    loop {
        let batch: Vec<(Vec<u8>, String, Vec<u8>)> = {
            let mut st = conn
                .prepare(
                    "SELECT statement_id, typ, bytes FROM ceg_statements \
                     INDEXED BY ceg_statements_index_pending WHERE index_v = 0 \
                     ORDER BY statement_id LIMIT ?1",
                )
                .map_err(be)?;
            let rows = st
                .query_map([BATCH], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(be)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(be)?
        };
        if batch.is_empty() {
            return Ok(total);
        }
        let tx = crate::store::sqlite_conn_model::write_tx(conn).map_err(be)?;
        for (sid, typ, bytes) in &batch {
            let read = (typ == super::store::ROW_TYP)
                .then(|| crate::ask::rows::decode_statement(bytes))
                .map(|d| d.ok());
            match read {
                // A signed object: no row columns.
                None => {
                    tx.execute(
                        "UPDATE ceg_statements SET index_v = 1 WHERE statement_id = ?1",
                        [sid],
                    )
                    .map_err(be)?;
                }
                // A row statement that does not decode: never retried.
                Some(None) => {
                    tx.execute(
                        "UPDATE ceg_statements SET index_v = 2 WHERE statement_id = ?1",
                        [sid],
                    )
                    .map_err(be)?;
                }
                Some(Some(row)) => {
                    let c = scan_columns_of(&row);
                    tx.execute(
                        "UPDATE ceg_statements SET identity_key_id = ?1, \
                         occurrence_key_id = ?2, address = ?4, index_v = 1 \
                         WHERE statement_id = ?3",
                        rusqlite::params![
                            c.identity_key_id,
                            c.occurrence_key_id,
                            sid,
                            super::store::stored_address(&row)
                        ],
                    )
                    .map_err(be)?;
                    if let Some(att) = c.attached {
                        tx.execute(
                            "INSERT OR IGNORE INTO ceg_row_names (row_id, named_row_id, role) \
                             VALUES (?1, ?2, ?3)",
                            rusqlite::params![&row.row_id.0[..], &att.0[..], ATTACHED_ROLE],
                        )
                        .map_err(be)?;
                    }
                }
            }
        }
        tx.commit().map_err(be)?;
        total += u64::try_from(batch.len()).unwrap_or(u64::MAX);
    }
}

/// v63.7.0 (V318) — sqlite: give each held membership record with no entry in
/// `ceg_room_rows` its entry. It looks at the rows of [`room_families`] alone,
/// so a full store costs what its rooms' membership records cost; with none
/// left it is one read of those index entries. Runs at every open: a record
/// written by an older persist is found too. A row that does not decode gets
/// an entry with no group. Returns the entries written.
///
/// # Errors
/// sqlite errors.
#[cfg(any(feature = "sqlite", feature = "ceg"))]
pub fn fill_room_rows_sqlite(conn: &mut rusqlite::Connection) -> Result<u64, Error> {
    let be = |e: rusqlite::Error| backend("ceg_room_rows fill", e);
    let [a, b] = room_families();
    let mut total = 0u64;
    loop {
        let batch: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut st = conn
                .prepare(
                    "SELECT s.statement_id, s.bytes FROM ceg_statements s \
                     INDEXED BY ceg_statements_family_row WHERE s.family IN (?1, ?2) \
                     AND NOT EXISTS (SELECT 1 FROM ceg_room_rows r \
                     WHERE r.statement_id = s.statement_id) LIMIT ?3",
                )
                .map_err(be)?;
            let rows = st
                .query_map(rusqlite::params![a, b, BATCH], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .map_err(be)?;
            rows.collect::<Result<_, _>>().map_err(be)?
        };
        if batch.is_empty() {
            return Ok(total);
        }
        let tx = crate::store::sqlite_conn_model::write_tx(conn).map_err(be)?;
        for (sid, bytes) in &batch {
            tx.execute(
                "INSERT OR IGNORE INTO ceg_room_rows (statement_id, group_id) VALUES (?1, ?2)",
                rusqlite::params![sid, room_of_bytes(bytes).as_ref().map(|g| &g[..])],
            )
            .map_err(be)?;
        }
        tx.commit().map_err(be)?;
        total += u64::try_from(batch.len()).unwrap_or(u64::MAX);
    }
}

/// [`room_of`] a held statement.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn room_of_bytes(bytes: &[u8]) -> Option<[u8; 32]> {
    let row = crate::ask::rows::decode_statement(bytes).ok()?;
    room_of(&row.family, &row.payload)
}

/// v63.4.1 -- sqlite: give every row statement with no address its address, or
/// the word for "none", in transactions of [`ADDRESS_BATCH`] rows, BEFORE
/// migration V316. V316 marks every such row to be read again in ONE
/// statement: on a full store that rewrote the whole table twice, in one
/// transaction that a kill undid, and spilled to a temporary file that not
/// every system has a folder for. With no such row left it marks none. Resumable: what a
/// batch wrote is not read again. Returns the rows written.
///
/// # Errors
/// sqlite errors.
#[cfg(any(feature = "sqlite", feature = "ceg"))]
pub(crate) fn fill_addresses_sqlite(
    conn: &mut rusqlite::Connection,
    max_batches: Option<usize>,
) -> Result<u64, Error> {
    let be = |e: rusqlite::Error| backend("ceg_statements addresses", e);
    let mut total = 0u64;
    let mut batches = 0usize;
    while max_batches.is_none_or(|m| batches < m) {
        let batch: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut st = conn
                .prepare_cached(
                    "SELECT statement_id, bytes FROM ceg_statements \
                     INDEXED BY ceg_statements_unaddressed \
                     WHERE address IS NULL AND family IS NOT NULL AND index_v = 1 LIMIT ?1",
                )
                .map_err(be)?;
            let rows = st
                .query_map([ADDRESS_BATCH], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(be)?;
            rows.collect::<Result<_, _>>().map_err(be)?
        };
        if batch.is_empty() {
            break;
        }
        let tx = crate::store::sqlite_conn_model::write_tx(conn).map_err(be)?;
        for (sid, bytes) in &batch {
            let address = crate::ask::rows::decode_statement(bytes).map_or_else(
                |_| super::store::NO_ADDRESS.to_owned(),
                |row| super::store::stored_address(&row),
            );
            tx.prepare_cached("UPDATE ceg_statements SET address = ?1 WHERE statement_id = ?2")
                .and_then(|mut st| st.execute(rusqlite::params![address, sid]))
                .map_err(be)?;
        }
        tx.commit().map_err(be)?;
        batches += 1;
        total += u64::try_from(batch.len()).unwrap_or(u64::MAX);
        if batches % 10 == 1 {
            tracing::info!(rows = total, "store upgrade: rows given their address");
        }
    }
    Ok(total)
}

/// The rows one transaction of [`fill_addresses_sqlite`] writes: a kill loses
/// at most these. Small on purpose: every page a batch changes is written to
/// the log and again to the store, and past 1,000 pages the log is copied back
/// in the middle of the work (17,100 rows: 446 MB written at 100, 662 at 250,
/// 914 at 1,000).
#[cfg(any(feature = "sqlite", feature = "ceg"))]
pub(crate) const ADDRESS_BATCH: i64 = 100;

// ---- postgres ----------------------------------------------------------------

#[cfg(feature = "postgres")]
fn byte_list(ids: &[RowId]) -> Vec<Vec<u8>> {
    ids.iter().map(|i| i.0.to_vec()).collect()
}

/// postgres: [`row_heads_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn row_heads_postgres<C>(
    client: &C,
    ids: &[RowId],
) -> Result<BTreeMap<RowId, RowHead>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let mut heads = Heads(BTreeMap::new());
    for chunk in ids.chunks(CHUNK) {
        let list = byte_list(chunk);
        let rows = client
            .query(
                "SELECT row_id, family, sub, author, kid, identity_key_id, occurrence_key_id \
                 FROM cirislens.ceg_statements WHERE row_id = ANY($1) AND row_type IS NOT NULL \
                 ORDER BY statement_id",
                &[&list],
            )
            .await
            .map_err(|e| backend("ceg_statements", e))?;
        for r in &rows {
            let g = |e: tokio_postgres::Error| backend("ceg_statements", e);
            heads.statement(
                row_id_of(&r.try_get::<_, Vec<u8>>(0).map_err(g)?, "ceg_statements")?,
                r.try_get(1).map_err(g)?,
                r.try_get(2).map_err(g)?,
                r.try_get(3).map_err(g)?,
                &r.try_get::<_, Vec<u8>>(4).map_err(g)?,
                r.try_get(5).map_err(g)?,
                r.try_get(6).map_err(g)?,
            )?;
        }
        let names = client
            .query(
                "SELECT row_id, named_row_id, role FROM cirislens.ceg_row_names \
                 WHERE row_id = ANY($1)",
                &[&list],
            )
            .await
            .map_err(|e| backend("ceg_row_names", e))?;
        for n in &names {
            let g = |e: tokio_postgres::Error| backend("ceg_row_names", e);
            heads.name(
                &row_id_of(&n.try_get::<_, Vec<u8>>(0).map_err(g)?, "ceg_row_names")?,
                row_id_of(&n.try_get::<_, Vec<u8>>(1).map_err(g)?, "ceg_row_names")?,
                &n.try_get::<_, String>(2).map_err(g)?,
            );
        }
    }
    Ok(heads.0)
}

#[cfg(feature = "postgres")]
async fn ids_where_postgres<C>(
    client: &C,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<BTreeSet<RowId>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    super::store::ids_postgres(client, sql, params)
        .await
        .map(|v| v.into_iter().collect())
}

/// postgres: [`few_over_sqlite`].
#[cfg(feature = "postgres")]
async fn few_over_postgres<C>(
    client: &C,
    seeds: &[RowId],
    families: &[String],
) -> Result<Option<BTreeSet<RowId>>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| backend("ceg_statements over", e);
    let fams = families.to_vec();
    let candidates = ids_where_postgres(
        client,
        &format!(
            "SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE family = ANY($1) LIMIT {}",
            FEW + 1
        ),
        &[&fams],
    )
    .await?;
    if candidates.len() > FEW {
        return Ok(None);
    }
    let seeds: BTreeSet<RowId> = seeds.iter().copied().collect();
    let mut walk = FewOver::default();
    let mut frontier = walk.next(candidates.iter().copied(), &seeds);
    while !frontier.is_empty() {
        let mut named = Vec::new();
        for chunk in frontier.chunks(CHUNK) {
            let list = byte_list(chunk);
            for r in client
                .query(
                    &format!(
                        "SELECT n.row_id, n.named_row_id FROM cirislens.ceg_row_names n \
                         WHERE n.row_id = ANY($1) AND {HELD_N_PG}"
                    ),
                    &[&list],
                )
                .await
                .map_err(be)?
            {
                let row = row_id_of(&r.try_get::<_, Vec<u8>>(0).map_err(be)?, "over")?;
                let to = row_id_of(&r.try_get::<_, Vec<u8>>(1).map_err(be)?, "over")?;
                walk.names(row, to);
                named.push(to);
            }
        }
        frontier = walk.next(named, &seeds);
    }
    Ok(Some(walk.over(&candidates, &seeds)))
}

/// postgres: [`over_sqlite`].
#[cfg(feature = "postgres")]
async fn over_postgres<C>(
    client: &C,
    seeds: &[RowId],
    families: &[String],
) -> Result<BTreeSet<RowId>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    if !families.is_empty() {
        if let Some(few) = few_over_postgres(client, seeds, families).await? {
            return Ok(few);
        }
    }
    let mut out = BTreeSet::new();
    let fams = families.to_vec();
    let narrow = if families.is_empty() {
        ""
    } else {
        " AND s.family = ANY($2)"
    };
    for chunk in seeds.chunks(CHUNK) {
        let list = byte_list(chunk);
        let params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = if families.is_empty() {
            vec![&list]
        } else {
            vec![&list, &fams]
        };
        out.extend(
            ids_where_postgres(
                client,
                &format!(
                    "SELECT DISTINCT s.row_id FROM cirislens.ceg_statements s \
                     WHERE s.row_id = ANY($1) AND s.row_type IS NOT NULL{narrow}"
                ),
                &params,
            )
            .await?,
        );
        out.extend(
            ids_where_postgres(
                client,
                &format!(
                    "WITH RECURSIVE d(id) AS (SELECT n.row_id FROM cirislens.ceg_row_names n \
                     WHERE n.named_row_id = ANY($1) AND {HELD_N_PG} UNION \
                     SELECT n.row_id FROM d \
                     JOIN cirislens.ceg_row_names n ON n.named_row_id = d.id \
                     WHERE {HELD_N_PG}) \
                     SELECT DISTINCT s.row_id FROM d JOIN cirislens.ceg_statements s \
                     ON s.row_id = d.id WHERE s.row_type IS NOT NULL{narrow}"
                ),
                &params,
            )
            .await?,
        );
    }
    Ok(out)
}

/// postgres: [`rows_where_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_where_postgres<C>(client: &C, selector: &RowSelector) -> Result<Vec<RowId>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let out: BTreeSet<RowId> = match selector {
        RowSelector::Sub(sub) => {
            ids_where_postgres(
                client,
                "SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE sub = $1 \
                 AND row_type IS NOT NULL",
                &[sub],
            )
            .await?
        }
        RowSelector::Signer(signer) => match kid_of(signer) {
            Some(kid) => {
                ids_where_postgres(
                    client,
                    "SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE kid = $1 \
                     AND row_type IS NOT NULL",
                    &[&&kid[..]],
                )
                .await?
            }
            None => BTreeSet::new(),
        },
        RowSelector::OccurrenceKey(key) => {
            let fams = occurrence_families().to_vec();
            ids_where_postgres(
                client,
                "SELECT row_id FROM cirislens.ceg_statements WHERE identity_key_id = $1 \
                 AND family = ANY($2) UNION SELECT row_id FROM cirislens.ceg_statements \
                 WHERE occurrence_key_id = $1 AND family = ANY($2)",
                &[key, &fams],
            )
            .await?
        }
        RowSelector::LaneRows(key) => {
            let lane = lane_families().to_vec();
            let occ = occurrence_families().to_vec();
            ids_where_postgres(
                client,
                "SELECT row_id FROM cirislens.ceg_statements WHERE sub = $1 AND family = ANY($2) \
                 UNION SELECT row_id FROM cirislens.ceg_statements \
                 WHERE identity_key_id = $1 AND family = ANY($3) \
                 UNION SELECT row_id FROM cirislens.ceg_statements \
                 WHERE occurrence_key_id = $1 AND family = ANY($3)",
                &[key, &lane, &occ],
            )
            .await?
        }
        RowSelector::Naming(id) => ids_where_postgres(
            client,
            "SELECT DISTINCT n.row_id FROM cirislens.ceg_row_names n WHERE n.named_row_id = $1 \
                 AND EXISTS (SELECT 1 FROM cirislens.ceg_statements h \
                 WHERE h.row_id = n.row_id AND h.row_type IS NOT NULL)",
            &[&&id.0[..]],
        )
        .await?,
        RowSelector::TargetedByRecord(id) => {
            ids_where_postgres(
                client,
                "SELECT DISTINCT n.row_id FROM cirislens.ceg_row_names n \
                 JOIN cirislens.ceg_statements s ON s.row_id = n.row_id \
                 WHERE n.named_row_id = $1 AND n.role = 'target' AND s.family = $2",
                &[&&id.0[..], &record_family()],
            )
            .await?
        }
        RowSelector::Targeting => {
            ids_where_postgres(
                client,
                &format!(
                    "SELECT DISTINCT n.row_id FROM cirislens.ceg_row_names n \
                     WHERE n.role = 'target' AND {HELD_N_PG}"
                ),
                &[],
            )
            .await?
        }
        RowSelector::Past(seeds) => {
            let mut out: BTreeSet<RowId> = seeds.iter().copied().collect();
            let held = format!(
                "EXISTS (SELECT 1 FROM cirislens.ceg_statements h WHERE h.row_id = n.row_id \
                 AND h.row_type IS NOT NULL AND {})",
                past_name_sql()
            );
            for chunk in seeds.chunks(CHUNK) {
                let list = byte_list(chunk);
                out.extend(
                    ids_where_postgres(
                        client,
                        &format!(
                            "WITH RECURSIVE p(id) AS (SELECT n.named_row_id \
                             FROM cirislens.ceg_row_names n WHERE n.row_id = ANY($1) \
                             AND {held} UNION SELECT n.named_row_id FROM p \
                             JOIN cirislens.ceg_row_names n ON n.row_id = p.id \
                             WHERE {held}) SELECT id FROM p"
                        ),
                        &[&list],
                    )
                    .await?,
                );
            }
            out
        }
        RowSelector::Over(seeds) => over_postgres(client, seeds, &[]).await?,
        RowSelector::OverIn(seeds, families) => over_postgres(client, seeds, families).await?,
        RowSelector::RoomRoster(group) => {
            ids_where_postgres(
                client,
                "SELECT DISTINCT s.row_id FROM cirislens.ceg_room_rows r \
                 JOIN cirislens.ceg_statements s ON s.statement_id = r.statement_id \
                 WHERE r.group_id = $1 AND s.row_type IS NOT NULL",
                &[&&group[..]],
            )
            .await?
        }
    };
    Ok(out.into_iter().collect())
}

/// postgres: [`backfill_sqlite`], one transaction per batch: a statement's
/// `index_v = 1` and its attached-head name are written together or not at
/// all, so a crash between them cannot leave a row marked read without its
/// name (v62.7.0 review). A concurrent second worker reads the same rows
/// and writes the same values (the name insert ignores a duplicate).
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn backfill_postgres(client: &mut deadpool_postgres::Object) -> Result<u64, Error> {
    let be = |e: tokio_postgres::Error| backend("ceg_statements index backfill", e);
    let mut total = 0u64;
    loop {
        let batch = client
            .query(
                "SELECT statement_id, typ, bytes FROM cirislens.ceg_statements \
                 WHERE index_v = 0 ORDER BY statement_id LIMIT $1",
                &[&BATCH],
            )
            .await
            .map_err(be)?;
        if batch.is_empty() {
            return Ok(total);
        }
        let tx = client.transaction().await.map_err(be)?;
        for r in &batch {
            let sid: Vec<u8> = r.try_get(0).map_err(be)?;
            let typ: String = r.try_get(1).map_err(be)?;
            let bytes: Vec<u8> = r.try_get(2).map_err(be)?;
            let read = (typ == super::store::ROW_TYP)
                .then(|| crate::ask::rows::decode_statement(&bytes))
                .map(|d| d.ok());
            match read {
                None => {
                    tx.execute(
                        "UPDATE cirislens.ceg_statements SET index_v = 1 \
                         WHERE statement_id = $1",
                        &[&sid],
                    )
                    .await
                    .map_err(be)?;
                }
                Some(None) => {
                    tx.execute(
                        "UPDATE cirislens.ceg_statements SET index_v = 2 \
                         WHERE statement_id = $1",
                        &[&sid],
                    )
                    .await
                    .map_err(be)?;
                }
                Some(Some(row)) => {
                    let c = scan_columns_of(&row);
                    if let Some(att) = c.attached {
                        tx.execute(
                            "INSERT INTO cirislens.ceg_row_names (row_id, named_row_id, \
                             role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                            &[&&row.row_id.0[..], &&att.0[..], &ATTACHED_ROLE],
                        )
                        .await
                        .map_err(be)?;
                    }
                    tx.execute(
                        "UPDATE cirislens.ceg_statements SET identity_key_id = $1, \
                         occurrence_key_id = $2, address = $4, index_v = 1 \
                         WHERE statement_id = $3",
                        &[
                            &c.identity_key_id,
                            &c.occurrence_key_id,
                            &sid,
                            &super::store::stored_address(&row),
                        ],
                    )
                    .await
                    .map_err(be)?;
                }
            }
        }
        tx.commit().await.map_err(be)?;
        total += u64::try_from(batch.len()).unwrap_or(u64::MAX);
    }
}

/// postgres: [`fill_room_rows_sqlite`]. Safe beside a second worker: both
/// write the same entries.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn fill_room_rows_postgres(client: &mut deadpool_postgres::Object) -> Result<u64, Error> {
    let be = |e: tokio_postgres::Error| backend("ceg_room_rows fill", e);
    let families = room_families().to_vec();
    let mut total = 0u64;
    loop {
        let batch = client
            .query(
                "SELECT s.statement_id, s.bytes FROM cirislens.ceg_statements s \
                 WHERE s.family = ANY($1) AND NOT EXISTS (SELECT 1 \
                 FROM cirislens.ceg_room_rows r WHERE r.statement_id = s.statement_id) LIMIT $2",
                &[&families, &BATCH],
            )
            .await
            .map_err(be)?;
        if batch.is_empty() {
            return Ok(total);
        }
        let tx = client.transaction().await.map_err(be)?;
        for r in &batch {
            let sid: Vec<u8> = r.try_get(0).map_err(be)?;
            let bytes: Vec<u8> = r.try_get(1).map_err(be)?;
            // The statement may be gone since the read: no entry then.
            tx.execute(
                "INSERT INTO cirislens.ceg_room_rows (statement_id, group_id) \
                 SELECT statement_id, $2 FROM cirislens.ceg_statements WHERE statement_id = $1 \
                 ON CONFLICT DO NOTHING",
                &[&sid, &room_of_bytes(&bytes).map(|g| g.to_vec())],
            )
            .await
            .map_err(be)?;
        }
        tx.commit().await.map_err(be)?;
        total += u64::try_from(batch.len()).unwrap_or(u64::MAX);
    }
}

/// The refusal for a held row statement that did not decode (`index_v = 2`):
/// carried as a [`Error::MalformedRow`] of plane [`UNDECODABLE_PLANE`] and
/// turned back into `ask::rows::Error::Undecodable` by the reads' caller.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn undecodable(row: Option<&[u8]>) -> Error {
    let hex: String = row
        .unwrap_or(&[])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Error::MalformedRow {
        plane: UNDECODABLE_PLANE,
        reason: "undecodable_row",
        message: format!("a held statement of row {hex} does not decode"),
    }
}

/// The plane of the [`Error::MalformedRow`] an indexed read refuses with when
/// a held statement did not decode.
pub const UNDECODABLE_PLANE: &str = "ceg_statements_index";

/// The row id an undecodable refusal ([`UNDECODABLE_PLANE`]) names, if it is
/// one. The id is the 64 hex digits after "of row " in the message.
#[must_use]
pub fn undecodable_row_of(e: &Error) -> Option<RowId> {
    let Error::MalformedRow { plane, message, .. } = e else {
        return None;
    };
    if *plane != UNDECODABLE_PLANE {
        return None;
    }
    let hex = message.strip_prefix("a held statement of row ")?;
    let hex = hex.split(' ').next()?;
    let mut out = [0u8; 32];
    if hex.len() != 64 {
        return Some(RowId(out));
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(RowId(out))
}

/// sqlite: refuse where a held row statement did not decode, and say whether
/// any statement still waits for its columns (`index_v = 0`: written by an
/// older persist after the open). Two partial-index probes, empty in the
/// ordinary case. The whole-store scan this replaces failed as a whole on
/// one undecodable statement, so every indexed read does too.
///
/// # Errors
/// [`Error::MalformedRow`] ([`UNDECODABLE_PLANE`]); sqlite errors.
#[cfg(feature = "sqlite")]
pub fn guard_sqlite(conn: &rusqlite::Connection) -> Result<bool, Error> {
    use rusqlite::OptionalExtension as _;
    let bad: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT row_id FROM ceg_statements INDEXED BY ceg_statements_index_undecodable \
             WHERE index_v = 2 LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| backend("ceg_statements guard", e))?;
    if let Some(row) = bad {
        return Err(undecodable(row.as_deref()));
    }
    let pending: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM ceg_statements INDEXED BY ceg_statements_index_pending \
             WHERE index_v = 0 LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| backend("ceg_statements guard", e))?;
    Ok(pending.is_some())
}

/// postgres: [`guard_sqlite`].
///
/// # Errors
/// [`Error::MalformedRow`] ([`UNDECODABLE_PLANE`]); postgres errors.
#[cfg(feature = "postgres")]
pub async fn guard_postgres<C>(client: &C) -> Result<bool, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| backend("ceg_statements guard", e);
    let r = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM cirislens.ceg_statements WHERE index_v = 2), \
             EXISTS (SELECT 1 FROM cirislens.ceg_statements WHERE index_v = 0)",
            &[],
        )
        .await
        .map_err(be)?;
    if r.try_get::<_, bool>(0).map_err(be)? {
        let row = client
            .query_opt(
                "SELECT row_id FROM cirislens.ceg_statements WHERE index_v = 2 LIMIT 1",
                &[],
            )
            .await
            .map_err(be)?
            .and_then(|r| r.try_get::<_, Option<Vec<u8>>>(0).ok().flatten());
        return Err(undecodable(row.as_deref()));
    }
    r.try_get::<_, bool>(1).map_err(be)
}
