//! v61 (CIRISPersist#934, S4a) — **the gated directory reads, decided once.**
//!
//! `list_scores`, `resolve_scores`, `list_attestation_log`,
//! `list_key_registration_history` and `list_derived_hex` were written twice,
//! in `store/{sqlite,postgres}.rs`, with the same refusals in the same order:
//! the #552 read log ahead of everything, the page bound, the caller-scope
//! gate, the cursor version, the quarantine serve consult, the trailing
//! cursor taken before that filter, the composer fold, the stored-token
//! decode, the hex decode. Each read is now one function here over a typed
//! read a backend answers ([`ReadPlanStore`]): the SQL and the row mapping.
//! It decides nothing.
//!
//! # Which instant each plan reads
//!
//! `resolve_scores` folds at the door's clock read (the verdict's `now`);
//! `list_attestation_log` consults the quarantine marker at its clock read.
//! The others read no instant.

use super::attestation_query::{
    placeholder, prefix_range_clause, Bind, Dialect, QueryRows, Statement,
};
use super::types::{
    AnnouncedOwnerState, Attestation, KeyRegistrationHistoryRow, KeyReplacementKind,
    OwnerBindingChange, ServePosition, ServedAttestation,
};
use super::{Error, FederationDirectory};
use crate::read::{AttestationCursor, AttestationFilter};
use crate::scope::CallerScope;

/// The largest page a scores or log read serves.
const MAX_PAGE: i64 = 10_000;

/// One `federation_key_registration_history` row as stored: the replacement
/// kind still its token.
#[derive(Debug, Clone)]
pub(crate) struct StoredKeyRegistrationHistory {
    /// The key the history is of.
    pub(crate) key_id: String,
    /// The replaced registration envelope, JSON text.
    pub(crate) registration_envelope: String,
    /// Its content hash, raw bytes.
    pub(crate) original_content_hash: Vec<u8>,
    /// The replaced classical scrub signature.
    pub(crate) scrub_signature_classical: String,
    /// The replaced PQC scrub signature.
    pub(crate) scrub_signature_pqc: Option<String>,
    /// The replaced scrub key.
    pub(crate) scrub_key_id: String,
    /// The replaced scrub instant.
    pub(crate) scrub_timestamp: chrono::DateTime<chrono::Utc>,
    /// When the row was replaced.
    pub(crate) replaced_at: chrono::DateTime<chrono::Utc>,
    /// The replacing record's hash.
    pub(crate) replaced_by_hash: String,
    /// The replaced row's `persist_row_hash`.
    pub(crate) replaced_row_hash: Option<String>,
    /// `replacement_kind`, the stored token.
    pub(crate) replacement_kind: String,
}

/// The read executor. Storage only: each method is the SQL for one typed
/// read, its rows in the read's order.
#[async_trait::async_trait]
pub(crate) trait ReadPlanStore: FederationDirectory + Sized {
    /// One `list_scores` page: the scores-plane rows `filter` and `scope`
    /// pin, minus the `filter.lifecycle` hidden ones, after `cursor`, newest
    /// first, at most `limit`.
    async fn read_scores_page(
        &self,
        filter: &AttestationFilter,
        scope: &CallerScope,
        cursor: Option<&AttestationCursor>,
        limit: i64,
    ) -> Result<Vec<Attestation>, Error>;

    /// The `scores` rows `filter` and `scope` pin, newest first, at most
    /// [`super::scores::RESOLVE_CANDIDATE_CAP`] (#456).
    async fn read_score_candidates(
        &self,
        filter: &AttestationFilter,
        scope: &CallerScope,
    ) -> Result<Vec<Attestation>, Error>;

    /// Every `supersedes` / `withdraws` / `recants` row by one of
    /// `attesters` (non-empty), whatever its subject or scope.
    async fn read_score_composers(&self, attesters: &[String]) -> Result<Vec<Attestation>, Error>;

    /// One owner-scope log page (#455): federation-tier rows of a
    /// registered type, `subject_key_id`'s when given, after `cursor`,
    /// newest first, at most `limit`. Byte-faithful, unfiltered.
    async fn read_attestation_log_page(
        &self,
        subject_key_id: Option<&str>,
        cursor: Option<&AttestationCursor>,
        limit: i64,
    ) -> Result<QueryRows, Error>;

    /// The key's registration history rows, oldest first.
    async fn read_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<Vec<StoredKeyRegistrationHistory>, Error>;

    /// The V149 rendition rows of `original_sha256`, by rendition hash.
    async fn read_renditions(
        &self,
        original_sha256: [u8; 32],
    ) -> Result<Vec<super::renditions::Rendition>, Error>;
}

/// The page bound both paged reads refuse outside of.
fn check_page_limit(limit: i64) -> Result<(), Error> {
    if (1..=MAX_PAGE).contains(&limit) {
        Ok(())
    } else {
        Err(Error::InvalidArgument(format!(
            "limit must be in [1, {MAX_PAGE}], got {limit}"
        )))
    }
}

/// The cursor versions this build reads.
fn check_cursor_version(cursor: Option<&AttestationCursor>) -> Result<(), Error> {
    match cursor {
        Some(c) if c.version != "v1" => Err(Error::InvalidArgument(format!(
            "AttestationCursor version {} unsupported; v1 only",
            c.version
        ))),
        _ => Ok(()),
    }
}

/// The next cursor: the page's trailing row when the page is full.
fn trailing_cursor(items: &[Attestation], limit: i64) -> Option<AttestationCursor> {
    match items.last() {
        Some(last) if items.len() as i64 == limit => Some(AttestationCursor::from_trailing(
            last.asserted_at,
            last.attestation_id.clone(),
        )),
        _ => None,
    }
}

/// v61.1.0 (review D6) — **the one-past-the-page cut** every read that
/// fetches `limit + 1` rows makes: refuse an executor that returned more
/// than one row past the page (it dropped its LIMIT, and its read was as wide
/// as the slice), keep at most `limit` rows, and say whether another row
/// existed. The #1225 subject read and the serve-stream reads cut here.
pub(crate) fn cut_one_past<T>(rows: &mut Vec<T>, limit: i64, door: &str) -> Result<bool, Error> {
    let page =
        usize::try_from(limit).map_err(|_| Error::Backend(format!("{door}: page size {limit}")))?;
    if rows.len() > page + 1 {
        return Err(Error::Backend(format!(
            "{door}: {} rows for a page of {page}",
            rows.len()
        )));
    }
    let more = rows.len() > page;
    rows.truncate(page);
    Ok(more)
}

/// v61.1.0 (#1190) — the most family prefixes one narrowed serve read takes.
/// Edge's decision queue names eleven.
pub(crate) const MAX_SERVE_PREFIXES: usize = 64;

/// v61.1.0 (#1190) — the largest page the family read serves (the bound of
/// every other paged read here).
pub(crate) const MAX_SERVE_PAGE: i64 = MAX_PAGE;

/// v61.1.0 (#1163 review M5) — the largest page the owner-binding feed
/// serves. Each node a page touches costs one `announced_owner_state` fold
/// (a live-delegation walk, the owner fold, a self-roster lookup per granter:
/// several directory reads), so the page bounds the call's fold work, not
/// just its rows. 500 is the fold page every other walk here takes
/// (`attestation_query::FOLD_PAGE`), keeps a page well inside one capsule
/// round trip, and at the canonical's announced-relay cadence (a pass a
/// minute) still drains a backlog of tens of thousands of candidate rows in
/// minutes.
pub(crate) const MAX_OWNER_FEED_PAGE: i64 = 500;

/// v61.1.0 (#1190, #1163 review D19) — the stable token a serve-stream read's
/// refused page size leads its message with.
pub(crate) const SERVE_LIMIT_OUT_OF_RANGE: &str = "serve_limit_out_of_range";

/// v61.1.0 (#1190 review D19) — the stable token a refused family-prefix
/// list (none, an empty prefix, too many) leads its message with.
pub(crate) const SERVE_PREFIXES_REFUSED: &str = "serve_prefixes_refused";

/// A serve-stream read's page bound: refused outside `[1, max]`, the message
/// led by [`SERVE_LIMIT_OUT_OF_RANGE`].
fn check_serve_limit(door: &str, limit: i64, max: i64) -> Result<(), Error> {
    if (1..=max).contains(&limit) {
        Ok(())
    } else {
        Err(Error::InvalidArgument(format!(
            "{SERVE_LIMIT_OUT_OF_RANGE}: {door}: limit must be in [1, {max}], got {limit}"
        )))
    }
}

/// v61.1.0 (#1190, #1163) — what narrows a read of the attestation serve
/// stream. The serve rule, the cursor and the order are the stream's own;
/// only the selection differs.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ServeNarrowing<'a> {
    /// The rows whose FAMILY starts with one of `family_prefixes` (#1190):
    /// the family as [`super::row_type::claim_token`] defines it, a `scores`
    /// row's envelope `dimension` and any other row's `attestation_type` (a
    /// composer's verb included). Byte prefixes, case-sensitive, as
    /// half-open ranges: no `LIKE`.
    Families {
        /// Family prefixes.
        family_prefixes: &'a [String],
    },
    /// The rows that can change a node's owner binding (#1163): every
    /// owner-binding `delegates_to` (the ownership dimension or the
    /// `delegation_purpose: owner_binding` marker, as
    /// `is_owner_binding_envelope`), and every `withdraws` / `recants` /
    /// `supersedes` attested to a key some owner-binding row is attested to.
    /// A superset on purpose: the verdict is the live-delegation fold, read
    /// per node by the plan, never this SQL.
    OwnerBindingChanges,
}

/// v61.1.0 (#1190, #1163) — one page of the serve stream as the executor
/// returns it, with the stream's head read before the page.
#[derive(Debug, Clone)]
pub(crate) struct ServedRows {
    /// The rows, in serve order, at most the fetch asked for.
    pub(crate) rows: Vec<ServedAttestation>,
    /// The greatest serve position over every held row, before the page.
    pub(crate) head: Option<ServePosition>,
    /// The executor's commit-safe watermark, read before the head
    /// ([`serve_settled_before`]): `None` where the head is exact (sqlite).
    pub(crate) settled_before: Option<chrono::DateTime<chrono::Utc>>,
    /// Envelope bytes decoded.
    pub(crate) bytes: u64,
    /// The backend that ran the statement.
    pub(crate) backend: crate::observe::StoreBackend,
}

/// v61.1.0 (#1190, #1163 review D3) — **THE serve rule**, as the predicates
/// over the held row `alias` (tables under the schema `prefix`): the
/// federation tier (E5: a local-tier row never reaches the serve surface),
/// the row-type serve filter (v53.0.0 #975, CC 2.4: under enforcement an
/// unregistered type is neither served nor replicated) and the purge plane
/// (v54.1.0 #1046: a tombstoned row is not served unless the tombstone is
/// void for it). `list_attestations_since` on both backends, the #1225
/// subject read and [`serve_stream_statement`] AND these in; none spells its
/// own. The row-type filter reads the enforcement in force on the calling
/// task, so build on the task, before a closure moves to a pool.
///
/// v62.0.0 (RL-fix2b; CC 5.3.4, lead ruling (A)) — `rooted` is THIS node's
/// standing ([`edition2::serve::this_node_is_rooted`](super::edition2::serve),
/// asked ONCE per call by the caller): `false` adds the serve wait
/// ([`served_while_unrooted_sql`]), so a federation-tier row a node that is
/// not rooted must not serve is excluded in the SQL, before the page is cut,
/// and paging neither stalls nor truncates.
#[must_use]
pub(crate) fn serve_rule_parts(
    dialect: Dialect,
    alias: &str,
    prefix: &str,
    rooted: bool,
) -> Vec<String> {
    let mut parts = vec![format!(
        "{alias}.tier = '{}'",
        super::types::attestation_tier::FEDERATION
    )];
    parts.extend(super::row_type::serve_filter_sql(
        &format!("{alias}.attestation_type"),
        dialect.row_type(),
    ));
    parts.push(super::steward_purge::served_under_purge_sql(
        alias, prefix, dialect,
    ));
    if !rooted {
        parts.push(served_while_unrooted_sql(dialect, alias));
    }
    parts
}

/// v62.0.0 (RL-fix2b) — **the SQL form of the serve wait**: the rows a node
/// that is not rooted still serves. A row at no commons scope, an owner
/// binding ([`owner_binding_marker_sql`]), or a bootstrap kind by its
/// dimension (`edition2::serve::BOOTSTRAP_DIMENSION_PREFIXES`). The same
/// decision as `edition2::serve::row_waits_unrooted`, negated.
pub(crate) fn served_while_unrooted_sql(dialect: Dialect, alias: &str) -> String {
    let commons = super::types::cohort_scope::commons()
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let bootstrap = super::edition2::serve::BOOTSTRAP_DIMENSION_PREFIXES
        .iter()
        .map(|p| format!("{alias}.dimension LIKE '{p}%'"))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!(
        "({alias}.cohort_scope NOT IN ({commons}) OR {owner} OR {bootstrap})",
        owner = owner_binding_marker_sql(dialect, alias)
    )
}

/// The dialect-specific spellings the serve-stream statements read. The
/// served row is aliased `fa` on both.
struct ServeSpelling {
    /// `FROM` target, with its alias and, on sqlite, its index pin.
    from: &'static str,
    /// The serve position expression (the V130 index's).
    pos: &'static str,
}

/// The sqlite spelling. The position expression is the V130
/// `federation_attestations_admitted` index's (sqlite matches an indexed
/// expression by the columns it resolves to, so the `fa.` qualifier is the
/// index's own expression), and the walk is pinned to that index
/// (`INDEXED BY`): unpinned and without statistics, a prefix narrowing can
/// take a dimension index and sort the family's whole history on every poll.
/// I1579 EXPLAINs both statements.
const SQLITE_SERVE: ServeSpelling = ServeSpelling {
    from: "federation_attestations fa INDEXED BY federation_attestations_admitted",
    pos: "COALESCE(fa.admitted_at, fa.promoted_at, fa.asserted_at)",
};

/// The postgres spelling: `admitted_at` is NOT NULL (V130), and
/// `(admitted_at, attestation_id)` is the `federation_attestations_admitted`
/// index.
const POSTGRES_SERVE: ServeSpelling = ServeSpelling {
    from: "cirislens.federation_attestations fa",
    pos: "fa.admitted_at",
};

fn serve_spelling(dialect: Dialect) -> &'static ServeSpelling {
    match dialect {
        Dialect::Sqlite => &SQLITE_SERVE,
        Dialect::Postgres => &POSTGRES_SERVE,
    }
}

/// v61.1.0 (#1190 review D13) — "the row `o`'s family starts with one of
/// `prefixes`" as SQL, the family as [`super::row_type::claim_token`] reads
/// it: a `scores` row by its `dimension`, every other row by its
/// `attestation_type`. Each prefix is one half-open range per arm
/// ([`prefix_range_clause`]). An empty list selects nothing.
pub(crate) fn family_prefix_sql(
    dialect: Dialect,
    o: &str,
    prefixes: &[String],
    binds: &mut Vec<Bind>,
) -> String {
    use super::types::attestation_type as at;
    if prefixes.is_empty() {
        return "1 = 0".to_owned();
    }
    let mut by_dimension = Vec::with_capacity(prefixes.len());
    let mut by_type = Vec::with_capacity(prefixes.len());
    for p in prefixes {
        by_dimension.push(prefix_range_clause(
            dialect,
            &format!("{o}.dimension"),
            p,
            binds,
        ));
        by_type.push(prefix_range_clause(
            dialect,
            &format!("{o}.attestation_type"),
            p,
            binds,
        ));
    }
    format!(
        "(({o}.attestation_type = '{scores}' AND ({dims})) \
          OR ({o}.attestation_type <> '{scores}' AND ({types})))",
        scores = at::SCORES,
        dims = by_dimension.join(" OR "),
        types = by_type.join(" OR "),
    )
}

/// `t` is an owner-binding row by its envelope, as
/// `admission::is_owner_binding_envelope` reads it: the ownership dimension,
/// or the CC 2.4.1.2 `delegation_purpose` marker. I1674 holds the two equal
/// over a set of envelopes on both backends.
pub(crate) fn owner_binding_marker_sql(dialect: Dialect, t: &str) -> String {
    use super::types::owner_binding;
    let purpose = match dialect {
        Dialect::Sqlite => {
            format!("json_extract({t}.attestation_envelope, '$.delegation_purpose')")
        }
        Dialect::Postgres => {
            format!("(({t}.attestation_envelope)::jsonb ->> 'delegation_purpose')")
        }
    };
    format!(
        "({t}.dimension = '{}' OR {purpose} = '{}')",
        owner_binding::DIMENSION,
        owner_binding::PURPOSE
    )
}

/// v61.1.0 (#1190, #1163) — THE serve-stream page statement, both dialects:
/// `narrowing`'s rows under the serve rule ([`serve_rule_parts`]), strictly
/// after `since` on `(serve position, attestation_id)` ([`ServePosition`];
/// the origin reads from the start), ascending, `LIMIT fetch`. It walks the
/// V130 `federation_attestations_admitted` index from the cursor.
pub(crate) fn serve_stream_statement(
    dialect: Dialect,
    narrowing: ServeNarrowing<'_>,
    since: Option<&ServePosition>,
    fetch: i64,
    rooted: bool,
) -> Statement {
    use super::types::attestation_type as at;
    let sp = serve_spelling(dialect);
    let prefix = dialect.schema_prefix();
    let mut binds: Vec<Bind> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    match narrowing {
        ServeNarrowing::Families { family_prefixes } => {
            // An empty list never reaches here (`check_serve_prefixes`);
            // were it to, it selects nothing rather than everything.
            parts.push(family_prefix_sql(
                dialect,
                "fa",
                family_prefixes,
                &mut binds,
            ));
        }
        ServeNarrowing::OwnerBindingChanges => {
            parts.push(format!(
                "fa.attestation_type IN ('{}', '{}', '{}', '{}')",
                at::DELEGATES_TO,
                at::SUPERSEDES,
                at::WITHDRAWS,
                at::RECANTS
            ));
            parts.push(format!(
                "((fa.attestation_type = '{dt}' AND {own}) \
                  OR (fa.attestation_type <> '{dt}' AND EXISTS ( \
                      SELECT 1 FROM {prefix}federation_attestations ob \
                       WHERE ob.attested_key_id = fa.attested_key_id \
                         AND ob.attestation_type = '{dt}' AND {ob})))",
                dt = at::DELEGATES_TO,
                own = owner_binding_marker_sql(dialect, "fa"),
                ob = owner_binding_marker_sql(dialect, "ob"),
            ));
        }
    }
    parts.extend(serve_rule_parts(dialect, "fa", prefix, rooted));
    if let Some((at_, id)) = ServePosition::resume_after(since) {
        binds.push(Bind::Time(at_));
        let a = placeholder(dialect, &binds);
        binds.push(Bind::Text(id));
        let b = placeholder(dialect, &binds);
        parts.push(match dialect {
            // `list_attestations_since`'s OR form, over the index's own
            // expression, behind a `>=` the planner can seek on: the OR
            // alone is not a range, and the walk would start at the oldest
            // row on every page.
            Dialect::Sqlite => format!(
                "({pos} >= {a} AND ({pos} > {a} OR fa.attestation_id > {b}))",
                pos = sp.pos,
            ),
            Dialect::Postgres => format!("({}, fa.attestation_id) > ({a}, {b})", sp.pos),
        });
    }
    binds.push(Bind::Int(fetch));
    let limit = placeholder(dialect, &binds);
    Statement {
        sql: format!(
            "SELECT {columns}, {pos} AS _pos FROM {from} WHERE {} \
             ORDER BY {pos} ASC, fa.attestation_id ASC LIMIT {limit}",
            parts.join(" AND "),
            columns = dialect.fa_columns(),
            from = sp.from,
            pos = sp.pos,
        ),
        binds,
    }
}

/// v61.1.0 (#1190, #1163) — the stream's head: the greatest serve position
/// over every held row (any tier, any type), `_pos` and `attestation_id`.
/// One backward step of the V130 index.
pub(crate) fn serve_stream_head_statement(dialect: Dialect) -> Statement {
    let sp = serve_spelling(dialect);
    let selected_id = match dialect {
        Dialect::Sqlite => "fa.attestation_id",
        Dialect::Postgres => "fa.attestation_id::text",
    };
    Statement {
        sql: format!(
            "SELECT {pos} AS _pos, {selected_id} AS attestation_id FROM {from} \
             ORDER BY {pos} DESC, fa.attestation_id DESC LIMIT 1",
            pos = sp.pos,
            from = sp.from,
        ),
        binds: Vec::new(),
    }
}

/// v61.1.0 (#1190, #1163 review R2/H4) — on postgres, how long a serve
/// position may stay in flight: a writer assigns it
/// (`next_plane_position`: `MAX(admitted_at)`, then its clock) BEFORE its
/// write transaction, and commits it some time later, so a row can commit
/// below a head a reader has already seen. A position assigned more than
/// this long before the read is taken as committed.
///
/// WHY A LAG WINDOW, not the minimum position in flight: the in-flight
/// positions are not visible to a reader (they are uncommitted rows, and the
/// position is assigned before the transaction even begins), so the minimum
/// could only come from a registry every writer, in every process sharing
/// the database, joins before it reads `MAX(admitted_at)`: a migration and a
/// change to every write door. The position is the writer's wall clock (or
/// just above the committed maximum, which only moves it later), so "assigned
/// more than LAG ago" is readable from the position itself. The span it must
/// cover is the write door's: the in-process delegation lock is taken before
/// the position, so it is the transaction (the advisory cycle lock, the
/// cycle re-check, the insert and its projections), normally milliseconds.
/// 30 s is three orders of magnitude above that and costs an idle poller one
/// re-read of the last 30 s of the stream (at most a page). The window
/// assumes writer clocks within it of the reader's. BELIEVED, not enforced:
/// a write transaction held open past it can still commit below a high
/// water; a `statement_timeout` / `idle_in_transaction_session_timeout`
/// under it would make the bound hard.
pub(crate) const PG_SERVE_COMMIT_LAG_SECS: i64 = 30;

/// v61.1.0 (#1190, #1163 review R2/H4) — the executor's commit-safe
/// watermark at `now` (its clock, read BEFORE the head and the page):
/// `None` on sqlite, whose head is exact (its one writer assigns the
/// position inside the write transaction, above every committed position);
/// `now − PG_SERVE_COMMIT_LAG_SECS` on postgres.
#[must_use]
pub(crate) fn serve_settled_before(
    dialect: Dialect,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    match dialect {
        Dialect::Sqlite => None,
        Dialect::Postgres => Some(now - chrono::TimeDelta::seconds(PG_SERVE_COMMIT_LAG_SECS)),
    }
}

/// v61.1.0 (#1190, #1163 review R2/H4) — the head a resume may start from:
/// the head itself when it is below the watermark (or there is none), else
/// the watermark as a position before every row at its instant. Every
/// position below what this returns was settled when the read ran.
#[must_use]
pub(crate) fn commit_safe_head(
    head: Option<ServePosition>,
    settled_before: Option<chrono::DateTime<chrono::Utc>>,
) -> Option<ServePosition> {
    match (head, settled_before) {
        (Some(h), Some(w)) if h.admitted_at >= w => Some(ServePosition::new(w, String::new())),
        (head, _) => head,
    }
}

/// The narrowed serve read's refusals, led by [`SERVE_PREFIXES_REFUSED`]: no
/// prefix at all (that read is `list_attestations_since`), an empty prefix
/// (it would select every row), or more than [`MAX_SERVE_PREFIXES`].
fn check_serve_prefixes(family_prefixes: &[String]) -> Result<(), Error> {
    let door = "list_attestations_since_by_prefixes";
    let n = family_prefixes.len();
    if n == 0 {
        return Err(Error::InvalidArgument(format!(
            "{SERVE_PREFIXES_REFUSED}: {door}: name at least one family prefix; the \
             unnarrowed stream is list_attestations_since"
        )));
    }
    if n > MAX_SERVE_PREFIXES {
        return Err(Error::InvalidArgument(format!(
            "{SERVE_PREFIXES_REFUSED}: {door}: {n} prefixes, at most {MAX_SERVE_PREFIXES}"
        )));
    }
    if family_prefixes.iter().any(String::is_empty) {
        return Err(Error::InvalidArgument(format!(
            "{SERVE_PREFIXES_REFUSED}: {door}: an empty prefix matches every row"
        )));
    }
    Ok(())
}

/// Cut a serve-stream page fetched one row past `limit` ([`cut_one_past`]):
/// `next_cursor` is `Some` exactly when that row exists, and `high_water`
/// is the furthest position this read examined that is safe to resume from
/// ([`super::types::ServePage::high_water`]).
pub(crate) fn cut_serve_page(
    rows: &mut Vec<ServedAttestation>,
    limit: i64,
    since: Option<&ServePosition>,
    head: Option<ServePosition>,
    settled_before: Option<chrono::DateTime<chrono::Utc>>,
    door: &str,
) -> Result<(Option<ServePosition>, ServePosition), Error> {
    if cut_one_past(rows, limit, door)? {
        let next = rows
            .last()
            .map(ServedAttestation::serve_position)
            .ok_or_else(|| Error::Backend(format!("{door}: more past an empty page")))?;
        return Ok((Some(next.clone()), next));
    }
    // Nothing remains past the page: every held row up to the head read
    // before it was examined, so a resume from the head skips nothing this
    // read could have served, once the head is clamped below any position
    // still in flight.
    let high_water = [
        since.cloned(),
        rows.last().map(ServedAttestation::serve_position),
        commit_safe_head(head, settled_before),
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or_else(ServePosition::origin);
    Ok((None, high_water))
}

/// v61.1.0 (#1163 review M5) — the owner-binding feed's items: each node the
/// page's `rows` touch, at its LAST row in the page, in that order, with
/// `fold`'s answer for it. A fold that fails for a node is that node's item
/// ([`AnnouncedOwnerState::Unresolved`]), never the page's failure: one node
/// whose fold errors must not stall the cursor for every other node.
pub(crate) async fn owner_binding_items<'r, F, Fut>(
    rows: &'r [ServedAttestation],
    fold: F,
) -> Vec<OwnerBindingChange>
where
    F: Fn(&'r str) -> Fut,
    Fut: std::future::Future<Output = Result<AnnouncedOwnerState, Error>>,
{
    let mut last: std::collections::BTreeMap<&'r str, usize> = std::collections::BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        let node = r.attestation.attested_key_id.as_str();
        if !node.is_empty() {
            last.insert(node, i);
        }
    }
    let mut order: Vec<(usize, &'r str)> = last.into_iter().map(|(n, i)| (i, n)).collect();
    order.sort_unstable();
    let mut items = Vec::with_capacity(order.len());
    for (i, node) in order {
        let state = match fold(node).await {
            Ok(state) => state,
            Err(e) => AnnouncedOwnerState::Unresolved {
                reason: e.to_string(),
            },
        };
        items.push(OwnerBindingChange {
            node_key_id: node.to_owned(),
            state,
            position: rows[i].serve_position(),
        });
    }
    items
}

/// The read: every backend's `list_key_registration_history`. A stored
/// replacement token this build does not know is a refusal, never a row.
pub(crate) async fn list_key_registration_history_planned(
    dir: &impl ReadPlanStore,
    key_id: &str,
) -> Result<Vec<KeyRegistrationHistoryRow>, Error> {
    dir.read_key_registration_history(key_id)
        .await?
        .into_iter()
        .map(|r| {
            let replacement =
                KeyReplacementKind::from_token(&r.replacement_kind).ok_or_else(|| {
                    Error::Backend(format!("history replacement_kind {:?}", r.replacement_kind))
                })?;
            Ok(KeyRegistrationHistoryRow {
                key_id: r.key_id,
                registration_envelope: serde_json::from_str(&r.registration_envelope)
                    .map_err(|e| Error::Backend(format!("history envelope: {e}")))?,
                original_content_hash: hex::encode(r.original_content_hash),
                scrub_signature_classical: r.scrub_signature_classical,
                scrub_signature_pqc: r.scrub_signature_pqc,
                scrub_key_id: r.scrub_key_id,
                scrub_timestamp: r.scrub_timestamp,
                replaced_at: r.replaced_at,
                replaced_by_hash: r.replaced_by_hash,
                replaced_row_hash: r.replaced_row_hash,
                replacement,
            })
        })
        .collect()
}

/// The read: every backend's `list_derived_hex` (v45.0.0, #871).
pub(crate) async fn list_derived_hex_planned(
    dir: &impl ReadPlanStore,
    original_sha256_hex: &str,
) -> Result<Vec<super::renditions::Rendition>, Error> {
    let original = super::renditions::decode_sha256_hex(original_sha256_hex)?;
    dir.read_renditions(original).await
}

#[cfg(test)]
mod plan_witnesses {
    use super::*;
    use crate::federation::witness_rows::attestation;
    use chrono::{DateTime, Utc};

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn text(e: Error) -> String {
        e.to_string()
    }

    #[test]
    fn a_page_is_between_one_and_the_bound() {
        assert!(check_page_limit(1).is_ok());
        assert!(check_page_limit(MAX_PAGE).is_ok());
        assert!(check_page_limit(0).is_err());
        assert!(check_page_limit(-1).is_err());
        assert!(check_page_limit(MAX_PAGE + 1).is_err());
        assert!(check_serve_limit("door", 1, 50).is_ok());
        assert!(check_serve_limit("door", 50, 50).is_ok());
        for bad in [0, -3, 51] {
            let said = text(check_serve_limit("door", bad, 50).unwrap_err());
            assert!(
                said.contains(SERVE_LIMIT_OUT_OF_RANGE) && said.contains("door"),
                "{said}"
            );
        }
    }

    #[test]
    fn only_a_v1_cursor_is_read() {
        assert!(check_cursor_version(None).is_ok());
        let v1 = AttestationCursor::from_trailing(at("2026-06-01T00:00:00Z"), "a".into());
        assert!(check_cursor_version(Some(&v1)).is_ok());
        let mut v2 = v1.clone();
        v2.version = "v2".into();
        assert!(text(check_cursor_version(Some(&v2)).unwrap_err()).contains("v2"));
    }

    #[test]
    fn a_full_page_names_its_trailing_row_as_the_next_cursor() {
        let rows = |n: usize| -> Vec<Attestation> {
            (0..n)
                .map(|i| {
                    let mut r = attestation(
                        &format!("tc-{i}"),
                        "a",
                        "s",
                        "scores",
                        serde_json::json!({}),
                    );
                    r.asserted_at =
                        at("2026-06-01T00:00:00Z") + chrono::Duration::seconds(i as i64);
                    r
                })
                .collect()
        };
        let three = rows(3);
        let c = trailing_cursor(&three, 3).expect("a full page");
        assert_eq!(c.last_attestation_id, "tc-2");
        assert_eq!(c.last_asserted_at, three[2].asserted_at);
        assert!(
            trailing_cursor(&three, 4).is_none(),
            "a short page is the last"
        );
        assert!(
            trailing_cursor(&three, 2).is_none(),
            "only an exactly full page names one"
        );
        assert!(trailing_cursor(&[], 0).is_none());
    }

    #[test]
    fn the_one_past_cut_keeps_a_page_and_says_whether_more_existed() {
        let mut rows = vec![1, 2, 3];
        assert!(!cut_one_past(&mut rows, 3, "door").unwrap());
        assert_eq!(rows, [1, 2, 3]);
        let mut rows = vec![1, 2, 3, 4];
        assert!(cut_one_past(&mut rows, 3, "door").unwrap());
        assert_eq!(rows, [1, 2, 3], "the row past the page is cut");
        let mut rows = vec![1, 2, 3, 4, 5];
        let said = text(cut_one_past(&mut rows, 3, "door").unwrap_err());
        assert!(
            said.contains("door") && said.contains("5 rows for a page of 3"),
            "{said}"
        );
        let mut none: Vec<u8> = Vec::new();
        assert!(!cut_one_past(&mut none, 0, "door").unwrap());
        assert!(
            cut_one_past(&mut vec![1], -1, "door").is_err(),
            "a negative page"
        );
    }

    #[test]
    fn the_serve_rule_has_a_tier_a_row_type_a_purge_and_an_unrooted_part() {
        for d in [Dialect::Sqlite, Dialect::Postgres] {
            let rooted = serve_rule_parts(d, "fa", d.schema_prefix(), true);
            let unrooted = serve_rule_parts(d, "fa", d.schema_prefix(), false);
            assert_eq!(
                unrooted.len(),
                rooted.len() + 1,
                "only the unrooted node waits"
            );
            assert!(
                rooted[0].starts_with("fa.tier = 'federation'"),
                "{}",
                rooted[0]
            );
            assert!(
                rooted.iter().any(|p| p.contains("purge_tombstones")),
                "the purge plane"
            );
            assert!(
                rooted.iter().any(|p| p.contains("fa.attestation_type")),
                "the row-type filter"
            );
            assert!(!rooted.iter().any(|p| p.contains("cohort_scope NOT IN")));
            let wait = unrooted.last().unwrap();
            assert!(wait.contains("fa.cohort_scope NOT IN"), "{wait}");
            assert_eq!(wait, &served_while_unrooted_sql(d, "fa"));
        }
    }

    #[test]
    fn the_unrooted_wait_lets_commons_free_owner_binding_and_bootstrap_rows_through() {
        let sql = served_while_unrooted_sql(Dialect::Sqlite, "t");
        for scope in crate::federation::types::cohort_scope::commons() {
            assert!(sql.contains(&format!("'{scope}'")), "{sql}");
        }
        for p in crate::federation::edition2::serve::BOOTSTRAP_DIMENSION_PREFIXES {
            assert!(sql.contains(&format!("t.dimension LIKE '{p}%'")), "{sql}");
        }
        assert!(sql.contains(&owner_binding_marker_sql(Dialect::Sqlite, "t")));
        assert!(sql.starts_with("(t.cohort_scope NOT IN ("));
    }

    #[test]
    fn the_owner_binding_marker_reads_the_dimension_or_the_purpose() {
        use crate::federation::types::owner_binding;
        let sqlite = owner_binding_marker_sql(Dialect::Sqlite, "t");
        assert_eq!(
            sqlite,
            format!(
                "(t.dimension = '{}' OR json_extract(t.attestation_envelope, '$.delegation_purpose') = '{}')",
                owner_binding::DIMENSION,
                owner_binding::PURPOSE
            )
        );
        let pg = owner_binding_marker_sql(Dialect::Postgres, "t");
        assert!(
            pg.contains("::jsonb ->> 'delegation_purpose'") && pg.contains(owner_binding::PURPOSE),
            "{pg}"
        );
    }

    #[test]
    fn a_family_prefix_selects_a_scores_row_by_dimension_and_any_other_by_type() {
        let mut binds = Vec::new();
        assert_eq!(
            family_prefix_sql(Dialect::Sqlite, "o", &[], &mut binds),
            "1 = 0"
        );
        assert!(binds.is_empty());
        let sql = family_prefix_sql(
            Dialect::Sqlite,
            "o",
            &["goal:".into(), "key".into()],
            &mut binds,
        );
        assert!(
            sql.contains("o.attestation_type = 'scores' AND (")
                && sql.contains("o.attestation_type <> 'scores' AND ("),
            "{sql}"
        );
        assert!(
            sql.contains("o.dimension") && sql.contains("o.attestation_type"),
            "{sql}"
        );
        assert_eq!(binds.len(), 8, "two bounds per prefix per arm");
    }

    #[test]
    fn the_settled_watermark_lags_postgres_and_sqlite_has_none() {
        let now = at("2026-06-01T00:10:00Z");
        assert_eq!(serve_settled_before(Dialect::Sqlite, now), None);
        assert_eq!(
            serve_settled_before(Dialect::Postgres, now),
            Some(at("2026-06-01T00:09:30Z"))
        );
    }

    #[test]
    fn the_head_is_clamped_below_the_settled_watermark() {
        let w = at("2026-06-01T00:00:00Z");
        let below = ServePosition::new(at("2026-05-31T23:59:00Z"), "h");
        let equal = ServePosition::new(w, "h");
        let above = ServePosition::new(at("2026-06-01T00:00:01Z"), "h");
        assert_eq!(
            commit_safe_head(Some(below.clone()), Some(w)),
            Some(below.clone())
        );
        assert_eq!(
            commit_safe_head(Some(equal), Some(w)),
            Some(ServePosition::new(w, ""))
        );
        assert_eq!(
            commit_safe_head(Some(above.clone()), Some(w)),
            Some(ServePosition::new(w, ""))
        );
        assert_eq!(commit_safe_head(Some(above.clone()), None), Some(above));
        assert_eq!(commit_safe_head(None, Some(w)), None);
    }

    #[test]
    fn the_prefix_list_is_one_to_the_bound_and_none_empty() {
        let one = vec!["goal:".to_owned()];
        assert!(check_serve_prefixes(&one).is_ok());
        assert!(check_serve_prefixes(&vec!["p".to_owned(); MAX_SERVE_PREFIXES]).is_ok());
        for (bad, why) in [
            (Vec::<String>::new(), "at least one"),
            (vec!["p".to_owned(); MAX_SERVE_PREFIXES + 1], "at most"),
            (vec!["p".to_owned(), String::new()], "empty prefix"),
        ] {
            let said = text(check_serve_prefixes(&bad).unwrap_err());
            assert!(
                said.contains(SERVE_PREFIXES_REFUSED) && said.contains(why),
                "{said}"
            );
        }
    }

    fn served(id: &str, node: &str, secs: i64) -> ServedAttestation {
        let mut row = attestation(id, "a", node, "delegates_to", serde_json::json!({}));
        row.attested_key_id = node.to_owned();
        ServedAttestation {
            attestation: row,
            admitted_at: at("2026-06-01T00:00:00Z") + chrono::Duration::seconds(secs),
        }
    }

    #[tokio::test]
    async fn each_node_a_page_touches_is_an_item_at_its_last_row_in_that_order() {
        let rows = vec![
            served("r0", "node-a", 0),
            served("r1", "node-b", 1),
            served("r2", "node-a", 2),
            served("r3", "", 3),
            served("r4", "node-c", 4),
        ];
        let items = owner_binding_items(&rows, |node| {
            let node = node.to_owned();
            async move {
                if node == "node-c" {
                    Err(Error::Backend("fold broke".into()))
                } else {
                    Ok(AnnouncedOwnerState::Announced {
                        owner_key_id: format!("owner-of-{node}"),
                    })
                }
            }
        })
        .await;
        let seen: Vec<(&str, usize)> = items
            .iter()
            .map(|i| (i.node_key_id.as_str(), i.position.attestation_id.len()))
            .collect();
        assert_eq!(
            seen.iter().map(|s| s.0).collect::<Vec<_>>(),
            ["node-b", "node-a", "node-c"]
        );
        assert_eq!(items[0].position.attestation_id, "r1");
        assert_eq!(
            items[1].position.attestation_id, "r2",
            "the node's last row"
        );
        assert_eq!(
            items[1].state,
            AnnouncedOwnerState::Announced {
                owner_key_id: "owner-of-node-a".into()
            }
        );
        match &items[2].state {
            AnnouncedOwnerState::Unresolved { reason } => {
                assert!(reason.contains("fold broke"), "{reason}")
            }
            other => panic!("a failed fold is that node's item: {other:?}"),
        }
        assert!(
            owner_binding_items(&[], |_| async { Ok(AnnouncedOwnerState::NotAnnounced) })
                .await
                .is_empty()
        );
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod stored_read_witnesses {
    //! The two stored reads, over a sqlite store holding what they read.
    use super::*;
    use crate::store::test_backend::test_backend;

    #[tokio::test(flavor = "multi_thread")]
    async fn the_registration_history_reads_each_replaced_record_in_order() {
        let b = test_backend();
        assert!(list_key_registration_history_planned(&b, "rh-key")
            .await
            .unwrap()
            .is_empty());
        {
            let conn = b.conn_handle();
            let conn = conn.lock();
            for (hash, kind, replaced_by) in
                [("aa", "rebind", "r1"), ("bb", "invalid_replaced", "r2")]
            {
                conn.execute(
                    "INSERT INTO federation_key_registration_history (key_id, \
                        registration_envelope, original_content_hash, scrub_signature_classical, \
                        scrub_signature_pqc, scrub_key_id, scrub_timestamp, replaced_at, \
                        replaced_by_hash, replaced_row_hash, replacement_kind) \
                     VALUES ('rh-key', '{\"k\":1}', ?1, 'sig', NULL, 'rh-scrub', \
                        '2026-06-01T00:00:00Z', '2026-06-02T00:00:00Z', ?2, 'row-hash', ?3)",
                    rusqlite::params![hex::decode(hash.repeat(32)).unwrap(), replaced_by, kind],
                )
                .unwrap();
            }
        }
        let rows = list_key_registration_history_planned(&b, "rh-key")
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].key_id, "rh-key");
        assert_eq!(rows[0].original_content_hash, "aa".repeat(32));
        assert_eq!(rows[0].replaced_by_hash, "r1");
        assert_eq!(rows[0].registration_envelope, serde_json::json!({"k": 1}));
        assert_eq!(rows[0].replacement, KeyReplacementKind::Rebind);
        assert_eq!(rows[1].replacement, KeyReplacementKind::InvalidReplaced);
        assert!(list_key_registration_history_planned(&b, "other")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_derived_renditions_of_an_original_are_its_own_and_its_hex_is_checked() {
        let b = test_backend();
        let original = [7u8; 32];
        {
            let conn = b.conn_handle();
            let conn = conn.lock();
            for (n, original) in [(1u8, original), (2u8, original), (3u8, [8u8; 32])] {
                conn.execute(
                    "INSERT INTO blob_renditions (rendition_sha256, original_sha256, format, \
                        size, width, height, role, source_attestation_id, cohort_scope) \
                     VALUES (?1, ?2, 'image/png', 10, 4, 3, 'thumbnail', 'src', 'federation')",
                    rusqlite::params![vec![n; 32], original.to_vec()],
                )
                .unwrap();
            }
        }
        let got = list_derived_hex_planned(&b, &hex::encode(original))
            .await
            .unwrap();
        assert_eq!(
            got.iter()
                .map(|r| r.rendition_sha256_hex.clone())
                .collect::<Vec<_>>(),
            [hex::encode([1u8; 32]), hex::encode([2u8; 32])]
        );
        assert_eq!(got[0].format, "image/png");
        assert!(list_derived_hex_planned(&b, &hex::encode([9u8; 32]))
            .await
            .unwrap()
            .is_empty());
        assert!(list_derived_hex_planned(&b, "not-hex").await.is_err());
    }
}
