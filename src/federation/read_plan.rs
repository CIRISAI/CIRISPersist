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
