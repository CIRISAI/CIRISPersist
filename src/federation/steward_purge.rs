//! v54.1.0 (CIRISPersist#1046, CIRISConstitution#165, CSD-108) — **the generic
//! steward purge door.**
//!
//! `evict_actor` / `evict_blob` (v3.5.0, v47.2.0) purge ONE plane — the bytes —
//! for one actor or one sha. This door extends that shape to any row
//! selection, authorised under GLOBAL TRUST-ROOT MODERATION, with an evidence
//! ledger. The constitutional reading is CIRISConstitution#165 as landed at
//! **rc8@8c8f536** (CC 2.4.1.1, CC 3.3.2, CC 4.5.3):
//!
//! 1. **Authorisation** is a cosigned `takedown_notice` (CC 3.3.2 shape) with
//!    the closed-set basis [`STEWARD_PURGE_BASIS`], `claimant_key_id` = the
//!    trust root's `community_key_id`, cosigned by distinct SEATS of the held
//!    root and counted under that root's own `consensus_protocol`
//!    ([`trust_root_counts_voices`](super::canonical_community::trust_root_counts_voices):
//!    in edition 2 each founder's cosign is its own statement, a voice),
//!    with `content_sha256` = the **selection digest**: SHA-256 over the CDE
//!    array of CDE-sorted, unique `"plane:id"` strings naming every purged
//!    record, derived included — a record is named by its plane identifier
//!    (`attestation_id`, `trace_id`, bytes by their sha256), never by content
//!    ([`selection_digest`]). An OPTIONAL `selection_counts` `{table: count}`
//!    lets the door refuse a drifted selection
//!    ([`token::SELECTION_COUNT_MISMATCH`]).
//!    The door asks about the SIGNERS (their standing under the root's
//!    protocol) and binds the subject through the digest — never through a
//!    caller-supplied verdict. There is NO override path: a changed selection
//!    has a different digest, so the only way past a mismatch is a fresh
//!    dry-run and a fresh notice.
//! 2. **Execution** is a TOMBSTONE BY DIGEST per record, citing the notice —
//!    never a forged `withdraws` (the root is neither the author nor the
//!    subject; a purge says the row never belonged). A tombstoned record is
//!    refused at every admission door that could bring it back
//!    ([`token::TOMBSTONED`]) and is never served to a peer.
//! 3. **Replication**: the tombstone travels as a [`PurgeBundle`] — the notice,
//!    its WHOLE cosignature set and the record ids, never content — and the
//!    receiver re-verifies it against its OWN trust root and re-derives the
//!    digest ([`apply_replicated_purge`]).
//! 4. **Hard delete** happens only on the explicit second call
//!    [`purge_finalize`], after the settle: a stated dwell of `W` = 72 h
//!    after the tombstone ([`PURGE_SETTLE_DWELL_SECS`]), never a peer
//!    acknowledgement ([`token::NOT_SETTLED`]).
//! 5. **Reach**: never a key (no key plane; key retirement is
//!    `key:revocation`, a separate act) and never the accountability record
//!    ([`ACCOUNTABILITY_RECORD_PREFIXES`]). A purge binds only nodes rooted at
//!    the same trust root: it is not global erasure (CC 3.2 T3, 4.2.1).
//! 6. **INTERIM — no human subject** until the notice is an admitted row a
//!    `reconsideration:{grounds}` can target (CC 4.5.5; the
//!    `takedown_notice:{basis}:v1` row arrives with the rc8 vendor): every
//!    selection is checked per record by [`human_subject_records`], fail
//!    closed ([`token::HUMAN_SUBJECT_PENDING_NOTICE_ROW`]). Retired when the
//!    row lands.
//!
//! The door is inert without the operator's go: nothing runs until a purge
//! is explicitly requested on a notice the trust root's quorum cosigned.
//!
//! Derived rows follow the reason: a `scores` row whose `evidence_refs`
//! resolve to a purged record (a trace id, a trace attestation id, an
//! attestation id), a trace's own `trace:complete:v1` attestation, and the
//! bytes a purged holding claim holds are in the SAME selection, digest and
//! ledger, transitively. The dry run's sample is the first 20 ids in JCS
//! order, a view of the ledger. `purge_notice_unknown`,
//! `purge_selection_malformed` and `purge_execution_incomplete` are
//! persist-local tokens; the other six are in the CC registry.
//!
//! The selection kinds are [`PurgeSelection`]: by actor, by explicit id
//! list, and the two classes the operator ruled on (#1040's mock-LLM traces,
//! #1043's rows the substrate would refuse to admit today). #1043's second
//! class (harness identities) was dropped by the operator's ruling: harness
//! rows on production stay, and Server selects by actor or by ids when it
//! needs a purge. A class is a pure row predicate
//! ([`PurgeSelection::selects_row`]) over ONE [`scan_attestations`] pass, plus
//! its seeds (an actor's traces, a model's traces); the derivation is
//! shared. A class like "rows of family F from issuer K in window W"
//! (CIRISServer#757's zero-scored `capacity:sustained_coherence:v1` rows) is
//! one more variant and one more predicate arm (dimension prefix, attester,
//! `asserted_at` window). It is NOT added here.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use super::types::{attestation_type, Attestation};
use super::{Error, FederationDirectory};

/// The closed set of refusal tokens this door raises, each the
/// [`Error::kind`] of an [`Error::PurgeRefused`].
pub mod token {
    /// The notice is absent, malformed, of another basis or kind, expired, or
    /// its cosigners do not meet the trust root's `consensus_protocol`
    /// (CIRISConstitution#165).
    pub const UNAUTHORISED: &str = "purge_unauthorised";
    /// The live selection's digest is not the one the notice names
    /// (CIRISConstitution#165). Body: `{expected, found}`.
    pub const SELECTION_DIGEST_MISMATCH: &str = "purge_selection_digest_mismatch";
    /// The live selection's count for a table is not the notice's
    /// (CIRISPersist#1046, CSD-108 §6 Q2). Body: `{table, expected, found}`.
    pub const SELECTION_COUNT_MISMATCH: &str = "purge_selection_count_mismatch";
    /// One record's retraction is not admissible: the purge ABORTS with
    /// nothing written — whole or not at all (CC 4.5.3). Body:
    /// `{record_id, plane, index, total, reason}`.
    pub const RETRACTION_INADMISSIBLE: &str = "purge_retraction_inadmissible";
    /// `purge_finalize` before the retraction round settled. Body:
    /// `{notice_id, executed_at, settles_at}`.
    pub const NOT_SETTLED: &str = "purge_not_settled";
    /// `purge_finalize` / `purge_status` / ledger for a notice this node never
    /// executed or applied. Body: `{notice_id}`.
    pub const NOTICE_UNKNOWN: &str = "purge_notice_unknown";
    /// An admission door refused a record a steward purge tombstoned. Body:
    /// `{record_id, notice_id}`.
    pub const TOMBSTONED: &str = "purge_tombstoned";
    /// The selection or bundle itself is malformed (an unparseable record id,
    /// an unsorted or duplicated bundle id list). Body: `{reason}`.
    pub const SELECTION_MALFORMED: &str = "purge_selection_malformed";
    /// INTERIM (CIRISConstitution rc8@8c8f536, CC session 2026-10-10): until
    /// the notice is an admitted row a `reconsideration:{grounds}` can target
    /// (CC 4.5.5, the `takedown_notice:{basis}:v1` family, which arrives with
    /// the rc8 vendor), a purge refuses a selection holding any record whose
    /// subject is a person, or cannot be shown not to be
    /// ([`human_subject_records`]). Persist-local. Body: `{records: [{record_id,
    /// subject, reason}]}`. Retired when the notice row lands.
    pub const HUMAN_SUBJECT_PENDING_NOTICE_ROW: &str = "purge_human_subject_pending_notice_row";
    /// v54.1.0 (Codex on PR #1057) — `purge_finalize` or the bundle serve
    /// read found an execution header whose stored tombstones are not its
    /// whole declared `record_count`. The header and its tombstones are one
    /// transaction ([`purge_put_execution`](super::FederationDirectory::purge_put_execution)),
    /// so this is a store that lost rows, never a state the door writes;
    /// re-running `purge_rows` (or re-applying the bundle) with the same
    /// notice completes it. Persist-local. Body: `{notice_id, record_count,
    /// tombstones}`.
    pub const EXECUTION_INCOMPLETE: &str = "purge_execution_incomplete";
    /// v55.0.0 (CIRISEdge v55) — bytes a tombstone withholds
    /// ([`purge_withheld`](super::purge_withheld)): the ONE token for "taken
    /// down", whether a byte door refuses them as
    /// [`BlobError::Purged`](crate::federation::BlobError::Purged) (whose
    /// `kind()` IS this constant) or a federation-plane door (the custody
    /// report's `here`) as [`Error::PurgeRefused`](crate::federation::Error::PurgeRefused).
    /// Body (the federation form): `{sha256_hex, notice_id, retryable: false}`.
    pub const BLOB_PURGED: &str = "blob_purged";
    /// RETRYABLE (CIRISPersist#1319) -- the takedown notice, its room or its
    /// content row is not held here yet. Body carries `retryable: true`.
    pub const CONTENT_UNBOUND: &str = "takedown_content_unbound";
    /// RETRYABLE (CIRISPersist#1319) -- the steward count cannot be read here
    /// yet. Body carries `retryable: true`.
    pub const COUNT_WAITING: &str = "purge_count_waiting";

    /// The tokens that are ordering gaps whatever the body's reason: the
    /// refusal is re-offered once the row it waits on lands.
    pub const WAITING: &[&str] = &[CONTENT_UNBOUND, COUNT_WAITING];

    /// Every token, for the registry and the from-disk witnesses.
    pub const ALL: &[&str] = &[
        UNAUTHORISED,
        SELECTION_DIGEST_MISMATCH,
        SELECTION_COUNT_MISMATCH,
        RETRACTION_INADMISSIBLE,
        NOT_SETTLED,
        NOTICE_UNKNOWN,
        TOMBSTONED,
        SELECTION_MALFORMED,
        HUMAN_SUBJECT_PENDING_NOTICE_ROW,
        EXECUTION_INCOMPLETE,
        BLOB_PURGED,
    ];
}

/// v55.0.0 (CIRISPersist#1055, from CIRISEdge's adopt of v54.1) — the closed
/// set of `reason` tokens a [`token::UNAUTHORISED`] body carries, so an adopter
/// maps an ORDERING GAP (retryable, capped) apart from a VERDICT (terminal)
/// without reading prose. The body is `{notice_id, reason, retryable,
/// detail}`: `reason` one of these, `retryable` = [`is_retryable`]`(reason)`,
/// `detail` the prose (before v55.0.0 the prose was `reason`).
///
/// A replicated bundle is judged against the receiver's OWN trust root: a
/// receiver that does not hold the claimant root's row (or a cosigner's key
/// record) YET refuses it, and the same bundle authorises once that row
/// lands. That is the gap; everything else is a verdict on the bytes or on
/// the root as this node holds it.
pub mod unauthorised_reason {
    /// No community row at the claimant id: the trust root is not held YET.
    /// **Retryable.**
    pub const ROOT_NOT_HELD: &str = "root_not_held";
    /// A row is held at the claimant id but does not root (its chain is not
    /// held whole, or it never passed the accord door). **Retryable**: an
    /// accord birth replaces a row that does not root.
    pub const ROOT_NOT_ROOTED: &str = "root_not_rooted";
    /// A cosigning seat's key record is not held YET. **Retryable.**
    pub const COSIGNER_KEY_NOT_HELD: &str = "cosigner_key_not_held";
    /// The notice is asserted beyond the clock-skew bound in this node's
    /// future: it authorises once this node's clock reaches it.
    /// **Retryable.**
    pub const NOT_YET_VALID: &str = "not_yet_valid";
    /// The held trust root is stalled (CC 3.2 T7): valid but non-admitting.
    /// Terminal.
    pub const STALLED: &str = "stalled";
    /// The notice's window has closed. Terminal.
    pub const EXPIRED: &str = "expired";
    /// A cosignature is not a seat on the held trust root. Terminal.
    pub const NOT_A_SEAT: &str = "not_a_seat";
    /// A seat signed twice. Terminal.
    pub const DUPLICATE_COSIGNER: &str = "duplicate_cosigner";
    /// A cosignature does not verify over the notice. Terminal.
    pub const SIGNATURE_INVALID: &str = "signature_invalid";
    /// The notice carries no cosignature. Terminal.
    pub const NO_COSIGNATURE: &str = "no_cosignature";
    /// The verified seats do not meet the root's `consensus_protocol`.
    /// Terminal.
    pub const QUORUM_NOT_MET: &str = "quorum_not_met";
    /// The root's `consensus_protocol` cannot be evaluated. Terminal.
    pub const PROTOCOL_UNEVALUABLE: &str = "protocol_unevaluable";
    /// The notice's `legal_basis` is not `steward_purge`. Terminal.
    pub const WRONG_BASIS: &str = "wrong_basis";
    /// The notice is missing a member, carries an ill-typed one, or does not
    /// canonicalize. Terminal.
    pub const NOTICE_MALFORMED: &str = "notice_malformed";

    /// Every token.
    pub const ALL: &[&str] = &[
        ROOT_NOT_HELD,
        ROOT_NOT_ROOTED,
        COSIGNER_KEY_NOT_HELD,
        NOT_YET_VALID,
        STALLED,
        EXPIRED,
        NOT_A_SEAT,
        DUPLICATE_COSIGNER,
        SIGNATURE_INVALID,
        NO_COSIGNATURE,
        QUORUM_NOT_MET,
        PROTOCOL_UNEVALUABLE,
        WRONG_BASIS,
        NOTICE_MALFORMED,
    ];

    /// The ordering gaps: a later row (or this node's clock) can turn the
    /// refusal into an authorisation, so a sender re-offers with a cap.
    ///
    /// v62.0.0 (wave GC6; CC 2.7 rc21 X9, CC 2.4.1.1 corrected: "A
    /// tombstone waits for the notice it names") — every reason that READS
    /// another row (the root's standing and roster, a seat, the held voices,
    /// the protocol) is a wait, not a verdict: the tombstone is not executed
    /// and is re-offered, and the same bundle authorises once those rows say
    /// so. Only the notice's own bytes (`signature_invalid`,
    /// `notice_malformed`, `wrong_basis`, `duplicate_cosigner`) and this
    /// node's clock (`expired`) stay terminal. [`FOLD`] names them.
    pub const RETRYABLE: &[&str] = &[
        ROOT_NOT_HELD,
        ROOT_NOT_ROOTED,
        COSIGNER_KEY_NOT_HELD,
        NOT_YET_VALID,
        STALLED,
        NOT_A_SEAT,
        NO_COSIGNATURE,
        QUORUM_NOT_MET,
        PROTOCOL_UNEVALUABLE,
    ];

    /// v62.0.0 (wave GC6) — the reasons that read other rows: inside a fold
    /// attempt each holds (`fold::reason::PURGE_UNAUTHORISED`) rather than
    /// refuses. `not_yet_valid` reads this node's clock, not a row.
    pub const FOLD: &[&str] = &[
        ROOT_NOT_HELD,
        ROOT_NOT_ROOTED,
        COSIGNER_KEY_NOT_HELD,
        STALLED,
        NOT_A_SEAT,
        NO_COSIGNATURE,
        QUORUM_NOT_MET,
        PROTOCOL_UNEVALUABLE,
    ];

    /// Is `reason` an ordering gap?
    #[must_use]
    pub fn is_retryable(reason: &str) -> bool {
        RETRYABLE.contains(&reason)
    }
}

/// A [`token::UNAUTHORISED`] refusal with its typed reason.
fn unauthorised(notice_id: Option<&str>, reason: &'static str, detail: String) -> Error {
    let mut body = serde_json::json!({
        "reason": reason,
        "retryable": unauthorised_reason::is_retryable(reason),
        "detail": detail,
    });
    if let Some(id) = notice_id {
        body["notice_id"] = serde_json::Value::String(id.to_owned());
    }
    let e = refused(token::UNAUTHORISED, body);
    // v62.0.0 (wave GC6; CC 2.7 rc21 X9) — a reason that reads another row
    // is a fold condition: held inside an attempt, a retryable wait outside.
    if unauthorised_reason::FOLD.contains(&reason) {
        super::edition2::fold::hold(super::edition2::fold::reason::PURGE_UNAUTHORISED, e)
    } else {
        e
    }
}

/// The `takedown_notice` basis that authorises a steward purge (CC 3.3.2
/// `LegalBasis::StewardPurge`, CIRISConstitution rc8@8c8f536).
pub const STEWARD_PURGE_BASIS: &str = "steward_purge";

/// How long after the tombstone the retraction round is taken as settled:
/// `W` = 72 h (259 200 s), the CC 2.6.7 / 4.2.6 "until everyone has heard"
/// constant (CIRISConstitution rc8@8c8f536; operator-confirmed 2026-10-09).
/// NOT the 24 h lone-holder halt fuse, which is a different thing. There is
/// no peer-acknowledgement plane: settle is this stated dwell.
/// `purge_finalize` refuses before it ([`token::NOT_SETTLED`]). ONE named
/// constant, so a different ruling is a one-line change.
pub const PURGE_SETTLE_DWELL_SECS: i64 = 259_200;

/// **The purge's clock** (Codex round 2 on PR #1057): every instant the door
/// judges by — the notice's window, the execution's `executed_at`, the settle
/// — is THIS node's system clock, read once per door call. No public surface
/// takes an instant: a caller-chosen `now` skipped the 72 h dwell (execute,
/// then finalize at `now + 72 h`) or backdated the execution. A test sets
/// [`test_clock`] instead; outside `cfg(test)` there is no seam.
pub(crate) fn purge_clock() -> chrono::DateTime<chrono::Utc> {
    #[cfg(test)]
    if let Some(at) = test_clock::get() {
        return at;
    }
    crate::host::clock::now()
}

/// The `cfg(test)` clock seam: a thread-local instant [`purge_clock`] returns
/// while set (`#[tokio::test]` runs the door on the test's own thread).
#[cfg(test)]
pub(crate) mod test_clock {
    use std::cell::Cell;
    thread_local! {
        static AT: Cell<Option<chrono::DateTime<chrono::Utc>>> = const { Cell::new(None) };
    }
    /// Pin the purge clock to `at` (`None`: the system clock).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    pub(crate) fn set(at: Option<chrono::DateTime<chrono::Utc>>) {
        AT.with(|c| c.set(at));
    }
    pub(super) fn get() -> Option<chrono::DateTime<chrono::Utc>> {
        AT.with(Cell::get)
    }
}

/// The model id the agent's mock LLM reports (CIRISPersist#1040:
/// `ciris_adapters/mock_llm`). It is what identifies the mock traces already
/// held (they predate `run_kind`, CIRISAgent#1249), so the purge class keys
/// on it; ADMISSION keys on the signed `run_kind` ([`TRACE_RUN_KIND_MOCK`]).
pub const MOCK_LLM_MODEL: &str = "mock-model";

/// How a projection of a stored attestation leaves with the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionRemoval {
    /// `purge_attestation_projections` deletes its rows (every backend, from
    /// THIS list: the SQL backends iterate it).
    Helper,
    /// A foreign key `ON DELETE CASCADE` to `federation_attestations`.
    ForeignKeyCascade,
    /// A foreign key `ON DELETE SET NULL` to `federation_attestations`: the
    /// projection row is the key's, and only its link to the attestation goes.
    ForeignKeySetNull,
}

/// v54.1.0 (Codex round 4 on PR #1057) — **every table a stored attestation
/// projects into, keyed by the attestation id, and how the hard delete removes
/// it** (`table`, `column`, removal). `purge_attestation_projections` (run by
/// `purge_finalize` and by the reset/reaper door) deletes every
/// [`ProjectionRemoval::Helper`] row FROM THIS LIST, so a table added here is
/// purged on every SQL backend with no second edit; the memory backend mirrors
/// each by hand. The from-disk gate
/// `every_attestation_keyed_table_is_a_classified_projection` reads the
/// migrated schema and fails on any table with an `*attestation_id` column that
/// is in neither this list nor [`INDEPENDENT_ATTESTATION_ID_TABLES`].
///
/// `signed_wire_index` is keyed by `record_key`, not an id column, and is
/// deleted by the helper beside this list.
pub const ATTESTATION_PROJECTIONS: &[(&str, &str, ProjectionRemoval)] = &[
    (
        "attestation_subjects",
        "attestation_id",
        ProjectionRemoval::ForeignKeyCascade,
    ),
    (
        "consent_peer_set",
        "source_attestation_id",
        ProjectionRemoval::Helper,
    ),
    // Codex round 4: a steward-scoped grant outlived its hard delete here, and
    // `consent_peers_by_principals` kept authorising the peer.
    (
        "consent_peer_set_for",
        "source_attestation_id",
        ProjectionRemoval::Helper,
    ),
    (
        "blob_renditions",
        "source_attestation_id",
        ProjectionRemoval::Helper,
    ),
    (
        "federation_withdraws_admission_depths",
        "attestation_id",
        ProjectionRemoval::Helper,
    ),
    (
        "federation_trust_direction_held",
        "attestation_id",
        ProjectionRemoval::Helper,
    ),
    (
        "federation_key_grant_pending",
        "attestation_id",
        ProjectionRemoval::Helper,
    ),
    (
        "identity_canonical_binding",
        "binding_attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    // v57.0.0 (CIRISPersist#988 items 2, 3; V194, V195) — the two silos moved
    // onto the plane: each is now the projection of its rows
    // (CLM-silo-projection-rebuildable), and leaves with its row.
    (
        "hard_case_events",
        "attestation_id",
        ProjectionRemoval::ForeignKeyCascade,
    ),
    (
        "cirislens_derived_detection_events",
        "attestation_id",
        ProjectionRemoval::ForeignKeyCascade,
    ),
    // v58.0.0 (CIRISPersist#991; V198) — the key plane's three projections.
    // SET NULL, never CASCADE: a hard delete of a key-plane row leaves the
    // key, the revocation or the occurrence held, without its row (CC 2.4.1.1:
    // a purge never deletes a key), and the rebuild gate names it.
    (
        "federation_keys",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    (
        "federation_revocations",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    (
        "federation_identity_occurrences",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    // v59.0.0 (CIRISPersist#1099; V199) — the self-roster door's node-local
    // receipt of a proposal row leaves with the row.
    (
        "federation_self_roster_proposals",
        "attestation_id",
        ProjectionRemoval::ForeignKeyCascade,
    ),
    // v61.3.0 (CIRISPersist#1252; V214) — the cosign hold's signature
    // ledger and its aliases index rows this node holds; the hard delete of
    // a row removes the entries naming it (the helper, by column). No
    // foreign key: the hold's receipt (`federation_cosign_pending`, keyed by
    // the quorum key) must outlive the rows it settled, and an alias names an
    // id this node does not hold.
    (
        "federation_cosign_signatures",
        "attestation_id",
        ProjectionRemoval::Helper,
    ),
    (
        "federation_cosign_aliases",
        "alias_attestation_id",
        ProjectionRemoval::Helper,
    ),
    (
        "federation_cosign_aliases",
        "held_attestation_id",
        ProjectionRemoval::Helper,
    ),
    // v60.0.0 (CIRISPersist#988 item 1; V203) — the credits and expertise
    // ledgers are projections of this node's balance rows and leave with the
    // row they project.
    (
        "cirisnode_credits_ledger",
        "attestation_id",
        ProjectionRemoval::ForeignKeyCascade,
    ),
    (
        "cirisnode_expertise_ledger",
        "attestation_id",
        ProjectionRemoval::ForeignKeyCascade,
    ),
    // v60.0.0 (CIRISPersist#988 item 4; V204) — `goals` is the projection of
    // the goal rows; a goal leaves with the head row it projects.
    (
        "goals",
        "attestation_id",
        ProjectionRemoval::ForeignKeyCascade,
    ),
    // v61 (CIRISPersist#991; V206) — the group records and the roster
    // planes. SET NULL, the key plane's rule: a hard delete of a row leaves
    // the group and its roster events held, without their rows, and the
    // rebuild gate names them.
    (
        "federation_families",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    (
        "federation_communities",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    (
        "federation_family_membership_revocations",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    (
        "federation_community_membership_revocations",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    (
        "federation_family_membership_widenings",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
    (
        "federation_community_membership_widenings",
        "attestation_id",
        ProjectionRemoval::ForeignKeySetNull,
    ),
];

/// The page size of the attestation scan the selection classes resolve over.
const SCAN_PAGE: u32 = 256;

fn refused(token: &'static str, body: serde_json::Value) -> Error {
    Error::PurgeRefused { token, body }
}

// ── record ids ─────────────────────────────────────────────────────────────

/// The plane a purged record lives on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
///
/// There is NO key plane (operator ruling 2026-10-09: "We should not delete
/// any keys"; CC 2.4.1.1 at CIRISConstitution rc8@8c8f536 — the root has no
/// path over a stranger's key). Deleting a key leaves every row it signed
/// unverifiable wherever it replicated; key retirement is `key:revocation`,
/// a separate act by the key's own authority.
pub enum PurgePlane {
    /// A `federation_attestations` row (the claims plane): traces' own
    /// `trace:complete:v1` attestations, scores, any claim. Id: the
    /// `attestation_id`.
    Attestation,
    /// A trace's node-local projection rows (`trace_events`,
    /// `trace_llm_calls`). Id: the `trace_id`.
    Trace,
    /// A `federation_blobs` row (the bytes plane). Id: the blob's sha256 hex.
    /// Hard-deleted through the bytes plane's own retract-then-delete
    /// (`Engine::evict_blob`, #1007's shape).
    Blob,
}

impl PurgePlane {
    /// Every plane, in finalize order.
    pub const ALL: [Self; 3] = [Self::Trace, Self::Attestation, Self::Blob];

    /// The wire spelling (the record id's prefix).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attestation => "attestation",
            Self::Trace => "trace",
            Self::Blob => "blob",
        }
    }

    /// The table a count for this plane is reported against (CSD-108's
    /// `{table, expected, found}`). For [`Self::Trace`] the unit is a trace id
    /// (its `trace_events` / `trace_llm_calls` rows are reported beside it in
    /// [`PurgeDryRun::table_rows`]).
    #[must_use]
    pub const fn table(self) -> &'static str {
        match self {
            Self::Attestation => "federation_attestations",
            Self::Trace => "trace_events",
            Self::Blob => "federation_blobs",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "attestation" => Self::Attestation,
            "trace" => Self::Trace,
            "blob" => Self::Blob,
            _ => return None,
        })
    }
}

/// One purged record: its plane, its id on that plane, and (for a derived
/// record) the record id it follows.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PurgeRecord {
    /// The plane.
    pub plane: PurgePlane,
    /// The id on that plane.
    pub id: String,
    /// The record id (`plane:id`) this record was selected through, when it
    /// is derived (a trace's own attestation, a score over purged evidence, a
    /// holder claim's bytes). Ledger-only: the digest is over ids.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_from: Option<String>,
}

impl PurgeRecord {
    /// The record id the digest and the tombstone carry: `"{plane}:{id}"`.
    #[must_use]
    pub fn record_id(&self) -> String {
        format!("{}:{}", self.plane.as_str(), self.id)
    }
}

/// Parse a `"{plane}:{id}"` record id.
///
/// # Errors
///
/// [`token::SELECTION_MALFORMED`] for an unknown plane (a key, by either
/// spelling, is refused by name: a purge never removes a key), an empty id,
/// or a malformed blob digest.
pub fn parse_record_id(record_id: &str) -> Result<PurgeRecord, Error> {
    let malformed = |why: &str| {
        refused(
            token::SELECTION_MALFORMED,
            serde_json::json!({"record_id": record_id, "reason": why}),
        )
    };
    let (plane, id) = record_id
        .split_once(':')
        .ok_or_else(|| malformed("a record id is \"{plane}:{id}\""))?;
    if matches!(plane, "key" | "federation_keys") {
        return Err(malformed(
            "a steward purge never deletes or tombstones a key (a deleted key leaves every row it \
             signed unverifiable); key retirement is key:revocation, a separate act by the key's \
             own authority",
        ));
    }
    let plane = PurgePlane::parse(plane).ok_or_else(|| malformed("unknown plane"))?;
    if id.is_empty() {
        return Err(malformed("empty id"));
    }
    if plane == PurgePlane::Blob
        && !(id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err(malformed("a blob id is 64 lowercase hex (its sha256)"));
    }
    Ok(PurgeRecord {
        plane,
        id: id.to_owned(),
        derived_from: None,
    })
}

/// **The selection digest, forward form** (CC 2.4.1.1, CC 3.3.2; the store's
/// open encoding of CC 2.6.1.12, persist's answer on CIRISPersist#1274):
/// SHA-256 over the deterministic encoding (CDE, CC 2.6.1.2) of a CBOR array
/// (major type 4) of text strings, each `"{plane}:{id}"`. The array is a SET
/// under CC 2.6.1.2: unique, and sorted by the bytewise order of each
/// element's deterministic encoding. A text string's encoding begins with
/// its length, so a SHORTER string sorts first ([`selection_preimage`]).
///
/// The earlier form (`hex(SHA-256(JCS(array)))` sorted on UTF-8) is gone with
/// the earlier mesh (CC 2.6.1.12): a digest of that form never matches.
///
/// The edition-2 payload carries the digest as a 32-byte byte string
/// ([`selection_digest_bytes`]); persist's columns and HTTP members carry
/// it as lowercase hex (CC 2.6.3), which is what this returns.
#[must_use]
pub fn selection_digest<S: AsRef<str>>(record_ids: &[S]) -> String {
    hex::encode(selection_digest_bytes(record_ids))
}

/// The selection digest as the 32 bytes an edition-2 payload carries
/// (`hash-digest`, a bstr of 32), never hex.
#[must_use]
pub fn selection_digest_bytes<S: AsRef<str>>(record_ids: &[S]) -> [u8; 32] {
    sha2::Sha256::digest(selection_preimage(record_ids)).into()
}

/// The CDE bytes the selection digest is taken over: the de-duplicated
/// `"plane:id"` strings as a CBOR array, each element placed by the bytewise
/// order of its own deterministic encoding (length first).
#[must_use]
pub fn selection_preimage<S: AsRef<str>>(record_ids: &[S]) -> Vec<u8> {
    use ciris_verify_core::cde::{encode, Value};
    let mut elements: Vec<Vec<u8>> = record_ids
        .iter()
        .map(|s| encode(&Value::Text(s.as_ref().to_owned())))
        .collect();
    elements.sort_unstable();
    elements.dedup();
    let items: Vec<Value> = elements
        .iter()
        .map(|e| ciris_verify_core::cde::decode(e).expect("a text string we just encoded"))
        .collect();
    encode(&Value::Array(items))
}

// ── selections ─────────────────────────────────────────────────────────────

/// What to purge. Serialized with a `kind` tag (the pyo3 / HTTP shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PurgeSelection {
    /// Every row `key_id` AUTHORED (`attesting_key_id`), every trace it
    /// signed, the bytes its holding claims name (v55.0.0: its
    /// `custody:ack:v1` `here` rows, CIRISPersist#989), and everything
    /// derived. NEVER its key, and never a row another key signed about it
    /// (operator ruling 2026-10-09). CSD-065 Descend moves onto this.
    ByActor {
        /// The actor's `key_id`.
        key_id: String,
    },
    /// An explicit `"{plane}:{id}"` list. Nothing is derived and nothing is
    /// withheld: a record whose retraction is inadmissible is refused AT THE
    /// DOOR ([`token::RETRACTION_INADMISSIBLE`]).
    ByIds {
        /// The record ids.
        ids: Vec<String>,
    },
    /// CIRISPersist#1040 — every trace with an LLM call whose `model` is
    /// `model` (the mock LLM reports [`MOCK_LLM_MODEL`]), its own
    /// `trace:complete:v1` attestation, and every score derived from them.
    MockModelTraces {
        /// The `trace_llm_calls.model` value.
        model: String,
    },
    /// CIRISPersist#1043 class 1 — every federation-tier attestation the
    /// apply door would refuse TODAY on a structural ground
    /// ([`refused_today`]: no signed `asserted_at` (#598), a typed instant or
    /// column diverging from the signed envelope (#643)), and everything
    /// derived from them.
    RefusedToday,
}

impl PurgeSelection {
    /// Does this selection pick `row` on the attestation scan, on its own
    /// facts? Pure. A class is this predicate plus its seeds (the actor's key
    /// and traces, the model's traces) and the derivation every class shares
    /// (a trace's own attestation, scores over purged evidence, a holder
    /// claim's bytes). A class like "rows of family F from issuer K in window
    /// W" is one more arm here — `attestation_type`/dimension, attester,
    /// `asserted_at` — with no new resolver.
    #[must_use]
    pub fn selects_row(&self, row: &Attestation) -> bool {
        match self {
            Self::ByActor { key_id } => row.attesting_key_id == *key_id,
            Self::RefusedToday => {
                row.tier == super::types::attestation_tier::FEDERATION
                    && refused_today(row).is_some()
            }
            Self::ByIds { .. } | Self::MockModelTraces { .. } => false,
        }
    }

    /// The parties this selection removes: the actor of a
    /// [`Self::ByActor`], nobody otherwise. A `delegates_to` is purgeable only
    /// with one of its parties ([`retraction_admissible`]).
    #[must_use]
    pub fn parties(&self) -> BTreeSet<String> {
        match self {
            Self::ByActor { key_id } => BTreeSet::from([key_id.clone()]),
            _ => BTreeSet::new(),
        }
    }
}

/// A record a selection class found but did not select, and why. A class
/// selects only records whose retraction is admissible, so its selection is
/// executable; the dry run shows what it left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withheld {
    /// The record id.
    pub record_id: String,
    /// Why its retraction is not admissible.
    pub reason: String,
}

/// A resolved selection: the records, sorted by record id and unique, plus
/// what was withheld.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSelection {
    /// The records, in JCS (record-id) order.
    pub records: Vec<PurgeRecord>,
    /// Records a class found and left out (never for [`PurgeSelection::ByIds`]).
    pub withheld: Vec<Withheld>,
    /// Records of a [`PurgeSelection::ByIds`] list whose retraction is not
    /// admissible TODAY — the door will refuse at them. A warning, never a
    /// filter.
    pub inadmissible: Vec<Withheld>,
}

impl ResolvedSelection {
    /// The record ids, in order.
    #[must_use]
    pub fn record_ids(&self) -> Vec<String> {
        self.records.iter().map(PurgeRecord::record_id).collect()
    }

    /// The selection digest of these records.
    #[must_use]
    pub fn digest(&self) -> String {
        selection_digest(&self.record_ids())
    }

    /// Per-table record counts — the counts the notice signs.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for r in &self.records {
            *out.entry(r.plane.table().to_owned()).or_insert(0) += 1;
        }
        out
    }
}

/// CIRISPersist#1043 class 1 — **would the apply door refuse this row today,
/// on a ground the row alone decides?** `Some(reason)` when it would.
///
/// The two pure gates every attestation door runs: the instant binding
/// (`admission::check_instant_binding`, #598 — judged at the row's OWN signed
/// instant, so the clock-relative skew dual can never classify a row) and the
/// typed-column binding (`admission::check_row_column_binding`, #643). Pure:
/// no directory read, no clock, so the classification is stable — "downgrade
/// only a STRUCTURALLY detected refusal". The [`PurgeSelection::RefusedToday`]
/// class asks this ONE predicate. It is NOT a serve filter: the operator
/// ruled (#1043, 2026-10-09) that these rows are PURGED through this door,
/// never withheld in place.
#[must_use]
pub fn refused_today(row: &Attestation) -> Option<String> {
    if let Err(e) = super::admission::check_instant_binding(
        row,
        row.asserted_at,
        super::admission::DEFAULT_MAX_TOUCH_SKEW,
    ) {
        return Some(e.to_string());
    }
    if let Err(e) = super::admission::check_row_column_binding(row) {
        return Some(e.to_string());
    }
    None
}

/// Every attestation row, every tier, paged by `attestation_id`, handed to
/// `visit` one at a time (so a scan never holds the corpus in memory).
///
/// # Errors
///
/// The scan read's.
pub async fn scan_attestations<F, V>(directory: &F, visit: V) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
    V: FnMut(Attestation),
{
    scan_attestations_paged(directory, SCAN_PAGE, visit).await
}

/// [`scan_attestations`] at an explicit page size (the witness pages by one,
/// so a paging defect cannot hide below a full page).
pub(crate) async fn scan_attestations_paged<F, V>(
    directory: &F,
    page_size: u32,
    mut visit: V,
) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
    V: FnMut(Attestation),
{
    let mut after: Option<String> = None;
    loop {
        let page = directory
            .purge_scan_attestations(after.as_deref(), page_size)
            .await?;
        let n = page.len();
        if let Some(last) = page.last() {
            after = Some(last.attestation_id.clone());
        }
        for row in page {
            visit(row);
        }
        if n < page_size as usize {
            return Ok(());
        }
    }
}

fn evidence_refs(envelope: &serde_json::Value) -> Vec<String> {
    envelope
        .get("evidence_refs")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// One attestation row's facts the resolver needs, kept compact so a scan
/// never retains envelopes.
#[derive(Debug, Clone)]
struct RowFacts {
    id: String,
    accountability: Option<&'static str>,
    attesting: String,
    attested: String,
    exclusion: Option<super::migration::ExclusionClass>,
    references: Option<String>,
    is_scores: bool,
    refs: Vec<String>,
    holding_claim_sha: Option<String>,
}

impl RowFacts {
    fn of(row: &Attestation) -> Self {
        // v55.0.0 (CIRISPersist#989) — the holding claim is `custody:ack:v1`
        // `here`; a `none` report names bytes the signer does not hold.
        let holding_claim_sha = super::custody_ack::parse_custody_ack(row)
            .ok()
            .flatten()
            .filter(|a| a.state == super::custody_ack::CustodyState::Here)
            .map(|a| a.blob_sha256_hex)
            .filter(|s| is_hex64(s));
        Self {
            id: row.attestation_id.clone(),
            accountability: super::admission::envelope_dimension(&row.attestation_envelope)
                .and_then(accountability_family),
            attesting: row.attesting_key_id.clone(),
            attested: row.attested_key_id.clone(),
            // v62: the exclusion class and the referenced attestation id read
            // deleted rule code (`migration::is_exclusion_bearing`, `precedence`): none.
            exclusion: None,
            references: None,
            is_scores: row.attestation_type == attestation_type::SCORES,
            refs: evidence_refs(&row.attestation_envelope),
            holding_claim_sha,
        }
    }
}

use super::migration::accountability_record_family as accountability_family;
/// CLM-accountability-record-unpurgeable — the five families, now ONE list
/// both purge doors read (CIRISPersist#1054):
/// [`migration::ACCOUNTABILITY_RECORD_PREFIXES`](super::migration::ACCOUNTABILITY_RECORD_PREFIXES).
pub use super::migration::ACCOUNTABILITY_RECORD_PREFIXES;

/// **Is this attestation's retraction admissible inside this selection?**
/// `Err(reason)` when not. The door's own gate (AV-9): the purge deletes what
/// the migration purge door (`migration::check_purge_admission`) protects, so
/// it re-asks the protecting question with the selection in view:
///
/// - an accountability record ([`ACCOUNTABILITY_RECORD_PREFIXES`]) → NEVER
///   admissible, whatever the selection;
/// - not exclusion-bearing → admissible;
/// - a structural composer (`withdraws` / `recants` / `supersedes`) →
///   admissible only when the row it retracts is in the selection too
///   (deleting a tombstone alone resurrects its target);
/// - a `delegates_to` → admissible only when its granter or grantee is a
///   party the selection removes ([`PurgeSelection::parties`]) — the purge
///   removes the party's rows, not a third party's grant;
/// - any other exclusion-bearing row (`revocation:*`, `moderation:*`,
///   `slashing:*`, an unreadable dimension, …) → NOT admissible.
fn retraction_admissible(
    facts: &RowFacts,
    selected_attestations: &BTreeSet<String>,
    parties: &BTreeSet<String>,
) -> Result<(), String> {
    use super::migration::ExclusionClass;
    if let Some(family) = facts.accountability {
        return Err(format!(
            "a `{family}` row is the accountability record, unpurgeable by any selection \
             (CLM-accountability-record-unpurgeable)"
        ));
    }
    match facts.exclusion {
        None => Ok(()),
        Some(ExclusionClass::StructuralComposer) => match &facts.references {
            Some(target) if selected_attestations.contains(target) => Ok(()),
            Some(target) => Err(format!(
                "a structural composer whose target {target} is not in the selection: purging it \
                 alone resurrects the row it retracts"
            )),
            None => Err("a structural composer naming no target".to_owned()),
        },
        Some(ExclusionClass::Delegation) => {
            if parties.contains(&facts.attesting) || parties.contains(&facts.attested) {
                Ok(())
            } else {
                Err(
                    "a delegates_to grant between keys neither of which is a party the selection \
                     removes: a purge removes a party's rows, not a third party's standing grant"
                        .to_owned(),
                )
            }
        }
        Some(class) => Err(class.why().to_owned()),
    }
}

/// Resolve a selection against this node's live state.
///
/// Classes select only records whose retraction is admissible (a fixpoint:
/// withholding a target makes its tombstone inadmissible in turn), and say
/// what they withheld; [`PurgeSelection::ByIds`] selects exactly its list and
/// reports inadmissible members as warnings — the door refuses at them.
///
/// **Whole or not at all** (CC 4.5.3, CIRISConstitution rc8@8c8f536: "A
/// retraction the door cannot admit aborts the purge … a purge is whole or
/// not at all, never a half-emptied selection"). The selection IS the id list
/// the notice's digest names. A class's withheld rows are not in that list:
/// the dry run surfaces them ([`PurgeDryRun::withheld`]) BEFORE the quorum
/// cosigns, so the quorum authorises exactly the admissible rows, and the
/// purge is whole for what it names. Nothing the digest names is ever
/// skipped: an id list holding an inadmissible record (an explicit list, or
/// a selection that drifted) aborts with nothing written.
///
/// # Errors
///
/// Directory reads; [`token::SELECTION_MALFORMED`] for a malformed id.
pub async fn resolve_selection<F>(
    directory: &F,
    selection: &PurgeSelection,
) -> Result<ResolvedSelection, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut records: BTreeMap<String, PurgeRecord> = BTreeMap::new();
    let add = |records: &mut BTreeMap<String, PurgeRecord>, r: PurgeRecord| {
        records.entry(r.record_id()).or_insert(r);
    };
    let mut facts: BTreeMap<String, RowFacts> = BTreeMap::new();
    let mut scores_with_refs: Vec<RowFacts> = Vec::new();
    let derive = !matches!(selection, PurgeSelection::ByIds { .. });

    match selection {
        PurgeSelection::ByIds { ids } => {
            for id in ids {
                let r = parse_record_id(id)?;
                add(&mut records, r);
            }
            for r in records.values() {
                if r.plane == PurgePlane::Attestation {
                    if let Some(row) = directory.get_attestation(&r.id).await? {
                        facts.insert(r.id.clone(), RowFacts::of(&row));
                    }
                }
            }
        }
        PurgeSelection::ByActor { key_id } => {
            for trace_id in directory.purge_trace_ids_signed_by(key_id).await? {
                add(
                    &mut records,
                    PurgeRecord {
                        plane: PurgePlane::Trace,
                        id: trace_id,
                        derived_from: None,
                    },
                );
            }
        }
        PurgeSelection::MockModelTraces { model } => {
            for trace_id in directory.purge_trace_ids_for_llm_model(model).await? {
                add(
                    &mut records,
                    PurgeRecord {
                        plane: PurgePlane::Trace,
                        id: trace_id,
                        derived_from: None,
                    },
                );
            }
        }
        PurgeSelection::RefusedToday => {}
    }

    if derive {
        // The class's own rows, and every score that may derive from the
        // selection, in ONE scan.
        scan_attestations(directory, |row| {
            let f = RowFacts::of(&row);
            if selection.selects_row(&row) {
                records
                    .entry(format!("attestation:{}", f.id))
                    .or_insert(PurgeRecord {
                        plane: PurgePlane::Attestation,
                        id: f.id.clone(),
                        derived_from: None,
                    });
                facts.insert(f.id.clone(), f);
            } else if f.is_scores && !f.refs.is_empty() {
                scores_with_refs.push(f);
            }
        })
        .await?;
        // A trace's own attestation follows the trace.
        let traces: Vec<String> = records
            .values()
            .filter(|r| r.plane == PurgePlane::Trace)
            .map(|r| r.id.clone())
            .collect();
        for trace_id in &traces {
            let att = crate::ingest::trace_attestation_id(trace_id);
            let present = match facts.get(&att) {
                Some(_) => true,
                None => match directory.get_attestation(&att).await? {
                    Some(row) => {
                        facts.insert(att.clone(), RowFacts::of(&row));
                        true
                    }
                    None => false,
                },
            };
            if present {
                add(
                    &mut records,
                    PurgeRecord {
                        plane: PurgePlane::Attestation,
                        id: att,
                        derived_from: Some(format!("trace:{trace_id}")),
                    },
                );
            }
        }
        // Scores over purged evidence follow it, transitively.
        loop {
            let mut evidence: BTreeMap<String, String> = BTreeMap::new();
            for r in records.values() {
                match r.plane {
                    PurgePlane::Trace | PurgePlane::Attestation => {
                        evidence.insert(r.id.clone(), r.record_id());
                    }
                    PurgePlane::Blob => {}
                }
                // v62.0.0 (v62 P8) — an edition-2 detection names its trace by
                // digest (`evidence_refs` is `[-16, bstr]`), so a selected
                // trace is evidence under that digest too.
                if r.plane == PurgePlane::Trace {
                    evidence.insert(
                        crate::derived::detection_row::trace_evidence_ref(&r.id),
                        r.record_id(),
                    );
                }
            }
            let mut grew = false;
            for f in &scores_with_refs {
                let key = format!("attestation:{}", f.id);
                if records.contains_key(&key) {
                    continue;
                }
                if let Some(from) = f.refs.iter().find_map(|e| evidence.get(e)) {
                    records.insert(
                        key,
                        PurgeRecord {
                            plane: PurgePlane::Attestation,
                            id: f.id.clone(),
                            derived_from: Some(from.clone()),
                        },
                    );
                    facts.insert(f.id.clone(), f.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        // A holder claim's bytes follow the claim.
        let blobs: Vec<PurgeRecord> = records
            .values()
            .filter(|r| r.plane == PurgePlane::Attestation)
            .filter_map(|r| {
                let sha = facts.get(&r.id)?.holding_claim_sha.clone()?;
                Some(PurgeRecord {
                    plane: PurgePlane::Blob,
                    id: sha,
                    derived_from: Some(r.record_id()),
                })
            })
            .collect();
        for b in blobs {
            add(&mut records, b);
        }
    }

    // Admissibility: a fixpoint for the classes, a warning list for ByIds.
    let key_ids = selection.parties();
    let mut withheld = Vec::new();
    let mut inadmissible = Vec::new();
    loop {
        let selected: BTreeSet<String> = records
            .values()
            .filter(|r| r.plane == PurgePlane::Attestation)
            .map(|r| r.id.clone())
            .collect();
        let mut out: Vec<(String, String)> = Vec::new();
        for r in records
            .values()
            .filter(|r| r.plane == PurgePlane::Attestation)
        {
            if let Some(f) = facts.get(&r.id) {
                if let Err(reason) = retraction_admissible(f, &selected, &key_ids) {
                    out.push((r.record_id(), reason));
                }
            }
        }
        if out.is_empty() {
            break;
        }
        if !derive {
            inadmissible.extend(
                out.into_iter()
                    .map(|(record_id, reason)| Withheld { record_id, reason }),
            );
            break;
        }
        for (record_id, reason) in out {
            records.remove(&record_id);
            withheld.push(Withheld { record_id, reason });
        }
        // Codex round 2 on PR #1057 — derivatives follow their evidence OUT
        // as they followed it in: a record selected only because it derives
        // from a withheld one is withheld too, transitively (a score over a
        // score over the withheld row). A score that cites another record
        // still selected stays, re-pointed at it.
        withhold_orphaned_derivatives(&mut records, &facts, &mut withheld);
    }
    withheld.sort_by(|a, b| a.record_id.cmp(&b.record_id));
    Ok(ResolvedSelection {
        records: records.into_values().collect(),
        withheld,
        inadmissible,
    })
}

/// Withhold, to a fixpoint, every DERIVED record whose evidence left the
/// selection: its `derived_from` record is gone and (for a score) none of its
/// `evidence_refs` names a record still selected. A score whose
/// `derived_from` left but which cites another selected record stays, its
/// `derived_from` re-pointed at that one. A record a class selected on its own
/// facts (`derived_from` = `None`) is never touched here.
fn withhold_orphaned_derivatives(
    records: &mut BTreeMap<String, PurgeRecord>,
    facts: &BTreeMap<String, RowFacts>,
    withheld: &mut Vec<Withheld>,
) {
    loop {
        let mut evidence: BTreeMap<String, String> = records
            .values()
            .filter(|r| r.plane != PurgePlane::Blob)
            .map(|r| (r.id.clone(), r.record_id()))
            .collect();
        // v62.0.0 (v62 P8) — a trace is evidence under its digest too
        // (`detection_row::trace_evidence_ref`).
        for r in records.values().filter(|r| r.plane == PurgePlane::Trace) {
            evidence.insert(
                crate::derived::detection_row::trace_evidence_ref(&r.id),
                r.record_id(),
            );
        }
        let mut orphans: Vec<(String, String)> = Vec::new();
        let mut repoint: Vec<(String, String)> = Vec::new();
        for (key, r) in records.iter() {
            let Some(from) = &r.derived_from else {
                continue;
            };
            if records.contains_key(from) {
                continue;
            }
            let other = (r.plane == PurgePlane::Attestation)
                .then(|| facts.get(&r.id))
                .flatten()
                .filter(|f| f.is_scores)
                .and_then(|f| f.refs.iter().find_map(|e| evidence.get(e)));
            match other {
                Some(still) => repoint.push((key.clone(), still.clone())),
                None => orphans.push((key.clone(), from.clone())),
            }
        }
        for (key, still) in repoint {
            if let Some(r) = records.get_mut(&key) {
                r.derived_from = Some(still);
            }
        }
        if orphans.is_empty() {
            return;
        }
        for (record_id, from) in orphans {
            records.remove(&record_id);
            withheld.push(Withheld {
                record_id,
                reason: format!(
                    "derived from {from}, which is not in the selection: a derivative leaves with \
                     its evidence"
                ),
            });
        }
    }
}

// ── the dry run ────────────────────────────────────────────────────────────

/// Render a ledger. `header` carries the preimage fields the file claims
/// (digest, count, and — once executed — notice id, claimant, actor,
/// instant); every row carries the digest and notice id it belongs to.
fn render_ledger(header: &[(&str, String)], notice_id: &str, records: &[PurgeRecord]) -> String {
    let digest = selection_digest(
        &records
            .iter()
            .map(PurgeRecord::record_id)
            .collect::<Vec<_>>(),
    );
    let mut out =
        String::from("# steward purge ledger (CIRISPersist#1046, CIRISConstitution#165)\n");
    for (k, v) in header {
        out.push_str(&format!("# {k}\t{v}\n"));
    }
    out.push_str("selection_digest\tnotice_id\tordinal\tplane\trecord_id\tderived_from\n");
    for (i, r) in records.iter().enumerate() {
        out.push_str(&format!(
            "{digest}\t{notice_id}\t{i}\t{}\t{}\t{}\n",
            r.plane.as_str(),
            r.record_id(),
            r.derived_from.as_deref().unwrap_or("")
        ));
    }
    out
}

// ── the interim no-human-subject gate ──────────────────────────────────────

/// The subjects of an attestation: its `subject_key_ids` and its
/// `attested_key_id` (the key the row is ABOUT). Not its author: an
/// attestation's subject is who it is about.
pub(crate) fn attestation_subjects(row: &Attestation) -> BTreeSet<String> {
    row.subject_key_ids
        .iter()
        .chain(std::iter::once(&row.attested_key_id))
        .filter(|k| !k.is_empty())
        .cloned()
        .collect()
}

// ── the notice ─────────────────────────────────────────────────────────────

/// The authorisation: a `takedown_notice` envelope and its WHOLE cosignature
/// set, each a hybrid signature over `JCS(envelope)`
/// (`notice_signing_bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StewardPurgeNotice {
    /// The signed envelope.
    pub envelope: serde_json::Value,
    /// Every cosignature (Ed25519 + bound ML-DSA-65 per founder).
    pub cosignatures: Vec<crate::federation::types::RetiredMemberPairSignature>,
}

// ── the stored plane ───────────────────────────────────────────────────────

/// Where an execution came from.
pub mod origin {
    /// This node ran `purge_rows`.
    pub const LOCAL: &str = "local";
    /// This node applied a peer's [`super::PurgeBundle`].
    pub const REPLICATED: &str = "replicated";
}

// v58.0.0 (CIRISPersist#1094 item 2, CC 4.5.3) — `ART17_ERASURE_BASIS`
// ("art17_erasure"), `art17_erasure_record_ids` and `art17_erasure_execution`
// are REMOVED (clean break): there is no node-local purge basis for erasure.
// An erasure's tombstone header cites the subject's `withdraws`
// (`subject_erasure::ErasureNotice`, `legal_basis` column
// `subject_erasure::WITHDRAWS_AUTHORITY`) and is served like any other.

/// One executed (or applied) purge: the header row of the ledger. Carries
/// every preimage the ledger claims: the digest, the notice (its JCS bytes,
/// whose hash IS the notice id) and its whole cosignature set, the count, the
/// actor, the instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeExecution {
    /// `hex(sha256(notice_jcs))`.
    pub notice_id: String,
    /// The digest the notice names and the tombstones re-derive.
    pub selection_digest: String,
    /// The notice's claimant: for `steward_purge`, the trust root that
    /// authorised it.
    pub claimant_key_id: String,
    /// The notice's `legal_basis` (CC 3.3.2). One tombstone row serves
    /// takedown and purge (CIRISConstitution rc8@8c8f536, CC 4.5.3): the
    /// basis is what tells a `steward_purge` (cosigned, any plane, hard
    /// delete after settle) from a duty-holder takedown (bytes plane only;
    /// an immediate-removal basis destroys on receipt — the v55 door,
    /// CIRISPersist#1007).
    pub legal_basis: String,
    /// How many records the selection holds.
    pub record_count: u64,
    /// The notice envelope's JCS text, verbatim.
    pub notice_jcs: String,
    /// The cosignature set, JSON.
    pub cosignatures_json: String,
    /// The node that recorded it (its derived federation key id).
    pub executed_by: String,
    /// [`origin::LOCAL`] or [`origin::REPLICATED`].
    pub origin: String,
    /// The instant the recording node executed / applied it.
    pub executed_at: chrono::DateTime<chrono::Utc>,
    /// This node's serve position (stamped by the store on insert).
    pub admitted_at: chrono::DateTime<chrono::Utc>,
    /// When `purge_finalize` hard-deleted its records, if it has.
    pub finalized_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One tombstone: a record id under one notice, at its JCS ordinal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeTombstone {
    /// The notice it cites.
    pub notice_id: String,
    /// Its index in JCS order.
    pub ordinal: u64,
    /// The plane.
    pub plane: PurgePlane,
    /// The id on that plane.
    pub record_ref: String,
    /// The record id it was derived through, if any.
    pub derived_from: Option<String>,
}

impl PurgeTombstone {
    /// `"{plane}:{record_ref}"`.
    #[must_use]
    pub fn record_id(&self) -> String {
        format!("{}:{}", self.plane.as_str(), self.record_ref)
    }
}

/// The store door's own check on a header and its tombstone set: exactly
/// `record_count` tombstones, every one citing this notice. Every backend's
/// `purge_put_execution` asks it before writing, so no backend can store a
/// header with a partial set by being handed one.
///
/// # Errors
///
/// `Error::InvalidArgument` naming the mismatch.
pub(crate) fn check_purge_put_set(
    execution: &PurgeExecution,
    tombstones: &[PurgeTombstone],
) -> Result<(), Error> {
    if tombstones.len() as u64 != execution.record_count {
        return Err(Error::InvalidArgument(format!(
            "purge_put_execution: notice {} declares {} records but {} tombstones were given",
            execution.notice_id,
            execution.record_count,
            tombstones.len()
        )));
    }
    if let Some(t) = tombstones
        .iter()
        .find(|t| t.notice_id != execution.notice_id)
    {
        return Err(Error::InvalidArgument(format!(
            "purge_put_execution: tombstone {} cites notice {}, not {}",
            t.record_id(),
            t.notice_id,
            execution.notice_id
        )));
    }
    Ok(())
}

/// What one [`purge_put_execution`](super::FederationDirectory::purge_put_execution)
/// recorded: the header and its WHOLE tombstone set are one transaction
/// (Codex on PR #1057), so a header is never durable with part of its
/// `record_count`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgePutOutcome {
    /// `true` when the header was inserted, `false` when it was already held.
    pub header_inserted: bool,
    /// Per tombstone, in the order given: `true` when inserted, `false` when
    /// the notice already held it.
    pub tombstones_inserted: Vec<bool>,
}

// ── execution ──────────────────────────────────────────────────────────────

// ── status, ledger ─────────────────────────────────────────────────────────

async fn execution_or_unknown<F>(directory: &F, notice_id: &str) -> Result<PurgeExecution, Error>
where
    F: FederationDirectory + ?Sized,
{
    directory.purge_execution(notice_id).await?.ok_or_else(|| {
        refused(
            token::NOTICE_UNKNOWN,
            serde_json::json!({"notice_id": notice_id}),
        )
    })
}

/// **The ledger** of an executed purge, as TSV for
/// `evidence/purges/<date>-<selection-digest>.tsv`: a header carrying the
/// digest, notice id, claimant, count, actor and instant, then one row per
/// record in JCS order. The digest re-derives from the rows' record ids.
///
/// # Errors
///
/// [`token::NOTICE_UNKNOWN`]; directory reads.
pub async fn purge_ledger_tsv<F>(directory: &F, notice_id: &str) -> Result<String, Error>
where
    F: FederationDirectory + ?Sized,
{
    let e = execution_or_unknown(directory, notice_id).await?;
    let records = tombstone_records(directory, notice_id).await?;
    Ok(render_ledger(
        &[
            ("selection_digest", e.selection_digest.clone()),
            ("notice_id", e.notice_id.clone()),
            ("claimant_key_id", e.claimant_key_id.clone()),
            ("legal_basis", e.legal_basis.clone()),
            ("record_count", e.record_count.to_string()),
            ("executed_by", e.executed_by.clone()),
            ("origin", e.origin.clone()),
            ("executed_at", e.executed_at.to_rfc3339()),
            (
                "finalized_at",
                e.finalized_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            ),
            // The notice id's preimage and the WHOLE cosignature set, so the
            // ledger alone re-derives the id and re-verifies the quorum (JCS
            // and compact JSON are single-line).
            ("notice_jcs", e.notice_jcs.clone()),
            ("cosignatures_json", e.cosignatures_json.clone()),
        ],
        &e.notice_id,
        &records,
    ))
}

/// The execution's tombstones as records, refusing a header whose stored
/// tombstones are not its whole `record_count`
/// ([`token::EXECUTION_INCOMPLETE`]): finalize must not delete, and serve must
/// not replicate, part of a selection the notice signed whole.
async fn complete_tombstone_records<F>(
    directory: &F,
    execution: &PurgeExecution,
) -> Result<Vec<PurgeRecord>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let records = tombstone_records(directory, &execution.notice_id).await?;
    if records.len() as u64 != execution.record_count {
        return Err(refused(
            token::EXECUTION_INCOMPLETE,
            serde_json::json!({
                "notice_id": execution.notice_id,
                "record_count": execution.record_count,
                "tombstones": records.len(),
            }),
        ));
    }
    Ok(records)
}

async fn tombstone_records<F>(directory: &F, notice_id: &str) -> Result<Vec<PurgeRecord>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut ts = directory.purge_tombstones_of(notice_id).await?;
    ts.sort_by_key(|t| t.ordinal);
    Ok(ts
        .into_iter()
        .map(|t| PurgeRecord {
            plane: t.plane,
            id: t.record_ref,
            derived_from: t.derived_from,
        })
        .collect())
}

// ── finalize ───────────────────────────────────────────────────────────────

/// The bytes plane's retract-then-delete, supplied by the host that holds a
/// signer (`Engine::evict_blob`). A directory with no bytes plane passes
/// `None`, and a purge holding blob records cannot finalize there.
#[async_trait::async_trait]
pub trait BytesEvictor: Send + Sync {}

/// What `purge_finalize` deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeReport {
    /// The notice.
    pub notice_id: String,
    /// `true` when an earlier call had already finalized it.
    pub already_finalized: bool,
    /// Attestation rows deleted.
    pub attestations_deleted: u64,
    /// `trace_events` rows deleted.
    pub trace_events_deleted: u64,
    /// `trace_llm_calls` rows deleted.
    pub trace_llm_calls_deleted: u64,
    /// Blobs evicted.
    pub blobs_evicted: u64,
    /// v62.0.0 (WD-fix1 rev 3) — held edition-2 statements of the deleted
    /// rows (each row statement and its voices) deleted.
    #[serde(default)]
    pub statements_deleted: u64,
    /// Tombstoned record ids NOT deleted because the tombstone is void: the
    /// row arrived after it and is the accountability record
    /// ([`refuse_if_tombstoned_attestation`]).
    #[serde(default)]
    pub voided: Vec<String>,
}

/// v62.0.0 (wave T2) — the envelope member an edition-2 notice's statements
/// ride under, in the ledger's `notice_jcs` and a served bundle's notice.
pub const EDITION2_STATEMENTS_MEMBER: &str = "edition2_statements";

/// v62.0.0 (wave T2) — **the notice envelope of an edition-2 purge**: its
/// held statements (lowercase hex) under [`EDITION2_STATEMENTS_MEMBER`].
/// What `purge_rows_edition2` records and a bundle carries.
#[must_use]
pub fn edition2_notice_envelope(statements: &[Vec<u8>]) -> serde_json::Value {
    serde_json::json!({
        EDITION2_STATEMENTS_MEMBER: statements.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

// ── replication ────────────────────────────────────────────────────────────

/// The replicated tombstone (CIRISConstitution#165 §3): the notice, its WHOLE
/// cosignature set, and the record ids — digests and ids, never content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeBundle {
    /// The notice and cosignatures.
    pub notice: StewardPurgeNotice,
    /// Every record id, in JCS order.
    pub record_ids: Vec<String>,
    /// Per record, the record id it was derived through (`""` when none).
    /// Ledger-only; not covered by the digest.
    #[serde(default)]
    pub derived_from: Vec<String>,
    /// The serving node's position (resume cursor with the notice id).
    pub admitted_at: chrono::DateTime<chrono::Utc>,
}

/// **Serve** the tombstone plane: bundles since a `(admitted_at, notice_id)`
/// cursor, ordered by it.
///
/// # Errors
///
/// Directory reads; a stored notice that no longer parses;
/// [`token::EXECUTION_INCOMPLETE`] for a header missing part of its tombstones.
pub async fn list_purge_bundles_since<F>(
    directory: &F,
    since: Option<(chrono::DateTime<chrono::Utc>, String)>,
    limit: u32,
) -> Result<Vec<PurgeBundle>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for e in directory.list_purge_executions_since(since, limit).await? {
        let envelope: serde_json::Value = serde_json::from_str(&e.notice_jcs)
            .map_err(|err| Error::Backend(format!("stored notice {}: {err}", e.notice_id)))?;
        let cosignatures = serde_json::from_str(&e.cosignatures_json)
            .map_err(|err| Error::Backend(format!("stored cosignatures {}: {err}", e.notice_id)))?;
        let records = complete_tombstone_records(directory, &e).await?;
        out.push(PurgeBundle {
            notice: StewardPurgeNotice {
                envelope,
                cosignatures,
            },
            record_ids: records.iter().map(PurgeRecord::record_id).collect(),
            derived_from: records
                .iter()
                .map(|r| r.derived_from.clone().unwrap_or_default())
                .collect(),
            admitted_at: e.admitted_at,
        });
    }
    Ok(out)
}

// ── the admission gates a tombstone feeds ──────────────────────────────────

/// The accountability family `row` belongs to, if any
/// (CLM-accountability-record-unpurgeable, [`ACCOUNTABILITY_RECORD_PREFIXES`]).
#[must_use]
pub fn accountability_record_of(row: &Attestation) -> Option<&'static str> {
    super::admission::envelope_dimension(&row.attestation_envelope).and_then(accountability_family)
}

/// v60.1.0 (CIRISPersist#1113 × #1070, CC 4.5.3) — the takedowns an
/// admitted reconsideration REVERSED, as a door learned them before its write
/// transaction. A notice is reversed or not as a whole (the fold reads the
/// notice, never an address), so a door writing several addresses carries one
/// set ([`Self::absorb`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReversedTakedowns(BTreeSet<String>);

impl ReversedTakedowns {
    /// v62.0.3 — the notices (row ids, lowercase hex) a door's pre-read found
    /// no longer in force (the rule crate's `seat::act_in_force`:
    /// [`crate::ask::takedown`]).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub(crate) fn of(notices: impl IntoIterator<Item = String>) -> Self {
        Self(notices.into_iter().collect())
    }

    /// Add the reversals another address's pre-read found.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub(crate) fn absorb(&mut self, other: Self) {
        self.0.extend(other.0);
    }
}

/// v60.1.0 (CIRISPersist#1113 × #1070, CC 4.5.3) — **THE "this address is
/// withheld" decision over its own tombstones**: the first notice, in id
/// order, that no admitted reversal lifted. `notices` is every notice whose
/// bytes-plane tombstone names the address, sorted; `reversed` the takedowns
/// a reversal lifted. The read doors ask it ([`withholding_notice`], the
/// reversal fold evaluated per notice) and so does every byte write's
/// in-transaction look ([`refuse_tombstoned_at_write`], over the tombstones
/// read inside the transaction and the reversals the door's pre-read found):
/// a tombstone that committed after the pre-read is never among them, so it
/// refuses the write.
pub(crate) fn standing_notice(
    notices: impl IntoIterator<Item = String>,
    reversed: &ReversedTakedowns,
) -> Option<String> {
    notices.into_iter().find(|n| !reversed.0.contains(n))
}

/// v60.1.0 (CIRISPersist#1070 item 3, Codex r2 on #1065) — **the bytes
/// floor's second look, inside the write transaction.** [`refuse_tombstoned_bytes`]
/// is read before a door's transaction begins, so a takedown that committed
/// in between let the bytes land after their tombstone, and an
/// immediate-removal notice already finalized never revisited them. Each
/// backend's byte insert now reads the address's own tombstone again inside
/// its transaction (sqlite: the one writer connection serializes it with the
/// tombstone's write; postgres: under a shared transaction-scoped advisory
/// lock on [`bytes_tombstone_lock_key`], which the tombstone's write takes
/// exclusively), and this is the one decision both ask: a tombstone found is
/// [`BlobError::Purged`](super::BlobError::Purged) naming its notice, and
/// nothing is written.
///
/// v60.1.0 (CIRISPersist#1113 × #1070) — "found" is [`standing_notice`], the
/// read doors' own decision: `notices` are every tombstone naming the address
/// as read inside the transaction, and only a takedown the door's pre-read
/// found REVERSED is passed over (`floor`), so a re-publication after a
/// reversal lands while a tombstone that is not reversed, including one that
/// committed after the pre-read, still refuses.
///
/// Scope: the address's OWN tombstone. A DAG child withheld only through its
/// manifests (the [`purge_withheld`] walk) is still judged by the pre-read.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn refuse_tombstoned_at_write(
    sha256: &[u8],
    notices: Vec<String>,
    floor: &TombstoneFloor,
) -> Result<(), TombstonedAtWrite> {
    refuse_standing_notice(sha256, standing_notice(notices, &floor.reversed))?;
    Ok(())
}

/// v61 (CIRISPersist#934, S4a) — the refusal [`refuse_tombstoned_at_write`]
/// decides: a standing notice names the address. A shared plan every byte
/// write's executor re-asks inside its transaction.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn refuse_standing_notice(sha256: &[u8], notice: Option<String>) -> Result<(), TombstonedAtWrite> {
    match notice {
        None => Ok(()),
        Some(notice_id) => Err(TombstonedAtWrite {
            sha256_hex: hex::encode(sha256),
            notice_id,
        }),
    }
}

/// v60.1.0 (CIRISPersist#1070 × #1113) — what a byte write door carries from
/// its tombstone pre-read into its write transaction: whether the
/// bytes-plane tombstone table exists (`false` only on a test schema below
/// V187, the backends' `pre_purge_schema`), and the takedowns the pre-read
/// found reversed ([`refuse_tombstoned_bytes`]).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
#[derive(Debug, Clone)]
pub(crate) struct TombstoneFloor {
    plane: bool,
    reversed: ReversedTakedowns,
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl TombstoneFloor {
    /// The floor of a door whose pre-read found `reversed`.
    pub(crate) fn new(plane: bool, reversed: ReversedTakedowns) -> Self {
        Self { plane, reversed }
    }

    /// Is there a tombstone table to read inside the transaction?
    pub(crate) fn plane(&self) -> bool {
        self.plane
    }
}

/// [`refuse_tombstoned_at_write`]'s refusal as it leaves a backend's
/// transaction closure (a typed payload a driver error can carry).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TombstonedAtWrite {
    /// The address refused.
    pub(crate) sha256_hex: String,
    /// The notice whose tombstone names it.
    pub(crate) notice_id: String,
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl std::fmt::Display for TombstonedAtWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} was taken down by notice {} before this write committed",
            self.sha256_hex, self.notice_id
        )
    }
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl std::error::Error for TombstonedAtWrite {}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl From<TombstonedAtWrite> for super::BlobError {
    fn from(t: TombstonedAtWrite) -> Self {
        super::BlobError::Purged {
            sha256_hex: t.sha256_hex,
            notice_id: t.notice_id,
        }
    }
}

/// The postgres advisory-lock name of `sha256`'s bytes-plane tombstone: a
/// byte write holds it SHARED from its in-transaction tombstone read to its
/// commit, the tombstone's write takes it EXCLUSIVE, so the two serialize per
/// address (the key is `hashtextextended` of this text).
#[cfg(feature = "postgres")]
pub(crate) fn bytes_tombstone_lock_key(sha256_hex: &str) -> String {
    format!("ciris-persist:bytes-tombstone:{sha256_hex}")
}

/// [`identity_type_is_person`] as a SQL predicate over the text column
/// `column` (SQLite and Postgres): the comma list with spaces removed, fenced
/// by commas, contains `,user,`. Rendered from the constant, never retyped.
#[must_use]
pub fn person_identity_sql(column: &str) -> String {
    format!(
        "((',' || replace(COALESCE({column}, ''), ' ', '') || ',') LIKE '%,{},%')",
        super::types::identity_type::USER.replace('\'', "''")
    )
}

/// v54.1.0 (Codex round 4 on PR #1057) — "the held attestation `fa` has a
/// subject that is a person" as SQL: its `attested_key_id` or any
/// `attestation_subjects` row resolves to a key [`person_identity_sql`]
/// accepts. `prefix` is the schema prefix (`""` for SQLite, `"cirislens."`
/// for Postgres). The serve read and the delete door ask this so a
/// person-subject row that arrived after a tombstone stays served and held.
#[must_use]
pub fn person_subject_sql(fa: &str, prefix: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM {prefix}federation_keys pk \
           WHERE (pk.key_id = {fa}.attested_key_id \
                  OR pk.key_id IN (SELECT ps.subject_key_id FROM {prefix}attestation_subjects ps \
                                   WHERE ps.attestation_id = {fa}.attestation_id)) \
             AND {})",
        person_identity_sql("pk.identity_type")
    )
}

/// v62.0.0 (WD-fix1; CC 2.4.1.1, CC 6.1.5 as ruled 11-21) — the purge
/// `legal_basis` of a DESCENT: the tombstone an admitted rule 1–4
/// `withdraws` / `recants` (the author's or a named subject's own act, by
/// whatever hand the rule admitted) writes for the row it withdraws and the
/// bytes that row alone bound. NEW in the vocabulary (the column is free
/// text, not a hashed vocabulary: no position to pin). It is the only basis
/// that lifts the INTERIM person-subject void, and only when the delete door
/// re-derives it ([`withdrawal_descent_sql`], [`withdrawal_descent_lifts`]):
/// the tombstone's `derived_from` names a stored, ADMITTED withdrawal (its
/// door stamp 1–4) that names this very row. A tombstone merely CLAIMING the
/// basis lifts nothing.
pub const WITHDRAWAL_DESCENT_BASIS: &str = "withdrawal_descent";

/// v62.0.0 (WD-fix1) — **does an admitted withdrawal's descent lift the
/// person-subject void for `fa`?** As SQL, re-derived from stored rows only:
/// an `attestation` tombstone on `fa` whose execution's basis is
/// [`WITHDRAWAL_DESCENT_BASIS`], whose `derived_from` is a stored `withdraws`
/// / `recants` carrying the admission door's stamp 1–4 (never 0, 5, or the
/// unset stamp of a held or deferred withdrawal), and whose envelope names
/// `fa` as its target.
#[must_use]
pub fn withdrawal_descent_sql(
    fa: &str,
    prefix: &str,
    dialect: super::attestation_query::Dialect,
) -> String {
    let names = match dialect {
        super::attestation_query::Dialect::Sqlite => {
            "json_extract(w.attestation_envelope, '$.references_attestation_id')".to_owned()
        }
        super::attestation_query::Dialect::Postgres => {
            "(w.attestation_envelope::jsonb ->> 'references_attestation_id')".to_owned()
        }
    };
    format!(
        "EXISTS (SELECT 1 FROM {prefix}purge_tombstones dt \
                 JOIN {prefix}purge_executions de ON de.notice_id = dt.notice_id \
                 JOIN {prefix}federation_attestations w ON w.attestation_id = dt.derived_from \
                 WHERE dt.plane = 'attestation' \
                   AND dt.record_ref = {fa}.attestation_id \
                   AND de.legal_basis = '{WITHDRAWAL_DESCENT_BASIS}' \
                   AND w.attestation_type IN ('{}', '{}') \
                   AND w.withdraws_admission_rule IN ({rules}) \
                   AND {names} = {fa}.attestation_id)",
        attestation_type::WITHDRAWS,
        attestation_type::RECANTS,
        rules = super::withdrawn_content::descending_rules_sql(),
    )
}

/// v62.0.0 (WD-fix1) — the INTERIM person-subject void, as SQL: a person
/// subject ([`person_subject_sql`]) AND no admitted withdrawal's descent
/// ([`withdrawal_descent_sql`]). Every SQL site of the void asks THIS: the
/// serve rule (`served_under_purge_sql`) and each backend's delete door.
#[must_use]
pub fn person_void_sql(
    fa: &str,
    prefix: &str,
    dialect: super::attestation_query::Dialect,
) -> String {
    format!(
        "({} AND NOT {})",
        person_subject_sql(fa, prefix),
        withdrawal_descent_sql(fa, prefix, dialect)
    )
}

// ── #1040: the mock-run trace refusal (CC 3.1.5, CIRISConstitution#166) ──

/// CIRISConstitution#166 (rc8@8c8f536) — the refusal token for a trace whose
/// signed `run_kind` is `mock`.
pub const TRACE_RUN_KIND_MOCK: &str = "trace_run_kind_mock";

/// The `run_kind` value a mock-LLM run declares (closed vocabulary
/// `schema::trace::RUN_KINDS`, CC 3.1.5).
pub const RUN_KIND_MOCK: &str = "mock";

/// A trace JSON's `run_kind` member, if it carries one. Pure. A SIGNED member
/// of the trace, read from either place a producer signs it: the top level
/// (`CompleteTrace::run_kind`, CIRISAgent#1249) or, from `trace_format`
/// v2.8.0, `deployment_profile.run_kind` (CIRISPersist#1089). Mirrors
/// [`crate::schema::CompleteTrace::signed_run_kind`]. On a manifest (which has
/// no profile) it reads the copied `manifest.run_kind`.
#[must_use]
pub fn trace_run_kind(trace: &serde_json::Value) -> Option<&str> {
    trace
        .get("run_kind")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            trace
                .get("deployment_profile")
                .and_then(|p| p.get("run_kind"))
                .and_then(serde_json::Value::as_str)
        })
}

/// v62.0.0 (P7-fix9; CIRISAgent#1370) — does ANY signed place of a trace JSON
/// say `mock`: its [`trace_run_kind`] (top level or `deployment_profile`) or
/// any `components[].data.run_kind`. Pure; fails closed (one `mock` is a mock
/// run, whatever the other places say). Mirrors
/// [`crate::schema::CompleteTrace::signs_mock_run`]; on a manifest (no
/// components) it is [`trace_run_kind`] alone.
#[must_use]
pub fn trace_signs_mock(trace: &serde_json::Value) -> bool {
    trace_run_kind(trace) == Some(RUN_KIND_MOCK)
        || trace
            .get("components")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|cs| {
                cs.iter().any(|c| {
                    c.get("data")
                        .and_then(|d| d.get("run_kind"))
                        .and_then(serde_json::Value::as_str)
                        == Some(RUN_KIND_MOCK)
                })
            })
}

/// v62.0.0 (P7-fix9) — [`trace_signs_mock`] over a `trace:complete:v1`
/// attestation envelope, in EITHER shape: the inline trace (top level,
/// profile, every component's data) or the manifest's `run_kind`.
#[must_use]
pub fn trace_attestation_signs_mock(envelope: &serde_json::Value) -> bool {
    envelope.get("trace").is_some_and(trace_signs_mock)
        || envelope.get("manifest").is_some_and(trace_signs_mock)
}

/// CIRISConstitution#166 — the FEDERATION-tier attestation gate: a
/// `trace:complete:v1` attestation whose `run_kind` is `mock`, in either
/// shape ([`trace_attestation_run_kind`]: the inline trace or the oversize
/// manifest), is refused ([`TRACE_RUN_KIND_MOCK`]). A local-tier row is
/// untouched (a node may keep its own QA traces). Pure.
///
/// # Errors
///
/// [`Error::PurgeRefused`] with [`TRACE_RUN_KIND_MOCK`].
pub fn refuse_mock_trace_attestation(row: &Attestation) -> Result<(), Error> {
    if row.tier != super::types::attestation_tier::FEDERATION {
        return Ok(());
    }
    if super::admission::envelope_dimension(&row.attestation_envelope)
        != Some(crate::ingest::TRACE_ATTESTATION_DIMENSION)
    {
        return Ok(());
    }
    // v62.0.0 (P7-fix9) — any signed `mock`, a component's included (an
    // edition-2 row's manifest carries the EFFECTIVE kind, mock-dominant).
    if !trace_attestation_signs_mock(&row.attestation_envelope) {
        return Ok(());
    }
    Err(mock_trace_refusal(&row.attestation_id))
}

/// v62.0.0 (P7-fix9) — the federation-tier mock refusal for the row
/// `attestation_id` ([`TRACE_RUN_KIND_MOCK`]): the ONE body the manifest gate
/// ([`refuse_mock_trace_attestation`]) and the projection-time check (the
/// trace's signed bytes in hand, `ingest::trace_projection_of`) both return.
#[must_use]
pub(crate) fn mock_trace_refusal(attestation_id: &str) -> Error {
    refused(
        TRACE_RUN_KIND_MOCK,
        serde_json::json!({
            "attestation_id": attestation_id,
            "run_kind": RUN_KIND_MOCK,
            "reason": "a mock run attests nothing about any agent; the federation tier \
                       refuses it (CC 3.1.5, CIRISConstitution#166)",
        }),
    )
}

#[cfg(test)]
mod wait_tests {
    use super::*;

    /// CIRISPersist#1319 -- the body's `retryable` and [`Error::is_wait`] never
    /// contradict each other, for every token of this door and every reason of
    /// the `purge_unauthorised` refusal.
    #[test]
    fn a_purge_refusal_is_a_wait_exactly_where_its_body_says_retryable() {
        let mut cases: Vec<(&'static str, serde_json::Value)> = Vec::new();
        for t in token::ALL.iter().chain(token::WAITING) {
            if *t == token::UNAUTHORISED {
                continue;
            }
            let retryable = token::WAITING.contains(t);
            cases.push((t, serde_json::json!({"retryable": retryable})));
        }
        for r in unauthorised_reason::ALL {
            cases.push((
                token::UNAUTHORISED,
                serde_json::json!({"reason": r, "retryable": unauthorised_reason::is_retryable(r)}),
            ));
        }
        assert!(
            cases.iter().any(|(t, _)| token::WAITING.contains(t)),
            "the wait tokens are among the tokens of the door"
        );
        for (t, body) in cases {
            let said = body["retryable"].as_bool().unwrap();
            let e = Error::PurgeRefused { token: t, body };
            assert_eq!(e.is_wait(), said, "{t}: {e:?}");
        }
        // The two wait tokens of the ask readings are these.
        assert!(token::WAITING.contains(&token::CONTENT_UNBOUND));
        assert!(token::WAITING.contains(&token::COUNT_WAITING));
    }
}
