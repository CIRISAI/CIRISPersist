//! v53.0.0 (CIRISPersist#942 part 2, CC 3.1.3.3, CIRISConstitution#130) —
//! **custody reports: which of a cohort's own devices hold a blob, and which
//! hold none.**
//!
//! A family must be able to see how many copies of its content exist ("only
//! one copy, back it up") without weakening encryption or outsider
//! invisibility. A device says so itself, in a `scores` row on its own leaf,
//! `custody:ack:v1`.
//!
//! v55.0.0 (CIRISPersist#989, CIRISConstitution#141) — **this is the one
//! holding claim at every tier.** The retired `holds_bytes` carrier was a
//! second one with its audience hard-coded to `federation`; a `here` report
//! placed at the content's own scope replaces it, and at `federation` (the
//! Commons tier) the `here` rows are the holder directory. The claim, its
//! emission and the directory read are [`super::holding_claim`]; this module
//! is the report's parse, gate and fold.
//!
//! # The row
//!
//! `attestation_type = scores`, `attesting_key_id == attested_key_id` = the
//! device (holder self-report: nobody reports custody for another device).
//! Envelope members:
//!
//! - `dimension` = [`CUSTODY_ACK_DIMENSION`];
//! - `custody_state` = `here` | `none` (CC 2.1, REQUIRED on this leaf);
//! - `evidence_refs` = exactly one entry, the blob's address digest (the
//!   at-rest sha256, 64 lowercase hex) — the slot `holds_bytes` already uses
//!   for the full digest;
//! - `size` — the blob's stored length, present iff `here`;
//! - `asserted_at` — the signer-stamped instant. It is the SIGNER's clock;
//!   the universal instant gate
//!   ([`check_instant_binding`](super::admission::check_instant_binding))
//!   refuses one more than [`DEFAULT_MAX_TOUCH_SKEW`](super::admission::DEFAULT_MAX_TOUCH_SKEW)
//!   ahead of the receiving node's clock, so a future-dated `here` cannot stay
//!   live for ever;
//! - `expires_at` — v55.0.0 (CC 3.1.3.3 rule 5): when present it is the
//!   signed instant + [`CUSTODY_LIVE_SECS`], the claim's own freshness; a
//!   report signed before v55 carries none and is live by its instant alone;
//! - the cohort target (`community_id` / `family_key_id`) per the row's
//!   `cohort_scope`, which is the blob's own: `self`, `family`, `community`
//!   or `affiliations` for a bounded cohort, `federation` for Commons-tier
//!   content (CC 3.1.3.3 rule 1). Nothing about the blob beyond its address
//!   and size rides the row; its name and format stay in the sealed
//!   descriptor.
//!
//! # Whether a receipt counts is the Kernel's
//!
//! v62.0.3 — the read-time fold that lived here (latest report per device,
//! LIVE for 72 h on the reader's clock, `here` / `received` / `none` /
//! `unknown`) is deleted. Whether a `here` counts is Kernel 0.6.6's
//! `blob::held_here`: HELD, not live (the owner's ruling, 2026-12-01), ended
//! only by a withdrawal or a later `none` by the same holder at the same scope
//! and room. Persist presents the rows (`present::blob::PCustody`) and asks
//! `blob::may_offer` / `blob::may_receive` through `ask::blobs`.
//!
//! # No possession challenge (CC 3.1.3.3, CIRISPersist#976)
//!
//! A `here` report is trusted as signed by the device. Nothing yet asks the
//! device to prove it still holds the bytes.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::types::cohort_scope as cs;
use super::{Attestation, BlobError, BlobStorage, Error, FederationDirectory};

/// The one wire leaf of the `custody:{kind}` family (CC 3.1.3.3: `{kind}` ∈
/// `ack`, closed).
pub const CUSTODY_ACK_DIMENSION: &str = "custody:ack:v1";

/// The family stem. A row under it that is not [`CUSTODY_ACK_DIMENSION`] is
/// the namespace registry's to refuse (an unregistered leaf), not this gate's.
pub const CUSTODY_FAMILY_STEM: &str = "custody:";

/// The envelope member that carries the report (CC 2.1).
pub const CUSTODY_STATE_MEMBER: &str = "custody_state";

/// The envelope member that carries a `here` report's byte length.
pub const CUSTODY_SIZE_MEMBER: &str = "size";

/// A report is live for 72 hours from its signed instant (CC 3.1.3.3): a lost
/// device stops counting within three days; a phone off for a weekend still
/// counts.
pub const CUSTODY_LIVE_SECS: i64 = 72 * 3600;

/// What a device reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyState {
    /// The device holds the blob.
    Here,
    /// The device is responsive and holds no copy — a custody fact, not an
    /// absence.
    None,
}

impl CustodyState {
    /// The wire token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Here => "here",
            Self::None => "none",
        }
    }

    /// Parse the wire token; anything else is `None` (the caller refuses).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "here" => Some(Self::Here),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// One admitted report, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyAck {
    /// The reporting device (= attesting = attested).
    pub device_key_id: String,
    /// The blob's address digest, lowercase hex.
    pub blob_sha256_hex: String,
    /// `here` | `none`.
    pub state: CustodyState,
    /// The blob's length, present iff `here`.
    pub size: Option<u64>,
    /// The signer-stamped instant.
    pub instant: DateTime<Utc>,
    /// The row's hash — the tie-break between two reports at one instant.
    pub row_hash: String,
    /// The row's id.
    pub attestation_id: String,
}

fn malformed(detail: impl std::fmt::Display) -> Error {
    Error::malformed_row(
        "custody_ack",
        super::malformed_row::CUSTODY_ACK,
        format!(
            "custody_ack_malformed: {detail} ({CUSTODY_ACK_DIMENSION}, CC 3.1.3.3) — a malformed \
             custody report is refused, never read as an absent one"
        ),
    )
}

fn is_lower_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The cohorts a custody report may be placed at (CC 3.1.3.3 rule 1:
/// "`self`, `family`, `community` or `affiliations` for a bounded cohort,
/// `federation` for Commons and `public` content"). v55.0.0 adds the last two
/// (CIRISPersist#989): the report is the one holding claim at every tier.
fn is_custody_scope(scope: &str) -> bool {
    matches!(
        scope,
        cs::SELF | cs::FAMILY | cs::COMMUNITY | cs::AFFILIATIONS | cs::FEDERATION
    )
}

/// **Parse a row as a custody report.** `Ok(None)` when the row is not on
/// [`CUSTODY_ACK_DIMENSION`]; `Err` when it is and is malformed — the row
/// shape alone, no directory. The admission gate and the fold read the same
/// parse, so a row the gate admits is a row the fold can read.
pub fn parse_custody_ack(row: &Attestation) -> Result<Option<CustodyAck>, Error> {
    let env = &row.attestation_envelope;
    if super::admission::envelope_dimension(env) != Some(CUSTODY_ACK_DIMENSION) {
        return Ok(None);
    }
    // v62.0.0 (E8 round 3) — an edition-2 composer carries its TARGET's
    // family, so the holder's `withdraws` of its own holding claim (CC
    // 3.1.3.3 rule 4: the sweeper's, `evict_actor`'s, a consumer's after a
    // content miss) maps onto this dimension. A composer retracts a report;
    // it is not one, so it is no report, never a malformed one.
    // v62.0.0 (PIN-fix9c; the Constitution's ruling of 2026-11-21, CC 2.4.1)
    // — ONLY a retraction (`emit::carries_no_dimension`). A `supersedes` of a
    // report is a REPLACEMENT REPORT, its own full payload: it is read here as
    // a report, so the admission gate (shape, cohort) and the fold judge it as
    // they judge the report it replaces.
    if super::edition2::emit::carries_no_dimension(&row.attestation_type) {
        return Ok(None);
    }
    if row.attestation_type != super::types::attestation_type::SCORES
        && row.attestation_type != super::types::attestation_type::SUPERSEDES
    {
        return Err(malformed(format!(
            "a custody report is a `scores` row, not {:?}",
            row.attestation_type
        )));
    }
    let state = match env.get(CUSTODY_STATE_MEMBER) {
        Some(serde_json::Value::String(s)) => CustodyState::parse(s)
            .ok_or_else(|| malformed(format!("custody_state {s:?} is not `here` | `none`")))?,
        Some(other) => {
            return Err(malformed(format!("custody_state {other} is not a string")));
        }
        None => return Err(malformed("custody_state is REQUIRED on this leaf")),
    };
    let refs = env
        .get("evidence_refs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| malformed("evidence_refs must carry the blob's address digest"))?;
    let [digest] = refs.as_slice() else {
        return Err(malformed(format!(
            "evidence_refs must name exactly one blob, not {}",
            refs.len()
        )));
    };
    let digest = digest
        .as_str()
        .filter(|d| is_lower_hex_digest(d))
        .ok_or_else(|| malformed("the blob's address digest is not 64 lowercase hex"))?;
    let size = match (state, env.get(CUSTODY_SIZE_MEMBER)) {
        // v55.0.0 (CIRISPersist#989) — the holding claim is the puller's
        // budget (CC 5.3.2.5): a positive integer, as the retired carrier's
        // size was.
        (CustodyState::Here, Some(v)) => Some(
            v.as_u64()
                .filter(|n| *n > 0)
                .ok_or_else(|| malformed(format!("size {v} is not a positive integer")))?,
        ),
        (CustodyState::Here, None) => {
            return Err(malformed("a `here` report carries the blob's size"));
        }
        (CustodyState::None, Some(_)) => {
            return Err(malformed("a `none` report carries no size"));
        }
        (CustodyState::None, None) => None,
    };
    if !is_custody_scope(&row.cohort_scope) {
        return Err(malformed(format!(
            "a custody report is placed at the blob's own cohort (self | family | community | \
             affiliations, or federation for Commons-tier content), not {:?}",
            row.cohort_scope
        )));
    }
    // v55.0.0 (CC 3.1.3.3 rule 5) — "the 72-hour window is the claim's
    // `expires_at`; no second TTL exists". A report that carries one carries
    // exactly that window: a longer one would outlive the fold's liveness, a
    // shorter one would be a second TTL.
    if let Some(expires_at) = row.expires_at {
        if expires_at != row.asserted_at + chrono::Duration::seconds(CUSTODY_LIVE_SECS) {
            return Err(malformed(format!(
                "expires_at {expires_at} is not the signed instant + {CUSTODY_LIVE_SECS}s — a \
                 report's freshness is its 72-hour window and nothing else"
            )));
        }
    }
    Ok(Some(CustodyAck {
        device_key_id: row.attesting_key_id.clone(),
        blob_sha256_hex: digest.to_owned(),
        state,
        size,
        instant: row.asserted_at,
        row_hash: row.persist_row_hash.clone(),
        attestation_id: row.attestation_id.clone(),
    }))
}

/// **The envelope of a custody report** for `blob` — what a device signs.
/// `size` is REQUIRED for `here` and refused for `none`; the cohort target is
/// written under `community_id` (community) or `family_key_id` (family).
pub fn custody_ack_envelope(
    blob_sha256: &[u8; 32],
    state: CustodyState,
    size: Option<u64>,
    cohort_scope: &str,
    cohort_target: Option<&str>,
) -> Result<serde_json::Value, Error> {
    if !is_custody_scope(cohort_scope) {
        return Err(malformed(format!(
            "cohort {cohort_scope:?} is not self | family | community | affiliations | federation"
        )));
    }
    let mut env = serde_json::json!({
        "dimension": CUSTODY_ACK_DIMENSION,
        CUSTODY_STATE_MEMBER: state.as_str(),
        "evidence_refs": [hex::encode(blob_sha256)],
        "score": 1.0,
        "confidence": 1.0,
    });
    match (state, size) {
        (CustodyState::Here, Some(n)) => env[CUSTODY_SIZE_MEMBER] = serde_json::json!(n),
        (CustodyState::Here, None) => {
            return Err(malformed("a `here` report carries the blob's size"))
        }
        (CustodyState::None, Some(_)) => return Err(malformed("a `none` report carries no size")),
        (CustodyState::None, None) => {}
    }
    match (cohort_scope, cohort_target) {
        (cs::COMMUNITY | cs::AFFILIATIONS, Some(c)) => env["community_id"] = serde_json::json!(c),
        (cs::FAMILY, Some(f)) => env["family_key_id"] = serde_json::json!(f),
        (cs::COMMUNITY | cs::AFFILIATIONS | cs::FAMILY, None) => {
            return Err(malformed(format!(
                "a {cohort_scope} report names its {cohort_scope}"
            )));
        }
        // v55.0.0 — the commons and `self` name no cohort target; a target
        // there would be a placement the scope does not have.
        (cs::FEDERATION | cs::SELF, Some(t)) => {
            return Err(malformed(format!(
                "a {cohort_scope} report names no cohort target, not {t:?}"
            )));
        }
        _ => {}
    }
    Ok(env)
}

/// v60.1.0 (CIRISPersist#1006, CC 3.4.6) — the dimension of a subscriber's
/// signed delivery receipt row for `stream_id`: CC's
/// `delivery_receipt:{stream_id}` family with the version segment the
/// namespace grammar requires, `delivery_receipt:{stream_id}:v1` — the
/// spelling CIRISEdge's receiver already emits (`receipts.rs`,
/// `RECEIPT_DIMENSION_VERSION`), signed by the receiving node.
#[must_use]
pub fn delivery_receipt_dimension(stream_id: &str) -> String {
    format!("delivery_receipt:{stream_id}:v1")
}
