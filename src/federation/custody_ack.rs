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
//! # The fold (read time; never a stored verdict)
//!
//! Per device: the device's latest non-retired report for the blob by signed
//! instant (ties by row hash). It is LIVE for [`CUSTODY_LIVE_SECS`] (72 h)
//! from its instant, judged on the READER's clock. Then, per CC 3.1.3.3:
//!
//! - **here** — a live `here` report;
//! - **received** — a CC 5.3.3.6 delivery receipt with no LATER live report;
//! - **none** — a live `none` report;
//! - **unknown** — no live report and no receipt.
//!
//! The count of *here* is the number of known copies. *Unknown* is never
//! *none*, and a lapsed `here` is never a copy.
//!
//! # No possession challenge (CC 3.1.3.3, CIRISPersist#976)
//!
//! A `here` report is trusted as signed by the device. Nothing yet asks the
//! device to prove it still holds the bytes. The view carries a
//! `challengeable` flag (a live `here` that names its size) so the challenge
//! protocol can attach to exactly the reports it would test.

use std::collections::{BTreeMap, BTreeSet};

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

/// Is `row` on the custody family (`custody:*`)? The one family test the
/// retraction rule and the binding fold share.
#[must_use]
pub fn is_custody_row(row: &Attestation) -> bool {
    super::admission::envelope_dimension(&row.attestation_envelope)
        .is_some_and(|d| d.starts_with(CUSTODY_FAMILY_STEM))
}

/// Refusal token (CC 3.1.3.3 rule 4): a `withdraws` or `recants` naming a
/// custody report signed by anyone but the report's own device.
pub const CUSTODY_ACK_WITHDRAWS_NOT_THE_HOLDER: &str = "custody_ack_withdraws_not_the_holder";

/// **CC 3.1.3.3 rule 4 — a holding claim is retracted by its signer alone.**
/// A device ends its own report by re-acknowledging `none` or by its own
/// `withdraws`; "nobody withdraws another device's report, and a takedown is
/// the CC 2.3 tombstone path, not a withdrawal of holders". So a retraction
/// whose target is a custody report and whose attester is not that report's
/// attester is refused at the door (the read-side fold,
/// `precedence::retraction_entitled`, never lets one retire it either).
///
/// # Errors
///
/// `custody_ack_withdraws_not_the_holder`.
///
/// v62.0.0 (wave GC3; CC 2.7.3) — the target's signer is another row's
/// content: the target is declared as a fold read, and a retraction by
/// another device is HELD (`custody_ack_withdraws_not_the_holder`) inside a
/// fold attempt — it concludes nothing, which is what the read-side fold
/// already makes of it. Outside an attempt it is the refusal it was.
pub fn check_custody_withdraws_signer(
    retraction: &Attestation,
    target: &Attestation,
) -> Result<(), Error> {
    super::edition2::fold::reads(
        super::edition2::fold::Dep::row_hex(&target.attestation_id)
            .unwrap_or_else(|| super::edition2::fold::Dep::key(&target.attestation_id)),
    );
    if !is_custody_row(target) || retraction.attesting_key_id == target.attesting_key_id {
        return Ok(());
    }
    Err(super::edition2::fold::hold(
        super::edition2::fold::reason::CUSTODY_ACK_WITHDRAWS_NOT_THE_HOLDER,
        Error::InvalidArgument(format!(
            "{CUSTODY_ACK_WITHDRAWS_NOT_THE_HOLDER}: {} is not the device {} whose holding claim \
             {} this {} names — a holding claim is retracted by its signer alone, and a takedown \
             is the CC 2.3 tombstone path (CC 3.1.3.3 rule 4)",
            retraction.attesting_key_id,
            target.attesting_key_id,
            target.attestation_id,
            retraction.attestation_type
        )),
    ))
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

/// What a cohort member sees for one device (CC 3.1.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyVerdict {
    /// A live `here` report.
    Here,
    /// A delivery receipt with no later live report.
    Received,
    /// A live `none` report.
    None,
    /// No live report and no receipt. Never rendered as `none`.
    Unknown,
}

/// One device's custody of one blob, folded at read time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCustody {
    /// The device.
    pub device_key_id: String,
    /// `here` | `received` | `none` | `unknown`.
    pub state: CustodyVerdict,
    /// The latest report's signed instant, live or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_at: Option<DateTime<Utc>>,
    /// The latest delivery receipt's instant, when one was consulted: since
    /// v60.1.0 (CIRISPersist#1006) the instant the SUBSCRIBER signed on its
    /// `delivery_receipt:{stream_id}` row ([`signed_receipt_at`]), never this
    /// node's storage stamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_at: Option<DateTime<Utc>>,
    /// The size a live `here` report names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A live `here` naming its size: what a possession challenge
    /// (CIRISPersist#976) would test. No challenge exists yet.
    pub challengeable: bool,
}

/// Is a report signed at `instant` live at `now`? `≤`: a report exactly 72 h
/// old still counts; one second later it does not.
pub fn is_live(instant: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(instant) <= chrono::Duration::seconds(CUSTODY_LIVE_SECS)
}

/// **The per-device fold.** `acks` are the device's admitted, non-retired
/// reports for ONE blob (any order); `receipt_at` the latest delivery
/// receipt's instant for that device, if one was consulted; `now` the
/// reader's clock.
pub fn fold_device_custody(
    device_key_id: &str,
    acks: &[CustodyAck],
    receipt_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> DeviceCustody {
    let latest = acks
        .iter()
        .max_by(|a, b| (a.instant, &a.row_hash).cmp(&(b.instant, &b.row_hash)));
    let live = latest.filter(|a| is_live(a.instant, now));
    let state = match (live, receipt_at) {
        (Some(l), Some(r)) if r > l.instant => CustodyVerdict::Received,
        (Some(l), _) => match l.state {
            CustodyState::Here => CustodyVerdict::Here,
            CustodyState::None => CustodyVerdict::None,
        },
        (None, Some(_)) => CustodyVerdict::Received,
        (None, None) => CustodyVerdict::Unknown,
    };
    let size = live
        .filter(|_| state == CustodyVerdict::Here)
        .and_then(|l| l.size);
    DeviceCustody {
        device_key_id: device_key_id.to_owned(),
        state,
        reported_at: latest.map(|a| a.instant),
        received_at: receipt_at,
        size,
        challengeable: state == CustodyVerdict::Here && size.is_some(),
    }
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

/// The custody of one blob across the devices this node can name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyView {
    /// Lowercase hex of the at-rest sha256.
    pub sha256_hex: String,
    /// One entry per device, sorted by device.
    pub devices: Vec<DeviceCustody>,
    /// The devices whose verdict is `here`: the known copies.
    pub copies_here: u32,
    /// Whether delivery receipts were consulted (a `stream_id` was given).
    pub receipts_consulted: bool,
}

/// The devices a node can name for a blob: the key recipients of its tier
/// (at-rest grants for `self`/`family`, the sealing epoch's member grants for
/// `community`) and this node itself.
async fn candidate_devices<B>(
    backend: &B,
    at_rest_sha256: &[u8; 32],
    tier: cs::CryptoTier,
) -> Result<BTreeSet<String>, BlobError>
where
    B: BlobStorage + FederationDirectory + Sync,
{
    let mut out: BTreeSet<String> = BTreeSet::new();
    match tier {
        cs::CryptoTier::InvisibleEncrypted => {
            out.extend(
                backend
                    .list_at_rest_grants(at_rest_sha256)
                    .await?
                    .into_iter()
                    .map(|g| g.recipient_key_id)
                    .filter(|r| r != super::at_rest_cascade::PERSIST_SELF_RECIPIENT),
            );
        }
        cs::CryptoTier::CommunityDek => {
            if let Some((community, minter, epoch)) =
                backend.community_dek_blob_epoch(at_rest_sha256).await?
            {
                out.extend(
                    backend
                        .community_dek_member_grant_recipients(&community, &minter, epoch)
                        .await?,
                );
            }
        }
        cs::CryptoTier::Plaintext => {}
    }
    if let Some(me) = backend.node_key_id() {
        out.insert(me);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn ack(state: CustodyState, instant: DateTime<Utc>, hash: &str) -> CustodyAck {
        CustodyAck {
            device_key_id: "d".into(),
            blob_sha256_hex: "ab".repeat(32),
            state,
            size: (state == CustodyState::Here).then_some(7),
            instant,
            row_hash: hash.into(),
            attestation_id: hash.into(),
        }
    }

    #[test]
    fn a_tie_at_one_instant_breaks_by_row_hash() {
        let v = fold_device_custody(
            "d",
            &[
                ack(CustodyState::None, at(0), "b"),
                ack(CustodyState::Here, at(0), "a"),
            ],
            None,
            at(10),
        );
        assert_eq!(
            v.state,
            CustodyVerdict::None,
            "the larger row hash wins a tie"
        );
    }

    #[test]
    fn a_receipt_older_than_the_live_report_does_not_win() {
        let v = fold_device_custody(
            "d",
            &[ack(CustodyState::None, at(100), "a")],
            Some(at(50)),
            at(200),
        );
        assert_eq!(v.state, CustodyVerdict::None);
        let v = fold_device_custody(
            "d",
            &[ack(CustodyState::None, at(100), "a")],
            Some(at(150)),
            at(200),
        );
        assert_eq!(
            v.state,
            CustodyVerdict::Received,
            "a later receipt outranks the report"
        );
    }
}
