//! The STEWARD PURGE on the v62 statement layer (v62.0.3, lane-takedown;
//! CC 2.4.1.1, CC 3.3.2, CC 4.5.3; CC's ruling that #914's tier-3 "descend"
//! across a mesh IS a `steward_purge` takedown notice).
//!
//! THE SPLIT. The signed, replicated object is the NOTICE: a
//! `takedown_notice:steward_purge:v1` row with no author and no claimant,
//! `sub` the lineage's name, `content_sha256` the SELECTION DIGEST and
//! `refs.head` the genesis bundle in force
//! ([`crate::ask::produce::steward_purge_notice`]); the bundle's holders
//! sign it as further voices ([`crate::ask::produce::further_voice`]).
//! Whether those voices COUNT (a strict majority of the holders of the
//! bundle in force, over holders, not keys) is the rule crate's answer:
//! [`steward_purge_counted`] gathers its four inputs (the root lane, the
//! head, the signers, the reader) and waits on the crate's reading
//! (Kernel K44, `erasure::purge_counted`, ciris-kernel 0.6.11). Persist
//! counts no holder.
//!
//! What persist keeps is the node's own record, as for a duty holder's
//! takedown (`crate::ask::takedown`): one `purge_executions` header and one
//! `purge_tombstones` row per selected record (`"plane:id"`: a row by its id
//! on the `attestation` plane, bytes by their digest on the `blob` plane).
//! The selection travels beside the notice (the tombstone bundle), never in
//! it; [`execute`] re-derives its digest and refuses a mismatch.
//!
//! While a tombstone stands the row is withheld whole and its bytes are not
//! served, and a re-offer of either is refused `purge_tombstoned` (the same
//! doors as a takedown's). The hard delete waits the purge dwell, `W` = 72 h
//! after the tombstone (`purge_not_settled` before), through
//! [`crate::ask::takedown::finalize`]. A counted ruling `reversed` lifts the
//! tombstones ([`reversed`]): it restores STANDING and never the bytes (CC
//! 4.5.3): nothing deleted comes back, and a lifted record may be offered
//! again.

use crate::ask::rows::{self, Loaded};
use crate::ask::takedown::{self, TakedownFinalized};
use crate::federation::edition2::names::RowId;
use crate::federation::migration::accountability_record_family;
use crate::federation::steward_purge::{
    self as sp, parse_record_id, PurgeExecution, PurgePlane, PurgeTombstone,
};
use crate::federation::{BlobStorage, Error, FederationDirectory};
use crate::present::{k5, Key};
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The refusal tokens of this door, each the `kind()` of an
/// [`Error::PurgeRefused`]. The CC registry's, and one persist-local.
pub mod token {
    /// The voices do not count (the crate's reason in the body). Body:
    /// `{notice_id, reason}`.
    pub const UNAUTHORISED: &str = crate::federation::steward_purge::token::UNAUTHORISED;
    /// The selection's digest is not the notice's `content_sha256`.
    pub const SELECTION_DIGEST_MISMATCH: &str =
        crate::federation::steward_purge::token::SELECTION_DIGEST_MISMATCH;
    /// A record id that is no `"plane:id"` (a key is refused by name).
    pub const SELECTION_MALFORMED: &str =
        crate::federation::steward_purge::token::SELECTION_MALFORMED;
    /// The selection names a record no purge may reach (the accountability
    /// record): the purge is whole or not at all (CC 4.5.3).
    pub const RETRACTION_INADMISSIBLE: &str =
        crate::federation::steward_purge::token::RETRACTION_INADMISSIBLE;
    /// RETRYABLE, persist-local — the count cannot be read here yet: the
    /// notice, the root lane or the crate's reading is not available. Body:
    /// `{notice_id, why, retryable: true}`.
    pub const COUNT_WAITING: &str = crate::federation::steward_purge::token::COUNT_WAITING;
    /// The row asked about is not a held steward purge notice.
    pub const NOT_A_NOTICE: &str = super::takedown::token::NOT_A_NOTICE;
}

const P_TAKEDOWN: &str = "takedown_notice:{basis}";
const P_RECONSIDERATION: &str = "reconsideration:{grounds}";

fn refused(token: &'static str, body: serde_json::Value) -> Error {
    Error::PurgeRefused { token, body }
}

fn hex_id(row: &RowId) -> String {
    hex::encode(row.0)
}

fn rows_err(e: rows::Error) -> Error {
    Error::Backend(format!("steward purge: row read: {e}"))
}

/// A row's record id on the attestation plane: `"attestation:{row id hex}"`
/// (CC 3.3.2: a record is named by its plane identifier; a v62 row's
/// `attestation_id` is its row id).
#[must_use]
pub fn row_record(row: &RowId) -> String {
    format!("{}:{}", PurgePlane::Attestation.as_str(), hex_id(row))
}

/// Bytes' record id on the blob plane: `"blob:{sha256 hex}"`.
#[must_use]
pub fn blob_record(sha256: &[u8; 32]) -> String {
    format!("{}:{}", PurgePlane::Blob.as_str(), hex::encode(sha256))
}

/// The rule crate's answer on a counted steward row (a purge notice or a
/// ruling on one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StewardCount {
    /// Its voices are a strict majority of the holders of the bundle it
    /// names, and that bundle is in force at this node's reader.
    Counted,
    /// They are not; the crate's reason.
    Short {
        /// The crate's reason (`purge_head_not_in_force`,
        /// `rebind_count_short`, ...).
        reason: String,
    },
    /// The answer cannot be read here yet: the row or the root lane is not
    /// held.
    Waiting {
        /// What is waited on.
        why: String,
    },
}

/// The four inputs of the crate's count, gathered: the root lane (its
/// `Root` over the presented bundles), the head the row names, the row's
/// signers, and the node's reader.
struct CountInputs {
    lane: crate::ask::root::RootLane,
    head: RowId,
    signers: BTreeSet<Key>,
}

/// **Does the counted steward row `row` count?** (a purge notice, or a
/// ruling on one). Gathers exactly the crate's four inputs and asks it.
///
/// The answer is the crate's (Kernel K44, ciris-kernel 0.6.11):
/// `k5::erasure::purge_counted(&lane.root(), &head, &signers, &lane.reader)`,
/// `Ok(())` → [`StewardCount::Counted`], `Err(r)` →
/// [`StewardCount::Short`] with the crate's reason. Persist counts no
/// holder; it is [`StewardCount::Waiting`] only when the row or the root
/// lane is not held.
///
/// # Errors
/// Directory reads.
pub async fn steward_purge_counted<D>(dir: &D, row: &RowId) -> Result<StewardCount, Error>
where
    D: FederationDirectory + ?Sized,
{
    let inputs = match count_inputs(dir, row).await? {
        Ok(i) => i,
        Err(why) => return Ok(StewardCount::Waiting { why }),
    };
    let root = inputs.lane.root();
    let signers: Vec<Key> = inputs.signers.iter().cloned().collect();
    Ok(
        match k5::erasure::purge_counted(&root, &inputs.head, &signers, &inputs.lane.reader) {
            Ok(()) => StewardCount::Counted,
            Err(reason) => StewardCount::Short {
                reason: reason.to_owned(),
            },
        },
    )
}

/// The crate's inputs for `row`, or why they cannot be gathered here.
async fn count_inputs<D>(dir: &D, row: &RowId) -> Result<Result<CountInputs, String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(r) = rows::load_row(dir, row).await.map_err(rows_err)? else {
        return Ok(Err(format!("the row {} is not held", hex_id(row))));
    };
    let Some(head) = r.refs.iter().find(|n| n.role == "head").map(|n| n.row) else {
        return Ok(Err("the row names no refs.head (the bundle)".to_owned()));
    };
    let signers: BTreeSet<Key> = r.voices.iter().map(|v| v.key.clone()).collect();
    let reader = match crate::ask::accord_root::directory_reader(dir).await {
        Ok(r) => r,
        Err(e) => return Ok(Err(format!("the root lane: {e}"))),
    };
    let lane = match crate::ask::root::root_lane(dir, reader.as_ref()).await {
        Ok(l) => l,
        Err(e) => return Ok(Err(format!("the root lane: {e}"))),
    };
    Ok(Ok(CountInputs {
        lane,
        head,
        signers,
    }))
}

/// What a held steward purge notice states (wire facts; nothing judged).
struct NoticeFacts {
    lineage: String,
    content_sha256: [u8; 32],
    statements: Vec<Vec<u8>>,
    signers: Vec<String>,
}

fn hash_digest(v: &Value) -> Option<[u8; 32]> {
    match v.as_array()? {
        [alg, d] if alg.as_i64() == Some(-16) => <[u8; 32]>::try_from(d.as_bytes()?).ok(),
        _ => None,
    }
}

async fn notice_facts<D>(dir: &D, notice: &RowId) -> Result<NoticeFacts, Error>
where
    D: FederationDirectory + ?Sized,
{
    let not_a_notice = |why: &str| {
        refused(
            token::NOT_A_NOTICE,
            serde_json::json!({"notice_id": hex_id(notice), "reason": why}),
        )
    };
    let Loaded::Row(n) = rows::load_row(dir, notice).await.map_err(rows_err)? else {
        return Err(refused(
            token::COUNT_WAITING,
            serde_json::json!({
                "notice_id": hex_id(notice),
                "why": "the notice is not held here",
                "retryable": true,
            }),
        ));
    };
    if n.family != family_id(P_TAKEDOWN) {
        return Err(not_a_notice("not a takedown_notice:{basis} row"));
    }
    let p = n
        .payload
        .as_ref()
        .ok_or_else(|| not_a_notice("no payload"))?;
    if p.get_text("legal_basis").and_then(Value::as_text) != Some(sp::STEWARD_PURGE_BASIS) {
        return Err(not_a_notice("not a steward purge"));
    }
    let content_sha256 = p
        .get_text("content_sha256")
        .and_then(hash_digest)
        .ok_or_else(|| not_a_notice("no content_sha256"))?;
    let mut statements = Vec::new();
    for v in &n.voices {
        if let Some(b) = dir.edition2_statement(&v.statement_id).await? {
            statements.push(b);
        }
    }
    Ok(NoticeFacts {
        lineage: n.sub.clone(),
        content_sha256,
        statements,
        signers: n.voices.iter().map(|v| v.key.clone()).collect(),
    })
}

/// What [`execute`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StewardReport {
    /// The notice row id, hex: the tombstones' `notice_id`.
    pub notice_id: String,
    /// The selection digest, hex (the notice's `content_sha256`).
    pub selection_digest: String,
    /// The records tombstoned (the selection's size).
    pub records: usize,
    /// `true` when THIS call wrote the header; `false` when it was held
    /// already (a resumed execution).
    pub tombstoned: bool,
    /// When [`crate::ask::takedown::finalize`] may hard-delete: the
    /// execution plus the purge dwell (72 h).
    pub settles_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// **Execute a steward purge on this node**: `selection` is the notice's
/// `"plane:id"` strings (the tombstone bundle's record ids). Its digest must
/// be the notice's `content_sha256`; every record must be one a purge may
/// reach; the notice's voices must COUNT ([`steward_purge_counted`]). Then
/// this node records its header and one tombstone per record, which
/// withholds every record at once; the hard delete waits the dwell. A held
/// execution is resumed, never re-asked.
///
/// # Errors
/// [`token::SELECTION_MALFORMED`], [`token::SELECTION_DIGEST_MISMATCH`],
/// [`token::RETRACTION_INADMISSIBLE`] (an accountability record),
/// [`token::UNAUTHORISED`] (the crate's count is short),
/// [`token::COUNT_WAITING`] (retryable), [`token::NOT_A_NOTICE`];
/// directory errors.
pub async fn execute<D>(
    dir: &D,
    notice: &RowId,
    selection: &[String],
    executed_by: &str,
    from: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<StewardReport, Error>
where
    D: FederationDirectory + ?Sized,
{
    let notice_id = hex_id(notice);
    let f = notice_facts(dir, notice).await?;
    // The set, in the digest's element order (CDE text: shorter first, then
    // bytewise), each record once.
    let mut ids: Vec<&String> = selection.iter().collect();
    ids.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    ids.dedup();
    let mut records = Vec::with_capacity(ids.len());
    for r in ids {
        records.push(parse_record_id(r)?);
    }
    let digest = sp::selection_digest_bytes(selection);
    if digest != f.content_sha256 || selection.is_empty() {
        return Err(refused(
            token::SELECTION_DIGEST_MISMATCH,
            serde_json::json!({
                "notice_id": notice_id,
                "expected": hex::encode(f.content_sha256),
                "found": hex::encode(digest),
            }),
        ));
    }
    let mut report = StewardReport {
        notice_id: notice_id.clone(),
        selection_digest: hex::encode(digest),
        records: records.len(),
        tombstoned: false,
        settles_at: None,
    };
    if let Some(e) = dir.purge_execution(&notice_id).await? {
        report.settles_at = Some(takedown::settles_at(&e));
        return Ok(report);
    }
    // The accountability record is outside every purge's reach (CC
    // 2.4.1.1). INTERIM: persist's list, until the crate's
    // `erasure::may_erase` (Kernel K44) answers it per record.
    for rec in &records {
        if rec.plane != PurgePlane::Attestation {
            continue;
        }
        let mut id = [0u8; 32];
        if hex::decode_to_slice(&rec.id, &mut id).is_err() {
            return Err(refused(
                token::SELECTION_MALFORMED,
                serde_json::json!({"record_id": rec.record_id(), "reason": "a row id is 64 hex"}),
            ));
        }
        if let Loaded::Row(r) = rows::load_row(dir, &RowId(id)).await.map_err(rows_err)? {
            let dimension = r
                .payload
                .as_ref()
                .and_then(|p| p.get_text("dimension"))
                .and_then(Value::as_text)
                .unwrap_or(&r.family);
            if let Some(class) = accountability_record_family(dimension) {
                return Err(refused(
                    token::RETRACTION_INADMISSIBLE,
                    serde_json::json!({
                        "notice_id": notice_id,
                        "record_id": rec.record_id(),
                        "reason": format!("an accountability record ({class}) is never purgeable"),
                    }),
                ));
            }
        }
    }
    match steward_purge_counted(dir, notice).await? {
        StewardCount::Counted => {}
        StewardCount::Short { reason } => {
            return Err(refused(
                token::UNAUTHORISED,
                serde_json::json!({"notice_id": notice_id, "reason": reason}),
            ))
        }
        StewardCount::Waiting { why } => {
            return Err(refused(
                token::COUNT_WAITING,
                serde_json::json!({"notice_id": notice_id, "why": why, "retryable": true}),
            ))
        }
    }
    let tombstones: Vec<PurgeTombstone> = records
        .iter()
        .enumerate()
        .map(|(i, r)| PurgeTombstone {
            notice_id: notice_id.clone(),
            ordinal: u64::try_from(i).unwrap_or(u64::MAX),
            plane: r.plane,
            record_ref: r.id.clone(),
            derived_from: r.derived_from.clone(),
        })
        .collect();
    let put = dir
        .purge_put_execution(
            &PurgeExecution {
                notice_id: notice_id.clone(),
                selection_digest: report.selection_digest.clone(),
                claimant_key_id: f.lineage.clone(),
                legal_basis: sp::STEWARD_PURGE_BASIS.to_owned(),
                record_count: u64::try_from(records.len()).unwrap_or(u64::MAX),
                notice_jcs: sp::edition2_notice_envelope(&f.statements).to_string(),
                cosignatures_json: serde_json::to_string(&f.signers)
                    .unwrap_or_else(|_| "[]".to_owned()),
                executed_by: executed_by.to_owned(),
                origin: from.to_owned(),
                executed_at: now,
                admitted_at: now,
                finalized_at: None,
            },
            &tombstones,
        )
        .await?;
    report.tombstoned = put.header_inserted;
    report.settles_at = dir
        .purge_execution(&notice_id)
        .await?
        .as_ref()
        .map(takedown::settles_at);
    Ok(report)
}

/// What the held rulings say of a steward purge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reversal {
    /// A counted ruling reversed it.
    Reversed,
    /// No held ruling reverses it, or each one that does is counted short.
    Standing,
    /// A held ruling reverses it and its count cannot be read here yet.
    Open {
        /// What is waited on.
        why: String,
    },
}

/// **What the rulings say of the steward purge `notice`.** A held
/// `reconsideration:{grounds}` ruling naming it under `refs.target` with
/// `outcome` `reversed` is [`Reversal::Reversed`] when it COUNTS
/// ([`steward_purge_counted`]: the same holders' count over the bundle it
/// names), [`Reversal::Open`] when its count cannot be read yet, and no
/// reversal when it is counted short.
///
/// # Errors
/// Directory reads.
pub async fn reversal<D>(dir: &D, notice: &RowId) -> Result<Reversal, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut open: Option<String> = None;
    for id in rows::rows_by_family(dir, &family_id(P_RECONSIDERATION))
        .await
        .map_err(rows_err)?
    {
        let r = match rows::load_row(dir, &id).await.map_err(rows_err)? {
            Loaded::Row(r) => r,
            // A held ruling naming the purge that cannot be presented yet
            // (its voices not all proven here) may reverse it.
            Loaded::NotPresentable { names, .. } if names.contains(notice) => {
                open = open.or(Some(format!(
                    "the ruling {} is not presentable yet",
                    hex_id(&id)
                )));
                continue;
            }
            _ => continue,
        };
        let names_it = r
            .refs
            .iter()
            .any(|n| n.role == "target" && n.row == *notice);
        let reverses = r
            .payload
            .as_ref()
            .and_then(|p| p.get_text("outcome"))
            .and_then(Value::as_text)
            == Some("reversed");
        if !(names_it && reverses) {
            continue;
        }
        // The bundle the ruling names must be held: a count over a bundle
        // not held here cannot be read yet.
        if let Some(head) = r.refs.iter().find(|n| n.role == "head").map(|n| n.row) {
            if !matches!(
                rows::load_row(dir, &head).await.map_err(rows_err)?,
                Loaded::Row(_) | Loaded::Object { .. }
            ) {
                open = open.or(Some(format!("the bundle {} is not held", hex_id(&head))));
                continue;
            }
        }
        match steward_purge_counted(dir, &id).await? {
            StewardCount::Counted => return Ok(Reversal::Reversed),
            StewardCount::Waiting { why } => open = open.or(Some(why)),
            StewardCount::Short { .. } => {}
        }
    }
    Ok(open.map_or(Reversal::Standing, |why| Reversal::Open { why }))
}

/// **Is the steward purge `notice` reversed?** [`reversal`] reads
/// [`Reversal::Reversed`]. A ruling the crate does not count (or cannot count
/// yet) leaves the purge standing for a reader; a delete asks [`reversal`]
/// instead.
///
/// # Errors
/// Directory reads.
pub async fn reversed<D>(dir: &D, notice: &RowId) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(reversal(dir, notice).await? == Reversal::Reversed)
}

/// The hard delete of a SETTLED steward purge (the dwell checked by
/// [`crate::ask::takedown::finalize`], which calls this): a reversed purge
/// deletes nothing (`voided`); otherwise every tombstoned record goes: a
/// row is dropped whole and its kept set stays beside the tombstone (the
/// stub, CC 2.7.10), its content on the bytes plane destroyed first
/// ([`takedown::cut_content`]: less what a row outside the selection has too);
/// bytes the selection names are deleted, whatever names them; a trace's rows are
/// erased. The tombstones outlive the records.
///
/// # Errors
/// Directory and byte-store writes.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn finalize_settled<D>(
    dir: &D,
    notice: &RowId,
    mut out: TakedownFinalized,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<TakedownFinalized, Error>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let notice_id = hex_id(notice);
    match reversal(dir, notice).await? {
        Reversal::Reversed => {
            out.voided = true;
            dir.purge_mark_finalized(&notice_id, now).await?;
            return Ok(out);
        }
        // A held reversal that cannot be counted yet: nothing is deleted.
        Reversal::Open { why } => {
            return Err(refused(
                takedown::token::WAITING,
                serde_json::json!({
                    "notice_id": notice_id,
                    "lacks": [],
                    "reason": why,
                    "retryable": true,
                }),
            ));
        }
        Reversal::Standing => {}
    }
    let blob_err = |e: crate::federation::BlobError| {
        Error::Backend(format!("steward purge: bytes plane: {e}"))
    };
    let marks = dir.purge_tombstones_of(&notice_id).await?;
    let going: std::collections::BTreeSet<RowId> = marks
        .iter()
        .filter(|t| t.plane == PurgePlane::Attestation)
        .filter_map(|t| {
            let mut id = [0u8; 32];
            hex::decode_to_slice(&t.record_ref, &mut id).ok()?;
            Some(RowId(id))
        })
        .collect();
    let node = dir
        .purge_execution(&notice_id)
        .await?
        .map(|e| e.executed_by)
        .unwrap_or_default();
    let by = crate::ask::blobs::Cutting {
        node: &node,
        going: &going,
    };
    for t in marks {
        match t.plane {
            PurgePlane::Blob => {
                let mut sha = [0u8; 32];
                if hex::decode_to_slice(&t.record_ref, &mut sha).is_err() {
                    continue;
                }
                if dir.has_blob(&sha).await.map_err(blob_err)?
                    && dir.delete_blob(&sha).await.map_err(blob_err)?
                {
                    out.blobs_evicted += 1;
                }
            }
            PurgePlane::Attestation => {
                let mut id = [0u8; 32];
                if hex::decode_to_slice(&t.record_ref, &mut id).is_err() {
                    continue;
                }
                let row = RowId(id);
                if let Loaded::Row(r) = rows::load_row(dir, &row).await.map_err(rows_err)? {
                    takedown::cut_content(dir, &r, &by, &mut out).await?;
                }
                out.rows_dropped += u64::from(
                    takedown::stub_and_drop_row(
                        dir,
                        &row,
                        PurgePlane::Attestation,
                        &t.record_ref,
                        &notice_id,
                    )
                    .await?
                        > 0,
                );
            }
            PurgePlane::Trace => {
                dir.purge_delete_tombstoned_trace(&t.record_ref).await?;
            }
        }
    }
    dir.purge_mark_finalized(&notice_id, now).await?;
    Ok(out)
}
