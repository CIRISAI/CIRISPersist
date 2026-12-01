//! v55.0.0 (CIRISPersist#989, CC 3.1.3.3) — **the holding claim**: a
//! `custody:ack:v1` `here` report, placed at its content's own scope
//! ([`ClaimScope::of_content`], the one derivation from a stored blob).
//!
//! v62.0.3 — what the earlier form DECIDED here is deleted in favour of the
//! Kernel (0.6.6 `blob`): the admission scope gate
//! (`check_holding_claim_scope`), the 72 h liveness fold and re-ack sweep,
//! the holder directory's `live` reading, and the emission outcomes. Whether
//! a receipt counts, and whether a blob may be offered or received, is
//! `blob::held_here` / `blob::may_offer` / `blob::may_receive`, asked through
//! `ask::blobs`; the v62 receipt is the draft `ask::produce::custody_ack`.
//! What stays is the earlier form's row shape ([`holding_claim_row`]) and its
//! scope derivation, which the blob store's reads still use.

use chrono::{DateTime, Utc};

use super::custody_ack::{
    custody_ack_envelope, parse_custody_ack, CustodyState, CUSTODY_LIVE_SECS,
};
use super::types::cohort_scope::{self as cs, CryptoTier};
use super::{Attestation, BlobError, BlobStorage, Error, FederationDirectory};

/// **Where a holding claim is placed** (CC 3.1.3.3 rule 1): the content's
/// cohort, as the claim's `cohort_scope` and the cohort target its envelope
/// names (`family_key_id` for a family, `community_id` for a room, none for
/// `self` and the commons).
///
/// Constructed only from the content ([`Self::of_content`]); no door takes a
/// claim scope from a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimScope {
    cohort_scope: String,
    target: Option<String>,
}

impl ClaimScope {
    /// **The one derivation.** `tier` is the tier the content is stored at
    /// (the row's resolved tier), `cohort_scope` the cohort the write named,
    /// `group` the group it named (the owner for `self`, the family, the
    /// room).
    ///
    /// - [`CryptoTier::Plaintext`] — the Commons tier, which is the commons
    ///   scopes AND the plaintext rooms (`public`, `infrastructure`): the
    ///   claim is at `federation` with no target. "There is nothing to hide
    ///   at this tier" (CC 3.2).
    /// - a sealed tier — the content's own cohort, with its group as the
    ///   target. `self` names none (a self report is about the device's own
    ///   principal); `family`, `community` and `affiliations` must name it.
    ///
    /// # Errors
    ///
    /// [`BlobError::InvalidArgument`] `holding_claim_scope_unresolved` when a
    /// sealed family or room content names no group, or the cohort is not a
    /// sealed one.
    pub fn of_content(
        tier: CryptoTier,
        cohort_scope: &str,
        group: Option<&str>,
    ) -> Result<Self, BlobError> {
        if tier == CryptoTier::Plaintext {
            return Ok(Self {
                cohort_scope: cs::FEDERATION.to_owned(),
                target: None,
            });
        }
        let group = group.filter(|g| !g.is_empty());
        match (cohort_scope, group) {
            (cs::SELF, _) => Ok(Self {
                cohort_scope: cs::SELF.to_owned(),
                target: None,
            }),
            (cs::FAMILY | cs::COMMUNITY | cs::AFFILIATIONS, Some(g)) => Ok(Self {
                cohort_scope: cohort_scope.to_owned(),
                target: Some(g.to_owned()),
            }),
            (cs::FAMILY | cs::COMMUNITY | cs::AFFILIATIONS, None) => {
                Err(BlobError::InvalidArgument(format!(
                    "{HOLDING_CLAIM_SCOPE_UNRESOLVED}: {cohort_scope} content at the {tier:?} tier \
                     names no {cohort_scope}, so its holding claim has no cohort to be placed at \
                     (CC 3.1.3.3 rule 1: the claim is at the content's scope)"
                )))
            }
            _ => Err(BlobError::InvalidArgument(format!(
                "{HOLDING_CLAIM_SCOPE_UNRESOLVED}: {cohort_scope:?} content at the sealed {tier:?} \
                 tier — a sealed blob is self, family, community or affiliations content"
            ))),
        }
    }

    /// The claim's `cohort_scope`.
    #[must_use]
    pub fn cohort_scope(&self) -> &str {
        &self.cohort_scope
    }

    /// The cohort the claim's envelope names, if any.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    /// Is this the holder directory scope (`federation`)?
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.cohort_scope == cs::FEDERATION
    }

    /// The scope a stored claim row is placed at: its `cohort_scope` and the
    /// cohort target its envelope names.
    ///
    /// # Errors
    ///
    /// The envelope's cohort-target aliases disagree.
    pub fn of_row(row: &Attestation) -> Result<Self, Error> {
        Ok(Self {
            cohort_scope: row.cohort_scope.clone(),
            target: super::admission::envelope_cohort_target(&row.attestation_envelope)?
                .map(str::to_owned),
        })
    }
}

/// Refusal token: the content names no group for its holding claim.
pub const HOLDING_CLAIM_SCOPE_UNRESOLVED: &str = "holding_claim_scope_unresolved";

/// Refusal token (CC 3.1.3.3 rule 1): a holding claim placed at a scope that
/// is not its content's, judged where this node holds the content.
pub const CUSTODY_ACK_SCOPE_MISMATCH: &str = "custody_ack_scope_mismatch";

/// **The ONE definition of a holding-claim row**, ready to sign: a `scores`
/// row on [`CUSTODY_ACK_DIMENSION`], `custody_state: here`, attested by and
/// about `holder`, citing the blob's full digest in `evidence_refs`, carrying
/// its `size`, placed at `scope`, with `expires_at` = the truncated signed
/// instant + [`CUSTODY_LIVE_SECS`] (CC 3.1.3.3 rule 5). The scrub fields are
/// blank for whoever fills them.
///
/// A pure function of its inputs.
///
/// # Errors
///
/// [`BlobError::InvalidArgument`] when `size` is zero (CC 5.3.2.5: every blob
/// carries its size) or `scope` cannot carry a custody report.
pub fn holding_claim_row(
    sha256: &[u8; 32],
    holder_key_id: &str,
    attestation_id: &str,
    asserted_at: DateTime<Utc>,
    size: u64,
    scope: &ClaimScope,
) -> Result<Attestation, BlobError> {
    if size == 0 {
        return Err(BlobError::InvalidArgument(
            "holding claim: size must be the positive byte length of the blob (CC 5.3.2.5: \
             every blob carries its size, checked first)"
                .into(),
        ));
    }
    let envelope = custody_ack_envelope(
        sha256,
        CustodyState::Here,
        Some(size),
        scope.cohort_scope(),
        scope.target(),
    )
    .map_err(|e| BlobError::InvalidArgument(e.to_string()))?;
    let asserted_at = super::admission::truncate_to_substrate_resolution(asserted_at);
    let mut row = Attestation {
        attestation_id: attestation_id.to_owned(),
        attesting_key_id: holder_key_id.to_owned(),
        // A holder self-report: the device the claim is about signs it.
        attested_key_id: holder_key_id.to_owned(),
        attestation_type: super::types::attestation_type::SCORES.to_owned(),
        weight: None,
        asserted_at,
        expires_at: Some(asserted_at + chrono::Duration::seconds(CUSTODY_LIVE_SECS)),
        attestation_envelope: envelope,
        original_content_hash: String::new(),
        scrub_signature_classical: String::new(),
        scrub_signature_pqc: None,
        scrub_key_id: String::new(),
        scrub_timestamp: asserted_at,
        pqc_completed_at: None,
        persist_row_hash: String::new(),
        subject_key_ids: Vec::new(),
        withdraws_admission_rule: None,
        cohort_scope: scope.cohort_scope().to_owned(),
        // Stated, never defaulted (#652): the claim rides the federation
        // plane, and its cohort_scope decides who receives it.
        tier: super::types::attestation_tier::FEDERATION.to_owned(),
        promoted_at: None,
        additional_scrubs: Vec::new(),
    };
    super::envelope::stamp_signed_instants(&mut row)
        .map_err(|e| BlobError::Backend(format!("holding claim instants: {e}")))?;
    super::envelope::RowMirror::stamp_row(&mut row)
        .map_err(|e| BlobError::Backend(format!("holding claim mirror: {e}")))?;
    Ok(row)
}

/// **The claim scope of the content this node stores for `sha256`**, or
/// `None` when no row is held: the one derivation ([`ClaimScope::of_content`])
/// over the row's own columns — its resolved tier, its cohort, and its group
/// (the sealing epoch's community where a binding exists, else the group the
/// write recorded).
///
/// # Errors
///
/// Backend errors; `holding_claim_scope_unresolved` for a sealed family or
/// room row that records no group.
pub async fn content_claim_scope<B>(
    backend: &B,
    sha256: &[u8; 32],
) -> Result<Option<ClaimScope>, BlobError>
where
    B: BlobStorage + Sync + ?Sized,
{
    let Some(head) = backend.blob_head(sha256).await? else {
        return Ok(None);
    };
    if head.crypto_tier == CryptoTier::Plaintext {
        return ClaimScope::of_content(CryptoTier::Plaintext, &head.cohort_scope, None).map(Some);
    }
    let bound = match head.cohort_scope.as_str() {
        cs::COMMUNITY | cs::AFFILIATIONS => backend
            .community_dek_blob_epoch(sha256)
            .await?
            .map(|(community, _, _)| community),
        _ => None,
    };
    let group = match bound {
        Some(c) => Some(c),
        None => backend
            .blob_provenance(sha256)
            .await?
            .and_then(|p| p.group_key_id),
    };
    ClaimScope::of_content(head.crypto_tier, &head.cohort_scope, group.as_deref()).map(Some)
}
