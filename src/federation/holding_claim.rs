//! v55.0.0 (CIRISPersist#989, CC 3.1.3.3 / 2.4 / 5.3.2.1, CIRISConstitution#141)
//! — **the ONE holding claim.**
//!
//! `custody:ack:v1` with `custody_state: here` is the holding claim of the
//! mesh at every tier. It replaces the retired `holds_bytes:sha256:{prefix}`
//! carrier, which was a second holding claim with its audience hard-coded to
//! `federation`, so community content advertised its existence to everyone
//! and the bytes-plane fold had to exclude it by type (CC 2.4).
//!
//! CC 3.1.3.3's five rules, and where each lives:
//!
//! 1. **Scope is the content's.** A claim is placed at the `cohort_scope` of
//!    the blob it is about: `federation` for Commons-tier content (plaintext,
//!    which includes `public` and `infrastructure` rooms), the bytes' own
//!    `self` / `family` / `community` / `affiliations` cohort otherwise.
//!    [`ClaimScope::of_content`] is the one derivation, and every door that
//!    emits a claim takes the scope from the content it stores, never from a
//!    caller. The admission gate refuses a claim whose scope is not its
//!    content's ([`check_holding_claim_scope`]) wherever this node holds the
//!    content.
//! 2. **Audience follows from the one rule** (CC 6.1.5.3): the claim is a row
//!    at the content's scope, so replication delivers it exactly as any row
//!    at that scope. At `federation` the `here` rows ARE the holder directory
//!    ([`live_holders`]).
//! 3. **Never a content binding.** `envelope_binds_content` excludes the
//!    `custody:` family; the bytes-plane fold reads liveness from the
//!    content's own rows only.
//! 4. **Retracted by its signer alone** — a later `none`, or the signer's own
//!    `withdraws` ([`check_custody_withdraws_signer`](super::custody_ack::check_custody_withdraws_signer)).
//! 5. **Freshness is the row's.** A claim carries `expires_at` = its signed
//!    instant + 72 h ([`CUSTODY_LIVE_SECS`]); no second TTL exists.
//!
//! # Emission
//!
//! [`emit_holding_claim`] announces a claim for a row this node ALREADY
//! stores: an edition-2 `custody` statement, composite-signed (CC 6.1.3),
//! through the statement door. v62.0.0 (T2-fix10/fix11; CC 6.1.3) — every
//! holding claim is that statement: the adopt cascade announces through
//! [`emit_holding_claim`], and the put doors (`put_blob`,
//! `put_blob_with_scope`) take the holder's statement and admit it through
//! the statement door (`blob_admit::put_blob_planned`). The earlier form
//! (`PutBlobAttestation`, its bound-hybrid signer `sign_holding_claim`, the
//! announce door `put_holding_claim` and the row rebuild
//! `prepare_holding_claim_row`) is deleted (ruling 4). The row is
//! [`holding_claim_row`]'s shape, admitted through the custody gate
//! (audience at a bounded scope).
//!
//! # Legacy `holds_bytes` rows
//!
//! A `holds_bytes:sha256:{prefix}` row a node already holds is, per CC 2.4,
//! "reported to the operator, … neither served nor replicated, and … not
//! deleted": it stays stored, `row_type_report` counts it, the serve reads
//! leave it out, and no fold reads it. Its 24 h freshness lapsed with the
//! carrier; nothing re-emits it (CIRISPersist#989 item 4). A new one is
//! refused `attestation_type_unregistered` at every door, whatever the
//! row-type enforcement mode
//! ([`registry::RETIRED_CARRIER_STEMS`](super::namespace::registry::RETIRED_CARRIER_STEMS)).

use chrono::{DateTime, Utc};

use super::attestation_query::{AttestationQuery, FOLD_PAGE};
use super::custody_ack::{
    custody_ack_envelope, parse_custody_ack, CustodyState, CUSTODY_ACK_DIMENSION, CUSTODY_LIVE_SECS,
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
/// A pure function of its inputs: [`emit_holding_claim`] states the edition-2
/// claim from it.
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

/// **The audience half of the custody gate** for a holding claim a blob door
/// is about to write (CC 3.1.3.3 rule 2): the holder must be in the claim's
/// cohort. Trivially true at `federation`.
///
/// # Errors
///
/// [`BlobError::NotPartyTo`] for a holder outside the cohort (a local
/// decline); the custody gate's own-bytes refusals.
///
/// v62.0.0 (wave GC2; CC rc21 ruling 11, CC 2.7.5) — a holder outside the
/// claim's cohort is this node's LOCAL decline ([`BlobError::NotPartyTo`]:
/// it keeps no bytes it is not party to, and may take them once it is), never
/// a verdict on the claim. Decided structurally, ahead of the custody gate's
/// own-bytes arms (a report about another device, a malformed report), which
/// stay `InvalidArgument`.
pub async fn check_holding_claim_audience(
    dir: &dyn FederationDirectory,
    row: &Attestation,
) -> Result<(), BlobError> {
    let self_report = row.attesting_key_id == row.attested_key_id;
    if self_report && matches!(parse_custody_ack(row), Ok(Some(_))) {
        let target = super::admission::envelope_cohort_target(&row.attestation_envelope)
            .map_err(|e| BlobError::InvalidArgument(e.to_string()))?;
        if !super::custody_ack::holder_in_cohort(
            dir,
            &row.attesting_key_id,
            &row.cohort_scope,
            target,
        )
        .await
        .map_err(|e| BlobError::Backend(format!("holding claim audience: {e}")))?
        {
            return Err(BlobError::NotPartyTo {
                cohort_scope: row.cohort_scope.clone(),
                community_key_id: target.map(str::to_owned),
            });
        }
    }
    super::custody_ack::check_custody_ack_admission(dir, row)
        .await
        .map_err(|e| BlobError::InvalidArgument(e.to_string()))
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

/// **CC 3.1.3.3 rule 1 at admission** — a holding claim (`custody:ack:v1`
/// `here` or `none`) about a blob this node HOLDS must be placed at that
/// blob's claim scope ([`content_claim_scope`]). A claim about a blob this
/// node does not hold is not judged here: the content's scope is not known to
/// it (a commons directory row about bytes held elsewhere is the ordinary
/// case). A no-op off the custody leaf.
///
/// # Errors
///
/// `custody_ack_scope_mismatch`.
pub async fn check_holding_claim_scope<B>(backend: &B, row: &Attestation) -> Result<(), Error>
where
    B: super::renditions::HeldBlobScope + Sync + ?Sized,
{
    let Some(ack) = parse_custody_ack(row)? else {
        return Ok(());
    };
    let Ok(sha) = <[u8; 32]>::try_from(hex::decode(&ack.blob_sha256_hex).unwrap_or_default())
    else {
        return Ok(());
    };
    // v62.0.0 (wave GC2; CC 2.7.3) — the scope compared against is THIS
    // node's holding of the blob (another plane's state), so it is a fold
    // read: the claim re-folds when the blob lands here or leaves
    // ([`blob_dep`]), and a claim at the wrong scope is HELD, not refused.
    super::edition2::fold::reads(blob_dep(&sha));
    // A held sealed row that records no group (pre-V177) has no derivable
    // target: the content's scope cannot be judged here, as for a blob not
    // held.
    let want = match backend.held_claim_scope(&sha).await {
        Ok(Some(w)) => w,
        // v62.0.0 (T2-fix7; E8-fix2's residual, BLOB_ENCRYPTION_AT_REST
        // §11.5 / I28) — THIS node's own `here` claim about bytes it does not
        // hold (an eviction committed between the announce and the claim, or
        // the bytes are gone) WAITS, `blob_not_held`, reading the blob
        // (above): it concludes when the bytes land, and a claim that
        // concluded before an eviction is re-folded by the eviction's touch
        // (`refold_on_blob`) and taken out. Another holder's claim about
        // bytes this node does not hold is not judged here.
        Ok(None)
            if ack.state == CustodyState::Here
                && backend.own_holder_key_id().as_deref()
                    == Some(row.attesting_key_id.as_str()) =>
        {
            return Err(super::edition2::fold::hold(
                super::edition2::fold::reason::BLOB_NOT_HELD,
                Error::InvalidArgument(format!(
                    "blob_not_held: this node's own holding claim says `here` about {}, which it \
                     does not hold (BLOB_ENCRYPTION_AT_REST §11.5: a claim names bytes held)",
                    ack.blob_sha256_hex
                )),
            ));
        }
        Ok(None) => return Ok(()),
        Err(Error::InvalidArgument(m)) if m.contains(HOLDING_CLAIM_SCOPE_UNRESOLVED) => {
            return Ok(())
        }
        Err(e) => return Err(e),
    };
    let got = ClaimScope::of_row(row)?;
    // A self report names no target; compare the cohort alone there.
    let agrees = got.cohort_scope == want.cohort_scope
        && (want.cohort_scope == cs::SELF || got.target == want.target);
    if agrees {
        Ok(())
    } else {
        Err(super::edition2::fold::hold(
            super::edition2::fold::reason::CUSTODY_ACK_SCOPE_MISMATCH,
            Error::InvalidArgument(format!(
                "{CUSTODY_ACK_SCOPE_MISMATCH}: a holding claim about {} is placed at {} {:?}, but \
                 the content is at {} {:?} — a claim is placed at its content's scope, never one \
                 its emitter chooses (CC 3.1.3.3 rule 1)",
                ack.blob_sha256_hex, got.cohort_scope, got.target, want.cohort_scope, want.target
            )),
        ))
    }
}

/// v62.0.0 (wave GC2) — the fold read of "this node's holding of the blob
/// `sha256`": `key:blob:<hex>`. The bytes plane touches it when a blob lands
/// or leaves (`edition2::fold::refold_touched`), so a holding claim judged
/// against the blob's scope re-folds then.
#[must_use]
pub fn blob_dep(sha256: &[u8; 32]) -> super::edition2::fold::Dep {
    super::edition2::fold::Dep::key(&format!("blob:{}", hex::encode(sha256)))
}

/// What [`emit_holding_claim`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldingClaimOutcome {
    /// A claim was signed and stored.
    Emitted {
        /// The claim's `attestation_id`.
        attestation_id: String,
        /// Where it was placed.
        scope: ClaimScope,
        /// v62.0.0 (VD-step2) — what became of the claim: `Seated` = it
        /// LANDED; `Waiting` = kept and held (its reason), concluding
        /// nothing, so its bytes are kept-but-not-served
        /// (`fold::bytes_servable`).
        outcome: super::edition2::second_signer_voice::VoiceOutcome,
    },
    /// This node is not in the content's cohort, so it cannot claim (CC
    /// 3.1.3.3 rule 2: the holder of a bounded-cohort claim is in the
    /// cohort). Decided structurally, before signing; nothing was written.
    /// Never at `federation`, where everyone is audience.
    NotInCohort {
        /// The scope the claim would have been placed at.
        scope: ClaimScope,
    },
    /// v62.0.0 (HEAD-4.rev2; Constitution, head cases (3): "an unowned node
    /// signs only possession rows ... does NOT sign ... holding claims until
    /// owned") — this node's key is a `node` key with no counted owner
    /// binding, so it signs no claim: a claim is a node's act for its owner,
    /// and it would name no head (`act_names_no_head`). Decided before
    /// signing; nothing was written. A person's own key is never skipped.
    Unowned {
        /// The scope the claim would have been placed at.
        scope: ClaimScope,
    },
}

impl HoldingClaimOutcome {
    /// Was a claim stored?
    #[must_use]
    pub fn emitted(&self) -> bool {
        matches!(self, Self::Emitted { .. })
    }
}

/// v62.0.0 (HEAD-7) — the claim pass's window: blobs read per statement.
const CLAIM_WINDOW: u32 = 256;

/// v62.0.0 (HEAD-7) — one node's walk of its claim backlog, kept in this
/// process across sweep passes.
#[derive(Clone, Copy, Debug, Default)]
struct ClaimWalk {
    /// The last blob sha read; the next window starts after it.
    cursor: Option<[u8; 32]>,
    /// A claim in this walk failed: the walk restarts instead of finishing.
    failed: bool,
    /// The walk reached the end with nothing failed: no further query.
    done: bool,
}

/// The walks, by the node's identity-ref. Per process: a restart walks once
/// more (a durable watermark would need a table V300 does not have).
fn claim_backlog() -> &'static std::sync::Mutex<std::collections::HashMap<String, ClaimWalk>> {
    static WALKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, ClaimWalk>>,
    > = std::sync::OnceLock::new();
    WALKS.get_or_init(Default::default)
}

/// The walk to run for `me` this pass, or `None` when its backlog is done.
fn claim_backlog_open(me: &str) -> Option<ClaimWalk> {
    let walk = claim_backlog()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(me)
        .copied()
        .unwrap_or_default();
    (!walk.done).then_some(walk)
}

fn claim_backlog_keep(me: &str, walk: ClaimWalk) {
    claim_backlog()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(me.to_owned(), walk);
}

fn claim_backlog_forget(me: &str) {
    claim_backlog()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(me);
}

// ── the re-ack (CC 3.1.3.3 rule 5) ───────────────────────────────────

/// **How old this node's own claim may grow before the re-ack renews it**:
/// a day. The claim lives [`CUSTODY_LIVE_SECS`] (72 h) from its signed
/// instant and "devices re-acknowledge about daily" (CC 3.1.3.3), so a node
/// that misses two sweeps is still advertised.
pub const HOLDING_CLAIM_REACK_AFTER_SECS: i64 = 24 * 60 * 60;

/// How often the background re-ack sweeper ([`Engine::spawn_reack_sweeper`])
/// wakes. Each wake renews only the claims older than
/// [`HOLDING_CLAIM_REACK_AFTER_SECS`], so the cadence bounds how late a renewal
/// can be, not how often one is signed.
///
/// [`Engine::spawn_reack_sweeper`]: crate::Engine::spawn_reack_sweeper
pub const HOLDING_CLAIM_REACK_SWEEP_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(60 * 60);

/// v55.0.0 (Codex r4 on #1065; CIRISEdge) — how long after spawn the re-ack
/// sweeper's FIRST pass runs: short, so an upgraded node converts its retired
/// rc6 claims within minutes rather than an interval, and not zero, so the
/// pass does not land on the announce cold-start and replication catch-up.
pub const HOLDING_CLAIM_REACK_START_DELAY: std::time::Duration = std::time::Duration::from_secs(90);

/// v56.0.0 (CIRISPersist#1071; CIRISEdge) — **the most claims ONE re-ack pass
/// signs**, renewals and upgrade conversions together. Each is a hybrid sign
/// and a write on the shared writer, and a node back from a long downtime has
/// every claim due at once, alongside replication catch-up. The pass renews
/// the OLDEST claims first (the nearest expiry), so a claim waits at most
/// `due / cap` passes; the rest is counted in [`ReackReport::deferred`] and
/// taken by the next pass. A claim is due at
/// [`HOLDING_CLAIM_REACK_AFTER_SECS`] (24 h) and lapses at
/// [`CUSTODY_LIVE_SECS`] (72 h): 48 hourly passes between, so 256 a pass keeps
/// about 12,000 claims live at a pass a wake. 2 under `cfg(test)`, so the
/// witnesses run the deferral on a handful of claims.
pub const HOLDING_CLAIM_REACK_MAX_PER_PASS: u64 = if cfg!(test) { 2 } else { 256 };

/// What one [`reack_own_claims`] pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ReackReport {
    /// Blobs whose latest claim by this node is `here` (any age).
    pub scanned: u64,
    /// Claims renewed: a fresh `here` signed at `now`.
    pub renewed: u64,
    /// Claims younger than [`HOLDING_CLAIM_REACK_AFTER_SECS`], left alone.
    pub fresh: u64,
    /// Claims about bytes this node no longer holds: never renewed (a claim
    /// is a holding fact, CC 3.1.3.3 rule 3; the lapse retires it).
    pub not_held: u64,
    /// Content whose cohort no longer seats this node: not renewed.
    pub not_in_cohort: u64,
    /// Renewals that failed (logged); the next pass retries them.
    pub failed: u64,
    /// Blobs this node held under a retired rc6 claim of its OWN and had no
    /// custody claim about: claimed now, once (the upgrade conversion).
    pub converted: u64,
    /// Blobs a tombstone withholds (Codex r3 on #1065): neither renewed nor
    /// converted, and not a failure — the next pass skips them the same way.
    pub withheld: u64,
    /// v56.0.0 (#1071) — renewals and conversions that were due but past
    /// this pass's [`HOLDING_CLAIM_REACK_MAX_PER_PASS`]: the next pass takes
    /// them, oldest first.
    pub deferred: u64,
    /// v60.1.0 (CIRISPersist#1113, CC 4.5.3) — blobs a takedown withheld,
    /// whose claim this node retracted, and whose takedown an admitted
    /// reconsideration has since reversed: still held, so claimed `here`
    /// again (the holder's re-ack).
    pub restored: u64,
    /// v62.0.0 (HEAD-4.rev2) — claims skipped because this node is unowned
    /// ([`HoldingClaimOutcome::Unowned`]).
    pub unowned: u64,
    /// v62.0.0 (HEAD-6) — first claims of held blobs this node had made no
    /// report about (the claim pass: blobs stored while it was unowned).
    pub claimed: u64,
}

// ── the holder directory ─────────────────────────────────────────────

/// One holder's latest admitted claim about one blob, folded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderClaimState {
    /// The holder (attester).
    pub holder_key_id: String,
    /// The latest non-retired report's state.
    pub state: CustodyState,
    /// Its size, for `here`.
    pub size: Option<u64>,
    /// Its signed instant.
    pub instant: DateTime<Utc>,
    /// Its `attestation_id`.
    pub attestation_id: String,
    /// Is it live at the reader's `now` (CC 3.1.3.3 rule 5)?
    pub live: bool,
}

/// **Every holder's latest claim about `sha256`**, re-derived from the rows:
/// for each attester of a `custody:ack:v1` row citing the blob, its latest
/// non-retired report (by signed instant, ties by row hash), folded exactly
/// as the custody view folds a device ([`super::custody_ack::custody_acks_of`]).
/// Sorted by holder.
///
/// # Errors
///
/// Directory errors.
pub async fn holder_claims<D>(
    dir: &D,
    sha256: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<Vec<HolderClaimState>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let hex_sha = hex::encode(sha256);
    let mut holders: Vec<String> = dir
        .list_attestations_citing_by_dimension(CUSTODY_ACK_DIMENSION, &hex_sha)
        .await?
        .into_iter()
        .map(|r| r.attesting_key_id)
        .collect();
    holders.sort();
    holders.dedup();
    let mut out = Vec::with_capacity(holders.len());
    for h in holders {
        let acks = super::custody_ack::custody_acks_of(dir, &h, &hex_sha).await?;
        let Some(latest) = acks
            .iter()
            .max_by(|a, b| (a.instant, &a.row_hash).cmp(&(b.instant, &b.row_hash)))
        else {
            continue;
        };
        out.push(HolderClaimState {
            holder_key_id: h,
            state: latest.state,
            size: latest.size,
            instant: latest.instant,
            attestation_id: latest.attestation_id.clone(),
            live: super::custody_ack::is_live(latest.instant, now),
        });
    }
    Ok(out)
}

/// **The holder directory read** (CC 5.3.2.1): every holder whose latest
/// claim about `sha256` is a LIVE `here`. Sorted.
///
/// # Errors
///
/// Directory errors.
pub async fn live_holders<D>(
    dir: &D,
    sha256: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<Vec<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(holder_claims(dir, sha256, now)
        .await?
        .into_iter()
        .filter(|c| c.live && c.state == CustodyState::Here)
        .map(|c| c.holder_key_id)
        .collect())
}

/// **Every blob `holder` claims `here`** (the inverse read): the blobs its
/// `custody:ack:v1` rows cite whose latest non-retired report by `holder` is
/// `here`, live at `now` when `live_only`. Sorted, deduplicated.
///
/// # Errors
///
/// Directory errors.
pub async fn held_by<D>(
    dir: &D,
    holder_key_id: &str,
    now: DateTime<Utc>,
    live_only: bool,
) -> Result<Vec<[u8; 32]>, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v56.0.0 (#1071) — deduped as the pages arrive: the holder's reports
    // include every daily renewal, so a Vec of every row's sha grew with
    // the claim history; the set holds one entry per blob.
    let mut shas: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut pages = AttestationQuery::by(holder_key_id, FOLD_PAGE)
        .dimension_prefix(CUSTODY_ACK_DIMENSION)
        .pages();
    while let Some(page) = pages.next(dir).await? {
        shas.extend(
            page.iter()
                .filter_map(|r| parse_custody_ack(r).ok().flatten())
                .map(|a| a.blob_sha256_hex),
        );
    }
    let mut out = Vec::with_capacity(shas.len());
    for hex_sha in shas {
        let acks = super::custody_ack::custody_acks_of(dir, holder_key_id, &hex_sha).await?;
        let Some(latest) = acks
            .iter()
            .max_by(|a, b| (a.instant, &a.row_hash).cmp(&(b.instant, &b.row_hash)))
        else {
            continue;
        };
        if latest.state != CustodyState::Here
            || (live_only && !super::custody_ack::is_live(latest.instant, now))
        {
            continue;
        }
        if let Ok(sha) = <[u8; 32]>::try_from(hex::decode(&hex_sha).unwrap_or_default()) {
            out.push(sha);
        }
    }
    Ok(out)
}

/// The `attestation_id`s of `holder`'s own non-retired `here` claims about
/// `sha256` — what an eviction retracts with the holder's own `withdraws`
/// (rule 4: the signer retracts; nobody else).
///
/// # Errors
///
/// Directory errors.
pub async fn own_here_claims<D>(
    dir: &D,
    holder_key_id: &str,
    sha256: &[u8; 32],
) -> Result<Vec<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(
        super::custody_ack::custody_acks_of(dir, holder_key_id, &hex::encode(sha256))
            .await?
            .into_iter()
            .filter(|a| a.state == CustodyState::Here)
            .map(|a| a.attestation_id)
            .collect(),
    )
}

// ── the BlobStorage holder doors, once ───────────────────────────────
