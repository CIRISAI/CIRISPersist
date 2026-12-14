//! v61 (CC 2.6.2; the steward's strict ruling) — **the open-time pass
//! over stored attestation rows whose signed instants are not in the one
//! canonical form.**
//!
//! CC 2.6.2: every signed datetime is `YYYY-MM-DDTHH:MM:SS.sssZ`, and a
//! consumer MUST reject any other form when verifying a signature. The ruling
//! for v61: only that form verifies, there is no cut-over instant, and no
//! reader normalises another form. The admission doors refuse it
//! ([`check_envelope_member_shapes`](super::admission::check_envelope_member_shapes)
//! on [`signed_instant_form_violation`](super::admission::signed_instant_form_violation)).
//! This pass settles the rows a v60 node already holds, once, at open:
//!
//! - **This node's own rows** (`attesting_key_id` = the node's key) are
//!   re-signed in the canonical form as an ordinary `supersedes` of each,
//!   through the ordinary emit door, keeping the claim's own instant. The
//!   original stays where it is: its successor cites it.
//! - **A row that takes something away** ([`keeps_force`]) stays in force
//!   where it is, whoever signed it. A revocation refused for its form alone
//!   never un-revokes (CC 3.2 T3, CC 6.1.7).
//! - **Any other row another producer signed** is refused at read: removed,
//!   and recorded (no body) in the V211 ledger, so every read path on both
//!   backends refuses it by absence and nothing serves it onward.
//!
//! The pass is idempotent: a second open finds every own row already
//! superseded by this node and every refused row already set aside, and does
//! no work. It never aborts a boot; a row the door refuses is counted and
//! logged, and the next open retries it.

use super::admission::InstantFormViolation;
use super::types::{attestation_type, Attestation};
use super::Error;

/// What one pass did, counted from the rows it read.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InstantFormPass {
    /// Rows read.
    pub scanned: u64,
    /// Rows whose signed instants are not in the canonical form.
    pub violations: u64,
    /// Own rows re-signed this pass as a canonical `supersedes`.
    pub healed: u64,
    /// Own rows a `supersedes` by this node already re-states.
    pub already_healed: u64,
    /// Own rows the emit door refused to re-state (counted, logged, retried
    /// next open).
    pub heal_refused: u64,
    /// Own rows this node cannot re-state as an ordinary `supersedes`: a
    /// structural composer, a cosigned row, a local-tier row, an expired row.
    /// They stay where they are.
    pub own_left: u64,
    /// Rows another producer signed that take something away, kept in force.
    pub kept_in_force: u64,
    /// Rows another producer signed, removed and recorded in the V211 ledger.
    pub set_aside: u64,
}

/// The disposition of one row that fails the form, decided from the row
/// alone (the "already healed" question needs the store and is asked by the
/// pass).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// An own row to re-state as a canonical `supersedes`.
    Heal,
    /// An own row that cannot be re-stated as an ordinary `supersedes`.
    OwnLeft,
    /// Another producer's row that takes something away.
    KeepInForce,
    /// Another producer's row, refused at read.
    SetAside,
}

/// What the pass needs from a store: the corpus walk, the composers that cite
/// a page of rows, the emit door for this node's re-statements, and the
/// set-aside door.
#[allow(async_fn_in_trait)]
pub trait InstantFormStore {
    /// One corpus page, keyset on `attestation_id`, every tier.
    async fn corpus_page(&self, after: Option<&str>, limit: u32)
        -> Result<Vec<Attestation>, Error>;
    /// Composers attested by `self_key_id` that cite any of `ids`.
    async fn own_composers_citing(
        &self,
        ids: &[String],
        self_key_id: &str,
    ) -> Result<Vec<Attestation>, Error>;
    /// Emit `input` through this node's ordinary emit door; the new row's id.
    async fn emit_own(&self, input: super::EmitAttestationInput) -> Result<String, Error>;
    /// Remove `row`'s projections, then remove it and record it in the ledger.
    async fn set_aside(
        &self,
        row: &Attestation,
        violation: &InstantFormViolation,
    ) -> Result<bool, Error>;
}

/// The engine's store for the pass: the backend's corpus and set-aside doors,
/// and the engine's own emit door (software and hardware-hybrid signers alike).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) struct EngineStore<'a, D> {
    pub(crate) engine: &'a crate::Engine,
    pub(crate) backend: &'a D,
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl<D> InstantFormStore for EngineStore<'_, D>
where
    D: super::attestation_admit::AttestationStore + Sync,
{
    async fn corpus_page(
        &self,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Attestation>, Error> {
        super::FederationDirectory::list_attestations_for_migration(self.backend, after, limit)
            .await
    }

    async fn own_composers_citing(
        &self,
        ids: &[String],
        self_key_id: &str,
    ) -> Result<Vec<Attestation>, Error> {
        super::FederationDirectory::list_composers_referencing_any(
            self.backend,
            ids,
            None,
            Some(self_key_id),
        )
        .await
    }

    async fn emit_own(&self, input: super::EmitAttestationInput) -> Result<String, Error> {
        self.engine
            .emit_attestation_self(input)
            .await
            // VD-step2b: this verb still answers the row id alone.
            .map(crate::federation::edition2::second_signer_voice::VoiceOutcome::into_row_id)
    }

    async fn set_aside(
        &self,
        row: &Attestation,
        violation: &InstantFormViolation,
    ) -> Result<bool, Error> {
        super::FederationDirectory::purge_attestation_projections(
            self.backend,
            &row.attestation_id,
        )
        .await?;
        self.backend
            .set_aside_form_refused(
                row,
                &violation.member,
                &violation.value,
                crate::host::clock::now(),
            )
            .await
    }
}
