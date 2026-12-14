//! # The consent expiry sweep — `consent:state:expired`, recorded by the substrate
//!
//! v44.8.0 (CIRISPersist#866 C3, `FSD/CONTEXTUAL_INTEGRITY_ENVELOPE.md` §5.7).
//!
//! CC 3.3.1 makes `consent:state:expired` the one `consent:state:` leaf the
//! **substrate** emits: *"Lapse of a grant when `valid_until` passes without
//! renewal. Substrate-emitted, not subject-emitted — it records an observed
//! clock event, not a stance."* Persist recognised the leaf in its fold from
//! the start and never emitted one: expiry was *computed* per node from the
//! grant's `expires_at`, so a lapse was a private clock reading on every node
//! rather than a replicable fact with a causal edge. This sweep records it.
//!
//! ## What it does
//!
//! For every `consent:state:granted` row whose **lapse instant** has passed —
//! the earlier of its signed `expires_at` and the end of any `retain:<window>`
//! its scope names ([`super::consent::grant_lapse_instant`], one spelling) —
//! and which no `consent:state:expired` row already names, the sweep emits one
//! expired row, signed by this node's key, with:
//!
//! - `consent_supersedes` = the grant's `attestation_id` — **the edge**. The
//!   fold admits a substrate-emitted expired row into the subject's universe
//!   only through this edge, and only when the row is asserted at or after the
//!   grant's own lapse ([`super::consent`], `substrate_expiry_bound_to_subject`):
//!   no node can expire a consent early, or someone else's, by emitting one.
//! - `asserted_at` = the instant the NODE signs it (v62.0.0, E5-fix3; CC
//!   2.6.2: a stamped instant belongs to its signer), stamped by the signing
//!   door. When the consent lapsed is the named grant's own end; the record
//!   says that the node saw it lapse, and it is always asserted after the
//!   lapse. (It was the lapse instant, a past instant a node whose key began
//!   later could never sign.)
//! - `scope`, `content_class` copied from the grant, so the record folds in
//!   exactly the scope the grant covered. `for_key_id` is deliberately NOT
//!   copied: a machine author may name only itself (#857), and the edge —
//!   not the member — is what binds the record to the human's grant.
//! - `attested_key_id` = the grant's target; `subject_key_ids` = the subject
//!   whose consent lapsed (the data subject of the observation);
//!   `cohort_scope` = the grant's, so the record travels where the grant did.
//!
//! Idempotent: a grant already named by an expired row is counted as
//! `already_recorded` and left alone. A later fresh grant is a new row the
//! edge does not name; consent re-opens on it as before (#642).
//!
//! ## What it does not do
//!
//! It does not delete anything, does not touch the grant, and does not run on
//! its own — a maintenance loop calls
//! `Engine::run_consent_expiry_sweep` (PyO3
//! `run_consent_expiry_sweep_json`), exactly like the deletion-window watch.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::admission::envelope_dimension;
use super::attestation_query::{AttestationQuery, FOLD_PAGE};
use super::consent::consent_dimension;
use super::envelope::{paths, EnvelopeCore};
use super::types::{attestation_type, EmitAttestationInput};
use super::{Attestation, Error, FederationDirectory};

fn is_expired(a: &Attestation) -> bool {
    envelope_dimension(&a.attestation_envelope)
        .is_some_and(|d| d.starts_with(consent_dimension::STATE_EXPIRED_PREFIX))
}
