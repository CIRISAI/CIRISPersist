//! v47.2.0 (CIRISPersist#853, `FSD/BYTES_PLANE_TOMBSTONE.md` §3.2) — **CC 2.3
//! at the bytes plane**: are the bytes at a sha still established by a LIVE
//! row, or has every row binding them been retired by a `withdraws` whose
//! authority this node re-derives NOW, against the target it holds now?
//!
//! The operator's constraint (#853): the write door admits a `withdraws`
//! whose target is not local with `rule = None`, so authority is a read-side
//! concern. The read is the moment persist finally holds both rows, so the
//! read is where the rule is computed — `check_withdraws_admission` against
//! the local target — and the STORED `withdraws_admission_rule` is never
//! consulted. A fold that trusted it, or read `None` as anything but "not
//! retired", would turn replication into a remote-delete primitive.

use crate::federation::types::attestation_type;
use crate::federation::{Attestation, Error, FederationDirectory};

/// What the rows binding a blob say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingState {
    /// No row on this node binds these bytes. The read proceeds as before
    /// #853 — distinct from [`Self::Live`] so a witness can tell "no row"
    /// from "a live row".
    Unbound,
    /// At least one binding row is live. CC 2.3 is a subject's right to pull
    /// THEIR row; one withdrawn reference does not delete bytes another live
    /// row still establishes.
    Live,
    /// Every binding row is retired, each by a composer re-derived NOW.
    Withdrawn {
        /// The last live binding row.
        attestation_id: String,
        /// The composer that retired it.
        withdraws_id: String,
    },
}
