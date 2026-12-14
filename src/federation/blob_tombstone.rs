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

use crate::federation::FederationDirectory;
