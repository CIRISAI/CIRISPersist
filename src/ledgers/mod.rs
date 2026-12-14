//! The ledger standard (CIRISPersist#754, CC 3.3.10.1 rc4.3), pure.
//!
//! CIRISConstitution#92 designates in-grammar ledgers: owner-serialized
//! *content* whose total order lives in the ledger's own hash chain, with
//! conservation verified as a deterministic byte-equal fold by the cohort.
//! The chain itself rides `scores` rows on the `ledger:*` dimension family
//! (chain blobs in `evidence_refs[]`), not a new envelope plane (CC 1.7
//! lockdown).
//!
//! Only the pure [`standard`] module is compiled: `admission.rs`'s L1 arm
//! consumes `derive_ledger_id` on every build, and a second spelling inside
//! admission.rs would be the #663 class. The `ledgers` consumer-table
//! service (heads, checkpoints, entry ranges, fork evidence; the
//! `LedgerService` trait and its two backends) is deleted in v63.0.0.

pub mod standard;

pub use standard::{
    conservation_fold, derive_ledger_id, detect_double_head, entry_content_hash,
    fold_canonical_bytes, verify_chain_from_checkpoint, verify_chain_from_genesis,
    ConservationFold, ForkEvidence, LedgerEntry, LedgerEntryKind, LEDGER_STANDARD_VERSION,
};
