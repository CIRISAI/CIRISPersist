//! CIRISPersist#870 — **a holder claim's `signed_wire_index` entry moves with
//! the row.** Witnesses I113 (the put door), I113b (the adopt door) and I114
//! (from disk: every attestation INSERT site outside `put_attestation` runs
//! the index hook).
//!
//! The defect, measured on a three-node chat ladder: `put_blob_with_scope` and
//! `adopt_sealed_blob_at` INSERT the holding claim (then `holds_bytes`; since
//! v55.0.0 `custody:ack:v1`, CIRISPersist#989) inside their own
//! transaction and never ran the post-write `index_stored_record("Attestation",
//! …)` that `put_attestation` runs. The claim was *advertised* (the summary
//! reads `list_attestations_since`, a federation-tier row qualifies) and
//! *unfetchable* (the packer resolves a want through `signed_wire_index`), so
//! no peer ever learned a holder and every blob-backed body read `not_fetched`
//! until the holder's next restart rebuilt the index. #610's rule — the index
//! moves WITH the row — held at every door but the two that write a claim.
//!
//! The memory backend implements no `BlobStorage`, so I113/I113b run on
//! sqlite and postgres; I114 reads both backend files.
