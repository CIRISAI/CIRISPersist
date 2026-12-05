//! CIRISPersist#857 — witnesses for `FSD/archive/CONSENT_BY_HUMANS.md` §5. One body
//! per invariant, generic over the directory, run by every backend that folds
//! consent (memory, sqlite, postgres), so the three cannot diverge.
//!
//! v62.0.0 (JSON cut, E7) — every key is an edition-2 `key:record`
//! (`e2::put_key`, which returns the identity-ref the folds key on), and every
//! row an edition-2 statement (`e2::row_of`) signed by its author's SEED. A
//! row id is node-computed, so a body reads it off the row (`rid`). Peers a
//! grant names ride `subject_key_ids`, which the codec writes as
//! identity-refs (`e2::kid`).
