//! CIRISPersist#866 / #867 — witnesses for `FSD/CONTEXTUAL_INTEGRITY_ENVELOPE.md`
//! §7 (I104–I111): the consent scope token grammar, the covering rule, the
//! `retain:<window>` bound, the transfer grant's `principle`, and the
//! substrate-emitted `consent:state:expired` row. One body per invariant,
//! generic over the directory, run by every backend that folds consent
//! (memory, sqlite, postgres), so the three cannot diverge; the engine-level
//! bodies (the promoter, the expiry sweep) run on sqlite.
