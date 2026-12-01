//! CIRISPersist#884 — witnesses for `FSD/SELF_COLLECTIVE_TRANSFER.md` §5
//! (I137–I140): self/family bytes are DELIVERED, not discovered. The send set
//! includes the self-collective without a consent row; the retroactive
//! re-grant reaches a device admitted after the write; the puller asks the
//! MINTER, never `list_holders`.
//!
//! v62.0.0 (the JSON cut): keys are live by their edition-2 `key:record`
//! (`edition2::fixture_switch::put_key`) and named by `kid(label)`; an owner
//! binding is the owner's row plus the node's voice. I137's family leg is its
//! own test, through the edition-2 group door (wave T1). I138/I139's node
//! set-up rides other slices' two-node fixtures
//! (`key_grant_invariants::two_node`, `epoch_minter_invariants`) and the
//! Engine's own key: since cut B (4deb020f) an engine's key is its
//! composite's identity-ref (`local_derived_key_id`), so they run on
//! edition 2: the owner by kid, owner bindings voiced by the engine's alias.

#![cfg(any(feature = "sqlite", feature = "postgres"))]
