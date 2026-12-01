//! CIRISPersist#873 — witnesses for `FSD/OCCURRENCE_PRINCIPAL.md` §4.
//!
//! v62.0.0 (P1-fix4, round 3): I121–I124 and I141 are DELETED. Each stood
//! up the earlier "login anchor": a person's identity bound over a `node`
//! key as an `identity:occurrence` (`bind(human, node, server)`), and
//! asserted what that binding resolves. CC rc21 3.3.6 forbids that binding
//! ("An occurrence that places a `node` or `agent` key under a `user` or
//! `accord_holder` identity, or the reverse, concludes nothing"; CC 3.4.7.1:
//! a key is a person's or a machine's, never both), and the door refuses it
//! (`occurrence_mixes_person_and_machine`). A node's human is its OWNER
//! binding (`admission::owner_of` / `nodes_owned_by`; v62 P5c's
//! `replication_audience`), witnessed there. I124 (one node shared by two
//! humans) has no rc21 counterpart: an owner binding is single-valued
//! (CC 3.2). I125, a from-disk check of the resolver's ordering, stays.

#[cfg(test)]
pub(crate) mod bodies {}
