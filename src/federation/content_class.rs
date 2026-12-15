//! v31.0.0 (CIRISPersist#612, CC 4.5.13 / CC 3.3.12 / CC 3.4.14) — the
//! **`content_class:*` flag-plane read predicate**, and the conferral that
//! makes its clearing arm safe to federate.
//!
//! # The defect this closes
//!
//! CIRISPersist#571 removed persist's CEG-0.3 emitter rule on `content_class:`
//! because CC 3.3.12 catalogues the family as **open vocabulary** and CC 3.4.14
//! R1 makes the `generated` / `generated_modified` marking universal — *every*
//! attester — so the old `substrate_persist`-only gate refused the very row the
//! Constitution makes mandatory. The v28.3.0 note that shipped with it said, in
//! as many words: *"If you relied on persist's write gate to keep these families
//! trustworthy, that enforcement is gone by design. **Discriminate on read.**"*
//!
//! CIRISServer#363 relied on it, and reported the fail-open **driven end to end
//! through the real `put_attestation` door**: an ordinary admitted `agent`-typed
//! key authored `content_class:infohazard:v1 {"withdrawn": true}` naming a
//! subject it had never flagged, persist admitted the row, and the CC 4.5.13
//! reveal gate — folding the family latest-wins with no emitter predicate —
//! returned `Allow`.
//!
//! The read door persist offered for the sibling family,
//! [`FederationDirectory::lookup_trusted_publisher_chain`](super::FederationDirectory::lookup_trusted_publisher_chain),
//! is shape-wrong for this one: it is scoped to `content_rating:*` dimensions
//! **and** keyed by a hex `content_sha256` in `evidence_refs`, while these rows
//! are `content_class:*` keyed on the **subject**. It cannot see them at all.
//! This module is the missing door.
//!
//! # The asymmetry, and why it is the whole design
//!
//! A flag on this plane means WITHHOLD. So the two directions are not
//! symmetric, and treating them as one latest-wins fold is exactly the bug:
//!
//! | motion | direction | who may |
//! |---|---|---|
//! | **raise** — a `content_class:{class}` row | withhold (fail-CLOSED) | **any** emitter |
//! | **retract own raise** — the same emitter's later `withdrawn: true` | back to status quo ante | **any** emitter |
//! | **clear ANOTHER emitter's flag** | reveal (fail-OPEN) | only a holder of [`INFRA_CLASSIFY_CONTENT`] conferred by a root **this node** trusts |
//!
//! Filtering RAISES by conferral would be the fail-open mistake in reverse: an
//! unconferred stranger's protective flag would silently vanish from the read,
//! and over-withholding is the safe error on a CC 4.5.13 child-safety gate.
//! Refusing an unconferred SELF-retraction would be the other failure — an
//! emitter that cannot take back its own statement is a permanent,
//! un-appealable withholding lever handed to anyone with a key.
//!
//! What is left is precisely the arm CIRISServer#363 could not build soundly:
//! *"a peer CIRISServer's legitimate flag and a stranger's forged one are
//! indistinguishable to us"*. It is now distinguishable, and the discriminator
//! is [`capability_roots_to_trusted_root`](super::trust_root::capability_roots_to_trusted_root)
//! — resolved at USE, per read, against a root **the asking node itself**
//! accepts.
//!
//! # Exact dimension, never the family stem
//!
//! The fold matches the caller's `dimension` **exactly**. Prefix-matching
//! `content_class:` would fuse every class into one flag — and since CC 3.4.14
//! R1 makes `content_class:generated:v1` mandatory on machine-authored
//! Contributions, a family-wide fold would read every lawful AI-disclosure
//! marking as an infohazard flag. One name, two meanings is the class this repo
//! keeps closing; here it would have been one FOLD over two vocabularies.
//!
//! # What this module does NOT do
//!
//! It does not adjudicate. CC 3.4.14 R5 puts a false or stripped marking in
//! front of a WA quorum on the `hard_case:*` evidence floor; the substrate
//! observes. Nor does it fold `withdraws`/`recants` **tombstones** on flag rows
//! — only the envelope's `withdrawn` field, which is the mechanism the flag
//! plane actually uses. Ignoring tombstones is fail-CLOSED in both directions (a
//! tombstoned raise still reads as raised, and a stranger's tombstone on someone
//! else's raise buys nothing), so the omission over-withholds rather than
//! over-reveals.

use super::{Attestation, FederationDirectory};

/// The envelope `dimension` of `att`, or `None` when absent / not a string.
#[must_use]
pub fn dimension_of(att: &Attestation) -> Option<&str> {
    att.attestation_envelope
        .get("dimension")
        .and_then(serde_json::Value::as_str)
}
