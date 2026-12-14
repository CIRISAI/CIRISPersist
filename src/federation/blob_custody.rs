//! v51.1.0 (CIRISPersist#942) — **the custody view**: for one blob, who can open
//! it and how many copies are known — the recovery question ("is this the only
//! copy of the baby photos?") a Server can render per file.
//!
//! Authorized exactly as the bytes read ([`read_any_for_viewer`]): the row's
//! recorded tier, then the withdrawn check. A viewer who may not open the bytes
//! learns nothing — not even the access list.
//!
//! **What is knowable, and the one thing that is not.** Access is exact: the
//! at-rest grant recipients (`self`/`family`) or the member grants on the epoch
//! the blob was sealed under (`community`), each device resolved to its person
//! by persist's own principal fold. Copies are exact for `community` and the
//! commons (announced holders). For `self`/`family` they are NOT countable:
//! those bytes are never announced (CC 5.2 structural invisibility; I52), so
//! the view reports `copies_observable: false` with the reason rather than a
//! false "1 copy". Within-cohort custody acknowledgements (v52,
//! CIRISConstitution#130) close that.
//!
//! v62.0.3 — the per-device custody fold this view carried
//! (`device_custody`, a report LIVE for 72 h at the reader's clock) is
//! deleted: whether a `custody:ack:v1` receipt counts is the Kernel's
//! (`blob::held_here`: held, not live), asked through `ask::blobs`.
//!
//! [`read_any_for_viewer`]: crate::federation::at_rest_cascade::orchestrate::read_any_for_viewer

use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobError, BlobStorage, FederationDirectory};
use serde::{Deserialize, Serialize};

fn tier_token(t: CryptoTier) -> &'static str {
    match t {
        CryptoTier::Plaintext => "plaintext",
        CryptoTier::InvisibleEncrypted => "invisible_encrypted",
        CryptoTier::CommunityDek => "community_dek",
    }
}
