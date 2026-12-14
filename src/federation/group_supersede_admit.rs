//! v61 (CIRISPersist#934, S4b) — **the group supersede, decided once.**
//!
//! `supersede_group_row` (#249 Cut G2) was written twice, in
//! `store/{sqlite,postgres}.rs`, with the same gates in the same order. The
//! door is now one function here; a backend implements
//! [`GroupSupersedeStore`]: the transaction that reads the held head, snapshots
//! it into `federation_group_versions` and rewrites the live row at a fresh
//! serve position (V130). The verdict against the held head
//! ([`held_head_verdict`]) is shared: the executor asks it inside its
//! transaction, on the row it read (FOR UPDATE on postgres), so two
//! concurrent supersedes cannot both pass against the same prior.
//!
//! # Which instant each plan reads
//!
//! None: the supersede is judged on the offered head's proof and
//! `prev_head_digest` against the held head's `persist_row_hash`.
//!
//! # A fork is held as a tip (v62.0.0, kernel pass 2)
//!
//! CC 2.7.8: "Two versions of one head wait as tips." A version whose
//! `prev_head_digest` does not name the held head (a sibling of it, a
//! successor of a version not yet held, a second founding version) is no
//! longer refused: the kernel reads it as a tip
//! ([`crate::kernel::head::head_answer`]) and the executor holds it in
//! `federation_group_tips` beside the head, which stays where it is
//! ([`HeadVerdict::Tip`]). A version naming the held head becomes the head
//! ([`HeadVerdict::Extends`]) and leaves the tips: re-offered once the head
//! it names is held, a held tip runs the whole door again and extends.
//! An unheld group (nothing to supersede yet) WAITS (v62.0.0, CC 2.7:
//! [`unheld_group`], `federation_link_not_held`). What stays refused is a
//! `supersede_proof` that contradicts the version it rides on (a
//! matter of one row's shape, before the kernel; CIRISKernel
//! `DIFFERENCES.md` row 8).

use super::group_plane::{self};
use super::types::{GroupSupersedeProof, SignedCommunity, SignedFamily};
use super::{Error, FederationDirectory};

/// The new head, decoded from the signed wrapper (#651), its record's
/// `persist_row_hash` stamped.
#[derive(Debug, Clone)]
pub(crate) enum PlannedHead {
    /// A family's new head.
    Family(SignedFamily),
    /// A community's (or an affiliations cohort's) new head.
    Community(SignedCommunity),
}

impl PlannedHead {
    /// The group the head supersedes.
    pub(crate) fn group_key_id(&self) -> &str {
        match self {
            Self::Family(f) => &f.family.family_key_id,
            Self::Community(c) => &c.community.community_key_id,
        }
    }

    fn supersede_proof(&self) -> Option<&GroupSupersedeProof> {
        match self {
            Self::Family(f) => f.supersede_proof.as_ref(),
            Self::Community(c) => c.supersede_proof.as_ref(),
        }
    }

    fn prev_head_digest(&self) -> &str {
        match self {
            Self::Family(f) => &f.family.prev_head_digest,
            Self::Community(c) => &c.community.prev_head_digest,
        }
    }
}

/// The supersede executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait GroupSupersedeStore:
    FederationDirectory + group_plane::GroupPlaneStore + super::community_admit::CommunityStore + Sized
{
}
