//! `blob::FileRow` for [`PRow`] and `blob::CustodyRow` for a decoded
//! `custody:ack:v1` row (Kernel
//! 0.6.6, `ADOPTING.md` "No blob without a receipt"). Presentation only: the
//! crate decides whether a blob moves (`blob::may_offer`,
//! `blob::may_receive`), whether a receipt counts (`blob::held_here`) and
//! whether a withdrawal retracts its target (`withdraws::admits`).
//!
//! A file row's digest is read by [`super::audience::derive`]
//! (`AudFacts::digest`); a custody row is presented AFTER the same derive, so
//! its scope and room are the ones the audience view reads (`cohort_scope`,
//! and `community_id` / `family_id` resolved to the room's founding row).

use super::k5::blob::{CustodyRow, DigestKind, FileRow};
use super::{Id, Key, Ms, PRow};
use crate::federation::custody_ack::{CustodyState, CUSTODY_ACK_DIMENSION};
use ciris_verify_core::cde::Value;

/// The digest type the gates compare: `None` on a row that names no blob.
pub type BlobDigest = Option<[u8; 32]>;

impl FileRow for PRow {
    type Digest = BlobDigest;
    fn digest(&self) -> &BlobDigest {
        &self.aud.digest
    }
    /// A file row names the blob its `body.digest` addresses, and each digest
    /// of its blind members (`redacted_claim_keys`, CC C18): the SHA-256 of a
    /// disclosure as CIRISVerify's `edition2::disclosure::open` yields it,
    /// which a takedown cites as its `content_sha256`.
    fn names_digest(&self, d: &BlobDigest) -> bool {
        self.aud.digest == *d || d.is_some_and(|x| self.aud.blind.contains(&x))
    }
    /// What the row says the digest is to it (Kernel 0.12; CC 3.1.3, CC 3.1.5).
    /// The digest a file row or a manifest is addressed by is its file; one of
    /// its blind members is a disclosure, its own; a trace row's body goes under
    /// a consent. Any other digest is one the row says nothing of.
    fn digest_kind(&self, d: &BlobDigest) -> Option<DigestKind> {
        let x = (*d)?;
        if self.aud.digest == Some(x) {
            Some(DigestKind::File)
        } else if self.aud.blind.contains(&x) {
            Some(DigestKind::Own)
        } else if crate::ask::blobs::trace_body_stated(self) == Some(x) {
            Some(DigestKind::Consent)
        } else {
            None
        }
    }
    /// A `file:v1` row carries a small blob in the row; a file-tree manifest
    /// row (CC 3.1.2.1) names its blob by digest and never does.
    fn carries_bytes(&self) -> bool {
        !self.aud.blob_by_digest
    }
}

/// A held `custody:ack:v1` row, decoded for `blob::CustodyRow`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PCustody {
    /// The row id.
    pub id: Id,
    /// The blob its `evidence_refs` names (exactly one `hash-digest`).
    pub digest: BlobDigest,
    /// `custody_state` is `here` (false: `none`).
    pub here: bool,
    /// The key the report is signed under (the presenting statement's).
    pub holder: Key,
    /// Its `cohort_scope`, as the audience view read it.
    pub scope: String,
    /// Its room (the founding row its `community_id` / `family_id` names).
    pub room: Option<Id>,
    /// The signer's `asserted_at`, ms.
    pub instant: Ms,
    /// The caller's reading that a held withdrawal retracts it
    /// (`withdraws::admits` over the withdrawals naming it).
    pub withdrawn: bool,
}

/// The one `hash-digest` of an `evidence_refs` array: `[-16, bstr .size 32]`,
/// read back through Verify's own encoder so no second spelling exists.
pub(crate) fn one_digest(v: &Value) -> Option<[u8; 32]> {
    let [one] = v.as_array()? else {
        return None;
    };
    let bytes = one.as_array()?.get(1)?.as_bytes()?;
    let d = <[u8; 32]>::try_from(bytes).ok()?;
    (ciris_verify_core::edition2::hash_digest_value(&d) == *one).then_some(d)
}

impl PCustody {
    /// `row` as a custody report, or `None` when it is not one (another
    /// family or dimension, a `custody_state` that is neither word, or
    /// `evidence_refs` that is not exactly one digest). `row` has been
    /// through [`super::audience::derive`].
    #[must_use]
    pub fn of(row: &PRow, withdrawn: bool) -> Option<Self> {
        let p = row.payload.as_ref()?;
        if p.get_text("dimension")?.as_text()? != CUSTODY_ACK_DIMENSION {
            return None;
        }
        let here = match CustodyState::parse(p.get_text("custody_state")?.as_text()?)? {
            CustodyState::Here => true,
            CustodyState::None => false,
        };
        Some(Self {
            id: row.id,
            digest: Some(one_digest(p.get_text("evidence_refs")?)?),
            here,
            holder: row.signer.clone(),
            scope: row.aud.scope.clone(),
            room: row.aud.room,
            instant: row.asserted_at_ms,
            withdrawn,
        })
    }
}

impl CustodyRow for PCustody {
    type Id = Id;
    type Key = Key;
    type Digest = BlobDigest;
    type T = Ms;
    fn id(&self) -> &Id {
        &self.id
    }
    fn digest(&self) -> &BlobDigest {
        &self.digest
    }
    fn here(&self) -> bool {
        self.here
    }
    fn holder(&self) -> &Key {
        &self.holder
    }
    fn scope(&self) -> &str {
        &self.scope
    }
    fn room(&self) -> Option<&Id> {
        self.room.as_ref()
    }
    fn instant(&self) -> &Ms {
        &self.instant
    }
    fn withdrawn(&self) -> bool {
        self.withdrawn
    }
}
