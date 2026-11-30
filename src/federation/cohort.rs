//! v62: type shim. The cohort-parameterized roster logic was deleted (the kernel replaced it); the
//! types the kept `FederationDirectory` roster methods still name remain.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::types;

/// One of the four rostered-group kinds. Serializes to the wire scope token
/// (`"self"` / `"family"` / `"community"` / `"affiliations"`) so the cohort
/// dispatch is portable over FFI / JSON.
///
/// `#[non_exhaustive]` — see the module docs. As of v11.4.0 (CC 4.4.3.2.8,
/// CIRISPersist#308) `affiliations` is the **fourth** rostered tier, sharing
/// the `community` machinery exactly (same `federation_communities` storage,
/// same per-`(group, epoch)` [`CommunityDek`] cascade with epoch-bump-on-
/// removal forward secrecy). The enum stays `#[non_exhaustive]` so any further
/// tier joins later without breaking callers.
///
/// [`CommunityDek`]: crate::federation::types::cohort_scope::CryptoTier::CommunityDek
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Cohort {
    /// The `self` collective — an identity_key and its device/incarnation
    /// occurrences (`federation_identity_occurrences`). No quorum.
    #[serde(rename = "self")]
    SelfId,
    /// A `family` (`federation_families`) — the entrenched-able M-of-N group
    /// the accord rides on.
    #[serde(rename = "family")]
    Family,
    /// A `community` (`federation_communities`).
    #[serde(rename = "community")]
    Community,
    /// An `affiliations` group (CC 4.4.3.2.8, CIRISPersist#308) — the fourth
    /// rostered tier. Shares the `community` machinery EXACTLY: the same
    /// `federation_communities` rows / `*_community_*` membership lifecycle and
    /// the same [`CommunityDek`] crypto tier (epoch-bump-on-removal forward
    /// secrecy). It differs from `community` only in its visibility-gradient
    /// position on the wire (`cohort_scope: "affiliations"`).
    ///
    /// [`CommunityDek`]: crate::federation::types::cohort_scope::CryptoTier::CommunityDek
    #[serde(rename = "affiliations")]
    Affiliations,
}

/// A roster entry, uniform across the three cohorts (the read shape §1/§2).
///
/// For `family`/`community` this is the `members[]` entry verbatim; for `self`
/// it projects an `IdentityOccurrence` (`key_id` = the occurrence key,
/// `joined_at` = `asserted_at`, `role` = the `device_class`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterMember {
    /// The member's `federation_keys.key_id` (an occurrence key for `self`).
    pub key_id: String,
    /// When the member joined the roster (`asserted_at` for a `self`
    /// occurrence).
    pub joined_at: DateTime<Utc>,
    /// Optional role tag (the `device_class` for a `self` occurrence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// v31.0.0 (CIRISPersist#654) — the authority signature over a roster
/// ADDITION, the exact mirror of [`RevokeSpec`]'s three signature fields.
///
/// # Why an addition needs one
///
/// (Pre-v48/v49 history, kept for the reasoning:) roster growth mutated
/// `members`, and `members` is INSIDE
/// [`Family::signing_envelope`](types::Family::signing_envelope) /
/// [`Community::signing_envelope`](types::Community::signing_envelope) — the
/// whole record minus the server-computed `persist_row_hash`. So an unsigned
/// `add_*_member` left `federation_families` holding a roster no authority had
/// ever signed, next to the `authority_key_id` / `scrub_signature_*` columns
/// #651 taught `supersede_group_row` to keep in step, still describing the
/// roster that USED to be there. And the roster is both the numerator and the
/// denominator of
/// [`family_quorum_over`](crate::federation::trust_root) and
/// `wa_quorum_over_body`: a free seat changes who can charter a trust root and
/// what threshold they must clear. The write door was reachable from PyO3 with
/// no authority check at all.
///
/// # What the signature covers
///
/// v48.0.0 (rooms, CIRISPersist#860) and v49.0.0 (families, CIRISPersist#910)
/// — `JCS(signing_envelope())` of the **membership WIDENING row** the local
/// door builds, `{group, member.key_id, member.joined_at, effective_at =
/// member.joined_at, member.role}`: a group never grows by rewriting its
/// record (a rewritten record reaches no peer). Every field is caller-known
/// IN ADVANCE (the v21.0.0 #502 E4 rule). The signer set (`authority_key_id`
/// plus `cosignatures`) must meet the group's own `consensus_protocol` at the
/// door. Before those versions the preimage was the GROWN record; a spec over
/// it no longer verifies.
///
/// Additive (`#[serde(default)]`) so an old JSON payload decodes fine and then
/// fails closed at admission — an empty signer/signature never verifies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitSpec {
    /// The claimed authority for the addition — a `federation_keys.key_id`
    /// whose REGISTERED pubkeys the signatures below must verify against.
    #[serde(default)]
    pub authority_key_id: String,
    /// Ed25519 signature (base64) over `JCS(signing_envelope())` of the
    /// membership widening row.
    #[serde(default)]
    pub scrub_signature_classical: String,
    /// ML-DSA-65 signature (base64) over the bound payload
    /// `canonical ‖ ed25519_sig`. `None` ⇒ hybrid-Strict verify rejects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_signature_pqc: Option<String>,
    /// v49.0.0 (CIRISPersist#908, #910) — co-signatures over the SAME widening
    /// envelope, carried onto the widening `add_community_member` /
    /// `add_family_member` builds so a multi-signature `consensus_protocol`
    /// can be met.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cosignatures: Vec<crate::federation::types::RosterCosignature>,
}

/// The knobs of a roster removal / swap-out (#249 Cut G1 §1/§6), uniform
/// across the three cohorts. `effective_at` may be future-dated (the member
/// stays active until it arrives); `witness_set` is the vouch set — the
/// member cosignatures the Cut G3 quorum gate will count land here.
///
/// v21.0.0 (CIRISPersist#502 E4) — `authority_key_id` +
/// `scrub_signature_classical` + `scrub_signature_pqc`: `FederationDirectory::
/// revoke_member`'s family/community branches build a
/// `SignedFamilyMembershipRevocation` / `SignedCommunityMembershipRevocation`
/// from this spec and hand it to the now-gated `put_family_membership_
/// revocation` / `put_community_membership_revocation` — the caller (the
/// `cohort_revoke_member` / `cohort_swap_member` PyO3 surface) supplies the
/// authority signature here so the gate has something real to verify.
/// Additive (`#[serde(default)]`) so an old JSON payload decodes fine and
/// then fails closed at admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeSpec {
    /// When the removal takes effect (`effective_at <= now` ⇒ active-drop).
    pub effective_at: DateTime<Utc>,
    /// Optional operator/ceremony annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Vouch set (`federation_keys.key_id`s) — Cut G3's quorum cosignatures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_set: Vec<String>,
    /// The claimed authority for the removal — a `federation_keys.key_id`.
    #[serde(default)]
    pub authority_key_id: String,
    /// Ed25519 signature (base64) over the removal's
    /// `signing_envelope()` (JCS-canonicalized).
    #[serde(default)]
    pub scrub_signature_classical: String,
    /// ML-DSA-65 signature (base64) over the bound payload
    /// `canonical ‖ ed25519_sig`. `None` ⇒ hybrid-Strict verify rejects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_signature_pqc: Option<String>,
    /// v61.1.0 (CIRISPersist#1226; CC rc14 4.4.3.2.8,
    /// `CLM-affiliation-one-voice-countersign`) — co-signatures over the SAME
    /// revocation `signing_envelope()` the primary covers, the
    /// [`AdmitSpec::cosignatures`] mirror. `revoke_member` carries them onto
    /// the `SignedFamilyMembershipRevocation` /
    /// `SignedCommunityMembershipRevocation` it builds, whose door verifies
    /// each against its signer's REGISTERED keys and counts the verified
    /// signers against the group's standing (the one-voice countersign
    /// included). Absent = none; a `self` removal carries none (it has no
    /// gate to count them), so `revoke_member` refuses one that does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cosignatures: Vec<crate::federation::types::RosterCosignature>,
}

/// v61.1.0 (D19; CIRISPersist#1226) — the stable token leading the refusal
/// of a `self` removal that carries co-signatures
/// (`FederationDirectory::revoke_member`): the occurrence revocation has no
/// gate to count them, so they are refused rather than dropped unread. The
/// `crate::verify::hybrid::VERIFY_POLICY_VIOLATION` (deleted v62.0.0) style: the message is
/// `{token}: {why}`.
pub const SELF_REMOVAL_COSIGNATURES_REFUSED: &str = "self_removal_cosignatures_refused";

/// A group identity, uniform across the three cohorts (the `lookup_group` /
/// `groups_of` shape §1). `name` / `consensus_protocol` / `founded_at` are
/// `None` for the `self` cohort (the identity_key IS the group; it carries no
/// roster-row metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRef {
    /// Which rostered-group kind this is.
    pub cohort: Cohort,
    /// The group's `federation_keys.key_id` (the identity_key for `self`).
    pub group_key_id: String,
    /// Display name (family/community only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The group's `consensus_protocol` (family/community only) — the M-of-N /
    /// majority / founder_only rule a membership change must satisfy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consensus_protocol: Option<String>,
    /// When the group was founded (family/community only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub founded_at: Option<DateTime<Utc>>,
}

/// One version of a rostered group's history (#249 Cut G2 §8). The live
/// (current) version and every superseded prior version share this shape, so
/// `group_history` returns a uniform chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupVersion {
    /// Which rostered-group kind (`family` / `community`; `self` is not
    /// versioned).
    pub cohort: Cohort,
    /// The group's `federation_keys.key_id`.
    pub group_key_id: String,
    /// Monotonic version number (genesis = 1; each `supersede` increments).
    pub version: u32,
    /// The full `Family` / `Community` row at this version (JSON).
    pub snapshot: serde_json::Value,
    /// The membership-change authorization that PRODUCED this version (the Cut
    /// G3 quorum envelope + cosignatures), or `None` (genesis / a plain
    /// pre-supersede `put`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<serde_json::Value>,
    /// When this version was superseded by the next. `None` ⇒ the live
    /// (current) version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<DateTime<Utc>>,
    /// `true` for the current live version, `false` for a historical one.
    pub is_current: bool,
}

/// v62.0.0 (kernel pass 2, I2812; CC 2.7.8 "Two versions of one head wait as
/// tips") — **a version held as a tip** of a `family` / `community`: an
/// offered version whose `prev_head_digest` does not name the held head,
/// held in `federation_group_tips` beside the head rather than refused. The
/// head ([`GroupVersion::is_current`]) does not move for it; re-offered once
/// the version it names is the head, it extends through the whole door.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTip {
    /// The version-history discriminator (`family` / `community` /
    /// `affiliations`).
    pub cohort: String,
    /// The group's `federation_keys.key_id`.
    pub group_key_id: String,
    /// The tip's own `persist_row_hash`.
    pub persist_row_hash: String,
    /// The version it names (`prev_head_digest`; empty for none).
    pub prev_head_digest: String,
    /// The signed wrapper (`SignedFamily` / `SignedCommunity`), as offered.
    pub snapshot: serde_json::Value,
    /// The membership-change justification it carried, or `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_authorization: Option<serde_json::Value>,
    /// When this node first held it.
    pub held_at: DateTime<Utc>,
}
