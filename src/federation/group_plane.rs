//! v61 (CIRISPersist#991 planes 2 and 3 of 3; CC 3.1.3, CC 3.1.3.2,
//! CC 2.4; CIRISConstitution#144/#145; `CLM-planes-as-rows`,
//! `CLM-cosigned-rows`) — **the group records and the membership planes as
//! rows.**
//!
//! A family's or community's record and its widening and revocation planes
//! were six tables of their own, each with a framed replication kind. From
//! v61 each is a `scores` row on the attestation plane, and the table is
//! its projection:
//!
//! | family | attester | attested | the row carries |
//! |---|---|---|---|
//! | `group:roster:v1` | the record's signer | the group | [`GROUP_RECORD_MEMBER`]: the signed record |
//! | `membership:widening:v1` | the widening's signer | the member added | [`WIDENING_MEMBER`]: the signed widening |
//! | `membership:removal:v1` | the revocation's signer | the member removed | [`REVOCATION_MEMBER`]: the signed revocation |
//! | `membership:resignation:v1` | the leaving member | the leaving member | [`REVOCATION_MEMBER`]: the signed revocation |
//!
//! # Who signs the row
//!
//! The key plane's rule ([`super::key_plane`]): persist MINTS each row from
//! the signed object it verified, so no producer changes its local `put_*`
//! call. The row's base signature columns are the object's own authority
//! scrub, over the object's own signed bytes (`signing_envelope()`); its
//! `additional_scrubs[]` are the object's co-signatures over the same bytes
//! (CC 2.4, the steward's rc10 ruling: the quorum carrier is
//! `additional_scrubs[]` beside the row). Every other member of the row is a
//! pure function of the object: a receiver re-derives the row from the object
//! it carries and refuses a row that differs by one byte
//! ([`check_canonical_group_row`]).
//!
//! # Placement
//!
//! A group's records are not federation content (CC 6.1.5.3): each row is
//! placed at its group (`cohort_scope` `family` or `community`, the group id
//! as the envelope's cohort target, [`GROUP_KIND_MEMBER`] naming which), and
//! the serve gate sends it through the group's membership-plane audience
//! ([`super::replication_audience::may_receive_group_plane`]): a public
//! group's to every peer, a private group's to its members' nodes, live
//! invitees' nodes and the node of the member a row names.
//!
//! # Admission
//!
//! The row reaches the same shared plan the typed door ran
//! ([`super::community_admit`], the family doors): the record's authorship,
//! the roster authority under the group's `consensus_protocol` at the row's
//! signed instant, the founder gates. The quorum is counted by the ONE
//! predicate ([`super::reverse_quorum::count_distinct_roster_scrubs`]) over
//! the base scrub and `additional_scrubs[]`; the source of the protocol is the
//! family's declaration ([`consensus_source_for`]).

use super::key_plane::MintedFamily;
use super::types::{
    attestation_type, cohort_scope, Attestation, RosterCosignature, ScrubSig, SignedCommunity,
    SignedCommunityMembershipRevocation, SignedCommunityMembershipWidening, SignedFamily,
    SignedFamilyMembershipRevocation, SignedFamilyMembershipWidening,
};
use super::Error;

/// `group:roster:v1` — a family's or community's record at a version (CC
/// 3.1.3; CC 3.2 T6 makes it the lineage head).
pub const GROUP_ROSTER_DIMENSION: &str = "group:roster:v1";
/// `membership:widening:v1` — a member added to a group (CC 3.1.3.2).
pub const MEMBERSHIP_WIDENING_DIMENSION: &str = "membership:widening:v1";
/// `membership:removal:v1` — a member removed by the group (CC 3.1.3.2).
pub const MEMBERSHIP_REMOVAL_DIMENSION: &str = "membership:removal:v1";
/// `membership:resignation:v1` — a member's own leaving (CC 3.1.3.2).
pub const MEMBERSHIP_RESIGNATION_DIMENSION: &str = "membership:resignation:v1";

/// The envelope member a `group:roster:v1` row carries its signed record
/// under.
pub const GROUP_RECORD_MEMBER: &str = "group_record";
/// The envelope member a `membership:widening:v1` row carries its signed
/// widening under.
pub const WIDENING_MEMBER: &str = "widening";
/// The envelope member a `membership:removal:v1` or
/// `membership:resignation:v1` row carries its signed revocation under.
pub const REVOCATION_MEMBER: &str = "revocation";
/// The envelope member naming the group's kind (`family` / `community`), as
/// the membership ceremony rows spell it.
pub const GROUP_KIND_MEMBER: &str = "group_kind";
/// `group:roster:v1` envelope members (CC 3.2 T6): the lineage head's
/// predecessor digest and the charter digest, lifted beside the record.
pub const PREV_HEAD_DIGEST_MEMBER: &str = "prev_head_digest";
/// See [`PREV_HEAD_DIGEST_MEMBER`].
pub const CHARTER_DIGEST_MEMBER: &str = "charter_digest";

/// The two kinds of group whose records ride the plane. `community` and
/// `affiliations` are one record (`federation_communities`) and one plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupKind {
    /// A family (`federation_families`).
    Family,
    /// A community or an affiliation (`federation_communities`).
    Community,
}

impl GroupKind {
    /// The [`GROUP_KIND_MEMBER`] spelling, and the row's placement.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Family => cohort_scope::FAMILY,
            Self::Community => cohort_scope::COMMUNITY,
        }
    }

    /// The envelope member naming the group (the cohort target).
    #[must_use]
    pub const fn target_member(self) -> &'static str {
        match self {
            Self::Family => "family_key_id",
            Self::Community => "community_key_id",
        }
    }

    fn of_str(s: &str) -> Option<Self> {
        match s {
            cohort_scope::FAMILY => Some(Self::Family),
            cohort_scope::COMMUNITY => Some(Self::Community),
            _ => None,
        }
    }
}

/// The four families of the group plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupPlaneFamily {
    /// `group:roster:v1`.
    Roster,
    /// `membership:widening:v1`.
    Widening,
    /// `membership:removal:v1`.
    Removal,
    /// `membership:resignation:v1`.
    Resignation,
}

impl GroupPlaneFamily {
    /// Every family, in declaration order.
    pub const ALL: [GroupPlaneFamily; 4] = [
        Self::Roster,
        Self::Widening,
        Self::Removal,
        Self::Resignation,
    ];

    /// The family's dimension.
    #[must_use]
    pub const fn dimension(self) -> &'static str {
        match self {
            Self::Roster => GROUP_ROSTER_DIMENSION,
            Self::Widening => MEMBERSHIP_WIDENING_DIMENSION,
            Self::Removal => MEMBERSHIP_REMOVAL_DIMENSION,
            Self::Resignation => MEMBERSHIP_RESIGNATION_DIMENSION,
        }
    }

    /// The envelope member the signed object rides under.
    #[must_use]
    pub const fn member(self) -> &'static str {
        match self {
            Self::Roster => GROUP_RECORD_MEMBER,
            Self::Widening => WIDENING_MEMBER,
            Self::Removal | Self::Resignation => REVOCATION_MEMBER,
        }
    }

    /// The id domain: the row id is `sha256(domain ‖ JCS(object))`.
    const fn id_domain(self) -> &'static [u8] {
        match self {
            Self::Roster => b"ciris:group:roster:v1:",
            Self::Widening => b"ciris:membership:widening:v1:",
            Self::Removal => b"ciris:membership:removal:v1:",
            Self::Resignation => b"ciris:membership:resignation:v1:",
        }
    }

    fn minted(self) -> MintedFamily {
        MintedFamily {
            dimension: self.dimension(),
            member: self.member(),
            // CC 3.1.3 / 3.1.3.2: both families are positive-only.
            score: 1,
            id_domain: self.id_domain(),
        }
    }

    /// The family a dimension names, if it is one of the four.
    #[must_use]
    pub fn of_dimension(dimension: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.dimension() == dimension)
    }

    /// The family of a `scores` row, read from its envelope's `dimension`.
    #[must_use]
    pub fn of_row(row: &Attestation) -> Option<Self> {
        if row.attestation_type != attestation_type::SCORES {
            return None;
        }
        super::admission::envelope_dimension(&row.attestation_envelope).and_then(Self::of_dimension)
    }
}

/// Is this row one of the group plane's (by its signed dimension)?
#[must_use]
pub fn is_group_plane_row(row: &Attestation) -> bool {
    GroupPlaneFamily::of_row(row).is_some()
}

/// v61 (CIRISPersist#991, CC 2.4 / 2.1) — **where a cosigned family's
/// `consensus_protocol` is declared**: the receiver's own fold of this source
/// at the row's signed instant decides whether the base scrub and
/// `additional_scrubs[]` satisfy it. A `withdraws` of a cosigned row is judged
/// under the same source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusSource {
    /// The group the row is about: its record's `consensus_protocol` over its
    /// roster (the group's record itself: the protocol of the version it
    /// supersedes; a founding record: its founders).
    Group,
    /// The signer alone (a resignation is the leaving member's own act).
    Signer,
}

/// The [`ConsensusSource`] a dimension's family declares, or `None` when the
/// family is not a cosigned one.
#[must_use]
pub fn consensus_source_for(dimension: &str) -> Option<ConsensusSource> {
    match GroupPlaneFamily::of_dimension(dimension)? {
        GroupPlaneFamily::Roster | GroupPlaneFamily::Widening | GroupPlaneFamily::Removal => {
            Some(ConsensusSource::Group)
        }
        GroupPlaneFamily::Resignation => Some(ConsensusSource::Signer),
    }
}

/// The six typed tables the plane projects into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupPlaneTable {
    /// `federation_families`.
    Families,
    /// `federation_communities`.
    Communities,
    /// `federation_family_membership_revocations`.
    FamilyRevocations,
    /// `federation_community_membership_revocations`.
    CommunityRevocations,
    /// `federation_family_membership_widenings`.
    FamilyWidenings,
    /// `federation_community_membership_widenings`.
    CommunityWidenings,
}

impl GroupPlaneTable {
    /// Every table, in declaration order.
    pub const ALL: [GroupPlaneTable; 6] = [
        Self::Families,
        Self::Communities,
        Self::FamilyRevocations,
        Self::CommunityRevocations,
        Self::FamilyWidenings,
        Self::CommunityWidenings,
    ];

    /// The table name without a schema.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Families => "federation_families",
            Self::Communities => "federation_communities",
            Self::FamilyRevocations => "federation_family_membership_revocations",
            Self::CommunityRevocations => "federation_community_membership_revocations",
            Self::FamilyWidenings => "federation_family_membership_widenings",
            Self::CommunityWidenings => "federation_community_membership_widenings",
        }
    }

    /// The group kind whose rows land here.
    #[must_use]
    pub const fn kind(self) -> GroupKind {
        match self {
            Self::Families | Self::FamilyRevocations | Self::FamilyWidenings => GroupKind::Family,
            Self::Communities | Self::CommunityRevocations | Self::CommunityWidenings => {
                GroupKind::Community
            }
        }
    }

    /// The families whose rows land here (a revocation table takes both the
    /// removal and the resignation rows).
    #[must_use]
    pub const fn families(self) -> &'static [GroupPlaneFamily] {
        match self {
            Self::Families | Self::Communities => &[GroupPlaneFamily::Roster],
            Self::FamilyRevocations | Self::CommunityRevocations => {
                &[GroupPlaneFamily::Removal, GroupPlaneFamily::Resignation]
            }
            Self::FamilyWidenings | Self::CommunityWidenings => &[GroupPlaneFamily::Widening],
        }
    }

    /// The silo projection this table is.
    #[must_use]
    pub const fn projection(self) -> super::silo_projection::SiloProjection {
        use super::silo_projection::SiloProjection as P;
        match self {
            Self::Families => P::Families,
            Self::Communities => P::Communities,
            Self::FamilyRevocations => P::FamilyMembershipRevocations,
            Self::CommunityRevocations => P::CommunityMembershipRevocations,
            Self::FamilyWidenings => P::FamilyMembershipWidenings,
            Self::CommunityWidenings => P::CommunityMembershipWidenings,
        }
    }

    /// The table a silo projection names, if it is one of the six.
    #[must_use]
    pub fn of_projection(p: super::silo_projection::SiloProjection) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.projection() == p)
    }
}

/// A signed group-plane object: the typed signed record a row carries.
#[derive(Debug, Clone, PartialEq)]
pub enum GroupSigned {
    /// A family's record.
    Family(SignedFamily),
    /// A community's (or affiliation's) record.
    Community(SignedCommunity),
    /// A family-membership revocation (a removal or a resignation).
    FamilyRevocation(SignedFamilyMembershipRevocation),
    /// A community-membership revocation (a removal or a resignation).
    CommunityRevocation(SignedCommunityMembershipRevocation),
    /// A family-membership widening.
    FamilyWidening(SignedFamilyMembershipWidening),
    /// A community-membership widening.
    CommunityWidening(SignedCommunityMembershipWidening),
}

/// The base signature of a signed group object.
struct BaseSignature<'a> {
    authority_key_id: &'a str,
    classical: &'a str,
    pqc: Option<&'a str>,
    cosignatures: &'a [RosterCosignature],
}

/// The projection row a group object lands in: the table and its primary
/// key. `member_key_id` and `effective_at` are `None` for a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRowLink {
    /// The table.
    pub table: GroupPlaneTable,
    /// The group (`family_key_id` / `community_key_id`).
    pub group_key_id: String,
    /// The member a plane row names (`removed_identity_key_id` /
    /// `member_key_id`).
    pub member_key_id: Option<String>,
    /// The plane row's `effective_at`.
    pub effective_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl GroupRowLink {
    /// The link of a group's own record.
    #[must_use]
    pub fn record(kind: GroupKind, group_key_id: &str) -> Self {
        Self {
            table: match kind {
                GroupKind::Family => GroupPlaneTable::Families,
                GroupKind::Community => GroupPlaneTable::Communities,
            },
            group_key_id: group_key_id.to_owned(),
            member_key_id: None,
            effective_at: None,
        }
    }

    /// The link of one roster-plane row (a widening or a revocation).
    #[must_use]
    pub fn plane(
        table: GroupPlaneTable,
        group_key_id: &str,
        member_key_id: &str,
        effective_at: chrono::DateTime<chrono::Utc>,
    ) -> Self {
        Self {
            table,
            group_key_id: group_key_id.to_owned(),
            member_key_id: Some(member_key_id.to_owned()),
            effective_at: Some(effective_at),
        }
    }
}

impl GroupSigned {
    /// The group's kind.
    #[must_use]
    pub const fn kind(&self) -> GroupKind {
        match self {
            Self::Family(_) | Self::FamilyRevocation(_) | Self::FamilyWidening(_) => {
                GroupKind::Family
            }
            Self::Community(_) | Self::CommunityRevocation(_) | Self::CommunityWidening(_) => {
                GroupKind::Community
            }
        }
    }

    /// The table it projects into.
    #[must_use]
    pub const fn table(&self) -> GroupPlaneTable {
        match self {
            Self::Family(_) => GroupPlaneTable::Families,
            Self::Community(_) => GroupPlaneTable::Communities,
            Self::FamilyRevocation(_) => GroupPlaneTable::FamilyRevocations,
            Self::CommunityRevocation(_) => GroupPlaneTable::CommunityRevocations,
            Self::FamilyWidening(_) => GroupPlaneTable::FamilyWidenings,
            Self::CommunityWidening(_) => GroupPlaneTable::CommunityWidenings,
        }
    }

    /// The group plane family: a revocation whose signer is the removed
    /// member is a resignation (CC 3.1.3.2: "the leaving member"), any other a
    /// removal.
    #[must_use]
    pub fn family(&self) -> GroupPlaneFamily {
        match self {
            Self::Family(_) | Self::Community(_) => GroupPlaneFamily::Roster,
            Self::FamilyWidening(_) | Self::CommunityWidening(_) => GroupPlaneFamily::Widening,
            Self::FamilyRevocation(r) => revocation_family(
                &r.authority_key_id,
                &r.family_membership_revocation.removed_identity_key_id,
            ),
            Self::CommunityRevocation(r) => revocation_family(
                &r.authority_key_id,
                &r.community_membership_revocation.removed_identity_key_id,
            ),
        }
    }

    /// The group the object is about.
    #[must_use]
    pub fn group_key_id(&self) -> &str {
        match self {
            Self::Family(f) => &f.family.family_key_id,
            Self::Community(c) => &c.community.community_key_id,
            Self::FamilyRevocation(r) => &r.family_membership_revocation.family_key_id,
            Self::CommunityRevocation(r) => &r.community_membership_revocation.community_key_id,
            Self::FamilyWidening(w) => &w.family_membership_widening.family_key_id,
            Self::CommunityWidening(w) => &w.community_membership_widening.community_key_id,
        }
    }

    /// The member a plane row names (`None` for a record).
    #[must_use]
    pub fn member_key_id(&self) -> Option<&str> {
        match self {
            Self::Family(_) | Self::Community(_) => None,
            Self::FamilyRevocation(r) => {
                Some(&r.family_membership_revocation.removed_identity_key_id)
            }
            Self::CommunityRevocation(r) => {
                Some(&r.community_membership_revocation.removed_identity_key_id)
            }
            Self::FamilyWidening(w) => Some(&w.family_membership_widening.member_key_id),
            Self::CommunityWidening(w) => Some(&w.community_membership_widening.member_key_id),
        }
    }

    /// The projection row this object lands in.
    #[must_use]
    pub fn link(&self) -> GroupRowLink {
        let effective_at = match self {
            Self::Family(_) | Self::Community(_) => None,
            Self::FamilyRevocation(r) => Some(r.family_membership_revocation.effective_at),
            Self::CommunityRevocation(r) => Some(r.community_membership_revocation.effective_at),
            Self::FamilyWidening(w) => Some(w.family_membership_widening.effective_at),
            Self::CommunityWidening(w) => Some(w.community_membership_widening.effective_at),
        };
        GroupRowLink {
            table: self.table(),
            group_key_id: self.group_key_id().to_owned(),
            member_key_id: self.member_key_id().map(str::to_owned),
            effective_at,
        }
    }

    fn base(&self) -> BaseSignature<'_> {
        macro_rules! base {
            ($s:expr) => {
                BaseSignature {
                    authority_key_id: &$s.authority_key_id,
                    classical: &$s.scrub_signature_classical,
                    pqc: $s.scrub_signature_pqc.as_deref(),
                    cosignatures: &$s.cosignatures,
                }
            };
        }
        match self {
            Self::Family(s) => base!(s),
            Self::Community(s) => base!(s),
            Self::FamilyRevocation(s) => base!(s),
            Self::CommunityRevocation(s) => base!(s),
            Self::FamilyWidening(s) => base!(s),
            Self::CommunityWidening(s) => base!(s),
        }
    }

    /// The object as the row carries it: the signed wrapper, the record's
    /// recomputed `persist_row_hash` left out.
    ///
    /// # Errors
    ///
    /// [`Error::Backend`] when the object does not serialize.
    pub fn object(&self) -> Result<serde_json::Value, Error> {
        let (v, inner) = match self {
            Self::Family(s) => (serde_json::to_value(s), "family"),
            Self::Community(s) => (serde_json::to_value(s), "community"),
            Self::FamilyRevocation(s) => (serde_json::to_value(s), "family_membership_revocation"),
            Self::CommunityRevocation(s) => {
                (serde_json::to_value(s), "community_membership_revocation")
            }
            Self::FamilyWidening(s) => (serde_json::to_value(s), "family_membership_widening"),
            Self::CommunityWidening(s) => {
                (serde_json::to_value(s), "community_membership_widening")
            }
        };
        let mut obj = v.map_err(|e| Error::Backend(format!("group-plane object encode: {e}")))?;
        if let Some(inner) = obj
            .get_mut(inner)
            .and_then(serde_json::Value::as_object_mut)
        {
            inner.remove("persist_row_hash");
        }
        Ok(obj)
    }

    /// Read an object back from a row's carried member: the inverse of
    /// [`Self::object`] (the record's `persist_row_hash` is left empty: the
    /// door that stores it computes its own). `None`
    /// when it does not parse as `family`'s object of `kind`.
    #[must_use]
    pub fn of_object(
        family: GroupPlaneFamily,
        kind: GroupKind,
        object: &serde_json::Value,
    ) -> Option<Self> {
        fn parse<T: serde::de::DeserializeOwned>(
            object: &serde_json::Value,
            inner: &str,
        ) -> Option<T> {
            let mut v = object.clone();
            v.as_object_mut()?.get_mut(inner)?.as_object_mut()?.insert(
                "persist_row_hash".to_owned(),
                serde_json::Value::String(String::new()),
            );
            serde_json::from_value(v).ok()
        }
        let signed = match (family, kind) {
            (GroupPlaneFamily::Roster, GroupKind::Family) => Self::Family(parse(object, "family")?),
            (GroupPlaneFamily::Roster, GroupKind::Community) => {
                Self::Community(parse(object, "community")?)
            }
            (GroupPlaneFamily::Widening, GroupKind::Family) => {
                Self::FamilyWidening(parse(object, "family_membership_widening")?)
            }
            (GroupPlaneFamily::Widening, GroupKind::Community) => {
                Self::CommunityWidening(parse(object, "community_membership_widening")?)
            }
            (GroupPlaneFamily::Removal | GroupPlaneFamily::Resignation, GroupKind::Family) => {
                Self::FamilyRevocation(parse(object, "family_membership_revocation")?)
            }
            (GroupPlaneFamily::Removal | GroupPlaneFamily::Resignation, GroupKind::Community) => {
                Self::CommunityRevocation(parse(object, "community_membership_revocation")?)
            }
        };
        (signed.family() == family).then_some(signed)
    }

    /// v61.3.0 (CIRISPersist#1252) — the bytes every signer of a roster event
    /// signs (the primary and each cosigner alike): the inner row's
    /// `signing_envelope()`. `None` for a group record (no cosign hold).
    #[must_use]
    pub fn plane_signing_envelope(&self) -> Option<serde_json::Value> {
        match self {
            Self::Family(_) | Self::Community(_) => None,
            Self::FamilyRevocation(s) => Some(s.family_membership_revocation.signing_envelope()),
            Self::CommunityRevocation(s) => {
                Some(s.community_membership_revocation.signing_envelope())
            }
            Self::FamilyWidening(s) => Some(s.family_membership_widening.signing_envelope()),
            Self::CommunityWidening(s) => Some(s.community_membership_widening.signing_envelope()),
        }
    }

    /// v61.3.0 (CIRISPersist#1252) — the primary signer of the object.
    #[must_use]
    pub fn authority_key_id(&self) -> &str {
        self.base().authority_key_id
    }

    /// v61.3.0 (CIRISPersist#1252) — the cosignatures the object carries.
    #[must_use]
    pub fn cosignatures(&self) -> &[RosterCosignature] {
        self.base().cosignatures
    }

    /// v61.3.0 (CIRISPersist#1252) — the same object carrying `cosignatures`
    /// instead of its own (the cosign executor's union; the hold's pending
    /// event carries none).
    #[must_use]
    pub fn with_cosignatures(&self, cosignatures: Vec<RosterCosignature>) -> Self {
        let mut out = self.clone();
        match &mut out {
            Self::Family(s) => s.cosignatures = cosignatures,
            Self::Community(s) => s.cosignatures = cosignatures,
            Self::FamilyRevocation(s) => s.cosignatures = cosignatures,
            Self::CommunityRevocation(s) => s.cosignatures = cosignatures,
            Self::FamilyWidening(s) => s.cosignatures = cosignatures,
            Self::CommunityWidening(s) => s.cosignatures = cosignatures,
        }
        out
    }

    /// Is `other` this object, every instant compared at the substrate's
    /// microsecond resolution?
    #[must_use]
    pub fn same_object_at_substrate(&self, other: &GroupSigned) -> bool {
        let at_substrate = |s: &GroupSigned| {
            s.object().ok().map(|mut v| {
                super::types::truncate_instants_to_microseconds(&mut v);
                v
            })
        };
        let mine = at_substrate(self);
        mine.is_some() && mine == at_substrate(other)
    }
}

fn revocation_family(authority: &str, removed: &str) -> GroupPlaneFamily {
    if authority == removed {
        GroupPlaneFamily::Resignation
    } else {
        GroupPlaneFamily::Removal
    }
}

fn cosignature_scrub(c: &RosterCosignature) -> ScrubSig {
    ScrubSig {
        scrub_key_id: c.authority_key_id.clone(),
        scrub_signature_classical: c.scrub_signature_classical.clone(),
        scrub_signature_pqc: c.scrub_signature_pqc.clone(),
        cosigned_at: None,
    }
}

/// The kind a group-plane row's envelope names.
fn row_kind(row: &Attestation) -> Option<GroupKind> {
    let kind = row
        .attestation_envelope
        .get(GROUP_KIND_MEMBER)
        .and_then(serde_json::Value::as_str)
        .and_then(GroupKind::of_str)?;
    (row.cohort_scope == kind.as_str()).then_some(kind)
}

/// The signed object a group-plane row carries. `Ok(None)` for a row that is
/// not the group plane's.
///
/// # Errors
///
/// A malformed-row refusal (`envelope_member_invalid`) for a group-plane row
/// whose kind or object does not read.
pub fn group_signed_of_row(row: &Attestation) -> Result<Option<GroupSigned>, Error> {
    let Some(family) = GroupPlaneFamily::of_row(row) else {
        return Ok(None);
    };
    let unreadable = |what: &str| {
        Error::malformed_row(
            "group_plane",
            super::malformed_row::ENVELOPE_MEMBER_INVALID,
            format!(
                "{} row {} carries no readable {what} (CIRISPersist#991)",
                family.dimension(),
                row.attestation_id
            ),
        )
    };
    let kind = row_kind(row).ok_or_else(|| unreadable("`group_kind` at its placement"))?;
    let object = row
        .attestation_envelope
        .get(family.member())
        .ok_or_else(|| unreadable(family.member()))?;
    GroupSigned::of_object(family, kind, object)
        .map(Some)
        .ok_or_else(|| unreadable(family.member()))
}

/// **The family's signature rule, at a receiver**: a group-plane row is
/// exactly the row its own object plans to, column for column (its
/// co-signatures included, through `persist_row_hash`, which covers every
/// column).
///
/// # Errors
///
/// A malformed-row refusal (`typed_diverges_from_envelope`) naming the row.
pub fn check_canonical_group_row(
    offered: &Attestation,
    planned: &Attestation,
) -> Result<(), Error> {
    let mut canonical = offered.clone();
    super::canonical_at_rest::canonicalize_in_place(&mut canonical.attestation_envelope)?;
    if offered.attestation_id == planned.attestation_id
        && super::types::compute_persist_row_hash(&canonical)? == planned.persist_row_hash
    {
        return Ok(());
    }
    Err(Error::malformed_row(
        "group_plane",
        super::malformed_row::TYPED_DIVERGES_FROM_ENVELOPE,
        format!(
            "group-plane row {} is not what the row's own signed object plans to (planned row \
             {}) — a group-plane row is a pure function of the object it carries \
             (CIRISPersist#991)",
            offered.attestation_id, planned.attestation_id
        ),
    ))
}

/// The rebuild gate's rendering of one projection row: the object as the row
/// carries it, every instant at microseconds, and the `attestation_id` it
/// names.
#[must_use]
pub fn render_group_projection(signed: &GroupSigned, attestation_id: Option<&str>) -> String {
    let mut claim = signed.object().unwrap_or(serde_json::Value::Null);
    // At the substrate's resolution: a backend that keeps microseconds holds
    // a nanosecond-signed instant truncated, and the row keeps the signed one.
    super::types::truncate_instants_to_microseconds(&mut claim);
    if let Some(obj) = claim.as_object_mut() {
        obj.insert(
            "attestation_id".to_owned(),
            attestation_id.map_or(serde_json::Value::Null, |a| {
                serde_json::Value::String(a.to_owned())
            }),
        );
    }
    crate::verify::canonical::ceg_produce_canonicalize(&claim)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

/// The from-rows rebuild of one group table: every row of the table's
/// families and kind, read back and rendered, in rendering order; and the
/// live table's signed rows rendered the same way. A signed record held
/// without its row, a row whose record is not held, or one member that
/// differs is a red.
#[must_use]
pub fn group_projection_rebuild(
    table: GroupPlaneTable,
    live: Vec<(GroupSigned, Option<String>)>,
    rows: &[Attestation],
) -> super::silo_projection::ProjectionRebuild {
    // Each rendering leads with the record's own key members, so the sort is
    // a total order that needs no second key.
    let mut live: Vec<String> = live
        .into_iter()
        .filter(|(s, _)| s.table() == table)
        .map(|(s, a)| render_group_projection(&s, a.as_deref()))
        .collect();
    let mut rebuilt: Vec<String> = rows
        .iter()
        .filter_map(|row| {
            let signed = group_signed_of_row(row).ok().flatten()?;
            (signed.table() == table)
                .then(|| render_group_projection(&signed, Some(&row.attestation_id)))
        })
        .collect();
    live.sort();
    rebuilt.sort();
    super::silo_projection::ProjectionRebuild { live, rebuilt }
}

/// v61 (CIRISPersist#991) — what a backend does for the group plane.
/// Storage only: every decision is the shared plans'.
#[async_trait::async_trait]
pub(crate) trait GroupPlaneStore: super::FederationDirectory {
    /// Is V206 applied? A schema before it (only a test's
    /// `run_migrations_through` builds one) has no projection pointer, and
    /// the group plane is not on it: [`sync_group_row`] is a no-op there.
    async fn group_plane_present(&self) -> Result<bool, Error>;

    /// The signed object the projection row `link` names holds, as stored;
    /// `None` when the row is not held or is unsigned (trusted-local).
    async fn read_group_object(&self, link: &GroupRowLink) -> Result<Option<GroupSigned>, Error>;

    /// Remove the projection row `link` names when it points at
    /// `attestation_id` (a retracted roster event). Writes nothing otherwise.
    async fn drop_group_projection_row(
        &self,
        link: GroupRowLink,
        attestation_id: &str,
    ) -> Result<(), Error>;

    /// Every SIGNED projection row of `table` (`authority_key_id` set), as
    /// the signed object it stores and the `attestation_id` it names; and
    /// every row on the attestation plane of the table's families.
    async fn read_group_plane(&self, table: GroupPlaneTable) -> Result<GroupPlaneRead, Error>;
}

/// [`GroupPlaneStore::read_group_plane`]'s answer.
#[derive(Debug, Clone, Default)]
pub(crate) struct GroupPlaneRead {
    /// The live table's signed rows.
    pub(crate) live: Vec<(GroupSigned, Option<String>)>,
    /// The plane's rows of the table's families.
    pub(crate) rows: Vec<Attestation>,
}

/// What [`sync_group_row`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupRowSync {
    /// The projection row points at its object's row.
    Linked,
    /// The stored object has no row (unsigned or Ed25519-only); the pointer
    /// is cleared.
    WithoutRow,
    /// No projection row is held under the link.
    NotHeld,
}

tokio::task_local! {
    /// v61 S2 — set while [`apply_group_plane_row`] hands a REPLICATED roster
    /// event to its typed door. The typed doors serve both the local write and
    /// the replicated apply through one trait method; a gate that binds only
    /// the local door ([`applying_replicated_group_row`]) reads this.
    static REPLICATED_GROUP_ROW: ();
}

/// v61 S2 — is the current task applying a replicated group-plane row
/// ([`GroupRowDoor::Replicated`])? `false` on every local write.
#[must_use]
pub(crate) fn applying_replicated_group_row() -> bool {
    REPLICATED_GROUP_ROW.try_with(|()| ()).is_ok()
}

/// v62.0.0 (wave T1) — run `fut` as a REPLICATED group-plane row's typed
/// door ([`applying_replicated_group_row`] reads `true`): the edition-2
/// door's replicated statement (`edition2::group`) skips the gates that bind
/// only the local door, exactly as [`apply_group_plane_row`] does.
pub(crate) async fn as_replicated_group_row<T>(fut: impl std::future::Future<Output = T>) -> T {
    REPLICATED_GROUP_ROW.scope((), fut).await
}

/// Which door a group-plane row arrived through: a community record's door
/// decides on it whether the CC 3.2 infrastructure gate runs (#931).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupRowDoor {
    /// The local write path (`put_attestation`, authored here).
    Local,
    /// The replicated path (`apply_replicated_attestation`, a sync).
    Replicated,
}

/// What [`apply_group_plane_row`] did with a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupPlaneApplied {
    /// The object landed (its row with it).
    Changed,
    /// This node already holds exactly this row.
    Unchanged,
    /// v61.3.0 (CIRISPersist#1252) — this node holds the same act (the same
    /// event, the same quorum key) under another row: a different sufficient
    /// subset of its cosignatures, or other randomised signature bytes.
    /// Nothing was written but the alias.
    HeldEquivalent,
    /// Well-formed, not applied; the held state is untouched. The token is
    /// the typed door's own refusal reason.
    Refused(&'static str),
}

/// v61 (CIRISPersist#991) — the reason a row naming a group-plane dimension
/// outside the group-plane door carries ([`check_generic_row_dimension`]).
pub const GROUP_PLANE_ROW_SHAPE_REASON: &str = "group_plane_row_shape";

/// v61 (CIRISPersist#991) — **a group-plane dimension is admitted only as a
/// minted `scores` row through its door.** The generic attestation plan asks
/// this of every row's `dimension`: a `delegates_to` or any other type naming
/// `group:roster:v1` or a `membership:{widening,removal,resignation}:v1`
/// dimension is refused (the latch these dimensions were held behind until
/// the door existed). A structural retraction (`withdraws`, `recants`) may
/// name its target's dimension; its authority is
/// [`check_cosigned_withdraws`]'s.
///
/// # Errors
///
/// [`Error::DimensionRejected`] with [`GROUP_PLANE_ROW_SHAPE_REASON`].
pub fn check_generic_row_dimension(attestation_type: &str, dimension: &str) -> Result<(), Error> {
    if GroupPlaneFamily::of_dimension(dimension).is_none()
        || attestation_type == attestation_type::WITHDRAWS
        || attestation_type == attestation_type::RECANTS
    {
        return Ok(());
    }
    Err(Error::DimensionRejected {
        dimension: dimension.to_owned(),
        reason: GROUP_PLANE_ROW_SHAPE_REASON,
    })
}

/// v61 (CIRISPersist#991, CC 2.4, CC 3.1.3) — the refusal of a `withdraws`
/// naming a FAMILY's `group:roster:v1` row. A family dissolves by its own
/// quorum-proved terminal amendment (`dissolved_at`, CIRISPersist#956), so a
/// retraction of its record is refused by name, never admitted inert.
///
/// v61 S2 (CIRISPersist#1143; CC rc14 4.4.3.2.8) — a COMMUNITY's (or an
/// affiliation's) record is different: "dissolution of either kind is the
/// `withdraws` of its record", cosigned under the group's protocol
/// ([`community_dissolved_at`]).
pub const GROUP_RECORD_WITHDRAWS_REFUSED: &str = "group_record_withdraws_refused";

/// v61 S2 (CIRISPersist#1143; CC rc14 4.4.3.2.8, `CLM-affiliation-dissolution`)
/// — **when the community `community_key_id` was dissolved**: the earliest
/// signed instant of an ADMITTED cosigned `withdraws` of one of its
/// `group:roster:v1` rows (the cosign gate stamps
/// `withdraws_admission_rule`), or `None`. From that instant its seats lapse
/// (the authorized roster is empty), no new seat, removal or version is
/// admitted ([`Error::GroupDissolved`]), and the record and its custody rows
/// stand. A directory that cannot list targeted rows answers `None`.
///
/// # Errors
///
/// Directory reads.
pub async fn community_dissolved_at<D>(
    dir: &D,
    community_key_id: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, Error>
where
    D: super::FederationDirectory + ?Sized,
{
    let rows = dir
        .list_targeted_by_dimension_prefix(
            &[cohort_scope::COMMUNITY],
            community_key_id,
            GROUP_ROSTER_DIMENSION,
        )
        .await?;
    let mut at: Option<chrono::DateTime<chrono::Utc>> = None;
    for r in rows {
        match group_signed_of_row(&r)? {
            Some(GroupSigned::Community(c)) if c.community.community_key_id == community_key_id => {
            }
            _ => continue,
        }
        for w in dir.list_attestations_referencing(&r.attestation_id).await? {
            if w.attestation_type == attestation_type::WITHDRAWS
                && w.withdraws_admission_rule.is_some()
            {
                at = Some(at.map_or(w.asserted_at, |a| a.min(w.asserted_at)));
            }
        }
    }
    Ok(at)
}

/// Refuse a change to a dissolved community ([`Error::GroupDissolved`]).
///
/// # Errors
///
/// [`Error::GroupDissolved`]; directory reads.
pub async fn refuse_if_community_dissolved<D>(dir: &D, community_key_id: &str) -> Result<(), Error>
where
    D: super::FederationDirectory + ?Sized,
{
    // v62.0.0 (wave GC4; CC 2.7.3) — dissolution is read from OTHER rows
    // (the community's record rows and the cosigned `withdraws` naming
    // them): a change to a dissolved community is HELD
    // (`group_dissolved`), and re-folds when a row about the community
    // lands or is withdrawn.
    super::edition2::fold::reads(super::edition2::fold::Dep::key(community_key_id));
    match community_dissolved_at(dir, community_key_id).await? {
        Some(dissolved_at) => Err(super::edition2::fold::hold(
            super::edition2::fold::reason::GROUP_DISSOLVED,
            Error::GroupDissolved {
                group_key_id: community_key_id.to_owned(),
                dissolved_at,
            },
        )),
        None => Ok(()),
    }
}

fn unknown_group(group: &str) -> Error {
    // v62.0.0 (wave GC4; CC 2.7.3) — the group is not held: the `withdraws`
    // WAITS for it (`link_unheld`; its key is already read above).
    super::edition2::fold::hold(
        super::edition2::fold::reason::LINK_UNHELD,
        Error::InvalidArgument(format!(
            "withdraws names a roster event of {group}, a group this node does not hold"
        )),
    )
}

/// The projection gate for one group table (`check_projection_rebuild`'s
/// group arm).
///
/// # Errors
///
/// The executor's read.
pub(crate) async fn projection_rebuild<D>(
    dir: &D,
    table: GroupPlaneTable,
) -> Result<super::silo_projection::ProjectionRebuild, Error>
where
    D: GroupPlaneStore + ?Sized,
{
    let read = dir.read_group_plane(table).await?;
    // A roster event retracted by an admitted `withdraws` is not projected.
    let mut rows = Vec::with_capacity(read.rows.len());
    for row in read.rows {
        let mut withdrawn = dir
            .list_attestations_referencing(&row.attestation_id)
            .await?
            .iter()
            .any(|w| w.attestation_type == attestation_type::WITHDRAWS);
        // v61.3.0 (CIRISPersist#1252) — a cosigned roster event retracted
        // under another id of its act (an alias, another subset's row).
        if !withdrawn {
            if let Some(signed) = group_signed_of_row(&row)? {
                withdrawn = super::cosign::act_retracted(dir, &signed, &row.attestation_id).await?;
            }
        }
        if !withdrawn {
            rows.push(row);
        }
    }
    Ok(group_projection_rebuild(table, read.live, &rows))
}

#[cfg(all(test, feature = "sqlite"))]
mod dissolution_witnesses {
    use super::*;
    use crate::federation::types::attestation_type::{SCORES, SUPERSEDES, WITHDRAWS};
    use crate::federation::witness_rows::attestation;
    use crate::store::test_backend::test_backend;
    use serde_json::json;

    fn record(key: &str) -> serde_json::Value {
        let signed: crate::federation::SignedCommunity = serde_json::from_value(json!({
            "community": {
                "community_key_id": key,
                "community_name": "n",
                "members": [],
                "founded_at": "2026-01-01T00:00:00Z",
                "consensus_protocol": "otherwise",
                "persist_row_hash": "",
            },
        }))
        .expect("a signed community");
        GroupSigned::Community(signed).object().expect("encodes")
    }

    /// A community's roster row, targeted at `target` (the envelope's alias)
    /// while its record names `record_key`.
    fn roster(id: &str, target: &str, record_key: &str) -> Attestation {
        let mut row = attestation(
            id,
            "gd-author",
            "gd-subject",
            SCORES,
            json!({
                "dimension": GROUP_ROSTER_DIMENSION,
                GROUP_KIND_MEMBER: "community",
                GROUP_RECORD_MEMBER: record(record_key),
                "community_key_id": target,
            }),
        );
        row.cohort_scope = "community".into();
        row
    }

    fn composer(id: &str, ty: &str, of: &str, at: &str, rule: Option<u8>) -> Attestation {
        let mut row = attestation(
            id,
            "gd-author",
            "gd-subject",
            ty,
            json!({
                "dimension": GROUP_ROSTER_DIMENSION,
                "references_attestation_id": of,
            }),
        );
        row.asserted_at = at.parse().unwrap();
        row.withdraws_admission_rule = rule;
        row
    }

    /// The planting fixture stores no admission rule: a composer an older
    /// build admitted under one gets it written back, as the door stamps it.
    fn plant(b: &crate::store::sqlite::SqliteBackend, row: Attestation) {
        let rule = row.withdraws_admission_rule;
        let id = row.attestation_id.clone();
        b.plant_attestation_below_the_door(row);
        if let Some(rule) = rule {
            b.conn_handle()
                .lock()
                .execute(
                    "UPDATE federation_attestations SET withdraws_admission_rule = ?2 \
                      WHERE attestation_id = ?1",
                    rusqlite::params![id, i64::from(rule)],
                )
                .unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_community_dissolves_at_the_earliest_rule_withdrawal_of_its_own_record() {
        let b = test_backend();
        assert_eq!(
            community_dissolved_at(&b, "gd-c").await.unwrap(),
            None,
            "nothing held"
        );
        refuse_if_community_dissolved(&b, "gd-c")
            .await
            .expect("not dissolved");

        // The record row, and a record row targeted at the community that
        // carries another community's record.
        plant(&b, roster("gd-rec", "gd-c", "gd-c"));
        plant(&b, roster("gd-liar", "gd-c", "gd-other"));
        // Not dissolutions: a withdrawal without the rule, a supersede with one.
        plant(
            &b,
            composer("gd-w0", WITHDRAWS, "gd-rec", "2026-02-01T00:00:00Z", None),
        );
        plant(
            &b,
            composer(
                "gd-s1",
                SUPERSEDES,
                "gd-rec",
                "2026-02-02T00:00:00Z",
                Some(1),
            ),
        );
        assert_eq!(community_dissolved_at(&b, "gd-c").await.unwrap(), None);
        refuse_if_community_dissolved(&b, "gd-c")
            .await
            .expect("still not dissolved");

        // The record that is another community's, withdrawn: not this one's.
        plant(
            &b,
            composer(
                "gd-w-liar",
                WITHDRAWS,
                "gd-liar",
                "2026-03-01T00:00:00Z",
                Some(1),
            ),
        );
        assert_eq!(community_dissolved_at(&b, "gd-c").await.unwrap(), None);

        // Two dissolutions of its own record: the earliest.
        plant(
            &b,
            composer(
                "gd-w2",
                WITHDRAWS,
                "gd-rec",
                "2026-05-01T00:00:00Z",
                Some(1),
            ),
        );
        plant(
            &b,
            composer(
                "gd-w1",
                WITHDRAWS,
                "gd-rec",
                "2026-04-01T00:00:00Z",
                Some(1),
            ),
        );
        let at = community_dissolved_at(&b, "gd-c").await.unwrap();
        assert_eq!(at, Some("2026-04-01T00:00:00Z".parse().unwrap()));
        match refuse_if_community_dissolved(&b, "gd-c").await {
            Err(Error::GroupDissolved {
                group_key_id,
                dissolved_at,
            }) => {
                assert_eq!(group_key_id, "gd-c");
                assert_eq!(Some(dissolved_at), at);
            }
            other => panic!("a dissolved community refuses a change: {other:?}"),
        }
        assert_eq!(
            community_dissolved_at(&b, "gd-elsewhere").await.unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod group_row_witnesses {
    use super::*;
    use crate::federation::types::attestation_type::{DELEGATES_TO, RECANTS, SCORES, WITHDRAWS};
    use crate::federation::witness_rows::attestation;
    use serde_json::json;

    const T: &str = "2026-06-01T00:00:00Z";

    fn cosig(who: &str) -> serde_json::Value {
        json!({"authority_key_id": who, "scrub_signature_classical": "cs"})
    }

    fn signed(v: serde_json::Value) -> serde_json::Value {
        let mut v = v;
        v["authority_key_id"] = json!("pw-authority");
        v["scrub_signature_classical"] = json!("sig");
        v["cosignatures"] = json!([cosig("pw-co")]);
        v
    }

    fn family(key: &str) -> GroupSigned {
        GroupSigned::Family(
            serde_json::from_value(signed(json!({"family": {
                "family_key_id": key, "family_name": "n", "members": [],
                "founded_at": T, "consensus_protocol": "otherwise", "persist_row_hash": "",
            }})))
            .expect("a family"),
        )
    }

    fn community(key: &str) -> GroupSigned {
        GroupSigned::Community(
            serde_json::from_value(signed(json!({"community": {
                "community_key_id": key, "community_name": "n", "members": [],
                "founded_at": T, "consensus_protocol": "otherwise", "persist_row_hash": "",
            }})))
            .expect("a community"),
        )
    }

    fn revocation(removed: &str, authority: &str) -> (GroupSigned, GroupSigned) {
        let mut f = signed(json!({"family_membership_revocation": {
            "family_key_id": "pw-fam", "removed_identity_key_id": removed,
            "removed_at": T, "effective_at": T, "persist_row_hash": "",
        }}));
        f["authority_key_id"] = json!(authority);
        let mut c = signed(json!({"community_membership_revocation": {
            "community_key_id": "pw-com", "removed_identity_key_id": removed,
            "removed_at": T, "effective_at": T, "persist_row_hash": "",
        }}));
        c["authority_key_id"] = json!(authority);
        (
            GroupSigned::FamilyRevocation(serde_json::from_value(f).unwrap()),
            GroupSigned::CommunityRevocation(serde_json::from_value(c).unwrap()),
        )
    }

    fn widening() -> (GroupSigned, GroupSigned) {
        let f = signed(json!({"family_membership_widening": {
            "family_key_id": "pw-fam", "member_key_id": "pw-new",
            "joined_at": T, "effective_at": T, "persist_row_hash": "",
        }}));
        let c = signed(json!({"community_membership_widening": {
            "community_key_id": "pw-com", "member_key_id": "pw-new",
            "joined_at": T, "effective_at": T, "persist_row_hash": "",
        }}));
        (
            GroupSigned::FamilyWidening(serde_json::from_value(f).unwrap()),
            GroupSigned::CommunityWidening(serde_json::from_value(c).unwrap()),
        )
    }

    #[test]
    fn a_kind_names_its_placement_and_its_target_member() {
        assert_eq!(GroupKind::Family.as_str(), "family");
        assert_eq!(GroupKind::Community.as_str(), "community");
        assert_eq!(GroupKind::Family.target_member(), "family_key_id");
        assert_eq!(GroupKind::Community.target_member(), "community_key_id");
        assert_eq!(GroupKind::of_str("family"), Some(GroupKind::Family));
        assert_eq!(GroupKind::of_str("community"), Some(GroupKind::Community));
        assert_eq!(GroupKind::of_str("affiliations"), None);
        assert_eq!(GroupKind::of_str(""), None);
    }

    #[test]
    fn each_family_has_its_own_dimension_and_member() {
        use std::collections::BTreeSet;
        let want = [
            (
                GroupPlaneFamily::Roster,
                GROUP_ROSTER_DIMENSION,
                GROUP_RECORD_MEMBER,
            ),
            (
                GroupPlaneFamily::Widening,
                MEMBERSHIP_WIDENING_DIMENSION,
                WIDENING_MEMBER,
            ),
            (
                GroupPlaneFamily::Removal,
                MEMBERSHIP_REMOVAL_DIMENSION,
                REVOCATION_MEMBER,
            ),
            (
                GroupPlaneFamily::Resignation,
                MEMBERSHIP_RESIGNATION_DIMENSION,
                REVOCATION_MEMBER,
            ),
        ];
        for (f, dimension, member) in want {
            assert_eq!(f.dimension(), dimension);
            assert_eq!(f.member(), member);
            assert_eq!(GroupPlaneFamily::of_dimension(dimension), Some(f));
            assert!(!dimension.is_empty() && !member.is_empty());
        }
        let dims: BTreeSet<&str> = want.iter().map(|w| w.1).collect();
        assert_eq!(dims.len(), 4);
        assert_eq!(GroupPlaneFamily::of_dimension("group:other:v1"), None);
        assert_eq!(GroupPlaneFamily::of_dimension(""), None);
    }

    #[test]
    fn a_row_is_of_a_family_only_as_a_scores_row_on_its_dimension() {
        let env = json!({ "dimension": GROUP_ROSTER_DIMENSION });
        let scores = attestation("pw-r", "a", "s", SCORES, env.clone());
        assert_eq!(
            GroupPlaneFamily::of_row(&scores),
            Some(GroupPlaneFamily::Roster)
        );
        assert!(is_group_plane_row(&scores));
        let delegates = attestation("pw-r", "a", "s", DELEGATES_TO, env);
        assert_eq!(GroupPlaneFamily::of_row(&delegates), None);
        assert!(!is_group_plane_row(&delegates));
        let other = attestation("pw-r", "a", "s", SCORES, json!({"dimension": "x:v1"}));
        assert!(!is_group_plane_row(&other));
    }

    #[test]
    fn a_projection_names_its_table_and_a_table_its_projection() {
        for t in GroupPlaneTable::ALL {
            assert_eq!(GroupPlaneTable::of_projection(t.projection()), Some(t));
        }
        let unrelated = crate::federation::silo_projection::SiloProjection::ALL
            .into_iter()
            .find(|p| GroupPlaneTable::ALL.iter().all(|t| t.projection() != *p));
        if let Some(p) = unrelated {
            assert_eq!(GroupPlaneTable::of_projection(p), None);
        }
    }

    #[test]
    fn a_signed_object_names_its_group_signer_cosigners_and_kind() {
        let (f_rev, c_rev) = revocation("pw-gone", "pw-authority");
        let (f_wid, c_wid) = widening();
        let all = [
            (family("pw-fam"), "pw-fam", GroupKind::Family, None),
            (community("pw-com"), "pw-com", GroupKind::Community, None),
            (f_rev, "pw-fam", GroupKind::Family, Some("pw-gone")),
            (c_rev, "pw-com", GroupKind::Community, Some("pw-gone")),
            (f_wid, "pw-fam", GroupKind::Family, Some("pw-new")),
            (c_wid, "pw-com", GroupKind::Community, Some("pw-new")),
        ];
        for (s, group, kind, member) in &all {
            assert_eq!(s.group_key_id(), *group);
            assert_eq!(s.kind(), *kind);
            assert_eq!(s.member_key_id(), *member);
            assert_eq!(s.authority_key_id(), "pw-authority");
            assert_eq!(s.cosignatures().len(), 1);
            assert_eq!(s.cosignatures()[0].authority_key_id, "pw-co");
            let link = s.link();
            assert_eq!(link.group_key_id, *group);
            assert_eq!(link.member_key_id.as_deref(), *member);
            assert_eq!(link.table, s.table());
            assert_eq!(link.effective_at.is_some(), member.is_some());
            let stripped = s.with_cosignatures(Vec::new());
            assert!(stripped.cosignatures().is_empty());
            assert_eq!(s.cosignatures().len(), 1, "the original keeps its own");
        }
    }

    #[test]
    fn a_revocation_by_the_removed_member_is_a_resignation_and_any_other_a_removal() {
        let (f_self, c_self) = revocation("pw-gone", "pw-gone");
        let (f_other, c_other) = revocation("pw-gone", "pw-steward");
        assert_eq!(f_self.family(), GroupPlaneFamily::Resignation);
        assert_eq!(c_self.family(), GroupPlaneFamily::Resignation);
        assert_eq!(f_other.family(), GroupPlaneFamily::Removal);
        assert_eq!(c_other.family(), GroupPlaneFamily::Removal);
        assert_eq!(family("a").family(), GroupPlaneFamily::Roster);
        assert_eq!(community("a").family(), GroupPlaneFamily::Roster);
        let (f_wid, c_wid) = widening();
        assert_eq!(f_wid.family(), GroupPlaneFamily::Widening);
        assert_eq!(c_wid.family(), GroupPlaneFamily::Widening);
        assert!(family("a").plane_signing_envelope().is_none());
        assert!(f_wid.plane_signing_envelope().is_some());
    }

    #[test]
    fn two_objects_are_the_same_at_the_substrates_resolution() {
        let a = family("pw-fam");
        assert!(a.same_object_at_substrate(&a.clone()));
        assert!(!a.same_object_at_substrate(&family("pw-other")));
        assert!(!a.same_object_at_substrate(&community("pw-fam")));
        let mut nanos = a.clone();
        if let GroupSigned::Family(f) = &mut nanos {
            f.family.founded_at = "2026-06-01T00:00:00.000000007Z".parse().unwrap();
        }
        let mut base = a.clone();
        if let GroupSigned::Family(f) = &mut base {
            f.family.founded_at = "2026-06-01T00:00:00Z".parse().unwrap();
        }
        assert!(
            base.same_object_at_substrate(&nanos),
            "below a microsecond is not a difference"
        );
    }

    fn row_of(signed: &GroupSigned, kind: &str, id: &str) -> Attestation {
        let mut env = json!({ "dimension": signed.family().dimension() });
        env[GROUP_KIND_MEMBER] = json!(kind);
        env[signed.family().member()] = signed.object().unwrap();
        env[signed.kind().target_member()] = json!(signed.group_key_id());
        let mut row = attestation(id, "pw-authority", "pw-subject", SCORES, env);
        row.cohort_scope = kind.to_owned();
        row
    }

    #[test]
    fn a_rows_kind_is_its_envelopes_when_the_placement_agrees() {
        let c = community("pw-com");
        let good = row_of(&c, "community", "pw-r1");
        assert_eq!(row_kind(&good), Some(GroupKind::Community));
        let mut misplaced = good.clone();
        misplaced.cohort_scope = "family".into();
        assert_eq!(row_kind(&misplaced), None);
        let mut unknown = good.clone();
        unknown.attestation_envelope[GROUP_KIND_MEMBER] = json!("affiliations");
        assert_eq!(row_kind(&unknown), None);
        let mut absent = good;
        absent
            .attestation_envelope
            .as_object_mut()
            .unwrap()
            .remove(GROUP_KIND_MEMBER);
        assert_eq!(row_kind(&absent), None);
    }

    #[test]
    fn a_group_plane_row_reads_back_its_signed_object() {
        let c = community("pw-com");
        let row = row_of(&c, "community", "pw-r1");
        let got = group_signed_of_row(&row).unwrap().expect("a group row");
        assert_eq!(got.group_key_id(), "pw-com");
        assert!(got.same_object_at_substrate(&c));
        let plain = attestation("pw-x", "a", "s", SCORES, json!({"dimension": "x:v1"}));
        assert!(group_signed_of_row(&plain).unwrap().is_none());
        let mut unreadable = row;
        unreadable
            .attestation_envelope
            .as_object_mut()
            .unwrap()
            .remove(GROUP_KIND_MEMBER);
        assert!(group_signed_of_row(&unreadable).is_err());
    }

    #[test]
    fn a_group_row_is_what_its_own_object_plans_to() {
        let offered = row_of(&community("pw-com"), "community", "pw-r1");
        let mut canonical = offered.clone();
        crate::federation::canonical_at_rest::canonicalize_in_place(
            &mut canonical.attestation_envelope,
        )
        .unwrap();
        let hash = crate::federation::types::compute_persist_row_hash(&canonical).unwrap();
        let mut planned = offered.clone();
        planned.persist_row_hash = hash.clone();
        check_canonical_group_row(&offered, &planned).expect("the planned row");

        let mut other_hash = planned.clone();
        other_hash.persist_row_hash = format!("{hash}0");
        assert!(
            check_canonical_group_row(&offered, &other_hash).is_err(),
            "another hash"
        );
        let mut other_id = planned.clone();
        other_id.attestation_id = "pw-r2".into();
        assert!(
            check_canonical_group_row(&offered, &other_id).is_err(),
            "another id"
        );
        let mut neither = other_id;
        neither.persist_row_hash = "x".into();
        assert!(check_canonical_group_row(&offered, &neither).is_err());
    }

    #[test]
    fn a_projection_row_renders_its_object_and_the_row_it_names() {
        let c = community("pw-com");
        let named = render_group_projection(&c, Some("pw-att"));
        assert!(named.contains("\"attestation_id\":\"pw-att\""), "{named}");
        assert!(named.contains("pw-com"));
        let unnamed = render_group_projection(&c, None);
        assert!(unnamed.contains("\"attestation_id\":null"), "{unnamed}");
        assert_ne!(named, unnamed);
        assert_ne!(
            named,
            render_group_projection(&community("pw-other"), Some("pw-att"))
        );
        assert!(!named.is_empty());
    }

    #[test]
    fn the_rebuild_compares_the_live_table_with_the_rows_of_its_own_table() {
        let fam = family("pw-fam");
        let com = community("pw-com");
        let rows = [
            row_of(&fam, "family", "pw-rf"),
            row_of(&com, "community", "pw-rc"),
        ];
        let live = vec![
            (fam.clone(), Some("pw-rf".to_owned())),
            (com.clone(), Some("pw-rc".to_owned())),
        ];
        let families = group_projection_rebuild(GroupPlaneTable::Families, live.clone(), &rows);
        assert_eq!(families.live.len(), 1);
        assert_eq!(
            families.live, families.rebuilt,
            "a held record with its row"
        );
        let communities =
            group_projection_rebuild(GroupPlaneTable::Communities, live.clone(), &rows);
        assert_eq!(communities.live, communities.rebuilt);
        assert_ne!(families.live, communities.live);
        // Another table sees neither.
        let none = group_projection_rebuild(GroupPlaneTable::FamilyWidenings, live.clone(), &rows);
        assert!(none.live.is_empty() && none.rebuilt.is_empty());
        // A record whose row is missing, or whose row names another id, differs.
        let lonely = group_projection_rebuild(GroupPlaneTable::Families, live.clone(), &[]);
        assert_eq!((lonely.live.len(), lonely.rebuilt.len()), (1, 0));
        let renamed = vec![(fam, Some("pw-other".to_owned()))];
        let differs = group_projection_rebuild(GroupPlaneTable::Families, renamed, &rows[..1]);
        assert_ne!(differs.live, differs.rebuilt);
        // Unreadable rows rebuild nothing.
        let mut broken = rows[0].clone();
        broken
            .attestation_envelope
            .as_object_mut()
            .unwrap()
            .remove(GROUP_KIND_MEMBER);
        assert!(
            group_projection_rebuild(GroupPlaneTable::Families, Vec::new(), &[broken])
                .rebuilt
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_replicated_apply_is_told_apart_from_a_local_write() {
        assert!(!applying_replicated_group_row());
        assert!(as_replicated_group_row(async { applying_replicated_group_row() }).await);
        assert!(!applying_replicated_group_row());
    }

    #[test]
    fn a_group_plane_dimension_is_admitted_only_as_a_minted_scores_row() {
        for d in [
            GROUP_ROSTER_DIMENSION,
            MEMBERSHIP_WIDENING_DIMENSION,
            MEMBERSHIP_REMOVAL_DIMENSION,
            MEMBERSHIP_RESIGNATION_DIMENSION,
        ] {
            check_generic_row_dimension(SCORES, d)
                .expect_err("scores is minted through the door, not generic");
            let e = check_generic_row_dimension(DELEGATES_TO, d).unwrap_err();
            assert!(
                matches!(
                    e,
                    Error::DimensionRejected {
                        reason: GROUP_PLANE_ROW_SHAPE_REASON,
                        ..
                    }
                ),
                "{e:?}"
            );
            check_generic_row_dimension(WITHDRAWS, d)
                .expect("a retraction names its target's dimension");
            check_generic_row_dimension(RECANTS, d).expect("a recant too");
        }
        check_generic_row_dimension(DELEGATES_TO, "other:v1").expect("not a group plane dimension");
        check_generic_row_dimension(SCORES, "other:v1").expect("not a group plane dimension");
    }

    #[test]
    fn a_family_names_where_its_consensus_is_declared() {
        assert_eq!(
            consensus_source_for(GROUP_ROSTER_DIMENSION),
            Some(ConsensusSource::Group)
        );
        assert_eq!(
            consensus_source_for(MEMBERSHIP_WIDENING_DIMENSION),
            Some(ConsensusSource::Group)
        );
        assert_eq!(
            consensus_source_for(MEMBERSHIP_REMOVAL_DIMENSION),
            Some(ConsensusSource::Group)
        );
        assert_eq!(
            consensus_source_for(MEMBERSHIP_RESIGNATION_DIMENSION),
            Some(ConsensusSource::Signer),
            "a resignation is the leaving member's own act"
        );
        assert_eq!(consensus_source_for("other:v1"), None);
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod rebuild_witnesses {
    use super::*;
    use crate::federation::types::attestation_type::{SCORES, WITHDRAWS};
    use crate::federation::witness_rows::attestation;
    use crate::store::test_backend::test_backend;
    use serde_json::json;

    fn community_row(id: &str, key: &str) -> Attestation {
        let signed: crate::federation::SignedCommunity = serde_json::from_value(json!({
            "community": {
                "community_key_id": key, "community_name": "n", "members": [],
                "founded_at": "2026-06-01T00:00:00Z", "consensus_protocol": "otherwise",
                "persist_row_hash": "",
            },
        }))
        .unwrap();
        let object = GroupSigned::Community(signed).object().unwrap();
        let mut row = attestation(
            id,
            "rb-author",
            "rb-subject",
            SCORES,
            json!({
                "dimension": GROUP_ROSTER_DIMENSION,
                GROUP_KIND_MEMBER: "community",
                GROUP_RECORD_MEMBER: object,
                "community_key_id": key,
            }),
        );
        row.cohort_scope = "community".into();
        row
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_retracted_roster_event_is_not_projected() {
        let b = test_backend();
        b.plant_attestation_below_the_door(community_row("rb-live", "rb-com-1"));
        b.plant_attestation_below_the_door(community_row("rb-gone", "rb-com-2"));
        let mut withdraw = attestation(
            "rb-w",
            "rb-author",
            "rb-subject",
            WITHDRAWS,
            json!({"dimension": GROUP_ROSTER_DIMENSION, "references_attestation_id": "rb-gone"}),
        );
        withdraw.cohort_scope = "community".into();
        b.plant_attestation_below_the_door(withdraw);
        let rebuilt = projection_rebuild(&b, GroupPlaneTable::Communities)
            .await
            .unwrap();
        assert!(rebuilt.live.is_empty());
        assert_eq!(
            rebuilt.rebuilt.len(),
            1,
            "only the roster event nothing retracted"
        );
        assert!(rebuilt.rebuilt[0].contains("rb-live") && rebuilt.rebuilt[0].contains("rb-com-1"));
        let families = projection_rebuild(&b, GroupPlaneTable::Families)
            .await
            .unwrap();
        assert!(families.rebuilt.is_empty());
    }
}
