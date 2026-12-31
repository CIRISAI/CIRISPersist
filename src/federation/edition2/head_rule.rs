//! v62.0.0 (HEAD-1; CC 2.4.1.1 "The end of a standing", CC 2.7.8) — **the
//! head rule**: which head (`refs.head`) a row names, and the one resolver
//! that finds it.
//!
//! *An act names its head.* A row signed in exercise of a standing names the
//! head it is at: for a seat in a room or a family, the roster version; for a
//! grant from a root (and an accord holder's act), the bundle in force; for an
//! owner binding, the binding row; for a delegation outside a room, the
//! `delegates_to` row. A row exercising no standing names none (CC 2.4.1.1).
//!
//! Three layers, each one function:
//!
//! - [`names_head`] — the family model's `names_head` column (Constitution
//!   rc22 commit [`NAMES_HEAD_SOURCE_COMMIT`], 76c4550), one value per family
//!   in [`NAMES_HEAD_TABLE`]. **When the one family table carries the column
//!   (`namespace::family_table`, FS-step1), this body becomes one line:**
//!   `FamilyTable::get().names_head(family_id, leaf).map(..)`, and the table
//!   constant here is deleted. Nothing else reads the constant.
//! - [`head_kind`] — pure: the column, the row's placement and the signer's
//!   capacity give the KIND of head ([`HeadKind`]). The producer and the door
//!   both ask it, so they cannot disagree on whether a row names a head.
//! - [`resolve`] — the producer's read of the actual row for a kind: the
//!   roster version the node holds for the room or family, the bundle in
//!   force, the counted owner's binding row, the signer's live `delegates_to`
//!   (the lowest row id when several). [`state_head`] joins it into a
//!   payload's `refs`, never replacing a head the payload already names.
//!
//! Kernel's cautions (FREEZE, "KERNEL: NO pin move"): nothing here routes
//! through `head::View` `counts_at` / `carried`, nor `seat::exercised_stands`.
//! No instant decides anything here.

use std::collections::HashMap;
use std::sync::OnceLock;

use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match;

use super::names::{names_of, single, RowId};
use crate::federation::types::{attestation_type, cohort_scope, identity_type};
use crate::federation::{Error, FederationDirectory};

/// The Constitution commit whose `manifests/family_model.json` `names_head`
/// column [`NAMES_HEAD_TABLE`] copies (rc22, "The family model says which
/// head a row of each family names"; file sha256 `c501487e…74705805`).
pub const NAMES_HEAD_SOURCE_COMMIT: &str = "76c45508774855571ae384a02f794bc878d0e142";

/// The family model's `names_head` vocabulary (CC 2.4.1.1, CC 2.7.8). The
/// variant names are FS-step1's (`namespace::family_table::NamesHead`), so the
/// swap to the table read is a rename of the import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamesHead {
    /// Placed only at a room's or a family's scope: names that roster's
    /// version.
    Roster,
    /// Signed under a seat, a grant or a binding outside any roster: names
    /// the record that seats the signer.
    Standing,
    /// A row of its signer's own, exercising no conferred standing.
    NoHead,
    /// Placed at several scopes: the roster's version at a room or family;
    /// at self none, unless its signer signs as someone's node, agent or
    /// delegate, and then that binding or delegation.
    ByPlacement,
}

use self::NamesHead::{ByPlacement, NoHead, Roster, Standing};

/// Constitution 76c4550's `names_head` column, one row per family (190), by
/// the family's prefix as the model spells it. `None` is the model's `null`:
/// "the placement cell is unread" (eleven families, open: Constitution has
/// them to rule). Generated from the column, not typed by hand.
pub const NAMES_HEAD_TABLE: &[(&str, Option<NamesHead>)] = &[
    ("accord:*", Some(ByPlacement)),
    ("accord:human_dignity", Some(ByPlacement)),
    ("accord:invoke:constitutional:{halt_id}", Some(ByPlacement)),
    ("accord:invoke:drill:{drill_id}", Some(ByPlacement)),
    ("accord:invoke:notify:{notify_id}", Some(ByPlacement)),
    ("accord:lifecycle", Some(ByPlacement)),
    ("accord:lifecycle:{kind}", Some(ByPlacement)),
    ("act:ack", None),
    ("activity_tier:{period}", Some(ByPlacement)),
    ("admission:unit", None),
    ("age_assurance:{level}:{band}:{version}", Some(ByPlacement)),
    ("age_self_declared:band:{band}:{version}", Some(ByPlacement)),
    ("agent_files:{kind}:{platform_or_target}", Some(ByPlacement)),
    ("approach:{goal_id}", Some(ByPlacement)),
    ("archive_release:{basis}", None),
    ("attestation:agent_integrity", Some(ByPlacement)),
    ("attestation:hardware_rooted", Some(ByPlacement)),
    ("attestation:license_validity", Some(ByPlacement)),
    ("attestation:registry_consensus", Some(NoHead)),
    ("attestation:self_verify", Some(ByPlacement)),
    ("audio:*", Some(ByPlacement)),
    ("audit_chain:hash_continuity", Some(ByPlacement)),
    ("autonomy:{aspect}", Some(ByPlacement)),
    ("ballot:moderator", Some(Roster)),
    ("ballot:moderator_acceptance", Some(Roster)),
    ("ballot:tally:{poll_id}", Some(Roster)),
    ("benchmark:he300:{category}:{version}", Some(ByPlacement)),
    ("beneficence:{aspect}", Some(ByPlacement)),
    ("blog:*", Some(ByPlacement)),
    ("bond_posted:{currency}", Some(ByPlacement)),
    ("build:registered:{target}", Some(ByPlacement)),
    ("capacity:composite", Some(ByPlacement)),
    ("capacity:relay_delivery", Some(ByPlacement)),
    ("capacity:{factor}", Some(ByPlacement)),
    (
        "capacity_assurance:reversible_excluded:{domain}:{version}",
        Some(ByPlacement),
    ),
    (
        "capacity_assurance:reversible_pending:{domain}:{version}",
        Some(ByPlacement),
    ),
    (
        "capacity_assurance:{level}:{domain}:{band}:{version}",
        Some(ByPlacement),
    ),
    ("census:composite:{class}", Some(Standing)),
    ("census:expected_active", Some(Roster)),
    ("census:member:partial", Some(Roster)),
    ("census:member:share", Some(Standing)),
    ("census:partial:{class}", Some(Standing)),
    ("census:share:{class}", Some(NoHead)),
    ("cert_validity:{authority}", Some(ByPlacement)),
    ("chat:*", Some(ByPlacement)),
    ("coherence_standing:{cohort}", Some(ByPlacement)),
    ("collection:{kind}", Some(ByPlacement)),
    (
        "commitment_fulfillment:{prior_contribution_id}",
        Some(ByPlacement),
    ),
    ("community:listing", Some(Standing)),
    ("config:{scope}", Some(ByPlacement)),
    ("conscience:coherence", Some(ByPlacement)),
    ("conscience:entropy", Some(ByPlacement)),
    ("conscience:epistemic_humility", Some(ByPlacement)),
    ("conscience:optimization_veto", Some(ByPlacement)),
    ("consent:community_trust", Some(ByPlacement)),
    ("consent:decay:{stage}", Some(ByPlacement)),
    ("consent:deletion_complete", Some(ByPlacement)),
    ("consent:deletion_sla:{days}", Some(ByPlacement)),
    ("consent:partnership_accept", Some(ByPlacement)),
    ("consent:partnership_grant", Some(ByPlacement)),
    ("consent:replication:{version}", Some(ByPlacement)),
    ("consent:scope:{kind}", Some(ByPlacement)),
    ("consent:state:{stance}", Some(ByPlacement)),
    ("consent:stream:{kind}", Some(ByPlacement)),
    ("consent:{kind}", Some(ByPlacement)),
    ("content_class:{class}", Some(ByPlacement)),
    ("content_rating:{scheme}:{rating}", Some(ByPlacement)),
    ("contribution:{subject_kind}", None),
    ("corpus_health:n_eff_measurable", Some(ByPlacement)),
    ("cosign:{state}", Some(Roster)),
    ("credits:{domain}:{language}:{subject}", Some(ByPlacement)),
    ("custody:{kind}", Some(NoHead)),
    ("cw_class:{class}", Some(ByPlacement)),
    ("deferral:request", Some(ByPlacement)),
    ("deferral:response:{outcome}", Some(ByPlacement)),
    ("delivery:{class}", Some(ByPlacement)),
    ("delivery_receipt:{stream_id}", Some(ByPlacement)),
    ("detection:correlated_action:{axis}", Some(ByPlacement)),
    (
        "detection:distributive:access:{resource_type}",
        Some(ByPlacement),
    ),
    ("detection:hash_chain_integrity", Some(ByPlacement)),
    ("detection:intra_agent_consistency", Some(ByPlacement)),
    ("detection:{detector}", Some(ByPlacement)),
    ("device:label", Some(Standing)),
    ("dma:csdma:*", Some(ByPlacement)),
    ("dma:dsdma:{domain}:*", Some(ByPlacement)),
    ("dma:idma:*", Some(ByPlacement)),
    ("dma:pdma:*", Some(ByPlacement)),
    ("duty:{kind}", Some(NoHead)),
    ("encyclopedia:*", Some(ByPlacement)),
    ("event:attendance", Some(ByPlacement)),
    ("event:lifecycle:{state}", Some(ByPlacement)),
    ("event:rsvp_count", Some(ByPlacement)),
    ("evidence:{suite}:{kind}:{cell}:{prefix}", Some(Standing)),
    ("expertise:{domain}:{language}", Some(ByPlacement)),
    ("federation_directory:replication_lag", Some(ByPlacement)),
    ("fidelity:explainability_sla:{tier}", Some(ByPlacement)),
    ("fidelity:{aspect}", Some(ByPlacement)),
    ("file:{version}", Some(ByPlacement)),
    ("film:*", Some(ByPlacement)),
    ("goal:{scale}", Some(ByPlacement)),
    ("group:roster", Some(Roster)),
    ("hard_case:{kind}", Some(ByPlacement)),
    ("hardware_custody:{platform}", Some(ByPlacement)),
    ("health:liveness:{version}", Some(ByPlacement)),
    (
        "identity:canonical_binding:{canonical_hash}",
        Some(ByPlacement),
    ),
    ("identity:occurrence", Some(NoHead)),
    ("identity:occurrence_revocation", Some(NoHead)),
    ("identity_amendment", Some(ByPlacement)),
    ("identity_continuity:relational_anchor", Some(ByPlacement)),
    ("image:*", Some(ByPlacement)),
    ("integrity:{aspect}", Some(ByPlacement)),
    ("judge_model:verdict:{model_id}", Some(ByPlacement)),
    ("justice:{aspect}", Some(ByPlacement)),
    ("key:record", Some(NoHead)),
    ("key:revocation", Some(NoHead)),
    ("key_boundary:{scope}", Some(ByPlacement)),
    ("key_grant:{axis}", Some(Standing)),
    ("lawful_order:release", None),
    ("ledger:checkpoint:{unit}:{version}", Some(ByPlacement)),
    ("ledger:head:{unit}:{version}", Some(ByPlacement)),
    ("ledger:promotion:{version}", Some(ByPlacement)),
    ("licensure:{authority_id}", Some(ByPlacement)),
    ("lineage_witness:{stage}", Some(ByPlacement)),
    ("locality:decision:{scale}", Some(ByPlacement)),
    ("location_proof:{version}", None),
    ("manifold_conformity:{cohort}", Some(ByPlacement)),
    ("membership:{stage}", Some(Roster)),
    ("mesh_config:{key}", Some(ByPlacement)),
    ("method:{approach_id}:{substrate_rung}", Some(ByPlacement)),
    ("model_3d:*", Some(ByPlacement)),
    ("moderation:{allegation_type}", Some(ByPlacement)),
    (
        "moderation_track_record:{community_key_id}",
        Some(ByPlacement),
    ),
    (
        "multilateral_participation:{forum}:{kind}",
        Some(ByPlacement),
    ),
    ("need:{domain}:{kind}", Some(NoHead)),
    ("news:*", Some(ByPlacement)),
    ("non_maleficence:{aspect}", Some(ByPlacement)),
    ("objection:{state}", Some(ByPlacement)),
    ("observation:access_assumption", Some(ByPlacement)),
    ("observation:reachability", Some(ByPlacement)),
    // Registered at rc24, after the commit above: the cell of the vendored family
    // model. Asked by `ask::produce::result_observation`.
    ("observation:result:{kind}", Some(ByPlacement)),
    (
        "ownership:{relation}:{target_kind}:{version}",
        Some(Standing),
    ),
    ("partner_role:{role}", Some(ByPlacement)),
    ("peer_reachability:{network}", Some(ByPlacement)),
    ("preserve_request", None),
    ("preserve_response", None),
    ("progress_measure:{method_id}", Some(ByPlacement)),
    ("prohibited:{category}", Some(ByPlacement)),
    ("provenance:build_manifest:{target}", Some(NoHead)),
    (
        "provenance:build_manifest:{target}:locale:{lang_code}",
        Some(ByPlacement),
    ),
    ("provenance:file_manifest:{target}", Some(NoHead)),
    ("provenance:skill_import:{source}", Some(ByPlacement)),
    ("provenance:slsa:{level}", Some(ByPlacement)),
    ("quarantine:{state}", Some(ByPlacement)),
    ("ratchet:flag:coordinated_voting_cluster", Some(ByPlacement)),
    ("ratchet:flag:counter_rii:{layer}", Some(ByPlacement)),
    ("ratchet:flag:density_anomaly", Some(ByPlacement)),
    (
        "ratchet:flag:expertise_attestation_anomaly",
        Some(ByPlacement),
    ),
    ("ratchet:flag:harassment_pattern", Some(ByPlacement)),
    ("ratchet:flag:out_of_distribution_voting", Some(ByPlacement)),
    ("reconsideration:{grounds}", Some(ByPlacement)),
    ("regime:{artifact}:{version}", Some(ByPlacement)),
    ("rendezvous:route", Some(NoHead)),
    ("retirement:{state}", None),
    ("revocation:{entity_type}:{reason}", Some(ByPlacement)),
    ("rollback_detected:{revision_field}", Some(ByPlacement)),
    ("seed_holder_voting_alignment:{cell}", Some(ByPlacement)),
    ("self:delegates_to", Some(ByPlacement)),
    ("self:delegates_to:agent_occurrence", Some(ByPlacement)),
    ("session:{kind}", Some(ByPlacement)),
    ("settlement:*", Some(ByPlacement)),
    ("slashing:{outcome}", Some(ByPlacement)),
    ("stream:head", None),
    ("system:*", Some(ByPlacement)),
    ("takedown_notice:{basis}", Some(ByPlacement)),
    ("testimonial_witness:{kind}", Some(NoHead)),
    ("topical_relation:{kind}", Some(ByPlacement)),
    ("trace:{form}:{version}", Some(ByPlacement)),
    ("trace_summary:{kind}", Some(ByPlacement)),
    ("transparency_log:consistency", Some(ByPlacement)),
    ("transparency_log:cosigned:{tree_size}", Some(ByPlacement)),
    ("transparency_log:inclusion", Some(ByPlacement)),
    ("transport:canonical_rebind", Some(ByPlacement)),
    ("transport:{kind}", Some(ByPlacement)),
    ("trust:blessing", None),
    ("trust:{job}:{version}", Some(ByPlacement)),
    ("truth_grounding:{subject}", Some(ByPlacement)),
    ("video:*", Some(ByPlacement)),
    ("vote:{contribution_id}", Some(ByPlacement)),
    ("wa_adjudication:{state}", Some(ByPlacement)),
    ("watchlist:{id}", Some(Roster)),
    ("weighted_aggregate:{contribution_id}", Some(ByPlacement)),
    ("witness_diversity:{contribution_id}", Some(ByPlacement)),
];

/// v62.0.0 (HEAD-4) — **the cells Constitution ruled by hand on 2026-11-22**
/// (P/FREEZE.md, "CONSTITUTION RULED names_head CELLS", into the next pre
/// tag), over [`NAMES_HEAD_TABLE`]: the cells it had doubted or left open.
/// They win over the 76c4550 column, and both go when the one family table
/// carries the tag's column. The two cells a leaf or the authorship selects
/// are read in [`head_kind`]: `trust:{job}:{version}` (accepts none, a
/// counted confers the bundle, charter none) and `admission:unit` (its own
/// payload rule, `payloads::check_admission_unit`). `ownership:*` is none
/// here; a binding naming an affiliation names that roster's version, which
/// its own door already requires (`admission::check_owner_binding_counted`).
/// The held-shut families stay open.
pub const RULED_CELLS: &[(&str, Option<NamesHead>)] = &[
    ("custody:{kind}", Some(Standing)),
    ("contribution:{subject_kind}", Some(Standing)),
    ("census:share:{class}", Some(Standing)),
    ("census:member:share", Some(Standing)),
    ("census:composite:{class}", Some(Standing)),
    ("census:partial:{class}", Some(Standing)),
    ("device:label", Some(NoHead)),
    ("ownership:{relation}:{target_kind}:{version}", Some(NoHead)),
    ("location_proof:{version}", Some(NoHead)),
    ("trust:{job}:{version}", Some(Standing)),
    ("trust:blessing", Some(Standing)),
    ("attestation:registry_consensus", Some(Roster)),
    ("community:listing", Some(Roster)),
    ("duty:{kind}", Some(ByPlacement)),
    ("act:ack", Some(ByPlacement)),
    ("stream:head", Some(ByPlacement)),
    ("key_grant:{axis}", Some(Standing)),
    ("admission:unit", Some(Roster)),
    // v62.0.0 (HEAD-6a; Constitution's ruling on the halt, relayed by
    // Verify, into CC 4.2.1.1) — a halt INVOCATION names no head: it has no
    // place in causal order by design (it fires on receipt, is pre-signable,
    // and its holder's standing is read at the roster the receiving node
    // holds in force when it arrives). Verify's invocation payload stays
    // closed. The lifecycle rows keep `refs.head` = the bundle.
    ("accord:invoke:constitutional:{halt_id}", Some(NoHead)),
    ("accord:invoke:notify:{notify_id}", Some(NoHead)),
    ("accord:invoke:drill:{drill_id}", Some(NoHead)),
];

/// The column by family id (header -70002), built once.
fn column() -> &'static HashMap<String, Option<NamesHead>> {
    static COLUMN: OnceLock<HashMap<String, Option<NamesHead>>> = OnceLock::new();
    COLUMN.get_or_init(|| {
        NAMES_HEAD_TABLE
            .iter()
            .chain(RULED_CELLS)
            .map(|(prefix, v)| (namespace_match::family_id(prefix), *v))
            .collect()
    })
}

/// **The family model's `names_head` for `family_id`** (header -70002) at
/// `leaf`. `None`: an open family (the model's `null`) or a family the model
/// does not list. 76c4550 states no per-leaf cell, so `leaf` is not read yet;
/// it is in the signature because the table's accessor takes it.
///
/// THE SWAP: when `namespace::family_table` carries the column, this body is
/// `crate::federation::namespace::family_table::FamilyTable::get().names_head(family_id, leaf)`
/// (with [`NamesHead`] re-exported from there) and [`NAMES_HEAD_TABLE`] goes.
#[must_use]
pub fn names_head(family_id: &str, leaf: Option<&str>) -> Option<NamesHead> {
    let _ = leaf;
    column().get(family_id).copied().flatten()
}

/// Where a row is placed, read from its `cohort_scope` (CC 2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// `community`: a room.
    Room,
    /// `family`.
    Family,
    /// `self`.
    Own,
    /// Every other cohort (`affiliations`, `species`, `biosphere`,
    /// `federation`, the commons), and an absent `cohort_scope` (the earlier
    /// default, `federation`).
    Elsewhere,
}

impl Placement {
    /// The placement a `cohort_scope` value names.
    #[must_use]
    pub fn of_scope(scope: Option<&str>) -> Self {
        match scope {
            Some(cohort_scope::COMMUNITY) => Self::Room,
            Some(cohort_scope::FAMILY) => Self::Family,
            Some(cohort_scope::SELF) => Self::Own,
            _ => Self::Elsewhere,
        }
    }

    /// A payload's placement.
    #[must_use]
    pub fn of_payload(payload: &Value) -> Self {
        Self::of_scope(payload.get_text("cohort_scope").and_then(Value::as_text))
    }

    /// At a room's or a family's scope?
    #[must_use]
    pub fn in_a_roster(self) -> bool {
        matches!(self, Self::Room | Self::Family)
    }
}

/// In what capacity the signer signs the row: which of its standings, if
/// any, the row exercises (CC 2.4.1.1's five: a seat, a root grant, an
/// accord holder's act, an owner binding, a delegation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerCapacity {
    /// A person in its own right: no conferred standing.
    Person,
    /// A seat holder acting for a room or family outside its scope (a
    /// founder's or moderator's listing).
    Seat,
    /// A node acting for its owner (its key's `identity_type` holds `node`).
    Node,
    /// An agent acting for its owner (`agent`).
    Agent,
    /// A delegate under a `delegates_to` (a reserved duty: `infra:detect`,
    /// `infra:attest:*`).
    Delegate,
    /// An accord holder, a voice of the root's count over the bundle in
    /// force.
    RootHolder,
    /// v62.0.0 (HEAD-4.rev2; Constitution, head cases (1) and the lead's
    /// relay of case 2) — a signer acting under a grant from the root: a
    /// reserved family whose rule names a delegation scope, conferred by a
    /// `trust:confers` edge. Its act names the bundle in force, not the
    /// grant row.
    RootGrantee,
}

/// The kind of head a row names: what [`resolve`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadKind {
    /// The roster version of the room or family the row is placed at (or
    /// the seat's room).
    Roster,
    /// The bundle in force (its object id, as halt lifecycle rows name it).
    Bundle,
    /// The signer's owner binding row.
    OwnerBinding,
    /// The signer's `delegates_to` row.
    Delegation,
    /// No head: the row exercises no standing.
    NoHead,
    /// The model leaves the family open (`null`): persist states what the
    /// producer gives and the door requires nothing (back to Constitution).
    Open,
}

impl HeadKind {
    /// Must a row of this kind name a head?
    #[must_use]
    pub fn requires_a_head(self) -> bool {
        matches!(
            self,
            Self::Roster | Self::Bundle | Self::OwnerBinding | Self::Delegation
        )
    }
}

/// The conferral records themselves: a row of these IS the record a
/// standing is read from, and its own head rule is its family's, not this
/// one. A `group:roster` version names the version it extends (CC 2.6.1.9;
/// version 1 names none, `payloads::check_prose`); an owner binding names
/// none (Constitution, 11-22 answer (3): "an owner binding their own node
/// names none"), so the bound node's second voice on it is no act at its
/// binding either.
const CONFERRAL_RECORDS: &[&str] = &[
    "group:roster",
    "ownership:{relation}:{target_kind}:{version}",
];

/// Families whose head Constitution ruled directly (FREEZE, "CONSTITUTION
/// RULED THE CONFERRAL END", *THE HEAD by standing*): "key grant → the
/// room's roster version if the asset is in a room, else none", whoever
/// seals it (the minter, the owner, a moderator, a node for its owner).
const ROSTER_IN_A_ROOM_ELSE_NONE: &[&str] = &["key_grant:{axis}"];

/// Acceptances (Constitution, 11-22 answer (3): "an ACCEPTANCE needs no
/// head"): `(family prefix, leaf)`, a `None` leaf for every leaf.
const ACCEPTANCES: &[(&str, Option<&str>)] = &[
    ("trust:{job}:{version}", Some("accepts")),
    ("consent:partnership_accept", None),
    ("ballot:moderator_acceptance", None),
    ("membership:{stage}", Some("acceptance")),
    ("membership:{stage}", Some("decline")),
];

/// Families whose signer acts as a seat holder of the room it names when
/// the row is placed outside that room (`community:listing`: a founder or a
/// named `moderate`-holder, `public_room::check_community_listing_admission`).
const SEATED_OUTSIDE_THE_ROOM: &[&str] = &["community:listing"];

fn listed(prefixes: &[&str], family_id: &str) -> bool {
    prefixes
        .iter()
        .any(|p| namespace_match::family_id(p) == family_id)
}

/// Is a row of `family_id` at `leaf` an acceptance ([`ACCEPTANCES`])?
#[must_use]
pub fn is_acceptance(family_id: &str, leaf: Option<&str>) -> bool {
    ACCEPTANCES
        .iter()
        .any(|(p, l)| namespace_match::family_id(p) == family_id && (l.is_none() || *l == leaf))
}

/// Is a row of `family_id` a conferral record ([`CONFERRAL_RECORDS`])?
#[must_use]
pub fn is_conferral_record(family_id: &str) -> bool {
    listed(CONFERRAL_RECORDS, family_id)
}

/// The standing a capacity exercises outside any roster.
fn standing_of(capacity: SignerCapacity) -> HeadKind {
    match capacity {
        SignerCapacity::Person => HeadKind::NoHead,
        SignerCapacity::Seat => HeadKind::Roster,
        SignerCapacity::Node | SignerCapacity::Agent => HeadKind::OwnerBinding,
        SignerCapacity::Delegate => HeadKind::Delegation,
        SignerCapacity::RootHolder | SignerCapacity::RootGrantee => HeadKind::Bundle,
    }
}

/// **THE head rule** (CC 2.4.1.1, CC 2.7.8; the `names_head` column): the
/// kind of head a row of `family_id` at `leaf`, placed at `placement` and
/// signed in `capacity`, names. Pure; the producer ([`state_head`]) and the
/// door ask this one function.
///
/// - an open family ([`names_head`] `None`) is [`HeadKind::Open`];
/// - a conferral record, an acceptance and a row over another row's
///   payload name none; a key grant names the roster in a room, else none;
/// - `none`: none; `roster`: the roster version;
/// - `standing`: the roster version when placed in a room or family (a key
///   grant over an asset in a room: Constitution's ruling), else the record
///   that seats the signer, by capacity;
/// - `by_placement`: at a room or family, the roster version; at self, the
///   binding or delegation of a node, agent or delegate, else none;
///   elsewhere (the commons, which the column's note does not name) the
///   record that seats the signer, by capacity.
///
/// "Two live standings, prefer the roster": a row placed in a room names the
/// roster whatever its signer's capacity.
#[must_use]
pub fn head_kind(
    family_id: &str,
    leaf: Option<&str>,
    placement: Placement,
    capacity: SignerCapacity,
) -> HeadKind {
    let Some(column) = names_head(family_id, leaf) else {
        return HeadKind::Open;
    };
    if is_conferral_record(family_id) || is_acceptance(family_id, leaf) {
        return HeadKind::NoHead;
    }
    // A row over another row's payload (`cosign:{state}`) signs the EVENT's
    // payload: the event names its head, and nothing is added here.
    if listed(super::payloads::OVER_THE_EVENT, family_id) {
        return HeadKind::NoHead;
    }
    // v62.0.0 (HEAD-4; Constitution's ruling) — the trust family by leaf:
    // `accepts` none (its `attached_head_digest` stays an envelope member),
    // a COUNTED `confers` the bundle's object id, `charter` none.
    if super::typed::is_trust_family(family_id) {
        return match (leaf, capacity) {
            (Some("confers"), SignerCapacity::RootHolder) => HeadKind::Bundle,
            _ => HeadKind::NoHead,
        };
    }
    // `admission:unit`: counted (no `author`) names its roster head, authored
    // at self none; whether a row is counted is its `author`, read by its own
    // payload rule (`payloads::check_admission_unit`), not here.
    if family_id == super::payloads::ADMISSION_UNIT_FAMILY {
        return HeadKind::NoHead;
    }
    if listed(ROSTER_IN_A_ROOM_ELSE_NONE, family_id) {
        return if placement.in_a_roster() {
            HeadKind::Roster
        } else {
            HeadKind::NoHead
        };
    }
    match column {
        NoHead => HeadKind::NoHead,
        Roster => HeadKind::Roster,
        // v62.0.0 (HEAD-4; Constitution's ruling) — `standing` names the
        // record that seats the signer WHEREVER the row is placed (a custody
        // report: "the node's owner-binding row wherever the blob is
        // placed"); the key grant's room rule is above.
        Standing => standing_of(capacity),
        // v62.0.0 (HEAD-4.rev2; Constitution, head cases (1)) — the commons
        // has no roster, so `by_placement` there reads exactly as at self: a
        // node's or agent's row names its binding, a root-grant act the
        // bundle, a delegate's the delegation, a person's own row none.
        ByPlacement => match placement {
            Placement::Room | Placement::Family => HeadKind::Roster,
            Placement::Own | Placement::Elsewhere => standing_of(capacity),
        },
    }
}

/// **The signer's capacity** for a row of `family_id`, read from what the
/// row and the signer's key record state (no directory read):
///
/// - a `node` / `agent` key acts for its owner;
/// - an `accord_holder` voicing a COUNTED row (no `author`) of the trust
///   family, a seat re-bind or an accord family is a voice of the root's
///   count;
/// - a person on a reserved family whose rule names a delegation scope
///   (`admission::default_reserved_prefix_rules`) acts as a delegate;
/// - a person on a family seated outside its room ([`SEATED_OUTSIDE_THE_ROOM`])
///   acts as a seat;
/// - anyone else as a person.
///
/// `identity_types` is the key record's `identity_type` set.
#[must_use]
pub fn capacity_of(
    identity_types: &[String],
    family_id: &str,
    dimension: Option<&str>,
    counted: bool,
) -> SignerCapacity {
    let holds = |t: &str| identity_types.iter().any(|x| x == t);
    if holds(identity_type::NODE) {
        return SignerCapacity::Node;
    }
    if holds(identity_type::AGENT) {
        return SignerCapacity::Agent;
    }
    let root_family = super::typed::is_trust_family(family_id)
        || family_id == "trust:blessing"
        || family_id == namespace_match::family_id("transport:canonical_rebind")
        || family_id.starts_with("accord:");
    if holds(identity_type::ACCORD_HOLDER) && counted && root_family {
        return SignerCapacity::RootHolder;
    }
    if let Some(d) = dimension {
        let delegated = crate::federation::admission::default_reserved_prefix_rules()
            .iter()
            .any(|r| d.starts_with(&r.pattern_prefix) && r.required_delegation_scope.is_some());
        if delegated {
            return SignerCapacity::RootGrantee;
        }
    }
    if listed(SEATED_OUTSIDE_THE_ROOM, family_id) {
        return SignerCapacity::Seat;
    }
    SignerCapacity::Person
}

/// The identity types a comma-joined `identity_type` column holds.
#[must_use]
pub fn identity_types_of(joined: &str) -> Vec<String> {
    joined
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Does a row of this type exercise a standing at its own head? A
/// `withdraws` / `recants` ENDS (or retracts): its head is the end's
/// (HEAD-3), not this rule's. A `supersedes` is the act again.
#[must_use]
pub fn row_type_acts(row_type: &str) -> bool {
    !super::emit::carries_no_dimension(row_type)
}

/// Does `payload` name a head (`refs.head`)?
#[must_use]
pub fn names_a_head(payload: &Value) -> bool {
    names_of(payload)
        .ok()
        .and_then(|n| single(&n, "head"))
        .is_some()
}

/// The group a row's roster head is read from: its `community_id`, else its
/// `family_id`, else (a row placed "at the group", `membership:{stage}`) its
/// `group`.
#[must_use]
pub fn group_of(payload: &Value) -> Option<String> {
    // LEAD-head1 — a `membership:{stage}` row names its group as
    // `community_key_id` / `family_key_id` (the proposal and the reply);
    // without them a member's proposal in a room resolved no roster head and
    // the door refused it `act_names_no_head`.
    [
        "community_id",
        "family_id",
        "group",
        "community_key_id",
        "family_key_id",
    ]
    .iter()
    .find_map(|k| {
        payload
            .get_text(k)
            .and_then(Value::as_text)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    })
}

/// What [`resolve`] needs beyond the kind.
#[derive(Clone, Copy, Debug)]
pub struct HeadAsk<'a> {
    /// The signer's identity-ref (`iss`), which is its key id on the key
    /// plane.
    pub iss: &'a str,
    /// The capacity it signs in.
    pub capacity: SignerCapacity,
    /// The room or family the roster head is read from ([`group_of`]).
    pub group: Option<&'a str>,
    /// The row's own instant, POSIX ms: only an agent's owner read takes it
    /// (`admission::agent_owner_of`), and it decides no head.
    pub asserted_at_ms: u64,
}

/// The signer of a statement (its CWT `iss`).
fn statement_iss(statement: &[u8]) -> Option<String> {
    let (protected, _) = super::liveness::statement_parts(statement)?;
    protected
        .get_int(15)?
        .get_int(1)?
        .as_text()
        .map(str::to_owned)
}

/// **The delegation a delegate acts under**: the lowest row id among the
/// `delegates_to` rows to `key` that are not owner bindings and that no
/// `withdraws` names. (The door judges which of them authorises the act;
/// Constitution: "two live standings, either".)
///
/// # Errors
/// Directory reads.
pub async fn delegation_row<F>(dir: &F, key: &str) -> Result<Option<RowId>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut best: Option<RowId> = None;
    for r in dir.delegations_to(key).await? {
        if crate::federation::admission::is_owner_binding_envelope(&r.attestation_envelope) {
            continue;
        }
        let Some(id) = hex::decode(&r.attestation_id)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .map(RowId)
        else {
            continue;
        };
        let withdrawn = dir
            .list_attestations_referencing(&r.attestation_id)
            .await?
            .iter()
            .any(|x| x.attestation_type == attestation_type::WITHDRAWS);
        if !withdrawn {
            best = Some(best.map_or(id, |b| b.min(id)));
        }
    }
    Ok(best)
}

/// `payload` with `refs.head` = `head`, joining the roles it already states
/// under `refs`. A payload that already names a head is returned unchanged.
///
/// # Errors
/// `edition2_payload_invalid` for a `refs` that is not a map.
pub fn with_head(payload: Value, head: &RowId) -> Result<Value, Error> {
    if names_a_head(&payload) {
        return Ok(payload);
    }
    let mut roles: Vec<(Value, Value)> = match payload.get_text("refs") {
        None => Vec::new(),
        Some(Value::Map(m)) => m.clone(),
        Some(_) => {
            return Err(Error::InvalidArgument(
                "edition2_payload_invalid: `refs` is not a map".into(),
            ))
        }
    };
    roles.push((
        Value::Text("head".into()),
        ciris_verify_core::edition2::row_ref(&head.0),
    ));
    super::emit::with_member(payload, "refs", super::emit::sorted_map(roles))
        .map_err(|e| super::emit::produce_error("head", e))
}

/// The signer's key-record `identity_type` set as this node holds it
/// (`lookup_public_key`); empty for a key it does not hold.
///
/// # Errors
/// Directory reads.
pub async fn held_identity_types<F>(dir: &F, iss: &str) -> Result<Vec<String>, Error>
where
    F: FederationDirectory + ?Sized,
{
    Ok(dir
        .lookup_public_key(iss)
        .await?
        .map(|k| identity_types_of(&k.identity_type))
        .unwrap_or_default())
}

/// Families whose own gate already refuses a COUNTED row that names no
/// bundle, by its own token (the trust plane's `root_grant_refused`;
/// `transport:canonical_rebind`'s required `refs.head`): the head rule leaves
/// a bundle-headed row of these to that gate.
const BUNDLE_HEAD_GATED_ELSEWHERE: &[&str] =
    &["trust:{job}:{version}", "transport:canonical_rebind"];

// ------------------------------------------------------------ the ends (HEAD-3)

/// The statement this node holds whose row id is `id` (its first held
/// voice), if any.
///
/// # Errors
/// Directory reads.
pub async fn held_statement<F>(dir: &F, id: &RowId) -> Result<Option<Vec<u8>>, Error>
where
    F: FederationDirectory + ?Sized,
{
    Ok(dir
        .edition2_voices(id)
        .await?
        .into_iter()
        .find(|st| RowId::of_statement(st) == Some(*id)))
}

/// Does the held roster version `from` descend from `to` (`to` is in its
/// past, following `refs.head` and `refs.further_heads`)? Bounded by
/// `group::MAX_ROSTER_CHAIN`; `false` when `from` is not a held roster
/// version, or a link on the way is not held.
///
/// # Errors
/// Directory reads.
async fn roster_descends<F>(dir: &F, from: &RowId, to: &RowId) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut stack = vec![*from];
    let mut seen = std::collections::BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) || seen.len() > super::group::MAX_ROSTER_CHAIN {
            continue;
        }
        let Some(st) = held_statement(dir, &at).await? else {
            continue;
        };
        let Ok(view) = super::group::roster_view_of_statement(&st) else {
            continue;
        };
        for p in view.parents() {
            if p == *to {
                return Ok(true);
            }
            stack.push(p);
        }
    }
    Ok(false)
}

/// **An end that acts from an old head concludes nothing** (HEAD-3; CC
/// 2.4.1.1, `end_names_old_head`): a NEW `withdraws` naming `refs.head` h and
/// `refs.target` T, where T names a head that descends from h (a later
/// version of the same roster, or a successor bundle). T is in the end's own
/// past (the end names it), so that newer head is too. Read over the
/// rosters' and bundles' own lineage, never an instant. An end naming no
/// head, a target this node does not hold, or a target naming none or the
/// same head is not judged here.
///
/// # Errors
/// `end_names_old_head`; directory reads.
pub async fn require_end_head_current<F>(
    dir: &F,
    row: &super::door::AdmittedRow,
) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    if row.row_type != attestation_type::WITHDRAWS {
        return Ok(());
    }
    let (Some(head), Some(target)) = (single(&row.names, "head"), single(&row.names, "target"))
    else {
        return Ok(());
    };
    let Some(tst) = held_statement(dir, &target).await? else {
        return Ok(());
    };
    let Some(target_head) =
        super::names::of_statement_names(&tst).and_then(|(_, names)| single(&names, "head"))
    else {
        return Ok(());
    };
    if target_head == head {
        return Ok(());
    }
    let newer = roster_descends(dir, &target_head, &head).await?
        || super::genesis::bundle_descends(dir, &target_head.0, &head.0).await?;
    if !newer {
        return Ok(());
    }
    Err(Error::malformed_row(
        super::door::PLANE,
        crate::federation::malformed_row::END_NAMES_OLD_HEAD,
        format!(
            "withdraws {} names the head {} and ends {}, which names the newer head {}: an \
             end acts from the newest head it holds (CC 2.4.1.1)",
            row.row_id.hex(),
            head.hex(),
            target.hex(),
            target_head.hex()
        ),
    ))
}
