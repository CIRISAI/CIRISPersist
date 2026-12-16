//! v52.0.0 (CIRISPersist#955; CIRISConstitution#133; FSD
//! `MEMBERSHIP_ACCEPTANCE.md`) — **nobody joins a family or community without
//! their own signed acceptance.**
//!
//! Three claim dimensions on the attestation plane (`scores` rows, the family
//! in the envelope's `dimension`):
//!
//! - `membership:proposal:v1` — an inviter's offer to K, placed at the group,
//!   naming K in `subject_key_ids` (exactly one), `expires_at` required and at
//!   most 30 days out;
//! - `membership:acceptance:v1` / `membership:decline:v1` — K's reply, signed
//!   by K (or a device acting for K), attested to K, placed at the group, and
//!   naming the proposal by its row id in `refs.answers` (KR-fix32; the row
//!   id is the digest of its payload) and restating the (acceptance) role.
//!
//! Every roster GROWTH — a widening that adds a key not active before its
//! instant — needs a live acceptance ([`check_growth_accepted`]). A founding
//! record admits only the members who signed it ([`check_founding_signers`]),
//! and a supersede never adds ([`check_supersede_adds_no_member`]).
//!
//! v55.0.0 (CIRISPersist#1053, CC 3.2 open admission, CIRISConstitution#142)
//! — a `public` room that declares `admission: open` admits on a **standing**
//! proposal: the founder's `membership:proposal:v1` names NO invitee
//! (`subject_key_ids` empty, "resolved at acceptance"), and any requester's
//! own `membership:acceptance:v1` naming it is that requester's consent. The
//! two-consents ruling is whole: the founder's act is a standing offer, the
//! joiner still signs, and the widening that seats them is admitted under the
//! room's `consensus_protocol` as now. A standing proposal is admitted only
//! from a founder of an open public room, and seats nobody once the room is
//! no longer open ([`RULE_OPEN_PROPOSAL_NOT_OPEN`]).

use super::attestation_query::{AttestationQuery, FOLD_PAGE};
use super::edition2::fold::{self, reason, Dep};
use super::types::{attestation_tier, attestation_type, cohort_scope};
use super::{Attestation, Error, FederationDirectory};

/// The inviter's offer.
pub const PROPOSAL_DIMENSION: &str = "membership:proposal:v1";
/// K's acceptance of one proposal.
pub const ACCEPTANCE_DIMENSION: &str = "membership:acceptance:v1";
/// K's decline of one proposal.
pub const DECLINE_DIMENSION: &str = "membership:decline:v1";
/// The family stem.
pub const MEMBERSHIP_FAMILY_STEM: &str = "membership:";
/// RETRYABLE: no acceptance by the member is held here yet.
pub const RULE_ACCEPTANCE_UNRESOLVED: &str = "membership_acceptance_unresolved";
/// RETRYABLE: the reply's proposal is not held here yet.
pub const RULE_PROPOSAL_UNRESOLVED: &str = "membership_proposal_unresolved";
/// A founding-roster member who did not sign the founding record.
pub const RULE_FOUNDING_MEMBER_UNSIGNED: &str = "membership_founding_member_unsigned";
/// A supersede whose roster adds a member.
pub const RULE_SUPERSEDE_CANNOT_ADD: &str = "membership_supersede_cannot_add";
/// v62.0.0 (wave GC6; CC 2.7 rc21 X14) — a public room joiner's acceptance
/// from a key with no live federation-scope owner binding: it does not count
/// (held, never refused, on the edition-2 door).
pub const RULE_JOINER_OWNER_UNBOUND: &str = "joiner_owner_unbound";
/// The retryable rules: rows arrive out of order and persist holds no
/// deferral queue, so the caller re-submits. v61 (CIRISPersist#1101): an
/// unannounced serve seat too, once the owner announces.
#[must_use]
pub fn is_retryable_rule(rule: &str) -> bool {
    rule == RULE_ACCEPTANCE_UNRESOLVED
        || rule == RULE_PROPOSAL_UNRESOLVED
        || rule == super::admission::SERVE_SEAT_OWNER_UNANNOUNCED
        || rule == RULE_JOINER_OWNER_UNBOUND
}

fn refuse(group: &str, member: &str, rule: &'static str) -> Error {
    Error::MembershipAcceptanceRefused {
        group_key_id: group.to_owned(),
        member_key_id: member.to_owned(),
        rule,
    }
}

/// Which membership row, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipRow {
    /// `membership:proposal:v1`.
    Proposal,
    /// `membership:acceptance:v1`.
    Acceptance,
    /// `membership:decline:v1`.
    Decline,
}

/// The membership dimension of a `scores` row, if it carries one.
#[must_use]
pub fn membership_row(row: &Attestation) -> Option<MembershipRow> {
    if row.attestation_type != attestation_type::SCORES {
        return None;
    }
    match super::admission::envelope_dimension(&row.attestation_envelope)? {
        PROPOSAL_DIMENSION => Some(MembershipRow::Proposal),
        ACCEPTANCE_DIMENSION => Some(MembershipRow::Acceptance),
        DECLINE_DIMENSION => Some(MembershipRow::Decline),
        _ => None,
    }
}

/// AV-84's one exception: a proposal names its invitee — exactly one — in
/// `subject_key_ids`. Every other targeted row names only its producer.
#[must_use]
pub fn is_invitee_subject_list(row: &Attestation) -> bool {
    membership_row(row) == Some(MembershipRow::Proposal) && row.subject_key_ids.len() == 1
}

/// v53.0.0 (CIRISEdge#761) — **the roster plane a membership row is placed
/// on**: the family's, or the room's. `community` and `affiliations` are ONE
/// plane ([`TargetPlane::Room`](cohort_scope::TargetPlane::Room)): an
/// affiliation is a community record and runs "all the community machinery
/// (… `consensus_protocol` admission)" (CC 4.4.3.2.8), so its membership
/// ceremony is the community's. `None` for a scope no roster answers (self,
/// the commons). Every membership comparison of two scopes asks this.
pub(crate) fn membership_plane(scope: &str) -> Option<cohort_scope::TargetPlane> {
    match cohort_scope::Scope::parse(scope).map(cohort_scope::Scope::placement) {
        Some(cohort_scope::Placement::Targeted(plane)) => Some(plane),
        _ => None,
    }
}

fn group_kind_for_scope(scope: &str) -> Option<&'static str> {
    match membership_plane(scope)? {
        cohort_scope::TargetPlane::Family => Some("family"),
        cohort_scope::TargetPlane::Room => Some("community"),
    }
}

fn env_str<'a>(row: &'a Attestation, key: &str) -> Option<&'a str> {
    row.attestation_envelope.get(key).and_then(|v| v.as_str())
}

/// The group a membership row names: its cohort target, which the placement
/// must agree with (`family` ↔ `family_key_id`, `community` ↔ the room).
fn group_of(row: &Attestation) -> Result<String, Error> {
    let kind = group_kind_for_scope(&row.cohort_scope).ok_or_else(|| {
        Error::InvalidArgument(format!(
            "membership row at cohort_scope {:?}: it is placed at the group (`family` or \
             `community`)",
            row.cohort_scope
        ))
    })?;
    if env_str(row, "group_kind") != Some(kind) {
        return Err(Error::InvalidArgument(format!(
            "membership row: envelope `group_kind` must be {kind:?} at cohort_scope {:?}",
            row.cohort_scope
        )));
    }
    let target =
        super::admission::envelope_cohort_target(&row.attestation_envelope)?.ok_or_else(|| {
            Error::InvalidArgument("membership row names no group (cohort target)".into())
        })?;
    Ok(target.to_owned())
}

/// A held proposal as the gate reads it.
pub(crate) struct Proposal {
    pub(crate) row: Attestation,
    pub(crate) group: String,
    /// The invitee; `None` for a standing proposal (v55.0.0, CC 3.2), whose
    /// invitee is whoever accepts it.
    pub(crate) invitee: Option<String>,
    pub(crate) role: Option<String>,
    pub(crate) expires_at: chrono::DateTime<chrono::Utc>,
}

/// v62.0.0 (KR-fix10; CC 3.1.3.2, CC 3.3.6) — **did the party that signed
/// with `earlier` also sign with `later`?** The same key, or two keys of one
/// consenting person ([`consenting_person`](super::admission::consenting_person):
/// a person's devices). A node key is only ever itself: it never answers for
/// its owner, and its owner's other nodes never answer for it.
pub(crate) async fn same_consenting_party<F>(
    dir: &F,
    later: &str,
    earlier: &str,
) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    if later == earlier {
        return Ok(true);
    }
    let Some(a) = super::admission::consenting_person(dir, later).await? else {
        return Ok(false);
    };
    Ok(super::admission::consenting_person(dir, earlier).await? == Some(a))
}

pub(crate) async fn proposal_withdrawn<F>(dir: &F, p: &Proposal) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    // KR-fix10 (CC 3.1.3.2) — the proposer's own key, or the proposer's
    // person; a node of the proposer's owner retracts nothing.
    for w in dir
        .list_attestations_referencing(&p.row.attestation_id)
        .await?
    {
        if w.attestation_type == attestation_type::WITHDRAWS
            && same_consenting_party(dir, &w.attesting_key_id, &p.row.attesting_key_id).await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// v62.0.0 (wave GC6; CC 2.7.2 "one voice orders its own rows by signed
/// instant") — **does the held reply `r` conflict with `row`?** `r` is
/// another reply of the opposite kind to the same proposal.
///
/// - Inside a fold attempt (the edition-2 door, a re-fold), only an opposite
///   reply signed NO LATER than `row` conflicts: the earlier-signed reply
///   stands and the later one is held, whichever arrived first. A later
///   reply that concluded first is re-folded (it read `key:<member>`) and
///   un-concluded when the earlier one lands. Equal instants keep the held
///   (concluded) reply: an exact tie is the one order-dependent case.
/// - Outside an attempt (the earlier-form JSON door) any opposite reply
///   conflicts, as before.
fn conflicts_with(row: &Attestation, r: &Attestation, opposite: MembershipRow) -> bool {
    r.attestation_id != row.attestation_id
        && membership_row(r) == Some(opposite)
        && (!fold::in_attempt() || r.asserted_at <= row.asserted_at)
}

/// **The founding rule** (Q1): every member a founding record lists signed
/// it — its authority or a co-signer, compared as identities. Signing the
/// record is that member's consent; anyone else joins by proposal.
pub async fn check_founding_signers<F>(
    dir: &F,
    group: &str,
    members: &[&str],
    signers: &[&str],
) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut signed = std::collections::BTreeSet::new();
    for s in signers {
        signed.insert((*s).to_owned());
        // KR-fix10 — a signer's voice is its own key's and its person's; a
        // node signer founds for nobody but itself.
        if let Some(person) = super::admission::consenting_person(dir, s).await? {
            signed.insert(person);
        }
    }
    for m in members {
        if signed.contains(*m) {
            continue;
        }
        if signed.contains(&dir.active_identity_for_occurrence(m).await?) {
            continue;
        }
        return Err(refuse(group, m, RULE_FOUNDING_MEMBER_UNSIGNED));
    }
    Ok(())
}

/// **The supersede rule** (Q2): an amendment's roster may keep, re-list or
/// drop members but never add one. `allowed` is every key the group already
/// knows: the stored record's members and the currently active roster.
pub fn check_supersede_adds_no_member(
    group: &str,
    offered: &[&str],
    allowed: &std::collections::BTreeSet<String>,
) -> Result<(), Error> {
    // v62.0.0 (wave GC6) — `allowed` is read from the held record and
    // roster ([`supersede_allowed_members`] declares the group): a member
    // they lack is a fold condition, re-folded when the seat lands.
    match offered.iter().find(|m| !allowed.contains(**m)) {
        Some(m) => {
            fold::reads(Dep::key(m));
            Err(fold::hold(
                reason::MEMBERSHIP_SUPERSEDE_CANNOT_ADD,
                refuse(group, m, RULE_SUPERSEDE_CANNOT_ADD),
            ))
        }
        None => Ok(()),
    }
}

/// The emit input for a proposal (the inviter signs it through any emit door).
#[must_use]
pub fn proposal_input(
    scope: &str,
    group: &str,
    invitee: &str,
    role: Option<&str>,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> super::types::EmitAttestationInput {
    let target_key = if scope == cohort_scope::FAMILY {
        "family_key_id"
    } else {
        "community_key_id"
    };
    let mut extra = serde_json::Map::new();
    extra.insert(
        "group_kind".into(),
        group_kind_for_scope(scope).unwrap_or("community").into(),
    );
    extra.insert(target_key.into(), group.into());
    // CC 2.6.1.7 (rc12): `role` is OPTIONAL and absent when no role is
    // offered; an explicit `null` is refused `envelope_member_null`.
    if let Some(role) = role {
        extra.insert("role".into(), role.into());
    }
    let envelope = super::envelope::EnvelopeCore {
        dimension: Some(PROPOSAL_DIMENSION.to_owned()),
        extra,
        ..super::envelope::EnvelopeCore::default()
    };
    let mut input = super::types::EmitAttestationInput::with_envelope(
        attestation_type::SCORES,
        envelope,
        scope,
    );
    input.subject_key_ids = vec![invitee.to_owned()];
    input.expires_at = Some(expires_at);
    input
}

/// v52.0.0 (CIRISPersist#955) — fixtures for a member's consent: a proposal
/// by one of the group's active founders (else the given signer) and the
/// member's own acceptance, both hybrid-signed with the deterministic test
/// signers and stored through the ordinary put door. Nothing here bypasses a
/// gate: the growth that follows is still judged by the group's standing and
/// by [`check_growth_accepted`].
#[cfg(any(test, feature = "test-anchor"))]
pub mod test_support {
    use super::{ACCEPTANCE_DIMENSION, PROPOSAL_DIMENSION};
    use crate::federation::tier_ingest::test_support as ts;
    use crate::federation::types::{attestation_type, cohort_scope};
    use crate::federation::{Attestation, Error, FederationDirectory, SignedAttestation};
    use chrono::{DateTime, Duration, Utc};

    fn ms(t: DateTime<Utc>) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp_millis(t.timestamp_millis()).expect("ms instant")
    }

    fn target_key(scope: &str) -> &'static str {
        if scope == cohort_scope::FAMILY {
            "family_key_id"
        } else {
            "community_key_id"
        }
    }

    async fn founder_of<D: FederationDirectory + ?Sized>(
        d: &D,
        scope: &str,
        group: &str,
    ) -> Result<Option<String>, Error> {
        let founder = Some(crate::federation::admission::MEMBER_ROLE_FOUNDER);
        Ok(if scope == cohort_scope::FAMILY {
            d.active_family_members(group)
                .await?
                .into_iter()
                .find(|m| m.role.as_deref() == founder)
                .map(|m| m.key_id)
        } else {
            d.active_community_members(group)
                .await?
                .into_iter()
                .find(|m| m.role.as_deref() == founder)
                .map(|m| m.key_id)
        })
    }

    fn report(r: Result<(), Error>) {
        if let Err(e) = r {
            eprintln!("membership_acceptance::test_support: consent not written: {e}");
        }
    }

    /// Put a widening AFTER the member's consent: the fixture shape of the
    /// real flow (proposal → acceptance → widening). The consent is written
    /// best-effort — a fixture whose widening must be refused for another
    /// reason (an unregistered member, a signer without standing) is still
    /// refused by the door, by that reason or by the missing acceptance.
    #[allow(async_fn_in_trait)]
    pub trait ConsentedWidening {
        /// `put_community_membership_widening`, consented first.
        async fn put_community_membership_widening_consented(
            &self,
            w: crate::federation::SignedCommunityMembershipWidening,
        ) -> Result<(), Error>;
        /// `put_family_membership_widening`, consented first.
        async fn put_family_membership_widening_consented(
            &self,
            w: crate::federation::SignedFamilyMembershipWidening,
        ) -> Result<(), Error>;
        /// `add_community_member`, consented first.
        async fn add_community_member_consented(
            &self,
            group: &str,
            member: crate::federation::types::CommunityMember,
            spec: &crate::federation::cohort::AdmitSpec,
        ) -> Result<bool, Error>;
        /// `add_family_member`, consented first.
        async fn add_family_member_consented(
            &self,
            group: &str,
            member: crate::federation::types::FamilyMember,
            spec: &crate::federation::cohort::AdmitSpec,
        ) -> Result<bool, Error>;
        /// `add_member`, consented first.
        async fn add_member_consented(
            &self,
            cohort: crate::federation::Cohort,
            group: &str,
            member: crate::federation::RosterMember,
            spec: &crate::federation::cohort::AdmitSpec,
        ) -> Result<bool, Error>;
    }
}
