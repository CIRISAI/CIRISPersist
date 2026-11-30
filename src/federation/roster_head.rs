//! v53.0.0 (CC 3.2 T6, rc7 `36432c6`) — **roster rows and the head.**
//!
//! A witnessed lineage (a conferring family — one whose head names a charter
//! —, the accord family, and every trust-root-grade `infrastructure`
//! community) changes its roster on two surfaces: the record, whose versions
//! are the lineage head, and the roster planes (widenings, revocations,
//! resignations, serve-node joins), whose rows take effect at their own
//! `effective_at`. CC 3.2 T6 makes covering a roster row with a new version
//! the conferring quorum's duty, and the substrate never synthesises one. The
//! substrate enforces exactly three consequences:
//!
//! - **(i)** a version whose roster disagrees with the fold of the roster
//!   rows effective up to it is refused
//!   ([`Error::LineageVersionDisagreesWithFold`], `kind()`
//!   `federation_lineage_version_disagrees_with_roster_fold`);
//! - **(ii)** a roster row older than one `witness_cadence_secs` that no
//!   version covers marks the head **lagging** ([`RosterLag`], token
//!   [`LINEAGE_HEAD_LAGS_ROSTER`]); witnesses do not cosign a lagging head, so
//!   attaching on it goes stale through the T4a freshness gate. With witnessed
//!   mode off the lag is reported and nothing else changes;
//! - **(iii)** the row itself takes effect at its `effective_at`: the fold is
//!   the authority on who holds a seat, and a removal never waits on a
//!   ceremony. Nothing here gates the planes.
//!
//! Both questions are one comparison, [`fold_disagreement`]: apply the roster
//! planes to a record by the ONE authorized fold every roster gate reads
//! ([`authorized_family_roster_at`](super::authorized_family_roster_at) /
//! [`authorized_community_roster_at`](super::authorized_community_roster_at))
//! and name every key whose seat or role the fold moves. A row the record
//! already reflects moves nothing; a row it does not reflect moves its key.

use super::types::{Community, Family};
use super::{Error, FederationDirectory};

/// The wire token of a lagging head (CC 3.2 T6 names it).
pub const LINEAGE_HEAD_LAGS_ROSTER: &str = "lineage_head_lags_roster";

/// The `kind()` of a version refused under consequence (i).
pub const LINEAGE_VERSION_DISAGREES_WITH_FOLD: &str =
    "federation_lineage_version_disagrees_with_roster_fold";

/// One version of a lineage's record, either kind.
#[derive(Debug, Clone, Copy)]
pub enum LineageRecord<'a> {
    /// A family record (a conferring family, or the accord).
    Family(&'a Family),
    /// A community record (a trust-root-grade community).
    Community(&'a Community),
}

impl LineageRecord<'_> {
    /// The lineage id.
    #[must_use]
    pub fn key_id(&self) -> &str {
        match self {
            Self::Family(f) => &f.family_key_id,
            Self::Community(c) => &c.community_key_id,
        }
    }

    /// `(key_id, role)` of every seat the record itself lists.
    fn seats(&self) -> std::collections::BTreeMap<String, String> {
        match self {
            Self::Family(f) => f
                .members
                .iter()
                .map(|m| (m.key_id.clone(), role_of(m.role.as_deref())))
                .collect(),
            Self::Community(c) => c
                .members
                .iter()
                .map(|m| (m.key_id.clone(), role_of(m.role.as_deref())))
                .collect(),
        }
    }
}

/// A role as the comparison reads it: an absent role is a `member` seat (the
/// fold and the record spell the default differently, never meaningfully).
fn role_of(role: Option<&str>) -> String {
    role.unwrap_or("member").to_owned()
}

/// When THIS node admitted each roster-plane row of a lineage, keyed by what
/// the fold's events carry: `(is_add, member key, effective_at)`. The
/// signer-chosen `effective_at` says when a row takes effect; it is no axis for
/// which version answers for the row or when its lag is due — a row signed
/// with an instant before the held head, admitted after it, is still a row the
/// head has not covered.
type Admissions = std::collections::BTreeMap<
    (bool, String, chrono::DateTime<chrono::Utc>),
    chrono::DateTime<chrono::Utc>,
>;

async fn admissions<F>(directory: &F, record: LineageRecord<'_>) -> Result<Admissions, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut out = Admissions::new();
    let mut note = |add: bool, key: &str, eff, at| {
        let slot = out.entry((add, key.to_owned(), eff)).or_insert(at);
        if at > *slot {
            *slot = at;
        }
    };
    match record {
        LineageRecord::Family(f) => {
            let id = &f.family_key_id;
            for s in directory
                .list_signed_family_membership_widenings_since(None, u32::MAX)
                .await?
            {
                let w = &s.widening.family_membership_widening;
                if &w.family_key_id == id {
                    note(true, &w.member_key_id, w.effective_at, s.admitted_at);
                }
            }
            for s in directory
                .list_signed_family_membership_revocations_since(None, u32::MAX)
                .await?
            {
                let r = &s.revocation.family_membership_revocation;
                if &r.family_key_id == id {
                    note(
                        false,
                        &r.removed_identity_key_id,
                        r.effective_at,
                        s.admitted_at,
                    );
                }
            }
        }
        LineageRecord::Community(c) => {
            let id = &c.community_key_id;
            for s in directory
                .list_signed_community_membership_widenings_since(None, u32::MAX)
                .await?
            {
                let w = &s.widening.community_membership_widening;
                if &w.community_key_id == id {
                    note(true, &w.member_key_id, w.effective_at, s.admitted_at);
                }
            }
            for s in directory
                .list_signed_community_membership_revocations_since(None, u32::MAX)
                .await?
            {
                let r = &s.revocation.community_membership_revocation;
                if &r.community_key_id == id {
                    note(
                        false,
                        &r.removed_identity_key_id,
                        r.effective_at,
                        s.admitted_at,
                    );
                }
            }
        }
    }
    Ok(out)
}

/// When this node admitted the row behind `e` (its own `effective_at` when no
/// served row matches — a row this node did not admit through a door).
fn admitted_at(index: &Admissions, e: &super::RosterEvent) -> chrono::DateTime<chrono::Utc> {
    index
        .get(&(e.is_add, e.member.key_id.clone(), e.effective_at))
        .copied()
        .unwrap_or(e.effective_at)
}

/// The rows a version succeeding a head of instant `floor` answers for: those
/// that take effect after it, AND those this node admitted after it (a late or
/// backdated row the held head could not have covered). No floor (the family
/// arm): every row.
fn answered_after(
    floor: Option<chrono::DateTime<chrono::Utc>>,
    index: &Admissions,
    e: &super::RosterEvent,
) -> bool {
    floor.is_none_or(|f| e.effective_at > f || admitted_at(index, e) > f)
}

/// **Consequence (ii)** — a witnessed lineage's head that lags its roster: the
/// keys a roster row older than one cadence moved and no version covers, and
/// the authorized accord roster-change decisions anchored on the head.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RosterLag {
    /// Always [`LINEAGE_HEAD_LAGS_ROSTER`].
    pub token: String,
    /// The head that lags (`persist_row_hash`).
    pub head_digest: String,
    /// The keys whose seat or role the uncovered rows moved, sorted.
    pub uncovered_keys: Vec<String>,
    /// The accord `roster_change` proposals (digests) whose authorized
    /// decision names this head as its `prior_family_digest`, with a window
    /// closed before the cutoff. v62.0.0 (RL-fix7): always empty — the
    /// accord is the genesis bundle in force, not a lineage this reads.
    pub uncovered_decisions: Vec<String>,
    /// The earliest instant THIS node admitted an uncovered row (a decision
    /// counts at its window's close).
    pub since: chrono::DateTime<chrono::Utc>,
    /// The charter's `witness_cadence_secs` the lag was judged with (`0` when
    /// the charter declares none: an uncovered row lags from its effective
    /// instant).
    pub cadence_secs: u64,
}
