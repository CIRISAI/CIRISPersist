//! The occurrence PLANNER (CC 5.4.6, "An occurrence follows its bindings"),
//! and the one rule that decides where a node's OWN route is placed.
//!
//! **Where an occurrence is placed.** An identity occurrence is placed at the
//! cohorts its owner's bindings are placed at: `self`, each group the owner
//! re-signed the binding at, a contact it was addressed to, and `federation`
//! where the owner announced the node. A person's own occurrences are placed
//! wherever a binding of any node that person owns is placed. A seat in a room
//! places no device there. Persist derives no audience from this: the row
//! STATES its `cohort_scope` and the Kernel's `audience::place` places it. What
//! persist owes is the producer duty: which rows to make, and at which scope.
//!
//! [`own_route_scope`] / [`self_route`]: a node's own route row is stated at
//! `federation` ONLY where a live owner binding of that node sits at
//! `federation`; otherwise at `self`. Decided from held state.

use crate::ask::audience::{not_by_room_keys, AudienceError, OWNERSHIP_PREFIX};
use crate::ask::produce::{occurrence, BindingScope, Occurrence, OccurrenceKind, Pen};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::emit::Draft;
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow};
use ciris_verify_core::namespace_match::family_id;

/// Why a plan or a placement could not be made.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    /// A held-state read failed or is incomplete.
    #[error("reading held state: {0}")]
    Read(#[from] AudienceError),
    /// A producer refused.
    #[error("producing: {0}")]
    Produce(#[from] crate::federation::Error),
    /// The draft asked for cannot be made for this scope.
    #[error("{0}")]
    Unsupported(String),
}

impl From<crate::ask::seats::AskError> for PlanError {
    fn from(e: crate::ask::seats::AskError) -> Self {
        PlanError::Read(e.into())
    }
}

impl From<rows::Error> for PlanError {
    fn from(e: rows::Error) -> Self {
        PlanError::Read(e.into())
    }
}

/// One cohort an occurrence is placed at, as the row states it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwedScope {
    /// `self`: the owner's own collective. Always owed.
    SelfScope,
    /// `federation`: where the owner announced a node.
    Federation,
    /// `family`, with its `family_id`: a group the owner re-signed at.
    Family(String),
    /// `community`, with its `community_id`.
    Community(String),
    /// `affiliations`, with a `community_id`.
    Affiliations(String),
    /// `species`.
    Species,
    /// `biosphere`.
    Biosphere,
    /// A binding addressed to this contact (a key): the occurrence travels
    /// sealed in the contact exchange.
    Addressed(Key),
}

impl OwedScope {
    /// Read the scope a held row states: its `cohort_scope` and id member, or
    /// (no `cohort_scope`, a `for_key_id`) the contact it is addressed to.
    /// `None` for a row that states neither (an unstated row owes no cohort).
    #[must_use]
    pub fn from_members(
        cohort_scope: Option<&str>,
        group_id: Option<&str>,
        for_key_id: Option<&str>,
    ) -> Option<Self> {
        match (cohort_scope, group_id, for_key_id) {
            (Some("self"), _, _) => Some(Self::SelfScope),
            (Some("federation"), _, _) => Some(Self::Federation),
            (Some("family"), Some(g), _) => Some(Self::Family(g.to_owned())),
            (Some("community"), Some(g), _) => Some(Self::Community(g.to_owned())),
            (Some("affiliations"), Some(g), _) => Some(Self::Affiliations(g.to_owned())),
            (Some("species"), _, _) => Some(Self::Species),
            (Some("biosphere"), _, _) => Some(Self::Biosphere),
            (None, _, Some(k)) => Some(Self::Addressed(k.to_owned())),
            _ => None,
        }
    }

    /// The scope as an `identity:occurrence` row states it; `None` for an
    /// addressed one (no producer states an address on an occurrence).
    #[must_use]
    pub fn binding_scope(&self) -> Option<BindingScope<'_>> {
        Some(match self {
            Self::SelfScope => BindingScope::SelfScope,
            Self::Federation => BindingScope::Federation,
            Self::Family(g) => BindingScope::Family(g),
            Self::Community(g) => BindingScope::Community(g),
            Self::Affiliations(g) => BindingScope::Affiliations(g),
            Self::Species => BindingScope::Species,
            Self::Biosphere => BindingScope::Biosphere,
            Self::Addressed(_) => return None,
        })
    }
}

fn scope_of_row(r: &PRow) -> Option<OwedScope> {
    let p = r.payload.as_ref()?;
    let text = |m: &str| p.get_text(m).and_then(|v| v.as_text());
    let group = text("family_id").or_else(|| text("community_id"));
    OwedScope::from_members(text("cohort_scope"), group, text("for_key_id"))
}

// ---- 1. a node's own route ----------------------------------------------------

/// The live owner-binding rows of `node` that are not a room key's, with the
/// scope each states. Empty where the node has no one live owner, or the
/// bindings are not all held (fail toward `self`: a route is never placed
/// wider than held state proves).
async fn live_binding_scopes<D>(dir: &D, node: &Key) -> Result<Vec<OwedScope>, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await?;
    let ids = not_by_room_keys(dir, &ids).await?;
    let reading = match crate::ask::seats::owner_reading(dir, node, &ids).await {
        Ok(r) => r,
        Err(crate::ask::seats::AskError::Waiting { .. }) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let Some(owner) = reading.owner else {
        return Ok(Vec::new());
    };
    if !reading
        .nodes_of
        .get(&owner)
        .is_some_and(|ns| ns.contains(node))
    {
        return Ok(Vec::new());
    }
    live_scopes(dir, &reading.live).await
}

/// The scopes of the binding rows `live` (the seat lane's live set) that are
/// not withdrawn. The lane's `live` does not read a `withdraws` of a binding
/// (its `withdraw_scope` is not produced, `ask::seats`), so the Kernel's own
/// answer, [`crate::ask::withdrawals::withdrawn_held`], is asked per row: a
/// withdrawn row is not live, and a row whose answer waits is not counted
/// (toward `self`: never a wider placement than held state proves).
async fn live_scopes<D>(
    dir: &D,
    live: &[crate::federation::edition2::names::RowId],
) -> Result<Vec<OwedScope>, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in live {
        if let Loaded::Row(r) = rows::load_row(dir, id).await? {
            if matches!(
                crate::ask::withdrawals::withdrawn_held(dir, &r).await?,
                Ok(None)
            ) {
                out.extend(scope_of_row(&r));
            }
        }
    }
    Ok(out)
}

/// Where a node's OWN route is placed (CC 5.4.6): `federation` only where a
/// LIVE owner binding of this node sits at `federation`; otherwise `self`. A
/// withdrawn binding is not live, so it goes back to `self`.
///
/// # Errors
/// [`PlanError::Read`].
pub async fn own_route_scope<D>(dir: &D, node: &Key) -> Result<BindingScope<'static>, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let announced = live_binding_scopes(dir, node)
        .await?
        .contains(&OwedScope::Federation);
    Ok(if announced {
        BindingScope::Federation
    } else {
        BindingScope::SelfScope
    })
}

/// A node's own route row ([`OccurrenceKind::SelfRoute`]) with its
/// `cohort_scope` decided from held state by [`own_route_scope`]. The
/// `o.at` the caller wrote is IGNORED: a caller does not choose the commons.
///
/// # Errors
/// [`PlanError::Unsupported`] for a kind other than `SelfRoute`;
/// [`PlanError::Read`]; as [`occurrence`].
pub async fn self_route<D>(dir: &D, pen: &Pen, o: &Occurrence<'_>) -> Result<Draft, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    if !matches!(o.kind, OccurrenceKind::SelfRoute) {
        return Err(PlanError::Unsupported(
            "self_route places a node's own route (OccurrenceKind::SelfRoute) only".into(),
        ));
    }
    let at = own_route_scope(dir, &pen.iss).await?;
    let mut o = o.clone();
    o.at = at;
    Ok(occurrence(pen, &o)?)
}
