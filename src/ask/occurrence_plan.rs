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
//! Two parts:
//!
//! 1. [`own_route_scope`] / [`self_route`]: a node's own route row is stated at
//!    `federation` ONLY where a live owner binding of that node sits at
//!    `federation`; otherwise at `self`. Decided from held state.
//! 2. [`plan_occurrences`]: the drafts a person owes. The decision is the pure
//!    [`plan`] over [`PlanFacts`]; [`plan_occurrences`] only READS the facts.
//!
//! The planner signs nothing and returns [`PlannedDraft`]s: a [`Draft`] where
//! persist has a producer, and a distinct [`PlannedDraft::Addressed`] where it
//! has none (see there).

use crate::ask::audience::{not_by_room_keys, AudienceError, OWNERSHIP_PREFIX};
use crate::ask::produce::{
    evict_device, occurrence, BindingScope, Eviction, GrantPlacement, GroupKind, Occurrence,
    OccurrenceKind, Pen,
};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::emit::Draft;
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// Why a plan or a placement could not be made.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    /// A held-state read failed or is incomplete.
    #[error("reading held state: {0}")]
    Read(Box<AudienceError>),
    /// A producer refused.
    #[error("producing: {0}")]
    Produce(Box<crate::federation::Error>),
    /// The draft asked for cannot be made for this scope.
    #[error("{0}")]
    Unsupported(String),
}

impl From<crate::federation::Error> for PlanError {
    fn from(e: crate::federation::Error) -> Self {
        PlanError::Produce(Box::new(e))
    }
}

impl From<AudienceError> for PlanError {
    fn from(e: AudienceError) -> Self {
        PlanError::Read(Box::new(e))
    }
}

impl From<crate::ask::seats::AskError> for PlanError {
    fn from(e: crate::ask::seats::AskError) -> Self {
        PlanError::Read(Box::new(e.into()))
    }
}

impl From<rows::Error> for PlanError {
    fn from(e: rows::Error) -> Self {
        PlanError::Read(Box::new(e.into()))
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
    /// A binding addressed to this contact (a key): `self` plus a signed
    /// `for_key_id`. Its audience is the signer's self and that contact.
    Addressed(Key),
}

impl OwedScope {
    /// Read the scope a held row states: its `cohort_scope` and id member; but
    /// a row carrying a signed `for_key_id` is ADDRESSED to that contact,
    /// whatever its `cohort_scope` (CC 5.4.6, 6.1.9: it states `self` plus the
    /// contact; there is no `addressed` scope word). `None` for a row that
    /// states neither (an unstated row owes no cohort).
    #[must_use]
    pub fn from_members(
        cohort_scope: Option<&str>,
        group_id: Option<&str>,
        for_key_id: Option<&str>,
    ) -> Option<Self> {
        if let Some(k) = for_key_id {
            return Some(Self::Addressed(k.to_owned()));
        }
        match (cohort_scope, group_id, for_key_id) {
            (Some("self"), _, _) => Some(Self::SelfScope),
            (Some("federation"), _, _) => Some(Self::Federation),
            (Some("family"), Some(g), _) => Some(Self::Family(g.to_owned())),
            (Some("community"), Some(g), _) => Some(Self::Community(g.to_owned())),
            (Some("affiliations"), Some(g), _) => Some(Self::Affiliations(g.to_owned())),
            (Some("species"), _, _) => Some(Self::Species),
            (Some("biosphere"), _, _) => Some(Self::Biosphere),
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

    /// The scope as an `identity:occurrence_revocation` row states it. The
    /// family's placement row lists every placement class an occurrence takes
    /// (`manifests/family_placement.tsv`, CC v1.0-rc23-pre12: self_collective,
    /// targeted_family, targeted_room, addressed, commons), so every scope has
    /// one; `None` only for an addressed scope, which is `self` plus a
    /// `for_key_id`, not a placement of its own.
    #[must_use]
    pub fn grant_placement(&self) -> Option<GrantPlacement<'_>> {
        Some(match self {
            Self::SelfScope => GrantPlacement::SelfScope,
            Self::Federation => GrantPlacement::Federation,
            Self::Family(g) => GrantPlacement::Group(GroupKind::Family, g),
            Self::Community(g) => GrantPlacement::Group(GroupKind::Community, g),
            Self::Affiliations(g) => GrantPlacement::Affiliations(g),
            Self::Species => GrantPlacement::Species,
            Self::Biosphere => GrantPlacement::Biosphere,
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

/// The scopes of the binding rows `live` (the seat lane's live set, which
/// [`crate::ask::seats::owner_reading`] already narrows to the un-withdrawn).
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
            out.extend(scope_of_row(&r));
        }
    }
    Ok(out)
}

/// Where a node's OWN route is placed (CC 5.4.6): `federation` only where a
/// LIVE owner binding of this node sits at `federation`; otherwise `self`. A
/// withdrawn binding is not live (the seat lane says so), so it goes back to
/// `self`.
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

// ---- 2. the planner -----------------------------------------------------------

/// One device of the person and the scopes it is already held at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceFacts {
    /// The device key.
    pub device: Key,
    /// The scopes of its live, concluded occurrence rows.
    pub held: BTreeSet<OwedScope>,
}

/// What the planner decides over.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanFacts {
    /// The scope of every live binding of every node the person owns
    /// (bindings only: a room seat places no device).
    pub bindings: BTreeSet<OwedScope>,
    /// The person's devices.
    pub devices: Vec<DeviceFacts>,
}

/// An occurrence owed: `device`'s `identity:occurrence` at `scope`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedOccurrence {
    /// The device (occurrence key).
    pub device: Key,
    /// Where the row is to be placed.
    pub scope: OwedScope,
}

/// A withdrawal owed: `device`'s occurrence at `scope` is held and no binding
/// places a device there any more; the `occurrence_revocation` states `scope`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedWithdrawal {
    /// The device whose occurrence ends.
    pub device: Key,
    /// The scope of the occurrence it ends.
    pub scope: OwedScope,
}

/// What a person owes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Occurrences to make.
    pub owed: Vec<OwedOccurrence>,
    /// Occurrences to end.
    pub withdrawals: Vec<OwedWithdrawal>,
}

/// The cohorts owed: those of the bindings, plus `self` always.
#[must_use]
pub fn cohorts(f: &PlanFacts) -> BTreeSet<OwedScope> {
    let mut c = f.bindings.clone();
    c.insert(OwedScope::SelfScope);
    c
}

/// The planner's decision. One occurrence per device per cohort, less what is
/// held (so a new binding yields a row per device, a new device a row per
/// cohort); a withdrawal for each held occurrence at a scope no binding places
/// a device at. Ordered by device, then scope.
#[must_use]
pub fn plan(f: &PlanFacts) -> Plan {
    let want = cohorts(f);
    let mut p = Plan::default();
    let mut devices: Vec<&DeviceFacts> = f.devices.iter().collect();
    devices.sort_by(|a, b| a.device.cmp(&b.device));
    for d in devices {
        for s in want.difference(&d.held) {
            p.owed.push(OwedOccurrence {
                device: d.device.clone(),
                scope: s.clone(),
            });
        }
        for s in d.held.difference(&want) {
            p.withdrawals.push(OwedWithdrawal {
                device: d.device.clone(),
                scope: s.clone(),
            });
        }
    }
    p
}

/// A draft owed, unsigned.
#[derive(Clone, Debug)]
pub enum PlannedDraft {
    /// A row at a placed scope.
    Row(Draft),
    /// An occurrence (or its withdrawal) ADDRESSED to one contact: `self` plus
    /// a signed `for_key_id` (CC 5.4.6, 6.1.9). Its audience is the signer's
    /// self and that contact; any other node refuses it.
    Addressed {
        /// The contact it is addressed to.
        contact: Key,
        /// The device whose occurrence it is.
        device: Key,
        /// True for the withdrawal, false for the occurrence.
        withdrawal: bool,
        /// The draft, one per `(device, contact)`.
        draft: Draft,
    },
}

impl OwedOccurrence {
    /// The draft: `template` with its `at` replaced by [`Self::scope`] (its
    /// occurrence key must be [`Self::device`]).
    ///
    /// # Errors
    /// [`PlanError::Unsupported`] for a template of another device; as
    /// [`occurrence`].
    pub fn draft(&self, pen: &Pen, template: &Occurrence<'_>) -> Result<PlannedDraft, PlanError> {
        if template.occurrence_key_id != self.device {
            return Err(PlanError::Unsupported(
                "the template is another device's occurrence".into(),
            ));
        }
        if let OwedScope::Addressed(c) = &self.scope {
            let mut o = template.clone();
            o.at = BindingScope::SelfScope;
            o.for_key_id = Some(c);
            return Ok(PlannedDraft::Addressed {
                contact: c.clone(),
                device: self.device.clone(),
                withdrawal: false,
                draft: occurrence(pen, &o)?,
            });
        }
        let mut o = template.clone();
        o.for_key_id = None;
        o.at = self
            .scope
            .binding_scope()
            .ok_or_else(|| PlanError::Unsupported("no placement states this scope".into()))?;
        Ok(PlannedDraft::Row(occurrence(pen, &o)?))
    }
}

impl OwedWithdrawal {
    /// The `occurrence_revocation`: `template` with its placement replaced by
    /// [`Self::scope`] (its occurrence key must be [`Self::device`]).
    ///
    /// # Errors
    /// [`PlanError::Unsupported`] for another device's template, or a scope
    /// [`evict_device`] has no placement for; as [`evict_device`].
    pub fn draft(&self, pen: &Pen, template: &Eviction<'_>) -> Result<PlannedDraft, PlanError> {
        if template.occurrence_key_id != self.device {
            return Err(PlanError::Unsupported(
                "the template is another device's eviction".into(),
            ));
        }
        if let OwedScope::Addressed(c) = &self.scope {
            let mut e = *template;
            e.placement = GrantPlacement::SelfScope;
            e.for_key_id = Some(c);
            return Ok(PlannedDraft::Addressed {
                contact: c.clone(),
                device: self.device.clone(),
                withdrawal: true,
                draft: evict_device(pen, &e)?,
            });
        }
        let mut e = *template;
        e.for_key_id = None;
        e.placement = self.scope.grant_placement().ok_or_else(|| {
            PlanError::Unsupported("occurrence_revocation has no placement for this scope".into())
        })?;
        Ok(PlannedDraft::Row(evict_device(pen, &e)?))
    }
}

/// Read the facts for `person` and plan. `new_devices` are device keys the
/// caller is adding (a new device has no held row yet, so no read can find
/// it): each is owed a row per cohort.
///
/// A node is the person's when its one live owner is the person or one of the
/// person's live keys; the candidate nodes are read by owner (author) through
/// an index, never by a scan of the ownership family.
///
/// # Errors
/// [`PlanError::Read`].
pub async fn plan_occurrences<D>(
    dir: &D,
    person: &Key,
    new_devices: &[Key],
) -> Result<Plan, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let facts = read_facts(dir, person, new_devices).await?;
    Ok(plan(&facts))
}

/// The facts [`plan_occurrences`] decides over.
///
/// # Errors
/// [`PlanError::Read`].
pub async fn read_facts<D>(
    dir: &D,
    person: &Key,
    new_devices: &[Key],
) -> Result<PlanFacts, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let mut owners = crate::ask::seats::person_keys(dir, person).await?;
    owners.insert(person.clone());
    // Every node an owner binding of one of the person's keys is about: read
    // by author through the (family, author, row_id) index (V303).
    let mut nodes: BTreeSet<Key> = BTreeSet::new();
    for owner in &owners {
        for id in dir
            .edition2_rows_authored_in_family(&family_id(OWNERSHIP_PREFIX), owner)
            .await
            .map_err(rows::Error::from)?
        {
            if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
                nodes.insert(r.sub.clone());
            }
        }
    }
    let mut bindings = BTreeSet::new();
    for node in &nodes {
        let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await?;
        let ids = not_by_room_keys(dir, &ids).await?;
        let reading = match crate::ask::seats::owner_reading(dir, node, &ids).await {
            Ok(r) => r,
            Err(crate::ask::seats::AskError::Waiting { .. }) => continue,
            Err(e) => return Err(e.into()),
        };
        let owned = reading.owner.as_ref().is_some_and(|o| {
            owners.contains(o) && reading.nodes_of.get(o).is_some_and(|n| n.contains(node))
        });
        if !owned {
            continue;
        }
        bindings.extend(live_scopes(dir, &reading.live).await?);
    }
    // The devices: every live key of the person that an occurrence row adds,
    // with the scopes of its concluded rows.
    let mut held: BTreeMap<Key, BTreeSet<OwedScope>> = BTreeMap::new();
    for d in crate::ask::seats::devices_of(dir, person, true).await? {
        if !d.live {
            continue;
        }
        let Some(row) = d.occurrence_row else {
            continue;
        };
        let entry = held.entry(d.key.clone()).or_default();
        if crate::ask::seats::row_concluded(dir, &row).await? {
            if let Loaded::Row(r) = rows::load_row(dir, &row).await? {
                entry.extend(scope_of_row(&r));
            }
        }
    }
    for k in new_devices {
        held.entry(k.clone()).or_default();
    }
    Ok(PlanFacts {
        bindings,
        devices: held
            .into_iter()
            .map(|(device, held)| DeviceFacts { device, held })
            .collect(),
    })
}
