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
//! **The order is a rule, not a precaution (CC 3.3.6.4).** Of a new key's
//! per-cohort occurrence rows only the one at `self` is the roster change, the
//! proposal: it names the roster's landed head and is cosigned by the new key.
//! An occurrence of a key that is not yet seated is its own addition wherever
//! it sits, and two of them fork and seat nothing; so the rows at the other
//! cohorts are drafted only once the self add has concluded, and they name the
//! LANDED head (the head after it). Eviction mirrors it: the revocation at
//! `self` is the proposal, and the withdrawals of that key's rows at the other
//! cohorts are planned only after it has landed. And ONE roster change at a
//! time per person: two concurrent changes at one head (neither in the other's
//! past) seat neither, so while a change is open (held, not landed) no second
//! is planned, and a change held when another lands is re-drafted on the new
//! landed head.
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
use crate::federation::edition2::names::RowId;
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
    scope_stated(r.payload.as_ref()?)
}

/// The scope a row's payload states ([`OwedScope::from_members`]).
pub(super) fn scope_stated(p: &ciris_verify_core::cde::Value) -> Option<OwedScope> {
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
    let reading = match crate::ask::seats::owner_reading(
        dir,
        node,
        &ids,
        crate::ask::seats::Reader::Everyone,
    )
    .await
    {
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceFacts {
    /// The device key.
    pub device: Key,
    /// The scopes of its concluded occurrence rows. `self` held means the key
    /// is seated (its add has landed).
    pub held: BTreeSet<OwedScope>,
    /// A held, not concluded add of this key at `self`, with the heads it
    /// names (`None`: no such row).
    pub open_add: Option<Vec<[u8; 32]>>,
    /// A held, not concluded revocation of this key at `self`, with the heads
    /// it names.
    pub open_evict: Option<Vec<[u8; 32]>>,
    /// The caller is evicting this key and no revocation of it is held yet.
    pub evict_requested: bool,
    /// Its revocation at `self` has concluded: the key is off the roster.
    pub evicted: bool,
}

/// What the planner decides over.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanFacts {
    /// The scope of every live binding of every node the person owns
    /// (bindings only: a room seat places no device).
    pub bindings: BTreeSet<OwedScope>,
    /// The person's devices.
    pub devices: Vec<DeviceFacts>,
    /// The landed head of the person's roster: the tips of its concluded
    /// `self` rows (empty before any has concluded: the caller's own head
    /// stands).
    pub landed: Vec<[u8; 32]>,
    /// The held answers (assents) through which the concluded `self` rows
    /// stand, except those the landed rows already name: a planned change
    /// names them too (`refs.also.cites`), so that in its own past the
    /// devices those answers admitted are on the list.
    pub answers: Vec<[u8; 32]>,
}

/// An occurrence owed: `device`'s `identity:occurrence` at `scope`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedOccurrence {
    /// The device (occurrence key).
    pub device: Key,
    /// Where the row is to be placed.
    pub scope: OwedScope,
    /// The heads the row names: the landed head (empty: the template's).
    pub heads: Vec<[u8; 32]>,
    /// The answers the row also names ([`PlanFacts::answers`]).
    pub answers: Vec<[u8; 32]>,
}

/// A withdrawal owed: `device`'s occurrence at `scope` is held and no binding
/// places a device there any more; the `occurrence_revocation` states `scope`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedWithdrawal {
    /// The device whose occurrence ends.
    pub device: Key,
    /// The scope of the occurrence it ends (`self`: the eviction proposal).
    pub scope: OwedScope,
    /// The heads the row names: the landed head (empty: the template's).
    pub heads: Vec<[u8; 32]>,
    /// The answers the row also names ([`PlanFacts::answers`]).
    pub answers: Vec<[u8; 32]>,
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

/// The planner's decision. One occurrence per SEATED device per cohort, less
/// what is held; a withdrawal for each held occurrence at a scope no binding
/// places a device at. A key not yet seated is owed its `self` add only, and
/// at most one roster change (an add or an eviction) is planned per person
/// while none is open at the landed head (module docs). Ordered by device,
/// then scope.
#[must_use]
pub fn plan(f: &PlanFacts) -> Plan {
    let want = cohorts(f);
    let landed = &f.landed;
    let mut p = Plan::default();
    let mut devices: Vec<&DeviceFacts> = f.devices.iter().collect();
    devices.sort_by(|a, b| a.device.cmp(&b.device));
    let fresh = |h: &Option<Vec<[u8; 32]>>| h.as_ref().is_some_and(|h| h == landed);
    let stale = |h: &Option<Vec<[u8; 32]>>| h.as_ref().is_some_and(|h| h != landed);
    let open_at_landed = devices
        .iter()
        .any(|d| fresh(&d.open_add) || fresh(&d.open_evict));
    let mut proposed = false;
    for d in devices {
        if d.evicted {
            for s in d.held.iter().filter(|s| **s != OwedScope::SelfScope) {
                p.withdrawals.push(OwedWithdrawal {
                    device: d.device.clone(),
                    scope: s.clone(),
                    heads: landed.clone(),
                    answers: f.answers.clone(),
                });
            }
            continue;
        }
        let seated = d.held.contains(&OwedScope::SelfScope);
        if !seated {
            // The proposal: the self add alone.
            if !open_at_landed && !proposed && (d.open_add.is_none() || stale(&d.open_add)) {
                p.owed.push(OwedOccurrence {
                    device: d.device.clone(),
                    scope: OwedScope::SelfScope,
                    heads: landed.clone(),
                    answers: f.answers.clone(),
                });
                proposed = true;
            }
            continue;
        }
        let owes_revocation = (d.evict_requested && d.open_evict.is_none()) || stale(&d.open_evict);
        if owes_revocation && !open_at_landed && !proposed {
            p.withdrawals.push(OwedWithdrawal {
                device: d.device.clone(),
                scope: OwedScope::SelfScope,
                heads: landed.clone(),
                answers: f.answers.clone(),
            });
            proposed = true;
        }
        if d.open_evict.is_some() || d.evict_requested {
            continue;
        }
        for s in want.difference(&d.held) {
            p.owed.push(OwedOccurrence {
                device: d.device.clone(),
                scope: s.clone(),
                heads: landed.clone(),
                answers: f.answers.clone(),
            });
        }
        for s in d.held.difference(&want) {
            p.withdrawals.push(OwedWithdrawal {
                device: d.device.clone(),
                scope: s.clone(),
                heads: landed.clone(),
                answers: f.answers.clone(),
            });
        }
    }
    if crate::ask::verdict_log::enabled() {
        let heads: Vec<crate::federation::edition2::names::RowId> = landed
            .iter()
            .map(|h| crate::federation::edition2::names::RowId(*h))
            .collect();
        let (answer, reason) = if !p.owed.is_empty() || !p.withdrawals.is_empty() {
            (
                "counts",
                "the plan names the heads in force as the heads of what is owed",
            )
        } else if open_at_landed {
            (
                "waits",
                "a roster change is open at the landed heads, no other is planned",
            )
        } else {
            ("no_effect", "nothing is owed at the landed heads")
        };
        crate::ask::verdict_log::verdict_on("plan_heads", None, answer, reason, &heads, &[]);
    }
    p
}

/// Is a statement of `id` held and proven (a voice of its `iss`)?
async fn row_proven<D>(dir: &D, id: &RowId) -> Result<bool, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let proofs = rows::proof_state(dir).await;
    for b in dir
        .edition2_voices(id)
        .await
        .map_err(|e| PlanError::from(AudienceError::from(e)))?
    {
        if let Ok(v) = rows::decode_statement(&b) {
            if crate::ask::voice_gate::is_proven(dir, proofs.as_deref(), &v)
                .await
                .map_err(PlanError::from)?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// A template head that is not one of the heads in force is outdated: a
/// proposal never names an older head than the planner knows. The error names
/// the head in force. (No head in force: the template's stands.)
fn check_head(head: &[u8; 32], heads: &[[u8; 32]]) -> Result<(), PlanError> {
    if !heads.is_empty() && !heads.contains(head) {
        let newer: Vec<String> = heads.iter().map(hex::encode).collect();
        return Err(PlanError::Unsupported(format!(
            "the head {} is outdated: the head in force is {}",
            hex::encode(head),
            newer.join(", ")
        )));
    }
    Ok(())
}

/// The template's cites and the answers, each once.
fn with_answers(cites: &[[u8; 32]], answers: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut out = cites.to_vec();
    for a in answers {
        if !out.contains(a) {
            out.push(*a);
        }
    }
    out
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
        check_head(template.head, &self.heads)?;
        if let OwedScope::Addressed(c) = &self.scope {
            let cites = with_answers(template.cites, &self.answers);
            let mut o = template.clone();
            o.cites = &cites;
            if let Some((h, rest)) = self.heads.split_first() {
                o.head = h;
                o.further_heads = rest;
            }
            o.at = BindingScope::SelfScope;
            o.for_key_id = Some(c);
            return Ok(PlannedDraft::Addressed {
                contact: c.clone(),
                device: self.device.clone(),
                withdrawal: false,
                draft: occurrence(pen, &o)?,
            });
        }
        let cites = with_answers(template.cites, &self.answers);
        let mut o = template.clone();
        o.cites = &cites;
        o.for_key_id = None;
        if let Some((h, rest)) = self.heads.split_first() {
            o.head = h;
            o.further_heads = rest;
        }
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
        check_head(template.head, &self.heads)?;
        if let OwedScope::Addressed(c) = &self.scope {
            let cites = with_answers(template.cites, &self.answers);
            let mut e = *template;
            e.cites = &cites;
            if let Some((h, rest)) = self.heads.split_first() {
                e.head = h;
                e.further_heads = rest;
            }
            e.placement = GrantPlacement::SelfScope;
            e.for_key_id = Some(c);
            return Ok(PlannedDraft::Addressed {
                contact: c.clone(),
                device: self.device.clone(),
                withdrawal: true,
                draft: evict_device(pen, &e)?,
            });
        }
        let cites = with_answers(template.cites, &self.answers);
        let mut e = *template;
        e.cites = &cites;
        if let Some((h, rest)) = self.heads.split_first() {
            e.head = h;
            e.further_heads = rest;
        }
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

/// [`plan_occurrences`] with `evicting`: keys the caller is evicting (each is
/// owed its `self` revocation, the proposal, and its other-cohort rows end
/// only after it has landed).
///
/// # Errors
/// [`PlanError::Read`].
pub async fn plan_evictions<D>(
    dir: &D,
    person: &Key,
    new_devices: &[Key],
    evicting: &[Key],
) -> Result<Plan, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let facts = read_facts_evicting(dir, person, new_devices, evicting).await?;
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
    read_facts_evicting(dir, person, new_devices, &[]).await
}

/// [`read_facts`] with the keys being evicted.
///
/// # Errors
/// [`PlanError::Read`].
pub async fn read_facts_evicting<D>(
    dir: &D,
    person: &Key,
    new_devices: &[Key],
    evicting: &[Key],
) -> Result<PlanFacts, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    // The scopes of the live bindings of every node the person owns.
    let mut bindings = BTreeSet::new();
    for n in crate::ask::audience::owned_nodes(dir, person).await? {
        bindings.extend(live_scopes(dir, &n.bindings).await?);
    }
    // The devices: every key an occurrence row of the person adds, with the
    // scopes of its concluded rows, its open change at `self`, and whether a
    // revocation of it has concluded. The landed head is the tips of the
    // concluded `self` rows (adds and revocations).
    let mut by_key: BTreeMap<Key, DeviceFacts> = BTreeMap::new();
    let mut selfs: Vec<(RowId, Vec<RowId>)> = Vec::new();
    // The heads a row names: what the seat reading takes as its head and
    // every `head` / `further_heads` the row states, so a tip is a row no
    // other row stands on.
    let heads_of = |r: &PRow| {
        let mut h = r.seat.head.clone();
        for n in &r.refs {
            if (n.role == "head" || n.role == "further_heads") && !h.contains(&n.row) {
                h.push(n.row);
            }
        }
        h
    };
    for d in crate::ask::seats::devices_of(dir, person, true, crate::ask::seats::Reader::Everyone)
        .await?
    {
        let Some(row) = d.occurrence_row else {
            continue;
        };
        let Loaded::Row(r) = rows::load_row(dir, &row).await? else {
            continue;
        };
        let e = by_key.entry(d.key.clone()).or_insert_with(|| DeviceFacts {
            device: d.key.clone(),
            ..DeviceFacts::default()
        });
        // The identity's own pair row (identity = occurrence key = the
        // person) seats nothing and is no roster change: it opens no add and
        // lands no head. The person's first key is seated by its founding
        // record (set below), so the plan owes its row at the cohorts as it
        // does a device's.
        if d.key == *person {
            continue;
        }
        let scope = scope_of_row(&r);
        // A row whose past is not all held is not read here: it is left out,
        // as the list reading leaves it out, and the other rows are planned.
        // A copy placed at another scope is no roster change: it is held where
        // it is stored and proven (below); only a `self` row is read as
        // concluded.
        if matches!(&scope, Some(sc) if *sc != OwedScope::SelfScope) {
            continue;
        }
        let concluded = match crate::ask::seats::row_concluded(dir, &row).await {
            Ok(c) => c,
            Err(crate::ask::seats::AskError::Waiting { .. }) => continue,
            Err(e) => return Err(e.into()),
        };
        if concluded {
            if let Some(sc) = scope {
                if sc == OwedScope::SelfScope {
                    selfs.push((row, heads_of(&r)));
                }
                e.held.insert(sc);
            }
        } else if scope == Some(OwedScope::SelfScope) {
            e.open_add = Some(heads_of(&r).iter().map(|h| h.0).collect());
        }
    }
    // The copies at other scopes, held where stored and proven.
    for id in rows::rows_by_family(dir, &family_id("identity:occurrence")).await? {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let text = |m: &str| {
            r.payload
                .as_ref()
                .and_then(|p| p.get_text(m))
                .and_then(|v| v.as_text())
                .map(str::to_owned)
        };
        if text("identity_key_id").as_deref() != Some(person.as_str()) {
            continue;
        }
        let (Some(key), Some(sc)) = (text("occurrence_key_id"), scope_of_row(&r)) else {
            continue;
        };
        if sc == OwedScope::SelfScope || !row_proven(dir, &id).await? {
            continue;
        }
        crate::ask::verdict_log::verdict(
            "copy_held",
            Some(&id),
            "counts",
            "a copy at another scope is held where it is stored and proven",
            &[],
        );
        by_key
            .entry(key.clone())
            .or_insert_with(|| DeviceFacts {
                device: key.clone(),
                ..DeviceFacts::default()
            })
            .held
            .insert(sc);
    }
    let mut withdrawn_copies: Vec<(Key, OwedScope)> = Vec::new();
    for id in rows::rows_by_family(dir, &family_id("identity:occurrence_revocation")).await? {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let text = |m: &str| {
            r.payload
                .as_ref()
                .and_then(|p| p.get_text(m))
                .and_then(|v| v.as_text())
                .map(str::to_owned)
        };
        if text("identity_key_id").as_deref() != Some(person.as_str()) {
            continue;
        }
        let Some(key) = text("occurrence_key_id") else {
            continue;
        };
        match scope_of_row(&r) {
            Some(OwedScope::SelfScope) => {}
            Some(sc) => {
                // the withdrawal of a copy: it is not held any more
                if row_proven(dir, &id).await? {
                    crate::ask::verdict_log::verdict(
                        "copy_held",
                        Some(&id),
                        "no_effect",
                        "a copy's withdrawal is stored and proven: the copy is not held",
                        &[],
                    );
                    withdrawn_copies.push((key, sc));
                }
                continue;
            }
            None => continue,
        }
        let e = by_key.entry(key.clone()).or_insert_with(|| DeviceFacts {
            device: key.clone(),
            ..DeviceFacts::default()
        });
        let concluded = match crate::ask::seats::row_concluded(dir, &id).await {
            Ok(c) => c,
            Err(crate::ask::seats::AskError::Waiting { .. }) => continue,
            Err(e) => return Err(e.into()),
        };
        if concluded {
            selfs.push((id, heads_of(&r)));
            e.evicted = true;
        } else {
            e.open_evict = Some(heads_of(&r).iter().map(|h| h.0).collect());
        }
    }
    for (k, sc) in &withdrawn_copies {
        if let Some(e) = by_key.get_mut(k) {
            e.held.remove(sc);
        }
    }
    // The person's first key, where it carries its own pair row, is seated
    // from the start.
    if let Some(e) = by_key.get_mut(person) {
        e.held.insert(OwedScope::SelfScope);
    }
    // The tips: concluded self rows no other concluded self row names.
    let named: BTreeSet<RowId> = selfs.iter().flat_map(|(_, h)| h.iter().copied()).collect();
    let mut landed: Vec<[u8; 32]> = selfs
        .iter()
        .filter(|(id, _)| !named.contains(id))
        .map(|(id, _)| id.0)
        .collect();
    landed.sort_unstable();
    // The answers the concluded rows stand on: held rows that name one of
    // them as `answers`, unless a concluded row's heads already name them.
    let ids: Vec<RowId> = selfs.iter().map(|(id, _)| *id).collect();
    let answers = answers_standing_on(dir, &ids, &named).await?;
    for k in new_devices {
        by_key.entry(k.clone()).or_insert_with(|| DeviceFacts {
            device: k.clone(),
            ..DeviceFacts::default()
        });
    }
    for k in evicting {
        if let Some(e) = by_key.get_mut(k) {
            e.evict_requested = !e.evicted;
        }
    }
    // An open change's heads are as stored; the landed order is sorted.
    for e in by_key.values_mut() {
        for h in [&mut e.open_add, &mut e.open_evict].into_iter().flatten() {
            h.sort_unstable();
        }
    }
    Ok(PlanFacts {
        bindings,
        devices: by_key.into_values().collect(),
        landed,
        answers,
    })
}

/// The held answers (assents) through which `ids` stand: held rows that name
/// one of them as `answers`, except those `named` already holds or `ids`
/// themselves. Sorted. The planner names them in a planned change, and a
/// content grant to a device names them beside its roster heads, so that in
/// the row's own past the devices those answers admitted are on the list.
///
/// # Errors
/// The directory's read failures.
pub(crate) async fn answers_standing_on<D>(
    dir: &D,
    ids: &[RowId],
    named: &BTreeSet<RowId>,
) -> Result<Vec<[u8; 32]>, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut answers: Vec<[u8; 32]> = Vec::new();
    for id in ids {
        for a in dir.edition2_rows_naming(id, "answers").await? {
            if !named.contains(&a) && !ids.contains(&a) && !answers.contains(&a.0) {
                answers.push(a.0);
            }
        }
    }
    answers.sort_unstable();
    Ok(answers)
}
