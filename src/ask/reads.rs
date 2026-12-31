//! Reads the host asks of the store: a node's route, the nodes at a
//! destination, route changes since a cursor, and the feed's row id and class.
//!
//! Nothing here decides a rule over rows. A read that would need one returns
//! an error naming what is undecided, or hands the caller every row it holds
//! and lets the rule crate choose.

use crate::ask::route::{route_change, route_of, NodeRoute, RouteChange, RouteError};
use crate::ask::rows::{self, decode_statement, load_row, Loaded, Scan};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::FederationDirectory;
use crate::present::route::PRoute;
use crate::present::Key;
use crate::present::PresentError;
use std::collections::{BTreeMap, BTreeSet};

pub use crate::present::k5::route::KeyState;

/// Why a read could not be answered.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// A directory read failed (or the directory has no edition-2 store).
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A gathering read ([`rows::Scan`], [`rows::load_row`]) failed in a way
    /// no other variant names (a scan past its bound).
    #[error("gathering rows: {0}")]
    Gather(Box<rows::Error>),
    /// A held statement does not decode as the row it is held under, or is
    /// not a row statement at all. Never skipped.
    #[error("statement {statement:?} of row {row:?} does not decode: {why}")]
    Undecodable {
        /// The row id, where it was known.
        row: Option<RowId>,
        /// The statement id, where it was known.
        statement: Option<[u8; 32]>,
        /// What did not read.
        why: &'static str,
    },
    /// The bytes are a signed object that is not a row (a genesis bundle):
    /// it has no family and no row id, so it has no class.
    #[error("the statement is a signed object, not a row")]
    NotARowStatement,
    /// A held row cannot be presented as one row.
    #[error("row {0:?} is held and not presentable: {1}")]
    NotPresentable(RowId, PresentError),
    /// A held occurrence row carries a route that does not read.
    #[error("row {0:?}: {1}")]
    Route(RowId, RouteError),
}

impl From<crate::federation::Error> for ReadError {
    fn from(e: crate::federation::Error) -> Self {
        ReadError::Directory(Box::new(e))
    }
}

impl From<rows::Error> for ReadError {
    fn from(e: rows::Error) -> Self {
        match e {
            rows::Error::Directory(d) => ReadError::Directory(d),
            rows::Error::Undecodable { row, why } => ReadError::Undecodable {
                row: Some(row),
                statement: None,
                why,
            },
            rows::Error::NotARowStatement => ReadError::NotARowStatement,
            other => ReadError::Gather(Box::new(other)),
        }
    }
}

// ---- a node's route ---------------------------------------------------------

/// One held row that carries a route, with the held rows that name it as
/// their `refs.target`.
///
/// `replaced_by` and `withdrawn_by` are FACTS about held rows, not a verdict:
/// a row listed there may itself not be in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRoute {
    /// The occurrence row.
    pub row: RowId,
    /// The route it states.
    pub route: NodeRoute,
    /// Held rows that name this row as `refs.target` and that
    /// [`route_change`] reads as `Superseded` of this row, by row id.
    pub replaced_by: Vec<RowId>,
    /// Held rows that name this row as `refs.target` and that
    /// [`route_change`] reads as `Withdrawn` of this row, by row id.
    pub withdrawn_by: Vec<RowId>,
}

/// What [`node_route`] answers: the crate's `route::Answer`, one to one, with
/// the route read off the row where the answer names one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteAnswer {
    /// No binding of the key is in force.
    None,
    /// This binding is in force.
    InForce(RowId, Box<NodeRoute>),
    /// The key holds a pinned seat, and this is its binding (the caller's
    /// `pinned`, held and a binding of the key).
    Pinned(RowId, Box<NodeRoute>),
    /// These bindings, two or more, none in the past of another, are each
    /// unreplaced: NONE is usable until a binding of the key names them all.
    /// Do not dial or seal to any of them.
    Contested(BTreeSet<RowId>),
    /// The answer cannot be told until the caller holds this row.
    Undecided(RowId),
}

/// The occurrence family of a held row, from its first held statement;
/// `None` when no statement is held or the row is of another family.
async fn is_occurrence_row<D>(dir: &D, id: &RowId) -> Result<bool, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(bytes) = dir.edition2_voices(id).await?.into_iter().next() else {
        return Ok(false);
    };
    match decode_statement(&bytes) {
        Ok(a) => Ok(a.family == OCCURRENCE_FAMILY),
        // A signed object, not a row, cannot be a route change.
        Err("not_a_row_statement") => Ok(false),
        Err(why) => Err(ReadError::Undecodable {
            row: Some(*id),
            statement: None,
            why,
        }),
    }
}

/// Load one row that must be presented; anything else is an error.
async fn presented<D>(dir: &D, id: &RowId) -> Result<crate::present::PRow, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    match load_row(dir, id).await? {
        Loaded::Row(p) => Ok(*p),
        Loaded::NotPresentable { error, .. } => Err(ReadError::NotPresentable(*id, error)),
        // v62.8.0 — held, and no statement of it is a voice yet: asked by id,
        // it is held and not presentable (no statement by its author proven).
        Loaded::Unproven { .. } => Err(ReadError::NotPresentable(
            *id,
            crate::present::PresentError::NoAuthorStatement,
        )),
        Loaded::Absent => Err(ReadError::Undecodable {
            row: Some(*id),
            statement: None,
            why: "held_statement_without_row",
        }),
        Loaded::Object { .. } => Err(ReadError::Undecodable {
            row: Some(*id),
            statement: None,
            why: "row_id_holds_an_object",
        }),
    }
}

/// [`presented`] for a row whose id came from an index or from "rows naming
/// X" (not asked by id): a held row with no proven statement is skipped, as
/// if it were not held (`None`), and so is one that nobody who could state it
/// has stated ([`crate::present::PresentError::is_no_row_yet`]); every other
/// answer is [`presented`]'s.
async fn presented_if_proven<D>(
    dir: &D,
    id: &RowId,
) -> Result<Option<crate::present::PRow>, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    match load_row(dir, id).await? {
        Loaded::Unproven { .. } => Ok(None),
        Loaded::NotPresentable { error, .. } if error.is_no_row_yet() => Ok(None),
        _ => presented(dir, id).await.map(Some),
    }
}

/// Why [`key_linked_bound`] could not answer.
#[derive(Debug, thiserror::Error)]
pub enum BoundError {
    /// A route row read failed ([`ReadError`]).
    #[error("{0}")]
    Read(#[from] ReadError),
    /// A seat read of a key's links failed.
    #[error("links: {0}")]
    Links(#[from] crate::ask::seats::AskError),
    /// The links of the key lead to more keys than one read follows.
    #[error("the links of the key reach more than {0} keys")]
    TooWide(usize),
}

/// The most keys one [`key_linked_bound`] read follows.
pub const LINKED_BOUND_LIMIT: usize = 1_000;

/// The binding rows of `key` as the route rule reads them: every held, proven
/// occurrence-family row about the key, and every held owner binding of the
/// key that carries both of its statements (Kernel `route::Kind::OwnerBinding`;
/// CC 5.4.6: an owner binding is the node's announcement). Presented with no
/// instant read (the `ever_bound` rule reads none) and no conclusion.
///
/// An owner binding that holds one of its two statements only is no part of
/// the reading: without the node's own statement it counts for nothing, and
/// the owner's alone is a state every binding passes through.
async fn binding_rows<D>(dir: &D, key: &str) -> Result<Vec<PRoute>, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in rows::rows_about_in_family(dir, OCCURRENCE_FAMILY, key).await? {
        let Some(row) = presented_if_proven(dir, &id).await? else {
            continue;
        };
        out.push(PRoute::new(row, 0, false).map_err(|e| ReadError::Route(id, e))?);
    }
    for id in rows::rows_about_in_family(dir, &crate::ask::seats::ownership_family(), key).await? {
        let row = match presented_if_proven(dir, &id).await {
            Ok(Some(row)) => row,
            Ok(None) => continue,
            Err(ReadError::NotPresentable(_, e)) if e.is_half_a_binding() => continue,
            Err(e) => return Err(e),
        };
        out.push(PRoute::new(row, 0, false).map_err(|e| ReadError::Route(id, e))?);
    }
    Ok(out)
}

/// **Was `key` ever bound?** (kernel 0.6.27 `route::ever_bound`; CC 5.4.6 item
/// 1: an identity is anonymous "from its first run or never ... no later act
/// unlearns them".) True where a held binding of the key states a scope other
/// than `self`, whatever has since ended, replaced or withdrawn it, and
/// whatever the key's own state. Persist adds no rule: the kernel reads it.
///
/// # Errors
/// [`ReadError`]: a held row that is not presentable, or whose route does not
/// read, is an error naming the row.
pub async fn key_ever_bound<D>(dir: &D, key: &str) -> Result<bool, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(ever_bound_read(dir, key))).await
}

async fn ever_bound_read<D>(dir: &D, key: &str) -> Result<bool, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let rows = binding_rows(dir, key).await?;
    let refs: Vec<&PRoute> = rows.iter().collect();
    Ok(ciris_kernel5::route::ever_bound(&refs, &key.to_owned()))
}

/// **Is `key` linked to a key that was ever bound?** (kernel 0.6.27
/// `route::linked_bound` over `seat::linked_keys`; CC 5.4.6 item 1: "a fresh
/// user key and node key with no self roster shared with, and no row linking it
/// to, any announced identity of the person".) The kernel's rule is to ask
/// both at a key's first entry, and only [`key_ever_bound`] after. A key that
/// only cosigned a statement is no link.
///
/// # Errors
/// [`BoundError`].
pub async fn key_linked_bound<D>(dir: &D, key: &str) -> Result<bool, BoundError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(linked_bound_read(dir, key))).await
}

async fn linked_bound_read<D>(dir: &D, key: &str) -> Result<bool, BoundError>
where
    D: FederationDirectory + ?Sized,
{
    let key: Key = key.to_owned();
    // The links, read key by key (an async read each), then the kernel's
    // own walk over them.
    let mut links: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    let mut routes: Vec<PRoute> = Vec::new();
    let mut todo = vec![key.clone()];
    let mut seen: BTreeSet<Key> = BTreeSet::from([key.clone()]);
    while let Some(k) = todo.pop() {
        let l = crate::ask::seats::linked_keys_of(dir, &k).await?;
        for n in &l {
            if seen.insert(n.clone()) {
                if seen.len() > LINKED_BOUND_LIMIT {
                    return Err(BoundError::TooWide(LINKED_BOUND_LIMIT));
                }
                routes.extend(binding_rows(dir, n).await?);
                todo.push(n.clone());
            }
        }
        links.insert(k, l);
    }
    let refs: Vec<&PRoute> = routes.iter().collect();
    Ok(ciris_kernel5::route::linked_bound(
        &refs,
        &key,
        &|k: &Key| links.get(k).cloned().unwrap_or_default(),
    ))
}

/// The held rows naming `route`'s row as `refs.target`, split by what
/// [`route_change`] reads them as.
async fn changes_naming<D>(dir: &D, row: &RowId) -> Result<(Vec<RowId>, Vec<RowId>), ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let named: BTreeSet<RowId> = dir
        .edition2_rows_naming(row, "target")
        .await?
        .into_iter()
        .collect();
    let (mut replaced_by, mut withdrawn_by) = (Vec::new(), Vec::new());
    for n in named {
        // A row of another family that happens to name this one is no route
        // change, and need not be presentable for that to be so.
        if !is_occurrence_row(dir, &n).await? {
            continue;
        }
        let Some(change) = presented_if_proven(dir, &n).await? else {
            continue;
        };
        match route_change(&change) {
            Some(RouteChange::Superseded { previous, .. }) if previous == *row => {
                replaced_by.push(n);
            }
            Some(RouteChange::Withdrawn { target, .. }) if target == *row => {
                withdrawn_by.push(n);
            }
            _ => {}
        }
    }
    Ok((replaced_by, withdrawn_by))
}

async fn held_route<D>(dir: &D, row: RowId, route: NodeRoute) -> Result<HeldRoute, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let (replaced_by, withdrawn_by) = changes_naming(dir, &row).await?;
    Ok(HeldRoute {
        row,
        route,
        replaced_by,
        withdrawn_by,
    })
}

/// Is `key` a key whose held record gives an `identity_type` set without
/// `node`? Only a node carries a route (CC 3.3.6.2): a row of such a key that
/// states one is never read as a route. A key whose record is not held, or
/// whose records disagree, is not known to be a non-node.
async fn is_known_non_node<D>(dir: &D, key: &str) -> Result<bool, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(crate::ask::admit::identity_types_of(dir, key)
        .await?
        .is_some_and(|t| {
            !t.iter()
                .any(|x| x == crate::federation::types::identity_type::NODE)
        }))
}

/// Every held occurrence row about `node_key` (its CWT `sub`) that
/// [`route_of`] reads as carrying a route, each with the held rows that
/// replace or withdraw it. Ordered by row id, which means nothing.
///
/// A held row that is not presentable, or a route that does not read, is an
/// error naming the row; it is never skipped.
///
/// # Errors
/// [`ReadError`].
pub async fn node_routes<D>(dir: &D, node_key: &str) -> Result<Vec<HeldRoute>, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    if is_known_non_node(dir, node_key).await? {
        return Ok(out);
    }
    for id in rows::rows_about_in_family(dir, OCCURRENCE_FAMILY, node_key).await? {
        let Some(row) = presented_if_proven(dir, &id).await? else {
            continue;
        };
        if let Some(route) = route_of(&row).map_err(|e| ReadError::Route(id, e))? {
            out.push(held_route(dir, id, route).await?);
        }
    }
    Ok(out)
}

/// Why [`may_show_route`] could not answer.
#[derive(Debug, thiserror::Error)]
pub enum ShowError {
    /// A row read failed, or a route row of `me` does not read.
    #[error("{0}")]
    Read(#[from] ReadError),
    /// The audience read failed.
    #[error("audience: {0}")]
    Audience(#[from] crate::ask::audience::AudienceError),
}

/// v62.5.0 (CC 5.4.6) — **may `me`'s ROUTE be shown to `peer`?** That is,
/// may `peer` receive one of `me`'s standing route rows (the transport keys
/// and dial hints a node publishes). NOT the gate on a direct link: a punch
/// shows a public IP that is on no row, and [`may_show_address`] answers
/// that (v62.5.2; this read was the gate in 62.5.0 and 62.5.1, and let an
/// announced node accept a punch from anyone). "An identity occurrence is
/// served by its stated `cohort_scope` alone". So the answer is the one
/// audience function's ([`crate::ask::audience::may_receive_in`]) over `me`'s
/// standing route rows: `Yes` where one of them is `Yes` for `peer` (an
/// announced node at `federation`: anyone; a room: its co-members; an
/// addressed row: its contact; `self`: the person's own nodes). No second
/// audience rule lives here, and a contact is one-sided: `me`'s rows reach
/// whom `me`'s owner addressed, whatever the other side did.
///
/// A route row stands while no held row withdraws or replaces it
/// ([`route_change`]). Without a `Yes`: an error from any row, else
/// `Waiting` naming every row waited on, else the first `Undecided`, else
/// `No` (including a node that holds no route row at all).
///
/// `ctx` is the caller's, valid until the next statement is stored; the
/// peer's standing is read once per context.
///
/// # Errors
/// [`ShowError`].
pub async fn may_show_route<D>(
    dir: &D,
    ctx: &crate::ask::audience::AudienceContext,
    me: &Key,
    peer: &Key,
) -> Result<crate::ask::audience::MayReceive, ShowError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(show_read(dir, ctx, me, peer, false))).await
}

/// v62.5.2 — **may `me`'s ADDRESS be shown to `peer`?** The gate on a direct
/// link (a punch), which shows the peer `me`'s public IP and port. That
/// address is on no row: behind NAT it exists only in the punch. So this is
/// NOT [`may_show_route`]: a route row placed for everyone is public by
/// design and says nothing about whom `me`'s person chose. (Eric,
/// 2026-10-30 and 2026-12-08: a direct link forms only after the contact is
/// accepted; someone holding your code must not get your IP until you say
/// yes.)
///
/// `Yes` where any of these holds:
///
/// 1. `peer` is a node of `me`'s own person;
/// 2. `me`'s person holds a live owner binding ADDRESSED to `peer` (to its
///    key, its owner, its person or one of the person's keys): `me`'s person
///    added or accepted `peer`'s. The direction is `me`'s to `peer`'s only
///    (`audience::chosen_by_owner_read`);
/// 3. one of `me`'s standing route rows is addressed to exactly one contact
///    that is `peer`, or placed at `me`'s own self where `peer` is in it. A
///    route row placed for everyone does not count, and neither does one
///    placed in a room, a family or any other group: people who only share
///    a group do not see each other's address (CC 5.4.6, "only a peer the
///    owner addressed"). Two contacts who accepted each other get their link
///    through ground 2, not through the room they share.
///
/// Each end asks about itself, and a punch needs both ends: A, who added B,
/// answers `Yes` for B; B answers `Yes` for A only once B has accepted (B's
/// own addressed binding). A contact that is removed must have its addressed
/// binding withdrawn for the answer to turn `No`: a live binding stands.
///
/// v63.4.0 (CC 5.4.6: "A yes also ends when its giver's node refuses the
/// peer (CC 3.4), and the link returns to its forwarder") -- **a refusal is
/// read ahead of every ground.** Where `me` refuses `peer`
/// ([`crate::ask::claims::refused_at`]: the peer, a device of theirs or a
/// node they own) the answer is `No`, whatever `me`'s person addressed.
/// Where the refusal reading waits the answer is `Waiting` naming its rows,
/// never a `Yes`. Lifting the refusal gives the grounds their answer back.
///
/// Otherwise as [`may_show_route`]: an error from any row, else `Waiting`
/// naming every row waited on (never a `No` while a row is missing), else
/// the first `Undecided`, else `No`.
///
/// # Errors
/// [`ShowError`].
pub async fn may_show_address<D>(
    dir: &D,
    ctx: &crate::ask::audience::AudienceContext,
    me: &Key,
    peer: &Key,
) -> Result<crate::ask::audience::MayReceive, ShowError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(show_read(dir, ctx, me, peer, true))).await
}

/// CC 5.4.6, CC 3.4 -- **the refusal's answer to the address read**: `No`
/// where `me` refuses `peer`, `Waiting` where that cannot be told yet, `None`
/// where `me` does not refuse the peer (the grounds are read).
async fn address_refused<D>(
    dir: &D,
    me: &Key,
    peer: &Key,
) -> Result<Option<crate::ask::audience::MayReceive>, ShowError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::audience::{AudienceError, MayReceive};
    use crate::ask::claims::{self, RefusedAt};
    use crate::ask::verdict_log::verdict;
    if !claims::holds_config_rows(dir, me)
        .await
        .map_err(ReadError::from)?
    {
        return Ok(None);
    }
    let lacks = match claims::refused_at(dir, me, peer).await {
        Ok(RefusedAt::No) => return Ok(None),
        Ok(RefusedAt::Refused { rows, .. }) => {
            verdict(
                "show_address",
                rows.first(),
                "no_effect",
                "the node refuses the peer: its address is not shown",
                &[],
            );
            return Ok(Some(MayReceive::No));
        }
        Ok(RefusedAt::Waiting(lacks)) => lacks,
        Err(e) => match AudienceError::from(e) {
            AudienceError::Waiting { lacks } => lacks,
            other => return Err(other.into()),
        },
    };
    verdict(
        "show_address",
        None,
        "waits",
        "whether the node refuses the peer cannot be told yet",
        &lacks,
    );
    Ok(Some(MayReceive::Waiting { lacks }))
}

/// [`may_show_route`] (`address` false) and [`may_show_address`] (`address`
/// true).
async fn show_read<D>(
    dir: &D,
    ctx: &crate::ask::audience::AudienceContext,
    me: &Key,
    peer: &Key,
    address: bool,
) -> Result<crate::ask::audience::MayReceive, ShowError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::audience::{
        chosen_by_owner_read, may_receive_in, may_receive_named_in, AudienceError, Chosen,
        MayReceive,
    };
    let mut lacks: BTreeSet<RowId> = BTreeSet::new();
    if address {
        if let Some(answer) = address_refused(dir, me, peer).await? {
            return Ok(answer);
        }
        match chosen_by_owner_read(dir, ctx, me, peer).await {
            Ok(Chosen::Yes) => return Ok(MayReceive::Yes),
            Ok(Chosen::No) => {}
            Ok(Chosen::Waiting(l)) => lacks.extend(l),
            Err(AudienceError::Waiting { lacks: l }) => lacks.extend(l),
            Err(e) => return Err(e.into()),
        }
    }
    let mut undecided: Option<MayReceive> = None;
    let mut error: Option<ShowError> = None;
    for id in rows::rows_about_in_family(dir, OCCURRENCE_FAMILY, me)
        .await
        .map_err(ReadError::from)?
    {
        // CC 5.4.6: only a peer the owner addressed. A row placed in a room,
        // a family or any other group names its members as its audience, and
        // sharing a group is no choice of the owner's: it is no ground for an
        // address, and its group is not even resolved here.
        if address && names_a_group(dir, &id).await? {
            crate::ask::verdict_log::verdict(
                "show_address",
                Some(&id),
                "no_effect",
                "the route row is placed in a group: sharing a group does not show an address",
                &[],
            );
            continue;
        }
        let asked = if address {
            may_receive_named_in(dir, ctx, &id, peer).await
        } else {
            may_receive_in(dir, ctx, &id, peer).await
        };
        match asked {
            Ok(MayReceive::Yes) => {}
            Ok(MayReceive::Waiting { lacks: l }) => {
                lacks.extend(l);
                continue;
            }
            Ok(u @ MayReceive::Undecided { .. }) => {
                undecided.get_or_insert(u);
                continue;
            }
            Ok(MayReceive::No) => continue,
            Err(e) => {
                error.get_or_insert(e.into());
                continue;
            }
        }
        let row = match presented(dir, &id).await {
            Ok(r) => r,
            Err(ReadError::NotPresentable(..)) => {
                lacks.insert(id);
                continue;
            }
            Err(e) => {
                error.get_or_insert(e.into());
                continue;
            }
        };
        match route_of(&row) {
            Ok(Some(_)) => {}
            Ok(None) => continue,
            Err(e) => {
                error.get_or_insert(ReadError::Route(id, e).into());
                continue;
            }
        }
        let (replaced_by, withdrawn_by) = changes_naming(dir, &id).await?;
        if replaced_by.is_empty() && withdrawn_by.is_empty() {
            return Ok(MayReceive::Yes);
        }
    }
    if let Some(e) = error {
        return Err(e);
    }
    if !lacks.is_empty() {
        return Ok(MayReceive::Waiting {
            lacks: lacks.into_iter().collect(),
        });
    }
    Ok(undecided.unwrap_or(MayReceive::No))
}

/// Does the held row `id` name a room, a family or another group (the
/// members `community_id`, `family_id`, `group` of its payload, as the
/// content view reads them)? A row not held names none.
async fn names_a_group<D>(dir: &D, id: &RowId) -> Result<bool, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match load_row(dir, id).await? {
        Loaded::Row(r) => r.payload.as_ref().is_some_and(|p| {
            ["community_id", "family_id", "group"]
                .iter()
                .any(|m| p.get_text(m).and_then(|v| v.as_text()).is_some())
        }),
        _ => false,
    })
}

/// The causal past, as the crate's `Past` asks it: built beforehand from the
/// store (the crate's question is synchronous), one walk of the names per row.
struct PastOracle {
    /// Every id reached from each row by names, the row itself left out.
    reached: BTreeMap<RowId, BTreeSet<RowId>>,
    /// The ids a walk from each row reached that are not held.
    lacking: BTreeMap<RowId, BTreeSet<RowId>>,
}

impl crate::present::k5::conferral::Past<RowId> for PastOracle {
    fn in_past(&self, a: &RowId, b: &RowId) -> Result<bool, RowId> {
        let Some(reached) = self.reached.get(b) else {
            return Err(*b);
        };
        if reached.contains(a) {
            return Ok(true);
        }
        // A row not held may name `a`: the walk cannot tell.
        match self.lacking.get(b).and_then(|l| l.iter().next()) {
            Some(missing) => Err(*missing),
            None => Ok(false),
        }
    }
}

/// The rows that bear on one node key's route, presented, and the past
/// between them.
struct Gathered {
    rows: Vec<PRoute>,
    oracle: PastOracle,
}

/// The caller's inputs to a route read that are not per node key.
#[derive(Clone, Copy, Debug)]
pub struct RouteContext<'a> {
    /// The instant `expired` reads, POSIX ms, STATED by the caller (never the
    /// host clock).
    pub now_ms: i64,
    /// Withdrawals the caller says are admitted and concluded though signed by
    /// no voice of their target (an eviction under the self roster's count).
    // NEEDS A RULE(lead): no producing function identified.
    pub concluding: &'a BTreeSet<RowId>,
    /// The most rows one causal-past walk reads.
    pub past_limit: usize,
}

async fn gather<D>(
    dir: &D,
    node_key: &str,
    pinned: Option<&RowId>,
    ctx: &RouteContext<'_>,
) -> Result<Gathered, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    // The key's own occurrence-family rows, then every occurrence-family row
    // that names one of those as its `refs.target`, and so on.
    let mut ids: BTreeSet<RowId> = BTreeSet::new();
    if !is_known_non_node(dir, node_key).await? {
        ids.extend(rows::rows_about_in_family(dir, OCCURRENCE_FAMILY, node_key).await?);
        ids.extend(pinned.copied());
    }
    let mut rows_out: BTreeMap<RowId, PRoute> = BTreeMap::new();
    let mut todo: Vec<RowId> = ids.iter().copied().collect();
    while let Some(id) = todo.pop() {
        if rows_out.contains_key(&id) {
            continue;
        }
        // A pinned row that is not held is the crate's `Undecided`.
        if pinned == Some(&id)
            && matches!(
                load_row(dir, &id).await?,
                Loaded::Absent | Loaded::Unproven { .. }
            )
        {
            continue;
        }
        let Some(row) = presented_if_proven(dir, &id).await? else {
            continue;
        };
        let pr = PRoute::new(row, ctx.now_ms, ctx.concluding.contains(&id))
            .map_err(|e| ReadError::Route(id, e))?;
        if pr.route().is_some() {
            for n in dir.edition2_rows_naming(&id, "target").await? {
                if !rows_out.contains_key(&n) && is_occurrence_row(dir, &n).await? {
                    todo.push(n);
                }
            }
        }
        rows_out.insert(id, pr);
    }
    let mut oracle = PastOracle {
        reached: BTreeMap::new(),
        lacking: BTreeMap::new(),
    };
    for id in rows_out.keys() {
        let past = rows::past_of(dir, id, ctx.past_limit).await?;
        let mut reached: BTreeSet<RowId> = past.rows.keys().copied().collect();
        reached.extend(past.objects.iter().copied());
        reached.extend(past.not_presentable.iter().map(|(i, _)| *i));
        reached.extend(past.lacks.iter().copied());
        reached.remove(id);
        oracle.lacking.insert(*id, past.lacks);
        oracle.reached.insert(*id, reached);
    }
    Ok(Gathered {
        rows: rows_out.into_values().collect(),
        oracle,
    })
}

fn answer_of(
    g: &Gathered,
    node_key: &Key,
    key_state: KeyState,
    pinned: Option<&RowId>,
) -> Result<RouteAnswer, ReadError> {
    use crate::present::k5::route::{in_force, Answer, Pin};
    let refs: Vec<&PRoute> = g.rows.iter().collect();
    let route_of_id = |id: &RowId| -> Result<Box<NodeRoute>, ReadError> {
        g.rows
            .iter()
            .find(|r| r.row().id == *id)
            .and_then(|r| r.route().cloned())
            .map(Box::new)
            .ok_or(ReadError::Undecodable {
                row: Some(*id),
                statement: None,
                why: "answer_row_without_route",
            })
    };
    Ok(
        match in_force(
            &refs,
            node_key,
            key_state,
            pinned.map(Pin::Cited),
            &g.oracle,
        ) {
            Answer::None => RouteAnswer::None,
            Answer::InForce(id) => RouteAnswer::InForce(id, route_of_id(&id)?),
            Answer::Pinned(id) => RouteAnswer::Pinned(id, route_of_id(&id)?),
            Answer::Contested(set) => RouteAnswer::Contested(set),
            Answer::Undecided(id) => RouteAnswer::Undecided(id),
        },
    )
}

/// The route row in force for `node_key`, as the rule crate answers it
/// (`route::in_force`) over the node key's occurrence-family rows, the rows
/// that name them as `refs.target`, and the causal past between them. Which
/// row is in force is the crate's answer and is mapped one to one; nothing
/// here replaces, withdraws or picks a row, and a signer-stated instant,
/// arrival order or row id never decides.
///
/// Inputs the CALLER supplies (none is computed here):
/// - `key_state`: how the node key stands now, from the key lane: `Revoked`
///   where the key's own `key:revocation` is held, else `Lapsed` where
///   `key_end::live` is false, else `Live` (`key_end`, WIRE_MAP 7.14).
/// - `pinned`: the binding of the key's seat that the bundle in force cites
///   under `refs.also.cites`, replaced by the newest `transport:canonical_rebind`
///   that concluded over that bundle's holders; from `root::Root::in_force`.
///   `None` where the key holds no seat.
/// - `ctx`: the instant `expired` reads, the withdrawals the caller says
///   conclude, and the walk bound ([`RouteContext`]).
///
/// A usable route is `InForce` or `Pinned`. `Contested` and `None` give none.
///
/// # Errors
/// [`ReadError`]: a held row that is not presentable, or whose route does not
/// read, is an error naming the row; it is never skipped.
pub async fn node_route<D>(
    dir: &D,
    node_key: &str,
    key_state: KeyState,
    pinned: Option<&RowId>,
    ctx: &RouteContext<'_>,
) -> Result<RouteAnswer, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let g = gather(dir, node_key, pinned, ctx).await?;
    answer_of(&g, &node_key.to_owned(), key_state, pinned)
}

/// One node in force (or pinned) at a destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeAtHit {
    /// The node key.
    pub node_key: Key,
    /// The binding.
    pub row: RowId,
    /// The route it states.
    pub route: Box<NodeRoute>,
    /// The binding is the key's pinned seat.
    pub pinned: bool,
}

/// What [`node_at`] answers: every node key whose route is usable at the
/// destination, and the nodes that are not yet decided there.
///
/// More than one entry in `in_force` means more than one node states the same
/// destination. The route rule is per node key; the crate has no answer for
/// which node wins a destination, and none is chosen here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodesAt {
    /// Nodes whose route in force (or pinned) has the destination.
    pub in_force: Vec<NodeAtHit>,
    /// Nodes whose contested bindings include one at the destination: no
    /// route of theirs is usable.
    pub contested: Vec<(Key, BTreeSet<RowId>)>,
    /// Nodes whose answer waits on a row, and that hold a binding at the
    /// destination.
    pub undecided: Vec<(Key, RowId)>,
}

/// The nodes at one destination: for each node key with an occurrence row
/// held, [`node_route`], keeping the nodes whose answer has a binding whose
/// `destination_hash` is `destination_hash` (compared as stated on the row;
/// none is derived).
///
/// `key_state` and `pinned` are the caller's inputs of [`node_route`], asked
/// per node key.
// SLOW(lead): reads every held statement to find the node keys (see the
// report, MISSING READS).
///
/// # Errors
/// As [`node_route`], and [`ReadError::Gather`] for a scan past its bound.
pub async fn node_at<D>(
    dir: &D,
    destination_hash: [u8; 16],
    key_state: &(dyn Fn(&Key) -> KeyState + Sync),
    pinned: &(dyn Fn(&Key) -> Option<RowId> + Sync),
    ctx: &RouteContext<'_>,
) -> Result<NodesAt, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    // v62.5.1 — only a node with a held occurrence row stating this
    // destination (or one whose hash does not read) can be in the answer:
    // an in-force, pinned, contested or undecided hit is such a row.
    let scan = Scan::shared(dir).await?;
    let nodes: BTreeSet<Key> = scan
        .rows
        .values()
        .filter(|r| r.family == OCCURRENCE_FAMILY && r.may_be_at(&destination_hash))
        .map(|r| r.sub.clone())
        .collect();
    let mut out = NodesAt::default();
    for node in nodes {
        let pin = pinned(&node);
        let g = gather(dir, &node, pin.as_ref(), ctx).await?;
        let at_dest = |id: &RowId| {
            g.rows
                .iter()
                .find(|r| r.row().id == *id)
                .and_then(|r| r.route())
                .is_some_and(|r| r.destination_hash == destination_hash)
        };
        match answer_of(&g, &node, key_state(&node), pin.as_ref())? {
            RouteAnswer::InForce(row, route) if route.destination_hash == destination_hash => {
                out.in_force.push(NodeAtHit {
                    node_key: node,
                    row,
                    route,
                    pinned: false,
                });
            }
            RouteAnswer::Pinned(row, route) if route.destination_hash == destination_hash => {
                out.in_force.push(NodeAtHit {
                    node_key: node,
                    row,
                    route,
                    pinned: true,
                });
            }
            RouteAnswer::Contested(set) if set.iter().any(at_dest) => {
                out.contested.push((node, set));
            }
            RouteAnswer::Undecided(row) if g.rows.iter().any(|r| at_dest(&r.row().id)) => {
                out.undecided.push((node, row));
            }
            _ => {}
        }
    }
    Ok(out)
}

// ---- route changes since a cursor ------------------------------------------

/// A page of route changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteChanges {
    /// The rows this page examined that [`route_change`] recognises, in feed
    /// order, each row once.
    pub changes: Vec<(RowId, RouteChange)>,
    /// The cursor of the LAST statement examined (not the last kept); `None`
    /// only when nothing was examined. Pass it back to read on.
    pub next: Option<StatementCursor>,
    /// Occurrence rows this page examined that are held and not presentable
    /// yet (a voice is missing). They are not changes. The missing voice, when
    /// it lands, is a later statement and the row is examined again then.
    pub not_presentable: Vec<(RowId, PresentError)>,
}

/// Page the statement feed from `cursor` (at most `limit`, which the store
/// clamps), and keep the rows [`route_change`] recognises. A recognition from
/// one row: whether a change is in force is the rule crate's answer.
///
/// v62.8.0 — an occurrence row none of whose statements is a proven voice yet
/// is left out of the page and the cursor moves on; the key record that
/// completes its proof, when it lands, is a later statement, and the page that
/// examines it examines again every held occurrence row of that key's lane
/// (rows naming the key as `sub`, identity key or occurrence key), so the
/// change is reported then. The lane is read by the store's indexes
/// (`rows::key_lane_of`), only occurrence-family rows are kept, each once
/// per page. The same holds when the page presents an occurrence row that
/// binds a key (`occurrence_key_id`): the lane of that key is examined, and the
/// lane of a key is read at most once per page, so a page of N statements
/// costs at most N lane reads. A lane read that answers a bound is skipped
/// (`route_feed_lane_skipped`), never an error.
///
/// A row appears at most once per page. A row held as several statements
/// appears on each page that holds one of them: with a `limit` of 1 it
/// necessarily appears on successive pages, so a caller must treat a repeated
/// row id as idempotent.
///
/// # Errors
/// [`ReadError`].
pub async fn node_routes_changed_since<D>(
    dir: &D,
    cursor: Option<&StatementCursor>,
    limit: u32,
) -> Result<RouteChanges, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let page = dir.edition2_statements_since(cursor, limit).await?;
    let mut out = RouteChanges {
        changes: Vec::new(),
        next: page.last().map(|s| s.cursor),
        not_presentable: Vec::new(),
    };
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    // The keys whose lane this page has read: a lane is read at most once.
    let mut lanes: BTreeSet<Key> = BTreeSet::new();
    for s in &page {
        // A signed object (a genesis bundle) is in the feed and is no row.
        if RowId::of_statement(&s.bytes).is_none() {
            continue;
        }
        let a = decode_statement(&s.bytes).map_err(|why| ReadError::Undecodable {
            row: None,
            statement: Some(s.cursor.statement_id),
            why,
        })?;
        // v62.8.0 — a key record landing is the missing proof of every
        // occurrence in its key's lane: those rows are examined again now.
        if a.family == crate::federation::edition2::emit::KEY_RECORD_FAMILY {
            reexamine_lane(dir, &a.sub, &mut lanes, &mut seen, &mut out).await?;
            continue;
        }
        if a.family != OCCURRENCE_FAMILY || !seen.insert(a.row_id) {
            continue;
        }
        // An occurrence that binds a key under its issuer is the missing
        // proof of the occurrence rows signed by that key.
        if let Some(bound) =
            examine_route_row(dir, &a.row_id, Some(a.statement_id), &mut out).await?
        {
            reexamine_lane(dir, &bound, &mut lanes, &mut seen, &mut out).await?;
        }
    }
    Ok(out)
}

/// One occurrence row of the route-change feed: kept when [`route_change`]
/// recognises it, reported when held and not presentable, left out when none
/// of its statements is a proven voice yet.
async fn examine_route_row<D>(
    dir: &D,
    id: &RowId,
    statement: Option<[u8; 32]>,
    out: &mut RouteChanges,
) -> Result<Option<Key>, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let mut bound = None;
    match load_row(dir, id).await? {
        Loaded::Row(p) => {
            if let Some(c) = route_change(&p) {
                if !is_known_non_node(dir, &p.sub).await? {
                    out.changes.push((*id, c));
                }
            }
            // The key this presented row binds, for the lane re-examination.
            bound = p
                .payload
                .as_ref()
                .and_then(|v| v.get_text("occurrence_key_id"))
                .and_then(ciris_verify_core::cde::Value::as_text)
                .map(str::to_owned);
        }
        Loaded::NotPresentable { error, .. } => out.not_presentable.push((*id, error)),
        // v62.8.0 — not a voice yet: left out of the change list.
        Loaded::Unproven { .. } => {}
        Loaded::Absent | Loaded::Object { .. } => {
            return Err(ReadError::Undecodable {
                row: Some(*id),
                statement,
                why: "fed_statement_not_held_as_a_row",
            })
        }
    }
    Ok(bound)
}

/// Examine again every held occurrence-family row in `key`'s lane
/// ([`rows::key_lane_of`]: the rows naming the key as `sub`, identity key or
/// occurrence key; the store's indexes, no scan), each once per page, and the
/// lane of a key at most once per page. BEST EFFORT: the lane index counts
/// unproven rows too, so a lane past its bound (or any lane error that is not
/// a directory failure) skips the re-examination for that key
/// (`route_feed_lane_skipped`) and the page goes on; only a directory failure
/// propagates. A row examined here starts no further lane read.
async fn reexamine_lane<D>(
    dir: &D,
    key: &Key,
    lanes: &mut BTreeSet<Key>,
    seen: &mut BTreeSet<RowId>,
    out: &mut RouteChanges,
) -> Result<(), ReadError>
where
    D: FederationDirectory + ?Sized,
{
    if !lanes.insert(key.clone()) {
        return Ok(());
    }
    let lane = match rows::key_lane_of(dir, std::slice::from_ref(key)).await {
        Ok(l) => l,
        Err(e @ rows::Error::Directory(_)) => return Err(e.into()),
        Err(_) => {
            crate::ask::counters::bump(&crate::ask::counters::ROUTE_FEED_LANE_SKIPPED);
            return Ok(());
        }
    };
    for id in lane {
        if seen.contains(&id) || !is_occurrence_row(dir, &id).await? {
            continue;
        }
        seen.insert(id);
        examine_route_row(dir, &id, None, out).await?;
    }
    Ok(())
}

// ---- the feed's item ids and class -----------------------------------------

/// The order in which a peer is offered statements: lower first.
///
/// The class is a serving ORDER only. It changes nothing about a statement's
/// validity or who may be served it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FeedClass {
    /// Key records and revocations, occurrences, owner bindings, trust roots.
    Identity = 0,
    /// The accord's own rows: lifecycle, invocations, the dignity row.
    Accord = 1,
    /// Group rosters, membership, key grants, consent, and the rows of a room's
    /// encrypted group.
    Membership = 2,
    /// A room's chat rows.
    Chat = 3,
    /// Everything else, and any family not in [`FEED_CLASSES`].
    Rest = 4,
    /// File rows, stream heads and their delivery acknowledgements: bulk,
    /// served last.
    File = 5,
}

/// Every family id with a class other than [`FeedClass::Rest`], each spelled
/// exactly once as a row header writes it (`{name}` written `.name`). The one
/// place the table is kept: [`feed_class_of`] reads nothing else. A family
/// not here is `Rest`.
pub const FEED_CLASSES: &[(&str, FeedClass)] = &[
    // Identity
    ("key:record", FeedClass::Identity),
    ("key:revocation", FeedClass::Identity),
    ("identity:occurrence", FeedClass::Identity),
    ("identity:occurrence_revocation", FeedClass::Identity),
    (
        "ownership:.relation:.target_kind:.version",
        FeedClass::Identity,
    ),
    // A root grant (`present::root::GRANT_FAMILY`).
    ("trust:.job:.version", FeedClass::Identity),
    // Membership
    ("group:roster", FeedClass::Membership),
    ("membership:.stage", FeedClass::Membership),
    ("key_grant:.axis", FeedClass::Membership),
    ("consent:community_trust", FeedClass::Membership),
    ("consent:decay:.stage", FeedClass::Membership),
    ("consent:deletion_complete", FeedClass::Membership),
    ("consent:deletion_sla:.days", FeedClass::Membership),
    ("consent:partnership_accept", FeedClass::Membership),
    ("consent:partnership_grant", FeedClass::Membership),
    ("consent:replication:.version", FeedClass::Membership),
    ("consent:scope:.kind", FeedClass::Membership),
    ("consent:state:.stance", FeedClass::Membership),
    ("consent:stream:.kind", FeedClass::Membership),
    ("consent:.kind", FeedClass::Membership),
    // v63.9.0 (CIRISEdge#1287) — an encrypted group's own rows: last of all, a call's
    // commit stood behind every message a device had missed.
    ("mls:commit", FeedClass::Membership),
    ("mls:key_package", FeedClass::Membership),
    ("mls:leaf_vouch", FeedClass::Membership),
    ("mls:welcome", FeedClass::Membership),
    // Accord
    ("accord:.", FeedClass::Accord),
    ("accord:human_dignity", FeedClass::Accord),
    ("accord:invoke:constitutional:.halt_id", FeedClass::Accord),
    ("accord:invoke:drill:.drill_id", FeedClass::Accord),
    ("accord:invoke:notify:.notify_id", FeedClass::Accord),
    ("accord:lifecycle", FeedClass::Accord),
    ("accord:lifecycle:.kind", FeedClass::Accord),
    // Chat
    ("chat:.", FeedClass::Chat),
    // File
    ("file:.version", FeedClass::File),
    ("stream:head", FeedClass::File),
    ("delivery_ack:.stream_id", FeedClass::File),
];

/// The class of one family id, by exact equality with an entry of
/// [`FEED_CLASSES`] (no prefix or substring match). A family not there is
/// [`FeedClass::Rest`]. Changes nothing about validity or audience.
#[must_use]
pub fn feed_class_of(family: &str) -> FeedClass {
    FEED_CLASSES
        .iter()
        .find(|(f, _)| *f == family)
        .map_or(FeedClass::Rest, |(_, c)| *c)
}

/// One feed statement, named and classed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedItem {
    /// The statement id.
    pub statement_id: [u8; 32],
    /// The row id the statement is a voice of.
    pub row: RowId,
    /// The serving order of its family. Changes nothing about validity or
    /// audience.
    pub class: FeedClass,
    /// v62.0.2 — the row's family HEADER as signed, the pattern
    /// (`membership:.stage`, `key_grant:.axis`, `chat:.`). Several kinds of
    /// row share one header; [`Self::dimension`] tells them apart.
    pub family: String,
    /// v62.0.3 — the row's own `dimension` payload member, when it states one
    /// (`membership:removal:v1`, `membership:proposal:v1`,
    /// `key_grant:epoch:v1`): the concrete kind within its family.
    pub dimension: Option<String>,
    /// v62.0.3 — the statement's encoded length in bytes, so a host routes a
    /// row over the large-row threshold (`planes::LARGE_ROW_BYTES`) by size.
    pub size: usize,
}

/// Name and class one held statement from its bytes. The class is decided
/// from the row's family alone ([`feed_class_of`]).
///
/// # Errors
/// [`ReadError::NotARowStatement`] for bytes that are not a row statement (a
/// signed object such as a genesis bundle has no family, so no class; the
/// caller decides its order);
/// [`ReadError::Undecodable`] for bytes that do not read.
pub fn feed_item(bytes: &[u8]) -> Result<FeedItem, ReadError> {
    if RowId::of_statement(bytes).is_none() {
        return Err(ReadError::NotARowStatement);
    }
    let a = decode_statement(bytes).map_err(|why| ReadError::Undecodable {
        row: None,
        statement: None,
        why,
    })?;
    Ok(FeedItem {
        statement_id: a.statement_id,
        row: a.row_id,
        class: feed_class_of(&a.family),
        family: a.family.to_string(),
        size: bytes.len(),
        dimension: a
            .payload
            .get_text("dimension")
            .and_then(|v| v.as_text())
            .map(str::to_owned),
    })
}

// ---- an agent's deferrals and identity amendments (CC 3.1.5) --------------

/// The held deferral-plane rows about one agent, by row id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentDeferrals {
    /// `deferral:request:v1` rows about the agent.
    pub requests: Vec<RowId>,
    /// `deferral:response:{approved,rejected}:v1` rows about the agent.
    pub responses: Vec<RowId>,
    /// `identity_amendment:v1` rows about the agent; the chain is each row's
    /// `refs.prev`.
    pub amendments: Vec<RowId>,
}

/// The deferral requests, the responses to them and the identity amendments
/// held about `agent`. Rows only: whether an amendment is authorised (its
/// cited response approved, answering this agent's request, with the same
/// `amendment_digest`) is read from the rows by the caller in 62.0.
///
/// # Errors
/// [`ReadError`] from the row reads.
pub async fn deferrals_of<D>(
    dir: &D,
    agent: &str,
) -> Result<AgentDeferrals, crate::ask::rows::Error>
where
    D: crate::federation::FederationDirectory + ?Sized,
{
    use crate::ask::rows::rows_about_in_family;
    use ciris_verify_core::namespace_match::family_id;
    Ok(AgentDeferrals {
        requests: rows_about_in_family(dir, &family_id("deferral:request"), agent).await?,
        responses: rows_about_in_family(dir, &family_id("deferral:response:{outcome}"), agent)
            .await?,
        amendments: rows_about_in_family(dir, &family_id("identity_amendment"), agent).await?,
    })
}

// ---- location proofs (CC 3.3.3; CIRISServer#912) ---------------------------

/// The family id a `location_proof:{version}` row is stated under (header
/// -70002), and that its `withdraws` carries.
#[must_use]
pub fn location_proof_family() -> String {
    ciris_verify_core::namespace_match::family_id("location_proof:{version}")
}

/// One held `location_proof` row, read off its statement. `withdrawn_by` is
/// a FACT about held rows, not a verdict: whether the proof is in force at an
/// instant (its `valid_until`, a withdrawal by its attester) is the rule
/// crate's reading, and so is whether its cell is inside a geographic room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldLocationProof {
    /// The proof's row.
    pub row: RowId,
    /// Its first held statement, as signed (what v61's signed wrapper carried).
    pub statement: Vec<u8>,
    /// The subject (`sub`, = the author: a proof is subject-only).
    pub subject: String,
    /// The H3 cell, lowercase hex.
    pub cell_id: String,
    /// The cell's resolution.
    pub cell_resolution: u8,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms, where stated.
    pub valid_until_ms: Option<u64>,
    /// `attestation_evidence`, where stated.
    pub attestation_evidence: Option<Vec<u8>>,
    /// `cohort_scope` as stated.
    pub cohort_scope: Option<String>,
    /// `community_id` as stated (a room placement).
    pub community_id: Option<String>,
    /// Held `withdraws` rows of this family naming this row as `refs.target`,
    /// IN THE SUBJECT'S VOICE: a proven statement whose `iss` is this proof's
    /// subject (CC 3.3.3: only the subject withdraws its own proof).
    pub withdrawn_by: Vec<RowId>,
}

/// The subject (`sub`) of the first held statement of `row` that decodes in
/// `family`; `None` when none does.
async fn held_subject_in<D>(dir: &D, row: &RowId, family: &str) -> Result<Option<String>, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    for bytes in dir.edition2_voices(row).await? {
        if let Ok(t) = decode_statement(&bytes) {
            if t.family == family {
                return Ok(Some(t.sub));
            }
        }
    }
    Ok(None)
}

/// A page of location-proof rows from the statement feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocationProofPage {
    /// The proofs this page examined, in feed order, each row once.
    pub proofs: Vec<HeldLocationProof>,
    /// The withdrawals this page examined IN THE SUBJECT'S VOICE: `(withdrawal
    /// row, the proof it names as refs.target)`, in feed order. A proven
    /// withdrawal whose `iss` is not the proof's subject is not listed
    /// (CC 3.3.3: a proof is withdrawn by its subject), nor is one whose
    /// target is not held.
    pub withdrawals: Vec<(RowId, RowId)>,
    /// The cursor of the LAST statement examined (not the last kept); `None`
    /// only when nothing was examined. Pass it back to read on.
    pub next: Option<StatementCursor>,
}

fn undecodable(row: RowId, why: &'static str) -> ReadError {
    ReadError::Undecodable {
        row: Some(row),
        statement: None,
        why,
    }
}

/// Read one decoded `location_proof` `scores` row's members. A member the
/// door required that does not read is an error naming the row.
async fn held_location_proof<D>(
    dir: &D,
    a: crate::federation::edition2::door::AdmittedRow,
) -> Result<HeldLocationProof, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    use ciris_verify_core::cde::Value;
    let p = &a.payload;
    let text = |m: &str| p.get_text(m).and_then(Value::as_text).map(str::to_owned);
    let uint = |m: &str| p.get_text(m).and_then(Value::as_u64);
    let cell_id = text("cell_id").ok_or_else(|| undecodable(a.row_id, "cell_id"))?;
    let cell_resolution = uint("cell_resolution")
        .and_then(|r| u8::try_from(r).ok())
        .ok_or_else(|| undecodable(a.row_id, "cell_resolution"))?;
    let family = location_proof_family();
    let mut withdrawn_by = Vec::new();
    let named: BTreeSet<RowId> = dir
        .edition2_rows_naming(&a.row_id, "target")
        .await?
        .into_iter()
        .collect();
    for n in named {
        // v62.8.0 — a withdrawal counts when SOME statement of its row is a
        // proven voice; an unproven statement of it is no withdrawal.
        let state = rows::proof_state(dir).await;
        for bytes in dir.edition2_voices(&n).await? {
            let w = decode_statement(&bytes).map_err(|why| undecodable(n, why))?;
            if w.family == family
                && w.row_type == crate::federation::types::attestation_type::WITHDRAWS
                // v62.8.0 (CC 3.3.3) — only the proof's SUBJECT withdraws it.
                && w.iss == a.sub
                && crate::ask::voice_gate::is_proven(dir, state.as_deref(), &w).await?
            {
                withdrawn_by.push(n);
                break;
            }
        }
    }
    Ok(HeldLocationProof {
        row: a.row_id,
        subject: a.sub.clone(),
        cell_id,
        cell_resolution,
        asserted_at_ms: a.asserted_at_ms,
        valid_until_ms: uint("valid_until"),
        attestation_evidence: p
            .get_text("attestation_evidence")
            .and_then(Value::as_bytes)
            .map(<[u8]>::to_vec),
        cohort_scope: text("cohort_scope"),
        community_id: text("community_id"),
        withdrawn_by,
        statement: a.bytes,
    })
}

/// **Every held location proof about `subject`** (v62.0.3, CIRISServer#912;
/// v61's `list_location_proofs_for`, on the statement layer): in-force and
/// ended alike, each with the held withdrawals naming it. By the indexed read
/// (`edition2_statements_about`: family, `sub`); ordered by row id, which
/// means nothing.
///
/// # Errors
/// [`ReadError`]; a held statement that does not read is an error naming it,
/// never skipped.
pub async fn location_proofs_of<D>(
    dir: &D,
    subject: &str,
) -> Result<Vec<HeldLocationProof>, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let family = location_proof_family();
    let mut rows: BTreeMap<RowId, crate::federation::edition2::door::AdmittedRow> = BTreeMap::new();
    let state = rows::proof_state(dir).await;
    for b in dir.edition2_statements_about(&family, subject).await? {
        let a = decode_statement(&b).map_err(|why| ReadError::Undecodable {
            row: None,
            statement: None,
            why,
        })?;
        // v62.8.0 — a statement counts only when its voice is proven; the
        // `statement` returned is a proven one.
        if a.row_type == crate::federation::types::attestation_type::SCORES
            && !rows.contains_key(&a.row_id)
            && crate::ask::voice_gate::is_proven(dir, state.as_deref(), &a).await?
        {
            rows.insert(a.row_id, a);
        }
    }
    let mut out = Vec::with_capacity(rows.len());
    for (_, a) in rows {
        out.push(held_location_proof(dir, a).await?);
    }
    Ok(out)
}

/// **Location proofs and their withdrawals since a cursor** (v62.0.3,
/// CIRISServer#912; v61's `list_signed_location_proofs_since`, on the
/// statement layer). Pages the statement feed from `cursor` (at most `limit`,
/// which the store clamps) and keeps the rows of the location-proof family.
/// A row appears at most once per page; a row held as several statements may
/// appear on more than one page, so a caller treats a repeated row id as
/// idempotent. A statement whose voice is not proven is passed over (the
/// cursor still advances past it): one proven later is found by
/// [`location_proofs_of`], not by this feed.
///
/// # Errors
/// [`ReadError`].
pub async fn location_proofs_since<D>(
    dir: &D,
    cursor: Option<&StatementCursor>,
    limit: u32,
) -> Result<LocationProofPage, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let family = location_proof_family();
    let page = dir.edition2_statements_since(cursor, limit).await?;
    let mut out = LocationProofPage {
        proofs: Vec::new(),
        withdrawals: Vec::new(),
        next: page.last().map(|s| s.cursor),
    };
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    let state = rows::proof_state(dir).await;
    for s in page {
        if RowId::of_statement(&s.bytes).is_none() {
            continue;
        }
        let a = decode_statement(&s.bytes).map_err(|why| ReadError::Undecodable {
            row: None,
            statement: Some(s.cursor.statement_id),
            why,
        })?;
        if a.family != family || seen.contains(&a.row_id) {
            continue;
        }
        // An unproven statement is passed over (the cursor still advances):
        // one proven later is found by `location_proofs_of`, not by the feed.
        if !crate::ask::voice_gate::is_proven(dir, state.as_deref(), &a).await? {
            continue;
        }
        seen.insert(a.row_id);
        if a.row_type == crate::federation::types::attestation_type::WITHDRAWS {
            // v62.8.0 (CC 3.3.3) — a proof is withdrawn by its SUBJECT: listed
            // only when the target's subject is this statement's `iss`. A
            // target not held is passed over (the proof's own entry carries
            // `withdrawn_by` when it lands).
            if let Some(n) = a.names.iter().find(|n| n.role == "target") {
                if let Some(subject) = held_subject_in(dir, &n.row, &family).await? {
                    if subject == a.iss {
                        out.withdrawals.push((a.row_id, n.row));
                    }
                }
            }
        } else {
            out.proofs.push(held_location_proof(dir, a).await?);
        }
    }
    Ok(out)
}
