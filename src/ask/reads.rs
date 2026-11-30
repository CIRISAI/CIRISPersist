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
use crate::present::PresentError;
use std::collections::BTreeSet;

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

/// What [`node_route`] and [`node_at`] answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteAnswer {
    /// No held route row stands unreplaced and unwithdrawn.
    None,
    /// Exactly one.
    One(Box<HeldRoute>),
    /// More than one. The caller must not pick: never by date, arrival or
    /// row id.
    Several(Vec<HeldRoute>),
}

fn answer(held: Vec<HeldRoute>) -> RouteAnswer {
    let mut open: Vec<HeldRoute> = held
        .into_iter()
        .filter(|h| h.replaced_by.is_empty() && h.withdrawn_by.is_empty())
        .collect();
    match open.len() {
        0 => RouteAnswer::None,
        1 => open
            .pop()
            .map_or(RouteAnswer::None, |h| RouteAnswer::One(Box::new(h))),
        _ => RouteAnswer::Several(open),
    }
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
        match route_change(&presented(dir, &n).await?) {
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
    for id in rows::rows_about_in_family(dir, OCCURRENCE_FAMILY, node_key).await? {
        let row = presented(dir, &id).await?;
        if let Some(route) = route_of(&row).map_err(|e| ReadError::Route(id, e))? {
            out.push(held_route(dir, id, route).await?);
        }
    }
    Ok(out)
}

/// The route of `node_key`: among [`node_routes`], the rows with no held
/// replacing row and no held withdrawing row. None, one, or several.
///
/// Whether a replacing or withdrawing row is itself in force is the rule
/// crate's answer and is NOT checked here: a replacing row that is not in
/// force still hides the row it names, so this can answer `None` or `One`
/// where the rule crate would answer otherwise.
// NEEDS A RULE(lead): which held replacing / withdrawing rows are in force.
///
/// A signer-stated instant (`asserted_at`, `valid_until`) is never used to
/// pick among routes, nor are arrival order or row id: several open rows are
/// all returned, for the caller to put to the rule crate.
///
/// # Errors
/// As [`node_routes`].
pub async fn node_route<D>(dir: &D, node_key: &str) -> Result<RouteAnswer, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(answer(node_routes(dir, node_key).await?))
}

/// The nodes at one destination: the held route rows whose
/// `transport_destination.destination_hash` is `destination_hash`, with no held
/// replacing row and no held withdrawing row. The hash is compared as stated
/// on the row; none is derived. Two claimants are `Several`, whatever node key
/// each names.
///
/// As [`node_route`]: whether a replacing or withdrawing row is itself in
/// force is the rule crate's answer and is not checked here.
// NEEDS A RULE(lead): which held replacing / withdrawing rows are in force.
// SLOW(lead): reads every held statement (see the report, MISSING READS).
///
/// # Errors
/// As [`node_routes`], and [`ReadError::Gather`] for a scan past its bound.
pub async fn node_at<D>(dir: &D, destination_hash: [u8; 16]) -> Result<RouteAnswer, ReadError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::of(dir).await?;
    let mut held = Vec::new();
    for (id, r) in &scan.rows {
        if r.family != OCCURRENCE_FAMILY {
            continue;
        }
        let row = presented(dir, id).await?;
        if let Some(route) = route_of(&row).map_err(|e| ReadError::Route(*id, e))? {
            if route.destination_hash == destination_hash {
                held.push(held_route(dir, *id, route).await?);
            }
        }
    }
    Ok(answer(held))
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
        if a.family != OCCURRENCE_FAMILY || !seen.insert(a.row_id) {
            continue;
        }
        match load_row(dir, &a.row_id).await? {
            Loaded::Row(p) => {
                if let Some(c) = route_change(&p) {
                    out.changes.push((a.row_id, c));
                }
            }
            Loaded::NotPresentable { error, .. } => out.not_presentable.push((a.row_id, error)),
            Loaded::Absent | Loaded::Object { .. } => {
                return Err(ReadError::Undecodable {
                    row: Some(a.row_id),
                    statement: Some(a.statement_id),
                    why: "fed_statement_not_held_as_a_row",
                })
            }
        }
    }
    Ok(out)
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
    /// Group rosters, membership, key grants, consent.
    Membership = 1,
    /// Everything else, and any family not in [`FEED_CLASSES`].
    Rest = 2,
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
    })
}
