//! Relay candidates (CIRISEdge#1108; CC rc24 relay rules): the nodes an Edge
//! seat may refer a peer to as a relay, read from the rows a node holds.
//!
//! WHAT IS DECIDED HERE, AND WHAT IS NOT. Each fact of [`NodeFacts`] is
//! PRESENTED from rows ([`crate::ask::audience::live_owner_of`] for the
//! owner, [`crate::ask::route_read::route_of_node`] for the occurrence in
//! force and its route, the bundle in force for the serve seats). The one
//! rule persist applies is [`eligible_for_relay_referral`]: CC 5.4.3, a route
//! in force. The owner, the device class, the opt-out marker and the serve
//! seat are presented as information and narrow nothing. The relay offer and
//! the 600 s free-slot report are NOT read here: they are the caller's live
//! facts.
//!
//! THE FULL SYNC AND THE DELTA. [`relay_candidates`] pages the whole set in
//! node-key order (a full sync); the delta stays on
//! [`crate::ask::reads::node_routes_changed_since`]. Edge pairs the two: it
//! syncs the pages, then follows the route-change feed from the cursor it
//! holds, and re-asks a node's facts when one of its route rows changes.
//!
//! COST. A page is a bounded ordered search of the `(family, sub)` index
//! (V312, [`FederationDirectory::edition2_subs_of_family`]) and a handful of
//! indexed reads per node examined; nothing reads the whole family to
//! answer a page.

use crate::ask::reads::{self, HeldRoute, RouteAnswer};
use crate::ask::route::NodeRoute;
use crate::ask::route_read::{route_of_node, ReaderAcks, RouteReadError};
use crate::ask::rows;
use crate::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use crate::federation::FederationDirectory;
use crate::present::Key;

/// The most candidates one page returns; a larger `limit` is cut to it. A
/// full sync of a million nodes is some two thousand pages.
pub const MAX_PAGE: usize = 500;

/// The most nodes one call examines before it returns the page it has with a
/// cursor (a page of few or no candidates with a cursor is not the end of the
/// set; `next == None` is). Bounds the work of a call over a store where most
/// nodes are not eligible.
pub const MAX_EXAMINED: usize = 2_000;

const CURSOR_PREFIX: &str = "rc1.";

/// An opaque position in the node-key order: the last node key a call
/// examined. Pass it back to read on; never build one by hand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor(String);

impl Cursor {
    fn after(node: &str) -> Self {
        Cursor(format!("{CURSOR_PREFIX}{}", hex::encode(node)))
    }

    /// The cursor as text, for a caller that carries it over a wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A cursor from the text [`Cursor::as_str`] gave.
    ///
    /// # Errors
    /// [`RelayError::BadCursor`] for any other text.
    pub fn parse(text: &str) -> Result<Self, RelayError> {
        Self::node_of(text).map(|_| Cursor(text.to_owned()))
    }

    fn node_of(text: &str) -> Result<String, RelayError> {
        text.strip_prefix(CURSOR_PREFIX)
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or(RelayError::BadCursor)
    }

    fn node(&self) -> Result<String, RelayError> {
        Self::node_of(&self.0)
    }
}

/// One page of a paged read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T> {
    /// The items, in node-key order.
    pub items: Vec<T>,
    /// Where to read on; `None` is the end of the set.
    pub next: Option<Cursor>,
}

/// Why a node is a candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateKind {
    /// An owned node (a home), not a serve seat.
    Home,
    /// A serve seat of the bundle in force.
    ServeSeat,
}

/// The facts about one node, each presented from rows and none decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeFacts {
    /// The node key's one live owner (the seat lane's reading over the node's
    /// federation owner bindings); `None` when it has none, two, or its
    /// bindings are not all held here, or that the seat lane cannot read.
    pub owner: Option<Key>,
    /// The node's `identity:occurrence` row in force (or pinned: a seat's) is
    /// held and read.
    pub occurrence_live: bool,
    /// That row announces a transport destination (a route is read off it).
    pub transport_destination: bool,
    /// That row opts the node out of relaying (`onion_relay`, or relay
    /// members that do not read).
    pub opted_out: bool,
    /// The row's `device_class`.
    pub device_class: Option<String>,
    /// The node key is a serve seat of the bundle in force.
    pub holds_serve_seat: bool,
}

/// One node an Edge seat may refer a peer to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayCandidate {
    /// The node key.
    pub node_kid: Key,
    /// Home or serve seat.
    pub kind: CandidateKind,
    /// The occurrence's `device_class`.
    pub device_class: String,
    /// The route in force, with the held rows that replace or withdraw it.
    pub routes: Vec<HeldRoute>,
    /// What the rows say about the node.
    pub facts: NodeFacts,
}

/// Why a relay read failed.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// A directory read failed.
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A held row did not read; the message names it.
    #[error("{0}")]
    Read(String),
    /// A cursor this read did not give.
    #[error("not a relay cursor")]
    BadCursor,
}

impl From<crate::federation::Error> for RelayError {
    fn from(e: crate::federation::Error) -> Self {
        RelayError::Directory(Box::new(e))
    }
}

/// CC 5.4.3 referral: a route in force (kernel `route::in_force`); the relay
/// offer and the 600 s free-slot report are the caller's live facts. The one
/// condition: the node key's occurrence is in force (or a seat's pinned
/// binding) and announces a transport destination. Owner, device class, the
/// `onion_relay` opt-out and the serve seat are facts, not conditions: a node
/// with no owner binding, a phone, an opted-out node and a serve seat are all
/// listed when their route is in force. An anonymous identity writes no
/// occurrence announcing a destination, so it has no route in force and is
/// never listed.
#[must_use]
pub fn eligible_for_relay_referral(f: &NodeFacts) -> bool {
    f.occurrence_live && f.transport_destination
}

fn read_err(e: impl std::fmt::Display) -> RelayError {
    RelayError::Read(e.to_string())
}

/// The owner fact from the seat lane's answer. The owner is information and
/// narrows nothing, so an answer that says only "the owner is not known" is
/// `None`: waiting on rows, or a node whose rows the seat lane cannot present
/// because no self-roster founding is held (`NoSelfRosterFounding`). EVERY
/// other failure (a store fault, an undecodable held row, an unreadable
/// bundle, the seat lane's own directory or gather failure) fails the read:
/// it must never read as an unowned node.
#[doc(hidden)]
/// Not part of the API: public for the witness that mutates it.
pub fn owner_read(
    r: Result<Option<Key>, crate::ask::audience::AudienceError>,
) -> Result<Option<Key>, RelayError> {
    use crate::ask::audience::AudienceError as A;
    use crate::ask::seats::{AskError, PresentFault};
    use crate::present::seat::SeatPresentError;
    match r {
        Ok(o) => Ok(o),
        Err(A::Waiting { .. }) => Ok(None),
        Err(A::Gather(crate::ask::rows::Error::Directory(d))) => Err(RelayError::Directory(d)),
        Err(A::Seats(e)) => match *e {
            AskError::Present {
                error: PresentFault::Seat(SeatPresentError::NoSelfRosterFounding),
                ..
            } => Ok(None),
            AskError::Directory(d) => Err(RelayError::Directory(d)),
            AskError::Gather(crate::ask::rows::Error::Directory(d)) => {
                Err(RelayError::Directory(d))
            }
            other => Err(read_err(other)),
        },
        Err(e) => Err(read_err(e)),
    }
}

/// The serve seats' node keys of the bundle in force, read under the node's
/// `reader`. Not part of the API: public for the witness that mutates it.
///
/// # Errors
/// [`RelayError`] for a root lane that does not read.
#[doc(hidden)]
pub async fn seat_keys<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
) -> Result<std::collections::BTreeSet<Key>, RelayError>
where
    D: FederationDirectory + ?Sized,
{
    match crate::ask::root::in_force(dir, reader, None).await {
        Ok(r) if !r.valid().is_empty() => Ok(r.seats.iter().map(|s| s.key.clone()).collect()),
        Ok(_) => Ok(std::collections::BTreeSet::new()),
        Err(e) => Err(read_err(e)),
    }
}

/// The route in force from the route read's answer. Only a route IN FORCE or
/// PINNED is one; `None`, a contested binding, an undecided one, and an answer
/// that waits on rows or that this lane cannot read (`Waiting`, `Undecided`)
/// are no route in force. Any other failure fails the read. Not part of the
/// API: public for the witness that mutates it.
///
/// # Errors
/// [`RelayError`] for a failure that is not one of the above.
#[doc(hidden)]
pub fn live_route(
    answer: Result<RouteAnswer, RouteReadError>,
) -> Result<Option<(crate::federation::edition2::names::RowId, Box<NodeRoute>)>, RelayError> {
    match answer {
        Ok(RouteAnswer::InForce(row, r) | RouteAnswer::Pinned(row, r)) => Ok(Some((row, r))),
        Ok(RouteAnswer::None | RouteAnswer::Contested(_) | RouteAnswer::Undecided(_))
        | Err(RouteReadError::Waiting { .. } | RouteReadError::Undecided { .. }) => Ok(None),
        Err(e) => Err(read_err(e)),
    }
}

/// The facts a node's rows say, from its owner, whether it holds a serve seat,
/// and the route in force (if any). Not part of the API: public for the
/// witness that mutates it.
#[doc(hidden)]
#[must_use]
pub fn route_facts(
    owner: Option<Key>,
    holds_serve_seat: bool,
    live: Option<&NodeRoute>,
) -> NodeFacts {
    NodeFacts {
        owner,
        occurrence_live: live.is_some(),
        transport_destination: live.is_some(),
        opted_out: live.is_some_and(|r| r.onion_relay_opt_out),
        device_class: live.map(|r| r.device_class.clone()),
        holds_serve_seat,
    }
}

/// A candidate's label: a serve seat of the bundle in force, or a home.
#[doc(hidden)]
#[must_use]
pub fn kind_of(f: &NodeFacts) -> CandidateKind {
    if f.holds_serve_seat {
        CandidateKind::ServeSeat
    } else {
        CandidateKind::Home
    }
}

/// What a node's rows say, as [`NodeFacts`], and its route in force. Not part
/// of the API: public for the witness that mutates it.
///
/// # Errors
/// [`RelayError`].
#[doc(hidden)]
pub async fn node_facts<D>(
    dir: &D,
    node: &Key,
    seats: &std::collections::BTreeSet<Key>,
    at_ms: i64,
    reader: Option<&ReaderAcks>,
) -> Result<(NodeFacts, Option<HeldRoute>), RelayError>
where
    D: FederationDirectory + ?Sized,
{
    let owner = owner_read(crate::ask::audience::live_owner_of(dir, node).await)?;
    let live = live_route(route_of_node(dir, node, at_ms, reader).await)?;
    let mut held = None;
    let facts = route_facts(
        owner,
        seats.contains(node),
        live.as_ref().map(|(_, r)| r.as_ref()),
    );
    if let Some((row, route)) = live {
        let routes = reads::node_routes(dir, node).await.map_err(read_err)?;
        held = Some(
            routes
                .into_iter()
                .find(|h| h.row == row)
                .unwrap_or(HeldRoute {
                    row,
                    route: *route,
                    replaced_by: Vec::new(),
                    withdrawn_by: Vec::new(),
                }),
        );
    }
    Ok((facts, held))
}

/// **The relay candidates**, a page at a time, in node-key order.
///
/// `limit` is cut to [`MAX_PAGE`] (and to at least one). A call examines at
/// most [`MAX_EXAMINED`] (2,000) nodes: past that it returns what it has,
/// possibly few or no candidates, WITH a cursor. A short page with `next`
/// set is NOT the end of the set; only `next == None` is, so a full sync
/// loops until the cursor is `None`. `now_ms` is the caller's instant for key
/// lapse (the host clock is never read here). `reader` is the node's
/// acknowledgements ([`crate::ask::root::ReaderAcks`]; the Engine passes its
/// own), needed to read the bundle in force when several are held.
///
/// A node whose route answer is Waiting or Undecided (a row it waits on is
/// not held, or a row this lane cannot read) is passed over, and the cursor
/// moves past it. If what it waits on is not one of its own route rows,
/// [`crate::ask::reads::node_routes_changed_since`] does not bring it back
/// when the row lands: only a full re-sync does.
///
/// The delta is [`crate::ask::reads::node_routes_changed_since`]; Edge pairs
/// the two (see the module doc).
///
/// # Errors
/// [`RelayError`]: a directory failure, a held row that does not read (never
/// skipped), or a cursor that is not one of ours.
pub async fn relay_candidates<D>(
    dir: &D,
    at_ms: i64,
    reader: Option<&ReaderAcks>,
    cursor: Option<&Cursor>,
    limit: usize,
) -> Result<Page<RelayCandidate>, RelayError>
where
    D: FederationDirectory + ?Sized,
{
    relay_candidates_bounded(dir, at_ms, reader, cursor, limit, MAX_EXAMINED).await
}

/// [`relay_candidates`] with the examine bound named, for a witness that
/// drives the bound with a few nodes. Not part of the API.
///
/// # Errors
/// As [`relay_candidates`].
#[doc(hidden)]
pub async fn relay_candidates_bounded<D>(
    dir: &D,
    at_ms: i64,
    reader: Option<&ReaderAcks>,
    cursor: Option<&Cursor>,
    limit: usize,
    max_examined: usize,
) -> Result<Page<RelayCandidate>, RelayError>
where
    D: FederationDirectory + ?Sized,
{
    let limit = limit.clamp(1, MAX_PAGE);
    let max_examined = max_examined.max(1);
    let mut after = cursor.map(Cursor::node).transpose()?;
    rows::held(dir, async {
        let seats = seat_keys(dir, reader).await?;
        let mut items = Vec::new();
        let mut examined = 0usize;
        loop {
            let batch = (max_examined - examined).min(MAX_PAGE);
            let nodes = dir
                .edition2_subs_of_family(OCCURRENCE_FAMILY, after.as_deref(), batch)
                .await?;
            if nodes.is_empty() {
                return Ok(Page { items, next: None });
            }
            for node in nodes {
                examined += 1;
                after = Some(node.clone());
                let (facts, held) = node_facts(dir, &node, &seats, at_ms, reader).await?;
                let kind = kind_of(&facts);
                if let (true, Some(held)) = (eligible_for_relay_referral(&facts), held) {
                    items.push(RelayCandidate {
                        node_kid: node.clone(),
                        kind,
                        device_class: held.route.device_class.clone(),
                        routes: vec![held],
                        facts,
                    });
                }
                if items.len() >= limit || examined >= max_examined {
                    let next = after.as_deref().map(Cursor::after);
                    return Ok(Page { items, next });
                }
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> NodeFacts {
        NodeFacts {
            owner: Some("owner".into()),
            occurrence_live: true,
            transport_destination: true,
            opted_out: false,
            device_class: Some("server".into()),
            holds_serve_seat: false,
        }
    }

    #[test]
    fn a_node_with_a_route_in_force_is_eligible() {
        assert!(eligible_for_relay_referral(&facts()));
    }

    #[test]
    fn no_owner_a_phone_and_an_opt_out_narrow_nothing() {
        let f = NodeFacts {
            owner: None,
            device_class: Some("phone".into()),
            opted_out: true,
            ..facts()
        };
        assert!(eligible_for_relay_referral(&f));
    }

    #[test]
    fn a_serve_seat_is_eligible_on_its_route_alone() {
        let f = NodeFacts {
            owner: None,
            holds_serve_seat: true,
            ..facts()
        };
        assert!(eligible_for_relay_referral(&f));
    }

    #[test]
    fn a_node_with_no_route_in_force_is_not_eligible() {
        let f = NodeFacts {
            occurrence_live: false,
            ..facts()
        };
        assert!(!eligible_for_relay_referral(&f));
    }

    #[test]
    fn a_node_announcing_no_destination_is_not_eligible() {
        let f = NodeFacts {
            transport_destination: false,
            ..facts()
        };
        assert!(!eligible_for_relay_referral(&f));
    }

    #[test]
    fn a_cursor_round_trips_and_a_foreign_one_is_refused() {
        let c = Cursor::after("ed25519:abc");
        assert_eq!(Cursor::parse(c.as_str()).unwrap(), c);
        assert_eq!(c.node().unwrap(), "ed25519:abc");
        assert!(matches!(
            Cursor::parse("nonsense"),
            Err(RelayError::BadCursor)
        ));
    }
}
