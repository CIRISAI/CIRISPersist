//! A node's route from a node key alone: the wrappers that fill the two
//! inputs [`reads::node_route`] cannot take from the transport, FROM THE RULE
//! CRATE'S OWN ANSWERS.
//!
//! Nothing here decides a rule. Each input is the crate function the crate's
//! own docs name for it:
//!
//! | input | produced by |
//! |-------|-------------|
//! | `key_state` `Revoked` | `key_end::revoked_in` over the key lane's concluded rows (ADOPTING: "where the key's own revocation is held") |
//! | `key_state` `Live` | `key_end::live` at the caller's stated instant |
//! | `key_state` `Lapsed` | neither of the two above |
//! | the lane's conclusion | `layers::kept` then `layers::conclude` with `key_end::conclude_rule_with_seat` |
//! | the bundle in force | `root::Root::heads`, `counted` and `in_force`, anchored at the lineage's first bundle (as `tests/seed_genesis.rs` reads it) |
//! | `pinned` | the row the head bundle cites (`refs.also.cites`) that is a route of the node key; whether it binds the key is the crate's (`route::in_force`) |
//!
//! The instant is the caller's: this file never reads the host clock.
//!
//! WHAT IS NOT FILLED, and what the answer does instead of guessing:
//! - `RouteContext::concluding` is EMPTY: no crate function produces it. A
//!   held withdrawal of a route row of the node, signed by a key that is no
//!   voice of that row, is [`RouteReadError::Undecided`] naming the
//!   withdrawal; a withdrawal by a voice is the crate's own and is read.
//! - A held `transport:canonical_rebind` of the seat, and a held
//!   `identity:occurrence_revocation` of the node key, are
//!   [`RouteReadError::Undecided`] naming the row: the crate does not read
//!   the re-bind into `pinned` yet, and the seat lane's self-unseat is read
//!   from seat facts this lane does not present.
//! - Several bundles held and no [`ReaderAcks`] supplied is
//!   [`RouteReadError::Undecided`].
//! - A holder revocation naming several bundles that this lane cannot show
//!   are in one line is presented with NO bound (`newest_in_one_line` is
//!   `None`: persist does not compute the lineage order here), the
//!   fail-closed reading.

use crate::ask::reads::{self, KeyState, NodesAt, ReadError, RouteAnswer, RouteContext};
use crate::ask::root;
use crate::ask::rows::{self, Loaded, RowSet};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use crate::federation::FederationDirectory;
use crate::present::k5;
use crate::present::keys::{derive, KeyCtx};
use crate::present::{Key, PRow};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// The most rows one causal-past walk reads, and the most rows the key lane
/// is closed over. A bound on work, not a rule.
pub const PAST_LIMIT: usize = 10_000;

/// Why a route could not be read from a node key.
#[derive(Debug, thiserror::Error)]
pub enum RouteReadError {
    /// The route read itself failed ([`reads`]).
    #[error("route read: {0}")]
    Read(ReadError),
    /// A gathering read failed.
    #[error("gathering rows: {0}")]
    Gather(rows::Error),
    /// A held row or object cannot be presented to the crate.
    #[error("not presentable (row {row:?}): {why}")]
    Present {
        /// The row, where one is named.
        row: Option<RowId>,
        /// What did not present.
        why: String,
    },
    /// The answer cannot be told until these rows are held (a named row not
    /// held, or held and not presentable until a voice lands). Ask again
    /// when one lands.
    #[error("waiting on {lacks:?} (not presentable: {not_presentable:?})")]
    Waiting {
        /// The rows the answer waits on.
        lacks: Vec<RowId>,
        /// Held rows that cannot be presented yet, each with why.
        not_presentable: Vec<(RowId, String)>,
    },
    /// The crate cannot conclude it with what is held, and no row to wait
    /// on is named.
    #[error("undecided: {what}")]
    Undecided {
        /// What cannot be concluded.
        what: String,
        /// The held row that bears on the answer and that this lane cannot
        /// read, where one is named.
        row: Option<RowId>,
    },
}

impl From<ReadError> for RouteReadError {
    fn from(e: ReadError) -> Self {
        RouteReadError::Read(e)
    }
}

impl From<rows::Error> for RouteReadError {
    fn from(e: rows::Error) -> Self {
        RouteReadError::Gather(e)
    }
}

impl From<crate::federation::Error> for RouteReadError {
    fn from(e: crate::federation::Error) -> Self {
        RouteReadError::Read(e.into())
    }
}

fn undecided(what: impl Into<String>) -> RouteReadError {
    RouteReadError::Undecided {
        what: what.into(),
        row: None,
    }
}

fn undecided_row(what: impl Into<String>, row: RowId) -> RouteReadError {
    RouteReadError::Undecided {
        what: what.into(),
        row: Some(row),
    }
}

/// The acknowledgements this node has made: the crate's reader
/// (`root::Reader`: its anchor, its thumbprints, the bundles it
/// acknowledged). The HOST/STORE supplies it; this file reads no
/// acknowledgement edge. With one bundle held, `None` reads the lineage's
/// first bundle; with several held, `None` is [`RouteReadError::Undecided`].
pub use crate::ask::root::ReaderAcks;

fn not_presentable(row: Option<RowId>, why: impl Into<String>) -> RouteReadError {
    RouteReadError::Present {
        row,
        why: why.into(),
    }
}

// ---- A: the key's state -----------------------------------------------------

/// Gather the key lane of `key` (its `key:record` and `key:revocation` rows,
/// WIRE_MAP section 8 item 2, and everything those rows name, transitively),
/// closed and presented.
///
/// v63.4.0 (CC 2.4.1.1: "Only the key's own revocation ends its liveness"; a
/// row signed by any other key "revokes nothing: it concludes nothing") --
/// only the rows `key` ITSELF signed are gathered: its records, its rotation
/// and its own revocation. A row another key signed about it changes nothing
/// here, and neither does a row that one names: it was gathered, and a row it
/// named that nobody holds made the key's state wait for good.
async fn key_lane_set<D>(dir: &D, key: &Key) -> Result<RowSet, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    // v62.7.0 (CIRISPersist#1330) — by the store's indexes, no scan.
    let lane = rows::key_lane(dir, std::slice::from_ref(key)).await?;
    let rec = family_id("key:record");
    let rev = family_id("key:revocation");
    let heads = rows::heads(dir, &lane.iter().copied().collect::<Vec<_>>()).await?;
    let mut ids: Vec<RowId> = Vec::new();
    for i in lane {
        let of_lane = heads
            .get(&i)
            .is_some_and(|h| h.family == rec || h.family == rev);
        if of_lane && signed_by(dir, &i, key).await? {
            ids.push(i);
        }
    }
    let mut asked: BTreeSet<RowId> = ids.iter().copied().collect();
    let mut set = RowSet::gather(dir, &ids).await?;
    loop {
        let want: BTreeSet<RowId> = set
            .rows
            .values()
            .flat_map(|r| r.names.iter().copied())
            .filter(|n| !asked.contains(n))
            .collect();
        if want.is_empty() {
            return Ok(set);
        }
        if asked.len() + want.len() > PAST_LIMIT {
            return Err(undecided("the key lane's past is past the read bound"));
        }
        let more: Vec<RowId> = want.iter().copied().collect();
        asked.extend(want);
        let got = RowSet::gather(dir, &more).await?;
        set.rows.extend(got.rows);
        set.lacks.extend(got.lacks);
        set.not_presentable.extend(got.not_presentable);
        set.objects.extend(got.objects);
        set.statements.extend(got.statements);
    }
}

/// Whether a held statement of `row` is signed by `key` itself: by the
/// signing key of the statement (its `kid`), never by an issuer it names.
async fn signed_by<D>(dir: &D, row: &RowId, key: &Key) -> Result<bool, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(dir
        .edition2_voices(row)
        .await?
        .iter()
        .filter_map(|st| rows::decode_statement(st).ok())
        .any(|v| ciris_verify_core::edition2::identity_ref(&v.kid) == *key))
}

/// How `key` stands at `at_ms`, from the key lane, by the crate's own
/// functions (`key_end::revoked_in`, `key_end::live`):
/// `Revoked` where the key's own revocation is held, else `Live` where a
/// record of the key covers the instant, else `Lapsed`.
///
/// `at_ms` is the caller's stated instant (POSIX ms); no clock is read. A key
/// with no record held at all is `Lapsed` (no record covers the instant and it
/// has not revoked itself).
///
/// # Errors
/// [`RouteReadError::Waiting`] where a row the lane names is not held or not
/// yet presentable; [`RouteReadError::Undecided`] where the lane names a
/// signed object or is past the read bound; [`RouteReadError::Present`].
pub async fn key_state_of<D>(dir: &D, key: &str, at_ms: i64) -> Result<KeyState, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    let key: Key = key.to_owned();
    let set = key_lane_set(dir, &key).await?;
    if !set.objects.is_empty() {
        return Err(undecided("a key-lane row names a signed object"));
    }
    if let Err(inc) = set.complete() {
        let mut lacks = inc.lacks;
        lacks.extend(inc.not_presentable.iter().map(|(i, _)| *i));
        return Err(RouteReadError::Waiting {
            lacks,
            not_presentable: inc
                .not_presentable
                .iter()
                .map(|(i, e)| (*i, e.to_string()))
                .collect(),
        });
    }
    let mut rows_v: Vec<PRow> = Vec::with_capacity(set.rows.len());
    for row in set.rows.values() {
        let mut p = row.clone();
        let mut ctx = KeyCtx::default();
        if p.family == "key:record" {
            if let Some(t) = p.refs.iter().find(|n| n.role == "target") {
                let target = set
                    .rows
                    .get(&t.row)
                    .filter(|x| x.family == "key:record")
                    .ok_or_else(|| {
                        not_presentable(Some(p.id), "a key record's target is not a key record")
                    })?;
                ctx.predecessor_key = Some(target.sub.clone());
            }
        }
        derive(&mut p, &ctx).map_err(|e| not_presentable(Some(p.id), format!("{e:?}")))?;
        rows_v.push(p);
    }
    let kept = k5::layers::kept(&rows_v, |_| true);
    let c = k5::layers::conclude(kept, k5::key_end::conclude_rule_with_seat, None);
    let concluded: Vec<usize> = c.cs().to_vec();
    Ok(if k5::key_end::revoked_in(&c, &key, &concluded) {
        KeyState::Revoked
    } else if k5::key_end::live(&c, &key, at_ms) {
        KeyState::Live
    } else {
        KeyState::Lapsed
    })
}

// ---- B: the pinned binding --------------------------------------------------

/// The binding row the bundle in force cites for `node_key`, where the node
/// key is a pinned seat of that bundle (CC 2.6.1.11, 5.3.4); `Ok(None)` where
/// no bundle is valid or the key holds no seat in it.
///
/// The bundle in force is [`root::in_force`]: Verify says which bundles
/// count, the crate's root lane (`Root::heads`, `counted`, `in_force`, every
/// held holder revocation presented) says which is in force. `reader` is the
/// node's acknowledgements ([`ReaderAcks`]), supplied by the host/store; with
/// `None` and ONE valid bundle that bundle is read, with several the answer
/// is `Undecided`. The seat's binding is the row the head bundle cites under
/// `refs.also.cites` that carries a route of the node key; that it binds the
/// key is `route::in_force`'s to say.
///
/// # Errors
/// [`RouteReadError::Waiting`] where a cited row or a holder revocation is
/// not held or not presentable; [`RouteReadError::Undecided`] where the root
/// lane cannot be concluded (several bundles and no reader, several heads, a
/// head that does not count, several cited routes of the seat);
/// [`RouteReadError::Present`] where a held bundle does not present.
pub async fn pinned_binding_of<D>(
    dir: &D,
    node_key: &str,
    reader: Option<&ReaderAcks>,
) -> Result<Option<RowId>, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    let r = root::in_force(dir, reader, None).await?;
    if r.valid().is_empty() {
        return Ok(None);
    }
    let Some(seat) = r.seats.iter().find(|s| s.key == node_key) else {
        return Ok(None);
    };
    if r.bundle.is_none() {
        return Err(undecided("the bundle in force is not one bundle"));
    }
    if !r.lacks.is_empty() {
        return Err(RouteReadError::Waiting {
            lacks: r.lacks,
            not_presentable: Vec::new(),
        });
    }
    Ok(seat.binding)
}

// ---- C: the route -----------------------------------------------------------

/// Refuse, naming the row, what this lane cannot read and the crate would
/// answer WRONGLY without (module doc): a held withdrawal of one of the
/// node's routes by a key that is no voice of it; a held re-bind of the seat;
/// a held occurrence revocation of the node key.
async fn refuse_unread<D>(
    dir: &D,
    node_key: &str,
    pinned: Option<&RowId>,
) -> Result<(), RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    for held in reads::node_routes(dir, node_key).await? {
        let target_voices: Vec<Key> = match rows::load_row(dir, &held.row).await? {
            Loaded::Row(r) => r.voices.iter().map(|v| v.key.clone()).collect(),
            _ => continue,
        };
        for w in &held.withdrawn_by {
            if let Loaded::Row(wr) = rows::load_row(dir, w).await? {
                if !target_voices.contains(&wr.signer) {
                    return Err(undecided_row(
                        "a withdrawal signed by a key that is no voice of the route it withdraws: \
                         whether it concluded is not read here",
                        *w,
                    ));
                }
            }
        }
    }
    let scan = rows::Scan::shared(dir).await?;
    let rebind = family_id("transport:canonical_rebind");
    let occ_rev = family_id("identity:occurrence_revocation");
    for (id, r) in &scan.rows {
        let of_node = r.sub == node_key
            || r.identity_key_id.as_deref() == Some(node_key)
            || r.occurrence_key_id.as_deref() == Some(node_key);
        // v62.8.0 — a row none of whose statements is a proven voice is no
        // revocation and no re-bind.
        let rebinds = r.family == rebind
            && pinned.is_some()
            && (r.sub == node_key || pinned.is_some_and(|p| r.names.contains(p)));
        if ((r.family == occ_rev && of_node) || rebinds)
            && matches!(rows::load_row(dir, id).await?, Loaded::Unproven { .. })
        {
            continue;
        }
        if r.family == occ_rev && of_node {
            return Err(undecided_row(
                "an occurrence revocation of the node key is held: the seat lane's end of a key is not read here",
                *id,
            ));
        }
        if r.family == rebind
            && pinned.is_some()
            && (r.sub == node_key || pinned.is_some_and(|p| r.names.contains(p)))
        {
            return Err(undecided_row(
                "a canonical re-bind of the seat is held: the crate does not read it into the pinned binding",
                *id,
            ));
        }
    }
    Ok(())
}

/// The route in force for `node_key` at the caller's instant `at_ms`:
/// [`key_state_of`], then [`pinned_binding_of`] (with `reader`), then
/// [`reads::node_route`]. The answer is the crate's `route::in_force`, one to
/// one, or an error where this lane cannot read what bears on it.
///
/// `RouteContext::concluding` is the EMPTY set (see the module doc: no crate
/// function produces it); a withdrawal that would need it is `Undecided`
/// naming the withdrawal.
///
/// # Errors
/// As [`key_state_of`], [`pinned_binding_of`] and [`reads::node_route`], and
/// [`RouteReadError::Undecided`] naming the row for each unread row above.
pub async fn route_of_node<D>(
    dir: &D,
    node_key: &str,
    at_ms: i64,
    reader: Option<&ReaderAcks>,
) -> Result<RouteAnswer, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(
        dir,
        Box::pin(route_of_node_read(dir, node_key, at_ms, reader)),
    )
    .await
}

async fn route_of_node_read<D>(
    dir: &D,
    node_key: &str,
    at_ms: i64,
    reader: Option<&ReaderAcks>,
) -> Result<RouteAnswer, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    let state = key_state_of(dir, node_key, at_ms).await?;
    let pinned = pinned_binding_of(dir, node_key, reader).await?;
    refuse_unread(dir, node_key, pinned.as_ref()).await?;
    let none = BTreeSet::new();
    let ctx = RouteContext {
        now_ms: at_ms,
        concluding: &none,
        past_limit: PAST_LIMIT,
    };
    Ok(reads::node_route(dir, node_key, state, pinned.as_ref(), &ctx).await?)
}

/// The nodes in force at `destination_hash` at the caller's instant `at_ms`:
/// each node's key state and pinned binding filled as [`route_of_node`] does
/// (the same refusals), then [`reads::node_at`].
///
/// A node is asked for its key state and pinned binding only where one of its
/// held routes is at the destination; any other node cannot appear in the
/// answer, and is given `Revoked` (no route), a value `node_at` never reads
/// into its output for such a node.
///
/// # Errors
/// As [`route_of_node`], for any node with a route at the destination.
// v62.5.1 — the candidates are the nodes with a held occurrence row whose
// stated `destination_hash` is the asked one (or does not read), from the
// shared scan: the seat's dial path asked every held node (about 1,300) for
// its routes on every dial. A row at another destination cannot be in the
// answer, and is no longer read (nor fails the read where it is unreadable).
pub async fn nodes_at<D>(
    dir: &D,
    destination_hash: [u8; 16],
    at_ms: i64,
    reader: Option<&ReaderAcks>,
) -> Result<NodesAt, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(
        dir,
        Box::pin(nodes_at_read(dir, destination_hash, at_ms, reader)),
    )
    .await
}

async fn nodes_at_read<D>(
    dir: &D,
    destination_hash: [u8; 16],
    at_ms: i64,
    reader: Option<&ReaderAcks>,
) -> Result<NodesAt, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = rows::Scan::shared(dir).await?;
    let candidates: BTreeSet<Key> = scan
        .rows
        .values()
        .filter(|r| r.family == OCCURRENCE_FAMILY && r.may_be_at(&destination_hash))
        .map(|r| r.sub.clone())
        .collect();
    let mut states: BTreeMap<Key, KeyState> = BTreeMap::new();
    let mut pins: BTreeMap<Key, Option<RowId>> = BTreeMap::new();
    for node in candidates {
        let at_dest = reads::node_routes(dir, &node)
            .await?
            .iter()
            .any(|h| h.route.destination_hash == destination_hash);
        if !at_dest {
            continue;
        }
        states.insert(node.clone(), key_state_of(dir, &node, at_ms).await?);
        let pin = pinned_binding_of(dir, &node, reader).await?;
        refuse_unread(dir, &node, pin.as_ref()).await?;
        pins.insert(node.clone(), pin);
    }
    let none = BTreeSet::new();
    let ctx = RouteContext {
        now_ms: at_ms,
        concluding: &none,
        past_limit: PAST_LIMIT,
    };
    let key_state = |k: &Key| states.get(k).copied().unwrap_or(KeyState::Revoked);
    let pinned = |k: &Key| pins.get(k).cloned().flatten();
    Ok(reads::node_at(dir, destination_hash, &key_state, &pinned, &ctx).await?)
}

impl From<root::RootError> for RouteReadError {
    fn from(e: root::RootError) -> Self {
        match e {
            root::RootError::Directory(d) => RouteReadError::Read(ReadError::Directory(d)),
            root::RootError::Gather(g) => RouteReadError::Gather(*g),
            root::RootError::Present { id, why } => RouteReadError::Present { row: id, why },
            root::RootError::Undecided { what, row } => RouteReadError::Undecided { what, row },
            root::RootError::Waiting {
                lacks,
                not_presentable,
            } => RouteReadError::Waiting {
                lacks,
                not_presentable,
            },
        }
    }
}
