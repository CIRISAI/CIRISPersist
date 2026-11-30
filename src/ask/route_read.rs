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
use crate::ask::rows::{self, Loaded, RowSet};
use crate::federation::edition2::names::{names_of, RowId};
use crate::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use crate::federation::edition2::store::HeldObject;
use crate::federation::FederationDirectory;
use crate::present::k5;
use crate::present::keys::{derive, KeyCtx};
use crate::present::root::{
    revocation_of, root_of, BundleCtx, HolderRevocations, NamedBundle, PBundle, RevocationCtx,
    BUNDLE_TYP,
};
use crate::present::route::PRoute;
use crate::present::{Id, Key, PRow};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{object_id, statement_id, Digest32};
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
    #[error("waiting on {lacks:?}")]
    Waiting {
        /// The rows the answer waits on.
        lacks: Vec<RowId>,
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
pub type ReaderAcks = k5::root::Reader<Id, Key>;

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
async fn key_lane_set<D>(dir: &D, key: &Key) -> Result<RowSet, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = rows::Scan::of(dir).await?;
    let lane = scan.key_lane(std::slice::from_ref(key))?;
    let rec = family_id("key:record");
    let rev = family_id("key:revocation");
    let ids: Vec<RowId> = lane
        .into_iter()
        .filter(|i| {
            scan.rows
                .get(i)
                .is_some_and(|r| r.family == rec || r.family == rev)
        })
        .collect();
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
        return Err(RouteReadError::Waiting { lacks });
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

/// One held bundle voice as the store record, with its decoded payload.
pub(crate) fn held_object(bytes: &[u8]) -> Result<(HeldObject, Value), RouteReadError> {
    let bad = |why: &str| not_presentable(None, format!("a held bundle voice: {why}"));
    let Value::Tag(18, inner) = cde::decode(bytes).map_err(|_| bad("not cbor"))? else {
        return Err(bad("not a COSE_Sign1"));
    };
    let parts = inner.as_array().ok_or_else(|| bad("not an array"))?;
    if parts.len() != 4 {
        return Err(bad("not four parts"));
    }
    let protected_raw = parts[0].as_bytes().ok_or_else(|| bad("protected"))?;
    let payload_raw = parts[2].as_bytes().ok_or_else(|| bad("payload"))?;
    let protected = cde::decode(protected_raw).map_err(|_| bad("protected cbor"))?;
    let payload = cde::decode(payload_raw).map_err(|_| bad("payload cbor"))?;
    let kid = protected
        .get_int(4)
        .and_then(Value::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| bad("kid"))?;
    let iss = protected
        .get_int(15)
        .and_then(|c| c.get_int(1))
        .and_then(Value::as_text)
        .ok_or_else(|| bad("iss"))?
        .to_owned();
    let author = payload.get_text("author").and_then(Value::as_text);
    let oid: Digest32 = object_id(BUNDLE_TYP, author, payload_raw);
    Ok((
        HeldObject {
            object_id: RowId(oid),
            statement_id: statement_id(protected_raw, payload_raw),
            typ: BUNDLE_TYP.to_owned(),
            kid,
            iss,
            bytes: bytes.to_vec(),
        },
        payload,
    ))
}

/// Every held own-revocation of a seated holder key of the held bundles,
/// presented (`revocation_of`), for EVERY root call (KERNEL_ANSWERS_SEAT
/// sections 16 and 17). A held revocation row that is not yet presentable is
/// waited on; one that does not state the holder's own revocation is
/// `revocation_of`'s `None`.
async fn holder_revocations<D>(
    dir: &D,
    bundles: &[PBundle],
    asserted_ms: &BTreeMap<Id, i64>,
) -> Result<HolderRevocations, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    use k5::root::RootBundle;
    let holders: BTreeSet<Key> = bundles
        .iter()
        .flat_map(|b| b.holders().iter().cloned())
        .collect();
    let rev = family_id("key:revocation");
    let scan = rows::Scan::of(dir).await?;
    let ids: Vec<RowId> = scan
        .rows
        .iter()
        .filter(|(_, r)| r.family == rev && holders.contains(&r.sub))
        .map(|(i, _)| *i)
        .collect();
    let named: Vec<NamedBundle> = asserted_ms
        .iter()
        .map(|(id, ms)| NamedBundle {
            id: *id,
            asserted_at_ms: *ms,
        })
        .collect();
    let ctx = RevocationCtx {
        is_holder_key: true,
        named_bundles: named,
        newest_in_one_line: None,
    };
    let mut out = Vec::new();
    let mut lacks = Vec::new();
    for id in ids {
        match rows::load_row(dir, &id).await? {
            Loaded::Row(row) => {
                if let Some(o) = revocation_of(&row, &ctx)
                    .map_err(|e| not_presentable(Some(id), format!("{e:?}")))?
                {
                    out.push(o.revocation);
                }
            }
            Loaded::Absent | Loaded::NotPresentable { .. } => lacks.push(id),
            Loaded::Object { .. } => {}
        }
    }
    if !lacks.is_empty() {
        return Err(RouteReadError::Waiting { lacks });
    }
    Ok(if out.is_empty() {
        HolderRevocations::NoneHeld
    } else {
        HolderRevocations::Presented(out)
    })
}

/// The binding row the bundle in force cites for `node_key`, where the node
/// key is a pinned seat of that bundle (CC 2.6.1.11, 5.3.4); `Ok(None)` where
/// no bundle is held or the key holds no seat in it.
///
/// The bundle in force is the crate's reading (`Root::heads`, `counted`,
/// `in_force`) of the held bundles with every held holder revocation
/// presented. `reader` is the node's acknowledgements ([`ReaderAcks`], the
/// crate's `root::Reader`), supplied by the host/store. With `None` and ONE
/// bundle held, the reader is anchored at that bundle (as
/// `tests/seed_genesis.rs`); with `None` and several held, the answer is
/// `Undecided`. The seat's binding is the row the head bundle cites under
/// `refs.also.cites` that carries a route of the node key; that it binds the
/// key is `route::in_force`'s to say.
///
/// # Errors
/// [`RouteReadError::Waiting`] where a cited row or a holder revocation is
/// not held or not presentable; [`RouteReadError::Undecided`] where the root
/// lane cannot be concluded with what is held (several bundles and no
/// reader, several heads, a head that does not count, several cited routes of
/// the seat); [`RouteReadError::Present`] where a held bundle does not
/// present.
pub async fn pinned_binding_of<D>(
    dir: &D,
    node_key: &str,
    reader: Option<&ReaderAcks>,
) -> Result<Option<RowId>, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    let voices = dir.edition2_objects(BUNDLE_TYP).await?;
    if voices.is_empty() {
        return Ok(None);
    }
    let mut by_object: BTreeMap<RowId, Vec<(HeldObject, Value)>> = BTreeMap::new();
    for v in &voices {
        let (h, payload) = held_object(v)?;
        by_object.entry(h.object_id).or_default().push((h, payload));
    }
    let mut bundles: Vec<PBundle> = Vec::with_capacity(by_object.len());
    let mut asserted_ms: BTreeMap<Id, i64> = BTreeMap::new();
    for (oid, group) in &by_object {
        let held: Vec<HeldObject> = group.iter().map(|(h, _)| h.clone()).collect();
        let b = PBundle::from_object(&held, &BundleCtx::default())
            .map_err(|e| not_presentable(Some(*oid), e.to_string()))?;
        bundles.push(b);
        let ms = group[0]
            .1
            .get_text("asserted_at")
            .and_then(Value::as_i64)
            .ok_or_else(|| not_presentable(Some(*oid), "a bundle states no asserted_at"))?;
        asserted_ms.insert(*oid, ms);
    }
    use k5::root::RootBundle;
    let default_reader;
    let rd: &ReaderAcks = match reader {
        Some(r) => r,
        None if by_object.len() > 1 => {
            return Err(undecided("several bundles held and no reader supplied"));
        }
        None => {
            let firsts: Vec<Id> = bundles
                .iter()
                .filter(|b| b.prev().is_empty())
                .map(|b| *b.id())
                .collect();
            let [anchor] = firsts.as_slice() else {
                return Err(undecided(if firsts.is_empty() {
                    "no first bundle is held"
                } else {
                    "several first bundles are held"
                }));
            };
            default_reader = ReaderAcks {
                anchor: Some(*anchor),
                thumbs: None,
                acks: Vec::new(),
                after: None,
            };
            &default_reader
        }
    };
    let grants: Vec<crate::present::root::PGrant> = Vec::new();
    let held_revocations = holder_revocations(dir, &bundles, &asserted_ms).await?;
    let root = root_of(&bundles, &grants, &held_revocations);
    let Some((_, seats)) = root.in_force(rd) else {
        return Err(undecided(
            "the reader is not anchored in the bundle lineage",
        ));
    };
    if !seats.contains(node_key) {
        return Ok(None);
    }
    let heads = root
        .heads(rd)
        .ok_or_else(|| undecided("the reader is not anchored in the bundle lineage"))?;
    let [head] = heads.as_slice() else {
        return Err(undecided("the bundle in force is not one bundle"));
    };
    if let Err(why) = root.counted(head) {
        return Err(undecided(format!(
            "the bundle in force does not count: {why}"
        )));
    }
    let payload = by_object
        .get(head)
        .and_then(|g| g.first())
        .map(|(_, p)| p)
        .ok_or_else(|| undecided("the bundle in force is not held"))?;
    let cites: Vec<RowId> = names_of(payload)
        .map_err(|e| not_presentable(Some(*head), format!("{e:?}")))?
        .into_iter()
        .filter(|n| n.role == "also:cites")
        .map(|n| n.row)
        .collect();
    let mut found: BTreeSet<RowId> = BTreeSet::new();
    let mut lacks: Vec<RowId> = Vec::new();
    for id in cites {
        match rows::load_row(dir, &id).await? {
            Loaded::Absent | Loaded::NotPresentable { .. } => lacks.push(id),
            Loaded::Object { .. } => {}
            Loaded::Row(row) => {
                // The row's own route, read by the one recogniser; the
                // instant and `concludes` do not enter what a route names.
                let pr = PRoute::new(*row, 0, false)
                    .map_err(|e| not_presentable(Some(id), format!("{e}")))?;
                if pr.route().is_some_and(|r| r.node_key == node_key) {
                    found.insert(id);
                }
            }
        }
    }
    if !lacks.is_empty() {
        return Err(RouteReadError::Waiting { lacks });
    }
    let mut it = found.into_iter();
    match (it.next(), it.next()) {
        (None, _) => Ok(None),
        (Some(one), None) => Ok(Some(one)),
        (Some(_), Some(_)) => Err(undecided(
            "the bundle in force cites several routes of the seat",
        )),
    }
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
    let scan = rows::Scan::of(dir).await?;
    let rebind = family_id("transport:canonical_rebind");
    let occ_rev = family_id("identity:occurrence_revocation");
    for (id, r) in &scan.rows {
        let of_node = r.sub == node_key
            || r.identity_key_id.as_deref() == Some(node_key)
            || r.occurrence_key_id.as_deref() == Some(node_key);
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
// SLOW(lead): each node reads the key lane through a full scan.
pub async fn nodes_at<D>(
    dir: &D,
    destination_hash: [u8; 16],
    at_ms: i64,
    reader: Option<&ReaderAcks>,
) -> Result<NodesAt, RouteReadError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = rows::Scan::of(dir).await?;
    let candidates: BTreeSet<Key> = scan
        .rows
        .values()
        .filter(|r| r.family == OCCURRENCE_FAMILY)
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
