//! A node's hello: the ORDERED SET a stranger needs to ADMIT its route row,
//! with no audience question (the Constitution: CC 3.2 (a), CC 3.1.3). A
//! door will not keep a route row before its signer's key record, so a hello
//! that carried only the route row could not key a link.
//!
//! [`route_admission_set`] is built from the node's OWN route in force (the
//! rule crate's answer through [`route_of_node`]; nothing is picked here) and
//! gathers by NAMES and by SIGNING KEYS only, deciding nothing about which
//! record is live:
//!
//! - the route row itself, every statement;
//! - every row it names, transitively (the self-roster head it names and that
//!   head's own past, back to the founding key record);
//! - the key record(s) of EVERY key that signed a statement of any gathered
//!   row (the node key's own, the identity's, a device's), and the past of
//!   each such record.
//!
//! The order is [`first_contact_order`] (every row before any row that names
//! it, the route row last with all its statements); there is no second
//! ordering here.
//!
//! WHAT A RECEIVER ALREADY HOLDS. The receiver holds the baked genesis. This
//! read does not detect that by content: the caller passes `assume_held`, the
//! row ids it knows the receiver holds (the ids of its accord set), and those
//! ids are dropped and not followed.
//!
//! BOUND. [`MAX_HELLO_STATEMENTS`] statements. Over it is
//! [`HelloError::TooLarge`], never a truncated set.
//!
//! WHAT THE NODE DOES NOT HOLD. A row the set depends on that this node does
//! not hold (or holds not yet presentable) is in `lacks`, and the set is
//! returned with the statements gathered so far: the caller decides. The
//! ORDER of an incomplete set still has every row before any row that names
//! it among the rows held.
//!
//! A row the set names that is a signed object (not a row) is in
//! `objects_named`: it cannot be sent as a statement of a row.

use crate::ask::reads::RouteAnswer;
use crate::ask::route::{first_contact_order, FirstContactError};
use crate::ask::route_read::{route_of_node, ReaderAcks, RouteReadError};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::receipts::statement_id_of;
use crate::federation::FederationDirectory;
use crate::present::PRow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The most statements one hello carries.
pub const MAX_HELLO_STATEMENTS: usize = 32;

/// The family a key's record is looked up under.
const KEY_RECORD_FAMILY: &str = "key:record";

/// One statement of the set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionItem {
    /// The statement id.
    pub statement_id: [u8; 32],
    /// The row it is a statement of.
    pub row: RowId,
    /// The statement as held.
    pub bytes: Vec<u8>,
}

/// The ordered set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionSet {
    /// The statements, in the order to send them.
    pub statements: Vec<AdmissionItem>,
    /// Rows the set depends on that this node does not hold.
    pub lacks: Vec<RowId>,
    /// Signed objects the gathered rows name (not sendable as rows).
    pub objects_named: Vec<RowId>,
    /// The route row (its statements are last).
    pub route: RowId,
}

/// Why the set could not be built.
#[derive(Debug, thiserror::Error)]
pub enum HelloError {
    /// The node's route could not be read ([`route_of_node`]): waiting,
    /// undecided or a failed read, carried through.
    #[error("route: {0}")]
    Route(RouteReadError),
    /// The node has no route in force.
    #[error("the node has no route in force")]
    NoRoute,
    /// Two or more routes of the node are unreplaced and neither is in the
    /// other's past: none is picked.
    #[error("the node's route is contested: {0:?}")]
    Contested(BTreeSet<RowId>),
    /// The crate cannot tell until this row is held.
    #[error("the node's route is undecided until {0:?} is held")]
    Undecided(RowId),
    /// More statements than the bound.
    #[error("{statements} statements, over the limit of {limit}")]
    TooLarge {
        /// How many the set needs (at least).
        statements: usize,
        /// The bound.
        limit: usize,
    },
    /// The rows cannot be ordered ([`first_contact_order`]).
    #[error("order: {0}")]
    Order(FirstContactError),
    /// A directory read failed.
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A gathering read failed.
    #[error("gathering rows: {0}")]
    Gather(Box<rows::Error>),
    /// A held statement does not read.
    #[error("a held statement of {0:?} has no statement id")]
    Statement(RowId),
}

impl From<crate::federation::Error> for HelloError {
    fn from(e: crate::federation::Error) -> Self {
        HelloError::Directory(Box::new(e))
    }
}

impl From<rows::Error> for HelloError {
    fn from(e: rows::Error) -> Self {
        HelloError::Gather(Box::new(e))
    }
}

fn statements_of(rows: &BTreeMap<RowId, PRow>) -> usize {
    rows.values().map(|r| r.voices.len()).sum()
}

/// What a gathering found.
struct Gathered {
    held: BTreeMap<RowId, PRow>,
    lacks: BTreeSet<RowId>,
    objects: BTreeSet<RowId>,
    /// For each gathered row, the held key records of the keys that voiced it.
    signer_records: BTreeMap<RowId, BTreeSet<RowId>>,
}

/// The closure of `roots` by names and by signing keys (module doc). Ids in
/// `assume_held` are dropped and not followed. Over the bound is
/// [`HelloError::TooLarge`] as soon as it is seen.
async fn gather<D>(
    dir: &D,
    roots: &[RowId],
    assume_held: &BTreeSet<RowId>,
) -> Result<Gathered, HelloError>
where
    D: FederationDirectory + ?Sized,
{
    let mut g = Gathered {
        held: BTreeMap::new(),
        lacks: BTreeSet::new(),
        objects: BTreeSet::new(),
        signer_records: BTreeMap::new(),
    };
    let mut seen: BTreeSet<RowId> = roots.iter().copied().collect();
    let mut queue: VecDeque<RowId> = roots.iter().copied().collect();
    while let Some(id) = queue.pop_front() {
        if assume_held.contains(&id) {
            continue;
        }
        match rows::load_row_as_stored(dir, &id).await? {
            Loaded::Row(p) => {
                let mut next: Vec<RowId> = p.names.clone();
                let mut records: BTreeSet<RowId> = BTreeSet::new();
                for v in &p.voices {
                    records
                        .extend(rows::rows_about_in_family(dir, KEY_RECORD_FAMILY, &v.key).await?);
                }
                next.extend(records.iter().copied());
                for n in next {
                    if seen.insert(n) {
                        queue.push_back(n);
                    }
                }
                g.signer_records.insert(id, records);
                g.held.insert(id, *p);
                let n = statements_of(&g.held);
                if n > MAX_HELLO_STATEMENTS {
                    return Err(HelloError::TooLarge {
                        statements: n,
                        limit: MAX_HELLO_STATEMENTS,
                    });
                }
            }
            Loaded::Absent | Loaded::NotPresentable { .. } | Loaded::Unproven { .. } => {
                g.lacks.insert(id);
            }
            Loaded::Object { .. } => {
                g.objects.insert(id);
            }
        }
    }
    Ok(g)
}

/// The ordered set a stranger needs to admit `node_key`'s route in force at
/// `at_ms` (the caller's instant; `reader` as [`route_of_node`]). `assume_held`
/// are row ids the receiver holds: dropped, not followed.
///
/// # Errors
/// [`HelloError`]; see the module doc.
pub async fn route_admission_set<D>(
    dir: &D,
    node_key: &str,
    at_ms: i64,
    reader: Option<&ReaderAcks>,
    assume_held: &BTreeSet<RowId>,
) -> Result<AdmissionSet, HelloError>
where
    D: FederationDirectory + ?Sized,
{
    let route = match route_of_node(dir, node_key, at_ms, reader)
        .await
        .map_err(HelloError::Route)?
    {
        RouteAnswer::InForce(id, _) | RouteAnswer::Pinned(id, _) => id,
        RouteAnswer::None => return Err(HelloError::NoRoute),
        RouteAnswer::Contested(s) => return Err(HelloError::Contested(s)),
        RouteAnswer::Undecided(id) => return Err(HelloError::Undecided(id)),
    };
    let g = gather(dir, &[route], assume_held).await?;
    let (held, mut lacks, objects) = (g.held, g.lacks, g.objects);
    // Order: the crate's. A row's `names` outside the set (assumed held, not
    // held, an object) are dropped for the ordering only; a `Missing` the
    // crate still reports is a lack.
    let mut ordered: Vec<PRow> = held
        .values()
        .map(|r| {
            let mut c = r.clone();
            c.names.retain(|n| held.contains_key(n));
            c
        })
        .collect();
    let ids = loop {
        match first_contact_order(&ordered, &route) {
            Ok(ids) => break ids,
            Err(FirstContactError::Missing { row, missing }) => {
                lacks.insert(missing);
                match ordered.iter_mut().find(|r| r.id == row) {
                    Some(r) => r.names.retain(|n| *n != missing),
                    None => {
                        return Err(HelloError::Order(FirstContactError::Missing {
                            row,
                            missing,
                        }))
                    }
                }
            }
            Err(e) => return Err(HelloError::Order(e)),
        }
    };
    if ids.len() > MAX_HELLO_STATEMENTS {
        return Err(HelloError::TooLarge {
            statements: ids.len(),
            limit: MAX_HELLO_STATEMENTS,
        });
    }
    let mut by_statement: BTreeMap<[u8; 32], (RowId, Vec<u8>)> = BTreeMap::new();
    for id in held.keys() {
        for bytes in dir.edition2_voices(id).await? {
            let sid = statement_id_of(&bytes).ok_or(HelloError::Statement(*id))?;
            by_statement.insert(sid, (*id, bytes));
        }
    }
    let mut statements = Vec::with_capacity(ids.len());
    for sid in ids {
        let (row, bytes) = by_statement
            .remove(&sid)
            .ok_or(HelloError::Statement(route))?;
        statements.push(AdmissionItem {
            statement_id: sid,
            row,
            bytes,
        });
    }
    Ok(AdmissionSet {
        statements,
        lacks: lacks.into_iter().collect(),
        objects_named: objects.into_iter().collect(),
        route,
    })
}

/// The family id of an owner binding (`ownership:{relation}:{target_kind}:{version}`,
/// the registry's prefix written as a family id).
const OWNERSHIP_PREFIX: &str = "ownership:{relation}:{target_kind}:{version}";

/// The owner bindings held for a node key, with what a receiver needs to
/// admit them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerBindingSet {
    /// The statements, in the order to send them.
    pub statements: Vec<AdmissionItem>,
    /// The held owner-binding rows whose bound key (`sub`) is the node key:
    /// all but those by a room key (a node's place in one room); which is in
    /// force is decided nowhere here.
    pub bindings: Vec<RowId>,
    /// Rows the set depends on that this node does not hold.
    pub lacks: Vec<RowId>,
    /// Signed objects the gathered rows name.
    pub objects_named: Vec<RowId>,
}

/// Every held owner-binding row of `node_key` (rows of the ownership family
/// whose `sub` is the node key; every statement of each), the key record of
/// every key that signed them, and the rows those name; each row after what
/// it names AND after its signers' key records.
///
/// The order is [`first_contact_order`] over the gathered rows with each
/// non-record row also named after its signers' records (for the ordering
/// only); where that function puts the occurrence, last, stands the row of least id
/// among those of the family that no other gathered row names. (Up to 63.8.0 it was
/// the least of them all: where that was a binding and its withdrawal was held, there
/// was no order.) Which binding is in force is NOT decided: all held are
/// returned. Bound [`MAX_HELLO_STATEMENTS`], else [`HelloError::TooLarge`].
///
/// # Errors
/// [`HelloError`].
pub async fn owner_binding_set<D>(
    dir: &D,
    node_key: &str,
    assume_held: &BTreeSet<RowId>,
) -> Result<OwnerBindingSet, HelloError>
where
    D: FederationDirectory + ?Sized,
{
    let family = ciris_verify_core::namespace_match::family_id(OWNERSHIP_PREFIX);
    let all = rows::rows_about_in_family(dir, &family, node_key).await?;
    // v63.5.0 — never one by a room key: it would name the room's key to a
    // stranger.
    let bindings = match crate::ask::audience::not_by_room_keys(dir, &all).await {
        Ok(b) => b,
        Err(crate::ask::audience::AudienceError::Gather(e)) => return Err(e.into()),
        Err(_) => Vec::new(),
    };
    if bindings.is_empty() {
        return Ok(OwnerBindingSet {
            statements: Vec::new(),
            bindings,
            lacks: Vec::new(),
            objects_named: Vec::new(),
        });
    }
    let g = gather(dir, &bindings, assume_held).await?;
    let (held, mut lacks, objects) = (g.held, g.lacks, g.objects);
    let mut ordered: Vec<PRow> = held
        .values()
        .map(|r| {
            let mut c = r.clone();
            c.names.retain(|n| held.contains_key(n));
            if c.family != KEY_RECORD_FAMILY {
                for rec in g.signer_records.get(&r.id).into_iter().flatten() {
                    if held.contains_key(rec) && !c.names.contains(rec) {
                        c.names.push(*rec);
                    }
                }
            }
            c
        })
        .collect();
    // Every gathered row stands behind one of the family, so what no row names is one of these.
    let named: BTreeSet<RowId> = ordered.iter().flat_map(|r| r.names.clone()).collect();
    let last = bindings
        .iter()
        .find(|b| held.contains_key(b) && !named.contains(b))
        .copied()
        .ok_or(HelloError::Order(FirstContactError::OccurrenceNotGiven(
            bindings[0],
        )))?;
    let ids = loop {
        match first_contact_order(&ordered, &last) {
            Ok(ids) => break ids,
            Err(FirstContactError::Missing { row, missing }) => {
                lacks.insert(missing);
                match ordered.iter_mut().find(|r| r.id == row) {
                    Some(r) => r.names.retain(|n| *n != missing),
                    None => {
                        return Err(HelloError::Order(FirstContactError::Missing {
                            row,
                            missing,
                        }))
                    }
                }
            }
            Err(e) => return Err(HelloError::Order(e)),
        }
    };
    if ids.len() > MAX_HELLO_STATEMENTS {
        return Err(HelloError::TooLarge {
            statements: ids.len(),
            limit: MAX_HELLO_STATEMENTS,
        });
    }
    let mut by_statement: BTreeMap<[u8; 32], (RowId, Vec<u8>)> = BTreeMap::new();
    for id in held.keys() {
        for bytes in dir.edition2_voices(id).await? {
            let sid = statement_id_of(&bytes).ok_or(HelloError::Statement(*id))?;
            by_statement.insert(sid, (*id, bytes));
        }
    }
    let mut statements = Vec::with_capacity(ids.len());
    for sid in ids {
        let (row, bytes) = by_statement
            .remove(&sid)
            .ok_or(HelloError::Statement(last))?;
        statements.push(AdmissionItem {
            statement_id: sid,
            row,
            bytes,
        });
    }
    Ok(OwnerBindingSet {
        statements,
        bindings,
        lacks: lacks.into_iter().collect(),
        objects_named: objects.into_iter().collect(),
    })
}
