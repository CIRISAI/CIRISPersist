//! The accord set for a first frame: the statements a stranger must be handed,
//! fixed BY TYPE (CALLER_DUTIES, "Who is served a bundle and a route row",
//! the Constitution 2026-11-30; CC 5.4.6, CC 2.6.1.11).
//!
//! This read DECIDES NOTHING about what is in force. Which bundle stands and
//! which accord rows stand is the rule crate's answer and is not asked here;
//! the set is every held object and row of three types:
//!
//! 1. every held signed object of typ `ceg-genesis-bundle/2` that COUNTS on
//!    this node (all counted bundles of the lineage). "Counts" is Verify's
//!    reading, not judged here: the object id is among
//!    `ask::root::counted_bundles(dir)`. A held bundle that is
//!    not (its count is not met: the bundle is held and concludes nothing) is
//!    left out with its voices, and so are the rows only it cites; its object
//!    id is listed in `AccordSet::uncounted`;
//! 2. each key record and each seat binding a held bundle cites under
//!    `refs.also.cites` (the holders' and the seats' records, the seat's
//!    binding: a cited row of the family `key:record` is a record, a cited
//!    occurrence row that carries a route is a binding; a cited row of any
//!    other shape is not included);
//! 3. every held row of an accord family ([`ACCORD_FAMILIES`]).
//!
//! A cited row that is neither is not included and is listed in
//! `AccordSet::cited_other`.
//!
//! Nothing else goes in: no other node's route row, no roster, no content.
//!
//! RANK and ORDER. Each item has a `rank`: 0 for a bundle (the signed object)
//! and for a halt row (a row of the halt-invocation family
//! [`HALT_FAMILY`], the constant `present::root` recognises a halt by), 1 for
//! everything else. The set is all rank-0 items first (bundles in ancestry
//! order, a bundle after the held bundles it names under `refs.prev` and
//! `refs.further_prev`; then halts in ancestry order, a row after every held
//! accord row it names), then the rank-1 items: for each bundle in ancestry
//! order the key records it cites, then the bindings it cites; then the other
//! accord rows in ancestry order. Ties by id bytes. Never by a stated instant
//! or by arrival. A row cited by two bundles is emitted once, at its first.
//!
//! A bundle and the rows it names verify with no key from outside them
//! (CC 2.6.1.11), which is why a bundle may precede the key records it cites.
//!
//! BOUNDS. A row (or object) with several statements goes in whole or not at
//! all. The first group that would exceed either bound stops the set: it and
//! everything after it are named in `not_included`, in order (`not_included_count`
//! is its length), and `truncated` is set. Because the order is rank first,
//! rank 0 is never dropped in favour of rank 1.
//!
//! PENDING (v63.4.0; CC 2.6.1.11 with 3.3.4). A later bundle held short of
//! its count places and counts nothing, and a node may hand it to anyone as
//! pending, so a holder on any node can add a voice. Each one is listed in
//! `AccordSet::pending` with every voice this node keeps for it, apart from
//! `items`: a reader of `items` alone sees what it saw before. The bundles
//! are those of `genesis::held_successors` (every predecessor counts here),
//! by version then object id. They come AFTER everything that counts: where
//! the counted set was truncated none is included; otherwise the bounds left
//! over by `items` are theirs, each bundle whole or not at all, in order. One
//! that does not fit is named in `pending_not_included` and the next is tried
//! (no pending bundle depends on another: every predecessor of each counts).
//! `truncated` and `not_included` speak of `items` alone.
//!
//! This read serves NO row because a pending bundle cites it. A row a counted
//! bundle cites is at the commons; a bundle that does not count places
//! nothing there, so each such row goes to a peer by its own audience
//! (`ask::audience::may_receive`). The rows a pending bundle cites that
//! `items` does not carry are named in `PendingBundle::cites_beyond_items`,
//! held here or not: a receiver keeps the bundle only where it holds them or
//! the offer carries them, and the door does not keep the named rows of a
//! bundle held short.

use crate::ask::root::{counted_bundles, held_object};
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::AskError;
use crate::federation::edition2::names::{names_of, RowId};
use crate::federation::edition2::receipts::statement_id_of;
use crate::federation::FederationDirectory;
use crate::present::root::{BUNDLE_TYP, HALT_FAMILY};
use crate::present::route::PRoute;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::identity_ref;
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// The registry prefixes under `accord:`, spelled exactly as
/// `src/federation/namespace/namespace_registry.json` has them. A row's
/// family id is [`family_id`] of one of these.
pub const ACCORD_FAMILIES: &[&str] = &[
    "accord:*",
    "accord:human_dignity",
    "accord:invoke:constitutional:{halt_id}",
    "accord:invoke:drill:{drill_id}",
    "accord:invoke:notify:{notify_id}",
    "accord:lifecycle",
    "accord:lifecycle:{kind}",
];

/// What an item is in the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccordKind {
    /// A voice of a held genesis bundle.
    Bundle,
    /// A key record a held bundle cites.
    CitedRecord,
    /// A seat binding a held bundle cites.
    CitedBinding,
    /// A row of an accord family.
    AccordRow,
}

/// One statement of the set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccordItem {
    /// The statement's id.
    pub statement_id: [u8; 32],
    /// The row id; `None` for a signed object.
    pub row: Option<RowId>,
    /// The object id of a bundle voice; `None` for a row.
    pub object_id: Option<RowId>,
    /// The statement as held.
    pub bytes: Vec<u8>,
    /// What it is.
    pub kind: AccordKind,
    /// 0 for a bundle and a halt row, 1 for everything else.
    pub rank: u8,
}

/// A row or object that did not fit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotIncluded {
    /// The row id; `None` for a signed object.
    pub row: Option<RowId>,
    /// The object id; `None` for a row.
    pub object_id: Option<RowId>,
    /// What it is.
    pub kind: AccordKind,
}

/// v63.4.0 -- one later trust-root bundle held short of its count, as a node
/// hands it on: pending (CC 2.6.1.11 with 3.3.4). It places and counts
/// nothing until its count is met.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBundle {
    /// The bundle's object id.
    pub object: RowId,
    /// Every voice of it this node keeps, by statement id. Each was checked
    /// at the door against the keys its predecessor seats; a voice of any
    /// other key is not kept.
    pub statements: Vec<Vec<u8>>,
    /// The rows it cites (`refs.also.cites`) that [`AccordSet::items`] does
    /// not carry, held here or not, by row id. This read serves none of them
    /// (see the module doc, PENDING).
    pub cites_beyond_items: Vec<RowId>,
}

/// The accord set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccordSet {
    /// The statements, in verification order.
    pub items: Vec<AccordItem>,
    /// Some of the set did not fit the bounds.
    pub truncated: bool,
    /// What did not fit, in order, by id.
    pub not_included: Vec<NotIncluded>,
    /// The length of `not_included`.
    pub not_included_count: usize,
    /// Held bundle objects that do NOT count on this node (their count is
    /// not met), by object id. Their voices, and the rows only they cite, are
    /// not in `items`.
    pub uncounted: Vec<RowId>,
    /// Each held row a held bundle cites that is NEITHER a key record NOR a
    /// route binding. Not in `items`: the ruling names only the records and
    /// the binding. Listed so nothing is dropped silently.
    pub cited_other: Vec<RowId>,
    /// A row a held bundle cites that is not held, or held and not yet
    /// presentable: the receiver may hold it.
    pub lacks: Vec<RowId>,
    /// v63.4.0 -- the later bundles held short of their count, each with the
    /// voices kept for it, by version then object id (see the module doc,
    /// PENDING). Each is also named in `uncounted`. Empty where the bounds
    /// were spent on `items`.
    pub pending: Vec<PendingBundle>,
    /// v63.4.0 -- the pending bundles that did not fit the bounds (every one
    /// where `truncated` is set), in order, by object id.
    pub pending_not_included: Vec<RowId>,
}

/// Why the set could not be read.
#[derive(Debug, thiserror::Error)]
pub enum AccordError {
    /// A directory read failed.
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A gathering read failed.
    #[error("gathering rows: {0}")]
    Gather(Box<rows::Error>),
    /// A held bundle or cited row does not read.
    #[error("not presentable (id {id:?}): {why}")]
    Present {
        /// The row or object id, where known.
        id: Option<RowId>,
        /// What did not read.
        why: String,
    },
}

impl From<crate::federation::Error> for AccordError {
    fn from(e: crate::federation::Error) -> Self {
        AccordError::Directory(Box::new(e))
    }
}

impl From<rows::Error> for AccordError {
    fn from(e: rows::Error) -> Self {
        AccordError::Gather(Box::new(e))
    }
}

/// One row or object with all its statements: in whole or not at all.
struct Group {
    row: Option<RowId>,
    object_id: Option<RowId>,
    kind: AccordKind,
    items: Vec<AccordItem>,
}

/// Dependency order over `ids`: the least id whose dependencies (within
/// `ids`) are all emitted goes next; on a cycle, the least remaining.
fn ancestry(ids: &BTreeSet<RowId>, deps: &BTreeMap<RowId, BTreeSet<RowId>>) -> Vec<RowId> {
    let mut left: BTreeSet<RowId> = ids.clone();
    let mut out = Vec::with_capacity(ids.len());
    while let Some(first) = left.iter().next().copied() {
        let next = left
            .iter()
            .find(|i| {
                deps.get(i)
                    .is_none_or(|d| d.iter().all(|x| !left.contains(x) || x == *i))
            })
            .copied()
            .unwrap_or(first);
        left.remove(&next);
        out.push(next);
    }
    out
}

fn rank_of(kind: AccordKind, halt: bool) -> u8 {
    u8::from(!(kind == AccordKind::Bundle || halt))
}

fn row_group(
    statements: Vec<Vec<u8>>,
    row: RowId,
    kind: AccordKind,
    halt: bool,
) -> Result<Group, AccordError> {
    let mut items: Vec<AccordItem> = Vec::with_capacity(statements.len());
    for bytes in statements {
        let statement_id = statement_id_of(&bytes).ok_or(AccordError::Present {
            id: Some(row),
            why: "a held statement has no statement id".into(),
        })?;
        items.push(AccordItem {
            statement_id,
            row: Some(row),
            object_id: None,
            bytes,
            kind,
            rank: rank_of(kind, halt),
        });
    }
    items.sort_by_key(|i| i.statement_id);
    Ok(Group {
        row: Some(row),
        object_id: None,
        kind,
        items,
    })
}

/// What a row a bundle cites is to the set: a key record (family
/// `key:record`), a route binding (an occurrence row that carries a route), or
/// neither (`None`: it is listed in `cited_other`).
///
/// # Errors
/// The reason a cited occurrence row's route does not read.
pub fn classify_cited(row: crate::present::PRow) -> Result<Option<AccordKind>, String> {
    if row.family == "key:record" {
        return Ok(Some(AccordKind::CitedRecord));
    }
    let has_route = PRoute::new(row, 0, false)
        .map_err(|e| e.to_string())?
        .route()
        .is_some();
    Ok(has_route.then_some(AccordKind::CitedBinding))
}

fn names_with_role(payload: &Value, roles: &[&str]) -> Result<Vec<RowId>, AccordError> {
    Ok(names_of(payload)
        .map_err(|e| AccordError::Present {
            id: None,
            why: format!("{e:?}"),
        })?
        .into_iter()
        .filter(|n| roles.contains(&n.role.as_str()))
        .map(|n| n.row)
        .collect())
}

/// A held bundle's voices (the store records, each with the decoded
/// payload), by object id.
pub(crate) type HeldBundles =
    BTreeMap<RowId, Vec<(crate::federation::edition2::store::HeldObject, Value)>>;

/// The held bundle objects by object id, and the object ids left out.
/// `counted_only`: only a bundle Verify reads as counted on this node
/// (`ask::root::counted_bundles`: Verify's reader over every held voice; every valid bundle of the lineage, the one
/// in force and any superseded one) is returned; the rest are listed second
/// (a held bundle whose count is not met concludes nothing, CC 2.6.1.11).
/// Not `counted_only`: every held bundle, none left out.
pub(crate) async fn held_bundles<D>(
    dir: &D,
    counted_only: bool,
) -> Result<(HeldBundles, Vec<RowId>), AccordError>
where
    D: FederationDirectory + ?Sized,
{
    let counted: Option<BTreeSet<RowId>> = if counted_only {
        Some(
            counted_bundles(dir)
                .await
                .map_err(|e| AccordError::Present {
                    id: None,
                    why: e.to_string(),
                })?,
        )
    } else {
        None
    };
    let mut bundles = HeldBundles::new();
    let mut left_out: Vec<RowId> = Vec::new();
    for v in dir.edition2_objects(BUNDLE_TYP).await? {
        let (h, payload) = held_object(&v).map_err(|e| AccordError::Present {
            id: None,
            why: e.to_string(),
        })?;
        if counted.as_ref().is_none_or(|c| c.contains(&h.object_id)) {
            bundles.entry(h.object_id).or_default().push((h, payload));
        } else if !left_out.contains(&h.object_id) {
            left_out.push(h.object_id);
        }
    }
    Ok((bundles, left_out))
}

/// The row ids any held bundle cites under `refs.also.cites` (the holders'
/// and seats' key records, the seats' bindings; CC 2.6.1.4): the mark
/// `AudienceRow::cited_by_bundle` reads. `counted_only` as [`held_bundles`].
pub(crate) async fn bundle_facts<D>(
    dir: &D,
) -> Result<(BTreeSet<RowId>, BTreeSet<RowId>), AccordError>
where
    D: FederationDirectory + ?Sized,
{
    let (bundles, _) = held_bundles(dir, true).await?;
    let mut cited = BTreeSet::new();
    for g in bundles.values() {
        cited.extend(names_with_role(&g[0].1, &["also:cites"])?);
    }
    Ok((bundles.keys().copied().collect(), cited))
}

/// The statements a stranger must be handed, in verification order, within
/// `max_statements` and `max_bytes` (see the module doc).
///
/// # Errors
/// [`AccordError`] for a failed read or a held bundle whose payload does not
/// read. A cited row that is not held is NOT an error: it is in `lacks`.
pub async fn accord_set<D>(
    dir: &D,
    max_statements: usize,
    max_bytes: usize,
) -> Result<AccordSet, AccordError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = AccordSet::default();
    let mut rank0: Vec<Group> = Vec::new();
    let mut rank1: Vec<Group> = Vec::new();

    // 1. the held bundles, by object id.
    // Only a bundle Verify reads as counted on this node is served.
    let (held, uncounted) = held_bundles(dir, true).await?;
    out.uncounted = uncounted;
    let bundles = held;
    let mut prevs: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    for (oid, g) in &bundles {
        let p = names_with_role(&g[0].1, &["prev", "further_prev"])?;
        prevs.insert(*oid, p.into_iter().collect());
    }
    let order = ancestry(&bundles.keys().copied().collect(), &prevs);

    // 2. what each cites, emitted around the bundle.
    let mut emitted: BTreeSet<RowId> = BTreeSet::new();
    for oid in order {
        let g = &bundles[&oid];
        let cites: BTreeSet<RowId> = names_with_role(&g[0].1, &["also:cites"])?
            .into_iter()
            .collect();
        let (mut before, mut after): (Vec<Group>, Vec<Group>) = (Vec::new(), Vec::new());
        for id in cites {
            if emitted.contains(&id) {
                continue;
            }
            match rows::load_row(dir, &id).await? {
                Loaded::Absent | Loaded::NotPresentable { .. } | Loaded::Unproven { .. } => {
                    out.lacks.push(id)
                }
                Loaded::Object { .. } => {}
                Loaded::Row(row) => {
                    let kind = classify_cited(*row)
                        .map_err(|why| AccordError::Present { id: Some(id), why })?;
                    let Some(kind) = kind else {
                        out.cited_other.push(id);
                        continue;
                    };
                    emitted.insert(id);
                    let group = row_group(dir.edition2_voices(&id).await?, id, kind, false)?;
                    if kind == AccordKind::CitedRecord {
                        before.push(group);
                    } else {
                        after.push(group);
                    }
                }
            }
        }
        let mut items: Vec<AccordItem> = g
            .iter()
            .map(|(h, _)| AccordItem {
                statement_id: h.statement_id,
                row: None,
                object_id: Some(oid),
                bytes: h.bytes.clone(),
                kind: AccordKind::Bundle,
                rank: 0,
            })
            .collect();
        items.sort_by_key(|i| i.statement_id);
        rank0.push(Group {
            row: None,
            object_id: Some(oid),
            kind: AccordKind::Bundle,
            items,
        });
        rank1.extend(before);
        rank1.extend(after);
    }

    // 3. the accord rows, in ancestry order.
    let scan = rows::Scan::shared(dir).await?;
    let accord: BTreeSet<String> = ACCORD_FAMILIES.iter().map(|p| family_id(p)).collect();
    let ids: BTreeSet<RowId> = scan
        .rows
        .iter()
        .filter(|(i, r)| accord.contains(&r.family) && !emitted.contains(i))
        .map(|(i, _)| *i)
        .collect();
    let deps: BTreeMap<RowId, BTreeSet<RowId>> = ids
        .iter()
        .map(|i| (*i, scan.rows[i].names.iter().copied().collect()))
        .collect();
    let halts = HALT_FAMILY;
    let (mut halt_groups, mut other_groups) = (Vec::new(), Vec::new());
    for id in ancestry(&ids, &deps) {
        let halt = scan.rows[&id].family == halts;
        let g = row_group(
            dir.edition2_voices(&id).await?,
            id,
            AccordKind::AccordRow,
            halt,
        )?;
        if halt {
            halt_groups.push(g);
        } else {
            other_groups.push(g);
        }
    }
    rank0.extend(halt_groups);
    rank1.extend(other_groups);
    let groups: Vec<Group> = rank0.into_iter().chain(rank1).collect();

    // bounds: stop before the first group that does not fit.
    let (mut count, mut bytes) = (0usize, 0usize);
    for g in groups {
        let n = g.items.len();
        let b: usize = g.items.iter().map(|i| i.bytes.len()).sum();
        if out.truncated || count + n > max_statements || bytes + b > max_bytes {
            out.truncated = true;
            out.not_included.push(NotIncluded {
                row: g.row,
                object_id: g.object_id,
                kind: g.kind,
            });
            continue;
        }
        count += n;
        bytes += b;
        out.items.extend(g.items);
    }
    out.not_included_count = out.not_included.len();

    // 4. the later bundles held short of their count: pending, after
    // everything that counts, within what the bounds leave.
    if !out.uncounted.is_empty() {
        let in_items: BTreeSet<RowId> = out.items.iter().filter_map(|i| i.row).collect();
        for (h, statements) in
            crate::federation::edition2::genesis::held_successor_voices(dir).await?
        {
            let n = statements.len();
            let b: usize = statements.iter().map(Vec::len).sum();
            if out.truncated || count + n > max_statements || bytes + b > max_bytes {
                out.pending_not_included.push(h.object);
                continue;
            }
            count += n;
            bytes += b;
            let payload =
                ciris_verify_core::cde::decode(&h.payload).map_err(|_| AccordError::Present {
                    id: Some(h.object),
                    why: "a held bundle voice's payload does not decode".into(),
                })?;
            let cites: BTreeSet<RowId> = names_with_role(&payload, &["also:cites"])?
                .into_iter()
                .filter(|id| !in_items.contains(id))
                .collect();
            out.pending.push(PendingBundle {
                object: h.object,
                statements,
                cites_beyond_items: cites.into_iter().collect(),
            });
        }
    }
    Ok(out)
}

/// What an accord event is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccordEventKind {
    /// A constitutional halt.
    Halt,
    /// A drill.
    Drill,
    /// A notify.
    Notify,
    /// A `confirmed` lifecycle row (a voice of the confirmation of a halt).
    Confirmed,
    /// An `active` lifecycle row (a voice of the resumption after a halt).
    Resume,
}

/// One held accord invocation or lifecycle row ([`accord_history`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccordEvent {
    /// The row.
    pub row: RowId,
    /// What it is.
    pub kind: AccordEventKind,
    /// The key that signed it (the issuer's identity reference).
    pub signer: String,
    /// The row's `asserted_at`, POSIX ms (the signer's stated instant).
    pub asserted_at_ms: u64,
    /// The accord root the row names (`accord_root`), where it names one.
    pub accord_root: Option<String>,
    /// The Kernel's answer over the held withdrawals of the row
    /// (`withdrawals::withdrawn_held`): `Some(true)` a withdrawal stands,
    /// `Some(false)` none does, `None` it cannot be told yet (a row the
    /// answer waits on is not held).
    pub withdrawn: Option<bool>,
    /// The signer is a holder in force of the accord, for the reader.
    pub signer_holder: bool,
    /// THIS node's reading: the row is the halt this node holds as the
    /// accord's current halt. A halt's fuse is local to the node, so another
    /// node may read the same row as not in force.
    pub in_force_here: bool,
}

/// **The accord's invocations and lifecycle rows since an instant**, for the
/// holders in force at the anchor: every held row of the constitutional,
/// notify and drill families and of the `confirmed` and `active` lifecycle
/// kinds whose `asserted_at` is at or after `since_ms`, oldest first (then by
/// row id). Each row says who signed it, whether that key is a holder in
/// force, whether a held withdrawal of it stands, and whether it is the halt
/// this node holds in force. The last is this node's reading only: a halt's
/// fuse is local to the node.
///
/// # Errors
/// [`AskError`]: a failed read, or holders that cannot be read.
pub async fn accord_history<D>(dir: &D, since_ms: u64) -> Result<Vec<AccordEvent>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    accord_history_for(dir, None, since_ms).await
}

/// [`accord_history`] with the holders read for `reader` (a node's
/// acknowledgements).
///
/// # Errors
/// As [`accord_history`].
pub async fn accord_history_for<D>(
    dir: &D,
    reader: Option<&crate::ask::root::ReaderAcks>,
    since_ms: u64,
) -> Result<Vec<AccordEvent>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::edition2::halt::{halt_in_force, FAMILY_LIFECYCLE, INVOCATION_FAMILIES};
    let mut ids: BTreeSet<RowId> = BTreeSet::new();
    for family in INVOCATION_FAMILIES.iter().chain([&FAMILY_LIFECYCLE]) {
        ids.extend(rows::rows_by_family(dir, family).await?);
    }
    let mut held = Vec::new();
    for id in ids {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let kind = match r.family.as_str() {
            f if f == INVOCATION_FAMILIES[0] => AccordEventKind::Halt,
            f if f == INVOCATION_FAMILIES[1] => AccordEventKind::Notify,
            f if f == INVOCATION_FAMILIES[2] => AccordEventKind::Drill,
            f if f == FAMILY_LIFECYCLE => {
                match r
                    .payload
                    .as_ref()
                    .and_then(|p| p.get_text("dimension"))
                    .and_then(Value::as_text)
                    .and_then(|d| d.strip_prefix("accord:lifecycle:"))
                    .and_then(|rest| rest.split(':').next())
                {
                    Some("confirmed") => AccordEventKind::Confirmed,
                    Some("active") => AccordEventKind::Resume,
                    _ => continue,
                }
            }
            _ => continue,
        };
        let Ok(at) = u64::try_from(r.asserted_at_ms) else {
            continue;
        };
        if at < since_ms {
            continue;
        }
        held.push((id, kind, at, r));
    }
    if held.is_empty() {
        return Ok(Vec::new());
    }
    let holders: BTreeSet<String> = crate::ask::accord_root::holders_in_force(dir, reader)
        .await
        .map_err(|_| AskError::Undecided {
            what: "the accord holders in force cannot be read",
        })?
        .into_iter()
        // By identity, and by the key a later bundle may have moved them to.
        .flat_map(|h| [identity_ref(&h.kid), h.identity_ref])
        .collect();
    let mut halts: BTreeMap<String, Vec<RowId>> = BTreeMap::new();
    let mut out = Vec::with_capacity(held.len());
    for (id, kind, at, r) in held {
        let accord_root = r
            .payload
            .as_ref()
            .and_then(|p| p.get_text("accord_root"))
            .and_then(Value::as_text)
            .map(str::to_owned);
        let in_force_here = if kind == AccordEventKind::Halt {
            match &accord_root {
                Some(root) => {
                    if !halts.contains_key(root) {
                        // The instant is unused: a halt's fuse is counted
                        // time, never the wall clock.
                        let h = halt_in_force(dir, root, chrono::DateTime::UNIX_EPOCH).await?;
                        halts.insert(root.clone(), h.map(|h| h.standing).unwrap_or_default());
                    }
                    halts[root].contains(&id)
                }
                None => false,
            }
        } else {
            false
        };
        let withdrawn = match crate::ask::withdrawals::withdrawn_held(dir, &r).await? {
            Ok(gone) => Some(gone.is_some()),
            Err(_) => None,
        };
        out.push(AccordEvent {
            row: id,
            kind,
            signer_holder: holders.contains(&r.signer),
            signer: r.signer.clone(),
            asserted_at_ms: at,
            accord_root,
            withdrawn,
            in_force_here,
        });
    }
    out.sort_by_key(|e| (e.asserted_at_ms, e.row));
    Ok(out)
}
