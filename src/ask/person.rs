//! v62.0.3 — **the two reads about one person** that Edge calls: the rows held
//! about an identity that a peer may receive ([`person_rows`]), and the
//! identity's directory entry ([`person_directory`]).
//!
//! Persist decides nothing here. [`person_rows`] gathers candidates by two
//! indexed reads (V304) and asks the ONE audience function every serve path
//! asks ([`crate::ask::audience::may_receive_in`]); a row is returned only on
//! `Yes`. [`person_directory`] composes the seat lane's readings
//! ([`crate::ask::seats`]): the Kernel's answers decide who is live and who
//! owns what.

use crate::ask::audience::{
    may_receive_in, not_by_room_keys, AudienceContext, AudienceError, MayReceive,
};
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError, Device};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::Key;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// The most row ids one [`person_rows`] page carries.
pub const PAGE_MAX: usize = 256;

/// Why a person read could not be answered.
#[derive(Debug, thiserror::Error)]
pub enum PersonError {
    /// A directory read failed.
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A seat-lane read failed or waits.
    #[error("seat lane: {0}")]
    Seats(Box<AskError>),
    /// The audience read failed.
    #[error("audience: {0}")]
    Audience(Box<AudienceError>),
    /// A row read failed.
    #[error("rows: {0}")]
    Rows(Box<rows::Error>),
}

impl From<crate::federation::Error> for PersonError {
    fn from(e: crate::federation::Error) -> Self {
        Self::Directory(Box::new(e))
    }
}
impl From<AskError> for PersonError {
    fn from(e: AskError) -> Self {
        Self::Seats(Box::new(e))
    }
}
impl From<AudienceError> for PersonError {
    fn from(e: AudienceError) -> Self {
        Self::Audience(Box::new(e))
    }
}
impl From<rows::Error> for PersonError {
    fn from(e: rows::Error) -> Self {
        Self::Rows(Box::new(e))
    }
}

const OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";

/// The keys a person's rows are read by: the identity and its live devices.
async fn person_key_set<D>(
    dir: &D,
    identity: &Key,
) -> Result<(BTreeSet<Key>, Vec<Device>), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let all = seats::devices_of(dir, identity, true).await?;
    let mut keys: BTreeSet<Key> = all
        .iter()
        .filter(|d| d.live)
        .map(|d| d.key.clone())
        .collect();
    keys.insert(identity.clone());
    Ok((keys, all))
}

/// **The row ids held about `identity` that `peer` may receive**, one page.
///
/// Held about the person: rows the identity (or one of its live devices)
/// authored, rows whose `sub` is the identity or one of its live devices, the
/// `identity:occurrence` rows of every device it ever added (an evicted
/// device's included), and the owner bindings those keys authored. Ordered by
/// row id; `cursor` is the last row id of the previous page (`None`: from the
/// first); `limit` is capped at [`PAGE_MAX`]. The second value is the cursor
/// of the next page: `Some(last id returned)` when the page is full (a further
/// page may be empty), `None` when the rows are exhausted.
///
/// A row is returned only where [`may_receive_in`] answers `Yes` for `peer`:
/// no second audience rule lives here. A row the audience read cannot decide
/// (`Undecided`, `Waiting`) is not returned.
///
/// # Errors
/// [`PersonError`].
pub async fn person_rows<D>(
    dir: &D,
    identity: &Key,
    peer: &Key,
    limit: usize,
    cursor: Option<&RowId>,
) -> Result<(Vec<RowId>, Option<RowId>), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let limit = limit.min(PAGE_MAX);
    if limit == 0 {
        return Ok((Vec::new(), None));
    }
    let (keys, devices) = person_key_set(dir, identity).await?;
    let occurrences: BTreeSet<RowId> = devices.iter().filter_map(|d| d.occurrence_row).collect();
    let ctx = AudienceContext::load(dir).await?;
    let mut out: Vec<RowId> = Vec::with_capacity(limit);
    let mut pos: Option<RowId> = cursor.copied();
    loop {
        // The first PAGE_MAX candidates after `pos`: the first PAGE_MAX of the
        // union lie within the first PAGE_MAX of each side.
        let mut cands: BTreeSet<RowId> = occurrences
            .iter()
            .filter(|r| pos.as_ref().is_none_or(|p| *r > p))
            .copied()
            .collect();
        for k in &keys {
            cands.extend(dir.edition2_rows_of_key(k, pos.as_ref(), PAGE_MAX).await?);
        }
        let batch: Vec<RowId> = cands.into_iter().take(PAGE_MAX).collect();
        for id in &batch {
            if may_receive_in(dir, &ctx, id, peer).await? == MayReceive::Yes {
                out.push(*id);
                if out.len() == limit {
                    return Ok((out, Some(*id)));
                }
            }
        }
        match batch.last() {
            Some(last) if batch.len() == PAGE_MAX => pos = Some(*last),
            _ => return Ok((out, None)),
        }
    }
}

/// The identity's current key record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecordFacts {
    /// The `key:record` row (of the held ones, the latest stated
    /// `asserted_at`, then the greatest row id: a selection).
    pub row: RowId,
    /// Its stated `asserted_at`, POSIX ms.
    pub asserted_at_ms: i64,
    /// Whether the key has revoked itself (the Kernel's `key_end::revoked_at`).
    pub revoked: bool,
}

/// A live device with the placement its occurrence row states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The device and what its occurrence row writes.
    pub device: Device,
    /// The `cohort_scope` the occurrence row states.
    pub scope: Option<String>,
    /// The group id it names (`community_id` or `family_id`).
    pub group: Option<String>,
    /// The `for_key_id` of an addressed occurrence.
    pub for_key_id: Option<String>,
}

/// A node a live owner binding of the identity binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedNode {
    /// The node key.
    pub node: Key,
    /// The live owner (the identity or one of its keys).
    pub owner: Key,
    /// The live binding rows (withdrawn ones are absent).
    pub bindings: Vec<RowId>,
}

/// A route of a live device: its occurrence row's transport and dial hints,
/// each CBOR-encoded as the row states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRoute {
    /// The device key.
    pub device: Key,
    /// The occurrence row.
    pub occurrence_row: RowId,
    /// The `transport_destination` member, CBOR; `None` where it states none.
    pub transport_destination: Option<Vec<u8>>,
    /// The `dial_hints` member, CBOR; `None` where it states none.
    pub dial_hints: Option<Vec<u8>>,
}

/// One call's answer: everything the seat lane says of the identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonDirectory {
    /// The identity asked.
    pub identity: Key,
    /// Its current key record, `None` where none is held.
    pub key_record: Option<KeyRecordFacts>,
    /// Its live devices (`seat::person_keys`), with occurrence rows and scopes.
    pub devices: Vec<DeviceEntry>,
    /// The nodes its live owner bindings bind.
    pub owned_nodes: Vec<OwnedNode>,
    /// The routes its live devices' occurrence rows state.
    pub routes: Vec<DeviceRoute>,
}

/// **The person's directory entry**, composed of the seat lane's readings:
/// `key:record`, [`seats::devices_of`] (live), [`seats::owner_reading`] over
/// the nodes its keys bound, and the live occurrences' routes. A node whose
/// bindings are not all held, or that is not owned by one of the person's
/// keys, is not listed (a wait is not an answer).
///
/// # Errors
/// [`PersonError`].
pub async fn person_directory<D>(dir: &D, identity: &Key) -> Result<PersonDirectory, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    // the key record
    let mut best: Option<(i64, RowId)> = None;
    for id in rows::rows_about_in_family(dir, &family_id("key:record"), identity).await? {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            let k = (r.asserted_at_ms, id);
            if best.as_ref().is_none_or(|b| k > *b) {
                best = Some(k);
            }
        }
    }
    let key_record = match best {
        Some((asserted_at_ms, row)) => Some(KeyRecordFacts {
            row,
            asserted_at_ms,
            revoked: seats::key_revoked_at(dir, identity, None).await?,
        }),
        None => None,
    };
    // the live devices
    let mut devices = Vec::new();
    let mut routes = Vec::new();
    for device in seats::devices_of(dir, identity, false).await? {
        let (mut scope, mut group, mut for_key_id) = (None, None, None);
        if let Some(row) = device.occurrence_row {
            if let Loaded::Row(r) = rows::load_row(dir, &row).await? {
                let text = |m: &str| {
                    r.payload
                        .as_ref()
                        .and_then(|p| p.get_text(m))
                        .and_then(Value::as_text)
                        .map(str::to_owned)
                };
                scope = text("cohort_scope");
                group = text("family_id").or_else(|| text("community_id"));
                for_key_id = text("for_key_id");
                let enc = |m: &str| {
                    r.payload
                        .as_ref()
                        .and_then(|p| p.get_text(m))
                        .map(ciris_verify_core::cde::encode)
                };
                let (transport_destination, dial_hints) =
                    (enc("transport_destination"), enc("dial_hints"));
                if transport_destination.is_some() || dial_hints.is_some() {
                    routes.push(DeviceRoute {
                        device: device.key.clone(),
                        occurrence_row: row,
                        transport_destination,
                        dial_hints,
                    });
                }
            }
        }
        devices.push(DeviceEntry {
            device,
            scope,
            group,
            for_key_id,
        });
    }
    // the owned nodes
    let mut owners = seats::person_keys(dir, identity).await?;
    owners.insert(identity.clone());
    let family = family_id(OWNERSHIP);
    let mut nodes: BTreeSet<Key> = BTreeSet::new();
    for owner in &owners {
        for id in dir.edition2_rows_authored_in_family(&family, owner).await? {
            if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
                nodes.insert(r.sub.clone());
            }
        }
    }
    let mut owned: BTreeMap<Key, OwnedNode> = BTreeMap::new();
    for node in &nodes {
        let ids = rows::rows_about_in_family(dir, &family, node).await?;
        let ids = not_by_room_keys(dir, &ids).await?;
        let reading = match seats::owner_reading(dir, node, &ids).await {
            Ok(r) => r,
            Err(AskError::Waiting { .. }) => continue,
            Err(e) => return Err(e.into()),
        };
        let Some(owner) = reading.owner else { continue };
        if !owners.contains(&owner)
            || reading.live.is_empty()
            || !reading
                .nodes_of
                .get(&owner)
                .is_some_and(|n| n.contains(node))
        {
            continue;
        }
        owned.insert(
            node.clone(),
            OwnedNode {
                node: node.clone(),
                owner,
                bindings: reading.live,
            },
        );
    }
    Ok(PersonDirectory {
        identity: identity.clone(),
        key_record,
        devices,
        owned_nodes: owned.into_values().collect(),
        routes,
    })
}
