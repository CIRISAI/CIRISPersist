//! **A person's device list, as a contact is owed it** (CC 3.3.6.4), and what
//! of that list still waits.
//!
//! A contact that may receive a row a device of the person signed as the
//! person is owed the person's list rows behind that device, and every later
//! change with the rows behind it. The rows stay placed at `self`; the holder
//! reads that person's devices with them.
//!
//! v63.12.0 — the person's own nodes give them to every such contact. The node of
//! a member gives what it holds of them to the other members of a family, a room
//! or a community that it is in with the person, and to nobody else: so a row of
//! the group stays readable where the person's own nodes are gone for good.
//!
//! Two reads:
//!
//! - [`list_owed`] gathers the input and asks an [`OwedRule`] which list rows
//!   the peer is owed. The rule is not written here: it is the Kernel's
//!   function, behind the trait. [`NoRule`] answers nothing, so until the real
//!   rule is connected nothing is served. The input is every row a device
//!   signed as the person that the peer may receive. A row placed for
//!   everyone gives no claim and is never input. The answer is always the FULL
//!   set owed, whatever the asker holds or lacks.
//! - [`list_waiting`] says which rows about the person still wait, and what
//!   they lack, so a device list is not read as complete while another
//!   device's row waits. Ids the rule says the peer can never be given are
//!   passed through apart and never reported as waiting.
//!
//! The answer is a set, read whole each time: a later change needs no
//! cursor. Nothing here is stored.

use crate::ask::admit::{self, Admitted};
use crate::ask::audience::{self, may_receive_named_in, AudienceContext, MayReceive, OwnerRead};
use crate::ask::person::PersonError;
use crate::ask::rows;
use crate::ask::seats::{self, AskError, NodeStanding};
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::{Name, RowId};
use crate::federation::FederationDirectory;
use crate::present::Key;
use ciris_verify_core::edition2::identity_ref;
use std::collections::{BTreeMap, BTreeSet};

/// What the rule is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedInput {
    /// The person whose list it is.
    pub person: Key,
    /// The contact that asks.
    pub peer: Key,
    /// Every row a device of the person (the person's first key included)
    /// signed as the person that the peer may receive and that is not placed
    /// for everyone, as `(device, row)`, in row-id order per device.
    pub device_rows: Vec<(Key, RowId)>,
}

/// What the rule answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwedAnswer {
    /// The list rows the peer is owed.
    pub owed: Vec<RowId>,
    /// Ids the peer can never be given (a removed device's private row): the
    /// peer's node does not wait for them.
    pub not_giveable: Vec<RowId>,
}

/// The delivery rule: which of a person's list rows a peer is owed.
pub trait OwedRule {
    /// The rows owed for `input`.
    fn owed(&self, input: &OwedInput) -> OwedAnswer;
}

/// No rule is connected: nothing is owed and nothing is served.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRule;

impl OwedRule for NoRule {
    fn owed(&self, _: &OwedInput) -> OwedAnswer {
        OwedAnswer::default()
    }
}

/// Is `id` held with a statement a `device` signed as `person`?
async fn signed_as_person<D>(
    dir: &D,
    id: &RowId,
    device: &Key,
    person: &Key,
) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    for bytes in dir.edition2_voices(id).await? {
        let Ok(a) = rows::decode_statement(&bytes) else {
            continue;
        };
        if a.iss == *person && identity_ref(&a.kid) == *device {
            return Ok(true);
        }
    }
    Ok(false)
}

/// v63.4.0 — [`signed_as_person`], and `id` is not placed for everyone by what
/// it states: such a row never names a peer ([`may_receive_named_in`]), so its
/// audience is not asked. The commons is read as the Kernel's `place` reads
/// it: a stated scope of the commons, or a key record that states no `room`.
/// A revocation is placed by its key's records and a `follows` family by
/// another row, so neither is judged here.
async fn signed_and_named<D>(
    dir: &D,
    id: &RowId,
    device: &Key,
    person: &Key,
) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    if rows::known_for_everyone(id) {
        return Ok(false);
    }
    for bytes in dir.edition2_voices(id).await? {
        let Ok(a) = rows::decode_statement(&bytes) else {
            continue;
        };
        if stated_for_everyone(&a) {
            rows::note_for_everyone(id);
            return Ok(false);
        }
        if a.iss == *person && identity_ref(&a.kid) == *device {
            return Ok(true);
        }
    }
    Ok(false)
}

fn stated_for_everyone(a: &crate::federation::edition2::door::AdmittedRow) -> bool {
    use crate::present::k5::audience::Placement;
    use ciris_verify_core::cde::Value;
    match a.family.as_str() {
        "key:record" => matches!(a.payload.get_text("room"), None | Some(Value::Null)),
        "key:revocation" => false,
        f if crate::present::audience::follows_family(f) => false,
        _ => a
            .payload
            .get_text("cohort_scope")
            .and_then(Value::as_text)
            .and_then(Placement::of_scope)
            .is_some_and(|p| p == Placement::Commons),
    }
}

/// Does any of these rows load as a row (held, and with a proven voice)?
async fn any_loads<D>(dir: &D, ids: &[RowId]) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    for id in ids {
        if matches!(rows::load_row(dir, id).await?, rows::Loaded::Row(_)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// **The list rows `peer` is owed for `person`**, as `rule` answers.
///
/// Answers when `serving` is the person's own node or key. v63.12.0 — and when it is
/// the node or the key of somebody who is in a family, a room or a community with
/// the person, for another member of it: then only the rows that the person signed
/// there and that are read through the list are input (CC 3.3.6.4). Any other server
/// owes nothing. Nothing is owed to
/// the person's own keys and nodes
/// (they read the person's whole key set). For each device of the person, the
/// device's signed rows are read in id order and every one the peer may
/// receive by name ([`may_receive_named_in`]: a row placed for everyone
/// answers `No`) is input. The answer is always the FULL set owed: it does not
/// depend on what the asker holds or is missing, so a contact that holds the
/// old list and waits for nothing is owed a later change too.
///
/// # Errors
/// [`PersonError`].
pub async fn list_owed<D, R>(
    dir: &D,
    person: &Key,
    peer: &Key,
    serving: &Key,
    rule: &R,
) -> Result<OwedAnswer, PersonError>
where
    D: FederationDirectory + ?Sized,
    R: OwedRule + ?Sized,
{
    rows::held(
        dir,
        Box::pin(list_owed_read(dir, person, peer, serving, rule)),
    )
    .await
}

async fn list_owed_read<D, R>(
    dir: &D,
    person: &Key,
    peer: &Key,
    serving: &Key,
    rule: &R,
) -> Result<OwedAnswer, PersonError>
where
    D: FederationDirectory + ?Sized,
    R: OwedRule + ?Sized,
{
    Ok(match owed_input(dir, person, peer, serving).await? {
        Some((input, _)) => rule.owed(&input),
        None => OwedAnswer::default(),
    })
}

/// v63.3.0 (CC 3.3.6.4) — **the list rows `peer` is owed for `person`, by
/// the Kernel's rule** (`seat::device_list_owed`), behind the gates of
/// [`list_owed`]: the rule is read over every row of the person with its
/// instant ([`seats::device_list_owed`]). `not_giveable` lists the ids an
/// owed row cites that are not owed (a private row). A received row whose
/// past is not held here is passed over for the next; where none of the
/// first [`RECEIVED_TRIES`] reads, nothing is owed yet (logged).
///
/// # Errors
/// [`PersonError`].
pub async fn list_owed_by_the_kernel<D>(
    dir: &D,
    person: &Key,
    peer: &Key,
    serving: &Key,
) -> Result<OwedAnswer, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(
        dir,
        Box::pin(list_owed_kernel_read(dir, person, peer, serving)),
    )
    .await
}

/// How many received rows the Kernel's rule is tried over before the answer
/// waits: each try presents the row's past.
pub const RECEIVED_TRIES: usize = 4;

async fn list_owed_kernel_read<D>(
    dir: &D,
    person: &Key,
    peer: &Key,
    serving: &Key,
) -> Result<OwedAnswer, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let Some((input, keys)) = owed_input(dir, person, peer, serving).await? else {
        return Ok(OwedAnswer::default());
    };
    let mut passed = Vec::new();
    for (_, row) in input.device_rows.iter().take(RECEIVED_TRIES) {
        match seats::device_list_owed(dir, person, &keys, row).await {
            Ok((owed, not_giveable)) => return Ok(OwedAnswer { owed, not_giveable }),
            Err(
                AskError::Waiting { .. }
                | AskError::Undecided { .. }
                | AskError::UndecidedAt { .. },
            ) => passed.push(*row),
            Err(e) => return Err(e.into()),
        }
    }
    crate::ask::verdict_log::verdict(
        "list_owed",
        None,
        "waits",
        "no received row of the person reads here yet, so nothing is owed yet",
        &passed,
    );
    Ok(OwedAnswer::default())
}

/// The family, room or community that states a row's place, where the person signed `row` there by
/// `key` and it is read through their list: another key than their first signed it, or it names one
/// of `list`. What the first key signed is read without the list else (CC 3.3.6.4). `None` for
/// any other row.
async fn read_through_the_list_in<D>(
    dir: &D,
    row: &RowId,
    person: &Key,
    key: &Key,
    list: &BTreeSet<RowId>,
) -> Result<Option<seats::GroupId32>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    use ciris_verify_core::cde::Value;
    for bytes in dir.edition2_voices(row).await? {
        let Ok(a) = rows::decode_statement(&bytes) else {
            continue;
        };
        // no row waits for one that it names as trusted alone
        let waits_for = |n: &Name| n.role != "trusted_through" && list.contains(&n.row);
        let names_it = || a.names.iter().any(waits_for);
        if a.iss != *person || key == person && !names_it() {
            continue;
        }
        let text = |member: &str| a.payload.get_text(member).and_then(Value::as_text);
        let group = match text("cohort_scope") {
            Some("family") => text("family_id"),
            Some("community" | "affiliations") => text("community_id"),
            _ => None,
        };
        if let Some(group) = group.and_then(seats::group_id32) {
            return Ok(Some(group));
        }
    }
    Ok(None)
}

/// Whether `key` is in `group`: a member's own, or their node's, by a binding placed there or, in
/// an open one, by whoever owns it. One that cannot be read yet is not: nothing is given on a guess.
async fn is_in<D>(dir: &D, group: &seats::GroupId32, key: &Key) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let owner = match audience::live_owner_read(dir, key).await? {
        OwnerRead::Owner(owner) => Some(owner),
        OwnerRead::NoOwner | OwnerRead::Waiting(_) => None,
    };
    for key in std::iter::once(key).chain(&owner) {
        let Some(thumbprint) = ciris_verify_core::edition2::identity_ref_thumbprint(key) else {
            continue;
        };
        match seats::node_member(dir, group, thumbprint).await {
            Ok(NodeStanding::Itself(_) | NodeStanding::Through { .. }) => return Ok(true),
            Err(e) if crate::ask::key_grants::is_storage_failure(&e) => return Err(e.into()),
            _ => {}
        }
    }
    Ok(false)
}

/// The gates and the input of a delivery rule, with every key the person's
/// list ever held: `None` where nothing is owed (the list is not whole here,
/// `serving` is neither the person's nor in a group with them and the peer, the
/// peer is the person's own, or the peer
/// may receive no row a device signed as the person).
async fn owed_input<D>(
    dir: &D,
    person: &Key,
    peer: &Key,
    serving: &Key,
) -> Result<Option<(OwedInput, Vec<Key>)>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    // A list that is not whole yet owes nothing yet: the wait is the answer
    // of `list_waiting`.
    let devices =
        match seats::devices_of(dir, person, true, crate::ask::seats::Reader::Everyone).await {
            Ok(d) => d,
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => {
                // The same answer as for a stranger; the cause is logged.
                let mut ids = lacks;
                ids.extend(not_presentable.into_iter().map(|(r, _)| r));
                crate::ask::verdict_log::verdict(
                    "list_waits",
                    None,
                    "waits",
                    "the person's own list is not whole here, so nothing is owed yet",
                    &ids,
                );
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
    let owned = audience::owned_nodes(dir, person).await?;
    // The person's own first key is a signing key of the person too: it has
    // no occurrence row, so it is not among `devices`.
    let mut keys: Vec<Key> = vec![person.clone()];
    keys.extend(devices.iter().map(|d| d.key.clone()));
    // A key the person ever held, a removed device included, is the person's
    // own here and is owed nothing by this read: who is owed a REMOVAL is the
    // delivery rule's other function, not a gap of this one.
    let mine = |k: &Key| keys.contains(k) || owned.iter().any(|n| n.node == *k);
    if mine(peer) {
        return Ok(None);
    }
    let is_theirs = mine(serving);
    let mut list = BTreeSet::new();
    if !is_theirs {
        for key in &keys {
            let about = RowSelector::OccurrenceKey(key.clone());
            list.extend(rows::select(dir, &about).await?);
        }
    }
    // whether the serving node and the peer are both in a group, each asked once
    let mut both_in: BTreeMap<seats::GroupId32, bool> = BTreeMap::new();
    let ctx = AudienceContext::load(dir).await?;
    let mut device_rows = Vec::new();
    let mut seen: BTreeSet<Key> = BTreeSet::new();
    for key in &keys {
        if !seen.insert(key.clone()) {
            continue;
        }
        for id in rows::select(dir, &RowSelector::Signer(key.clone())).await? {
            if !signed_as_person(dir, &id, key, person).await? {
                continue;
            }
            if !is_theirs {
                let read = read_through_the_list_in(dir, &id, person, key, &list).await?;
                let Some(group) = read else {
                    continue;
                };
                let both = match both_in.get(&group) {
                    Some(both) => *both,
                    None => {
                        let both =
                            is_in(dir, &group, serving).await? && is_in(dir, &group, peer).await?;
                        both_in.insert(group, both);
                        both
                    }
                };
                if !both {
                    continue;
                }
            }
            if may_receive_named_in(dir, &ctx, &id, peer).await? == MayReceive::Yes {
                device_rows.push((key.clone(), id));
            }
        }
    }
    if device_rows.is_empty() {
        return Ok(None);
    }
    Ok(Some((
        OwedInput {
            person: person.clone(),
            peer: peer.clone(),
            device_rows,
        },
        keys,
    )))
}

/// What of a person's list still waits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListWaiting {
    /// Held list rows that wait: on a key, a record, or a row they name.
    pub waiting: Vec<RowId>,
    /// The ids those rows name that are not held, less `not_giveable`.
    pub lacks: Vec<RowId>,
    /// The ids the rule says can never be given, as it listed them. They are
    /// neither waiting nor lacking.
    pub not_giveable: Vec<RowId>,
}

impl ListWaiting {
    /// Is the list complete as far as this node can tell?
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.waiting.is_empty() && self.lacks.is_empty()
    }
}

/// **Which rows about `person` still wait, and what they lack.**
///
/// The rows are every held `identity:occurrence` and
/// `identity:occurrence_revocation` row that names the person or one of its
/// devices (an add or a removal). A row waits where the door reads it held
/// ([`admit::recheck`]) for a key, a record or a missing named row.
/// `not_giveable` is the rule's second list: those ids are never reported as
/// lacking.
///
/// # Errors
/// [`PersonError`].
pub async fn list_waiting<D>(
    dir: &D,
    person: &Key,
    not_giveable: &[RowId],
) -> Result<ListWaiting, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(list_waiting_read(dir, person, not_giveable))).await
}

async fn list_waiting_read<D>(
    dir: &D,
    person: &Key,
    not_giveable: &[RowId],
) -> Result<ListWaiting, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let never: BTreeSet<RowId> = not_giveable.iter().copied().collect();
    let mut waiting = BTreeSet::new();
    let mut lacks = BTreeSet::new();
    // The rows about the person are found by the person's own key, which
    // names them as `identity_key_id`, with no reading of the device list
    // (that reading itself waits where an add is not held). Its wait is part
    // of the answer.
    let mut keys: BTreeSet<Key> = BTreeSet::from([person.clone()]);
    match seats::devices_of_read(dir, person, true).await {
        Ok(read) => {
            lacks.extend(read.lacks().into_iter().filter(|r| !never.contains(r)));
            keys.extend(read.devices.into_iter().map(|d| d.key));
        }
        Err(AskError::Waiting {
            lacks: l,
            not_presentable,
        }) => {
            lacks.extend(l.into_iter().filter(|r| !never.contains(r)));
            waiting.extend(not_presentable.into_iter().map(|(r, _)| r));
        }
        Err(e) => return Err(e.into()),
    }
    let mut candidates: BTreeSet<RowId> = BTreeSet::new();
    for k in &keys {
        candidates.extend(rows::select(dir, &RowSelector::OccurrenceKey(k.clone())).await?);
    }
    let concluded = crate::ask::concluded::SeatsConcluded::new(dir.as_dyn_directory());
    let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
    for id in candidates {
        for bytes in dir.edition2_voices(&id).await? {
            let Ok((sid, _)) = admit::ids_of(&bytes) else {
                continue;
            };
            let Ok(Admitted::Held {
                lacks: l,
                waits_on_key,
                ..
            }) = admit::recheck(dir, &sid, &concluded, now_ms).await
            else {
                continue;
            };
            let missing: Vec<RowId> = l.into_iter().filter(|r| !never.contains(r)).collect();
            if waits_on_key.is_some() || !missing.is_empty() {
                waiting.insert(id);
            }
            lacks.extend(missing);
        }
    }
    Ok(ListWaiting {
        waiting: waiting.into_iter().collect(),
        lacks: lacks.into_iter().collect(),
        not_giveable: never.into_iter().collect(),
    })
}

/// One person whose list is missing rows on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListMissing {
    /// The person (first key).
    pub person: Key,
    /// The ids the person's rows name that are NOT held here: to be asked
    /// for. In id order.
    pub lacks: Vec<RowId>,
    /// Held rows of the person's list that wait (for a key or a record):
    /// nothing to ask for, they are here. In id order.
    pub waiting: Vec<RowId>,
}

/// **The persons whose list is missing on this node**, each with what is
/// lacking, over the whole store, no person named, for the node `me`.
///
/// Only persons this node holds something from are read: a person with a row
/// one of its devices signed as the person that `me` may receive by name (a
/// row addressed to it, a room it is in). A stranger's rows naming a person
/// that gave `me` nothing never make a person here. A person whose
/// [`list_waiting`] is complete is left out. Ordered by person.
///
/// # Errors
/// [`PersonError`].
pub async fn lists_missing_here<D>(dir: &D, me: &Key) -> Result<Vec<ListMissing>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(lists_missing_read(dir, me))).await
}

async fn lists_missing_read<D>(dir: &D, me: &Key) -> Result<Vec<ListMissing>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    // (person -> the keys that name themselves its devices, each by the rows
    // that say so), from the columns of the two occurrence families' rows.
    // v63.4.0 — no row is loaded for it: most are strangers'. A row that says
    // so counts only where it loads, which is asked for a key with a row that
    // could make a claim.
    let mut ids: Vec<RowId> = Vec::new();
    for fam in ["identity:occurrence", "identity:occurrence_revocation"] {
        ids.extend(
            rows::rows_by_family(dir, &ciris_verify_core::namespace_match::family_id(fam)).await?,
        );
    }
    let mut named: BTreeMap<Key, BTreeMap<Key, Vec<RowId>>> = BTreeMap::new();
    for (id, h) in rows::heads(dir, &ids).await? {
        let Some(person) = h.identity_key_id.clone() else {
            continue;
        };
        let of = named.entry(person.clone()).or_default();
        of.entry(person).or_default().push(id);
        if let Some(d) = h.occurrence_key_id.clone() {
            of.entry(d).or_default().push(id);
        }
    }
    let ctx = AudienceContext::load(dir).await?;
    let mut out = Vec::new();
    for (person, keys) in named {
        let mut claim = false;
        'claim: for (key, says) in &keys {
            let mut said = None;
            for id in rows::select(dir, &RowSelector::Signer(key.clone())).await? {
                if !signed_and_named(dir, &id, key, &person).await? {
                    continue;
                }
                let loads = match said {
                    Some(l) => l,
                    None => *said.insert(any_loads(dir, says).await?),
                };
                if !loads {
                    continue 'claim;
                }
                if may_receive_named_in(dir, &ctx, &id, me).await? == MayReceive::Yes {
                    claim = true;
                    break 'claim;
                }
            }
        }
        if !claim {
            continue;
        }
        let w = list_waiting(dir, &person, &[]).await?;
        if !w.is_complete() {
            let mut waiting = w.waiting;
            waiting.sort_unstable();
            waiting.dedup();
            let mut lacks = w.lacks;
            lacks.sort_unstable();
            lacks.dedup();
            out.push(ListMissing {
                person,
                lacks,
                waiting,
            });
        }
    }
    Ok(out)
}

/// **A mark of the list of the person `node` belongs to**: `None` when `node`
/// belongs to no person. Otherwise `(person, mark)`, the mark a hash over the
/// sorted ids of every row of the person's list (the adds and removals
/// naming the person, the rows naming those, and the key rows of the
/// devices they name) with the ids of every held statement of each. It
/// changes whenever such a row or a voice on one is added; it may change more
/// often than the list does, never less. The delivery rule is not asked.
///
/// # Errors
/// [`PersonError`].
pub async fn own_list_mark<D>(dir: &D, node: &Key) -> Result<Option<(Key, [u8; 32])>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(own_list_mark_read(dir, node))).await
}

async fn own_list_mark_read<D>(dir: &D, node: &Key) -> Result<Option<(Key, [u8; 32])>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    use sha2::{Digest, Sha256};
    let Some(person) = person_of_node(dir, node).await? else {
        return Ok(None);
    };
    let mut ids: BTreeSet<RowId> = BTreeSet::new();
    let mut devices: BTreeSet<Key> = BTreeSet::new();
    for id in rows::select(dir, &RowSelector::OccurrenceKey(person.clone())).await? {
        ids.insert(id);
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if let Some(k) = r
                .payload
                .as_ref()
                .and_then(|p| p.get_text("occurrence_key_id"))
                .and_then(|v| v.as_text())
            {
                devices.insert(k.to_owned());
            }
        }
    }
    let base: Vec<RowId> = ids.iter().copied().collect();
    for id in base {
        ids.extend(rows::select(dir, &RowSelector::Naming(id)).await?);
    }
    for k in devices.iter().chain(std::iter::once(&person)) {
        ids.extend(rows::select(dir, &RowSelector::LaneRows(k.clone())).await?);
    }
    let mut h = Sha256::new();
    h.update(person.as_bytes());
    for id in &ids {
        h.update(id.0);
        let mut sids: Vec<[u8; 32]> = Vec::new();
        for bytes in dir.edition2_voices(id).await? {
            if let Ok((sid, _)) = admit::ids_of(&bytes) {
                sids.push(sid);
            }
        }
        sids.sort_unstable();
        for sid in sids {
            h.update(sid);
        }
    }
    Ok(Some((person, h.finalize().into())))
}

/// The person `node` belongs to: the owner of its live owner binding, taken
/// to the person's first key by the device list. `None` when no live owner
/// binding names the node. A wait on the owner's device list does NOT make the
/// node nobody's: the owner key as named stands for the person then.
async fn person_of_node<D>(dir: &D, node: &Key) -> Result<Option<Key>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(owner) = audience::live_owner_of(dir, node).await? else {
        return Ok(None);
    };
    match seats::person_of_key(dir, &owner, crate::ask::seats::Reader::Everyone).await {
        Ok(Some(p)) => Ok(Some(p)),
        Ok(None) | Err(AskError::Waiting { .. }) => Ok(Some(owner)),
        Err(e) => Err(e.into()),
    }
}
