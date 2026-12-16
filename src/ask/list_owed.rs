//! **A person's device list, as a contact is owed it** (CC 3.3.6.4), and what
//! of that list still waits.
//!
//! A contact that may receive a row a device of the person signed as the
//! person is owed the person's list rows behind that device, and every later
//! change with the rows behind it. The rows stay placed at `self`; the holder
//! reads that person's devices with them and passes them to nobody.
//!
//! Two reads:
//!
//! - [`list_owed`] gathers the input and asks an [`OwedRule`] which list rows
//!   the peer is owed. The rule is not written here: it is the Kernel's
//!   function, behind the trait. [`NoRule`] answers nothing, so until the real
//!   rule is connected nothing is served. The input is one row per device: the
//!   first row of that device's signing the peer may receive. A row placed for
//!   everyone gives no claim and is never input.
//! - [`list_waiting`] says which rows about the person still wait, and what
//!   they lack, so a device list is not read as complete while another
//!   device's row waits. Ids the rule says the peer can never be given are
//!   passed through apart and never reported as waiting.
//!
//! The answer is a set, read whole each time: a later change needs no
//! cursor. Nothing here is stored.

use crate::ask::admit::{self, Admitted};
use crate::ask::audience::{self, may_receive_named_in, AudienceContext, MayReceive};
use crate::ask::person::PersonError;
use crate::ask::rows;
use crate::ask::seats::{self, AskError};
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::Key;
use ciris_verify_core::edition2::identity_ref;
use std::collections::BTreeSet;

/// What the rule is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedInput {
    /// The person whose list it is.
    pub person: Key,
    /// The contact that asks.
    pub peer: Key,
    /// Per device of the person, the first row it signed as the person that
    /// the peer may receive and that is not placed for everyone.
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

/// **The list rows `peer` is owed for `person`**, as `rule` answers.
///
/// Answers only when `serving` is the person's own node or key: any other
/// server owes nothing. Nothing is owed to the person's own keys and nodes
/// (they read the person's whole key set). For each device of the person, the
/// device's signed rows are read in id order and the read stops at the first
/// the peer may receive by name ([`may_receive_named_in`]: a row placed for
/// everyone answers `No`).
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
    // A list that is not whole yet owes nothing yet: the wait is the answer
    // of `list_waiting`.
    let devices = match seats::devices_of(dir, person, true).await {
        Ok(d) => d,
        Err(AskError::Waiting { .. }) => return Ok(OwedAnswer::default()),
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
    if !mine(serving) || mine(peer) {
        return Ok(OwedAnswer::default());
    }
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
            if may_receive_named_in(dir, &ctx, &id, peer).await? == MayReceive::Yes {
                device_rows.push((key.clone(), id));
                break;
            }
        }
    }
    if device_rows.is_empty() {
        return Ok(OwedAnswer::default());
    }
    Ok(rule.owed(&OwedInput {
        person: person.clone(),
        peer: peer.clone(),
        device_rows,
    }))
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
    match seats::devices_of(dir, person, true).await {
        Ok(devices) => keys.extend(devices.into_iter().map(|d| d.key)),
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
