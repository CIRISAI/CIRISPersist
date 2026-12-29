//! **Rows waiting on a voice a person may give** (CIRISServer#1050): every
//! held row short of its count, or waiting on a named voice, where one of the
//! keys asked about may give a further voice.
//!
//! This read presents rows and decides nothing. The voices a root grant holds
//! are the Kernel's (`Root::grant_voices`, through
//! [`root::grant_in_force`]); the holders in force are the root lane's
//! ([`accord_root::holders_in_force`]); the count a trust root asks for is the
//! one the door counts a later bundle against
//! ([`genesis::root_count_needed`]); the strict majority a lifecycle row asks
//! for is the one every accord gate counts ([`crate::federation::admission::accord_threshold`]).
//! A root grant short of its voices is read by the Kernel
//! (`grant_count_short`); a lifecycle row and a later bundle are rows the
//! fold holds short of their count. An owner binding held in one voice of
//! its two is no fold hold (the statement door records none): it is found by
//! the keys it names ([`owner_bindings_pending_for`]). A row whose state
//! cannot be read (a grant over no bundle in force, for one) is left out:
//! nothing is said of who may voice it.

use crate::ask::root::{self, ReaderAcks};
use crate::ask::seats::AskError;
use crate::ask::{accord_root, rows};
use crate::federation::edition2::fold::{self, reason};
use crate::federation::edition2::genesis;
use crate::federation::edition2::halt::FAMILY_LIFECYCLE;
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::{names_of, single, RowId};
use crate::federation::FederationDirectory;
use crate::present::root::{DELEGATES_TO, GRANT_DIMENSION, GRANT_FAMILY};
use crate::present::{Key, PresentError};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::identity_ref;
use std::collections::{BTreeMap, BTreeSet};

/// What a pending row is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingKind {
    /// A root grant (`trust:confers:v1`) counted by the accord's holders.
    RootGrant {
        /// The one duty word of the grant's scope.
        scope: String,
        /// The grant's `projects`; empty when the row states none.
        projects: Vec<String>,
    },
    /// A lifecycle row of the accord's halt.
    AccordLifecycle {
        /// `confirmed` or `active` (a resumption).
        kind: String,
        /// The halt it names (`refs.target`).
        halt: Option<RowId>,
    },
    /// An owner binding: the bound node and its owner both voice it. Listed
    /// while it holds the proven voice of one of the two only
    /// ([`owner_bindings_pending_for`]).
    OwnerBinding {
        /// The bound node (the row's `sub`).
        subject: Key,
        /// The owner (the row's `author`).
        owner: Key,
    },
    /// A later trust-root bundle held short of its count.
    SuccessorBundle {
        /// Its `version`.
        version: u64,
    },
    /// Any other held row short of its count. [`pending_for`] never lists one:
    /// the crate names no one who may voice it.
    Other,
}

/// One held row waiting on a voice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingVoice {
    /// The row (a bundle's object id for a successor bundle).
    pub row: RowId,
    /// The row's family.
    pub family: String,
    /// What it is.
    pub kind: PendingKind,
    /// The keys whose voices the row holds.
    pub voices_held: Vec<Key>,
    /// How many distinct voices its count asks for.
    pub voices_needed: usize,
    /// Every key that may still give a voice (the holders, or the bound node
    /// and the owner, that have not).
    pub who_may_voice: Vec<Key>,
}

/// **The held rows waiting on a voice that any of `keys` may give**, read at
/// the anchor of the lineage. A row is listed when it is short of its count
/// (or waits on a named voice) and a key of `keys` is among those who may
/// still voice it; each row names the voices it holds, how many its count
/// asks for, and everyone who may still voice it. Ordered by row id.
///
/// # Errors
/// [`AskError`]: a failed read, or holders that cannot be read.
pub async fn pending_for<D>(dir: &D, keys: &BTreeSet<Key>) -> Result<Vec<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    pending_for_at(dir, None, keys).await
}

/// [`pending_for`] with the holders and grants read for `reader` (a node's
/// acknowledgements).
///
/// # Errors
/// As [`pending_for`].
pub async fn pending_for_at<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    keys: &BTreeSet<Key>,
) -> Result<Vec<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // Every held row short of its count, paged.
    let mut short: Vec<fold::HeldReason> = Vec::new();
    let mut after: Option<RowId> = None;
    loop {
        let page = fold::held_rows_listed(dir, after.as_ref(), 1000).await?;
        let n = page.len();
        after = page.last().map(|h| h.row_id);
        short.extend(page.into_iter().filter(|h| {
            h.reason == reason::COUNT_SHORT
                || h.reason == crate::federation::malformed_row::GENESIS_BUNDLE_COUNT_UNMET
        }));
        if n < 1000 {
            break;
        }
    }
    let placed = accord_root::holders_in_force(dir, reader)
        .await
        .map_err(|_| AskError::Undecided {
            what: "the accord holders in force cannot be read",
        })?;
    // A holder is named by their identity here, whichever key signs for them (CC 2.6.1.11).
    let name_of: BTreeMap<Key, Key> = placed
        .iter()
        .map(|h| (identity_ref(&h.kid), h.identity_ref.clone()))
        .collect();
    let holders: Vec<Key> = placed.into_iter().map(|h| h.identity_ref).collect();
    let successors: BTreeMap<RowId, genesis::HeldSuccessor> = genesis::held_successors(dir)
        .await?
        .into_iter()
        .map(|h| (h.object, h))
        .collect();
    let seats = holders.len();
    let mut out = Vec::new();
    // A root grant short of its voices is not held in the fold: the Kernel
    // reads it short (`grant_count_short`), so every held grant is asked.
    let seen: BTreeSet<RowId> = short.iter().map(|h| h.row_id).collect();
    for id in rows::rows_by_family(dir, GRANT_FAMILY).await? {
        if !seen.contains(&id) {
            if let Some(p) = of_grant(dir, reader, &id, &holders, &name_of, seats).await? {
                if p.who_may_voice.iter().any(|k| keys.contains(k)) {
                    out.push(p);
                }
            }
        }
    }
    for h in short {
        let pending = if h.reason == reason::COUNT_SHORT {
            of_short_row(dir, reader, &h, &holders, &name_of, seats).await?
        } else {
            successors.get(&h.row_id).map(|s| {
                let held: BTreeSet<&Key> = s.voices_held.iter().collect();
                PendingVoice {
                    row: s.object,
                    family: h.family.clone(),
                    kind: PendingKind::SuccessorBundle { version: s.version },
                    voices_held: s.voices_held.clone(),
                    voices_needed: s.voices_needed,
                    who_may_voice: holders
                        .iter()
                        .filter(|k| !held.contains(k))
                        .cloned()
                        .collect(),
                }
            })
        };
        if let Some(p) = pending {
            if p.who_may_voice.iter().any(|k| keys.contains(k)) {
                out.push(p);
            }
        }
    }
    // v63.4.0 -- an owner binding held in one voice of its two. No door
    // records a fold hold for one, so the loop above never met it.
    out.extend(owner_bindings_pending_for(dir, keys).await?);
    out.sort_by_key(|p| p.row);
    out.dedup_by_key(|p| p.row);
    Ok(out)
}

/// v63.4.0 -- **the owner bindings waiting on a voice that one of `keys` may
/// give**: every held owner binding that names a key of `keys` as its bound
/// node (`sub`) or its owner (`author`), is not presentable yet because it
/// lacks a proven voice of one of the two
/// ([`PresentError::Incomplete`], [`PresentError::VoiceUnproven`]), and whose
/// missing voice is a key of `keys`. Found by the family's index on `sub` and
/// its index on `author`; ordered by row id.
///
/// `voices_held` are the parties whose PROVEN voice is held, as the
/// presentation reads them ([`rows::load_row`]): a held statement no key
/// proves is no voice, and never hides a binding from the key it waits on.
/// A proven voice of any other key (a member of the affiliation the binding
/// names) is not one of the two the binding waits on: it is not counted, and
/// a binding held with such a voice only is listed for both parties.
/// The two parties are the row's own `sub` and `author`: whoever signed the
/// first voice chose them, so a row listed for a key says only that a binding
/// naming it is held, never that the key agreed to anything.
///
/// This read needs no reader: it reads no bundle and no holder.
///
/// # Errors
/// [`AskError`] for a failed read.
pub async fn owner_bindings_pending_for<D>(
    dir: &D,
    keys: &BTreeSet<Key>,
) -> Result<Vec<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family =
        ciris_verify_core::namespace_match::family_id(crate::ask::audience::OWNERSHIP_PREFIX);
    let mut ids: BTreeSet<RowId> = BTreeSet::new();
    for k in keys {
        ids.extend(rows::rows_about_in_family(dir, &family, k).await?);
        ids.extend(dir.edition2_rows_authored_in_family(&family, k).await?);
    }
    let mut out = Vec::new();
    for id in ids {
        if let Some(p) = half_binding(dir, &id).await? {
            if p.who_may_voice.iter().any(|k| keys.contains(k)) {
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// What an owner binding waits on, from its two parties and the keys whose
/// proven voices are held: the parties whose voice is held, then the parties
/// whose voice is owed (each as the bound node, then the owner). A voice of
/// any other key is no party's voice and is in neither list. A binding of a
/// key to itself waits on no one: the owner's voice is a statement of another
/// key than the node's ([`crate::present::row`]), so no voice completes it.
fn party_voices(subject: &Key, owner: &Key, held: &BTreeSet<Key>) -> (Vec<Key>, Vec<Key>) {
    let (mut have, mut owed) = (Vec::new(), Vec::new());
    for k in [subject, owner] {
        if held.contains(k) {
            if !have.contains(k) {
                have.push(k.clone());
            }
        } else if subject != owner {
            owed.push(k.clone());
        }
    }
    (have, owed)
}

/// One owner binding that lacks a proven voice of its node or of its owner,
/// from its proven statements. `None` for any other row, and for a binding
/// that waits on neither party.
async fn half_binding<D>(dir: &D, id: &RowId) -> Result<Option<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::NotPresentable {
        error: PresentError::Incomplete | PresentError::VoiceUnproven,
        statements: proven,
        ..
    } = rows::load_row(dir, id).await?
    else {
        return Ok(None);
    };
    let mut held: BTreeSet<Key> = BTreeSet::new();
    let mut parties: Option<(Key, Key, String)> = None;
    for bytes in dir.edition2_voices(id).await? {
        let Ok(v) = rows::decode_statement(&bytes) else {
            continue;
        };
        if !proven.contains(&v.statement_id) {
            continue;
        }
        if !crate::present::row::is_owner_binding(&v.row_type, &v.family) {
            return Ok(None);
        }
        if parties.is_none() {
            if let Some(owner) = v.author.clone() {
                parties = Some((v.sub.clone(), owner, v.family.clone()));
            }
        }
        held.insert(v.iss);
    }
    let Some((subject, owner, family)) = parties else {
        return Ok(None);
    };
    let (have, who) = party_voices(&subject, &owner, &held);
    if who.is_empty() {
        return Ok(None);
    }
    Ok(Some(PendingVoice {
        row: *id,
        family,
        kind: PendingKind::OwnerBinding { subject, owner },
        voices_held: have,
        voices_needed: 2,
        who_may_voice: who,
    }))
}

/// The identity references that signed the held statements of `row`.
async fn signers<D>(dir: &D, row: &RowId) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(dir
        .edition2_voices(row)
        .await?
        .iter()
        .filter_map(|b| statement_parts(b))
        .filter_map(|(p, _)| {
            p.get_int(15)
                .and_then(|c| c.get_int(1))
                .and_then(Value::as_text)
                .map(str::to_owned)
        })
        .collect())
}

fn minus(all: &[Key], held: &BTreeSet<Key>) -> Vec<Key> {
    all.iter().filter(|k| !held.contains(*k)).cloned().collect()
}

/// The reason the Kernel gives a root grant short of its voices.
const GRANT_COUNT_SHORT: &str = "grant_count_short";

/// A root grant the Kernel reads short of its count.
async fn of_grant<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    row: &RowId,
    holders: &[Key],
    name_of: &BTreeMap<Key, Key>,
    seats: usize,
) -> Result<Option<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Ok(g) = root::grant_in_force(dir, reader, row).await else {
        return Ok(None);
    };
    if g.in_force != Err(GRANT_COUNT_SHORT) {
        return Ok(None);
    }
    let named = |k: Key| name_of.get(&k).cloned().unwrap_or(k);
    let held: BTreeSet<Key> = g.voices.into_iter().map(named).collect();
    Ok(Some(PendingVoice {
        row: *row,
        family: GRANT_FAMILY.to_owned(),
        kind: PendingKind::RootGrant {
            scope: g.duty,
            projects: g.projects,
        },
        who_may_voice: minus(holders, &held),
        voices_held: held.into_iter().collect(),
        voices_needed: genesis::root_count_needed(holders.iter().map(String::as_str), seats),
    }))
}

/// A held `count_short` row, classified from its first statement.
async fn of_short_row<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    h: &fold::HeldReason,
    holders: &[Key],
    name_of: &BTreeMap<Key, Key>,
    seats: usize,
) -> Result<Option<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(bytes) = dir.edition2_voices(&h.row_id).await?.into_iter().next() else {
        return Ok(None);
    };
    let Some((protected, payload)) = statement_parts(&bytes) else {
        return Ok(None);
    };
    let text = |v: &Value, k: &str| v.get_text(k).and_then(Value::as_text).map(str::to_owned);
    let family = protected
        .get_int(-70002)
        .and_then(Value::as_text)
        .unwrap_or_default()
        .to_owned();
    let row_type = protected
        .get_int(-70001)
        .and_then(Value::as_text)
        .unwrap_or_default();
    let dimension = text(&payload, "dimension").unwrap_or_default();
    if family == GRANT_FAMILY && dimension == GRANT_DIMENSION && row_type == DELEGATES_TO {
        return of_grant(dir, reader, &h.row_id, holders, name_of, seats).await;
    }
    if family == FAMILY_LIFECYCLE {
        let Some(kind) = dimension
            .strip_prefix("accord:lifecycle:")
            .and_then(|r| r.split(':').next())
            .filter(|k| matches!(*k, "confirmed" | "active"))
        else {
            return Ok(None);
        };
        let halt = names_of(&payload)
            .ok()
            .and_then(|n| single(&n, "target"))
            .map(|r| RowId(r.0));
        let held = signers(dir, &h.row_id).await?;
        return Ok(Some(PendingVoice {
            row: h.row_id,
            family,
            kind: PendingKind::AccordLifecycle {
                kind: kind.to_owned(),
                halt,
            },
            who_may_voice: minus(holders, &held),
            voices_held: held.into_iter().collect(),
            voices_needed: crate::federation::admission::accord_threshold(seats),
        }));
    }
    if crate::present::row::is_owner_binding(row_type, &family) {
        let sub = protected
            .get_int(15)
            .and_then(|c| c.get_int(2))
            .and_then(Value::as_text)
            .map(str::to_owned);
        let (Some(subject), Some(owner)) = (sub, text(&payload, "author")) else {
            return Ok(None);
        };
        let held = signers(dir, &h.row_id).await?;
        let who: Vec<Key> = [subject.clone(), owner.clone()]
            .into_iter()
            .filter(|k| !held.contains(k))
            .collect();
        return Ok(Some(PendingVoice {
            row: h.row_id,
            family,
            kind: PendingKind::OwnerBinding { subject, owner },
            voices_held: held.into_iter().collect(),
            voices_needed: 2,
            who_may_voice: who,
        }));
    }
    // Any other row is never listed (see `PendingKind::Other`).
    Ok(None)
}

#[cfg(test)]
mod party_voices_tests {
    use super::{party_voices, Key};
    use std::collections::BTreeSet;

    fn set(keys: &[&str]) -> BTreeSet<Key> {
        keys.iter().map(|k| (*k).to_owned()).collect()
    }

    #[test]
    fn an_owner_binding_waits_on_the_party_whose_voice_is_not_held() {
        let (node, owner) = ("node".to_owned(), "owner".to_owned());
        let owed = |held: &[&str]| party_voices(&node, &owner, &set(held)).1;
        assert_eq!(owed(&["owner"]), vec![node.clone()]);
        assert_eq!(owed(&["node"]), vec![owner.clone()]);
        // the node, then the owner
        assert_eq!(owed(&[]), vec![node.clone(), owner.clone()]);
        // a voice of neither party fills neither place
        assert_eq!(owed(&["other"]), vec![node.clone(), owner.clone()]);
        assert_eq!(owed(&["node", "other"]), vec![owner.clone()]);
        assert!(owed(&["node", "owner"]).is_empty());
    }

    #[test]
    fn only_a_partys_voice_is_a_voice_held() {
        let (node, owner) = ("node".to_owned(), "owner".to_owned());
        let have = |held: &[&str]| party_voices(&node, &owner, &set(held)).0;
        assert_eq!(have(&["owner"]), vec![owner.clone()]);
        assert_eq!(have(&["node"]), vec![node.clone()]);
        // the node, then the owner
        assert_eq!(have(&["owner", "node"]), vec![node.clone(), owner.clone()]);
        // a member of the affiliation the binding names is no party
        assert!(have(&["other"]).is_empty());
        assert_eq!(have(&["other", "owner"]), vec![owner.clone()]);
        assert!(have(&[]).is_empty());
    }

    #[test]
    fn a_binding_of_a_key_to_itself_waits_on_no_one() {
        let k = "key".to_owned();
        let owed = |held: &[&str]| party_voices(&k, &k, &set(held)).1;
        assert!(owed(&[]).is_empty());
        assert!(owed(&["other"]).is_empty());
        assert!(owed(&["key"]).is_empty());
        // its one voice is listed once
        assert_eq!(party_voices(&k, &k, &set(&["key"])).0, vec![k.clone()]);
    }
}
