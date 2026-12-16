//! v63.1.0 (CC 3.3.6.4) — **SIGNING AGAIN AFTER A DEVICE IS REMOVED.** When
//! one of a person's live devices removes another, the rows the removed
//! device signed for the person count afterwards only where the removal
//! reaches them. What the person keeps is signed again by a live device.
//!
//! Two doors, both over held rows:
//!
//! - [`signed_by_device`]: what the device signed for its person and is
//!   still in force, grouped by [`Kind`] (the ruling's table), with the other
//!   party, the date it was signed, whether it is a binding of the device's
//!   OWN node (never kept), and whether another live device already signed the
//!   same fact again. A row that cannot be judged yet is listed as waiting
//!   with the reason; a family that fits no kind is counted by family. Nothing
//!   is dropped without a line in the answer.
//! - [`sign_again_drafts`]: the drafts of the new signatures by the calling
//!   device for the chosen rows, withdrawals first, in the order they are
//!   stored. The call signs and sends nothing. It refuses by name a binding
//!   of the removed device's own node, a seat or duty (nothing to sign), a
//!   decided vote, and a row that is not in the listing.
//!
//! Whether a row is still in force is the readings the crate already has: the
//! Kernel's withdrawal reading ([`super::withdrawals`]), the owner reading of
//! a node ([`super::seats::owner_reading`]), the replacement (`supersedes`)
//! and the term the row states ([`super::in_force`]), and the seat lane's
//! reading of a counted row ([`super::seats::row_reading`]). This module
//! decides none of them.
//!
//! The device's own node: no row ties a device key to its node, so the nodes
//! the person confirmed as the device's own are an argument (`own_nodes`). A
//! binding whose node is among them, or is the device key itself, is flagged.
//!
//! Ask while the device is still on the person's list: a removal that already
//! stands makes the Kernel read the removed key's rows by the removal's
//! reach.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;

use super::in_force::{ended, superseded_authored, target_of, text, uint};
use super::produce::{further_voice, Pen};
use super::rows::{self, Loaded, RowSet};
use super::seats::{self, AskError, RowReading};
use super::withdrawals::withdrawn_over;
use crate::federation::edition2::emit::{draft_row, Draft};
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::FederationDirectory;
use crate::present::kind::registry_pattern;
use crate::present::{Key, PRow};

/// What a row is, in the words of the ruling's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A seat or a duty in a room: it stays, nothing is signed.
    Stays,
    /// An accepted contact: an owner binding addressed to one contact.
    Contact,
    /// A consent.
    Consent,
    /// A grant (a trust grant and its acceptance).
    Grant,
    /// A delegation.
    Delegation,
    /// The binding of an agent or a node.
    Binding,
    /// What the device ended: signed again in every case.
    Withdrawal,
    /// A voice the device gave on a counted row.
    Vote,
}

/// One row the device signed for its person and that is in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The row.
    pub row: RowId,
    /// What it is.
    pub kind: Kind,
    /// The row's family pattern.
    pub family: String,
    /// The other party: the contact, the grantee, the agent or node, the
    /// consent's peer, or the subject of the row a withdrawal ended.
    pub other_party: Option<Key>,
    /// The date the row states, ms.
    pub signed_at_ms: i64,
    /// The binding of the removed device's own node: never kept.
    pub own_node: bool,
    /// A row of another live device of the person that states the same fact
    /// and is in force (for a vote, the row itself, where another live device
    /// of the person has voiced it).
    pub signed_again_by: Option<RowId>,
    /// The live device that signed it again, where it did.
    pub signed_again_device: Option<Key>,
    /// The instant THIS node first held a statement of the row, µs: the
    /// signer states any date, this one is the node's own.
    pub first_held_us: Option<i64>,
    /// For a vote: whether the count is still open (`Some(false)`: decided).
    pub open_vote: Option<bool>,
}

/// A row that cannot be judged yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// The row.
    pub row: RowId,
    /// What it is, where that can be told (`None` if unknown). A withdrawal
    /// that waits is not signed again.
    pub kind: Option<Kind>,
    /// Why it waits.
    pub why: String,
}

/// The answer of [`signed_by_device`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedByDevice {
    /// The person.
    pub person: Key,
    /// The device.
    pub device: Key,
    /// Every row in force that the device signed for the person, by kind and
    /// then by row id. No count is cut off.
    pub entries: Vec<Entry>,
    /// The rows that cannot be judged yet.
    pub waiting: Vec<Waiting>,
    /// Rows the readings say are not in force (ended, replaced, lapsed, or
    /// not read as the person's): they cannot be signed again, and they are
    /// listed so that "ended" and "lost" can be told apart.
    pub not_in_force: Vec<(RowId, Kind)>,
    /// Rows the device signed for the person whose family fits no kind, by
    /// family pattern and count (a post, a key record, a custody row).
    pub not_listed: Vec<(String, usize)>,
    /// Rows the device signed under another identity than the person's (its
    /// own name or another person's): not the person's to keep.
    pub under_other_names: usize,
}

/// Why a draft was not made.
#[derive(Debug, thiserror::Error)]
pub enum AgainError {
    /// The row is the binding of the removed device's own node.
    #[error("row {0:?} is a binding of the removed device's own node and is never signed again")]
    OwnNode(RowId),
    /// The binding of an agent or a node is not signed again: the removal
    /// names it in `trusted_through`.
    #[error(
        "row {0:?} is the binding of an agent or a node: the removal names it, nothing is signed"
    )]
    NamedInstead(RowId),
    /// The row is a seat or a duty: it stays and nothing is signed.
    #[error("row {0:?} is a seat or a duty: it stays, nothing is signed")]
    Stays(RowId),
    /// The vote's count is decided: the decision stands.
    #[error("row {0:?} is a vote on a decided count: the decision stands")]
    DecidedVote(RowId),
    /// The row is not among what the device signed and is in force.
    #[error("row {0:?} is not in the listing of what the device signed and is in force")]
    NotListed(RowId),
    /// The calling pen is not the person's, or is the removed device itself.
    #[error("the calling pen must be another key of the person: {0}")]
    Pen(&'static str),
    /// A read failed.
    #[error(transparent)]
    Ask(#[from] AskError),
    /// A draft could not be made.
    #[error("draft of {row:?}: {why}")]
    Draft {
        /// The row.
        row: RowId,
        /// Why.
        why: String,
    },
}

/// The answer of [`sign_again_drafts`], one result per chosen row.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AgainOutcome {
    /// The drafts, withdrawals first.
    pub drafts: Vec<AgainDraft>,
    /// Rows another live device already signed again: nothing is drafted, so a
    /// second call does no harm. Each with the row that signed it again.
    pub already: Vec<(RowId, RowId)>,
}

/// One draft of a new signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgainDraft {
    /// The row this signs again.
    pub source: RowId,
    /// Its kind.
    pub kind: Kind,
    /// The draft the calling device signs.
    pub draft: Draft,
    /// The row also carries a voice of another party (a node's or a client's)
    /// that signs the same payload after the person's.
    pub needs_other_voice: bool,
}

enum Judged {
    Live,
    NotLive,
    Waiting(String),
}

/// A withdrawal or a recant row.
pub(crate) fn is_withdrawal_row(r: &PRow) -> bool {
    is_withdrawal(r)
}

/// Is the family a binding of an agent or a node (an ownership row)?
pub(crate) fn is_binding_family(family: &str) -> bool {
    registry_pattern(family).starts_with("ownership:")
}

fn is_withdrawal(r: &PRow) -> bool {
    r.row_type == attestation_type::WITHDRAWS || r.row_type == attestation_type::RECANTS
}

/// The family patterns this module reads, by kind. `None`: fits no kind.
fn kind_of_family(pattern: &str) -> Option<Kind> {
    const FACTS: [&str; 3] = [
        "consent:decay:{stage}",
        "consent:deletion_complete",
        "consent:scope:{kind}",
    ];
    if pattern.starts_with("ownership:") {
        Some(Kind::Binding)
    } else if pattern.starts_with("consent:") && !FACTS.contains(&pattern)
        || pattern.starts_with("view_consent:")
    {
        Some(Kind::Consent)
    } else if pattern.starts_with("trust:") {
        Some(Kind::Grant)
    } else if pattern.starts_with("membership:")
        || pattern.starts_with("duty:")
        || pattern == "group:roster"
    {
        Some(Kind::Stays)
    } else if pattern == "self:delegates_to:agent_occurrence" {
        Some(Kind::Binding)
    } else if pattern == "self:delegates_to" {
        Some(Kind::Delegation)
    } else if pattern.starts_with("ballot:") || pattern.starts_with("vote:") {
        Some(Kind::Vote)
    } else {
        None
    }
}

fn has_infra_scope(r: &PRow) -> bool {
    r.payload
        .as_ref()
        .and_then(|p| p.get_text("scope"))
        .and_then(Value::as_array)
        .is_some_and(|a| {
            a.iter()
                .any(|v| v.as_text().is_some_and(|s| s.starts_with("infra:")))
        })
}

/// The kind of a presented row, or `None` where it fits none.
fn classify(r: &PRow) -> Option<Kind> {
    if is_withdrawal(r) {
        return Some(Kind::Withdrawal);
    }
    let pattern = registry_pattern(&r.family);
    if pattern == "membership:resignation" {
        return Some(Kind::Withdrawal);
    }
    let base = kind_of_family(&pattern)?;
    if r.author.is_none() {
        // A counted row: a duty seat when it is a conferral, otherwise the
        // voices of a count.
        let seat = pattern.starts_with("self:delegates_to")
            || pattern.starts_with("duty:")
            || pattern == "group:roster";
        return Some(if seat { Kind::Stays } else { Kind::Vote });
    }
    Some(match base {
        Kind::Stays if text(r, "group").is_none() && pattern.starts_with("membership:") => {
            // A grant's acceptance (no room named).
            Kind::Grant
        }
        Kind::Binding if text(r, "for_key_id").is_some() => Kind::Contact,
        Kind::Delegation
            if text(r, "delegation_purpose").as_deref()
                == Some(crate::federation::types::owner_binding::PURPOSE)
                || has_infra_scope(r) =>
        {
            if text(r, "for_key_id").is_some() {
                Kind::Contact
            } else {
                Kind::Binding
            }
        }
        k => k,
    })
}

fn signed_for(r: &PRow, device: &Key, person: &Key) -> bool {
    r.voices
        .iter()
        .any(|v| &v.key == device && &v.iss == person)
}

fn signed_by_other_live(r: &PRow, live_others: &BTreeSet<Key>, person: &Key) -> bool {
    r.voices
        .iter()
        .any(|v| live_others.contains(&v.key) && &v.iss == person)
}

fn without_instant(p: &Option<Value>) -> Option<Vec<(Value, Value)>> {
    match p {
        Some(Value::Map(m)) => Some(
            m.iter()
                .filter(|(k, _)| !matches!(k.as_text(), Some("asserted_at" | "refs")))
                .cloned()
                .collect(),
        ),
        _ => None,
    }
}

/// Do two rows state the same fact? A withdrawal: the same kind of act on the
/// same target. Any other row: the same family, row type and subject and the
/// same payload but for its stated instant and its refs (a successor names
/// the chain it follows).
fn same_fact(a: &PRow, b: &PRow) -> bool {
    if a.family != b.family || a.row_type != b.row_type || a.sub != b.sub {
        return false;
    }
    if is_withdrawal(a) {
        return target_of(a).is_some() && target_of(a) == target_of(b);
    }
    match (without_instant(&a.payload), without_instant(&b.payload)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// The reason a row waits: the rows named and not held, AND the held rows
/// that cannot be presented yet with their reasons.
fn waits_on(lacks: &[RowId], not_presentable: &[(RowId, crate::present::PresentError)]) -> Judged {
    let held: Vec<String> = not_presentable
        .iter()
        .map(|(id, e)| format!("{id:?}: {e:?}"))
        .collect();
    Judged::Waiting(format!(
        "not held: {lacks:?}; held but not presentable: {held:?}"
    ))
}

async fn judge<D>(
    dir: &D,
    targets: &RowSet,
    r: &PRow,
    kind: Kind,
    now_ms: i64,
) -> Result<Judged, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let waits = |lacks: &[RowId]| waits_on(lacks, &[]);
    if is_withdrawal(r) {
        let Some(t) = target_of(r) else {
            return Ok(Judged::Waiting("it names no target".into()));
        };
        let Some(target) = targets.rows.get(&t) else {
            return Ok(waits(&[t]));
        };
        return Ok(
            match withdrawn_over(dir, target, std::slice::from_ref(r)).await? {
                Ok(Some(_)) => Judged::Live,
                Ok(None) => Judged::NotLive,
                Err(w) => waits(&[w.0]),
            },
        );
    }
    if kind == Kind::Stays {
        return Ok(Judged::Live);
    }
    if kind == Kind::Vote {
        return Ok(Judged::Live);
    }
    if registry_pattern(&r.family).starts_with("ownership:") {
        let ids = rows::rows_about_in_family(dir, &r.family, &r.sub).await?;
        let ids = match super::audience::not_by_room_keys(dir, &ids).await {
            Ok(v) => v,
            Err(e) => return Ok(Judged::Waiting(format!("the binding read: {e}"))),
        };
        if !ids.contains(&r.id) {
            return Ok(Judged::Waiting(
                "an in-room binding is read by its room".into(),
            ));
        }
        return match seats::owner_reading(dir, &r.sub, &ids).await {
            Ok(rd) if rd.live.contains(&r.id) => Ok(Judged::Live),
            Ok(_) => Ok(Judged::NotLive),
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => Ok(waits_on(&lacks, &not_presentable)),
            Err(e) => Err(e),
        };
    }
    let namers = rows::rows_naming_role(dir, &r.id, "target").await?;
    let nset = RowSet::gather(dir, &namers).await?;
    if superseded_authored(&nset, r) {
        return Ok(Judged::NotLive);
    }
    let until = uint(r, "valid_until").or_else(|| uint(r, "delegation_valid_until"));
    if until.is_some_and(|u| u64::try_from(now_ms).unwrap_or(0) >= u) {
        return Ok(Judged::NotLive);
    }
    match ended(dir, r).await {
        Ok(true) => Ok(Judged::NotLive),
        Ok(false) => Ok(Judged::Live),
        Err(AskError::Waiting {
            lacks,
            not_presentable,
        }) => Ok(waits_on(&lacks, &not_presentable)),
        Err(e) => Err(e),
    }
}

/// Is a plain row (no ownership row, no withdrawal) still in force: not
/// replaced, within its term, not ended. A row whose reading waits is read as
/// in force (it is named, never dropped).
pub(crate) async fn plain_row_in_force<D>(dir: &D, r: &PRow, now_ms: i64) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let namers = rows::rows_naming_role(dir, &r.id, "target").await?;
    let nset = RowSet::gather(dir, &namers).await?;
    if superseded_authored(&nset, r) {
        return Ok(false);
    }
    let until = uint(r, "valid_until").or_else(|| uint(r, "delegation_valid_until"));
    if until.is_some_and(|u| u64::try_from(now_ms).unwrap_or(0) >= u) {
        return Ok(false);
    }
    match ended(dir, r).await {
        Ok(e) => Ok(!e),
        Err(AskError::Waiting { .. }) => Ok(true),
        Err(e) => Err(e),
    }
}

/// What a held row is, told from its statement (a row that cannot be
/// presented yet): `None` where it cannot be told.
async fn kind_of_held<D>(dir: &D, id: &RowId) -> Option<Kind>
where
    D: FederationDirectory + ?Sized,
{
    let st = dir.edition2_voices(id).await.ok()?.into_iter().next()?;
    let (family, row_type) = crate::federation::edition2::emit::family_of_statement(&st)?;
    if row_type == attestation_type::WITHDRAWS || row_type == attestation_type::RECANTS {
        return Some(Kind::Withdrawal);
    }
    kind_of_family(&registry_pattern(&family))
}

fn other_party(r: &PRow, kind: Kind, targets: &RowSet) -> Option<Key> {
    match kind {
        Kind::Contact => text(r, "for_key_id"),
        Kind::Withdrawal => target_of(r)
            .and_then(|t| targets.rows.get(&t))
            .map(|t| t.sub.clone()),
        Kind::Consent => text(r, "for_key_id").or_else(|| Some(r.sub.clone())),
        Kind::Vote | Kind::Stays => None,
        Kind::Grant | Kind::Delegation | Kind::Binding => Some(r.sub.clone()),
    }
}

/// A row of another live device that states the same fact and is in force.
async fn twin_of<D>(
    dir: &D,
    person: &Key,
    live_others: &BTreeSet<Key>,
    targets: &RowSet,
    r: &PRow,
    kind: Kind,
    now_ms: i64,
) -> Result<Option<(RowId, Key)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let who = |c: &PRow| {
        c.voices
            .iter()
            .find(|v| live_others.contains(&v.key) && &v.iss == person)
            .map(|v| v.key.clone())
    };
    if kind == Kind::Vote {
        return Ok(who(r).map(|k| (r.id, k)));
    }
    if kind == Kind::Stays {
        return Ok(None);
    }
    let candidates: Vec<RowId> = if kind == Kind::Contact {
        // The same contact accepted on another node: the contact's other
        // live addressed binding, wherever the person's nodes are.
        let contact = text(r, "for_key_id").unwrap_or_default();
        let found =
            super::person::contacts_of(dir, person)
                .await
                .map_err(|_| AskError::Undecided {
                    what: "the person's contacts could not be read",
                })?;
        found
            .into_iter()
            .filter(|c| c.contact == contact)
            .map(|c| c.binding)
            .collect()
    } else if is_withdrawal(r) {
        match target_of(r) {
            Some(t) => rows::rows_naming_role(dir, &t, "target").await?,
            None => Vec::new(),
        }
    } else {
        rows::rows_about_in_family(dir, &r.family, &r.sub).await?
    };
    let mut candidates = candidates;
    candidates.sort_unstable();
    for id in candidates {
        if id == r.id {
            continue;
        }
        let Loaded::Row(c) = rows::load_row(dir, &id).await? else {
            continue;
        };
        if c.author.as_ref() != Some(person)
            || !signed_by_other_live(&c, live_others, person)
            || (kind != Kind::Contact && !same_fact(r, &c))
        {
            continue;
        }
        let live = matches!(judge(dir, targets, &c, kind, now_ms).await?, Judged::Live);
        if live {
            return Ok(who(&c).map(|k| (id, k)));
        }
    }
    Ok(None)
}

/// **WHAT `device` SIGNED FOR `person` AND IS STILL IN FORCE** (see the
/// module). `own_nodes` are the node keys the person confirmed as the
/// device's own; `now_ms` is the instant a term is judged at.
///
/// # Errors
/// [`AskError`] for a failed read. A row that merely cannot be judged yet is
/// in [`SignedByDevice::waiting`], not an error.
pub async fn signed_by_device<D>(
    dir: &D,
    person: &Key,
    device: &Key,
    own_nodes: &[Key],
    now_ms: i64,
) -> Result<SignedByDevice, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::edition2::index_reads::RowSelector;
    let mut live_others = seats::person_keys(dir, person).await?;
    live_others.insert(person.clone());
    live_others.remove(device);

    let signed: Vec<RowId> = rows::select(dir, &RowSelector::Signer(device.clone()))
        .await?
        .into_iter()
        .collect();
    let heads = rows::heads(dir, &signed).await?;

    // Which rows to present: those the person authored in a family this
    // module reads, every row with a `refs.target` (a withdrawal may end a
    // row of any family), and every counted row. The rest is counted by
    // family, never presented.
    let mut load: Vec<RowId> = Vec::new();
    let mut not_listed: BTreeMap<String, usize> = BTreeMap::new();
    let mut under_other_names = 0usize;
    for id in &signed {
        let Some(h) = heads.get(id) else { continue };
        let pattern = registry_pattern(&h.family);
        match &h.author {
            Some(a) if a != person => under_other_names += 1,
            Some(_) if h.targets.is_empty() && kind_of_family(&pattern).is_none() => {
                *not_listed.entry(pattern).or_default() += 1;
            }
            _ => load.push(*id),
        }
    }
    let mut set = RowSet::gather(dir, &load).await?;
    let mut want_targets: BTreeSet<RowId> = BTreeSet::new();
    for r in set.rows.values() {
        if is_withdrawal(r) {
            if let Some(t) = target_of(r) {
                want_targets.insert(t);
            }
        }
    }
    let want_targets: Vec<RowId> = want_targets.into_iter().collect();
    let targets = RowSet::gather(dir, &want_targets).await?;

    let mut waiting: Vec<Waiting> = Vec::new();
    let mut not_in_force: Vec<(RowId, Kind)> = Vec::new();
    for id in &set.lacks {
        waiting.push(Waiting {
            row: *id,
            kind: kind_of_held(dir, id).await,
            why: "the row is not held in full".into(),
        });
    }
    for (id, e) in &set.not_presentable {
        waiting.push(Waiting {
            row: *id,
            kind: kind_of_held(dir, id).await,
            why: format!("the row cannot be presented yet: {e:?}"),
        });
    }
    for id in &set.unproven {
        waiting.push(Waiting {
            row: *id,
            kind: kind_of_held(dir, id).await,
            why: "no statement of the row is proven yet".into(),
        });
    }

    let mut entries: Vec<Entry> = Vec::new();
    let rows_held = std::mem::take(&mut set.rows);
    for (id, r) in &rows_held {
        if !signed_for(r, device, person) {
            under_other_names += 1;
            continue;
        }
        let Some(kind) = classify(r) else {
            *not_listed.entry(registry_pattern(&r.family)).or_default() += 1;
            continue;
        };
        let mut open_vote = None;
        let judged = if kind == Kind::Vote {
            if registry_pattern(&r.family).starts_with("membership:") {
                match seats::row_reading(dir, id).await {
                    Ok(RowReading::Concluded) => {
                        open_vote = Some(false);
                        Judged::Live
                    }
                    Ok(_) => {
                        open_vote = Some(true);
                        Judged::Live
                    }
                    Err(AskError::Waiting { lacks, .. }) => {
                        Judged::Waiting(format!("waits on {lacks:?}"))
                    }
                    Err(e) => return Err(e),
                }
            } else {
                Judged::Waiting("no reading says whether this count is decided".into())
            }
        } else {
            judge(dir, &targets, r, kind, now_ms).await?
        };
        match judged {
            Judged::NotLive => not_in_force.push((*id, kind)),
            Judged::Waiting(why) => waiting.push(Waiting {
                row: *id,
                kind: Some(kind),
                why,
            }),
            Judged::Live => {
                let own_node = matches!(kind, Kind::Binding | Kind::Contact)
                    && (own_nodes.contains(&r.sub) || &r.sub == device);
                let signed_again =
                    twin_of(dir, person, &live_others, &targets, r, kind, now_ms).await?;
                entries.push(Entry {
                    row: *id,
                    kind,
                    family: registry_pattern(&r.family),
                    other_party: other_party(r, kind, &targets),
                    signed_at_ms: r.asserted_at_ms,
                    own_node,
                    signed_again_by: signed_again.as_ref().map(|t| t.0),
                    signed_again_device: signed_again.map(|t| t.1),
                    first_held_us: r.voices.iter().filter_map(|v| v.first_held_us).min(),
                    open_vote,
                });
            }
        }
    }
    entries.sort_by_key(|e| (e.kind, e.row));
    waiting.sort_by_key(|w| w.row);
    not_in_force.sort();
    Ok(SignedByDevice {
        person: person.clone(),
        device: device.clone(),
        entries,
        waiting,
        not_in_force,
        not_listed: not_listed.into_iter().collect(),
        under_other_names,
    })
}

/// The payload of `r` with its stated instant replaced.
fn restated(r: &PRow, at_ms: u64, refs: Option<Option<Value>>) -> Option<Value> {
    let Some(Value::Map(m)) = &r.payload else {
        return None;
    };
    let mut out: Vec<(Value, Value)> = m
        .iter()
        .filter(|(k, _)| refs.is_none() || k.as_text() != Some("refs"))
        .map(|(k, v)| {
            if k.as_text() == Some("asserted_at") {
                (k.clone(), Value::Uint(at_ms))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    if let Some(Some(v)) = refs {
        out.push((Value::Text("refs".to_owned()), v));
    }
    Some(crate::federation::edition2::emit::sorted_map(out))
}

/// **THE DRAFTS OF THE NEW SIGNATURES** by the calling device `pen` for the
/// chosen `rows` of `device` (a row id from [`signed_by_device`]), withdrawals
/// first, then every other row, each group by row id: the order they are
/// stored in. A row that is not a vote is the same payload again, stated at
/// `now_ms`, signed by the calling device as the person; a vote is the same
/// payload as a further voice. Nothing is signed or sent. Every id is checked
/// before any draft is made: one refusal refuses the call. No limit on the
/// number of rows.
///
/// # Errors
/// [`AgainError`]: a binding of the device's own node
/// ([`AgainError::OwnNode`]), a seat or a duty, a decided vote, a row not in
/// the listing, a pen that is not another key of the person, a failed read.
pub async fn sign_again_drafts<D>(
    dir: &D,
    person: &Key,
    device: &Key,
    own_nodes: &[Key],
    rows_chosen: &[RowId],
    pen: &Pen,
    now_ms: i64,
) -> Result<AgainOutcome, AgainError>
where
    D: FederationDirectory + ?Sized,
{
    if &pen.iss != person {
        return Err(AgainError::Pen("its identity is not the person's"));
    }
    if ciris_verify_core::edition2::identity_ref(&pen.kid) == *device {
        return Err(AgainError::Pen("it is the removed device itself"));
    }
    let listing = signed_by_device(dir, person, device, own_nodes, now_ms).await?;
    let chosen: BTreeSet<RowId> = rows_chosen.iter().copied().collect();
    let mut picked: Vec<&Entry> = Vec::new();
    // A binding of the removed device's own node is refused by name whatever
    // the readings say of it: it never needs to be listed in force.
    for id in &chosen {
        if let Loaded::Row(r) = rows::load_row(dir, id).await.map_err(AskError::from)? {
            if matches!(classify(&r), Some(Kind::Binding | Kind::Contact))
                && (own_nodes.contains(&r.sub) || &r.sub == device)
            {
                return Err(AgainError::OwnNode(*id));
            }
        }
    }
    for id in &chosen {
        let Some(e) = listing.entries.iter().find(|e| e.row == *id) else {
            return Err(AgainError::NotListed(*id));
        };
        if e.own_node {
            return Err(AgainError::OwnNode(*id));
        }
        if e.kind == Kind::Binding {
            return Err(AgainError::NamedInstead(*id));
        }
        match (e.kind, e.open_vote) {
            (Kind::Stays, _) => return Err(AgainError::Stays(*id)),
            (Kind::Vote, Some(false) | None) => return Err(AgainError::DecidedVote(*id)),
            _ => {}
        }
        picked.push(e);
    }
    picked.sort_by_key(|e| (e.kind != Kind::Withdrawal, e.row));
    let at = u64::try_from(now_ms).unwrap_or(0);
    let mut out = AgainOutcome::default();
    for e in picked {
        if let (Some(by), true) = (e.signed_again_by, e.kind != Kind::Vote) {
            out.already.push((e.row, by));
            continue;
        }
        let Loaded::Row(r) = rows::load_row(dir, &e.row).await.map_err(AskError::from)? else {
            return Err(AgainError::NotListed(e.row));
        };
        let bad = |why: &str| AgainError::Draft {
            row: e.row,
            why: why.to_owned(),
        };
        let draft = if e.kind == Kind::Vote {
            let statements = dir.edition2_voices(&e.row).await.map_err(AskError::from)?;
            let st = statements
                .first()
                .ok_or_else(|| bad("no statement of the row is held"))?;
            further_voice(st, pen).map_err(|x| bad(&x.to_string()))?
        } else {
            // A consent is a SUCCESSOR in its series: fresh refs.
            let refs = if e.kind == Kind::Consent {
                let series = text(&r, "for_key_id").unwrap_or_else(|| pen.iss.clone());
                let c = super::consent::consent_refs(dir, &pen.iss, &series).await?;
                let cites: Vec<[u8; 32]> = c.cites.iter().map(|x| x.0).collect();
                Some(super::produce::consent_refs_value(
                    c.head.as_ref().map(|x| &x.0),
                    c.voice.as_ref().map(|x| &x.0),
                    c.prev.as_ref().map(|x| &x.0),
                    &cites,
                ))
            } else {
                None
            };
            let payload = restated(&r, at, refs).ok_or_else(|| bad("the payload is not held"))?;
            draft_row(&pen.kid, &pen.iss, &r.sub, &r.row_type, &r.family, &payload)
                .map_err(|x| bad(&x.to_string()))?
        };
        out.drafts.push(AgainDraft {
            source: e.row,
            kind: e.kind,
            draft,
            needs_other_voice: r.voices.iter().any(|v| &v.iss != person),
        });
    }
    Ok(out)
}
