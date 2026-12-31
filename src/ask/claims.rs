//! v62.0.3 — the reads behind Server's three release blockers: a node's LIVE
//! config (CIRISServer#899), consent coverage (CIRISServer#900) and a room's
//! file heads (Server's file revision shape). Lane PRODUCERS.
//!
//! THE SPLIT. Each read gathers held rows, presents them, and ASKS the crate:
//!
//! - which row of a signer's claim stands (a config key, a file's revision
//!   chain) is `derived::claims` (CC 3.1.11: a later claim replaces an earlier
//!   one only by naming it; two heads are a split, never a winner);
//! - whether a node may send a peer a row of a class, and the peers it may
//!   send to, are `consent::may_send` / `send_grants` / `replication_set`,
//!   with the key view, persons and owner reading of the seat lane
//!   (`ask::seats::presented_over`).
//!
//! What persist does here is one-row facts only: which family a row is,
//! which key or file a row is about (its `dimension` leaf; the row its
//! `refs.prev` / `refs.target` names), and whether the row's author is the
//! node or the crate's owner of it (the family model's `signer_rule`
//! self | owner_of_subject against the crate's owner reading). Where the
//! crate has no reading, the read says so (`ConfigLive::Undecided`) and does
//! not pick.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

use super::rows::{self, RowSet};
use super::seats::{self, AskError};
use crate::federation::edition2::emit::{family_of_dimension, is_of_target_family};
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::FederationDirectory;
use crate::present::k5::consent::{self, ConsentRow, Kind as CKind, Reading};
use crate::present::k5::derived::{self, Claim};
use crate::present::k5::key_end::KeyView;
use crate::present::k5::layers::{self, Concluded};
use crate::present::k5::seat::{self, Persons, SeatLaw};
use crate::present::seat::PersistCut;
use crate::present::{Id, Key, PRow};

pub(super) const OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";

fn text(r: &PRow, member: &str) -> Option<String> {
    r.payload
        .as_ref()?
        .get_text(member)?
        .as_text()
        .map(str::to_owned)
}

fn named(r: &PRow, role: &str) -> Option<RowId> {
    r.refs.iter().find(|n| n.role == role).map(|n| n.row)
}

pub(super) fn ends(r: &PRow) -> bool {
    r.row_type == attestation_type::WITHDRAWS || r.row_type == attestation_type::RECANTS
}

pub(super) fn fam(dimension: &str) -> Result<String, AskError> {
    family_of_dimension(dimension).ok_or(AskError::Undecided {
        what: "the dimension resolves to no registered family at this pin",
    })
}

/// Load `ids`; an incomplete set is [`AskError::Waiting`], never a smaller
/// answer.
async fn gather<D>(dir: &D, ids: &[RowId]) -> Result<RowSet, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let set = RowSet::gather(dir, ids).await?;
    set.complete().map_err(|i| AskError::Waiting {
        lacks: i.lacks,
        not_presentable: i.not_presentable,
    })?;
    Ok(set)
}

/// Load the rows about `node` and the rows they name, completed, where only
/// a row authored by `node` or by `owner` is required to be complete. A row
/// about the node by any other author is read, listed in the second answer,
/// and waited on only where a row of the node or its owner names it.
async fn gather_counted<D>(
    dir: &D,
    family: &str,
    node: &str,
    owners: &BTreeSet<Key>,
    ids: Vec<RowId>,
) -> Result<(RowSet, BTreeSet<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let first = RowSet::gather(dir, &ids).await?;
    let may_set = |r: &PRow| {
        r.author
            .as_deref()
            .is_some_and(|a| a == node || owners.contains(a))
    };
    let mut kept: Vec<RowId> = Vec::new();
    let mut apart: BTreeSet<RowId> = BTreeSet::new();
    for id in &ids {
        match first.rows.get(id) {
            Some(r) if r.family == family && !may_set(r) => {
                apart.insert(*id);
            }
            _ => kept.push(*id),
        }
    }
    // The rows a counted row names come too: a withdrawn row its family drops
    // whole (`config` descends to `row`, CC 6.1.5) is no longer about the
    // node, and is read from its kept set through the withdrawal naming it.
    let named_ids: Vec<RowId> = kept
        .iter()
        .filter_map(|id| first.rows.get(id))
        .flat_map(|r| r.refs.iter().map(|n| n.row))
        .filter(|id| !kept.contains(id))
        .collect();
    kept.extend(named_ids);
    let set = gather(dir, &kept).await?;
    Ok((set, apart))
}

/// The crate's owner of `node` over its held owner bindings
/// (`seats::owner_reading`, the seat lane's one owner reading), with the
/// binding rows the lane keeps live.
async fn owner_of<D>(dir: &D, node: &str) -> Result<(Option<Key>, Vec<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP), node).await?;
    if ids.is_empty() {
        return Ok((None, Vec::new()));
    }
    let o = seats::owner_reading(
        dir,
        &node.to_owned(),
        &ids,
        crate::ask::seats::Reader::Everyone,
    )
    .await?;
    Ok((o.owner, o.live))
}

/// **The person an owner key is,** read where the owner bound the node: the
/// person the key signed its live binding as, over the binding's own past
/// (`authority::author_of`), so an owner that is a device removed since is
/// still its person's. Where no live binding gives one, the person whose list
/// has the key now, else the key itself.
async fn owner_person_of<D>(dir: &D, owner: &Key, live: &[RowId]) -> Result<Key, AskError>
where
    D: FederationDirectory + ?Sized,
{
    for id in live {
        let rows::Loaded::Row(r) = rows::load_row(dir, id).await? else {
            continue;
        };
        let Some(v) = r.voices.first() else {
            continue;
        };
        let key = v.key.clone();
        match super::authority::author_of(dir, &r, &key, None)
            .await
            .map_err(AskError::Gather)?
        {
            Ok(Some(p)) if key == *owner || p == *owner => return Ok(p),
            Ok(_) => {}
            Err(lack) => {
                return Err(AskError::Waiting {
                    lacks: vec![lack],
                    not_presentable: Vec::new(),
                })
            }
        }
    }
    Ok(
        seats::person_of_key(dir, owner, crate::ask::seats::Reader::Everyone)
            .await?
            .unwrap_or_else(|| owner.clone()),
    )
}

/// The keys a row may be authored by to be the owner's: the owner as read, its
/// person and every key the person's list has or had.
async fn owner_keys<D>(
    dir: &D,
    owner: Option<&Key>,
    person: Option<&Key>,
) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    if let (Some(o), Some(p)) = (owner, person) {
        out.insert(o.clone());
        out.extend(seats::person_keys(dir, p).await?);
        out.extend(
            seats::devices_of(dir, p, true, crate::ask::seats::Reader::Everyone)
                .await?
                .into_iter()
                .map(|d| d.key),
        );
        out.insert(p.clone());
    }
    Ok(out)
}

/// The family of every `config:{scope}` row: a refusal of one peer and the
/// legacy `config:admission` set alike.
const CONFIG_FAMILY: &str = "config:{scope}";

/// **Whether any `config:{scope}` row about `node` is held.** Where none is,
/// the node refuses no one: a refusal of one peer and the legacy
/// `refused_peers` set are both rows of this family. One index read, for the
/// callers that ask [`refused_at`] on a path where most nodes refuse nobody
/// (the refusal door, the address read).
///
/// # Errors
/// A read failure.
pub(crate) async fn holds_config_rows<D>(dir: &D, node: &str) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(
        !rows::rows_about_in_family(dir, &family_id(CONFIG_FAMILY), node)
            .await?
            .is_empty(),
    )
}

/// **The keys that are a node's person** (CC 3.4, "a row addressed to the
/// node's person"; CC 5.4.6): the node's own key, its one live owner, the
/// person that owner is, and every key of that person (its list and its
/// devices). The walk the address read uses, and no narrower. A node with no
/// one live owner is its own person.
///
/// # Errors
/// [`AskError::Waiting`] when the owner reading or the person's list waits;
/// directory and gather errors.
pub(crate) async fn node_person_keys<D>(dir: &D, node: &str) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let (owner, live) = owner_of(dir, node).await?;
    let person = match &owner {
        Some(o) => Some(owner_person_of(dir, o, &live).await?),
        None => None,
    };
    let mut keys = owner_keys(dir, owner.as_ref(), person.as_ref()).await?;
    keys.insert(node.to_owned());
    Ok(keys)
}

/// What a signer's claim is, as `derived::claims` answers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimState {
    /// One row stands: the claim's head.
    Stands(RowId),
    /// The head is a `withdraws` / `recants`: the signer claims nothing.
    Ended(RowId),
    /// Two heads or more, none naming the other: no claim until a row of the
    /// signer names them all.
    Split(Vec<RowId>),
}

/// **Who a row speaks for** where claims are grouped and compared, for the
/// rows of `node`'s config: the node for its own rows; for any other row, the
/// OWNER'S PERSON where the Kernel reads the row's signing key as speaking for
/// that person AT THE ROW (over its own causal past), whichever of the
/// person's devices signed it. `owner_person` is the owner brought to its
/// person first ([`owner_person_of`], read where the owner bound the node), so
/// the answer is the same where the owner reading names a device key, one
/// removed since, and where it names the person. A key that has ended at the
/// row, a stranger's key and a row whose seating cannot be told yet speak for
/// no one (the last is logged with the row it lacks and counts when it lands).
///
/// A row signed as the node by another key (an agent's further key) speaks for
/// the node where that key does ([`super::agent_keys::speaks`]).
///
/// Returns the owner's person and, per counted row, the person it speaks for.
async fn row_speakers<D>(
    dir: &D,
    node: &str,
    owner_person: Option<Key>,
    rows: &[&PRow],
) -> Result<(Option<Key>, BTreeMap<RowId, Key>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    use super::authority::{speaks_for, Speaks};
    let mut out = BTreeMap::new();
    for r in rows {
        let key = r
            .voices
            .first()
            .map_or_else(|| r.signer.clone(), |v| v.key.clone());
        // v63.8.0 -- a row of the node's own by another key than its first
        // (an agent's further key) counts where that key speaks for it.
        let own = r.author.as_deref() == Some(node);
        if own && r.voices.iter().any(|v| v.key == node && v.iss == node) {
            out.insert(r.id, node.to_owned());
            continue;
        }
        let itself = node.to_owned();
        let Some(person) = own.then_some(&itself).or(owner_person.as_ref()) else {
            continue;
        };
        match speaks_for(dir, r, &key, person, &[], None)
            .await
            .map_err(AskError::Gather)?
        {
            Speaks::Yes { party } if party == *person => {
                out.insert(r.id, party);
            }
            Speaks::Yes { .. } | Speaks::No => super::verdict_log::verdict(
                "speaks_for",
                Some(&r.id),
                "no_effect",
                "the row's key does not speak for the node or its owner at the row",
                &[],
            ),
            Speaks::NotYet { waits_on } => super::verdict_log::verdict(
                "speaks_for",
                Some(&r.id),
                "left_out",
                "whose the row's key is cannot be told yet",
                &[waits_on],
            ),
        }
    }
    Ok((owner_person, out))
}

/// `r` read as its speaker's own: the same row with the person where the
/// signing key stood, so a claim, its replacement and its withdrawal group
/// and compare by person, in either device's hand.
fn as_speaker(r: &PRow, speakers: &BTreeMap<RowId, Key>) -> PRow {
    let mut r = r.clone();
    if let Some(p) = speakers.get(&r.id).cloned().or_else(|| r.author.clone()) {
        r.signer = p;
    }
    r
}

fn state(c: &Concluded<'_, PRow>, claim: &Claim) -> ClaimState {
    let id = |i: usize| c.g.row(i).id;
    match claim {
        Claim::Stands(i) => ClaimState::Stands(id(*i)),
        Claim::Ended(i) => ClaimState::Ended(id(*i)),
        Claim::Split(v) => ClaimState::Split(v.iter().map(|i| id(*i)).collect()),
    }
}

// ---------------------------------------------------------------------------
// CONFIG (CIRISServer#899)
// ---------------------------------------------------------------------------

/// One signer's claim on one config key of the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigClaim {
    /// The key (the leaf of `config:{key}:v1`).
    pub key: String,
    /// Who the claim's rows speak for: the person who signed them, on any device.
    pub signer: Key,
    /// The rows' author (`iss`).
    pub author: Option<String>,
    /// The crate's answer for the claim.
    pub state: ClaimState,
}

/// What is in force for one config key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigLive {
    /// One claim of a signer who may set the node's config stands: its row.
    InForce {
        /// The row in force.
        row: RowId,
        /// Its author.
        author: String,
    },
    /// Nothing stands (no row, or every claim withdrawn).
    Unset,
    /// The crate gives no single answer: a signer's claim is split, or the
    /// node and its owner each have a standing claim (the crate has no rule
    /// between two signers of one config key: NEEDS FROM KERNEL).
    Undecided(Vec<ConfigClaim>),
}

/// A node's live config: per key, what is in force (`live`), every claim the
/// crate read (`claims`), and the rows of signers who may not set the node's
/// config (neither the node nor its owner), read and not counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveConfig {
    /// The node.
    pub node: Key,
    /// The crate's owner of the node, where one is held.
    pub owner: Option<Key>,
    /// Per key, what is in force.
    pub live: BTreeMap<String, ConfigLive>,
    /// Every claim of a signer who may set the node's config.
    pub claims: Vec<ConfigClaim>,
    /// Config rows about the node by an author who is neither the node nor
    /// its owner.
    pub not_counted: Vec<RowId>,
}

/// **A NODE'S LIVE CONFIG** (CIRISServer#899): every held `config:{key}:v1`
/// row about `node` (with their renewals and withdrawals), grouped by signer
/// and key and asked of `derived::claims`: one standing claim per key is in
/// force. A renewal stands only by naming the row it replaces
/// (`produce::config_set` with `replaces`). Only rows authored by the node or
/// by the crate's owner of it are counted (family model `signer_rule`:
/// self | owner_of_subject); the rest are listed in `not_counted`.
///
/// # Errors
/// [`AskError::Waiting`] when a gathered row or one it names is not held or
/// not presentable; directory and gather errors.
pub async fn live_config<D>(dir: &D, node: &str) -> Result<LiveConfig, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family = fam("config:x:v1")?;
    let ids = rows::rows_about_in_family(dir, &family, node).await?;
    let (owner, live_bindings) = owner_of(dir, node).await?;
    let mut out = LiveConfig {
        node: node.to_owned(),
        owner: owner.clone(),
        ..LiveConfig::default()
    };
    if ids.is_empty() {
        return Ok(out);
    }
    let owner_person = match &owner {
        Some(o) => Some(owner_person_of(dir, o, &live_bindings).await?),
        None => None,
    };
    let okeys = owner_keys(dir, owner.as_ref(), owner_person.as_ref()).await?;
    let (set, apart) = gather_counted(dir, &family, node, &okeys, ids).await?;
    let rows: Vec<&PRow> = set.rows.values().filter(|r| r.family == family).collect();
    let (owner_person, speakers) = row_speakers(dir, node, owner_person, &rows).await?;
    let may_set = |r: &PRow| speakers.contains_key(&r.id);
    // The key a row claims: its own `dimension` leaf; a withdrawal's is its
    // target's (a one-row fact of the row it names).
    let leaf = |d: &str| {
        d.strip_prefix("config:")
            .and_then(|x| x.rsplit_once(':'))
            .map(|(k, _)| k.to_owned())
    };
    // A `config:refused_peer` row is no slot (CC 3.4: it supersedes nothing,
    // and two naming one peer both stand). It has no key here and is read by
    // [`refusals_in_force`].
    let key_of = |r: &PRow| -> Option<String> {
        match text(r, "dimension") {
            Some(d) => leaf(&d),
            None => named(r, "target")
                .and_then(|t| set.rows.get(&t))
                .and_then(|t| text(t, "dimension"))
                .and_then(|d| leaf(&d)),
        }
        .filter(|k| k != REFUSED_PEER_KEY)
    };
    let mut not_counted: BTreeSet<RowId> = apart;
    not_counted.extend(rows.iter().filter(|r| !may_set(r)).map(|r| r.id));
    out.not_counted = not_counted.into_iter().collect();
    // No conclusion rule of the crate for `config:{scope}`: every row held
    // (Valid at the door) concludes. NEEDS FROM KERNEL.
    let spoken: Vec<PRow> = rows.iter().map(|r| as_speaker(r, &speakers)).collect();
    let c = layers::conclude(spoken.iter(), |_| true, None);
    let counted: Vec<usize> = (0..c.g.len()).filter(|&i| may_set(c.g.row(i))).collect();
    let claims = derived::claims(&c, &counted, |r: &PRow| key_of(r), |r: &PRow| ends(r));
    let mut by_key: BTreeMap<String, Vec<ConfigClaim>> = BTreeMap::new();
    // CC 2.4.1.1 rule 2 (the Kernel/CC ruling on config slots): the node, as
    // the subject, may withdraw its owner's config row about it. A held
    // withdrawal by the node naming the owner's standing head ends that
    // claim; nothing between two standing claims is decided here.
    let subject_withdrawal = |id: &RowId| {
        set.rows.values().find(|w| {
            ends(w) && named(w, "target") == Some(*id) && w.author.as_deref() == Some(node)
        })
    };
    for ((signer, key), claim) in &claims {
        let mut st = state(&c, claim);
        if let ClaimState::Stands(id) = &st {
            let by_owner = owner_person.is_some() && speakers.get(id) == owner_person.as_ref();
            if let (true, Some(w)) = (by_owner, subject_withdrawal(id)) {
                st = ClaimState::Ended(w.id);
            }
        }
        let author = match &st {
            ClaimState::Stands(id) | ClaimState::Ended(id) => {
                set.rows.get(id).and_then(|r| r.author.clone())
            }
            ClaimState::Split(_) => None,
        };
        let cc = ConfigClaim {
            key: key.clone(),
            signer: signer.clone(),
            author,
            state: st,
        };
        by_key.entry(key.clone()).or_default().push(cc.clone());
        out.claims.push(cc);
    }
    for (key, cs) in by_key {
        let live: Vec<&ConfigClaim> = cs
            .iter()
            .filter(|c| !matches!(c.state, ClaimState::Ended(_)))
            .collect();
        let answer = match live.as_slice() {
            [] => ConfigLive::Unset,
            [one] => match (&one.state, &one.author) {
                (ClaimState::Stands(row), Some(author)) => ConfigLive::InForce {
                    row: *row,
                    author: author.clone(),
                },
                _ => ConfigLive::Undecided(cs.clone()),
            },
            _ => ConfigLive::Undecided(cs.clone()),
        };
        out.live.insert(key, answer);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// A node's refusals of peers: `config:refused_peer` (CC 3.4)
// ---------------------------------------------------------------------------

/// The config key of a refusal of one peer: the row is `config:refused_peer:v1`.
pub const REFUSED_PEER_KEY: &str = "refused_peer";

/// The refusals of peers a node's held `config:refused_peer` rows state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refusals {
    /// The node.
    pub node: Key,
    /// The crate's owner of the node, where one is held.
    pub owner: Option<Key>,
    /// Per refused peer (the identity reference a row names), the refusal
    /// rows that stand, ascending.
    pub standing: BTreeMap<Key, Vec<RowId>>,
    /// Per peer, refusal rows about the node that may be its owner's, where
    /// whose the signing key is cannot be told yet. They refuse nothing
    /// until it can.
    pub not_yet: BTreeMap<Key, Vec<RowId>>,
    /// Refusal rows about the node by a signer who is neither the node nor
    /// its owner, read and not counted.
    pub not_counted: Vec<RowId>,
}

/// The peer a refusal row names: `body.refused_peer`.
fn refused_peer_of(r: &PRow) -> Option<Key> {
    r.payload
        .as_ref()?
        .get_text("body")?
        .get_text(REFUSED_PEER_KEY)?
        .as_text()
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
}

/// Whether a held withdrawal ends the refusal `r`, which speaks for
/// `speaker` (the node, or its owner's person).
///
/// 1. The Kernel's `withdraws::admits` over every held withdrawal naming it
///    ([`super::withdrawals::withdrawn_held`]): the signer's own. One that
///    could count and cannot be told yet ends nothing.
/// 2. **The refusal's owner arm** (CC 3.4: "the owner MAY withdraw a refusal
///    its node signed"; not CC 2.4.1.1 rule 5, which is an agent key's):
///    the row is the node's, and the withdrawal's signer is the node's one
///    live owner at the owner binding the withdrawal names in `refs.head`
///    ([`seats::live_binding_at_head`]).
/// 3. **The subject's arm** (CC 3.4: "The node, as the row's subject, MAY
///    withdraw its owner's row about it"), as [`live_config`] reads it: the
///    row is the owner's, and the withdrawal is the node's own.
async fn refusal_ended<D>(dir: &D, node: &str, r: &PRow, speaker: &Key) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if let Ok(Some(_)) = super::withdrawals::withdrawn_held(dir, r).await? {
        return Ok(true);
    }
    for w in super::withdrawals::withdrawals_naming(dir, &r.id).await? {
        if w.row_type != attestation_type::WITHDRAWS {
            continue;
        }
        let by_node = w.author.as_deref() == Some(node);
        if speaker != node {
            if by_node {
                return Ok(true);
            }
            continue;
        }
        let Some(head) = named(&w, "head") else {
            continue;
        };
        match seats::live_binding_at_head(dir, &head, &node.to_owned()).await {
            Ok(Some((owner, bindings))) => {
                if bindings.contains(&head)
                    && (owner == w.signer || w.author.as_ref() == Some(&owner))
                {
                    return Ok(true);
                }
            }
            // No one owner at that head, or its past is not all held: the
            // withdrawal is not admitted, and the refusal stands.
            Ok(None) | Err(AskError::Waiting { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

/// **A NODE'S REFUSALS OF PEERS** (CC 3.4, "A node's refusal of a peer"):
/// every held `config:refused_peer:v1` row about `node`, signed by the node
/// or its live owner, that no admitted withdrawal ends. A refusal supersedes
/// nothing: each row is read on its own, two naming one peer both stand, and
/// each ends only by a withdrawal naming it.
///
/// Composed of the Kernel's answers until the Kernel carries this reading
/// itself: the owner reading, who a row speaks for at the row
/// (`authority::speaks_for`), and the withdrawal reading with the refusal's
/// two arms beside it. The legacy `refused_peers` set of a
/// `config:admission` row is not read here
/// ([`crate::ask::moderation::refused_peers`]).
///
/// # Errors
/// [`AskError::Waiting`] when a gathered row or one it names is not held or
/// not presentable; directory and gather errors.
pub async fn refusals_in_force<D>(dir: &D, node: &str) -> Result<Refusals, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use super::authority::{speaks_for, Speaks};
    let family = fam("config:x:v1")?;
    let ids = rows::rows_about_in_family(dir, &family, node).await?;
    let (owner, live_bindings) = owner_of(dir, node).await?;
    let mut out = Refusals {
        node: node.to_owned(),
        owner: owner.clone(),
        ..Refusals::default()
    };
    if ids.is_empty() {
        return Ok(out);
    }
    let owner_person = match &owner {
        Some(o) => Some(owner_person_of(dir, o, &live_bindings).await?),
        None => None,
    };
    let okeys = owner_keys(dir, owner.as_ref(), owner_person.as_ref()).await?;
    let (set, apart) = gather_counted(dir, &family, node, &okeys, ids).await?;
    let is_refusal = |r: &PRow| {
        r.family == family
            && !ends(r)
            && text(r, "dimension").as_deref() == Some("config:refused_peer:v1")
    };
    let mut not_counted: BTreeSet<RowId> = apart
        .into_iter()
        .filter(|id| set.rows.get(id).is_none_or(is_refusal))
        .collect();
    for r in set.rows.values().filter(|r| is_refusal(r)) {
        let Some(peer) = refused_peer_of(r) else {
            not_counted.insert(r.id);
            continue;
        };
        // Who the row speaks for: the node, or the owner's person at the row.
        let speaker: Key = if r.author.as_deref() == Some(node) {
            node.to_owned()
        } else {
            let Some(person) = &owner_person else {
                not_counted.insert(r.id);
                continue;
            };
            let key = r
                .voices
                .first()
                .map_or_else(|| r.signer.clone(), |v| v.key.clone());
            match speaks_for(dir, r, &key, person, &[], None)
                .await
                .map_err(AskError::Gather)?
            {
                Speaks::Yes { party } if party == *person => party,
                Speaks::Yes { .. } | Speaks::No => {
                    not_counted.insert(r.id);
                    continue;
                }
                Speaks::NotYet { waits_on } => {
                    super::verdict_log::verdict(
                        "speaks_for",
                        Some(&r.id),
                        "left_out",
                        "whose the refusal row's key is cannot be told yet",
                        &[waits_on],
                    );
                    out.not_yet.entry(peer).or_default().push(r.id);
                    continue;
                }
            }
        };
        if !refusal_ended(dir, node, r, &speaker).await? {
            out.standing.entry(peer).or_default().push(r.id);
        }
    }
    out.not_counted = not_counted.into_iter().collect();
    Ok(out)
}

/// Whether a node refuses a signer ([`refused_at`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefusedAt {
    /// No refusal in force names the signer, a person it is a device of, or
    /// the owner of the node it is.
    No,
    /// A refusal in force names `peer`, and the signer is the peer, a
    /// device of theirs or a node they own.
    Refused {
        /// The refused peer the signer resolves to.
        peer: Key,
        /// The `config:refused_peer` rows that stand for the peer; empty
        /// where only the legacy `refused_peers` set names it.
        rows: Vec<RowId>,
    },
    /// Not known yet: the rows the answer waits on (a refusal row whose
    /// signer cannot be told yet, or the owner bindings of a node whose
    /// owner reading gives no one owner while one of them names a refused
    /// peer).
    Waiting(Vec<RowId>),
}

/// The peers of the legacy `refused_peers` set (CC 3.4: "read as one
/// refusal of each peer it names … while its row is in force, and ends with
/// it"). Where the slot rule gives no single `config:admission` row in force
/// (both claims count or neither does), no set is in force.
async fn legacy_refused<D>(dir: &D, node: &str) -> Result<BTreeSet<String>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    match super::moderation::refused_peers(dir, node).await {
        Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => Ok(BTreeSet::new()),
        other => other,
    }
}

/// **THE PEERS A NODE REFUSES** (CC 3.4): per peer, the
/// `config:refused_peer` rows that stand ([`refusals_in_force`]), and the
/// peers of the legacy `refused_peers` set while its `config:admission` row
/// is in force ([`crate::ask::moderation::refused_peers`]) with no rows.
///
/// # Errors
/// As [`refusals_in_force`] and `refused_peers`.
pub async fn refused_list<D>(dir: &D, node: &str) -> Result<BTreeMap<Key, Vec<RowId>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = refusals_in_force(dir, node).await?.standing;
    for peer in legacy_refused(dir, node).await? {
        out.entry(peer).or_default();
    }
    Ok(out)
}

/// **DOES THE NODE REFUSE THIS SIGNER** (CC 3.4): `signer` is a row's
/// PROVEN signer (never who carried the row). It is refused where a refusal
/// in force names it, the person it is a device of, or the owner (or the
/// owner's person) of the node it is. Read over the rows held now.
///
/// Where the owner reading of `signer` gives no one owner: waiting when a
/// held owner binding about it is signed by a refused peer, else not
/// refused (a refusal names one peer, and an unknown key is not that peer).
///
/// This is the peer-level answer. Which of a refused signer's rows a door
/// still takes (a room both are in, the rows needed to read what is held)
/// is the door's, per row.
///
/// # Errors
/// As [`refused_list`]; a person or owner reading that fails other than by
/// waiting.
pub async fn refused_at<D>(dir: &D, node: &str, signer: &str) -> Result<RefusedAt, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let inforce = refusals_in_force(dir, node).await?;
    let mut refused = inforce.standing;
    for peer in legacy_refused(dir, node).await? {
        refused.entry(peer).or_default();
    }
    if refused.is_empty() && inforce.not_yet.is_empty() {
        return Ok(RefusedAt::No);
    }
    let signer = signer.to_owned();
    let everyone = crate::ask::seats::Reader::Everyone;
    // A reading that waits names what it waits on; any other failure is one.
    let waits = |e: AskError| match e {
        AskError::Waiting { lacks, .. } => Ok(lacks),
        e => Err(e),
    };
    // The signer, and the person it is a device of.
    let mut who: Vec<Key> = vec![signer.clone()];
    let mut waiting: Vec<RowId> = Vec::new();
    match seats::person_of_key(dir, &signer, everyone).await {
        Ok(p) => who.extend(p),
        Err(e) => waiting.extend(waits(e)?),
    }
    // The owner of the node it is, and that owner's person.
    let bindings = rows::rows_about_in_family(dir, &family_id(OWNERSHIP), &signer).await?;
    if !bindings.is_empty() {
        let owner = match seats::owner_reading(dir, &signer, &bindings, everyone).await {
            Ok(o) => o.owner,
            Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => None,
            Err(e) => {
                waiting.extend(waits(e)?);
                None
            }
        };
        match owner {
            Some(o) => {
                match seats::person_of_key(dir, &o, everyone).await {
                    Ok(p) => who.extend(p),
                    Err(e) => waiting.extend(waits(e)?),
                }
                who.push(o);
            }
            // No one owner: waiting where a held binding is a refused
            // peer's own.
            None => {
                for id in &bindings {
                    let rows::Loaded::Row(b) = rows::load_row(dir, id).await? else {
                        continue;
                    };
                    let named = b
                        .author
                        .iter()
                        .chain([&b.signer])
                        .chain(b.voices.iter().map(|v| &v.key))
                        .any(|k| refused.contains_key(k) || inforce.not_yet.contains_key(k));
                    if named {
                        waiting.push(*id);
                    }
                }
            }
        }
    }
    if let Some((peer, rows)) = who.iter().find_map(|k| refused.get_key_value(k)) {
        return Ok(RefusedAt::Refused {
            peer: peer.clone(),
            rows: rows.clone(),
        });
    }
    waiting.extend(
        who.iter()
            .filter_map(|k| inforce.not_yet.get(k))
            .flatten()
            .copied(),
    );
    waiting.sort();
    waiting.dedup();
    Ok(if waiting.is_empty() {
        RefusedAt::No
    } else {
        RefusedAt::Waiting(waiting)
    })
}

/// What a config key holds on a node: the Kernel's `config::config_value`
/// (CC 2.7.7, "A config key is a slot: one node, one leaf"), read over the
/// concluded rows.
#[derive(Clone, Debug, PartialEq)]
pub enum ConfigSlot {
    /// No claim stands for the key.
    Unset,
    /// The one value the slot holds: the `body` the row in force states.
    Value(Value),
    /// Two values are spoken by voices neither of which settles the other
    /// (both count or neither does): nothing is held.
    Contested,
}

/// **THE VALUE OF A NODE'S CONFIG KEY** (CIRISServer#899; CC 2.4.1.1, CC
/// 2.7.7, CC 3.4.5): the `body` of the live `config:{key}:v1` row about
/// `node`, as the Kernel's `config::config_value` reads the slot over the
/// held rows. Each signer's later row replaces its earlier only by naming it;
/// a signer's own withdrawal, or the node's withdrawal of its owner's row,
/// ends a claim; two concurrent claims of one value agree and of two values
/// contest, unless the owner's row settles the contest (the owner can end the
/// node's binding and the node cannot end the owner: a removal test, no rank);
/// an owner's row that names none of its live owner bindings as its `head` is
/// no claim (`act_names_no_head`). Persist supplies the readings (the owner
/// and its live binding rows from the seat lane, the one-row facts) and
/// decides nothing.
///
/// # Errors
/// [`AskError::Waiting`] when a gathered row or one it names is not held or
/// not presentable; directory and gather errors.
pub async fn config_value<D>(dir: &D, node: &str, key: &str) -> Result<ConfigSlot, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family = fam("config:x:v1")?;
    let ids = rows::rows_about_in_family(dir, &family, node).await?;
    if ids.is_empty() {
        return Ok(ConfigSlot::Unset);
    }
    // The owner reading: the one owner and its live binding rows of the node.
    let bindings = rows::rows_about_in_family(dir, &family_id(OWNERSHIP), node).await?;
    let (owner, live_bindings_vec): (Option<Key>, Vec<RowId>) = if bindings.is_empty() {
        (None, Vec::new())
    } else {
        let o = seats::owner_reading(
            dir,
            &node.to_owned(),
            &bindings,
            crate::ask::seats::Reader::Everyone,
        )
        .await?;
        (o.owner, o.live)
    };
    let live_bindings: BTreeSet<RowId> = live_bindings_vec.iter().copied().collect();
    let owner_person = match &owner {
        Some(o) => Some(owner_person_of(dir, o, &live_bindings_vec).await?),
        None => None,
    };
    let okeys = owner_keys(dir, owner.as_ref(), owner_person.as_ref()).await?;
    let (set, _) = gather_counted(dir, &family, node, &okeys, ids).await?;
    let family_rows: Vec<&PRow> = set.rows.values().filter(|r| r.family == family).collect();
    let (owner_person, speakers) = row_speakers(dir, node, owner_person, &family_rows).await?;
    // Only the node's and its owner's rows count (family model `signer_rule`:
    // self | owner_of_subject, a one-row fact against the crate's owner
    // reading); a stranger's row is read and counts for nothing. The rows
    // state their `refs.head` where the crate reads `head` (an owner's row
    // names its owner binding there).
    let owned: Vec<PRow> = set
        .rows
        .values()
        .filter(|r| r.family == family)
        .filter(|r| speakers.contains_key(&r.id))
        .map(|r| {
            let mut r = as_speaker(r, &speakers);
            r.seat.head = r
                .refs
                .iter()
                .filter(|n| n.role == "head")
                .map(|n| n.row)
                .collect();
            r
        })
        .collect();
    let rows: Vec<&PRow> = owned.iter().collect();
    let leaf = |d: &str| {
        d.strip_prefix("config:")
            .and_then(|x| x.rsplit_once(':'))
            .map(|(k, _)| k.to_owned())
    };
    let key_of = |r: &PRow| -> Option<String> {
        match text(r, "dimension") {
            Some(d) => leaf(&d),
            None => named(r, "target")
                .and_then(|t| set.rows.get(&t))
                .and_then(|t| text(t, "dimension"))
                .and_then(|d| leaf(&d)),
        }
    };
    // No conclusion rule of the crate for `config:{scope}` rows themselves:
    // every row held (Valid at the door) concludes.
    let c = layers::conclude(rows.iter().copied(), |_| true, None);
    let all: Vec<usize> = (0..c.g.len()).collect();
    // The parties of a withdrawal of a config row (the node withdraws its
    // owner's row about it, CC 2.4.1.1): a key is its own party; a key is no
    // affiliation; no delegation or proxy is presented here.
    let not_affiliation = |_: &Key| true;
    let same_person = |a: &Key, b: &Key| a == b;
    let same_author = |a: &Key, b: &Key| a == b;
    let no_row = |_: &Key, _: &Key| -> Option<Id> { None };
    let no_head = |_: &Id, _: &Key| -> Option<(Key, BTreeSet<Id>)> { None };
    let no = |_: &Key| false;
    let not_kept = |_: &Id| false;
    let who = crate::present::k5::withdraws::Parties {
        not_affiliation: &not_affiliation,
        same_person: &same_person,
        same_author: &same_author,
        proxy_live: &no_row,
        delegate_live: &no_row,
        owner_recovery: &no_row,
        owner_at_head: &no_head,
        competing: &no,
        kept: &not_kept,
    };
    let want = key.to_owned();
    let node_key = node.to_owned();
    let read = crate::present::k5::config::config_value(
        &c,
        &all,
        &want,
        |r: &PRow| key_of(r),
        |r: &PRow| ends(r),
        |r: &PRow| r.row_type == attestation_type::WITHDRAWS,
        |r: &PRow| vec![r.sub.clone()],
        &who,
        // A deciding row speaks its own value: persist picks none of the
        // claims it names.
        |_: &PRow| None,
        |r: &PRow| {
            r.payload
                .as_ref()
                .and_then(|p| p.get_text("body"))
                .map(ciris_verify_core::cde::encode)
                .unwrap_or_default()
        },
        |a: &Key, b: &Key| owner_person.as_ref() == Some(a) && *b == node_key,
        |r: &PRow| r.seat.head.as_slice(),
        |a: &Key, b: &Key| {
            if owner_person.as_ref() == Some(a) && b == node {
                live_bindings.clone()
            } else {
                BTreeSet::new()
            }
        },
    );
    Ok(match read {
        crate::present::k5::config::ConfigValue::None => ConfigSlot::Unset,
        crate::present::k5::config::ConfigValue::Contested => ConfigSlot::Contested,
        crate::present::k5::config::ConfigValue::Value(b) => {
            ConfigSlot::Value(ciris_verify_core::cde::decode(&b).map_err(|_| {
                AskError::Undecided {
                    what: "a config row's body does not decode",
                }
            })?)
        }
    })
}

// ---------------------------------------------------------------------------
// FILES (Server's revision shape)
// ---------------------------------------------------------------------------

/// A room's files as the crate reads their revision chains.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileHeads {
    /// The head row of each file in the room (one per chain that stands).
    pub heads: Vec<RowId>,
    /// Chains whose revisions fork (two heads, neither naming the other):
    /// the crate gives no head until a row names them all.
    pub forks: Vec<Vec<RowId>>,
    /// Chains whose head in this room is a withdrawal (withdrawn or moved
    /// out).
    pub withdrawn: Vec<RowId>,
}

/// **A ROOM'S FILE HEADS**: every held `file:v1` row placed in `room` (its
/// `community_id` or `family_id`), and the withdrawals of them, grouped by
/// signer and file and asked of `derived::claims`. A file is the chain its
/// rows make along `refs.prev` (a rename, a replace, a move into the room
/// name the row they supersede); the head is the claim that stands. A move
/// out of the room is a withdrawal there; the new row names the old one and
/// stands in the target room.
///
/// # Errors
/// [`AskError::Waiting`] when a gathered row is not held or presentable;
/// directory and gather errors.
pub async fn file_heads<D>(dir: &D, room: &str) -> Result<FileHeads, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family = fam("file:v1")?;
    // SLOW(lead): needs an indexed read by family and room.
    let scan = rows::Scan::shared(dir).await?;
    let ids: Vec<RowId> = scan
        .rows
        .iter()
        .filter(|(_, r)| r.family == family)
        .map(|(i, _)| *i)
        .collect();
    let mut out = FileHeads::default();
    if ids.is_empty() {
        return Ok(out);
    }
    let set = gather(dir, &ids).await?;
    let in_room = |r: &PRow| {
        ["community_id", "family_id"]
            .iter()
            .any(|m| text(r, m).as_deref() == Some(room))
    };
    // The file a row is of: the first row of its `refs.prev` chain (a
    // withdrawal: its target's), each step a one-row fact of a held row.
    let root = |r: &PRow| -> RowId {
        let mut at = if ends(r) {
            named(r, "target").unwrap_or(r.id)
        } else {
            r.id
        };
        let mut seen = BTreeSet::new();
        while seen.insert(at) {
            match set.rows.get(&at).and_then(|x| named(x, "prev")) {
                Some(p) if set.rows.contains_key(&p) => at = p,
                _ => break,
            }
        }
        at
    };
    // Who each row of the room speaks for: the person its signing key speaks
    // for at the row (`authority::speaks_for`, the Kernel's
    // `seat::author_person_at` with the link from the lists held), whichever of
    // the person's devices signed it. A row whose key does not speak for its
    // author (a removed device's later row, a stranger's) is left out; one
    // that cannot be told yet is left out and logged with the row it lacks.
    // Equivocation stays per key: only the signer a claim is grouped under
    // changes.
    let mut speakers: BTreeMap<RowId, Key> = BTreeMap::new();
    for r in set.rows.values().filter(|r| in_room(r)) {
        use super::authority::{speaks_for, Speaks};
        let key = r
            .voices
            .first()
            .map_or_else(|| r.signer.clone(), |v| v.key.clone());
        let party = r.author.clone().unwrap_or_else(|| key.clone());
        match speaks_for(dir, r, &key, &party, &[], Some(room))
            .await
            .map_err(AskError::Gather)?
        {
            Speaks::Yes { party } => {
                speakers.insert(r.id, party);
            }
            Speaks::No => super::verdict_log::verdict(
                "speaks_for",
                Some(&r.id),
                "no_effect",
                "the row's key does not speak for its author at the row",
                &[],
            ),
            Speaks::NotYet { waits_on } => super::verdict_log::verdict(
                "speaks_for",
                Some(&r.id),
                "left_out",
                "whose the row's key is cannot be told yet",
                &[waits_on],
            ),
        }
    }
    // No conclusion rule of the crate reads a file's revisions: every held
    // row (Valid at the door) concludes. NEEDS FROM KERNEL.
    let spoken: Vec<PRow> = set
        .rows
        .values()
        .map(|r| as_speaker(r, &speakers))
        .collect();
    let c = layers::conclude(spoken.iter(), |_| true, None);
    let room_rows: Vec<usize> = (0..c.g.len())
        .filter(|&i| in_room(c.g.row(i)) && speakers.contains_key(&c.g.row(i).id))
        .collect();
    let claims = derived::claims(&c, &room_rows, |r: &PRow| Some(root(r)), |r: &PRow| ends(r));
    for claim in claims.values() {
        match state(&c, claim) {
            ClaimState::Stands(id) => out.heads.push(id),
            ClaimState::Ended(id) => out.withdrawn.push(id),
            ClaimState::Split(v) => out.forks.push(v),
        }
    }
    out.heads.sort();
    out.withdrawn.sort();
    Ok(out)
}

// ---------------------------------------------------------------------------
// CONSENT (CIRISServer#900)
// ---------------------------------------------------------------------------

/// A presented row as `consent::ConsentRow` (Kernel `WIRE_MAP_CONSENT.md`).
struct CRow<'a> {
    row: &'a PRow,
    kind: CKind,
    peer: Option<Key>,
    classes: Vec<String>,
    until: Option<i64>,
    federation: bool,
    withdraws: Option<Id>,
    for_key: Option<Key>,
    signer: Key,
    announces: Option<Key>,
    cites: Vec<Id>,
}

impl<'a> CRow<'a> {
    fn of(row: &'a PRow, grant_family: &str, ownership_family: &str) -> Self {
        let p = row.payload.as_ref();
        let texts = |m: &str| -> Vec<String> {
            p.and_then(|p| p.get_text(m))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_text)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let grant_shaped = row.family == grant_family;
        let kind = if ends(row) && is_of_target_family(&row.row_type, &row.family, grant_family) {
            CKind::Withdrawal
        } else if grant_shaped && text(row, "dimension").is_some() {
            CKind::Grant
        } else if row.family == ownership_family
            && !ends(row)
            && text(row, "cohort_scope").as_deref() == Some("federation")
        {
            // Kernel/CC ruling (CC 2.7.7): a node's announcement is its
            // owner-binding placed at `cohort_scope: federation`; withdrawing
            // it un-announces.
            CKind::Announcement
        } else {
            CKind::Other
        };
        let subjects = texts("subject_key_ids");
        CRow {
            row,
            kind,
            peer: match subjects.as_slice() {
                [one] => Some(one.clone()),
                _ => None,
            },
            classes: texts("attestation_prefixes"),
            until: p
                .and_then(|p| p.get_text("valid_until"))
                .and_then(Value::as_u64)
                .and_then(|u| i64::try_from(u).ok()),
            federation: text(row, "cohort_scope").as_deref() == Some("federation"),
            withdraws: if ends(row) {
                named(row, "target")
            } else {
                None
            },
            for_key: text(row, "for_key_id"),
            // Kernel 0.6.9: an announcement's signer is the OWNER, as on the
            // wire (the binding's author); `announces` is the node (its `sub`).
            signer: if kind == CKind::Announcement {
                row.author.clone().unwrap_or_else(|| row.signer.clone())
            } else {
                row.signer.clone()
            },
            announces: (kind == CKind::Announcement).then(|| row.sub.clone()),
            cites: row
                .refs
                .iter()
                .filter(|n| n.role == "also:cites")
                .map(|n| n.row)
                .collect(),
        }
    }
}

impl crate::present::k5::Row for CRow<'_> {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.row.id
    }
    fn names(&self) -> &[Id] {
        &self.row.names
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
}

impl ConsentRow for CRow<'_> {
    type Class = String;
    type T = i64;
    fn kind(&self) -> CKind {
        self.kind
    }
    fn peer(&self) -> Option<&Key> {
        self.peer.as_ref()
    }
    fn classes(&self) -> &[String] {
        &self.classes
    }
    fn at(&self) -> Option<i64> {
        Some(self.row.asserted_at_ms)
    }
    fn until(&self) -> Option<i64> {
        self.until
    }
    fn federation(&self) -> bool {
        self.federation
    }
    fn withdraws(&self) -> Option<&Id> {
        self.withdraws.as_ref()
    }
    fn for_key(&self) -> Option<&Key> {
        self.for_key.as_ref()
    }
    fn announces(&self) -> Option<&Key> {
        self.announces.as_ref()
    }
    fn cites(&self) -> &[Id] {
        &self.cites
    }
}

/// The readings consent asks of the rest of the crate, over the seat lane's
/// ONE conclusion (`Presented::read`): the key view, `Persons::voice`, and
/// `seat::live_owner`, each over the concluded rows in a row's past.
pub(super) struct SeatReading<'c, 'a, 's> {
    pub(super) sc: &'c Concluded<'a, PRow>,
    pub(super) law: &'c SeatLaw,
    pub(super) spec: &'c PersistCut<'s>,
    pub(super) kv: &'c dyn KeyView<Id, Key>,
}

impl<'a> SeatReading<'_, 'a, '_> {
    fn past(&self, row: Option<&Id>, inclusive: bool) -> Vec<&'a PRow> {
        let c = self.sc;
        match row.map(|r| c.g.idx(r)) {
            None => c.cs().iter().map(|&q| c.g.row(q)).collect(),
            Some(None) => vec![],
            Some(Some(i)) => c
                .cs()
                .iter()
                .copied()
                // A key record is named by no row in this store (the key lane
                // is presented beside the rows, not chained under them), so
                // every concluded record is read with a row's past: the
                // person a key is stands on its record. A revocation is read
                // only where it is in the past (the key view's cut).
                .filter(|&q| {
                    c.g.in_past(q, i) || (inclusive && q == i) || c.g.row(q).key.record.is_some()
                })
                .map(|q| c.g.row(q))
                .collect(),
        }
    }
}

impl Reading<Id, Key> for SeatReading<'_, '_, '_> {
    fn counts(&self, row: &Id, key: &Key) -> bool {
        self.kv.counts(row, key)
    }
    fn person(&self, key: &Key, row: &Id, inclusive: bool) -> Option<Key> {
        if inclusive {
            // v62.0.5 (Kernel 0.6.20, M10.5): the party of a row `key`
            // AUTHORED is `seat::author_person_at`: the voice, unless an end of
            // the key this node holds (a landed self-roster eviction, a
            // revocation) does not reach the row.
            let at = self.sc.g.idx(row)?;
            return seat::author_person_at(self.sc, at, self.law, self.spec, key);
        }
        let rows = self.past(Some(row), inclusive);
        Persons::over(&rows, self.law, self.spec, None, self.kv).voice(key)
    }
    /// M10.6′ (Kernel 0.6.20): the party of a revocation `key` authored, in
    /// the revocation's own past, no end read (`seat::author_revoker_at`).
    fn revoker(&self, key: &Key, row: &Id) -> Option<Key> {
        let at = self.sc.g.idx(row)?;
        seat::author_revoker_at(self.sc, at, self.law, self.spec, key)
    }
    /// The Kernel's `seat::live_owner` over the concluded rows in the row's
    /// past, read over THOSE rows alone: their key view and their links come
    /// from their own reading, never from the larger set's. It reads the
    /// revocation of the node key or of its owner by causal past, with no
    /// instant (`live_binding_at` would read it again by instant and silence
    /// an owner's grants the revocation keeps).
    fn owner(&self, node: &Key, row: Option<&Id>, inclusive: bool) -> Option<Key> {
        let owned: Vec<PRow> = self.past(row, inclusive).into_iter().cloned().collect();
        seats::with_concluded(&owned, self.law, |c, spec| {
            seat::live_owner(c, self.law, spec, node)
        })
    }
}

/// What consent says about one row moving from a node to a peer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsentCoverage {
    /// `consent::may_send`: the grant under which the row moves; `None`: it
    /// does not move.
    pub grant: Option<RowId>,
    /// `consent::send_grants`: every grant that moves it, none picked.
    pub grants: Vec<RowId>,
    /// Consent rows held whose past is not all held (a federation grant
    /// citing a binding not held, a withdrawal of such a grant): they
    /// conclude nothing until it lands, so they are not presented, and wait.
    pub waiting: Vec<RowId>,
}

/// The consent rows, owner bindings and announcements a node's coverage reads,
/// presented on the seat lane, and the keys whose lanes it needs.
async fn consent_rows<D>(
    dir: &D,
    node: &str,
    at: Option<&RowId>,
    keys: &[&str],
) -> Result<(seats::Presented, Vec<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let grant_family = fam("consent:replication:v1")?;
    // SLOW(lead): needs an indexed read by family.
    let scan = rows::Scan::shared(dir).await?;
    // A consent row whose past is not all held concludes nothing (a
    // federation grant WAITS on the bindings it cites, CC 3.3.7): it is left
    // out and reported, so one such row never stalls every other grant.
    let mut stalled: BTreeSet<RowId> = BTreeSet::new();
    loop {
        let before = stalled.len();
        for (i, r) in &scan.rows {
            if r.names
                .iter()
                .any(|n| !scan.rows.contains_key(n) || stalled.contains(n))
            {
                stalled.insert(*i);
            }
        }
        if stalled.len() == before {
            break;
        }
    }
    let waiting: Vec<RowId> = scan
        .rows
        .iter()
        .filter(|(i, r)| r.family == grant_family && stalled.contains(i))
        .map(|(i, _)| *i)
        .collect();
    // v62.8.0: the scan finds these rows by a selector (the family), so a
    // grant row no statement of which is proven is no voice: it adds no
    // party and does not make the reading wait. The `at` ids below are asked
    // by id and still wait.
    let grant_ids = rows::drop_unproven(
        dir,
        scan.rows
            .iter()
            .filter(|(i, r)| r.family == grant_family && !stalled.contains(i))
            .map(|(i, _)| *i),
    )
    .await?;
    let mut ids: BTreeSet<RowId> = grant_ids.iter().copied().collect();
    let mut people: BTreeSet<Key> = keys.iter().map(|k| (*k).to_owned()).collect();
    people.insert(node.to_owned());
    for id in &grant_ids {
        if let Some(r) = scan.rows.get(id) {
            people.extend(r.keys.iter().cloned());
            people.insert(r.sub.clone());
        }
    }
    let mut left_out: BTreeSet<RowId> = BTreeSet::new();
    for k in &people {
        // Each party's owner bindings: its owner, and its announcement (the
        // binding at `cohort_scope: federation`). Found by the `sub` index,
        // so an unproven one is dropped.
        let (found, in_rooms) = crate::ask::audience::bindings_outside_rooms(dir, k).await?;
        left_out.extend(in_rooms);
        let found = found.into_iter().filter(|i| !stalled.contains(i));
        let found = rows::drop_unproven(dir, found).await?;
        // v62.8.0: a binding of `k` holding none of k's voice is left out
        // where another binding of `k` concludes (the owner reading's rule).
        left_out.extend(seats::owner_bindings_left_out(dir, k, &found).await?);
        ids.extend(found);
    }
    let mut unread: BTreeSet<RowId> = waiting.into_iter().collect();
    loop {
        // A grant moves nothing while somebody who may take it back has done so in a row that
        // cannot be read yet: it waits with that row.
        for w in unread.clone() {
            let rows::Loaded::Row(w) = rows::load_row(dir, &w).await? else {
                continue;
            };
            for t in w.refs.iter().filter(|n| ends(&w) && n.role == "target") {
                if let rows::Loaded::Row(t) = rows::load_row(dir, &t.row).await? {
                    if super::withdrawals::withdrawal_may_count(dir, &t, &w).await? {
                        unread.insert(t.id);
                    }
                }
            }
        }
        left_out.extend(unread.iter().filter(|i| Some(*i) != at));
        ids.retain(|i| !left_out.contains(i) && Some(i) != at);
        // Every one but `at` was found by a selector, and anybody's grant is among them: one
        // that cannot be read stalls no other.
        let p = seats::presented_beside(
            dir,
            at.copied().into_iter().collect(),
            ids.iter().copied().collect(),
            people.iter().cloned().collect(),
            left_out.clone(),
        )
        .await?;
        let read: BTreeSet<RowId> = p.rows().iter().map(|r| r.id).collect();
        let more = grant_ids
            .iter()
            .filter(|i| ids.contains(i) && !read.contains(i));
        let more: Vec<RowId> = more.copied().collect();
        if more.is_empty() {
            return Ok((p, unread.into_iter().collect()));
        }
        unread.extend(more);
    }
}

/// `f` over the rows of `p` as the consent lane reads them. Those of `aside` conclude nothing,
/// also where one is here because another row names it (the removal of the device that signed a
/// grant says that the grant is held good): it is a place in the order and no more.
fn with_consent<T>(
    p: &seats::Presented,
    aside: &[RowId],
    f: impl FnOnce(&Concluded<'_, CRow<'_>>, &dyn Reading<Id, Key>) -> T,
) -> Result<T, AskError> {
    let grant_family = fam("consent:replication:v1")?;
    let own = family_id(OWNERSHIP);
    let law = p.law();
    p.read(|sc, spec| {
        let kv = spec.key_view.ok_or(AskError::Undecided {
            what: "the seat lane concluded with no key view",
        })?;
        let crows: Vec<CRow<'_>> = p
            .rows()
            .iter()
            .map(|r| {
                let row = CRow::of(r, &grant_family, &own);
                let kind = if aside.contains(&r.id) {
                    CKind::Other
                } else {
                    row.kind
                };
                CRow { kind, ..row }
            })
            .collect();
        let c = layers::conclude(crows.iter(), |q| consent::conclude_rule(q), None);
        let rd = SeatReading { sc, law, spec, kv };
        Ok(f(&c, &rd))
    })
}

/// **CONSENT COVERAGE** (CIRISServer#900): may `node` send `peer` a row of
/// `class`? The crate's `consent::may_send` and `send_grants` over every held
/// `consent:replication:*` grant and withdrawal, the node's owner bindings
/// and the parties' announcements, read at the held row `at` (the row being
/// sent, or the node's own latest row; `None` reads every held row, and then
/// a steward's grant is not read: the crate fails it closed) and at the
/// caller's instant `now_ms` for a grant's term only.
///
/// # Errors
/// As [`seats::presented_over`].
pub async fn consent_may_send<D>(
    dir: &D,
    node: &str,
    peer: &str,
    class: &str,
    at: Option<&RowId>,
    now_ms: Option<i64>,
) -> Result<ConsentCoverage, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let (p, waiting) = consent_rows(dir, node, at, &[peer]).await?;
    let (node, peer) = (node.to_owned(), peer.to_owned());
    with_consent(&p, &waiting, |c, rd| ConsentCoverage {
        waiting: waiting.clone(),
        grant: consent::may_send(c, &node, &peer, class, at, now_ms, rd).copied(),
        grants: consent::send_grants(c, &node, &peer, class, at, now_ms, rd)
            .into_iter()
            .copied()
            .collect(),
    })
}

/// **THE PEERS A NODE MAY SEND TO** (restored: `consent_peers_by_principals`,
/// v44.6 #857): the crate's `consent::replication_set` over every peer a held
/// grant names: the peers to which some class moves from `node` under its own
/// grants, its owner's, and a steward's grant naming it (`for_key_id`).
/// Sorted.
///
/// # Errors
/// As [`consent_may_send`].
pub async fn consent_peers_by_principals<D>(
    dir: &D,
    node: &str,
    at: Option<&RowId>,
    now_ms: Option<i64>,
) -> Result<Vec<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let (p, waiting) = consent_rows(dir, node, at, &[]).await?;
    let node = node.to_owned();
    with_consent(&p, &waiting, |c, rd| {
        let addressed: BTreeSet<Key> =
            c.g.rows()
                .iter()
                .filter(|r| r.kind == CKind::Grant)
                .filter_map(|r| r.peer.clone())
                .collect();
        consent::replication_set(c, &node, &addressed, at, now_ms, rd)
            .into_iter()
            .collect()
    })
}
