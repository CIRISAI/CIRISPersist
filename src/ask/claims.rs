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
use crate::federation::edition2::emit::family_of_dimension;
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::FederationDirectory;
use crate::present::k5::consent::{self, ConsentRow, Kind as CKind, Reading};
use crate::present::k5::derived::{self, Claim};
use crate::present::k5::graph::Graph;
use crate::present::k5::key_end::KeyView;
use crate::present::k5::layers::{self, Concluded};
use crate::present::k5::seat::{self, Persons, SeatLaw, Seats};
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

/// The crate's owner of `node` over its held owner bindings
/// (`seats::owner_reading`, the seat lane's one owner reading).
async fn owner_of<D>(dir: &D, node: &str) -> Result<Option<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP), node).await?;
    if ids.is_empty() {
        return Ok(None);
    }
    Ok(seats::owner_reading(dir, &node.to_owned(), &ids)
        .await?
        .owner)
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
    /// The signing key of the claim's rows.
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
    use crate::present::k5::config::ConfigValue;
    let mut out = LiveConfig {
        node: node.to_owned(),
        ..LiveConfig::default()
    };
    let read = match read_config(dir, node).await? {
        Err(owner) => {
            out.owner = owner;
            return Ok(out);
        }
        Ok(r) => r,
    };
    out.owner.clone_from(&read.owner);
    out.not_counted.clone_from(&read.not_counted);
    let node_key = node.to_owned();
    let mut by_key: BTreeMap<String, Vec<ConfigClaim>> = BTreeMap::new();
    for (signer, key, st) in read.claims(&node_key) {
        let author = match &st {
            ClaimState::Stands(id) | ClaimState::Ended(id) => {
                read.set.rows.get(id).and_then(|r| r.author.clone())
            }
            ClaimState::Split(_) => None,
        };
        let cc = ConfigClaim {
            key: key.clone(),
            signer,
            author,
            state: st,
        };
        by_key.entry(key).or_default().push(cc.clone());
        out.claims.push(cc);
    }
    for (key, cs) in by_key {
        // What stands is the Kernel's `config::config_value` of the slot.
        let answer = match read.slot(&node_key, &key) {
            ConfigValue::None => {
                if cs.iter().any(|c| matches!(c.state, ClaimState::Split(_))) {
                    ConfigLive::Undecided(cs.clone())
                } else {
                    ConfigLive::Unset
                }
            }
            ConfigValue::Contested => ConfigLive::Undecided(cs.clone()),
            // The row in force is the least standing claim that states the
            // value the slot holds.
            ConfigValue::Value(b) => cs
                .iter()
                .filter_map(|c| match (&c.state, &c.author) {
                    (ClaimState::Stands(id), Some(author)) => Some((*id, author.clone())),
                    _ => None,
                })
                .filter(|(id, _)| read.set.rows.get(id).is_some_and(|r| body_bytes(r) == b))
                .min_by_key(|(id, _)| *id)
                .map_or_else(
                    || ConfigLive::Undecided(cs.clone()),
                    |(row, author)| ConfigLive::InForce { row, author },
                ),
        };
        out.live.insert(key, answer);
    }
    Ok(out)
}

/// What both readings of a node's config gather: the held `config:{key}:v1`
/// rows about the node and the rows they name, the owner and its live binding
/// rows, and the rows of the node and its owner (the only signers who may
/// set it).
struct ConfigRead {
    set: RowSet,
    owner: Option<Key>,
    live_bindings: BTreeSet<RowId>,
    owned: Vec<PRow>,
    not_counted: Vec<RowId>,
}

/// The node's owner and its live owner-binding rows.
async fn owner_and_bindings<D>(
    dir: &D,
    node: &str,
) -> Result<(Option<Key>, BTreeSet<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let bindings = rows::rows_about_in_family(dir, &family_id(OWNERSHIP), node).await?;
    if bindings.is_empty() {
        return Ok((None, BTreeSet::new()));
    }
    let o = seats::owner_reading(dir, &node.to_owned(), &bindings).await?;
    Ok((o.owner, o.live.into_iter().collect()))
}

/// The config rows held about `node`, gathered; `Err(owner)` where none is
/// held.
async fn read_config<D>(dir: &D, node: &str) -> Result<Result<ConfigRead, Option<Key>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family = fam("config:x:v1")?;
    let mut ids = rows::rows_about_in_family(dir, &family, node).await?;
    let (owner, live_bindings) = owner_and_bindings(dir, node).await?;
    if ids.is_empty() {
        return Ok(Err(owner));
    }
    // The rows a held row names come too: a withdrawn row its family drops
    // whole (`config` descends to `row`, CC 6.1.5) is no longer about the
    // node, and is read from its kept set through the withdrawal naming it.
    let first = RowSet::gather(dir, &ids).await?;
    let named_ids: Vec<RowId> = first
        .rows
        .values()
        .flat_map(|r| r.refs.iter().map(|n| n.row))
        .filter(|id| !ids.contains(id))
        .collect();
    ids.extend(named_ids);
    let set = gather(dir, &ids).await?;
    // Only the node's and its owner's rows count (family model `signer_rule`:
    // self | owner_of_subject, a one-row fact against the crate's owner
    // reading); a stranger's row is read and counts for nothing. The rows
    // state their `refs.head` where the crate reads `head` (an owner's row
    // names its owner binding there).
    let may_set = |r: &PRow| {
        r.author
            .as_deref()
            .is_some_and(|a| a == node || owner.as_deref() == Some(a))
    };
    let not_counted = set
        .rows
        .values()
        .filter(|r| r.family == family && !may_set(r))
        .map(|r| r.id)
        .collect();
    let owned: Vec<PRow> = set
        .rows
        .values()
        .filter(|r| r.family == family)
        .filter(|r| may_set(r))
        .map(|r| {
            let mut r = r.clone();
            r.seat.head = r
                .refs
                .iter()
                .filter(|n| n.role == "head")
                .map(|n| n.row)
                .collect();
            r
        })
        .collect();
    Ok(Ok(ConfigRead {
        set,
        owner,
        live_bindings,
        owned,
        not_counted,
    }))
}

/// The encoded `body` a config row states: the value of its claim.
fn body_bytes(r: &PRow) -> Vec<u8> {
    r.payload
        .as_ref()
        .and_then(|p| p.get_text("body"))
        .map(ciris_verify_core::cde::encode)
        .unwrap_or_default()
}

/// The parties of a withdrawal of a config row (the node withdraws its
/// owner's row about it, CC 2.4.1.1): a key is its own party; a key is no
/// affiliation; no delegation or proxy is presented here.
fn with_who<T>(f: impl FnOnce(&crate::present::k5::withdraws::Parties<'_, Key, Id>) -> T) -> T {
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
    f(&who)
}

impl ConfigRead {
    /// The config key a row claims: its own `dimension` leaf; a withdrawal's
    /// is its target's (a one-row fact of the row it names).
    fn key_of(&self, r: &PRow) -> Option<String> {
        let leaf = |d: &str| {
            d.strip_prefix("config:")
                .and_then(|x| x.rsplit_once(':'))
                .map(|(k, _)| k.to_owned())
        };
        match text(r, "dimension") {
            Some(d) => leaf(&d),
            None => named(r, "target")
                .and_then(|t| self.set.rows.get(&t))
                .and_then(|t| text(t, "dimension"))
                .and_then(|d| leaf(&d)),
        }
    }

    /// Whether `a` can end `b`'s standing on `node` (CC 2.4.1.1 rule 5): the
    /// owner of the node ends the node's binding, never the reverse.
    fn can_remove(&self, node: &Key, a: &Key, b: &Key) -> bool {
        self.owner.as_ref() == Some(a) && b == node
    }

    /// The owner's live binding rows over `node`, for the owner.
    fn binding(&self, node: &Key, a: &Key, b: &Key) -> BTreeSet<RowId> {
        if self.owner.as_ref() == Some(a) && b == node {
            self.live_bindings.clone()
        } else {
            BTreeSet::new()
        }
    }

    /// The Kernel's `config::config_value` for `key` on `node`.
    fn slot(&self, node: &Key, key: &str) -> crate::present::k5::config::ConfigValue<Vec<u8>> {
        let rows: Vec<&PRow> = self.owned.iter().collect();
        // No conclusion rule of the crate for `config:{scope}` rows
        // themselves: every row held (Valid at the door) concludes.
        let c = layers::conclude(rows.iter().copied(), |_| true, None);
        let all: Vec<usize> = (0..c.g.len()).collect();
        let want = key.to_owned();
        with_who(|who| {
            crate::present::k5::config::config_value(
                &c,
                &all,
                &want,
                |r: &PRow| self.key_of(r),
                |r: &PRow| ends(r),
                |r: &PRow| r.row_type == attestation_type::WITHDRAWS,
                |r: &PRow| vec![r.sub.clone()],
                who,
                // A deciding row speaks its own value: persist picks none of
                // the claims it names.
                |_: &PRow| None,
                body_bytes,
                |a: &Key, b: &Key| self.can_remove(node, a, b),
                |r: &PRow| r.seat.head.as_slice(),
                |a: &Key, b: &Key| self.binding(node, a, b),
            )
        })
    }

    /// Each signer's claim on each key, as `derived::claims_withdrawn`
    /// answers it over the rows the slot reads (a row the Kernel refuses for
    /// naming none of its owner's bindings is no claim).
    fn claims(&self, node: &Key) -> Vec<(Key, String, ClaimState)> {
        let rows: Vec<&PRow> = self.owned.iter().collect();
        let c = layers::conclude(rows.iter().copied(), |_| true, None);
        let held: Vec<usize> = (0..c.g.len())
            .filter(|&i| c.concluded(i))
            .filter(|&i| {
                let r = c.g.row(i);
                ends(r)
                    || self.key_of(r).is_none()
                    || !crate::present::k5::config::names_no_head(
                        r,
                        std::slice::from_ref(&r.sub),
                        r.seat.head.as_slice(),
                        |a: &Key, b: &Key| self.binding(node, a, b),
                    )
            })
            .collect();
        with_who(|who| {
            derived::claims_withdrawn(
                &c,
                &held,
                |r: &PRow| self.key_of(r),
                |r: &PRow| ends(r),
                |r: &PRow| r.row_type == attestation_type::WITHDRAWS,
                |r: &PRow| vec![r.sub.clone()],
                who,
            )
            .iter()
            .map(|((signer, key), claim)| (signer.clone(), key.clone(), state(&c, claim)))
            .collect()
        })
    }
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
    let Ok(read) = read_config(dir, node).await? else {
        return Ok(ConfigSlot::Unset);
    };
    Ok(match read.slot(&node.to_owned(), key) {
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
    // No conclusion rule of the crate reads a file's revisions: every held
    // row (Valid at the door) concludes. NEEDS FROM KERNEL.
    let c = layers::conclude(set.rows.values(), |_| true, None);
    let room_rows: Vec<usize> = (0..c.g.len()).filter(|&i| in_room(c.g.row(i))).collect();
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
        let kind = if grant_shaped && ends(row) {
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
/// `Seats::owner`, each over the concluded rows in a row's past.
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
    /// `Seats::owner` over the concluded rows in the row's past (the Kernel,
    /// retracting K14: the key lane already reads a revocation once by causal
    /// past; `live_binding_at` would read it again by instant and silence an
    /// owner's grants the revocation keeps).
    fn owner(&self, node: &Key, row: Option<&Id>, inclusive: bool) -> Option<Key> {
        let rows = self.past(row, inclusive);
        let c = Concluded::with(Graph::new(rows.iter().copied()), None);
        Seats::new(&c, self.law, self.spec, None).owner(node)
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
        let found = rows::rows_about_in_family(dir, &family_id(OWNERSHIP), k)
            .await?
            .into_iter()
            .filter(|i| !stalled.contains(i));
        let found = rows::drop_unproven(dir, found).await?;
        // v62.8.0: a binding of `k` holding none of k's voice is left out
        // where another binding of `k` concludes (the owner reading's rule).
        left_out.extend(seats::owner_bindings_left_out(dir, k, &found).await?);
        ids.extend(found);
    }
    ids.extend(at.copied());
    ids.retain(|i| !left_out.contains(i));
    let p = seats::presented_over_leaving_out(
        dir,
        ids.into_iter().collect(),
        people.into_iter().collect(),
        left_out,
    )
    .await?;
    Ok((p, waiting))
}

fn with_consent<T>(
    p: &seats::Presented,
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
            .map(|r| CRow::of(r, &grant_family, &own))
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
    with_consent(&p, |c, rd| ConsentCoverage {
        waiting,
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
    let (p, _waiting) = consent_rows(dir, node, at, &[]).await?;
    let node = node.to_owned();
    with_consent(&p, |c, rd| {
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
