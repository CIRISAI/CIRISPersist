//! v62.0.3 (pre12) — the MLS reads (CC 5.1, Kernel `mls`, since 0.6.12): the
//! current Commit head of a group, a branch's standing, the delta between
//! Commits, and whether a KeyPackage is spent, and by which Commit.
//!
//! Every answer is the Kernel's, over rows gathered, presented
//! ([`crate::present::mls`]) and concluded by the seat lane. Nothing here
//! decides a rule.
//!
//! # The rows gathered
//!
//! The room's seat rows (as [`seats::concluded_room_with`] gathers them) with
//! every held `mls:commit` placed at the room, every `mls:key_package` placed
//! at it, and every `mls:leaf_vouch` row (a vouch's room is inside a blinded
//! element, so a vouch is not found by its room: all are gathered, with the
//! withdrawals of them, and the Kernel keeps the ones whose disclosed entry
//! names the room).
//!
//! # One group per call
//!
//! A room has its chat group and one MLS group per call. A Commit states its
//! group in `group` (32 bytes; CC staged 2026-12-02, named at the next tag);
//! one stating none is the chat group's. The Kernel's readings take one
//! group's Commits per call, so the Commits are gathered by group
//! ([`MlsGroup`]): the head is asked of a named group, a Commit's standing
//! and delta of its own group, and a KeyPackage's spending of every group.
//!
//! # The two inputs no single row carries
//!
//! - A vouch's ROOM is read from the disclosures this node holds on the bytes
//!   plane (`[leaf_key, room, 77]`, Verify's `read_leaf_vouch_entry`). A vouch
//!   no held disclosure of which names the room has no room: it is no leaf
//!   there (the Kernel's default: not live).
//! - The caller's MLS STATE ([`MlsState`], CC part_5:93 as CC reads it): the
//!   TREE of each Commit (the device keys the group holds once it is
//!   applied; persist reads no MLS byte, so the caller states it, as the
//!   Kernel's `commit_leaves` says) and the leaf VOUCHES the tree reader
//!   presents. A Commit has no vouches in its refs: the tree check reads the
//!   vouches the reader presents. A Commit with no tree stated does not
//!   stand, and a node with no MLS state ([`Trees::Unstated`]) therefore
//!   spends nothing: the accepted cost is that a keyless node may serve a
//!   used KeyPackage.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::leaf_vouch::read_leaf_vouch_entry;
use ciris_verify_core::namespace_match::family_id;

use crate::ask::audience::{AudienceError, MayReceive};
use crate::ask::disclosures::{held_disclosures, DisclosureError};
use crate::ask::rows::{self, Loaded, Scan};
use crate::ask::seats::{self, group_id32, group_text, AskError, GroupId32};
use crate::federation::edition2::names::RowId;
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::k5::graph::Graph;
use crate::present::k5::layers::Concluded;
use crate::present::k5::mls::{self, CommitHead, Delta};
use crate::present::k5::seat::Obj;
use crate::present::k5::withdraws::Parties;
use crate::present::mls::{derive, P_COMMIT, P_KEY_PACKAGE, P_LEAF_VOUCH};
use crate::present::{Key, PRow};

/// Why an MLS read was not answered.
#[derive(Debug, thiserror::Error)]
pub enum MlsError {
    /// The seat lane's gather or conclusion did not answer.
    #[error("mls: {0}")]
    Ask(#[from] AskError),
    /// A row read failed.
    #[error("mls: gather: {0}")]
    Gather(#[from] rows::Error),
    /// A disclosure read failed.
    #[error("mls: disclosure: {0}")]
    Disclosure(#[from] DisclosureError),
    /// The audience read failed.
    #[error("mls: audience: {0}")]
    Audience(#[from] AudienceError),
    /// A row the answer needs is not held (the Kernel's `Wait`): hold it and
    /// ask again. The least missing id.
    #[error("mls: waiting on {0:?}")]
    Waiting(RowId),
    /// The row asked about is not a row of the kind asked, or names no room.
    #[error("mls: {0}")]
    NotRow(&'static str),
    /// A leaf key is 32 bytes (suite 77) or 1984 bytes (suite 61517); this
    /// width is neither.
    #[error("mls: a leaf key is 32 bytes (suite 77) or 1984 bytes (suite 61517), not {0}")]
    LeafKeyWidth(usize),
    /// A vouch the caller presented (leaf credential number `index`, from 0)
    /// cannot be read: its statement does not decode, it is not a held
    /// `mls:leaf_vouch`, its opening does not open against the vouch's digest,
    /// or the opened entry is not `[leaf_key, room, 77]`. Never read as "no
    /// end".
    #[error("mls: presented vouch {index} ({vouch:?}): {why}")]
    PresentedVouch {
        /// Which presented credential.
        index: usize,
        /// The vouch row, where its statement decodes.
        vouch: Option<RowId>,
        /// What is wrong with it.
        why: &'static str,
    },
}

/// The caller's reading of the MLS group (see the module doc).
#[derive(Clone, Debug, Default)]
pub struct MlsState {
    /// The device keys the group holds once each Commit is applied, by the
    /// Commit's row id. A Commit with no entry has no tree and does not
    /// stand.
    pub trees: BTreeMap<RowId, Vec<Key>>,
    /// The `mls:leaf_vouch` rows the tree reader presents. Only these are
    /// read as vouches; none presented, no leaf is vouched.
    pub vouches: BTreeSet<RowId>,
}

/// What a read is given of the MLS group.
#[derive(Clone, Copy, Debug)]
pub enum Trees<'a> {
    /// No MLS state: no Commit has a tree, none stands, nothing is spent.
    Unstated,
    /// The caller's state.
    Stated(&'a MlsState),
}

/// Which MLS group of a room a read is of (CC 5.1): a room has its chat
/// group and one group per call. A Commit states its group in `group` (32
/// bytes, the MLS group id); a Commit that states none is the chat group's.
/// The Kernel's Commit readings take ONE group's Commits per call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsGroup<'a> {
    /// The room's chat group: the Commits stating no `group`, and those
    /// stating the room's chat group id (Verify's `mls_group_id`).
    Chat,
    /// The group with this MLS group id (a call group, or the chat group
    /// named by its id).
    Of(&'a [u8; 32]),
}

/// The MLS group id a Commit row states (`group`, 32 bytes), if any. A
/// lookup: persist reads no MLS byte and does not check the member against
/// the message (that check is the MLS-parsing node's).
fn stated_group(row: &PRow) -> Option<[u8; 32]> {
    row.payload
        .as_ref()
        .and_then(|p| p.get_text("group"))
        .and_then(Value::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
}

fn presented_of(t: Trees<'_>) -> BTreeSet<RowId> {
    match t {
        Trees::Stated(m) => m.vouches.clone(),
        Trees::Unstated => BTreeSet::new(),
    }
}

/// The room, concluded with its MLS rows presented.
struct Gathered {
    cr: seats::ConcludedRoom,
    rows: Vec<PRow>,
    /// Every Commit placed at the room, with the MLS group id it is of (the
    /// one it states, else the room's chat group id).
    commits: BTreeMap<RowId, [u8; 32]>,
    /// The room's chat group id (Verify's `mls_group_id`).
    chat: [u8; 32],
}

fn same_group(row: &PRow, group: &str) -> bool {
    row.payload.as_ref().is_some_and(|p| {
        p.get_text("community_id")
            .or_else(|| p.get_text("family_id"))
            .and_then(Value::as_text)
            == Some(group)
    })
}

/// The held disclosures of a vouch row: whether one names `room` (and, where
/// `leaf` is given, that leaf key).
async fn vouch_names<D>(
    dir: &D,
    row: &PRow,
    room: &str,
    leaf: Option<&[u8]>,
) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(payload) = row.payload.as_ref() else {
        return Ok(false);
    };
    let set = held_disclosures(dir, payload).await?;
    Ok(set.disclosures.iter().any(|d| {
        matches!(
            ciris_verify_core::cde::decode(d),
            Ok(Value::Array(a)) if a.get(1)
                .and_then(read_leaf_vouch_entry)
                .is_some_and(|e| e.room == room && leaf.is_none_or(|k| e.leaf_key[..] == *k))
        )
    }))
}

/// The held disclosures of a vouch row: whether one names `room`.
async fn vouch_names_room<D>(dir: &D, row: &PRow, room: &str) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    vouch_names(dir, row, room, None).await
}

async fn gather<D>(dir: &D, room: &GroupId32, extra: &[RowId]) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + ?Sized,
{
    let group = group_text(room);
    let scan = Scan::of(dir).await?;
    let (fc, fk, fv) = (
        family_id(P_COMMIT),
        family_id(P_KEY_PACKAGE),
        family_id(P_LEAF_VOUCH),
    );
    let mut want: Vec<RowId> = Vec::new();
    for (id, r) in &scan.rows {
        if r.family == fv {
            want.push(*id);
        } else if r.family == fc || r.family == fk {
            if let Loaded::Row(p) = rows::load_row(dir, id).await? {
                if same_group(&p, &group) {
                    want.push(*id);
                }
            }
        }
    }
    want.extend(extra.iter().copied());
    gather_rows(dir, room, want).await
}

/// The room concluded over exactly `want` (and their pasts), as [`gather`]
/// presents it.
async fn gather_rows<D>(dir: &D, room: &GroupId32, want: Vec<RowId>) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + ?Sized,
{
    let group = group_text(room);
    let cr = seats::concluded_room_with(dir, room, want).await?;
    let mut rows: Vec<PRow> = cr.presented().rows().to_vec();
    for r in &mut rows {
        derive(r);
    }
    let chat = ciris_verify_core::edition2::room::mls_group_id(&group)
        .map_err(|_| MlsError::NotRow("the room's MLS group id is not derivable"))?;
    let commits = rows
        .iter()
        .filter(|r| r.mls.is_commit && same_group(r, &group))
        .map(|r| (r.id, stated_group(r).unwrap_or(chat)))
        .collect();
    Ok(Gathered {
        cr,
        rows,
        commits,
        chat,
    })
}

/// [`gather`] with the room of each PRESENTED vouch read from the
/// disclosures this node holds.
async fn gather_with_vouches<D>(
    dir: &D,
    room: &GroupId32,
    presented: &BTreeSet<RowId>,
) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather(dir, room, &[]).await?;
    let group = group_text(room);
    let obj = Obj::Row(g.cr.room());
    for r in &mut g.rows {
        if r.mls.is_leaf_vouch
            && presented.contains(&r.id)
            && vouch_names_room(dir, r, &group).await?
        {
            r.mls.room = Some(obj.clone());
        }
    }
    Ok(g)
}

impl Gathered {
    /// Set each Commit's tree, then ask the Kernel.
    /// The MLS group id `group` names in this room.
    fn id_of(&self, group: MlsGroup<'_>) -> [u8; 32] {
        match group {
            MlsGroup::Chat => self.chat,
            MlsGroup::Of(g) => *g,
        }
    }

    /// The group a held Commit of this room is of.
    fn group_of(&self, commit: &RowId) -> Option<[u8; 32]> {
        self.commits.get(commit).copied()
    }

    fn ask<T>(
        &mut self,
        group: [u8; 32],
        trees: Trees<'_>,
        f: impl FnOnce(
            &crate::present::k5::layers::Concluded<'_, PRow>,
            &crate::present::seat::PersistCut<'_>,
            &crate::present::k5::seat::SeatLaw,
            &Parties<'_, Key, RowId>,
            &Obj<RowId, Key>,
            &BTreeSet<RowId>,
        ) -> T,
    ) -> T {
        let obj = Obj::Row(self.cr.room());
        let keys_of = self.cr.keys_of().clone();
        let same = |a: &Key, b: &Key| {
            a == b
                || keys_of
                    .iter()
                    .any(|(m, ks)| (m == a || ks.contains(a)) && (m == b || ks.contains(b)))
        };
        let not_aff = |_: &Key| true;
        let no_row = |_: &Key, _: &Key| -> Option<RowId> { None };
        let no_owner = |_: &RowId, _: &Key| -> Option<(Key, BTreeSet<RowId>)> { None };
        let no = |_: &Key| false;
        let nokept = |_: &RowId| false;
        let parties = Parties {
            not_affiliation: &not_aff,
            same_person: &same,
            same_author: &same,
            proxy_live: &no_row,
            delegate_live: &no_row,
            owner_recovery: &no_row,
            owner_at_head: &no_owner,
            competing: &no,
            kept: &nokept,
        };
        let law = self.cr.presented().law();
        for r in &mut self.rows {
            if r.mls.is_commit {
                r.mls.leaves = match trees {
                    Trees::Stated(m) => m.trees.get(&r.id).cloned(),
                    Trees::Unstated => None,
                };
            }
        }
        // one group's Commits per call (CC 5.1)
        let commits: BTreeSet<RowId> = self
            .commits
            .iter()
            .filter(|(_, g)| **g == group)
            .map(|(id, _)| *id)
            .collect();
        self.cr.presented().read_over(&self.rows, |c, spec| {
            f(c, spec, law, &parties, &obj, &commits)
        })
    }
}

/// **The current Commit head of a group** (`mls::commit_head`): `Empty`
/// where no Commit stands, `One`, or `Fork` of branches none of which a later
/// Commit decides; `Waits` (the least missing id) where none stands and one
/// waits on a row not held.
///
/// # Errors
/// [`MlsError`].
pub async fn commit_head<D>(
    dir: &D,
    room: &GroupId32,
    group: MlsGroup<'_>,
    trees: Trees<'_>,
) -> Result<CommitHead<RowId>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees)).await?;
    let gid = g.id_of(group);
    Ok(g.ask(gid, trees, |c, spec, law, who, obj, commits| {
        mls::commit_head(c, law, spec, who, obj, commits)
    }))
}

/// **Whether a Commit stands** (`mls::branch_standing`): a call key is
/// derived only from a standing branch.
///
/// # Errors
/// [`MlsError::Waiting`] where the Commit or a row it names is not held.
pub async fn branch_standing<D>(
    dir: &D,
    room: &GroupId32,
    commit: &RowId,
    trees: Trees<'_>,
) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees)).await?;
    // the group is the Commit's own (the one it states, else the chat group)
    let gid = g.group_of(commit).unwrap_or(g.chat);
    g.ask(gid, trees, |c, spec, law, who, obj, _| {
        mls::branch_standing(c, law, spec, who, obj, commit)
    })
    .map_err(|w| MlsError::Waiting(w.0))
}

/// **The leaves a Commit adds and removes** (`mls::commit_delta`): the device
/// keys, between the Commit it extends and it.
///
/// # Errors
/// [`MlsError::Waiting`] where the Commit is not a held Commit, or a head is
/// not held.
pub async fn commit_delta<D>(
    dir: &D,
    room: &GroupId32,
    commit: &RowId,
    trees: Trees<'_>,
) -> Result<Delta<Key>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees)).await?;
    // the group is the Commit's own (the one it states, else the chat group)
    let gid = g.group_of(commit).unwrap_or(g.chat);
    g.ask(gid, trees, |c, spec, law, who, obj, _| {
        mls::commit_delta(c, law, spec, who, obj, commit)
    })
    .map_err(|w| MlsError::Waiting(w.0))
}

/// **The standing Commits that spend a KeyPackage row**
/// (`mls::key_package_spent_by`): consume-once. Two standing Commits on one
/// KeyPackage are both named; none is picked.
///
/// # Errors
/// [`MlsError`].
pub async fn key_package_spent_by<D>(
    dir: &D,
    room: &GroupId32,
    package: &RowId,
    trees: Trees<'_>,
) -> Result<BTreeSet<RowId>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees)).await?;
    // The Kernel reads one group's Commits per call; a KeyPackage is spent by
    // a standing Commit of ANY group of its room, so each group held is asked
    // and the answers are joined (no Commit is picked).
    let groups: BTreeSet<[u8; 32]> = g.commits.values().copied().collect();
    let mut by: BTreeSet<RowId> = BTreeSet::new();
    for gid in groups {
        by.extend(g.ask(gid, trees, |c, spec, law, who, obj, commits| {
            mls::key_package_spent_by(c, law, spec, who, obj, commits, package)
        }));
    }
    Ok(by)
}

/// **Whether a KeyPackage row is spent** (`mls::key_package_spent`).
///
/// # Errors
/// [`MlsError`].
pub async fn key_package_spent<D>(
    dir: &D,
    room: &GroupId32,
    package: &RowId,
    trees: Trees<'_>,
) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    Ok(!key_package_spent_by(dir, room, package, trees)
        .await?
        .is_empty())
}

/// **The serve gate for a KeyPackage** (CC 5.1, consume-once): a SPENT
/// KeyPackage is not served. `Some(No)` where `row` is an `mls:key_package`
/// row a standing Commit of its room cites; `None` where `row` is no
/// KeyPackage, is one no standing Commit cites, or `trees` is
/// [`Trees::Unstated`] (a Commit with no tree does not stand, so nothing is
/// spent at a node with no MLS state). A KeyPackage whose room is not held,
/// or whose read waits, is not withheld here.
///
/// # Errors
/// [`MlsError`] where a read fails.
pub async fn spent_package_withheld<D>(
    dir: &D,
    row: &RowId,
    trees: Trees<'_>,
) -> Result<Option<MayReceive>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if matches!(trees, Trees::Unstated) {
        return Ok(None);
    }
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    if p.family != family_id(P_KEY_PACKAGE) {
        return Ok(None);
    }
    let Some(gid) = p
        .payload
        .as_ref()
        .and_then(|pl| {
            pl.get_text("community_id")
                .or_else(|| pl.get_text("family_id"))
        })
        .and_then(Value::as_text)
        .and_then(group_id32)
    else {
        return Ok(None);
    };
    match key_package_spent(dir, &gid, row, trees).await {
        Ok(true) => Ok(Some(MayReceive::No)),
        Ok(false) | Err(MlsError::Ask(_) | MlsError::Waiting(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// How one vouch reads at a row ([`leaf_vouches_at`]): the Kernel's
/// `mls::leaf_vouch_live`, asked at two instants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VouchStatus {
    /// Live at the row's own `asserted_at`.
    Live,
    /// Not live at the row's `asserted_at`, its stated `valid_until` is not
    /// after it, and the Kernel reads it live at `valid_until - 1`: ended by
    /// its term alone (CC 5.1 accepts a lapsed leaf's signature on exactly an
    /// Update that replaces it).
    Lapsed,
    /// Every other matching vouch: withdrawn, its device revoked, superseded,
    /// not yet valid, its member not seated.
    NotLive,
}

/// The suite a leaf vouch entry discloses on the pinned Verify (23.13), which
/// reads exactly `[leaf_key, room, 77]`. The MLS step reads it from the entry
/// once Verify's entry carries a suite (61517 is the second).
const ENTRY_SUITE: u16 = 77;

/// The widths a leaf key takes: 32 bytes (suite 77), 1984 bytes (suite 61517).
const LEAF_KEY_WIDTHS: [usize; 2] = [32, 1984];

/// One `mls:leaf_vouch` that names a leaf in a room, read at a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafVouchAt {
    /// The vouch row.
    pub vouch: RowId,
    /// Its signer: the device key.
    pub signer: Key,
    /// How it reads.
    pub status: VouchStatus,
    /// The suite its entry discloses (77 on the pinned Verify).
    pub suite: u16,
}

/// One leaf credential's vouch, as the credential carries it (CC pre17): the
/// vouch statement bytes and the opening (disclosure) bytes of the blinded
/// element that names the room. A vouch's room is read ONLY from here, never
/// from an opening this node happens to hold.
#[derive(Clone, Debug)]
pub struct PresentedVouch {
    /// The `mls:leaf_vouch` statement, without its disclosures.
    pub statement: Vec<u8>,
    /// The opening of the element `[leaf_key, room, 77]`.
    pub opening: Vec<u8>,
}

/// A presented vouch, read: its row, leaf key and room.
struct Credential {
    vouch: RowId,
    leaf_key: Vec<u8>,
    room: String,
}

/// Read every presented vouch (CC pre17): the statement must decode to a held
/// `mls:leaf_vouch`, the opening must open against that row's blinded digest
/// (`disclosure::open`, as `held_disclosures` checks) and decode via
/// `read_leaf_vouch_entry`. The first that cannot is an error naming it.
async fn read_presented<D>(
    dir: &D,
    presented: &[PresentedVouch],
) -> Result<Vec<Credential>, MlsError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::with_capacity(presented.len());
    for (index, p) in presented.iter().enumerate() {
        let bad = |vouch: Option<RowId>, why: &'static str| MlsError::PresentedVouch {
            index,
            vouch,
            why,
        };
        let Some(id) = RowId::of_statement(&p.statement) else {
            return Err(bad(None, "the statement does not decode"));
        };
        let Loaded::Row(row) = rows::load_row(dir, &id).await? else {
            return Err(bad(Some(id), "the vouch row is not held"));
        };
        if row.family != family_id(P_LEAF_VOUCH) {
            return Err(bad(Some(id), "the row is not an mls:leaf_vouch"));
        }
        let Some(payload) = row.payload.as_ref() else {
            return Err(bad(Some(id), "the vouch row has no payload"));
        };
        let opened = ciris_verify_core::edition2::disclosure::open(
            payload,
            &[Value::Bytes(p.opening.clone())],
        )
        .map_err(|_| {
            bad(
                Some(id),
                "the opening does not open against the vouch's digest",
            )
        })?;
        let Some(entry) = opened.first().and_then(|d| read_leaf_vouch_entry(&d.value)) else {
            return Err(bad(
                Some(id),
                "the opened entry is not [leaf_key, room, 77]",
            ));
        };
        out.push(Credential {
            vouch: id,
            leaf_key: entry.leaf_key.to_vec(),
            room: entry.room,
        });
    }
    Ok(out)
}

/// What a read is anchored at: a held row, or the draft of a Commit the
/// committer has not placed (its parents and its instant).
#[derive(Clone, Copy)]
enum Anchor<'a> {
    Row(&'a RowId),
    Draft { parents: &'a [RowId], at_ms: i64 },
}

impl Anchor<'_> {
    fn rows(&self) -> Vec<RowId> {
        match self {
            Anchor::Row(r) => vec![**r],
            Anchor::Draft { parents, .. } => parents.to_vec(),
        }
    }
}

/// A gather that waits names the row, whichever arm said so (never an
/// `MlsError::Ask(AskError::Waiting)`).
fn uniform_waiting(e: MlsError) -> MlsError {
    match e {
        MlsError::Ask(AskError::Waiting {
            lacks,
            not_presentable,
        }) => match lacks
            .iter()
            .min()
            .or_else(|| not_presentable.iter().map(|(r, _)| r).min())
        {
            Some(r) => MlsError::Waiting(*r),
            None => MlsError::Ask(AskError::Waiting {
                lacks,
                not_presentable,
            }),
        },
        other => other,
    }
}

/// The room gathered and concluded with the anchor's rows in it, each
/// presented vouch of THIS room given its room, and the credentials read.
async fn prepare<D>(
    dir: &D,
    room: &GroupId32,
    anchor: Anchor<'_>,
    presented: &[PresentedVouch],
) -> Result<(Gathered, Vec<Credential>), MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let group = group_text(room);
    let creds: Vec<Credential> = read_presented(dir, presented)
        .await?
        .into_iter()
        .filter(|c| c.room == group)
        .collect();
    let anchors = anchor.rows();
    // A read waits only on rows INSIDE its causal past: the room is presented
    // over the anchor's rows and the presented vouches alone (each with its
    // past), never over every Commit of the room, so a stalled Commit on
    // another line (a hostile `prev` nobody holds) touches no answer.
    let mut want: Vec<RowId> = anchors.clone();
    want.extend(creds.iter().map(|c| c.vouch));
    want.sort();
    want.dedup();
    let mut g = gather_rows(dir, room, want)
        .await
        .map_err(uniform_waiting)?;
    for a in &anchors {
        if !g.rows.iter().any(|r| r.id == *a) {
            let lacks = g.cr.presented().stalled_lacks(a);
            return Err(MlsError::Waiting(
                lacks.and_then(|l| l.into_iter().min()).unwrap_or(*a),
            ));
        }
    }
    let obj = Obj::Row(g.cr.room());
    for c in &creds {
        match g.rows.iter_mut().find(|r| r.id == c.vouch) {
            Some(r) if r.mls.is_leaf_vouch => r.mls.room = Some(obj.clone()),
            _ => {
                let index = presented
                    .iter()
                    .position(|p| RowId::of_statement(&p.statement) == Some(c.vouch))
                    .unwrap_or(0);
                return Err(MlsError::PresentedVouch {
                    index,
                    vouch: Some(c.vouch),
                    why: "the vouch row is not presentable with the room's rows",
                });
            }
        }
    }
    Ok((g, creds))
}

/// The seat side `anchor` reads (CC 5.1, 2.4.1.1): the concluded rows in the
/// anchor's past (the row itself, or the union of the parents' pasts and the
/// parents), the key records beside the cut, and no withdrawal that is not
/// placed at this room's scope (read from the withdrawal row's own placement;
/// Kernel 0.6.22 matches a withdrawal to its vouch by target only).
fn seat_side(
    c: &Concluded<'_, PRow>,
    anchor: Anchor<'_>,
    group: &str,
) -> Option<(Vec<usize>, i64)> {
    let (idx, t): (Vec<usize>, i64) = match anchor {
        Anchor::Row(at) => {
            let i = c.g.idx(at)?;
            (vec![i], c.g.row(i).asserted_at_ms)
        }
        Anchor::Draft { parents, at_ms } => (
            parents
                .iter()
                .map(|p| c.g.idx(p))
                .collect::<Option<Vec<_>>>()?,
            at_ms,
        ),
    };
    let base = c
        .cs()
        .iter()
        .copied()
        .filter(|&q| {
            let r = c.g.row(q);
            (idx.iter().any(|&a| q == a || c.g.in_past(q, a)) || r.key.record.is_some())
                && (r.mls.withdraws.is_none() || same_group(r, group))
        })
        .collect();
    Some((base, t))
}

/// **The vouches of a leaf key in a room, read at the held row `at`** (CC
/// 5.1, Kernel `mls::leaf_vouch_live`): each PRESENTED vouch (the leaf
/// credentials of the tree) whose opened entry names this leaf key and room,
/// with its [`VouchStatus`], sorted by vouch row id. None is picked.
///
/// CC pre17: a vouch's room comes ONLY from the presented credentials; an
/// opening held elsewhere gives no room. CC 5.1: a Commit does not name
/// vouches; the vouches are read as held, the seat side in `at`'s past (the
/// Kernel's `members_for_commit` reading). CC M11'': the VOUCH is read as
/// held, its END in `at`'s causal past: a withdrawal (a `withdraws` row
/// PLACED AT THIS ROOM'S SCOPE, which persist checks itself) or a later vouch
/// that replaces it; an end binds a Commit only where it is in that Commit's
/// past (CC 2.4.1.1). The seat side is "who is seated, the removals
/// concluded, the device revocations": a device revocation counts only where
/// it is in `at`'s past (key records are read beside the cut, as
/// `SeatReading` reads them). Device ends are read in `at`'s past (Kernel
/// 0.6.19 `members_for_commit`); CC M10.5's held-end reading is adopted at the
/// Kernel 0.6.20 pin, through `seat::author_person_at`.
///
/// The instant is `at`'s own `asserted_at` (no caller clock). A `Lapsed`
/// vouch is the Kernel's own answer at `valid_until - 1`, never a
/// persist-side liveness.
///
/// # Errors
/// [`MlsError::LeafKeyWidth`] for a leaf key of neither width;
/// [`MlsError::PresentedVouch`] naming a presented vouch persist cannot read;
/// [`MlsError::Waiting`] (the row named) where `at`, or a row its past
/// names, is not held; [`MlsError`].
pub async fn leaf_vouches_at<D>(
    dir: &D,
    room: &GroupId32,
    leaf_key: &[u8],
    at: &RowId,
    presented: &[PresentedVouch],
) -> Result<Vec<LeafVouchAt>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if !LEAF_KEY_WIDTHS.contains(&leaf_key.len()) {
        return Err(MlsError::LeafKeyWidth(leaf_key.len()));
    }
    let anchor = Anchor::Row(at);
    let (mut g, creds) = prepare(dir, room, anchor, presented).await?;
    let group = group_text(room);
    let named: BTreeSet<RowId> = creds
        .iter()
        .filter(|c| c.leaf_key == leaf_key)
        .map(|c| c.vouch)
        .collect();
    let chat = g.chat;
    let out = g.ask(chat, Trees::Unstated, |c, spec, law, who, obj, _| {
        let (base, t) = seat_side(c, anchor, &group)?;
        let mut found = Vec::new();
        // each vouch is read as held: added to the past alone, so no other
        // vouch outside the past ends it
        for &v in c.cs().iter().filter(|&&q| named.contains(&c.g.row(q).id)) {
            let r = c.g.row(v);
            let rows: Vec<&PRow> = base
                .iter()
                .copied()
                .chain((!base.contains(&v)).then_some(v))
                .map(|q| c.g.row(q))
                .collect();
            let sub = Concluded::with(Graph::new(rows.iter().copied()), None);
            let live_at = |inst: i64| {
                mls::leaf_vouch_live(&sub, law, spec, who, obj, &r.signer, &inst).contains(&r.id)
            };
            let status = if live_at(t) {
                VouchStatus::Live
            } else if r.mls.until.is_some_and(|u| u <= t && live_at(u - 1)) {
                VouchStatus::Lapsed
            } else {
                VouchStatus::NotLive
            };
            found.push(LeafVouchAt {
                vouch: r.id,
                signer: r.signer.clone(),
                status,
                suite: ENTRY_SUITE,
            });
        }
        Some(found)
    });
    let mut out = out.ok_or(MlsError::Waiting(*at))?;
    out.sort_by_key(|v| v.vouch);
    Ok(out)
}

/// Why a vouch is at its end ([`mls_vouch_ends`]; CC pre17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VouchEndHow {
    /// An admitted withdrawal of it, placed at the room's scope, is in the
    /// anchor's causal past.
    Withdrawn,
    /// Its term is over at the anchor's instant (`valid_until <= t`).
    Lapsed,
}

/// One presented vouch of a room that is at its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchEnd {
    /// The vouch row.
    pub vouch: RowId,
    /// The leaf key its opened entry names (32 or 1984 bytes).
    pub leaf_key: Vec<u8>,
    /// Its signer: the device key.
    pub signer: Key,
    /// Why it is at its end. `Withdrawn` wins where both hold.
    pub how: VouchEndHow,
}

/// The ends of the presented vouches of `room` at an anchor: ONE gather, one
/// pass, every leaf (CC pre17, the committer's duty: a Commit stands only where
/// every leaf has a vouch in force at its instant). An end is a withdrawal in
/// the anchor's causal past, never one merely held, placed at this room's
/// scope (read from its own placement), as the Kernel admits it
/// (`withdraws::admits`: the withdrawal is read by the Kernel's
/// `leaf_vouch_live` with and without the withdrawal rows at the term's
/// start), or a term that is over at the anchor's instant. Nothing is
/// classified as replaced. A vouch that is not live for another reason
/// (device revoked, member not seated, not yet valid) is not an end of either
/// kind and is not reported.
async fn vouch_ends_over<D>(
    dir: &D,
    room: &GroupId32,
    anchor: Anchor<'_>,
    presented: &[PresentedVouch],
) -> Result<Vec<VouchEnd>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let (mut g, creds) = prepare(dir, room, anchor, presented).await?;
    let group = group_text(room);
    let leaf_of: BTreeMap<RowId, Vec<u8>> = creds
        .iter()
        .map(|c| (c.vouch, c.leaf_key.clone()))
        .collect();
    let chat = g.chat;
    let out = g.ask(chat, Trees::Unstated, |c, spec, law, who, obj, _| {
        let (base, t) = seat_side(c, anchor, &group)?;
        let mut found = Vec::new();
        for &v in c
            .cs()
            .iter()
            .filter(|&&q| leaf_of.contains_key(&c.g.row(q).id))
        {
            let r = c.g.row(v);
            let with: Vec<&PRow> = base
                .iter()
                .copied()
                .chain((!base.contains(&v)).then_some(v))
                .map(|q| c.g.row(q))
                .collect();
            let without: Vec<&PRow> = with
                .iter()
                .copied()
                .filter(|x| x.mls.withdraws.is_none())
                .collect();
            let live = |rows: &[&PRow], inst: i64| {
                let sub = Concluded::with(Graph::new(rows.iter().copied()), None);
                mls::leaf_vouch_live(&sub, law, spec, who, obj, &r.signer, &inst).contains(&r.id)
            };
            // withdrawn: live at the term's start but for an admitted withdrawal
            let how = if r
                .mls
                .from
                .is_some_and(|f| live(&without, f) && !live(&with, f))
            {
                Some(VouchEndHow::Withdrawn)
            } else if r.mls.until.is_some_and(|u| u <= t) {
                Some(VouchEndHow::Lapsed)
            } else {
                None
            };
            if let Some(how) = how {
                found.push(VouchEnd {
                    vouch: r.id,
                    leaf_key: leaf_of[&r.id].clone(),
                    signer: r.signer.clone(),
                    how,
                });
            }
        }
        Some(found)
    });
    let mut out = out.ok_or_else(|| match anchor {
        Anchor::Row(a) => MlsError::Waiting(*a),
        Anchor::Draft { parents, .. } => {
            MlsError::Waiting(parents.first().copied().unwrap_or(RowId([0; 32])))
        }
    })?;
    out.sort_by_key(|v| v.vouch);
    Ok(out)
}

/// **The ends of the presented vouches of `room` at the held row `at`**: see
/// [`vouch_ends_over`]. Sorted by vouch row id.
///
/// # Errors
/// [`MlsError::PresentedVouch`] naming a presented vouch persist cannot read;
/// [`MlsError::Waiting`] (the row named) where `at`, or a row its past names,
/// is not held; [`MlsError`].
pub async fn mls_vouch_ends<D>(
    dir: &D,
    room: &GroupId32,
    at: &RowId,
    presented: &[PresentedVouch],
) -> Result<Vec<VouchEnd>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    vouch_ends_over(dir, room, Anchor::Row(at), presented).await
}

/// **The ends a Commit not yet placed would stand over** (CC pre17, the
/// committer's duty): [`mls_vouch_ends`] through the SAME fold, for a virtual
/// row naming `parents` (the KeyPackages it spends, its `prev` and
/// `further_prev`, the withdrawals it cites) at `at_ms`. Its past is the union
/// of the parents' causal pasts and the parents themselves.
///
/// # Errors
/// As [`mls_vouch_ends`]; [`MlsError::Waiting`] where a parent is not held.
pub async fn mls_vouch_ends_draft<D>(
    dir: &D,
    room: &GroupId32,
    parents: &[RowId],
    at_ms: i64,
    presented: &[PresentedVouch],
) -> Result<Vec<VouchEnd>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    vouch_ends_over(dir, room, Anchor::Draft { parents, at_ms }, presented).await
}
