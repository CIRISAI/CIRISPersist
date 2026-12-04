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
    leaf: Option<&[u8; 32]>,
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
                .is_some_and(|e| e.room == room && leaf.is_none_or(|k| e.leaf_key == *k))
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

/// One `mls:leaf_vouch` that names a leaf in a room, read at a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafVouchAt {
    /// The vouch row.
    pub vouch: RowId,
    /// Its signer: the device key.
    pub signer: Key,
    /// How it reads.
    pub status: VouchStatus,
}

/// **The vouches of a leaf key in a room, read at the held row `at`** (CC
/// 5.1, Kernel `mls::leaf_vouch_live`): every held `mls:leaf_vouch` whose HELD
/// disclosure `[leaf_key, room, 77]` names this leaf key and room, each with
/// its [`VouchStatus`], sorted by vouch row id. None is picked.
///
/// CC 5.1: a Commit does not name vouches; the vouches are read as held, the
/// seat side in `at`'s past (the Kernel's `members_for_commit` reading). The
/// seat side is "who is seated, the removals concluded, the device
/// revocations": a device revocation counts only where it is in `at`'s past
/// (key records are read beside the cut, as `SeatReading` reads them). Device
/// ends are read in `at`'s past (Kernel 0.6.19 `members_for_commit`); CC
/// M10.5's held-end reading is adopted at the Kernel 0.6.20 pin, through
/// `seat::author_person_at`.
///
/// The instant is `at`'s own `asserted_at` (no caller clock). The seat side
/// (the member seated, the device a live key of it, a device revocation) is
/// read over `at`'s concluded past and the key records; the vouches and their
/// withdrawals are those HELD, as the Kernel's `members_for_commit` reads them
/// (CC 5.1: a Commit names no vouch). A `Lapsed` vouch is the Kernel's own
/// answer at `valid_until - 1`, never a persist-side liveness.
///
/// # Errors
/// [`MlsError::Waiting`] where `at` is not held; [`MlsError`].
pub async fn leaf_vouches_at<D>(
    dir: &D,
    room: &GroupId32,
    leaf_key: &[u8; 32],
    at: &RowId,
) -> Result<Vec<LeafVouchAt>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = match gather(dir, room, std::slice::from_ref(at)).await {
        Err(MlsError::Ask(AskError::Waiting { lacks, .. })) if lacks.contains(at) => {
            return Err(MlsError::Waiting(*at));
        }
        other => other?,
    };
    if !g.rows.iter().any(|r| r.id == *at) {
        return Err(MlsError::Waiting(*at));
    }
    let group = group_text(room);
    let obj = Obj::Row(g.cr.room());
    let mut named: BTreeSet<RowId> = BTreeSet::new();
    for r in &mut g.rows {
        if r.mls.is_leaf_vouch && vouch_names(dir, r, &group, Some(leaf_key)).await? {
            r.mls.room = Some(obj.clone());
            named.insert(r.id);
        }
    }
    let chat = g.chat;
    let out = g.ask(chat, Trees::Unstated, |c, spec, law, who, obj, _| {
        let i = c.g.idx(at)?;
        let t = c.g.row(i).asserted_at_ms;
        // `at`'s concluded past, the key lane, and the held vouches with their
        // withdrawals.
        let rows: Vec<&PRow> = c
            .cs()
            .iter()
            .copied()
            .filter(|&q| {
                let r = c.g.row(q);
                q == i
                    || c.g.in_past(q, i)
                    || r.key.record.is_some()
                    || r.mls.is_leaf_vouch
                    || r.mls.withdraws.is_some()
            })
            .map(|q| c.g.row(q))
            .collect();
        let sub = Concluded::with(Graph::new(rows.iter().copied()), None);
        let mut found = Vec::new();
        for r in rows.iter().filter(|r| named.contains(&r.id)) {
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
            });
        }
        Some(found)
    });
    let mut out = out.ok_or(MlsError::Waiting(*at))?;
    out.sort_by_key(|v| v.vouch);
    Ok(out)
}
