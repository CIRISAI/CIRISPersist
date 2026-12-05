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
//! A room has its chat group and one MLS group per call, each at a
//! generation (CC M5′). A Commit states `mls = {gen, suite}` and, on a call
//! group's, `call`; its group id is DERIVED from them (Verify's
//! `mls_group_id(room, gen)`, `mls_call_group_id(room, call, gen)`; no
//! `group` member). A Commit stating no `mls` has no group and does not
//! stand. The Kernel's readings take one group's Commits per call, so the
//! Commits are gathered by group ([`MlsGroup`]): the head is asked of a named
//! group, a Commit's standing and delta of its own group, and a KeyPackage's
//! spending of every group.
//!
//! # The reader's own devices
//!
//! The standing reads are the Kernel's `_from` forms with `me`: ALL the
//! reader node's device keys, in ONE call (a deciding Commit whose branches
//! reach two keys' starts stands only under the union). A node holding no
//! counting Welcome reads exactly the plain form.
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
use crate::present::mls::{derive, P_COMMIT, P_KEY_PACKAGE, P_LEAF_VOUCH, P_WELCOME};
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
    Disclosure(Box<DisclosureError>),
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
    /// The device already has a withdrawal of a leaf vouch in this room that
    /// no Commit it reads has cited (CC 5.1: at most one unanswered per
    /// group). The row id is that withdrawal. Token `mls_withdrawal_unanswered`.
    #[error(
        "mls_withdrawal_unanswered: the device's withdrawal {0:?} is not yet cited by a Commit"
    )]
    WithdrawalUnanswered(RowId),
    /// A draft was refused (the producer's `InvalidArgument` text).
    #[error("mls: draft: {0}")]
    Draft(String),
}

/// The token of [`MlsError::WithdrawalUnanswered`].
pub const WITHDRAWAL_UNANSWERED: &str = "mls_withdrawal_unanswered";

impl From<DisclosureError> for MlsError {
    fn from(e: DisclosureError) -> Self {
        Self::Disclosure(Box::new(e))
    }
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
/// group and one group per call, each at a generation. A Commit's group is
/// derived from its `mls.gen` and, on a call group's, its `call`. The
/// Kernel's Commit readings take ONE group's Commits per call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsGroup<'a> {
    /// The room's chat group at this generation: the Commits stating
    /// `mls.gen` equal and no `call` (Verify's `mls_group_id(room, gen)`).
    Chat {
        /// The group generation.
        gen: u64,
    },
    /// The group with this MLS group id (a call group, or a chat group named
    /// by its id).
    Of(&'a [u8; 32]),
}

/// The MLS group id a Commit row's `mls` and `call` derive, in `room`
/// (Verify's `mls_group_id` / `mls_call_group_id`); `None` where it states no
/// `mls`. A lookup: persist reads no MLS byte and does not check the member
/// against the message (that check is the MLS-parsing node's).
fn commit_group(room: &str, row: &PRow) -> Option<[u8; 32]> {
    let gen = row.mls.commit_mls?.gen;
    match row.mls.call {
        Some(call) => ciris_verify_core::edition2::room::mls_call_group_id(room, &call, gen),
        None => ciris_verify_core::edition2::room::mls_group_id(room, gen),
    }
    .ok()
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
    /// Every Commit placed at the room that states an `mls`, with the MLS
    /// group id its `mls.gen` (and `call`) derive.
    commits: BTreeMap<RowId, [u8; 32]>,
    /// The room, as text (the derivation's input).
    room_text: String,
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
    // The Welcomes of this room's Commits: a reader's START is read from a
    // Welcome naming one of its keys (CC 5.1; the Kernel's `welcome_starts`),
    // so the Welcome rows are in the set the reading is given. The Kernel
    // decides which of them counts.
    let fw = family_id(P_WELCOME);
    let commit_ids: BTreeSet<RowId> = want.iter().copied().collect();
    for (id, r) in &scan.rows {
        if r.family == fw {
            if let Loaded::Row(mut p) = rows::load_row(dir, id).await? {
                derive(&mut p);
                if p.mls.is_welcome
                    && p.mls
                        .welcome_commit
                        .is_some_and(|c| commit_ids.contains(&c))
                {
                    want.push(*id);
                }
            }
        }
    }
    want.extend(extra.iter().copied());
    want.sort_unstable();
    want.dedup();
    let cr = seats::concluded_room_with(dir, room, want).await?;
    let mut rows: Vec<PRow> = cr.presented().rows().to_vec();
    for r in &mut rows {
        derive(r);
    }
    let commits = rows
        .iter()
        .filter(|r| r.mls.is_commit && same_group(r, &group))
        .filter_map(|r| commit_group(&group, r).map(|g| (r.id, g)))
        .collect();
    Ok(Gathered {
        cr,
        rows,
        commits,
        room_text: group,
    })
}

/// [`gather`] with the room of each PRESENTED vouch read from the
/// disclosures this node holds.
async fn gather_with_vouches<D>(
    dir: &D,
    room: &GroupId32,
    presented: &BTreeSet<RowId>,
    extra: &[RowId],
) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather(dir, room, extra).await?;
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
    fn id_of(&self, group: MlsGroup<'_>) -> Result<[u8; 32], MlsError> {
        match group {
            MlsGroup::Chat { gen } => {
                ciris_verify_core::edition2::room::mls_group_id(&self.room_text, gen)
                    .map_err(|_| MlsError::NotRow("the room's MLS group id is not derivable"))
            }
            MlsGroup::Of(g) => Ok(*g),
        }
    }

    /// The group a held Commit of this room is of.
    fn group_of(&self, commit: &RowId) -> Option<[u8; 32]> {
        self.commits.get(commit).copied()
    }

    fn ask<T>(
        &mut self,
        group: Option<[u8; 32]>,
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
            .filter(|(_, g)| group.is_none_or(|w| **g == w))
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
    me: &[Key],
    group: MlsGroup<'_>,
    trees: Trees<'_>,
) -> Result<CommitHead<RowId>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees), &[]).await?;
    let gid = g.id_of(group)?;
    Ok(g.ask(Some(gid), trees, |c, spec, law, who, obj, commits| {
        mls::commit_head_from(c, law, spec, who, obj, me, commits)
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
    me: &[Key],
    commit: &RowId,
    trees: Trees<'_>,
) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees), &[]).await?;
    // the group is the Commit's own, derived from its `mls` (and `call`)
    let gid = g.group_of(commit).unwrap_or([0; 32]);
    g.ask(Some(gid), trees, |c, spec, law, who, obj, _| {
        mls::branch_standing_from(c, law, spec, who, obj, me, commit)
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
    me: &[Key],
    commit: &RowId,
    trees: Trees<'_>,
) -> Result<Delta<Key>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees), &[]).await?;
    // the group is the Commit's own, derived from its `mls` (and `call`)
    let gid = g.group_of(commit).unwrap_or([0; 32]);
    g.ask(Some(gid), trees, |c, spec, law, who, obj, _| {
        mls::commit_delta_from(c, law, spec, who, obj, me, commit)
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
    let mut g = gather_with_vouches(dir, room, &presented_of(trees), &[]).await?;
    // The Kernel reads one group's Commits per call; a KeyPackage is spent by
    // a standing Commit of ANY group of its room, so each group held is asked
    // and the answers are joined (no Commit is picked).
    let groups: BTreeSet<[u8; 32]> = g.commits.values().copied().collect();
    let mut by: BTreeSet<RowId> = BTreeSet::new();
    for gid in groups {
        by.extend(g.ask(Some(gid), trees, |c, spec, law, who, obj, commits| {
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

/// **The serve gate for a KeyPackage** (CC 5.1, consume-once; CC M12): the
/// Kernel's `mls::key_package_served`, called, never decided here. `Some(No)`
/// where `row` is an `mls:key_package` row the Kernel does not serve: a SPENT
/// one (a standing Commit of its room cites it, under its suite), or a
/// last-resort one while another KeyPackage the same device signed for the
/// room is unspent. `None` where `row` is no KeyPackage (nothing here to
/// withhold), or the Kernel serves it, or its room is not held or its read
/// waits (not withheld here). Over [`Trees::Unstated`] no Commit stands, so a
/// plain KeyPackage is served, and a last-resort one is served only while the
/// device has no other KeyPackage for the room.
///
/// # Errors
/// [`MlsError`] where a read fails.
pub async fn withheld_package<D>(
    dir: &D,
    row: &RowId,
    trees: Trees<'_>,
) -> Result<Option<MayReceive>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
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
    match key_package_served(dir, &gid, row, trees).await {
        Ok(false) => Ok(Some(MayReceive::No)),
        Ok(true) | Err(MlsError::Ask(_) | MlsError::Waiting(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// **Whether a KeyPackage row is served** (Kernel `mls::key_package_served`):
/// unspent, or `last_resort` with no other KeyPackage of the same device
/// unspent among the room's Commits (every group of the room).
///
/// # Errors
/// [`MlsError`].
pub async fn key_package_served<D>(
    dir: &D,
    room: &GroupId32,
    package: &RowId,
    trees: Trees<'_>,
) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees), &[]).await?;
    let commits: Vec<RowId> = g.commits.keys().copied().collect();
    Ok(g.ask(None, trees, |c, spec, law, who, obj, _| {
        mls::key_package_served(c, law, spec, who, obj, &commits, package)
    }))
}

/// **Whether a Welcome counts** (Kernel `mls::welcome_counts`): the Commit it
/// cites stands on its own tree, its signer is the Commit's, the Commit cites
/// a KeyPackage the joiner signed, the joiner is seated at the head the
/// Commit names and, under suite 61517, the Commit names its tree. Read at
/// read time: a Welcome that arrives before its Commit WAITS on it
/// ([`MlsError::Waiting`]), never counts and never fails.
///
/// The Commit's own tree must be stated ([`Trees::Stated`]): persist reads no
/// MLS byte, and a Commit with no tree stands on nothing.
///
/// # Errors
/// [`MlsError::Waiting`] where the Welcome or a row it needs is not held;
/// [`MlsError::NotRow`] where `welcome` is no Welcome naming a held Commit
/// of a room.
pub async fn welcome_counts<D>(dir: &D, welcome: &RowId, trees: Trees<'_>) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(mut w) = rows::load_row(dir, welcome).await? else {
        return Err(MlsError::Waiting(*welcome));
    };
    derive(&mut w);
    if !w.mls.is_welcome {
        return Err(MlsError::NotRow("not an mls:welcome row"));
    }
    let Some(commit) = w.mls.welcome_commit else {
        return Ok(false);
    };
    let Loaded::Row(c) = rows::load_row(dir, &commit).await? else {
        return Err(MlsError::Waiting(commit));
    };
    let Some(room) = c
        .payload
        .as_ref()
        .and_then(|pl| {
            pl.get_text("community_id")
                .or_else(|| pl.get_text("family_id"))
        })
        .and_then(Value::as_text)
        .and_then(group_id32)
    else {
        return Err(MlsError::NotRow("the cited Commit names no room"));
    };
    let mut g = match gather_with_vouches(dir, &room, &presented_of(trees), &[*welcome]).await {
        Err(MlsError::Ask(AskError::Waiting { lacks, .. })) if lacks.contains(welcome) => {
            return Err(MlsError::Waiting(*welcome));
        }
        other => other?,
    };
    g.ask(None, trees, |c, spec, law, who, obj, _| {
        mls::welcome_counts(c, law, spec, who, obj, welcome)
    })
    .map_err(|w| MlsError::Waiting(w.0))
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
    let out = g.ask(None, Trees::Unstated, |c, spec, law, who, obj, _| {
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

// ── the device's withdrawals of its leaf vouches (CC 5.1) ──────────────────

/// A held `withdraws` of an `mls:leaf_vouch`, at the room's scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchWithdrawal {
    /// The withdrawal row.
    pub id: RowId,
    /// The vouch row it withdraws.
    pub vouch: RowId,
    /// The vouch's member: its `author`, the device whose leaf it is.
    pub member: Key,
    /// The key that signed the withdrawal.
    pub signer: Key,
    /// Its `asserted_at`, POSIX ms.
    pub asserted_at_ms: i64,
}

/// The room's withdrawals of leaf vouches that no held Commit of the room
/// cites, oldest first (`asserted_at`, then id).
fn uncited(g: &Gathered) -> Vec<VouchWithdrawal> {
    let vouches: BTreeMap<RowId, &PRow> = g
        .rows
        .iter()
        .filter(|r| r.mls.is_leaf_vouch)
        .map(|r| (r.id, r))
        .collect();
    let cited: BTreeSet<RowId> = g
        .rows
        .iter()
        .filter(|r| r.mls.is_commit && g.commits.contains_key(&r.id))
        .flat_map(|r| r.mls.cites.iter().copied())
        .collect();
    let mut out: Vec<VouchWithdrawal> = g
        .rows
        .iter()
        .filter(|r| same_group(r, &g.room_text) && !cited.contains(&r.id))
        .filter_map(|r| {
            let v = r.mls.withdraws?;
            let member = vouches.get(&v)?.mls.member.clone()?;
            // A withdrawal ends a vouch only for the device whose leaf it is:
            // the door admits another signer's `withdraws` (Verify gives it
            // no signer rule), and it ends nothing, so it is not owed a cite.
            if r.signer != member {
                return None;
            }
            Some(VouchWithdrawal {
                id: r.id,
                vouch: v,
                member,
                signer: r.signer.clone(),
                asserted_at_ms: r.asserted_at_ms,
            })
        })
        .collect();
    out.sort_by_key(|a| (a.asserted_at_ms, a.id));
    out
}

/// **The withdrawals a committer has yet to cite** (CC 5.1): the room's
/// held withdrawals of leaf vouches that no Commit this node holds in the
/// room has cited, where the vouch is of a device in the group's tree (the
/// stated leaves of the group's tip Commits) or of a
/// device in `adds` (about to be Added). Oldest first: the order a Commit
/// names them in, and the one to leave the rest of for the next Commit.
/// A withdrawal signed by any key but the vouch's own device, or placed at
/// another room's scope, is not listed: it ends nothing. The tree is read
/// from the Commit graph's TIPS (their stated trees), never from the Kernel's
/// standing: a withdrawn vouch is exactly what makes a Commit stop standing,
/// and the withdrawal is what this read looks for.
///
/// # Errors
/// [`MlsError`].
pub async fn uncited_withdrawals<D>(
    dir: &D,
    room: &GroupId32,
    adds: &[Key],
    group: MlsGroup<'_>,
    trees: Trees<'_>,
) -> Result<Vec<VouchWithdrawal>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let g = gather_with_vouches(dir, room, &presented_of(trees), &[]).await?;
    let gid = g.id_of(group)?;
    // The tree a committer is on: the stated trees of the group's TIP
    // Commits (those no other Commit of the group names as `prev` or
    // `further_prev`). Read from the Commit graph, never from the Kernel's
    // standing: a withdrawn vouch is exactly what makes a tree stop standing,
    // and the withdrawal is what this read is looking for.
    let in_group: Vec<&PRow> = g
        .rows
        .iter()
        .filter(|r| r.mls.is_commit && g.commits.get(&r.id) == Some(&gid))
        .collect();
    let named: BTreeSet<RowId> = in_group
        .iter()
        .flat_map(|r| r.mls.prev.iter().chain(r.mls.further_prev.iter()).copied())
        .collect();
    let mut leaves: BTreeSet<Key> = adds.iter().cloned().collect();
    if let Trees::Stated(m) = trees {
        for r in in_group.iter().filter(|r| !named.contains(&r.id)) {
            leaves.extend(m.trees.get(&r.id).into_iter().flatten().cloned());
        }
    }
    Ok(uncited(&g)
        .into_iter()
        .filter(|w| leaves.contains(&w.member))
        .collect())
}

/// The withdrawals `device` signed in the room that no Commit has cited,
/// oldest first: its UNANSWERED ones (CC 5.1: at most one).
///
/// # Errors
/// [`MlsError`].
pub async fn unanswered_withdrawals<D>(
    dir: &D,
    room: &GroupId32,
    device: &Key,
) -> Result<Vec<VouchWithdrawal>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let g = gather_with_vouches(dir, room, &BTreeSet::new(), &[]).await?;
    Ok(uncited(&g)
        .into_iter()
        .filter(|w| &w.signer == device)
        .collect())
}

/// **The starts of the reader holding `me`** (CC 5.1; the Kernel's
/// `mls::welcome_starts`): the Commits cited by a held Welcome for one of its
/// keys that counts, and for which a joiner, asked or acknowledged start
/// holds. Empty where `me` holds no such Welcome.
///
/// # Errors
/// [`MlsError`].
pub async fn welcome_starts<D>(
    dir: &D,
    room: &GroupId32,
    me: &[Key],
    trees: Trees<'_>,
) -> Result<BTreeSet<RowId>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room, &presented_of(trees), &[]).await?;
    Ok(g.ask(None, trees, |c, spec, law, who, obj, _| {
        mls::welcome_starts(c, law, spec, who, obj, me)
    }))
}
