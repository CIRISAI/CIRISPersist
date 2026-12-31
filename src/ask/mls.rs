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

use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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
    /// The device already has a withdrawal of a leaf vouch in this room that
    /// no Commit it reads has cited (CC 5.1: at most one unanswered; read
    /// here per room, a cite from a Commit of any of its groups answering). The row id is that withdrawal. Token `mls_withdrawal_unanswered`.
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

/// What [`gather_rows`] builds and keeps: a question sets the trees and the rooms
/// of the vouches it presents on a copy of the rows.
struct Made {
    cr: Arc<seats::ConcludedRoom>,
    rows: Vec<PRow>,
    commits: Arc<BTreeMap<RowId, [u8; 32]>>,
}

/// The room, concluded with its MLS rows presented.
struct Gathered {
    cr: Arc<seats::ConcludedRoom>,
    rows: Vec<PRow>,
    /// Every Commit placed at the room that states an `mls`, with the MLS
    /// group id its `mls.gen` (and `call`) derive.
    commits: Arc<BTreeMap<RowId, [u8; 32]>>,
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
    leaf: Option<&[u8]>,
) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(payload) = row.payload.as_ref() else {
        return Ok(false);
    };
    let set = held_disclosures(dir, &row.id, payload).await?;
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

/// Whether `r` takes back another row.
fn is_withdrawal(r: &PRow) -> bool {
    matches!(r.row_type.as_str(), "withdraws" | "recants")
}

/// The room's rows. A leaf vouch is gathered only where it is one the caller
/// presents or one a held disclosure places at THIS room.
///
/// v63.6.1 (CIRISServer#1143) — over the store's kept state: a row loaded once
/// is not read, hashed and decoded again for the next question. One admission to
/// a call asks many, each over every MLS row held.
async fn gather<D>(
    dir: &D,
    room: &GroupId32,
    presented: &BTreeSet<RowId>,
    extra: &[RowId],
) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    rows::held(dir, Box::pin(gather_read(dir, room, presented, extra))).await
}

async fn gather_read<D>(
    dir: &D,
    room: &GroupId32,
    presented: &BTreeSet<RowId>,
    extra: &[RowId],
) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let group = group_text(room);
    let scan = Scan::shared(dir).await?;
    let (fc, fk, fv) = (
        family_id(P_COMMIT),
        family_id(P_KEY_PACKAGE),
        family_id(P_LEAF_VOUCH),
    );
    // Anybody can place a row at a room. What is found here is read as found, never as asked
    // for: a row of somebody without a seat that names a row nobody has holds nobody up. Asked
    // for are the vouches the caller presents, and `extra`.
    let mut want: Vec<RowId> = Vec::new();
    let mut asked: Vec<RowId> = extra.to_vec();
    for (id, r) in &scan.rows {
        if r.family == fv {
            // v62.8.0: found by the family scan, so a row no statement of
            // which is proven is no voice and is left out. A vouch of another
            // room is no row of this reading.
            match rows::load_row(dir, id).await? {
                Loaded::Unproven { .. } => {}
                Loaded::Row(p) => {
                    // The withdrawal of a vouch is in the vouch's family and has
                    // no disclosure of its own: its placement says the room.
                    let here = if is_withdrawal(&p) {
                        same_group(&p, &group)
                    } else {
                        vouch_names_room(dir, &p, &group).await?
                    };
                    if presented.contains(id) {
                        asked.push(*id);
                    } else if here {
                        want.push(*id);
                    }
                }
                _ if presented.contains(id) => asked.push(*id),
                _ => {}
            }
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
    let commit_ids: BTreeSet<RowId> = want.iter().chain(&asked).copied().collect();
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
    gather_rows(dir, room, asked, want).await
}

/// The room concluded over exactly `want` and `found` (and their pasts), as [`gather`]
/// presents it. It waits for every row of `want`; of `found`, for a member's alone
/// ([`seats::concluded_room_over`]).
async fn gather_rows<D>(
    dir: &D,
    room: &GroupId32,
    mut want: Vec<RowId>,
    mut found: Vec<RowId>,
) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + ?Sized,
{
    let group = group_text(room);
    want.sort_unstable();
    want.dedup();
    found.retain(|i| want.binary_search(i).is_err());
    found.sort_unstable();
    found.dedup();
    // v63.6.1 (CIRISServer#1143) — one admission asks a dozen questions over the
    // same rows: the room is concluded for the first and kept until the store
    // changes. The rows asked for are the whole of what this rests on beside it.
    let mut key = Sha256::new();
    key.update(b"ask::mls::gather_rows");
    key.update(group.as_bytes());
    for ids in [&want, &found] {
        key.update((ids.len() as u64).to_be_bytes());
        for id in ids {
            key.update(id.0);
        }
    }
    let key: [u8; 32] = key.finalize().into();
    let made = match rows::made_here::<Made>(&key) {
        Some(m) => m,
        None => {
            let cr = seats::concluded_room_over(dir, room, want, found).await?;
            let mut rows: Vec<PRow> = cr.presented().rows().to_vec();
            for r in &mut rows {
                derive(r);
            }
            let commits = rows
                .iter()
                .filter(|r| r.mls.is_commit && same_group(r, &group))
                .filter_map(|r| commit_group(&group, r).map(|g| (r.id, g)))
                .collect();
            let m = Arc::new(Made {
                cr: Arc::new(cr),
                rows,
                commits: Arc::new(commits),
            });
            rows::make_here(key, &m);
            m
        }
    };
    Ok(Gathered {
        cr: made.cr.clone(),
        rows: made.rows.clone(),
        commits: made.commits.clone(),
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
    let mut g = gather(dir, room, presented, extra).await?;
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

/// [`gather_with_vouches`] plus the vouches the room's held withdrawals
/// target. A withdrawal placed at the room names its vouch, and the vouch
/// itself carries no placement: it is gathered only where a caller presents it
/// or a held disclosure names the room, so a device's withdrawal of a vouch no
/// one presented would read as a withdrawal of nothing. EVERY MLS reading
/// gathers through this (CC 2.7.10: a withdrawal ends a row's effect, never its
/// reading): the withdrawn vouch stays a row, and the Kernel decides by the past
/// which Commit it still counts for. A vouch not presented gets no room.
async fn gather_with_withdrawn_vouches<D>(
    dir: &D,
    room: &GroupId32,
    presented: &BTreeSet<RowId>,
    extra: &[RowId],
) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let g = gather_with_vouches(dir, room, presented, extra).await?;
    let held: BTreeSet<RowId> = g.rows.iter().map(|r| r.id).collect();
    let targets: BTreeSet<RowId> = g
        .rows
        .iter()
        .filter(|r| same_group(r, &g.room_text))
        .filter_map(|r| r.mls.withdraws)
        .filter(|v| !held.contains(v))
        .collect();
    if targets.is_empty() {
        return Ok(g);
    }
    // The targets are added as rows, not as presented vouches: a vouch the
    // caller did not present still gets no room, so it counts for no leaf.
    let mut more: Vec<RowId> = extra.to_vec();
    more.extend(targets);
    gather_with_vouches(dir, room, presented, &more).await
}

/// v63.6.1 (CIRISServer#1143) — in a test build every question asked over one
/// group's rows is asked over the whole room as well, and the two must agree.
/// A test that measures turns it off.
#[cfg(feature = "test-anchor")]
#[doc(hidden)]
pub static ASKED_BOTH_WAYS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

impl Gathered {
    /// v63.6.1 (CIRISServer#1143) — **the rows a question about `group` needs**:
    /// without the Commits of the room's OTHER groups (each call ever made is
    /// one), the KeyPackages only they cite or that name only them, and the
    /// Welcomes that cite them. `None` where the whole room is needed.
    ///
    /// The Kernel's own answer (2026-12-26, read in its code and compared in its
    /// model) for the readings of one group: another group's rows change nothing,
    /// but for a reader (`me`, its device keys) who is added AGAIN to a group it
    /// already took part in ([`Self::reads_group_alone`]).
    ///
    /// Every other row stays: the roster and key rows, every leaf vouch and every
    /// withdrawal of one, every row in the past of a row that stays, every row
    /// that names a Commit of the group, and every row `me` signed with one in its
    /// past.
    fn of_one_group(&self, group: [u8; 32], me: Option<&[Key]>) -> Option<Vec<PRow>> {
        if me.is_some_and(|me| !self.reads_group_alone(group, me)) {
            return None;
        }
        let at: BTreeMap<RowId, usize> = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id, i))
            .collect();
        let ours = |c: &RowId| self.commits.get(c).is_some_and(|g| *g == group);
        let others = |c: &RowId| self.commits.get(c).is_some_and(|g| *g != group);
        // The groups whose Commits cite each KeyPackage.
        let mut cited: BTreeSet<RowId> = BTreeSet::new();
        let mut cited_elsewhere: BTreeSet<RowId> = BTreeSet::new();
        for r in self.rows.iter().filter(|r| r.mls.is_commit) {
            if others(&r.id) {
                cited_elsewhere.extend(r.mls.cites.iter().copied());
            } else {
                cited.extend(r.mls.cites.iter().copied());
            }
        }
        let leaves_out = |r: &PRow| {
            if r.names.iter().any(ours) || r.mls.welcome_commit.as_ref().is_some_and(ours) {
                return false;
            }
            if r.mls.is_commit {
                others(&r.id)
            } else if r.mls.is_welcome {
                r.mls.welcome_commit.as_ref().is_some_and(others)
            } else if r.mls.is_key_package {
                !cited.contains(&r.id)
                    && (cited_elsewhere.contains(&r.id) || r.names.iter().any(others))
            } else {
                false
            }
        };
        let mut stays: BTreeSet<usize> = BTreeSet::new();
        let mut todo: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                !leaves_out(r)
                    || (me.is_some_and(|me| me.contains(&r.signer)) && self.has_past(r, &at, ours))
            })
            .collect();
        while let Some(i) = todo.pop() {
            if stays.insert(i) {
                todo.extend(self.rows[i].names.iter().filter_map(|n| at.get(n)).copied());
            }
        }
        Some(stays.into_iter().map(|i| self.rows[i].clone()).collect())
    }

    /// Whether a row `is` finds is in the causal past of `r`.
    fn has_past(&self, r: &PRow, at: &BTreeMap<RowId, usize>, is: impl Fn(&RowId) -> bool) -> bool {
        let (mut seen, mut todo) = (BTreeSet::new(), r.names.clone());
        while let Some(n) = todo.pop() {
            if !seen.insert(n) {
                continue;
            }
            if is(&n) {
                return true;
            }
            todo.extend(
                at.get(&n)
                    .into_iter()
                    .flat_map(|&i| self.rows[i].names.iter()),
            );
        }
        false
    }

    /// Whether the starts of `me` in `group` are read from the group's rows
    /// alone. The Kernel's three cases: nobody welcomed it there; it was, and has
    /// neither committed nor acknowledged such a Commit (it is just joining); or
    /// it was, by others, and has acknowledged every such Commit (it is in, and may
    /// have committed since). Else it is being added again.
    ///
    /// The Kernel's word for "acknowledges" moved between its releases, from
    /// "has it in its past" to "names it": each case here takes the narrower
    /// reading, so it holds under both.
    fn reads_group_alone(&self, group: [u8; 32], me: &[Key]) -> bool {
        let mine = |r: &PRow| me.contains(&r.signer);
        let of = |r: &PRow| r.mls.is_commit && self.commits.get(&r.id) == Some(&group);
        let packages: BTreeSet<RowId> = self
            .rows
            .iter()
            .filter(|r| r.mls.is_key_package && mine(r))
            .map(|r| r.id)
            .collect();
        // The group's Commits that add a device of `me`.
        let adds: BTreeMap<RowId, &PRow> = self
            .rows
            .iter()
            .filter(|r| of(r) && r.mls.cites.iter().any(|k| packages.contains(k)))
            .map(|r| (r.id, r))
            .collect();
        let welcomed: BTreeSet<RowId> = self
            .rows
            .iter()
            .filter_map(|r| r.mls.welcome_commit)
            .filter(|c| adds.contains_key(c))
            .collect();
        if welcomed.is_empty() {
            return true;
        }
        let at: BTreeMap<RowId, usize> = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id, i))
            .collect();
        let row = |id: &RowId| at.get(id).map(|&i| &self.rows[i]);
        let joining = !self
            .rows
            .iter()
            .any(|r| mine(r) && (of(r) || self.has_past(r, &at, |n| adds.contains_key(n))));
        if joining {
            return true;
        }
        // What `me` names: a KeyPackage its Commits, a Welcome the one it cites, a
        // Commit its predecessors and the whole line behind them.
        let mut named: BTreeSet<RowId> = BTreeSet::new();
        for r in self.rows.iter().filter(|r| mine(r)) {
            if r.mls.is_key_package {
                named.extend(r.names.iter().copied());
            } else if let Some(c) = r.mls.welcome_commit {
                named.insert(c);
            } else if r.mls.is_commit {
                named.extend(r.mls.further_prev.iter().copied());
                let mut next = r.mls.prev;
                while let Some(p) = next {
                    if !named.insert(p) {
                        break;
                    }
                    next = row(&p).and_then(|r| r.mls.prev);
                }
            }
        }
        welcomed
            .iter()
            .all(|c| named.contains(c) && adds.get(c).is_some_and(|r| !mine(r)))
    }

    /// [`Self::ask`] over the rows of `group` alone, where they are enough.
    fn ask_one_group<T: PartialEq + std::fmt::Debug>(
        &mut self,
        group: Option<[u8; 32]>,
        me: Option<&[Key]>,
        trees: Trees<'_>,
        f: impl Fn(
            &crate::present::k5::layers::Concluded<'_, PRow>,
            &crate::present::seat::PersistCut<'_>,
            &crate::present::k5::seat::SeatLaw,
            &Parties<'_, Key, RowId>,
            &Obj<RowId, Key>,
            &BTreeSet<RowId>,
        ) -> T,
    ) -> T {
        let Some(rows) = group.and_then(|g| self.of_one_group(g, me)) else {
            return self.ask(group, trees, f);
        };
        let whole = std::mem::replace(&mut self.rows, rows);
        let out = self.ask(group, trees, &f);
        self.rows = whole;
        #[cfg(feature = "test-anchor")]
        if ASKED_BOTH_WAYS.load(std::sync::atomic::Ordering::Relaxed) {
            let all = self.ask(group, trees, &f);
            assert_eq!(out, all, "one group's rows answer as the whole room's do");
        }
        out
    }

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
        // CC: ONLY the key that signed a leaf vouch withdraws it. The one question
        // an MLS read asks of "the same author" is whether a withdrawal ends a
        // leaf vouch, so here it is the same KEY, never two keys of one room
        // voice (`same` stays as it is for the person comparison).
        let same_key = |a: &Key, b: &Key| a == b;
        let not_aff = |_: &Key| true;
        let no_row = |_: &Key, _: &Key| -> Option<RowId> { None };
        let no_owner = |_: &RowId, _: &Key| -> Option<(Key, BTreeSet<RowId>)> { None };
        let no = |_: &Key| false;
        let nokept = |_: &RowId| false;
        let parties = Parties {
            not_affiliation: &not_aff,
            same_person: &same,
            same_author: &same_key,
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
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
    let gid = g.id_of(group)?;
    Ok(g.ask_one_group(
        Some(gid),
        Some(me),
        trees,
        |c, spec, law, who, obj, commits| {
            mls::commit_head_from(c, law, spec, who, obj, me, commits)
        },
    ))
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
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
    // the group is the Commit's own, derived from its `mls` (and `call`)
    let gid = g.group_of(commit);
    g.ask_one_group(gid, Some(me), trees, |c, spec, law, who, obj, _| {
        mls::branch_standing_from(c, law, spec, who, obj, me, commit).map_err(|w| w.0)
    })
    .map_err(MlsError::Waiting)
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
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
    // the group is the Commit's own, derived from its `mls` (and `call`)
    let gid = g.group_of(commit);
    g.ask_one_group(gid, Some(me), trees, |c, spec, law, who, obj, _| {
        mls::commit_delta_from(c, law, spec, who, obj, me, commit).map_err(|w| w.0)
    })
    .map_err(MlsError::Waiting)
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
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
    // A KeyPackage is spent by a standing Commit of ANY group of its room, so the
    // Commits of every group are named in the one question. The Kernel asks each
    // that cites the package whether it stands, by its own chain, and joins
    // nothing across groups. Asked once per group (a call is one), the room was
    // concluded anew for every call ever made in it (CIRISServer#1143).
    Ok(g.ask(None, trees, |c, spec, law, who, obj, commits| {
        mls::key_package_spent_by(c, law, spec, who, obj, commits, package)
    }))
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
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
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
    let mut g =
        match gather_with_withdrawn_vouches(dir, &room, &presented_of(trees), &[*welcome]).await {
            Err(MlsError::Ask(AskError::Waiting { lacks, .. })) if lacks.contains(welcome) => {
                return Err(MlsError::Waiting(*welcome));
            }
            other => other?,
        };
    // It reads the cited Commit, its KeyPackages and its past: its own group.
    let gid = g.group_of(&commit);
    g.ask_one_group(gid, None, trees, |c, spec, law, who, obj, _| {
        mls::welcome_counts(c, law, spec, who, obj, welcome).map_err(|w| w.0)
    })
    .map_err(MlsError::Waiting)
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
    /// Every other matching vouch: withdrawn, its device revoked,
    /// not yet valid, its member not seated.
    NotLive,
}

/// The suite a leaf vouch entry is taken to name where its opened entry's suite
/// does not fit a `u16` (never on a valid entry: Verify reads 77 or 61517).
/// A vouch's suite is the one its entry states.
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
    /// The suite its opened entry names (Verify's `LeafVouchEntry.suite`: 77 or 61517).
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
    /// The suite the opened entry names (Verify's `LeafVouchEntry.suite`).
    suite: u16,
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
            suite: u16::try_from(entry.suite).unwrap_or(ENTRY_SUITE),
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
    let mut g = gather_rows(dir, room, want, Vec::new())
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

/// The Kernel's Commit reading of the vouches (`mls::vouches_for_commit`,
/// Kernel 0.8.0), where `anchor` is a held Commit: each device the Commit's
/// tree may hold, with the ids of the held vouches it stands under. The
/// Kernel reads a vouch's ends in the Commit's past and the vouch, and a
/// returned device's return (CC 3.3.6.4 "A device added back"), over
/// everything held, so a return whose landing answer is held but in neither
/// past still stands. `None` for another anchor (a row that is no Commit, or a
/// Commit not yet placed) and where the Kernel waits: the reading is then the
/// anchor's past alone, as before.
fn commit_vouches(
    c: &Concluded<'_, PRow>,
    law: &crate::present::k5::seat::SeatLaw,
    spec: &crate::present::seat::PersistCut<'_>,
    who: &Parties<'_, Key, RowId>,
    obj: &Obj<RowId, Key>,
    anchor: Anchor<'_>,
) -> Option<BTreeMap<Key, BTreeSet<RowId>>> {
    let Anchor::Row(at) = anchor else {
        return None;
    };
    let i = c.g.idx(at)?;
    if !c.g.row(i).mls.is_commit {
        return None;
    }
    mls::vouches_for_commit(c, law, spec, who, obj, at).ok()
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
/// PLACED AT THIS ROOM'S SCOPE, which persist checks itself; CC pre17 has no
/// replacement by a later vouch); an end binds a Commit only where it is in that Commit's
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
    let named: BTreeMap<RowId, u16> = creds
        .iter()
        .filter(|c| c.leaf_key == leaf_key)
        .map(|c| (c.vouch, c.suite))
        .collect();
    let out = g.ask(None, Trees::Unstated, |c, spec, law, who, obj, _| {
        let (base, t) = seat_side(c, anchor, &group)?;
        let kernel = commit_vouches(c, law, spec, who, obj, anchor);
        let mut found = Vec::new();
        // each vouch is read as held: added to the past alone, so no other
        // vouch outside the past ends it
        for &v in c
            .cs()
            .iter()
            .filter(|&&q| named.contains_key(&c.g.row(q).id))
        {
            let r = c.g.row(v);
            let rows: Vec<&PRow> = base
                .iter()
                .copied()
                .chain((!base.contains(&v)).then_some(v))
                .map(|q| c.g.row(q))
                .collect();
            // The vouch is read over THESE rows alone: their own links, from
            // their own reading without links, never the larger set's.
            let status = over_subset(&rows, law, |sub, sub_spec| {
                let live_at = |inst: i64| {
                    mls::leaf_vouch_live(sub, law, sub_spec, who, obj, &r.signer, &inst)
                        .contains(&r.id)
                };
                // At a Commit the Kernel's own reading also counts it (a
                // returned device whose return landed outside both pasts).
                if live_at(t)
                    || kernel
                        .as_ref()
                        .is_some_and(|k| k.get(&r.signer).is_some_and(|ids| ids.contains(&r.id)))
                {
                    VouchStatus::Live
                } else if r.mls.until.is_some_and(|u| u <= t && live_at(u - 1)) {
                    VouchStatus::Lapsed
                } else {
                    VouchStatus::NotLive
                }
            });
            found.push(LeafVouchAt {
                vouch: r.id,
                signer: r.signer.clone(),
                status,
                suite: named.get(&r.id).copied().unwrap_or(ENTRY_SUITE),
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
    /// The key that signed it was ended, in the anchor's causal past: its own
    /// revocation, or its removal from the person's list. The row that ended
    /// it, where the Kernel's reading names one, is [`VouchEnd::by`].
    KeyEnded,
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
    /// Why it is at its end. `Withdrawn` wins where both hold, then `Lapsed`.
    pub how: VouchEndHow,
    /// The row that ended it: for [`VouchEndHow::Withdrawn`] the withdrawal
    /// row (the one whose removal makes the Kernel read the vouch live); for
    /// [`VouchEndHow::KeyEnded`] the key's own revocation (the Kernel's
    /// `key_end::key_ends`). `None` where the Kernel
    /// names no row: a removal from the person's list is read through
    /// `seat::key_evicted_at`, which answers yes or no, and
    /// a `Lapsed` end.
    pub by: Option<RowId>,
}

/// Whether the key `k` is ended for its row `at` (a leaf vouch) among `rows`
/// (the anchor's causal past and the key lane beside it) at `t`: the Kernel's
/// `key_end::revoked_at` (its own revocation) or `seat::key_evicted_at` (a
/// landed removal from a person's list that no standing return in the row's
/// own past is after; CC 3.3.6.4, "A device added back"). A row not among
/// `rows` is ended by any landed removal held. The Kernel decides; persist
/// adds no rule.
fn key_ended(
    rows: &[&PRow],
    law: &crate::present::k5::seat::SeatLaw,
    k: &Key,
    t: i64,
    at: &RowId,
) -> bool {
    use crate::present::k5::{key_end, seat};
    over_subset(rows, law, |sub, sub_spec| {
        key_end::revoked_at(sub, k, Some(t)) || seat::key_evicted_at(sub, law, sub_spec, at, k)
    })
}

/// `f` over the concluded reading of `rows` ALONE: the Kernel's steps over
/// these rows, so the links it reads are those of their own reading without
/// links, never the links of a larger reading they were taken from.
fn over_subset<T>(
    rows: &[&PRow],
    law: &crate::present::k5::seat::SeatLaw,
    f: impl FnOnce(&Concluded<'_, PRow>, &crate::present::seat::PersistCut<'_>) -> T,
) -> T {
    let owned: Vec<PRow> = rows.iter().map(|r| (*r).clone()).collect();
    crate::ask::seats::with_concluded(&owned, law, f)
}

/// The withdrawal row that ends `vouch` among `rows`: a withdrawal of it whose
/// removal makes the Kernel read the vouch live at `from` again (the least id
/// where several do). The Kernel's `leaf_vouch_live` decides which one counts.
fn withdrawal_row(
    rows: &[&PRow],
    vouch: &PRow,
    from: i64,
    live: &dyn Fn(&[&PRow], i64) -> bool,
) -> Option<RowId> {
    rows.iter()
        .filter(|x| x.mls.withdraws == Some(vouch.id))
        .filter(|x| {
            let rest: Vec<&PRow> = rows.iter().copied().filter(|y| y.id != x.id).collect();
            live(&rest, from)
        })
        .map(|x| x.id)
        .min()
}

/// The row of `k`'s own revocation among `rows`, by the Kernel's
/// `key_end::key_ends` (the lowest id where several).
fn key_revocation_row(rows: &[&PRow], k: &Key) -> Option<RowId> {
    use crate::present::k5::key_end;
    let sub = Concluded::with(Graph::new(rows.iter().copied()), None);
    key_end::key_ends(&sub, k, &BTreeSet::new())
        .into_iter()
        .map(|(i, _)| sub.g.row(i).id)
        .min()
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
/// (member not seated, not yet valid) is not an end and is not reported; a
/// vouch whose signing key was ended in the anchor's past is
/// [`VouchEndHow::KeyEnded`].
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
    let out = g.ask(None, Trees::Unstated, |c, spec, law, who, obj, _| {
        let (base, t) = seat_side(c, anchor, &group)?;
        let kernel = commit_vouches(c, law, spec, who, obj, anchor);
        let counts = |r: &PRow| {
            kernel
                .as_ref()
                .is_some_and(|k| k.get(&r.signer).is_some_and(|ids| ids.contains(&r.id)))
        };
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
                over_subset(rows, law, |sub, sub_spec| {
                    mls::leaf_vouch_live(sub, law, sub_spec, who, obj, &r.signer, &inst)
                        .contains(&r.id)
                })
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
            } else if !live(&with, t) && !counts(r) && key_ended(&with, law, &r.signer, t, &r.id) {
                Some(VouchEndHow::KeyEnded)
            } else {
                None
            };
            if let Some(how) = how {
                let by = match how {
                    VouchEndHow::KeyEnded => key_revocation_row(&with, &r.signer),
                    VouchEndHow::Withdrawn => {
                        r.mls.from.and_then(|f| withdrawal_row(&with, r, f, &live))
                    }
                    VouchEndHow::Lapsed => None,
                };
                found.push(VouchEnd {
                    vouch: r.id,
                    leaf_key: leaf_of[&r.id].clone(),
                    signer: r.signer.clone(),
                    how,
                    by,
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

// ── the device's withdrawals of its leaf vouches (CC 5.1) ──────────────────

/// A held `withdraws` of an `mls:leaf_vouch`, at the room's scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchWithdrawal {
    /// The withdrawal row.
    pub id: RowId,
    /// The vouch row it withdraws.
    pub vouch: RowId,
    /// The vouch's member: its `author`, the person whose leaf it is.
    pub member: Key,
    /// The key that signed the vouch: the device whose leaf it is.
    pub vouch_signer: Key,
    /// The key that signed the withdrawal.
    pub signer: Key,
    /// Its `asserted_at`, POSIX ms.
    pub asserted_at_ms: i64,
}

/// The room's withdrawals of leaf vouches that no Commit that counts cites
/// (`answering`: the Commits whose cites answer; `None`: any held Commit of the
/// room), oldest first (`asserted_at`, then id), each with its row. A
/// withdrawal is listed where its signer is the key that signed the vouch (CC:
/// only that key withdraws it; the Kernel is asked with the same rule).
fn uncited(g: &Gathered, answering: Option<&BTreeSet<RowId>>) -> Vec<VouchWithdrawal> {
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
        .filter(|r| answering.is_none_or(|a| a.contains(&r.id)))
        .flat_map(|r| r.mls.cites.iter().copied())
        .collect();
    let mut out: Vec<VouchWithdrawal> = Vec::new();
    for r in g.rows.iter().filter(|r| r.mls.withdraws.is_some()) {
        use crate::ask::verdict_log::verdict;
        if !same_group(r, &g.room_text) {
            verdict(
                "withdrawal_listed",
                Some(&r.id),
                "left_out",
                "the withdrawal is not placed at this room's scope",
                &[],
            );
            continue;
        }
        if cited.contains(&r.id) {
            verdict(
                "withdrawal_listed",
                Some(&r.id),
                "no_effect",
                "a Commit that counts already cites the withdrawal",
                &[],
            );
            continue;
        }
        let Some(v) = r.mls.withdraws else { continue };
        let Some(vouch) = vouches.get(&v) else {
            verdict(
                "withdrawal_listed",
                Some(&r.id),
                "left_out",
                "the vouch it withdraws is not in the reading",
                &[v],
            );
            continue;
        };
        let Some(member) = vouch.mls.member.clone() else {
            verdict(
                "withdrawal_listed",
                Some(&r.id),
                "left_out",
                "the vouch it withdraws names no member",
                &[],
            );
            continue;
        };
        if r.signer != vouch.signer {
            verdict(
                "withdrawal_listed",
                Some(&r.id),
                "no_effect",
                "only the key that signed a leaf vouch withdraws it",
                &[],
            );
            continue;
        }
        verdict(
            "withdrawal_listed",
            Some(&r.id),
            "counts",
            "the vouch's own key withdrew it and no Commit that counts cites it",
            &[],
        );
        out.push(VouchWithdrawal {
            id: r.id,
            vouch: v,
            member,
            vouch_signer: vouch.signer.clone(),
            signer: r.signer.clone(),
            asserted_at_ms: r.asserted_at_ms,
        });
    }
    out.sort_by_key(|a| (a.asserted_at_ms, a.id));
    out
}

/// **The withdrawals a committer has yet to cite** (CC 5.1): the room's
/// held withdrawals of leaf vouches that no Commit this node holds in the
/// room has cited, where the vouch is of a device in the group's tree (the
/// stated leaves of the group's tip Commits) or of a
/// device in `adds` (about to be Added). Oldest first: the order a Commit
/// names them in, and the one to leave the rest of for the next Commit.
/// A withdrawal signed by a key that does not speak for the vouch's member, or
/// placed at another room's scope, is not listed: it ends nothing. The tree is read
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
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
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
    // owned copies, so the Kernel can be asked with `g` borrowed mutably
    let ids: Vec<RowId> = in_group.iter().map(|r| r.id).collect();
    let edges: BTreeMap<RowId, Vec<RowId>> = in_group
        .iter()
        .map(|r| {
            (
                r.id,
                r.mls
                    .prev
                    .iter()
                    .chain(r.mls.further_prev.iter())
                    .copied()
                    .collect(),
            )
        })
        .collect();
    let tips_stated: Vec<RowId> = match trees {
        Trees::Stated(m) => ids
            .iter()
            .filter(|id| !named.contains(id) && m.trees.contains_key(id))
            .copied()
            .collect(),
        Trees::Unstated => Vec::new(),
    };
    let mut leaves: BTreeSet<Key> = adds.iter().cloned().collect();
    if let Trees::Stated(m) = trees {
        for r in in_group.iter().filter(|r| !named.contains(&r.id)) {
            leaves.extend(m.trees.get(&r.id).into_iter().flatten().cloned());
        }
    }
    // A withdrawal is ANSWERED only by a Commit that stands, on the branch the
    // committer extends: a tip with a stated tree, or a Commit in such a tip's
    // past. A cite on a Commit that stands on no such line (a losing fork)
    // answers nothing. With no tree stated nothing can be told to stand, and a
    // cite by any held Commit of the room answers, as before.
    let answering: Option<BTreeSet<RowId>> = match trees {
        Trees::Unstated => None,
        Trees::Stated(_) => {
            let mut branch: BTreeSet<RowId> = BTreeSet::new();
            let mut todo: Vec<RowId> = tips_stated.clone();
            while let Some(id) = todo.pop() {
                if branch.insert(id) {
                    todo.extend(edges.get(&id).into_iter().flatten().copied());
                }
            }
            let standing: BTreeSet<RowId> = g.ask(Some(gid), trees, |c, spec, law, who, obj, _| {
                ids.iter()
                    .filter(|id| {
                        matches!(
                            mls::branch_standing_from(c, law, spec, who, obj, &[], id),
                            Ok(true)
                        )
                    })
                    .copied()
                    .collect()
            });
            Some(branch.intersection(&standing).copied().collect())
        }
    };
    Ok(uncited(&g, answering.as_ref())
        .into_iter()
        .filter(|w| leaves.contains(&w.vouch_signer))
        .collect())
}

/// The withdrawals the device KEY `device` (its own reference, never the
/// person's) signed in the room that no Commit has cited, oldest first: its
/// UNANSWERED ones (CC 5.1: at most one).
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
    let g = gather_with_withdrawn_vouches(dir, room, &BTreeSet::new(), &[]).await?;
    // The guard has no tree to state, so no Commit's standing can be read: any
    // held Commit of the room that cites a withdrawal answers it. Cost, accepted:
    // a cite on a losing fork can open the guard, so a device may hold two
    // unanswered withdrawals; the harm is small (both are listed oldest first and
    // cited later, and only the device's own key can make one). Stating a tree
    // here would change the Engine door signature its adopters call.
    Ok(uncited(&g, None)
        .into_iter()
        .filter(|w| &w.signer == device)
        .collect())
}

/// A device in the tree (or about to be Added) whose key was ended by a row this
/// node holds that the branch the committer extends does not have in its past.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEnding {
    /// The device key: the signer of the presented vouch.
    pub device: Key,
    /// Its presented leaf vouch (the least id where several).
    pub vouch: RowId,
    /// The rows a draft names (`refs.also.cites`) so that the ending is in its
    /// past: the fewest the Kernel still reads the key as ended over (the key's
    /// own revocation; a landed removal and the answers it stands on), ascending.
    pub cite: Vec<RowId>,
}

/// **The ended keys a committer has yet to cite** (the same duty as
/// [`uncited_withdrawals`]): each device in the tree of the group's tips (the
/// stated trees) or in `adds` that has a presented leaf vouch and whose key the
/// Kernel reads as ended over the rows held (its own revocation, or a removal
/// from the person's list that has LANDED and that no standing return in the
/// vouch's own past is after: `key_end::revoked_at`, `seat::key_evicted_at`),
/// where the branch the committer extends, a tip with a
/// stated tree and its past, does not read it as ended. A removal that waits or
/// did not land is not listed. The ids to name are found by asking the Kernel
/// the same question over the branch plus candidate rows, smallest set first
/// (no rule of persist's decides which rows a removal stands on). A key ended
/// before the branch's past is already in force and is not listed.
///
/// # Errors
/// [`MlsError`].
pub async fn uncited_key_endings<D>(
    dir: &D,
    room: &GroupId32,
    adds: &[Key],
    group: MlsGroup<'_>,
    trees: Trees<'_>,
) -> Result<Vec<KeyEnding>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let presented = presented_of(trees);
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented, &[]).await?;
    let gid = g.id_of(group)?;
    let in_group: Vec<&PRow> = g
        .rows
        .iter()
        .filter(|r| r.mls.is_commit && g.commits.get(&r.id) == Some(&gid))
        .collect();
    let named: BTreeSet<RowId> = in_group
        .iter()
        .flat_map(|r| r.mls.prev.iter().chain(r.mls.further_prev.iter()).copied())
        .collect();
    let mut tips: Vec<RowId> = Vec::new();
    let mut leaves: BTreeSet<Key> = adds.iter().cloned().collect();
    if let Trees::Stated(m) = trees {
        for r in in_group.iter().filter(|r| !named.contains(&r.id)) {
            if let Some(t) = m.trees.get(&r.id) {
                tips.push(r.id);
                leaves.extend(t.iter().cloned());
            }
        }
    }
    let mut vouch_of: BTreeMap<Key, RowId> = BTreeMap::new();
    for r in g
        .rows
        .iter()
        .filter(|r| r.mls.is_leaf_vouch && presented.contains(&r.id))
    {
        let e = vouch_of.entry(r.signer.clone()).or_insert(r.id);
        if r.id < *e {
            *e = r.id;
        }
    }
    let devices: Vec<(Key, RowId)> = leaves
        .iter()
        .filter_map(|d| vouch_of.get(d).map(|v| (d.clone(), *v)))
        .collect();
    let found = g.ask(Some(gid), trees, |c, _spec, law, _who, _obj, _| {
        let tip_idx: Vec<usize> = tips.iter().filter_map(|t| c.g.idx(t)).collect();
        let on_branch = |q: usize| tip_idx.iter().any(|&t| q == t || c.g.in_past(q, t));
        let all: Vec<usize> = c.cs().to_vec();
        let base: BTreeSet<usize> = all
            .iter()
            .copied()
            .filter(|&q| on_branch(q) || c.g.row(q).key.record.is_some())
            .collect();
        // an instant no revocation's bound is after: the reading is of the key's
        // end, not of a Commit's instant
        let t = i64::MAX;
        let ended = |set: &BTreeSet<usize>, d: &Key, v: &RowId| {
            let rows: Vec<&PRow> = set.iter().map(|&q| c.g.row(q)).collect();
            key_ended(&rows, law, d, t, v)
        };
        // the rows of `take` and everything in their causal past, with the branch
        let with = |take: &[usize]| -> BTreeSet<usize> {
            let mut set = base.clone();
            for &q in take {
                set.insert(q);
                let anc = c.g.ancestors(q);
                set.extend(all.iter().copied().filter(|&i| anc.has(i)));
            }
            set
        };
        let everything: BTreeSet<usize> = all.iter().copied().collect();
        let mut out: Vec<KeyEnding> = Vec::new();
        for (d, v) in &devices {
            if ended(&base, d, v) || !ended(&everything, d, v) {
                continue;
            }
            // candidates: rows outside the branch that are not MLS rows
            let mut cand: Vec<usize> = all
                .iter()
                .copied()
                .filter(|q| !base.contains(q))
                .filter(|&q| {
                    let r = c.g.row(q);
                    !(r.mls.is_commit
                        || r.mls.is_leaf_vouch
                        || r.mls.is_welcome
                        || r.mls.withdraws.is_some())
                })
                .collect();
            cand.sort_by_key(|&q| c.g.row(q).id);
            let mut take: Vec<usize> = Vec::new();
            let mut flipped = false;
            for q in cand {
                if with(&take).contains(&q) {
                    continue;
                }
                take.push(q);
                if ended(&with(&take), d, v) {
                    flipped = true;
                    break;
                }
            }
            if !flipped {
                continue;
            }
            let mut k = 0;
            while k < take.len() {
                let mut less = take.clone();
                less.remove(k);
                if ended(&with(&less), d, v) {
                    take = less;
                } else {
                    k += 1;
                }
            }
            let mut cite: Vec<RowId> = take.iter().map(|&q| c.g.row(q).id).collect();
            cite.sort();
            out.push(KeyEnding {
                device: d.clone(),
                vouch: *v,
                cite,
            });
        }
        out
    });
    Ok(found)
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
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
    Ok(g.ask(None, trees, |c, spec, law, who, obj, _| {
        mls::welcome_starts(c, law, spec, who, obj, me)
    }))
}

/// v63.6.1 (CIRISServer#1143) — **whether the held Commit `commit` is a start of
/// the reader holding `me`**: [`welcome_starts`] for the one Commit a host asks
/// about. That one reads every call the device was ever in; this one reads the
/// Commit's own group.
///
/// # Errors
/// [`MlsError`].
pub async fn is_welcome_start<D>(
    dir: &D,
    room: &GroupId32,
    me: &[Key],
    commit: &RowId,
    trees: Trees<'_>,
) -> Result<bool, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_withdrawn_vouches(dir, room, &presented_of(trees), &[]).await?;
    let Some(gid) = g.group_of(commit) else {
        return Ok(false);
    };
    Ok(
        g.ask_one_group(Some(gid), Some(me), trees, |c, spec, law, who, obj, _| {
            mls::welcome_starts(c, law, spec, who, obj, me).contains(commit)
        }),
    )
}
