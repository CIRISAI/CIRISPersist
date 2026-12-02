//! v62.0.3 (pre12) — the MLS reads (CC 5.1, Kernel 0.6.11 `mls`): the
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
//! # The two inputs no single row carries
//!
//! - A vouch's ROOM is read from the disclosures this node holds on the bytes
//!   plane (`[leaf_key, room, 77]`, Verify's `read_leaf_vouch_entry`). A vouch
//!   no held disclosure of which names the room has no room: it is no leaf
//!   there (the Kernel's default: not live).
//! - A Commit's TREE: the device keys the group holds once it is applied.
//!   Persist reads no MLS byte, so the caller states it ([`Trees::Stated`]),
//!   as the Kernel's `commit_leaves` says ("as the caller reads the group").
//!   A Commit with no tree stated does not stand. [`Trees::AtRosterHead`] is
//!   for a reader with no group state (the serve gate): the tree is read as
//!   exactly the leaves at the Commit's own roster head, so the tree check
//!   is the one the Kernel runs against the head itself and nothing more.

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

/// How a Commit's tree (the device keys the group holds once it is applied)
/// is read. See the module doc.
#[derive(Clone, Copy, Debug)]
pub enum Trees<'a> {
    /// The caller's reading of the group at each Commit, by the Commit's row
    /// id. A Commit with no entry has no tree and does not stand.
    Stated(&'a BTreeMap<RowId, Vec<Key>>),
    /// The leaves at the Commit's own roster head: no tree is tested beyond
    /// the head's.
    AtRosterHead,
}

/// The room, concluded with its MLS rows presented.
struct Gathered {
    cr: seats::ConcludedRoom,
    rows: Vec<PRow>,
    commits: BTreeSet<RowId>,
}

fn same_group(row: &PRow, group: &str) -> bool {
    row.payload.as_ref().is_some_and(|p| {
        p.get_text("community_id")
            .or_else(|| p.get_text("family_id"))
            .and_then(Value::as_text)
            == Some(group)
    })
}

/// The held disclosures of a vouch row: whether one names `room`.
async fn vouch_names_room<D>(dir: &D, row: &PRow, room: &str) -> Result<bool, MlsError>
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
                .is_some_and(|e| e.room == room)
        )
    }))
}

async fn gather<D>(dir: &D, room: &GroupId32) -> Result<Gathered, MlsError>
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
    let cr = seats::concluded_room_with(dir, room, want).await?;
    let mut rows: Vec<PRow> = cr.presented().rows().to_vec();
    for r in &mut rows {
        derive(r);
    }
    let commits = rows
        .iter()
        .filter(|r| r.mls.is_commit && same_group(r, &group))
        .map(|r| r.id)
        .collect();
    Ok(Gathered { cr, rows, commits })
}

/// [`gather`] with every vouch's room read from the disclosures this node
/// holds.
async fn gather_with_vouches<D>(dir: &D, room: &GroupId32) -> Result<Gathered, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather(dir, room).await?;
    let group = group_text(room);
    let obj = Obj::Row(g.cr.room());
    for r in &mut g.rows {
        if r.mls.is_leaf_vouch && vouch_names_room(dir, r, &group).await? {
            r.mls.room = Some(obj.clone());
        }
    }
    Ok(g)
}

impl Gathered {
    /// Set each Commit's tree, then ask the Kernel.
    fn ask<T>(
        &mut self,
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
        match trees {
            Trees::Stated(m) => {
                for r in &mut self.rows {
                    if r.mls.is_commit {
                        r.mls.leaves = m.get(&r.id).cloned();
                    }
                }
            }
            Trees::AtRosterHead => {
                // The tree is the leaves at the Commit's own roster head, so
                // the Kernel's tree test (every leaf of the tree is a leaf at
                // the head) holds by construction: the empty tree states it
                // without reading a vouch.
                for r in &mut self.rows {
                    if r.mls.is_commit {
                        r.mls.leaves = Some(Vec::new());
                    }
                }
            }
        }
        let commits = self.commits.clone();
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
    trees: Trees<'_>,
) -> Result<CommitHead<RowId>, MlsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut g = gather_with_vouches(dir, room).await?;
    Ok(g.ask(trees, |c, spec, law, who, obj, commits| {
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
    let mut g = gather_with_vouches(dir, room).await?;
    g.ask(trees, |c, spec, law, who, obj, _| {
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
    let mut g = gather_with_vouches(dir, room).await?;
    g.ask(trees, |c, spec, law, who, obj, _| {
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
    let mut g = gather_with_vouches(dir, room).await?;
    Ok(g.ask(trees, |c, spec, law, who, obj, commits| {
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

/// **The serve gate for a KeyPackage** (CC 5.1, consume-once): a SPENT
/// KeyPackage is not served. `Some(No)` where `row` is an `mls:key_package`
/// row a standing Commit of its room cites; `None` where `row` is no
/// KeyPackage (the caller reads the row as any other) or is one no standing
/// Commit cites. A KeyPackage whose room is not held, or whose read waits, is
/// not withheld here: the room's ordinary placement answers for it (a
/// KeyPackage nobody holds a Commit for is unspent).
///
/// Reads the tree at the Commit's own roster head ([`Trees::AtRosterHead`]):
/// a serving node has no group state. The vouch rows are gathered (a Commit
/// names them, so they must be held) but no disclosure is read, so this
/// needs no bytes plane.
///
/// # Errors
/// [`MlsError`] where a read fails; a room that does not conclude is not an
/// error here, it withholds nothing.
pub async fn spent_package_withheld<D>(dir: &D, row: &RowId) -> Result<Option<MayReceive>, MlsError>
where
    D: FederationDirectory + ?Sized,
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
    let spent = async {
        let mut g = gather(dir, &gid).await?;
        Ok::<bool, MlsError>(
            g.ask(Trees::AtRosterHead, |c, spec, law, who, obj, commits| {
                !mls::key_package_spent_by(c, law, spec, who, obj, commits, row).is_empty()
            }),
        )
    };
    match spent.await {
        Ok(true) => Ok(Some(MayReceive::No)),
        Ok(false) | Err(MlsError::Ask(_) | MlsError::Waiting(_)) => Ok(None),
        Err(e) => Err(e),
    }
}
