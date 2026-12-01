//! v62.0.3 — the accord's holders, a holder's signature and a canonical seat's
//! change, ASKED of the kernel's root lane ([`crate::ask::root::in_force`]).
//!
//! Restored onto v62 for the host's accord routes (CIRISServer's
//! `accord sign-bytes`, `/v1/accord/canonical/{withdraw,supersede}`). Before
//! v62 these were persist's own decisions: a baked holder roster
//! (`genesis::effective_accord_holder_records`), a tally of separate-pair
//! participations (`verify_canonical_authority_over_roster`) and a V095
//! tombstone (`record_canonical_withdrawal`). Here persist decides none of it:
//!
//! - **Which holders and seats are in force** is the crate's
//!   (`k5::root::Root::in_force` for this node's reader). The keys are
//!   Verify's placements of the head bundle ([`to_genesis_in_force`]).
//! - **A holder's signature** is ONE composite signature under the holder's
//!   live edition-2 key ([`verify_composite_via_directory`]). "Composite
//!   signatures only. There are no standalone component signers." The
//!   earlier `verify_bound_hybrid` (an Ed25519 half, then an ML-DSA-65 half
//!   over the bytes and the Ed25519 half) is Verify's `earlier_form` and is
//!   not restored.
//! - **A canonical seat withdrawn or superseded** is a later genesis bundle
//!   (CC rc21 4.2.1, 3.1.3.2): the bundle is imported (`put_genesis_bundle`),
//!   the node acknowledges it (`accept_root`), and the crate says whether it
//!   is a head in force for the node's reader and which seats it carries.
//!   [`seat_change`] reads that answer; it writes nothing.
//!
//! THE READER. [`node_reader`] is the node's acknowledgements: the attached
//! head of each held `trust:accepts:v1` edge the node authored, anchored at
//! the baked genesis. The edge names no refs (Verify's `check_trust_accepts`
//! refuses any), so no edge is in another's causal past: each is presented
//! as a concurrent row (`after` = no earlier row), in row-id order.

use crate::ask::root::{in_force, to_genesis_in_force, ReaderAcks, RootError, RootInForce};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::composite_verify::{
    verify_composite_via_directory, CompositeVerifyError, LiveSigner,
};
use crate::federation::edition2::emit::family_of_dimension;
use crate::federation::edition2::genesis::{baked_genesis_anchor, Anchor, PlacedHolder};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::root::{PGrant, ACCEPTS_DIMENSION, GRANT_FAMILY};
use std::collections::BTreeSet;

/// The node's reader: its acknowledgements of bundles (see the module doc).
/// `None` where `author` authored no acknowledgement edge: the caller then
/// reads at the anchor ([`crate::ask::root::reader_for`]).
///
/// # Errors
/// [`RootError`] for a failed read; a held edge of `author` not yet
/// presentable is waited on.
pub async fn node_reader<D>(dir: &D, author: &str) -> Result<Option<ReaderAcks>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let family = family_of_dimension(ACCEPTS_DIMENSION).unwrap_or_else(|| GRANT_FAMILY.to_owned());
    let scan = rows::Scan::of(dir).await?;
    let ids: Vec<RowId> = scan
        .rows
        .iter()
        .filter(|(_, r)| r.family == family && r.author.as_deref() == Some(author))
        .map(|(i, _)| *i)
        .collect();
    let mut acks: BTreeSet<RowId> = BTreeSet::new();
    let mut lacks = Vec::new();
    for id in ids {
        match rows::load_row(dir, &id).await? {
            Loaded::Row(row) => {
                if let Ok(edge) = PGrant::edge(&row) {
                    if let Some(head) = edge
                        .row()
                        .refs
                        .iter()
                        .find(|n| n.role == "attached_head_digest")
                    {
                        acks.insert(head.row);
                    }
                }
            }
            Loaded::Absent | Loaded::NotPresentable { .. } => lacks.push(id),
            Loaded::Object { .. } => {}
        }
    }
    if !lacks.is_empty() {
        return Err(RootError::Waiting { lacks });
    }
    if acks.is_empty() {
        return Ok(None);
    }
    let Anchor::ObjectId(anchor) = baked_genesis_anchor() else {
        return Err(RootError::Undecided {
            what: "no baked genesis anchor to read the node's acknowledgements from".into(),
            row: None,
        });
    };
    let n = acks.len();
    Ok(Some(ReaderAcks {
        anchor: Some(RowId(anchor)),
        thumbs: None,
        acks: acks.into_iter().collect(),
        after: Some(vec![Vec::new(); n]),
    }))
}

/// The accord holders in force for `reader` (the crate's answer), each with
/// Verify's placement (identity-ref, composite key, record row). Empty with
/// no bundle held.
///
/// # Errors
/// [`RootError`].
pub async fn holders_in_force<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
) -> Result<Vec<PlacedHolder>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let r = in_force(dir, reader, None).await?;
    Ok(to_genesis_in_force(&r)
        .common
        .map(|c| c.holders)
        .unwrap_or_default())
}

/// Why a holder's signature was refused.
#[derive(Debug, thiserror::Error)]
pub enum HolderSignatureError {
    /// The signer is not a holder in force for this reader.
    #[error("accord_signer_not_holder: {0} is not an accord holder in force")]
    NotHolder(String),
    /// The root lane could not be read.
    #[error("accord_root: {0}")]
    Root(#[from] RootError),
    /// The composite signature does not verify (its token leads).
    #[error("{0}")]
    Composite(#[from] CompositeVerifyError),
}

/// Verify `composite_sig` over `message` as the accord holder `identity_ref`:
/// the crate says the identity is a holder in force for `reader`, and the
/// ONE composite signature verifies under its live edition-2 key at `at_ms`.
///
/// # Errors
/// [`HolderSignatureError`].
pub async fn verify_holder_signature<D>(
    dir: &D,
    message: &[u8],
    identity_ref: &str,
    composite_sig: &[u8],
    at_ms: u64,
    reader: Option<&ReaderAcks>,
) -> Result<LiveSigner, HolderSignatureError>
where
    D: FederationDirectory + ?Sized,
{
    let r = in_force(dir, reader, None).await?;
    if !r.holders.contains(identity_ref) {
        return Err(HolderSignatureError::NotHolder(identity_ref.to_owned()));
    }
    Ok(verify_composite_via_directory(dir, message, identity_ref, composite_sig, at_ms).await?)
}

/// What a bundle in force did to a canonical seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatChange {
    /// The bundle (object id) the change is read at: a head in force.
    pub bundle: RowId,
    /// The seat no longer seated.
    pub withdrawn: String,
    /// The successor seated, for a supersede.
    pub successor: Option<String>,
}

fn refused(what: String, row: Option<RowId>) -> RootError {
    RootError::Undecided { what, row }
}

/// Is the seat `key` withdrawn (and, with `successor`, the successor seated)
/// by `bundle`, read for `reader`? The crate answers the heads and the seats
/// in force; this reads that answer:
///
/// - `bundle` is a head in force (`canonical_bundle_not_in_force`);
/// - `key` was a seat of a valid bundle of the lineage
///   (`canonical_never_seated`) and is no seat in force
///   (`canonical_still_seated`);
/// - a `successor` is a seat in force (`canonical_successor_not_seated`).
///
/// # Errors
/// [`RootError::Undecided`] leading with the token above, or the read's.
pub async fn seat_change<D>(
    dir: &D,
    key: &str,
    successor: Option<&str>,
    bundle: &RowId,
    reader: Option<&ReaderAcks>,
) -> Result<SeatChange, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let r: RootInForce = in_force(dir, reader, None).await?;
    if !r.heads.contains(bundle) {
        return Err(refused(
            format!(
                "canonical_bundle_not_in_force: {} is not a head in force for this node",
                hex::encode(bundle.0)
            ),
            Some(*bundle),
        ));
    }
    let seated = |k: &str| r.seats.iter().any(|s| s.key == k);
    let ever = r
        .valid()
        .iter()
        .any(|p| p.seats.iter().any(|s| s.identity_ref == key));
    if !ever {
        return Err(refused(
            format!("canonical_never_seated: {key} is no seat of any bundle of the lineage"),
            None,
        ));
    }
    if seated(key) {
        return Err(refused(
            format!("canonical_still_seated: {key} is a seat in force"),
            Some(*bundle),
        ));
    }
    if let Some(s) = successor {
        if !seated(s) {
            return Err(refused(
                format!("canonical_successor_not_seated: {s} is no seat in force"),
                Some(*bundle),
            ));
        }
    }
    Ok(SeatChange {
        bundle: *bundle,
        withdrawn: key.to_owned(),
        successor: successor.map(str::to_owned),
    })
}
