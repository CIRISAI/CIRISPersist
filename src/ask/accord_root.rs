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

/// The acceptance edges `author` signed: whether it signed any at all, and
/// the attached head of each that attaches a root.
async fn edges_of<D>(dir: &D, author: &str) -> Result<(bool, BTreeSet<RowId>), RootError>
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
    let mut any = false;
    let mut acks: BTreeSet<RowId> = BTreeSet::new();
    let mut lacks = Vec::new();
    for id in ids {
        match rows::load_row(dir, &id).await? {
            Loaded::Row(row) => {
                let is_edge = row
                    .payload
                    .as_ref()
                    .and_then(|p| p.get_text("dimension"))
                    .and_then(ciris_verify_core::cde::Value::as_text)
                    == Some(ACCEPTS_DIMENSION);
                any |= is_edge;
                // the edge's attached head as the crate reads it
                // (`RootGrant::attached_head`), not a refs entry: where the
                // digest is already among the row's names, `PGrant::edge`
                // adds no refs entry for it
                if let Ok(edge) = PGrant::edge(&row) {
                    if let Some(head) = crate::present::k5::root::RootGrant::attached_head(&edge) {
                        acks.insert(*head);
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
    Ok((any, acks))
}

/// The seat lane's owner reading of `node` (CC 3.2): its one live owner and
/// the live owner-binding rows, over its held ownership rows (not by room
/// keys). The crate answers.
///
/// # Errors
/// [`RootError::Waiting`] for an incomplete set; [`RootError::Present`] for a
/// failed read.
pub async fn owner_of<D>(dir: &D, node: &str) -> Result<crate::ask::seats::OwnerReading, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(
        dir,
        &ciris_verify_core::namespace_match::family_id(crate::ask::audience::OWNERSHIP_PREFIX),
        node,
    )
    .await?;
    let ids = crate::ask::audience::not_by_room_keys(dir, &ids)
        .await
        .map_err(|e| RootError::Present {
            id: None,
            why: e.to_string(),
        })?;
    crate::ask::seats::owner_reading(dir, &node.to_owned(), &ids)
        .await
        .map_err(|e| match e {
            crate::ask::seats::AskError::Waiting { lacks, .. } => RootError::Waiting { lacks },
            other => RootError::Present {
                id: None,
                why: other.to_string(),
            },
        })
}

/// The node's reader (CC 3.2, the Constitution's C4): its OWNER's
/// acceptance edges; the node's own edges are read only while its owner has
/// signed no acceptance edge at all (the owner's first edge ends that for
/// good), and an unowned node reads its own. Each edge's attached head is
/// an acknowledgement, anchored at the baked genesis. The edges carry no
/// refs, so they are presented as concurrent (C5; Kernel K1), listed in
/// row-id order. `None` where the edges read attach no bundle: the caller
/// reads at the anchor ([`crate::ask::root::reader_for`]).
///
/// # Errors
/// [`RootError`] for a failed read; an edge or ownership row not yet
/// presentable is waited on.
pub async fn node_reader<D>(dir: &D, node: &str) -> Result<Option<ReaderAcks>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let owner = owner_of(dir, node).await?.owner;
    let acks = match owner {
        Some(o) => {
            let (owner_signed, owner_acks) = edges_of(dir, &o).await?;
            if owner_signed {
                owner_acks
            } else {
                edges_of(dir, node).await?.1
            }
        }
        None => edges_of(dir, node).await?.1,
    };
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

/// Why a root grant does not confer the scope asked.
#[derive(Debug, thiserror::Error)]
pub enum GrantRefusal {
    /// The root lane could not be read, or the row is no root grant.
    #[error("accord_root: {0}")]
    Root(#[from] RootError),
    /// The crate says the grant does not resolve for this reader.
    #[error("root_grant_not_in_force: {reason} (waits on {waits_on:?})")]
    NotInForce {
        /// The crate's reason.
        reason: &'static str,
        /// The row the crate waits on, where one is named.
        waits_on: Option<RowId>,
    },
    /// The grant is in force, and its duty does not cover the scope asked
    /// (CC 4.5.5, directional: a held `infra:attest` covers a wanted
    /// `infra:attest:provenance:build_manifest`, never the reverse).
    #[error("root_grant_scope_not_covered: {held} does not cover {wanted}")]
    ScopeNotCovered {
        /// The grant's duty.
        held: String,
        /// The scope asked.
        wanted: String,
    },
    /// The grant is in force, and its `projects` set does not list the
    /// project asked.
    #[error("root_grant_project_not_listed: {0}")]
    ProjectNotListed(String),
    /// The grant is in force, and the owner of its key has not accepted it
    /// (CC 3.1.2.1: it confers nothing until then).
    #[error("root_grant_not_accepted: {0}")]
    NotAccepted(String),
}

/// **Does the root grant `grant` confer `wanted` (and `project`) on its key,
/// for `reader`?** The crate answers whether the grant is in force
/// (`Root::grant_in_force`); the directional sub-scope match is the crate's
/// `seat::covers(held, wanted)`, asked after; a `project` is matched against
/// the grant's `projects` member; then the owner's acceptance
/// ([`owner_accepted`]).
///
/// # Errors
/// [`GrantRefusal`].
pub async fn grant_confers<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    grant: &RowId,
    wanted: &str,
    project: Option<&str>,
) -> Result<crate::ask::root::GrantReading, GrantRefusal>
where
    D: FederationDirectory + ?Sized,
{
    let r = crate::ask::root::grant_in_force(dir, reader, grant).await?;
    if let Err(reason) = r.in_force {
        return Err(GrantRefusal::NotInForce {
            reason,
            waits_on: r.waits_on,
        });
    }
    if !crate::present::k5::seat::covers(&r.duty, wanted) {
        return Err(GrantRefusal::ScopeNotCovered {
            held: r.duty.clone(),
            wanted: wanted.to_owned(),
        });
    }
    if let Some(p) = project {
        if !r.projects.iter().any(|x| x == p) {
            return Err(GrantRefusal::ProjectNotListed(p.to_owned()));
        }
    }
    owner_accepted(dir, grant, &r.to).await?;
    Ok(r)
}

/// The owner's acceptance of `grant` (CC 3.1.2.1; the Constitution's C3):
/// the key's ONE live owner (the seat lane's owner reading) authored a
/// `membership:acceptance:v1` at `cohort_scope` `federation` that names the
/// grant under `refs.answers` and cites exactly one owner binding under
/// `refs.also.cites`, that binding live; and the crate concludes that row
/// (`ask::seats::row_concluded`).
async fn owner_accepted<D>(dir: &D, grant: &RowId, key: &str) -> Result<(), GrantRefusal>
where
    D: FederationDirectory + ?Sized,
{
    let not = |why: String| GrantRefusal::NotAccepted(why);
    let reading = owner_of(dir, key).await?;
    let Some(owner) = reading.owner.clone() else {
        return Err(not(format!("{key} has no one live owner")));
    };
    for id in rows::rows_naming(dir, grant)
        .await
        .map_err(RootError::from)?
    {
        let Loaded::Row(row) = rows::load_row(dir, &id).await.map_err(RootError::from)? else {
            continue;
        };
        let text = |k: &str| {
            row.payload
                .as_ref()
                .and_then(|p| p.get_text(k))
                .and_then(ciris_verify_core::cde::Value::as_text)
                .map(str::to_owned)
        };
        let answers = row
            .refs
            .iter()
            .any(|n| n.role == "answers" && n.row == *grant);
        let cites: Vec<RowId> = row
            .refs
            .iter()
            .filter(|n| n.role == "also:cites")
            .map(|n| n.row)
            .collect();
        if text("dimension").as_deref() == Some("membership:acceptance:v1")
            && text("cohort_scope").as_deref() == Some("federation")
            && acceptance_rule(
                &row.sub,
                row.author.as_deref(),
                row.voices.iter().map(|v| v.key.as_str()),
                key,
                &owner,
            )
            .is_ok()
            && answers
            && cites.len() == 1
            && reading.live.contains(&cites[0])
            && crate::ask::seats::row_concluded(dir, &id)
                .await
                .map_err(|e| not(e.to_string()))?
        {
            return Ok(());
        }
    }
    Err(not(format!(
        "no concluded acceptance of the grant by {key}'s owner {owner}"
    )))
}

/// Who an acceptance of a grant is by and about (CC 3.1.2.1): its `sub` is
/// the grantee `key` ([`ACCEPTANCE_OTHER_GRANTEE`] otherwise), its author is
/// the key's one live owner, and neither the author nor any voice is the
/// grantee ([`ACCEPTANCE_BY_GRANTEE`] otherwise).
///
/// [`ACCEPTANCE_OTHER_GRANTEE`]: crate::ask::produce::ACCEPTANCE_OTHER_GRANTEE
/// [`ACCEPTANCE_BY_GRANTEE`]: crate::ask::produce::ACCEPTANCE_BY_GRANTEE
fn acceptance_rule<'a>(
    sub: &str,
    author: Option<&str>,
    mut voices: impl Iterator<Item = &'a str>,
    key: &str,
    owner: &str,
) -> Result<(), &'static str> {
    use crate::ask::produce::{ACCEPTANCE_BY_GRANTEE, ACCEPTANCE_OTHER_GRANTEE};
    if sub != key {
        return Err(ACCEPTANCE_OTHER_GRANTEE);
    }
    if owner == key || author == Some(key) || voices.any(|v| v == key) {
        return Err(ACCEPTANCE_BY_GRANTEE);
    }
    if author != Some(owner) {
        return Err("acceptance_not_by_owner");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::acceptance_rule;
    use crate::ask::produce::{ACCEPTANCE_BY_GRANTEE, ACCEPTANCE_OTHER_GRANTEE};

    /// The read refuses an acceptance the grantee signed, one about another
    /// grantee, and one not by the owner; it reads the owner's own.
    #[test]
    fn the_read_refuses_a_grantee_signed_acceptance() {
        let (key, owner) = ("urn:pipeline", "urn:owner");
        assert_eq!(
            acceptance_rule(key, Some(owner), [key].into_iter(), key, owner),
            Err(ACCEPTANCE_BY_GRANTEE),
            "a voice by the grantee"
        );
        assert_eq!(
            acceptance_rule(key, Some(key), [key].into_iter(), key, owner),
            Err(ACCEPTANCE_BY_GRANTEE),
            "authored by the grantee"
        );
        assert_eq!(
            acceptance_rule(owner, Some(owner), [owner].into_iter(), key, owner),
            Err(ACCEPTANCE_OTHER_GRANTEE),
            "about the owner, not the grantee"
        );
        assert_eq!(
            acceptance_rule(
                key,
                Some("urn:other"),
                ["urn:other"].into_iter(),
                key,
                owner
            ),
            Err("acceptance_not_by_owner")
        );
        assert_eq!(
            acceptance_rule(key, Some(owner), [owner].into_iter(), key, owner),
            Ok(())
        );
    }
}
