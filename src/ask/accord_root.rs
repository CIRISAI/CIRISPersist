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
use crate::federation::edition2::emit::{
    family_of_dimension, family_of_statement, is_of_target_family,
};
use crate::federation::edition2::genesis::{reader_anchor, Anchor, PlacedHolder};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::root::{PGrant, ACCEPTS_DIMENSION, GRANT_FAMILY};
use ciris_verify_core::edition2::build_standing as bs;
use std::collections::BTreeSet;

/// The acceptance edges `author` signed: whether it signed any at all, and
/// the attached head of each that attaches a root.
async fn edges_of<D>(dir: &D, author: &str) -> Result<(bool, BTreeSet<RowId>), RootError>
where
    D: FederationDirectory + ?Sized,
{
    let (any, acks, _, _) = edges_scan(dir, author).await?;
    Ok((any, acks))
}

/// One held, unwithdrawn `trust:accepts:v1` edge an author signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveAcceptance {
    /// The edge's row id.
    pub row_id: RowId,
    /// The root it accepts: the edge's `sub`, the lineage name.
    pub root: String,
    /// The held statement bytes of the edge, ready for
    /// `produce::accept_root_withdraw`.
    pub statement: Vec<u8>,
}

/// v62.9.0 — **the live acceptances** `author` signed: its held
/// `trust:accepts:v1` edges that no held withdrawal retires, the same set
/// the node's reader counts ([`node_reader`]), whether or not an edge names an
/// attached head. Read by the family index, no scan.
///
/// # Errors
/// [`RootError`].
pub async fn live_acceptances<D>(dir: &D, author: &str) -> Result<Vec<LiveAcceptance>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(edges_scan(dir, author).await?.2)
}

/// One held `trust:accepts:v1` edge an author signed, live or withdrawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedAcceptance {
    /// The edge's row id.
    pub row_id: RowId,
    /// The root it accepts: the edge's `sub`, the lineage name.
    pub root: String,
    /// Whether a held withdrawal by the author retires the edge.
    pub withdrawn: bool,
}

/// v63.0.0 — **every acceptance** `author` signed: each held
/// `trust:accepts:v1` edge, live or withdrawn. Read by the family index, in
/// the same scan as [`live_acceptances`].
///
/// # Errors
/// [`RootError::Waiting`] when an id the family index lists is not yet held
/// and presentable: that is not "never accepted".
pub async fn acceptances_signed<D>(
    dir: &D,
    author: &str,
) -> Result<Vec<SignedAcceptance>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(edges_scan(dir, author).await?.3)
}

/// v63.0.0 — whether `author` ever signed an acceptance of `root`, live or
/// withdrawn ([`acceptances_signed`]).
///
/// # Errors
/// As [`acceptances_signed`].
pub async fn ever_accepted<D>(dir: &D, author: &str, root: &str) -> Result<bool, RootError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(acceptances_signed(dir, author)
        .await?
        .iter()
        .any(|a| a.root == root))
}

async fn edges_scan<D>(
    dir: &D,
    author: &str,
) -> Result<
    (
        bool,
        BTreeSet<RowId>,
        Vec<LiveAcceptance>,
        Vec<SignedAcceptance>,
    ),
    RootError,
>
where
    D: FederationDirectory + ?Sized,
{
    let mut live: Vec<LiveAcceptance> = Vec::new();
    let mut signed: Vec<SignedAcceptance> = Vec::new();
    let family = family_of_dimension(ACCEPTS_DIMENSION).unwrap_or_else(|| GRANT_FAMILY.to_owned());
    // v62.7.0 (CIRISPersist#1330) — the family's rows by its index, kept to
    // the author's by their heads; no scan.
    let in_family = rows::rows_by_family(dir, &family).await?;
    let heads = rows::heads(dir, &in_family).await?;
    let ids: Vec<RowId> = in_family
        .into_iter()
        .filter(|i| {
            heads
                .get(i)
                .is_some_and(|h| h.author.as_deref() == Some(author))
        })
        .collect();
    let mut any = false;
    let mut acks: BTreeSet<RowId> = BTreeSet::new();
    let mut named: Vec<(RowId, RowId)> = Vec::new();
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
                // v62.9.0 — an edge its author withdrew
                // (`produce::accept_root_withdraw`) attaches no root.
                let withdrawn = is_edge
                    && matches!(
                        crate::ask::withdrawals::withdrawn_held(dir, &row).await?,
                        Ok(Some(_))
                    );
                if is_edge {
                    signed.push(SignedAcceptance {
                        row_id: row.id,
                        root: row.sub.clone(),
                        withdrawn,
                    });
                }
                if withdrawn {
                    continue;
                }
                if is_edge {
                    if let Some(v) = row.voices.first() {
                        if let Some(statement) = dir.edition2_statement(&v.statement_id).await? {
                            live.push(LiveAcceptance {
                                row_id: row.id,
                                root: row.sub.clone(),
                                statement,
                            });
                        }
                    }
                }
                // the edge's attached head as the crate reads it
                // (`RootGrant::attached_head`), not a refs entry: where the
                // digest is already among the row's names, `PGrant::edge`
                // adds no refs entry for it
                if let Ok(edge) = PGrant::edge(&row) {
                    if let Some(head) = crate::present::k5::root::RootGrant::attached_head(&edge) {
                        named.push((row.id, *head));
                    }
                }
            }
            Loaded::Absent | Loaded::NotPresentable { .. } => lacks.push(id),
            // v62.8.0 — found by the author index: an unproven acceptance is
            // no one's edge yet, and nobody waits on it.
            Loaded::Object { .. } | Loaded::Unproven { .. } => {}
        }
    }
    if !lacks.is_empty() {
        return Err(RootError::Waiting {
            lacks,
            not_presentable: Vec::new(),
        });
    }
    acks.extend(attached_heads(dir, &named).await?);
    Ok((any, acks, live, signed))
}

/// v63.3.0 (CC 3.2 T4a, T6) — **the heads the acceptance edges `named`
/// attach** (edge id, the head it names). An edge carried from before the
/// gate ([`FederationDirectory::root_edges_carried`], recorded at the upgrade)
/// attaches the head it names, as under the code that admitted it. Any other
/// edge attaches only the node's anchored head ([`reader_anchor`]) or a
/// bundle that counts and descends from it (`root::descent_of`, the Kernel's
/// lines); an edge naming any other head concludes nothing: it is held, never
/// refused, and attaches once its head is held, counted and on the line.
async fn attached_heads<D>(dir: &D, named: &[(RowId, RowId)]) -> Result<Vec<RowId>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<RowId> = named.iter().map(|(e, _)| *e).collect();
    let carried = dir.root_edges_carried(&ids).await?;
    let anchor = match reader_anchor() {
        Anchor::ObjectId(a) => Some(a),
        _ => None,
    };
    let mut lines = None;
    let mut out = Vec::new();
    for (edge, head) in named {
        let attaches = if carried.contains(edge) || anchor == Some(head.0) {
            true
        } else if let Some(a) = anchor {
            // Only a held object can be a counted bundle: one indexed read
            // before the lineage.
            if !matches!(rows::load_row(dir, head).await?, Loaded::Object { .. }) {
                continue;
            }
            if lines.is_none() {
                lines = Some(crate::ask::root::bundle_lines(dir).await?);
            }
            matches!(
                crate::ask::root::descent_of(lines.as_ref().expect("read above"), &head.0, &a),
                ciris_verify_core::edition2::build_standing::Descent::SameOrLater
            )
        } else {
            false
        };
        if attaches {
            out.push(*head);
        }
    }
    Ok(out)
}

/// The seat lane's owner reading of `node` (CC 3.2): its one live owner and
/// the live owner-binding rows, over its held ownership rows (not by room
/// keys). The crate answers.
///
/// # Errors
/// [`RootError::Waiting`] for an incomplete set; [`RootError::Present`] for a
/// failed read.
pub async fn owner_of<D>(
    dir: &D,
    node: &str,
    reader: crate::ask::seats::Reader<'_>,
) -> Result<crate::ask::seats::OwnerReading, RootError>
where
    D: FederationDirectory + ?Sized,
{
    owner_of_in(dir, node, None, reader).await
}

/// [`owner_of`], over the ownership rows in `allowed` only where it is given
/// (v62.8.0: the rows of a causal past, so a binding made after it does not
/// show). A withdrawal of a binding is still read at the head
/// (`seats::owner_reading`): see [`crate::ask::claim_build`].
///
/// # Errors
/// As [`owner_of`].
pub async fn owner_of_in<D>(
    dir: &D,
    node: &str,
    allowed: Option<&BTreeSet<RowId>>,
    reader: crate::ask::seats::Reader<'_>,
) -> Result<crate::ask::seats::OwnerReading, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let mut ids = rows::rows_about_in_family(
        dir,
        &ciris_verify_core::namespace_match::family_id(crate::ask::audience::OWNERSHIP_PREFIX),
        node,
    )
    .await?;
    if let Some(a) = allowed {
        ids.retain(|i| a.contains(i));
    }
    let ids = crate::ask::audience::not_by_room_keys(dir, &ids)
        .await
        .map_err(|e| RootError::Present {
            id: None,
            why: e.to_string(),
        })?;
    crate::ask::seats::owner_reading_in(dir, &node.to_owned(), &ids, allowed, reader)
        .await
        .map_err(|e| match e {
            crate::ask::seats::AskError::Waiting {
                lacks,
                not_presentable,
            } => RootError::Waiting {
                lacks,
                not_presentable: not_presentable
                    .into_iter()
                    .map(|(id, why)| (id, why.to_string()))
                    .collect(),
            },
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
/// an acknowledgement, anchored at the node's trust-edge anchor ([`reader_anchor`]: the baked genesis). The edges carry no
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
    let owner = owner_of(dir, node, crate::ask::seats::Reader::Everyone)
        .await?
        .owner;
    // v63.1.0 -- the node's OWN edges are authored under the identity it signs
    // as: a key seated in a person's roster signs as that person
    // ([`crate::ask::party::bound_identity`]), an unbound key as itself. The
    // ownership read stays on the node's key.
    let signs_as = crate::ask::party::bound_identity(dir, &node.to_owned())
        .await
        .map_err(|e| RootError::Present {
            id: None,
            why: format!("the identity the node signs as: {e}"),
        })?
        .unwrap_or_else(|| node.to_owned());
    let acks = match owner {
        Some(o) => {
            let (owner_signed, owner_acks) = edges_of(dir, &o).await?;
            if owner_signed {
                owner_acks
            } else {
                edges_of(dir, &signs_as).await?.1
            }
        }
        None => edges_of(dir, &signs_as).await?.1,
    };
    if acks.is_empty() {
        return Ok(None);
    }
    let Anchor::ObjectId(anchor) = reader_anchor() else {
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

/// The reader of the node a directory belongs to, asked only where it
/// matters: with no more than one valid bundle held every reader reads the
/// same, so `None` is answered without reading the node's edges. With several
/// valid bundles it is [`node_reader`] for the node key the host set on the
/// directory (`FederationDirectory::node_key_id`).
///
/// A directory whose node key is not an identity-ref (an earlier-form id)
/// names a node with no composite key: it cannot author an acceptance edge, so
/// its reader acknowledged nothing and reads at its anchor (`None`).
///
/// # Errors
/// As [`node_reader`]; and, with several valid bundles held,
/// [`RootError::Undecided`] (`node_identity_unknown`) where the directory
/// names no node: the identity
/// is genuinely unknown, and nothing is read at the anchor in its place (a
/// caller that wants the anchor asks `..._for(.., None, ..)`).
pub async fn directory_reader<D>(dir: &D) -> Result<Option<ReaderAcks>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    if crate::ask::root::counted_bundles(dir).await?.len() <= 1 {
        return Ok(None);
    }
    match dir.node_key_id() {
        Some(node) => {
            if ciris_verify_core::edition2::is_identity_ref(&node) {
                node_reader(dir, &node).await
            } else {
                Ok(None)
            }
        }
        other => Err(RootError::Undecided {
            what: format!(
                "node_identity_unknown: several bundles are held and this directory does not \
                 know which node it belongs to ({other:?})"
            ),
            row: None,
        }),
    }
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

/// v62.6.0 (CIRISPersist#1325; CIRISServer 0.7.0) — what [`key_confers`]
/// found for one key.
#[derive(Debug)]
pub enum KeyConfers {
    /// A root grant held here confers the scope (and project) on the key,
    /// and the key's owner accepted it. The second member is the **owner's
    /// acceptance row**: the `refs.also.stands_on` a
    /// [`crate::ask::produce::build_manifest`] draft names (v62.8.0,
    /// CIRISPersist#1325; CC 3.1.2.1 "the acceptance the row stands on").
    Yes(crate::ask::root::GrantReading, RowId),
    /// No grant held here confers it. Each grant row held about the key,
    /// with why it does not.
    No(Vec<(RowId, GrantRefusal)>),
    /// No grant confers it yet, and a row the answer needs is not held.
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
}

/// v62.6.0 (CIRISPersist#1325) — **does any root grant held here confer
/// `wanted` (and `project`) on `key`?** The grant a reader would have to
/// hold in hand for [`grant_confers`], found by the key: every row of the
/// grant family whose `sub` is `key` (a pipeline grant's `sub` is the
/// pipeline's key), each asked of [`grant_confers`]. A build pipeline's
/// standing for a project is
/// `key_confers(dir, reader, key, "infra:attest:provenance:build_manifest", Some(project))`.
///
/// `Yes` on the first grant that confers. Otherwise `Waiting` where some
/// grant waits on a row not held, else `No` with each grant's refusal. A row
/// of the family that is no root grant (an acceptance) is passed over. "None
/// held" and "could not read" stay apart (CSD-144): a directory or gathering
/// failure is an `Err`, never a `No`.
///
/// # Errors
/// [`RootError::Directory`] and [`RootError::Gather`] for a failed read.
pub async fn key_confers<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    key: &str,
    wanted: &str,
    project: Option<&str>,
) -> Result<KeyConfers, RootError>
where
    D: FederationDirectory + ?Sized,
{
    // `GRANT_FAMILY` is already the family id (`trust:.job:.version`).
    let ids = rows::rows_about_in_family(dir, GRANT_FAMILY, key)
        .await
        .map_err(|e| RootError::Gather(Box::new(e)))?;
    let mut refused = Vec::new();
    let mut lacks: BTreeSet<RowId> = BTreeSet::new();
    for id in ids {
        match grant_confers_accepted(dir, reader, &id, wanted, project).await {
            Ok((r, acceptance)) => return Ok(KeyConfers::Yes(r, acceptance)),
            Err(GrantRefusal::Root(e @ (RootError::Directory(_) | RootError::Gather(_)))) => {
                return Err(e)
            }
            Err(GrantRefusal::Root(RootError::Waiting { lacks: l, .. })) => lacks.extend(l),
            // Not a root grant (an acceptance shares the family).
            Err(GrantRefusal::Root(RootError::Present { .. })) => {}
            Err(GrantRefusal::NotInForce {
                waits_on: Some(w), ..
            }) => {
                lacks.insert(w);
            }
            Err(other) => refused.push((id, other)),
        }
    }
    if !lacks.is_empty() {
        return Ok(KeyConfers::Waiting {
            lacks: lacks.into_iter().collect(),
        });
    }
    Ok(KeyConfers::No(refused))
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
    grant_confers_accepted(dir, reader, grant, wanted, project)
        .await
        .map(|(r, _)| r)
}

/// [`grant_confers`], with the owner's acceptance row it found (v62.8.0): the
/// row a build or file-tree manifest row stands on (`refs.also.stands_on`).
///
/// # Errors
/// [`GrantRefusal`].
pub async fn grant_confers_accepted<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    grant: &RowId,
    wanted: &str,
    project: Option<&str>,
) -> Result<(crate::ask::root::GrantReading, RowId), GrantRefusal>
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
    let acceptance = owner_accepted(dir, grant, &r.to).await?;
    Ok((r, acceptance))
}

/// The bundles a held lineage places, as Verify's reading looks them up, and
/// the kernel's answers about their lineage ([`crate::ask::root::bundle_lines`]),
/// read together and held for one read, never stored.
pub(crate) struct HeldBundles {
    placed: Vec<ciris_verify_core::edition2::genesis::GenesisPlacement>,
    lines: std::collections::BTreeMap<[u8; 32], crate::ask::root::BundleLine>,
    /// The node's reader and the kernel's answer for each grant, asked once
    /// in this read and dropped with it ([`crate::ask::builds`]).
    pub(crate) kernel: std::sync::Mutex<KernelAsked>,
}

/// What the kernel has been asked in one read of the held bundles.
#[derive(Default)]
pub(crate) struct KernelAsked {
    /// The node's reader, or the token of why it cannot be concluded.
    pub(crate) reader: Option<Result<Option<ReaderAcks>, String>>,
    /// Per grant: the reason the kernel ends its standing, if it does.
    pub(crate) ends: std::collections::BTreeMap<RowId, Option<String>>,
    /// How many times the kernel was asked of a grant in this read.
    pub(crate) asks: usize,
}

impl bs::BundleLookup for HeldBundles {
    fn view(&self, head: &[u8; 32]) -> bs::BundleView {
        match self.placed.iter().find(|p| p.object_id == *head) {
            Some(p) => bs::BundleView::Holders(bs::BundleRoster::from_placement(p)),
            None => bs::BundleView::NotHeld,
        }
    }

    fn descends(&self, head: &[u8; 32], from: &[u8; 32]) -> bs::Descent {
        crate::ask::root::descent_of(&self.lines, head, from)
    }
}

/// Whether the root grant `grant` STANDS for its grantee `key`: **Verify's
/// reading** (`build_standing::grant_in_force`, CC 3.1.2.1, CC 3.2 T3). It
/// counts the grant over the bundle it names, reads the owner's answer and the
/// withdrawals of the grant and of the answer, and concludes nothing for an
/// acceptance the grantee signed, one about another grantee, a grantee with no
/// owner, or an acceptance made under a binding that is not live. Persist
/// presents the bytes (the grant's and the answers' statements, the live
/// owner bindings the seat lane keeps, the placed bundles, the held key
/// records) and judges none of them.
async fn owner_accepted<D>(dir: &D, grant: &RowId, key: &str) -> Result<RowId, GrantRefusal>
where
    D: FederationDirectory + ?Sized,
{
    let not = |why: String| GrantRefusal::NotAccepted(why);
    let gb = grant_bytes(dir, grant, key, None).await?;
    let keys = crate::ask::admit::key_directory_over(dir, &gb.statements(&[]))
        .await
        .map_err(rt)?;
    let owner = gb.owner(&keys);
    let bundles = held_bundles(dir).await?;
    let stmts: Vec<&[u8]> = gb.grant.iter().map(Vec::as_slice).collect();
    let g = match bs::grant_counted(&stmts, &bundles) {
        bs::Reading::Valid(g) => g,
        other => return Err(not(format!("the grant is not counted: {other:?}"))),
    };
    let gw: Vec<&[u8]> = gb.grant_withdrawals.iter().map(Vec::as_slice).collect();
    let aw: Vec<&[u8]> = gb.answer_withdrawals.iter().map(Vec::as_slice).collect();
    let an: Vec<&[u8]> = gb.answers.iter().map(Vec::as_slice).collect();
    let r = bs::grant_in_force(
        &g,
        &bs::GrantEndsInput {
            grant_withdrawals: &gw,
            answers: &an,
            answer_withdrawals: &aw,
            owner: &owner,
            keys: &keys,
            bundles: &bundles,
            stands_on: None,
        },
    );
    match r.reading {
        bs::Reading::Valid(acceptance) => Ok(RowId(acceptance)),
        bs::Reading::Waiting(w) => Err(not(format!("waiting: {w:?}"))),
        bs::Reading::Refused(why) => Err(not(why.token())),
    }
}

/// The bundles the held lineage places, for Verify's readings.
pub(crate) async fn held_bundles<D>(dir: &D) -> Result<HeldBundles, RootError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(HeldBundles {
        placed: in_force(dir, None, None).await?.valid().to_vec(),
        lines: crate::ask::root::bundle_lines(dir).await?,
        kernel: std::sync::Mutex::default(),
    })
}

/// v62.6.0 — the statements Verify reads a root grant's standing over, for
/// its grantee `key`: the grant's voices, the owner's answers and the
/// withdrawals of the grant and of the answers (the rows that name them), and
/// the grantee's owner bindings, live ones (the seat lane's reading) apart
/// from the others. Persist presents the bytes and judges none of them.
pub(crate) struct GrantBytes {
    /// Every voice of the grant row.
    pub(crate) grant: Vec<Vec<u8>>,
    /// The owner's acceptance or decline statements.
    pub(crate) answers: Vec<Vec<u8>>,
    /// Statements of any counted withdrawal of the grant.
    pub(crate) grant_withdrawals: Vec<Vec<u8>>,
    /// The owner's withdrawals of an answer.
    pub(crate) answer_withdrawals: Vec<Vec<u8>>,
    /// Every held owner binding of the grantee, every voice.
    bindings: Vec<Vec<u8>>,
    /// The live bindings' voices, one list per binding.
    live: Vec<Vec<Vec<u8>>>,
    /// The other held bindings, by row id.
    other: Vec<[u8; 32]>,
}

impl GrantBytes {
    /// Every statement handed to Verify, and `extra`: the key directory is
    /// built over these.
    pub(crate) fn statements<'a>(&'a self, extra: &[&'a [u8]]) -> Vec<&'a [u8]> {
        let mut all: Vec<&[u8]> = extra.to_vec();
        for set in [
            &self.grant,
            &self.answers,
            &self.grant_withdrawals,
            &self.answer_withdrawals,
            &self.bindings,
        ] {
            all.extend(set.iter().map(Vec::as_slice));
        }
        all
    }

    /// Who owns the grantee: Verify reads each live binding.
    pub(crate) fn owner(
        &self,
        keys: &dyn ciris_verify_core::edition2::KeyDirectory,
    ) -> bs::GranteeOwner {
        let mut live: Vec<bs::OwnerBinding> = Vec::new();
        for voices in &self.live {
            for st in voices {
                if let bs::Reading::Valid(b) = bs::read_owner_binding(st, keys) {
                    live.push(b);
                    break;
                }
            }
        }
        bs::GranteeOwner::of_live(&live, &self.other)
    }
}

/// Gather [`GrantBytes`] for `grant` and its grantee `key`.
///
/// `allowed` (v62.8.0): where given, the rows it may read the ENDS from, and
/// the bindings it may read: the causal past of the occurrence a reader
/// asks "as of its registration" about. `None` reads everything held.
pub(crate) async fn grant_bytes<D>(
    dir: &D,
    grant: &RowId,
    key: &str,
    allowed: Option<&BTreeSet<RowId>>,
) -> Result<GrantBytes, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let in_past = |i: &RowId| allowed.is_none_or(|a| a.contains(i));
    let reading = owner_of_in(dir, key, allowed, crate::ask::seats::Reader::Everyone).await?;
    let grant_statements = dir.edition2_voices(grant).await?;
    // A withdrawal counts under the family its target's statement states.
    let of_family = |w: &crate::present::PRow, target: Option<&Vec<u8>>| {
        target
            .and_then(|st| family_of_statement(st))
            .is_some_and(|(family, _)| is_of_target_family(&w.row_type, &w.family, &family))
    };
    // The rows that name the grant: the owner's answers, and the withdrawals.
    let mut answers: Vec<Vec<u8>> = Vec::new();
    let mut grant_withdrawals: Vec<Vec<u8>> = Vec::new();
    let mut answer_withdrawals: Vec<Vec<u8>> = Vec::new();
    let gather = |e: rows::Error| RootError::Gather(Box::new(e));
    for id in rows::rows_naming(dir, grant).await.map_err(gather)? {
        if !in_past(&id) {
            continue;
        }
        let Loaded::Row(row) = rows::load_row(dir, &id).await.map_err(gather)? else {
            continue;
        };
        let voices = dir.edition2_voices(&id).await?;
        match (row.row_type.as_str(), row.author.is_some()) {
            ("scores", _) => answers.extend(voices),
            ("withdraws", false) if of_family(&row, grant_statements.first()) => {
                grant_withdrawals.extend(voices);
            }
            _ => {}
        }
    }
    // The owner's withdrawals of an answer name the answer.
    for a in &answers {
        let Some(aid) = RowId::of_statement(a) else {
            continue;
        };
        for id in rows::rows_naming(dir, &aid).await.map_err(gather)? {
            if !in_past(&id) {
                continue;
            }
            if let Loaded::Row(row) = rows::load_row(dir, &id).await.map_err(gather)? {
                if row.row_type == "withdraws" && row.author.is_some() && of_family(&row, Some(a)) {
                    answer_withdrawals.extend(dir.edition2_voices(&id).await?);
                }
            }
        }
    }
    let binding_ids = rows::rows_about_in_family(
        dir,
        &ciris_verify_core::namespace_match::family_id(crate::ask::audience::OWNERSHIP_PREFIX),
        key,
    )
    .await
    .map_err(gather)?;
    let binding_ids: Vec<RowId> = binding_ids.into_iter().filter(|b| in_past(b)).collect();
    let mut bindings: Vec<Vec<u8>> = Vec::new();
    for id in &binding_ids {
        bindings.extend(dir.edition2_voices(id).await?);
    }
    let mut live = Vec::new();
    for id in &reading.live {
        live.push(dir.edition2_voices(id).await?);
    }
    let other: Vec<[u8; 32]> = binding_ids
        .iter()
        .filter(|b| !reading.live.contains(b))
        .map(|b| b.0)
        .collect();
    Ok(GrantBytes {
        grant: grant_statements,
        answers,
        grant_withdrawals,
        answer_withdrawals,
        bindings,
        live,
        other,
    })
}

fn rt<E>(e: E) -> GrantRefusal
where
    RootError: From<E>,
{
    GrantRefusal::Root(RootError::from(e))
}
