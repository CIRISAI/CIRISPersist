//! v62.6.0 (CIRISPersist#1325; CIRISServer 0.7.0) — **build manifests**:
//! whether a build pipeline's manifest row stands, and the rows held for a
//! project's version.
//!
//! Persist decides nothing here. A build row stands when Verify's reading
//! says so (`ciris_verify_core::edition2::build_standing::evaluate_build_standing`,
//! CC 3.1.2.1): the row itself, its blob, the pipeline's root grant counted
//! by the accord's holders, the owner's acceptance of that grant, and the
//! bundles. Persist presents those bytes: the row and its blob from the store,
//! and the grant's statements as [`crate::ask::accord_root`] gathers them for
//! every grant reading.
//!
//! The row is produced by [`crate::ask::produce::build_manifest`]; its blob
//! is kept by [`crate::ask::blobs`] (`Engine::put_build_manifest_bytes`) and
//! served by digest (`Engine::file_bytes`).

use crate::ask::accord_root::{grant_bytes, held_bundles};
use crate::ask::root::RootError;
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::root::GRANT_FAMILY;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::build_standing as bs;

/// The family of every build manifest row: `provenance:build_manifest:{target}`.
pub const BUILD_MANIFEST_FAMILY: &str = "provenance:build_manifest:{target}";

/// The scope a build pipeline's grant must cover for a project: the one
/// [`crate::ask::accord_root::key_confers`] asks of a pipeline's key.
pub const BUILD_MANIFEST_SCOPE: &str = "infra:attest:provenance:build_manifest";

/// One build manifest row held here, with Verify's verdict on it.
#[derive(Clone, Debug)]
pub struct BuildEntry {
    /// The build row.
    pub row: RowId,
    /// Verify's verdict: `stands`, with every measurement on the way, the
    /// refusal or what it waits on.
    pub standing: bs::BuildStanding,
    /// Whether this node holds the manifest blob (at the row's
    /// `manifest_hash`). Without it the row cannot stand here: the blob is
    /// one of its links.
    pub blob_held: bool,
}

/// **Does the build row `row` stand?** Verify's verdict over the row, the
/// blob it cites (where this node holds it), and each root grant held about
/// the row's signer, the pipeline: the first grant under which the row
/// stands is the answer, else the verdict under the last grant tried (or
/// under none, where no grant is held). A blob not held reads as an empty
/// blob, which Verify refuses as a descriptor mismatch; [`BuildEntry`] says
/// which. A read failure is an error, never a verdict (CSD-144).
///
/// # Errors
/// [`RootError::Waiting`] naming `row` where it is not held;
/// [`RootError::Directory`] and [`RootError::Gather`] for a failed read.
pub async fn build_standing<D>(dir: &D, row: &RowId) -> Result<BuildEntry, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    build_standing_in(dir, row, None).await
}

/// [`build_standing`], reading the ENDS of the pipeline's standing (the
/// withdrawals of its grant, the owner's answers and their withdrawals, the
/// owner bindings) only from `ends_from` where it is given (v62.8.0, CC
/// 3.3.6 "the build an occurrence runs": the chain "as of the occurrence's
/// registration, which is as far as the claim's causal past reaches"). `None`
/// is [`build_standing`]. The grant's own statements and the key records are
/// read as held in both: see [`crate::ask::claim_build`] for what that leaves.
///
/// # Errors
/// As [`build_standing`].
pub async fn build_standing_in<D>(
    dir: &D,
    row: &RowId,
    ends_from: Option<&std::collections::BTreeSet<RowId>>,
) -> Result<BuildEntry, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let blob = {
        let voices = dir.edition2_voices(row).await?;
        let Some(statement) = voices.first() else {
            return Err(RootError::Waiting { lacks: vec![*row] });
        };
        let decoded = rows::decode_statement(statement).map_err(|why| RootError::Present {
            id: Some(*row),
            why: why.to_owned(),
        })?;
        match manifest_hash_of(&decoded.payload) {
            Some(h) => match dir.get_blob(&h).await {
                Ok(Some(crate::federation::blobs::BlobBody::Inline(b))) => Some(b),
                Ok(_) => None,
                Err(e) => {
                    return Err(RootError::Directory(Box::new(
                        crate::federation::Error::Backend(format!("build manifest blob: {e}")),
                    )))
                }
            },
            None => None,
        }
    };
    build_standing_over(dir, row, ends_from, blob).await
}

/// [`build_standing_in`] over a directory that holds no blob store: the
/// caller passes the manifest blob where it holds it (`None`: not held).
/// v62.8.0 — the seat lane judges an occurrence through this.
///
/// # Errors
/// As [`build_standing`].
pub(crate) async fn build_standing_over<D>(
    dir: &D,
    row: &RowId,
    ends_from: Option<&std::collections::BTreeSet<RowId>>,
    blob: Option<Vec<u8>>,
) -> Result<BuildEntry, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let voices = dir.edition2_voices(row).await?;
    let Some(statement) = voices.first() else {
        return Err(RootError::Waiting { lacks: vec![*row] });
    };
    let decoded = rows::decode_statement(statement).map_err(|why| RootError::Present {
        id: Some(*row),
        why: why.to_owned(),
    })?;
    // The pipeline is the row's signer and its `sub`.
    let pipeline = decoded.sub.clone();
    let blob_held = blob.is_some();
    let blob = blob.unwrap_or_default();
    let bundles = held_bundles(dir).await?;
    // `GRANT_FAMILY` is already the family id (`trust:.job:.version`).
    let mut grants = rows::rows_about_in_family(dir, GRANT_FAMILY, &pipeline).await?;
    // As of a registration, a grant made after it is not in the chain.
    if let Some(a) = ends_from {
        grants.retain(|g| a.contains(g));
    }
    let mut last: Option<bs::BuildStanding> = None;
    for g in &grants {
        let gb = grant_bytes(dir, g, &pipeline, ends_from).await?;
        let keys =
            crate::ask::admit::key_directory_over_in(dir, &gb.statements(&[statement]), ends_from)
                .await?;
        let owner = gb.owner(&keys);
        let grant: Vec<&[u8]> = gb.grant.iter().map(Vec::as_slice).collect();
        let gw: Vec<&[u8]> = gb.grant_withdrawals.iter().map(Vec::as_slice).collect();
        let an: Vec<&[u8]> = gb.answers.iter().map(Vec::as_slice).collect();
        let aw: Vec<&[u8]> = gb.answer_withdrawals.iter().map(Vec::as_slice).collect();
        let standing = bs::evaluate_build_standing(&bs::StandingInput {
            build_row: statement,
            blob: &blob,
            keys: &keys,
            grant: &grant,
            grant_withdrawals: &gw,
            answers: &an,
            answer_withdrawals: &aw,
            owner: &owner,
            composers: None,
            bundles: &bundles,
        });
        if standing.stands {
            return Ok(BuildEntry {
                row: *row,
                standing,
                blob_held,
            });
        }
        last = Some(standing);
    }
    let standing = match last {
        Some(s) => s,
        None => {
            // No grant held about the pipeline: Verify's verdict with none.
            let keys =
                crate::ask::admit::key_directory_over_in(dir, &[statement.as_slice()], ends_from)
                    .await?;
            let owner = bs::GranteeOwner::of_live(&[], &[]);
            bs::evaluate_build_standing(&bs::StandingInput {
                build_row: statement,
                blob: &blob,
                keys: &keys,
                grant: &[],
                grant_withdrawals: &[],
                answers: &[],
                answer_withdrawals: &[],
                owner: &owner,
                composers: None,
                bundles: &bundles,
            })
        }
    };
    Ok(BuildEntry {
        row: *row,
        standing,
        blob_held,
    })
}

/// **The build manifest rows held for `project` at `version`** (every
/// target, or only `target`), each with Verify's verdict
/// ([`build_standing`]). Ordered by row id. A row whose payload does not name
/// a `build` of that project and version is passed over; one that does is
/// listed whether or not it stands, so a caller sees a refused row and why.
///
/// # Errors
/// As [`build_standing`].
pub async fn builds_of<D>(
    dir: &D,
    project: &str,
    version: &str,
    target: Option<&str>,
) -> Result<Vec<BuildEntry>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let family = ciris_verify_core::namespace_match::family_id(BUILD_MANIFEST_FAMILY);
    let mut out = Vec::new();
    for id in dir.edition2_rows_of_family(&family).await? {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let Some(p) = r.payload.as_ref() else {
            continue;
        };
        let Some(build) = p.get_text("build") else {
            continue;
        };
        let text = |m: &str| {
            build
                .get_text(m)
                .and_then(Value::as_text)
                .map(str::to_owned)
        };
        if text("project").as_deref() != Some(project)
            || text("version").as_deref() != Some(version)
        {
            continue;
        }
        if let Some(t) = target {
            let dim = p.get_text("dimension").and_then(Value::as_text);
            if dim != Some(format!("provenance:build_manifest:{t}:v1").as_str()) {
                continue;
            }
        }
        out.push(build_standing(dir, &id).await?);
    }
    Ok(out)
}

/// `build.manifest_hash` of a build row's payload, where it reads.
pub(crate) fn manifest_hash_of(payload: &Value) -> Option<[u8; 32]> {
    let h = payload.get_text("build")?.get_text("manifest_hash")?;
    let d = match h {
        Value::Bytes(b) => b.as_slice(),
        Value::Array(a) => match a.as_slice() {
            [alg, d] if alg.as_i64() == Some(-16) => d.as_bytes()?,
            _ => return None,
        },
        _ => return None,
    };
    <[u8; 32]>::try_from(d).ok()
}
