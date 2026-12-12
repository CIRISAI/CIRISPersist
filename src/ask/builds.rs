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

/// What the standing reading of one manifest row measured: the verdict `S`
/// (Verify's, for the family asked) and whether this node holds the blob.
pub(crate) struct Judged<S> {
    /// The verdict.
    pub(crate) standing: S,
    /// Whether the blob at the row's descriptor is held here.
    pub(crate) blob_held: bool,
}

/// **The one standing reading both manifest families share** (CC 3.1.2.1:
/// the file-tree manifest's "standing, projects, owner's acceptance, faults,
/// verdicts and read answer are the build manifest's"). The row `row`, the
/// blob its `descriptor` member (`build` or `tree`) names, and each root
/// grant held about the signer are presented to `judge`, which is Verify's
/// evaluation for the family. The first grant under which `stands` holds is
/// the answer, else the verdict under the last grant tried (or under none).
///
/// # Errors
/// [`RootError::Waiting`] naming `row` where it is not held;
/// [`RootError::Directory`] and [`RootError::Gather`] for a failed read.
pub(crate) async fn judge_row<D, S>(
    dir: &D,
    row: &RowId,
    descriptor: &str,
    stands: impl Fn(&S) -> bool,
    judge: impl Fn(&bs::StandingInput<'_>) -> S,
) -> Result<Judged<S>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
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
    let blob = match manifest_hash_of(&decoded.payload, descriptor) {
        Some(h) => match dir.get_blob(&h).await {
            Ok(Some(crate::federation::blobs::BlobBody::Inline(b))) => Some(b),
            Ok(_) => None,
            Err(e) => {
                return Err(RootError::Directory(Box::new(
                    crate::federation::Error::Backend(format!("manifest blob: {e}")),
                )))
            }
        },
        None => None,
    };
    let blob_held = blob.is_some();
    let blob = blob.unwrap_or_default();
    let bundles = held_bundles(dir).await?;
    // `GRANT_FAMILY` is already the family id (`trust:.job:.version`).
    let grants = rows::rows_about_in_family(dir, GRANT_FAMILY, &pipeline).await?;
    let mut last: Option<S> = None;
    for g in &grants {
        let gb = grant_bytes(dir, g, &pipeline).await?;
        let keys = crate::ask::admit::key_directory_over(dir, &gb.statements(&[statement])).await?;
        let owner = gb.owner(&keys);
        let grant: Vec<&[u8]> = gb.grant.iter().map(Vec::as_slice).collect();
        let gw: Vec<&[u8]> = gb.grant_withdrawals.iter().map(Vec::as_slice).collect();
        let an: Vec<&[u8]> = gb.answers.iter().map(Vec::as_slice).collect();
        let aw: Vec<&[u8]> = gb.answer_withdrawals.iter().map(Vec::as_slice).collect();
        let standing = judge(&bs::StandingInput {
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
        if stands(&standing) {
            return Ok(Judged {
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
            let keys = crate::ask::admit::key_directory_over(dir, &[statement.as_slice()]).await?;
            let owner = bs::GranteeOwner::of_live(&[], &[]);
            judge(&bs::StandingInput {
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
    Ok(Judged {
        standing,
        blob_held,
    })
}

/// How many rows deep the cited-rows walk goes (CC 3.1.2.1, "Builds that
/// compose"). A cited row past the bound reads as not held, so the row that
/// cites it WAITS: never a pass.
pub(crate) const CITES_DEPTH: usize = 8;

/// The descriptor member and Verify's evaluation of a manifest family.
fn descriptor_of(kind: bs::ManifestKind) -> &'static str {
    match kind {
        bs::ManifestKind::Build => "build",
        bs::ManifestKind::FileTree => "tree",
        bs::ManifestKind::Approval => "evidence_refs",
    }
}

/// Which manifest family the row `id` is (by its family id), where it is held
/// and is one; `None` for a row not held or not a manifest row.
async fn manifest_kind_of<D>(dir: &D, id: &RowId) -> Result<Option<bs::ManifestKind>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let voices = dir.edition2_voices(id).await?;
    let Some(statement) = voices.first() else {
        return Ok(None);
    };
    let Ok(decoded) = rows::decode_statement(statement) else {
        return Ok(None);
    };
    let family = |f: &str| ciris_verify_core::namespace_match::family_id(f);
    Ok(if decoded.family == family(BUILD_MANIFEST_FAMILY) {
        Some(bs::ManifestKind::Build)
    } else if decoded.family == family(crate::ask::file_trees::FILE_MANIFEST_FAMILY) {
        Some(bs::ManifestKind::FileTree)
    } else {
        None
    })
}

/// **Own verdict, then the cited rows' folded in** (CC 3.1.2.1, "Builds that
/// compose"). The row's own standing is [`judge_row`]'s; each row id in its
/// `refs.also.cites` (a build or a tree row) gets its own standing the same
/// way and its own cites folded first, to [`CITES_DEPTH`] with a visited
/// set; Verify's `fold_cited` decides. Not held, not a manifest row, past
/// the bound, or a cycle: reads as not held, so the citing row waits.
pub(crate) async fn composed<D>(
    dir: &D,
    row: &RowId,
    kind: bs::ManifestKind,
) -> Result<Judged<bs::BuildStanding>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let own = judge_kind(dir, row, kind).await?;
    if own.standing.cites.is_empty() {
        return Ok(own);
    }
    // Gather: every reachable cited row's own standing, breadth first.
    let mut nodes: std::collections::BTreeMap<[u8; 32], bs::BuildStanding> = Default::default();
    let mut frontier: Vec<[u8; 32]> = own.standing.cites.clone();
    for _depth in 1..=CITES_DEPTH {
        let mut next = Vec::new();
        for id in frontier {
            if id == row.0 || nodes.contains_key(&id) {
                continue;
            }
            let rid = RowId(id);
            let Some(k) = manifest_kind_of(dir, &rid).await? else {
                continue;
            };
            let j = judge_kind(dir, &rid, k).await?;
            next.extend(j.standing.cites.iter().copied());
            nodes.insert(id, j.standing);
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    // Fold, deepest first; a row on the path being folded is a cycle.
    fn fold(
        id: &[u8; 32],
        depth: usize,
        path: &mut Vec<[u8; 32]>,
        nodes: &std::collections::BTreeMap<[u8; 32], bs::BuildStanding>,
        memo: &mut std::collections::BTreeMap<[u8; 32], bs::BuildStanding>,
    ) -> bool {
        if memo.contains_key(id) {
            return true;
        }
        if depth > CITES_DEPTH || path.contains(id) {
            return false;
        }
        let Some(own) = nodes.get(id) else {
            return false;
        };
        path.push(*id);
        for c in &own.cites {
            fold(c, depth + 1, path, nodes, memo);
        }
        path.pop();
        let folded = bs::fold_cited(own.clone(), |c| memo.get(c));
        memo.insert(*id, folded);
        true
    }
    let mut memo = std::collections::BTreeMap::new();
    let mut path = vec![row.0];
    for c in &own.standing.cites {
        fold(c, 1, &mut path, &nodes, &mut memo);
    }
    let standing = bs::fold_cited(own.standing, |c| memo.get(c));
    Ok(Judged {
        standing,
        blob_held: own.blob_held,
    })
}

pub(crate) async fn judge_kind<D>(
    dir: &D,
    row: &RowId,
    kind: bs::ManifestKind,
) -> Result<Judged<bs::BuildStanding>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    judge_row(
        dir,
        row,
        descriptor_of(kind),
        |s: &bs::BuildStanding| s.stands,
        |i| match kind {
            // An approval's blob is the tree it cites; an empty slice is a
            // blob this node does not hold, and the verdict waits.
            bs::ManifestKind::Approval => {
                bs::evaluate_approval_standing(i, (!i.blob.is_empty()).then_some(i.blob))
            }
            _ => bs::evaluate_manifest_standing(kind, i),
        },
    )
    .await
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
    let j = composed(dir, row, bs::ManifestKind::Build).await?;
    Ok(BuildEntry {
        row: *row,
        standing: j.standing,
        blob_held: j.blob_held,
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
    let mut out = Vec::new();
    for id in manifest_rows_of(
        dir,
        BUILD_MANIFEST_FAMILY,
        "build",
        "provenance:build_manifest",
        project,
        version,
        target,
    )
    .await?
    {
        out.push(build_standing(dir, &id).await?);
    }
    Ok(out)
}

/// The rows of `family` held for `project` at `version` (every target, or
/// `target`), ordered by row id: those whose payload's `descriptor` member
/// (`build`, or `tree`) names that project and version. A row that does not
/// is passed over. `stem` is the dimension's family stem
/// (`provenance:build_manifest`); a `target` asks for the dimension
/// `{stem}:{target}:v1`. Shared by the two manifest families (CC 3.1.2.1).
///
/// # Errors
/// [`RootError::Directory`] and [`RootError::Gather`] for a failed read.
pub(crate) async fn manifest_rows_of<D>(
    dir: &D,
    family: &str,
    descriptor: &str,
    stem: &str,
    project: &str,
    version: &str,
    target: Option<&str>,
) -> Result<Vec<RowId>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let family = ciris_verify_core::namespace_match::family_id(family);
    let mut out = Vec::new();
    for id in dir.edition2_rows_of_family(&family).await? {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let Some(p) = r.payload.as_ref() else {
            continue;
        };
        let Some(desc) = p.get_text(descriptor) else {
            continue;
        };
        let text = |m: &str| desc.get_text(m).and_then(Value::as_text).map(str::to_owned);
        if text("project").as_deref() != Some(project)
            || text("version").as_deref() != Some(version)
        {
            continue;
        }
        if let Some(t) = target {
            let dim = p.get_text("dimension").and_then(Value::as_text);
            if dim != Some(format!("{stem}:{t}:v1").as_str()) {
                continue;
            }
        }
        out.push(id);
    }
    Ok(out)
}

/// `{descriptor}.manifest_hash` of a manifest row's payload (`build` of a
/// build row, `tree` of a file-tree row), where it reads.
pub(crate) fn manifest_hash_of(payload: &Value, descriptor: &str) -> Option<[u8; 32]> {
    // An approval names its blob by digest only: `evidence_refs[0]`.
    let h = if descriptor == "evidence_refs" {
        payload.get_text("evidence_refs")?.as_array()?.first()?
    } else {
        payload.get_text(descriptor)?.get_text("manifest_hash")?
    };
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
