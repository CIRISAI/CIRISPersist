//! v62.8.0 (CIRISPersist#1325, CIRISConstitution#273; CIRISServer 0.7.0) --
//! **file-tree manifests**: whether a pipeline's file-tree manifest row
//! stands, and the rows held for a project's version.
//!
//! The family is the build manifest's under a second name (CC rc24, 3.1.2.1,
//! "The file-tree manifest (normative reading)"): `provenance:file_manifest:
//! {target}`, a `scores` row signed by the pipeline's key, whose payload
//! carries `tree` where a build row carries `build` (the same four members:
//! `project`, `version`, `manifest_hash`, `manifest_size`), and whose blob is
//! a `ciris-file-manifest/1` map of the files a build installs. "Every rule
//! this entry states of the build manifest's row holds of this row": its
//! standing, projects, owner's acceptance, faults, verdicts and read answer
//! are [`crate::ask::builds`]'s, and this module reads them through the same
//! walk ([`crate::ask::builds::judge_row`]).
//!
//! **Persist decodes nothing here.** The tree row reader, the tree blob check
//! (the twelve `file_manifest_*` refusals, bounded by
//! [`FILE_MANIFEST_MAX_BYTES`]) and the tree standing are Verify's. The three
//! calls persist needs stand behind one private seam, [`seam`]; connecting
//! Verify is one edit there.
//!
//! The row is produced by [`crate::ask::produce::file_manifest`]; its blob is
//! kept by [`crate::ask::blobs`] (`Engine::put_file_tree_bytes`) and served
//! by digest (`Engine::file_bytes`).

use crate::ask::builds::{decided_in, manifest_rows_of, Walk};
use crate::ask::manifest_standing::ManifestVerdict;
use crate::ask::root::RootError;
use crate::federation::edition2::names::RowId;
use crate::federation::{BlobStorage, FederationDirectory};
use ciris_verify_core::edition2::build_standing as bs;

/// The family of every file-tree manifest row:
/// `provenance:file_manifest:{target}`.
pub const FILE_MANIFEST_FAMILY: &str = "provenance:file_manifest:{target}";

/// The scope a pipeline's grant must cover for a project to sign file-tree
/// manifest rows (CC rc24, 3.1.2.1).
pub const FILE_MANIFEST_SCOPE: &str = "infra:attest:provenance:file_manifest";

/// The scope a pipeline's grant must cover for it to sign the
/// `agent_files:build:{target}` approval of a tree (CC rc24, 3.1.2.1).
pub const AGENT_FILES_BUILD_SCOPE: &str = "infra:attest:agent_files:build";

/// `file_manifest_max_bytes` (CC rc24, 3.1.2.1): the longest tree blob, 8 MiB.
/// A reader checks a blob's length against it before it decodes it.
pub const FILE_MANIFEST_MAX_BYTES: usize = 8 * 1024 * 1024;

/// The refusal of a blob longer than [`FILE_MANIFEST_MAX_BYTES`].
pub const FILE_MANIFEST_OVERSIZE: &str = "file_manifest_oversize";

/// v63.4.0 -- **the longest tree blob this store keeps**: its own capacity,
/// not a rule about the blob. The store holds a tree blob inline, so up to
/// the inline cap (1 MiB) until chunked blobs exist (CIRISEdge#1070,
/// CIRISServer#896). `Engine::put_file_tree_bytes` refuses a longer blob
/// that is within [`FILE_MANIFEST_MAX_BYTES`] with
/// `BlobError::InlineSizeExceeded`, never [`FILE_MANIFEST_OVERSIZE`]. A host
/// reads this to refuse such a blob at its own door with a capacity reason.
pub const FILE_MANIFEST_STORE_MAX_BYTES: usize = crate::federation::DEFAULT_INLINE_BYTES_CAP;

/// One file-tree manifest row held here, with Verify's verdict on it.
#[derive(Clone, Debug)]
pub struct TreeEntry {
    /// The tree row.
    pub row: RowId,
    /// Verify's verdict: `stands`, with every measurement on the way, the
    /// refusal or what it waits on.
    pub standing: TreeStanding,
    /// v63.4.0 -- the Kernel's verdict ([`crate::ask::manifest_standing`]):
    /// `standing.stands` is this, with the blob compared.
    pub verdict: ManifestVerdict,
    /// Whether this node holds the tree blob (at the row's `manifest_hash`).
    /// Without it the row cannot stand here: the blob is one of its links.
    pub blob_held: bool,
}

/// The verdict on one tree row: Verify's [`bs::BuildStanding`] from
/// `evaluate_file_manifest_standing` (flat measurements, one `stands`, and
/// when it does not, one refusal or what it waits on; the decoded tree in
/// `file_manifest` once the blob passes).
pub type TreeStanding = bs::BuildStanding;

/// **Does the file-tree row `row` stand?** As
/// [`crate::ask::builds::build_standing`], with the row's `tree` member and
/// Verify's tree standing: the first root grant held about the pipeline under
/// which the row stands is the answer, else the verdict under the last grant
/// tried (or under none). A blob not held reads as an empty blob;
/// [`TreeEntry`] says which. A read failure is an error, never a verdict
/// (CSD-144).
///
/// # Errors
/// [`RootError::Waiting`] naming `row` where it is not held;
/// [`RootError::Directory`] and [`RootError::Gather`] for a failed read.
pub async fn file_tree_standing<D>(dir: &D, row: &RowId) -> Result<TreeEntry, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let (j, verdict) =
        decided_in(dir, row, bs::ManifestKind::FileTree, &mut Walk::default()).await?;
    Ok(TreeEntry {
        row: *row,
        standing: j.standing,
        verdict,
        blob_held: j.blob_held,
    })
}

/// **The file-tree manifest rows held for `project` at `version`** (every
/// target, or only `target`), each with Verify's verdict
/// ([`file_tree_standing`]). Ordered by row id. A row whose payload does not
/// name a `tree` of that project and version is passed over; one that does is
/// listed whether or not it stands.
///
/// # Errors
/// As [`file_tree_standing`].
pub async fn file_trees_of<D>(
    dir: &D,
    project: &str,
    version: &str,
    target: Option<&str>,
) -> Result<Vec<TreeEntry>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut out = Vec::new();
    let mut walk = Walk::default();
    for id in manifest_rows_of(
        dir,
        FILE_MANIFEST_FAMILY,
        "tree",
        "provenance:file_manifest",
        project,
        version,
        target,
    )
    .await?
    {
        let (j, verdict) = decided_in(dir, &id, bs::ManifestKind::FileTree, &mut walk).await?;
        out.push(TreeEntry {
            row: id,
            standing: j.standing,
            verdict,
            blob_held: j.blob_held,
        });
    }
    Ok(out)
}

/// **The seam to Verify's file-tree reading** (CIRISVerify#384, 23.16.0).
///
/// Two calls here (the third, the standing, is `evaluate_file_manifest_standing`
/// called by [`file_tree_standing`]); nothing else in persist decodes a tree
/// row or a tree blob. Each is Verify's, unchanged: the row reader
/// `read_file_manifest_row`, and `check_file_blob` (the length against the
/// row's `manifest_size`, the digest, the codec's twelve `file_manifest_*`
/// refusals, the descriptor).
pub(crate) mod seam {
    use ciris_verify_core::edition2::build_standing as bs;
    use ciris_verify_core::edition2::KeyDirectory;

    /// A tree row Verify's reader found Valid.
    pub(crate) type TreeRow = bs::BuildRow;

    /// What Verify's tree row reader says of one statement.
    #[derive(Debug)]
    pub(crate) enum RowRead {
        /// Valid under its family and its own rules.
        Valid(Box<TreeRow>),
        /// Not yet readable (a key record not held).
        Waiting,
        /// Not a tree row, or refused.
        Refused,
    }

    /// Call 1: **read a tree row** (Verify: `read_file_manifest_row`).
    pub(crate) fn read_row(statement: &[u8], keys: &dyn KeyDirectory) -> RowRead {
        match bs::read_file_manifest_row(statement, keys) {
            bs::Reading::Valid(r) => RowRead::Valid(Box::new(r)),
            bs::Reading::Waiting(_) => RowRead::Waiting,
            bs::Reading::Refused(_) => RowRead::Refused,
        }
    }

    /// Call 2: **check a tree blob against its row** (Verify:
    /// `check_file_blob`). `Err` carries the refusal's token.
    pub(crate) fn check_blob(row: &TreeRow, blob: &[u8]) -> Result<(), String> {
        bs::check_file_blob(row, blob)
            .map(|_| ())
            .map_err(|r| r.token())
    }
}

/// One approval row held here, with Verify's verdict on it.
#[derive(Clone, Debug)]
pub struct ApprovalEntry {
    /// The approval row.
    pub row: RowId,
    /// Verify's verdict (`evaluate_approval_standing`): the approval stands as
    /// its manifest row does, once the tree blob it names is held.
    pub standing: TreeStanding,
    /// v63.4.0 -- the Kernel's verdict ([`crate::ask::manifest_standing`]):
    /// `standing.stands` is this, with the blob compared.
    pub verdict: ManifestVerdict,
    /// Whether this node holds the tree blob the approval's `evidence_refs`
    /// names. Without it the verdict waits.
    pub blob_held: bool,
}

/// **Does the `agent_files:build:{target}` approval `row` stand?** (CC rc24,
/// 3.1.2.1.) Verify's verdict over the row, the tree blob its `evidence_refs`
/// names (held here: put it with `Engine::put_file_tree_bytes`' sibling, the
/// blob plane), and the cited build row folded in. A blob not held waits.
///
/// # Errors
/// [`RootError::Waiting`] naming `row` where it is not held;
/// [`RootError::Directory`] and [`RootError::Gather`] for a failed read.
pub async fn approval_standing<D>(dir: &D, row: &RowId) -> Result<ApprovalEntry, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let (j, verdict) =
        decided_in(dir, row, bs::ManifestKind::Approval, &mut Walk::default()).await?;
    Ok(ApprovalEntry {
        row: *row,
        standing: j.standing,
        verdict,
        blob_held: j.blob_held,
    })
}
