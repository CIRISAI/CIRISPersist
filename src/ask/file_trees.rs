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

use crate::ask::builds::{judge_row, manifest_rows_of};
use crate::ask::root::RootError;
use crate::federation::edition2::names::RowId;
use crate::federation::{BlobStorage, FederationDirectory};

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

/// One file-tree manifest row held here, with Verify's verdict on it.
#[derive(Clone, Debug)]
pub struct TreeEntry {
    /// The tree row.
    pub row: RowId,
    /// Verify's verdict: `stands`, with every measurement on the way, the
    /// refusal or what it waits on.
    pub standing: TreeStanding,
    /// Whether this node holds the tree blob (at the row's `manifest_hash`).
    /// Without it the row cannot stand here: the blob is one of its links.
    pub blob_held: bool,
}

/// The verdict on one tree row (Verify's tree standing, the build
/// standing's shape): flat measurements, one `stands`, and when it does
/// not, one refusal or what it waits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeStanding {
    /// Every link holds.
    pub stands: bool,
    /// The first refusal's token, in the order of the links.
    pub refusal: Option<String>,
    /// What the reading waits on, when nothing is refused.
    pub waiting: Vec<String>,
}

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
    let j = judge_row(
        dir,
        row,
        "tree",
        |s: &TreeStanding| s.stands,
        seam::standing,
    )
    .await?;
    Ok(TreeEntry {
        row: *row,
        standing: j.standing,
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
        out.push(file_tree_standing(dir, &id).await?);
    }
    Ok(out)
}

/// **The seam to Verify's file-tree reading** (CIRISVerify#384, 23.16.0).
///
/// Three calls, and nothing else in persist decodes a tree row or a tree
/// blob. Until Verify's commit is pinned, each is a stand-in that FAILS
/// CLOSED: no row reads Valid, no blob passes, no row stands. A wait is never
/// a pass. **BELIEVED**: the shape of the three calls (Verify's names and
/// types are not yet read).
pub(crate) mod seam {
    use super::TreeStanding;
    use ciris_verify_core::edition2::build_standing as bs;
    use ciris_verify_core::edition2::KeyDirectory;

    /// The reason every stand-in answer carries.
    pub(crate) const NOT_CONNECTED: &str = "file_manifest_reader_not_connected";

    /// A tree row Verify's reader found Valid: what persist needs of it to
    /// keep its blob.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct TreeRow {
        /// `tree.manifest_hash`: the digest the blob is kept at.
        pub(crate) manifest_hash: [u8; 32],
    }

    /// What Verify's tree row reader says of one statement.
    #[derive(Debug)]
    pub(crate) enum RowRead {
        /// Valid under its family and its own rules.
        Valid(TreeRow),
        /// Not yet readable (a key record not held).
        Waiting,
        /// Not a tree row, or refused.
        Refused,
    }

    /// Call 1: **read a tree row** (Verify: the tree row reader).
    pub(crate) fn read_row(_statement: &[u8], _keys: &dyn KeyDirectory) -> RowRead {
        RowRead::Refused
    }

    /// Call 2: **check a tree blob against its row** (Verify: the length
    /// bound before the decode, the digest, the twelve `file_manifest_*`
    /// refusals, the descriptor). `Err` carries the refusal's token.
    pub(crate) fn check_blob(_row: &TreeRow, _blob: &[u8]) -> Result<(), String> {
        Err(NOT_CONNECTED.to_owned())
    }

    /// Call 3: **tree standing** over the same input as the build standing
    /// (the row, its blob, the keys, the grant and its withdrawals, the
    /// owner's answers, the owner, the bundles).
    pub(crate) fn standing(_input: &bs::StandingInput<'_>) -> TreeStanding {
        TreeStanding {
            stands: false,
            refusal: None,
            waiting: vec![NOT_CONNECTED.to_owned()],
        }
    }
}
