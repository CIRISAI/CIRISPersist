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
use crate::ask::manifest_standing::{self, ManifestVerdict};
use crate::ask::root::RootError;
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::emit::is_of_target_family;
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
    /// Verify's measurements on the way, with `stands` as the Kernel decides
    /// it and the blob compared (v63.4.0).
    pub standing: bs::BuildStanding,
    /// v63.4.0 -- the Kernel's verdict ([`crate::ask::manifest_standing`]);
    /// `None` for a reading as of a registration, which Verify's reading over
    /// that past decides.
    pub verdict: Option<ManifestVerdict>,
    /// Whether this node holds the manifest blob (at the row's
    /// `manifest_hash`). Without it the row cannot stand here: the blob is
    /// one of its links.
    pub blob_held: bool,
}

/// What the standing reading of one manifest row measured: the verdict `S`
/// (Verify's, for the family asked) and whether this node holds the blob.
#[derive(Clone)]
pub(crate) struct Judged<S> {
    /// The verdict.
    pub(crate) standing: S,
    /// Whether the blob at the row's descriptor is held here.
    pub(crate) blob_held: bool,
    /// The signer's slot peers passed [`SLOT_PEERS_CAP`]: the verdict waits.
    pub(crate) slot_over_cap: bool,
}

/// A verdict that can be ended by the kernel's reading of the grant it stood
/// on.
pub(crate) trait EndedByKernel {
    /// The grant the verdict stood on is not in force for this node's reader:
    /// the verdict does not stand, and the kernel's own `reason` is the
    /// grant's verdict.
    fn end_by_kernel(&mut self, reason: &str);
}

impl EndedByKernel for bs::BuildStanding {
    fn end_by_kernel(&mut self, reason: &str) {
        self.stands = false;
        self.grant_verdict = Some(format!("refused:{reason}"));
    }
}

/// The reason a manifest's grant is not presentable to the kernel.
const GRANT_NOT_PRESENTABLE: &str = "grant_not_presentable";

/// The leading token of an undecided reading's text (`token: detail`).
fn token_of(what: &str) -> String {
    what.split(':').next().unwrap_or(what).trim().to_owned()
}

/// Whether the kernel ends the standing a manifest has on the grant `g`: its
/// own `grant_in_force` at this node's heads, `Some(reason)` where the grant
/// is not in force, is not presentable, or the reading is undecided. Failed
/// reads and rows waited on are errors. The node's reader and the answer for
/// each grant are asked once in the read `bundles` belongs to.
///
/// # Errors
/// [`RootError::Directory`], [`RootError::Gather`] and [`RootError::Waiting`].
async fn kernel_ends<D>(
    dir: &D,
    g: &RowId,
    bundles: &crate::ask::accord_root::HeldBundles,
) -> Result<Option<String>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    fn asked(
        b: &crate::ask::accord_root::HeldBundles,
    ) -> std::sync::MutexGuard<'_, crate::ask::accord_root::KernelAsked> {
        b.kernel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    if let Some(done) = asked(bundles).ends.get(g) {
        return Ok(done.clone());
    }
    let have_reader = asked(bundles).reader.is_some();
    if !have_reader {
        let r = match crate::ask::accord_root::directory_reader(dir).await {
            Ok(r) => Ok(r),
            Err(RootError::Undecided { what, .. }) => Err(token_of(&what)),
            Err(e) => return Err(e),
        };
        asked(bundles).reader = Some(r);
    }
    let reader = asked(bundles).reader.clone().expect("read above");
    let answer = match reader {
        Err(token) => Some(token),
        Ok(rd) => {
            asked(bundles).asks += 1;
            match crate::ask::root::grant_in_force(dir, rd.as_ref(), g).await {
                Ok(r) => r.in_force.err().map(str::to_owned),
                Err(RootError::Present { .. }) => Some(GRANT_NOT_PRESENTABLE.to_owned()),
                Err(RootError::Undecided { what, .. }) => Some(token_of(&what)),
                Err(e) => return Err(e),
            }
        }
    };
    asked(bundles).ends.insert(*g, answer.clone());
    Ok(answer)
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
pub(crate) async fn judge_row<D, S: EndedByKernel>(
    dir: &D,
    row: &RowId,
    descriptor: &str,
    stands: impl Fn(&S) -> bool,
    judge: impl Fn(&bs::StandingInput<'_>) -> S,
) -> Result<Judged<S>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let bundles = held_bundles(dir).await?;
    judge_row_with(dir, row, descriptor, stands, judge, &bundles).await
}

/// [`judge_row`] over bundles the caller already read (one read per walk).
pub(crate) async fn judge_row_with<D, S: EndedByKernel>(
    dir: &D,
    row: &RowId,
    descriptor: &str,
    stands: impl Fn(&S) -> bool,
    judge: impl Fn(&bs::StandingInput<'_>) -> S,
    bundles: &crate::ask::accord_root::HeldBundles,
) -> Result<Judged<S>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let voices = dir.edition2_voices(row).await?;
    let Some(statement) = voices.first() else {
        return Err(RootError::Waiting {
            lacks: vec![*row],
            not_presentable: Vec::new(),
        });
    };
    let decoded = rows::decode_statement(statement).map_err(|why| RootError::Present {
        id: Some(*row),
        why: why.to_owned(),
    })?;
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
    judge_row_over(
        dir, statement, &decoded, descriptor, stands, judge, bundles, None, blob,
    )
    .await
}

/// [`judge_row_with`] over the row's statement and blob as the caller holds
/// them, for a directory that holds no blob store (v62.8.0: the seat lane
/// reads the blob through `manifest_blobs_surface`). `ends_from`, where
/// given, keeps what ENDS the pipeline's standing (the grant's withdrawals,
/// the owner's answers and their withdrawals, the owner bindings, a later
/// grant, a renewing key record, and the slot peers shown to Verify) to those
/// rows; the establishing rows are read as held.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn judge_row_over<D, S: EndedByKernel>(
    dir: &D,
    statement: &Vec<u8>,
    decoded: &crate::federation::edition2::door::AdmittedRow,
    descriptor: &str,
    stands: impl Fn(&S) -> bool,
    judge: impl Fn(&bs::StandingInput<'_>) -> S,
    bundles: &crate::ask::accord_root::HeldBundles,
    ends_from: Option<&std::collections::BTreeSet<RowId>>,
    blob: Option<Vec<u8>>,
) -> Result<Judged<S>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    // The pipeline is the row's signer and its `sub`.
    let pipeline = decoded.sub.clone();
    // v62.8.0: the signer's other rows of the same slot (and its
    // withdrawals), so Verify sees equivocation, a supersession and a
    // withdrawal. An approval's slot is not modelled by Verify (its peers'
    // project and version live in blobs): no view.
    let peers = if descriptor == "evidence_refs" {
        None
    } else {
        Some(slot_peers_of(dir, decoded, descriptor).await?)
    };
    let slot_over_cap = peers.as_ref().is_some_and(|p| p.over_cap);
    let view: Option<Vec<&[u8]>> = peers.as_ref().map(|p| {
        p.peers
            .iter()
            .filter(|(id, _)| ends_from.is_none_or(|a| a.contains(id)))
            .map(|(_, b)| b.as_slice())
            .collect()
    });
    let blob_held = blob.is_some();
    let blob = blob.unwrap_or_default();
    // `GRANT_FAMILY` is already the family id (`trust:.job:.version`).
    let mut grants = rows::rows_about_in_family(dir, GRANT_FAMILY, &pipeline).await?;
    // As of a registration, a grant made after it is not in the chain.
    if let Some(a) = ends_from {
        grants.retain(|g| a.contains(g));
    }
    let mut last: Option<S> = None;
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
        let standing = judge(&bs::StandingInput {
            build_row: statement,
            blob: &blob,
            keys: &keys,
            grant: &grant,
            grant_withdrawals: &gw,
            answers: &an,
            answer_withdrawals: &aw,
            owner: &owner,
            composers: view.as_deref(),
            bundles,
        });
        let mut standing = standing;
        // The kernel's own reading of the grant at this node's heads: a
        // manifest stands only on a grant in force for the reader. A reading
        // as of a registration (`ends_from`) never asks it: the node's present
        // heads do not enter it.
        if ends_from.is_none() && stands(&standing) {
            if let Some(reason) = kernel_ends(dir, g, bundles).await? {
                standing.end_by_kernel(&reason);
            }
        }
        if stands(&standing) {
            return Ok(Judged {
                standing,
                blob_held,
                slot_over_cap,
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
            judge(&bs::StandingInput {
                build_row: statement,
                blob: &blob,
                keys: &keys,
                grant: &[],
                grant_withdrawals: &[],
                answers: &[],
                answer_withdrawals: &[],
                owner: &owner,
                composers: view.as_deref(),
                bundles,
            })
        }
    };
    Ok(Judged {
        standing,
        blob_held,
        slot_over_cap,
    })
}

/// The most slot peers read for one row (CIRISPersist#1325): more, and the
/// row waits (a signer with that many rows at one project, version and target
/// is not read as standing).
pub(crate) const SLOT_PEERS_CAP: usize = 64;

/// A row's slot peers: held rows by its signer at the same family, dimension,
/// project and version (the rows Verify's `build_row_state` reads), and the
/// `withdraws` rows naming the row or a peer, each as `(row id, first
/// statement)`. The row itself is not among them. `over_cap`: more than
/// [`SLOT_PEERS_CAP`] peers; the list is cut there.
#[derive(Clone, Debug, Default)]
pub(crate) struct SlotPeers {
    /// `(row id, statement bytes)`, peers first (row-id order), then
    /// withdrawals. The caller filters (for a causal past, say).
    pub(crate) peers: Vec<(RowId, Vec<u8>)>,
    /// More than [`SLOT_PEERS_CAP`] peers were held.
    pub(crate) over_cap: bool,
}

/// [`slot_peers_of`] for the held row `row`; `descriptor` is its blob member
/// (`build` or `tree`).
///
/// # Errors
/// [`RootError::Waiting`] naming `row` where it is not held.
pub(crate) async fn slot_peers<D>(
    dir: &D,
    row: &RowId,
    descriptor: &str,
) -> Result<SlotPeers, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let voices = dir.edition2_voices(row).await?;
    let Some(statement) = voices.first() else {
        return Err(RootError::Waiting {
            lacks: vec![*row],
            not_presentable: Vec::new(),
        });
    };
    let decoded = rows::decode_statement(statement).map_err(|why| RootError::Present {
        id: Some(*row),
        why: why.to_owned(),
    })?;
    slot_peers_of(dir, &decoded, descriptor).await
}

/// **The slot peers of a decoded manifest row**, by the indexed read of the
/// signer's rows in the family ([`rows::rows_about_in_family`]), filtered to
/// the row's dimension, project and version; then the `withdraws` rows
/// naming the row or a peer by `target`.
///
/// A peer is a row whose PROVEN author is the judged row's signer. The index
/// is keyed on `sub`, which any registered key may write, and a statement's
/// `iss` is stored even where its key is not yet proven of it (the door holds
/// such a row, `KidNotOfIss`). So a candidate must carry the judged row's
/// `iss` and be signed by the judged row's own key, or by a key the key
/// records prove to be of that `iss` ([`require_key_of_iss`], the door's own
/// check). Verify re-reads each composer under the key records and counts
/// only those that read valid, so a stranger's row is never an equivocation;
/// this filter keeps a stranger's rows out of the cap and out of the reads.
/// The issuer's keys are read ONCE per judgement (the key records and
/// rotations reached from the judged row's own key and its issuer, which only
/// the issuer's own keys can extend), and a candidate's kid is asked of that
/// one directory in memory: nothing a stranger's key count can grow.
/// Candidates are filtered BEFORE they are counted; the withdrawals are
/// capped as the peers are.
///
/// Cost: [`rows::rows_about_in_family`] loads every row of that `sub` in the
/// family across all versions, once per judgement; each candidate of the same
/// slot is decoded, and one key-directory read serves every candidate signed
/// by a key other than the judged row's.
pub(crate) async fn slot_peers_of<D>(
    dir: &D,
    row: &crate::federation::edition2::door::AdmittedRow,
    descriptor: &str,
) -> Result<SlotPeers, RootError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::edition2::door::require_key_of_iss;
    let text = |v: &Value, m: &str| v.get_text(m).and_then(Value::as_text).map(str::to_owned);
    let want = (
        text(&row.payload, "dimension"),
        row.payload
            .get_text(descriptor)
            .and_then(|d| text(d, "project")),
        row.payload
            .get_text(descriptor)
            .and_then(|d| text(d, "version")),
    );
    let mut out = SlotPeers::default();
    // The issuer's keys, read once and only if a candidate is signed by
    // another key; kid -> proven of `row.iss`.
    let mut keys: Option<ciris_verify_core::edition2::keys::KeyRecordDirectory> = None;
    let mut probed: std::collections::BTreeMap<[u8; 32], bool> = Default::default();
    // The proven-author check for a decoded candidate.
    async fn proven<D2>(
        dir: &D2,
        row: &crate::federation::edition2::door::AdmittedRow,
        c: &crate::federation::edition2::door::AdmittedRow,
        keys: &mut Option<ciris_verify_core::edition2::keys::KeyRecordDirectory>,
        probed: &mut std::collections::BTreeMap<[u8; 32], bool>,
    ) -> Result<bool, RootError>
    where
        D2: FederationDirectory + ?Sized,
    {
        if c.iss != row.iss {
            return Ok(false);
        }
        if c.kid == row.kid {
            return Ok(true);
        }
        if let Some(v) = probed.get(&c.kid) {
            return Ok(*v);
        }
        if keys.is_none() {
            *keys =
                Some(crate::ask::admit::key_directory_over(dir, &[row.bytes.as_slice()]).await?);
        }
        let ok = keys
            .as_ref()
            .is_some_and(|k| require_key_of_iss(k, &c.kid, &c.iss).is_ok());
        probed.insert(c.kid, ok);
        Ok(ok)
    }
    let mut ids = vec![row.row_id];
    for id in rows::rows_about_in_family(dir, &row.family, &row.sub).await? {
        if id == row.row_id {
            continue;
        }
        let Some(b) = dir.edition2_voices(&id).await?.into_iter().next() else {
            continue;
        };
        let Ok(c) = rows::decode_statement(&b) else {
            continue;
        };
        let mine = (
            text(&c.payload, "dimension"),
            c.payload
                .get_text(descriptor)
                .and_then(|d| text(d, "project")),
            c.payload
                .get_text(descriptor)
                .and_then(|d| text(d, "version")),
        );
        if mine != want || c.family != row.family || c.sub != row.sub {
            continue;
        }
        if !proven(dir, row, &c, &mut keys, &mut probed).await? {
            continue;
        }
        if out.peers.len() >= SLOT_PEERS_CAP {
            out.over_cap = true;
            break;
        }
        ids.push(id);
        out.peers.push((id, b));
    }
    // The signer's withdrawals of the row or of a peer: the same proof, and
    // the same cap.
    let mut seen: std::collections::BTreeSet<RowId> = ids.iter().copied().collect();
    let mut withdrawals = 0usize;
    'naming: for id in &ids {
        for n in rows::rows_naming_role(dir, id, "target").await? {
            if !seen.insert(n) {
                continue;
            }
            let Some(b) = dir.edition2_voices(&n).await?.into_iter().next() else {
                continue;
            };
            let Ok(c) = rows::decode_statement(&b) else {
                continue;
            };
            if c.row_type != "withdraws"
                || !is_of_target_family(&c.row_type, &c.family, &row.family)
            {
                continue;
            }
            if !proven(dir, row, &c, &mut keys, &mut probed).await? {
                continue;
            }
            if withdrawals >= SLOT_PEERS_CAP {
                out.over_cap = true;
                break 'naming;
            }
            withdrawals += 1;
            out.peers.push((n, b));
        }
    }
    Ok(out)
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

/// The most rows one row may cite for the walk to read them: a row citing
/// more is not walked (each cite reads as not held, so it WAITS) and says so
/// (`cites_over_cap:256` in `cited_verdicts`, under its own id).
pub(crate) const CITES_CAP: usize = 256;

/// What one cited-rows walk has read, shared by every row of one listing:
/// the held bundles once, and each manifest row's own (unfolded) standing.
#[derive(Default)]
pub(crate) struct Walk {
    bundles: Option<crate::ask::accord_root::HeldBundles>,
    own: std::collections::BTreeMap<[u8; 32], Option<Judged<bs::BuildStanding>>>,
}

impl Walk {
    async fn own_of<D>(
        &mut self,
        dir: &D,
        id: &RowId,
        kind: Option<bs::ManifestKind>,
    ) -> Result<Option<Judged<bs::BuildStanding>>, RootError>
    where
        D: FederationDirectory + BlobStorage + ?Sized,
    {
        if let Some(j) = self.own.get(&id.0) {
            return Ok(j.clone());
        }
        let kind = match kind {
            Some(k) => Some(k),
            None => manifest_kind_of(dir, id).await?,
        };
        let j = match kind {
            Some(k) => {
                if self.bundles.is_none() {
                    self.bundles = Some(held_bundles(dir).await?);
                }
                let bundles = self.bundles.as_ref().expect("read above");
                Some(judge_kind_with(dir, id, k, bundles).await?)
            }
            None => None,
        };
        self.own.insert(id.0, j.clone());
        Ok(j)
    }
}

/// **Own verdict, then the cited rows' folded in** (CC 3.1.2.1, "Builds that
/// compose"). The row's own standing is [`judge_row`]'s; each row id in its
/// `refs.also.cites` (a build or a tree row) gets its own standing the same
/// way and its own cites folded first, to [`CITES_DEPTH`] (breadth first from
/// the row) with a visited set; Verify's `fold_cited` decides. Not held, not a
/// manifest row, past the bound, a cycle, or more than [`CITES_CAP`] cites:
/// reads as not held, so the citing row waits.
///
/// Over a [`Walk`] shared across a listing.
pub(crate) async fn composed_in<D>(
    dir: &D,
    row: &RowId,
    kind: bs::ManifestKind,
    walk: &mut Walk,
) -> Result<Judged<bs::BuildStanding>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut own = walk
        .own_of(dir, row, Some(kind))
        .await?
        .expect("a kind was given");
    if own.standing.cites.is_empty() {
        return Ok(own);
    }
    type Nodes = std::collections::BTreeMap<[u8; 32], bs::BuildStanding>;
    let mut nodes: Nodes = Default::default();
    let capped = own.standing.cites.len() > CITES_CAP;
    if capped {
        own.standing
            .cited_verdicts
            .push((row.0, format!("cites_over_cap:{CITES_CAP}")));
    } else {
        // Gather: every reachable cited row's own standing, breadth first.
        let mut frontier: Vec<[u8; 32]> = own.standing.cites.clone();
        for _depth in 1..=CITES_DEPTH {
            let mut next = Vec::new();
            for id in frontier {
                if id == row.0 || nodes.contains_key(&id) {
                    continue;
                }
                let Some(j) = walk.own_of(dir, &RowId(id), None).await? else {
                    continue;
                };
                if j.standing.cites.len() <= CITES_CAP {
                    next.extend(j.standing.cites.iter().copied());
                }
                nodes.insert(id, j.standing);
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
    }
    // Fold, deepest first; a row on the path being folded is a cycle. `nodes`
    // holds exactly the rows within BFS distance CITES_DEPTH, so the fold
    // needs no depth test of its own (a depth test along a DFS path made the
    // verdict depend on the order of the cites).
    fn fold(id: &[u8; 32], path: &mut Vec<[u8; 32]>, nodes: &Nodes, memo: &mut Nodes) {
        if memo.contains_key(id) || path.contains(id) {
            return;
        }
        let Some(own) = nodes.get(id) else {
            return;
        };
        path.push(*id);
        if own.cites.len() <= CITES_CAP {
            for c in &own.cites {
                fold(c, path, nodes, memo);
            }
        }
        path.pop();
        let folded = fold_lowering(own.clone(), |c| {
            memo.get(c)
                .filter(|s| s.manifest_row_id.is_none_or(|m| m == *c))
        });
        memo.insert(*id, folded);
    }
    let mut memo = Nodes::new();
    let mut path = vec![row.0];
    if !capped {
        for c in &own.standing.cites {
            fold(c, &mut path, &nodes, &mut memo);
        }
    }
    // A verdict is for its own row only: a node whose measured row id is
    // another's is not held.
    let held = |c: &[u8; 32]| {
        memo.get(c)
            .filter(|s| s.manifest_row_id.is_none_or(|m| m == *c))
    };
    let standing = fold_lowering(own.standing, held);
    Ok(Judged {
        standing,
        blob_held: own.blob_held,
        slot_over_cap: own.slot_over_cap,
    })
}

/// v63.4.0 (CC 3.1.2.1) -- **the standing of a manifest row as a host reads
/// it**: Verify's measurements ([`composed_in`]) with the Kernel's verdict
/// ([`manifest_standing::ask`]) as `stands`. A row whose blob is not held here
/// stands for the Kernel and is not reported as standing: nothing was
/// compared.
pub(crate) async fn decided_in<D>(
    dir: &D,
    row: &RowId,
    kind: bs::ManifestKind,
    walk: &mut Walk,
) -> Result<(Judged<bs::BuildStanding>, ManifestVerdict), RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut j = composed_in(dir, row, kind, walk).await?;
    // Boxed: the presentation is large and every host read awaits it.
    let asked = Box::pin(manifest_standing::ask(dir, row)).await?;
    let stands = asked.verdict.stands() && asked.blob_checked;
    if stands {
        j.standing.refusal = None;
        j.standing.waiting.clear();
    } else if j.standing.stands {
        j.standing.grant_verdict = Some(asked.verdict.token());
    }
    j.standing.stands = stands;
    Ok((j, asked.verdict))
}

/// Verify's `fold_cited`, with the rule that folding cited rows in only ever
/// LOWERS a verdict: a row that did not stand before the fold does not stand
/// after it, whatever the fold computes. A cited row the kernel ended
/// ([`EndedByKernel`]) is read by the fold as a row whose own verdict waits:
/// the citing row waits, naming it.
fn fold_lowering<'s>(
    own: bs::BuildStanding,
    held: impl Fn(&[u8; 32]) -> Option<&'s bs::BuildStanding>,
) -> bs::BuildStanding {
    let stood = own.stands;
    let mut folded = bs::fold_cited(own, held);
    folded.stands &= stood;
    folded
}

async fn judge_kind_with<D>(
    dir: &D,
    row: &RowId,
    kind: bs::ManifestKind,
    bundles: &crate::ask::accord_root::HeldBundles,
) -> Result<Judged<bs::BuildStanding>, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut j = judge_row_with(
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
        bundles,
    )
    .await?;
    if j.slot_over_cap {
        // More than SLOT_PEERS_CAP rows at the slot: the verdict waits.
        j.standing.stands = false;
        j.standing.waiting.push(bs::StandingWait::Cited(row.0));
        j.standing
            .cited_verdicts
            .push((row.0, format!("slot_peers_over_cap:{SLOT_PEERS_CAP}")));
    }
    Ok(j)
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
    let (j, verdict) = decided_in(dir, row, bs::ManifestKind::Build, &mut Walk::default()).await?;
    Ok(BuildEntry {
        row: *row,
        verdict: Some(verdict),
        standing: j.standing,
        blob_held: j.blob_held,
    })
}

/// [`build_standing`], reading the ENDS of the pipeline's standing only from
/// `ends_from` where it is given (v62.8.0, CC 3.3.6 "the build an occurrence
/// runs": the chain "as of the occurrence's registration, which is as far as
/// the claim's causal past reaches"). `None` is [`build_standing`] (with the
/// cited rows folded in); with `Some` the row's OWN standing is read (no
/// cites fold). See [`crate::ask::claim_build`] for what that leaves.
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
    let Some(a) = ends_from else {
        return build_standing(dir, row).await;
    };
    let voices = dir.edition2_voices(row).await?;
    let Some(statement) = voices.first() else {
        return Err(RootError::Waiting {
            lacks: vec![*row],
            not_presentable: Vec::new(),
        });
    };
    let decoded = rows::decode_statement(statement).map_err(|why| RootError::Present {
        id: Some(*row),
        why: why.to_owned(),
    })?;
    let blob = match manifest_hash_of(&decoded.payload, "build") {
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
    };
    build_standing_over(dir, row, Some(a), blob).await
}

/// [`build_standing_in`] over a directory that holds no blob store: the
/// caller passes the manifest blob where it holds it (`None`: not held).
/// v62.8.0 -- the seat lane judges an occurrence through this.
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
        return Err(RootError::Waiting {
            lacks: vec![*row],
            not_presentable: Vec::new(),
        });
    };
    let decoded = rows::decode_statement(statement).map_err(|why| RootError::Present {
        id: Some(*row),
        why: why.to_owned(),
    })?;
    let bundles = held_bundles(dir).await?;
    let mut j = judge_row_over(
        dir,
        statement,
        &decoded,
        "build",
        |s: &bs::BuildStanding| s.stands,
        |i| bs::evaluate_manifest_standing(bs::ManifestKind::Build, i),
        &bundles,
        ends_from,
        blob,
    )
    .await?;
    if j.slot_over_cap {
        j.standing.stands = false;
        j.standing.waiting.push(bs::StandingWait::Cited(row.0));
    }
    Ok(BuildEntry {
        row: *row,
        verdict: None,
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
    // One walk for the listing: the bundles once, each cited row once.
    let mut walk = Walk::default();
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
        let (j, verdict) = decided_in(dir, &id, bs::ManifestKind::Build, &mut walk).await?;
        out.push(BuildEntry {
            row: id,
            verdict: Some(verdict),
            standing: j.standing,
            blob_held: j.blob_held,
        });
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

#[cfg(test)]
// Test futures only: the lib-wide warn guards the futures persist hands out
// (`future_size_gate` measures those).
#[allow(clippy::large_futures)]
mod kernel_end_tests {
    use super::{kernel_ends, token_of, GRANT_NOT_PRESENTABLE};

    #[test]
    fn an_undecided_reading_ends_a_manifest_with_its_leading_token() {
        assert_eq!(
            token_of("node_identity_unknown: several bundles are held"),
            "node_identity_unknown"
        );
        assert_eq!(token_of("no bundle is valid"), "no bundle is valid");
    }

    #[cfg(feature = "sqlite")]
    mod store {
        use super::*;
        use crate::ask::accord_root::held_bundles;
        use crate::ask::produce::{further_voice, grant_acceptance, pipeline_grant, Pen};
        use crate::ask::root::RootError;
        use crate::federation::edition2::emit::key_record_draft;
        use crate::federation::edition2::fixture_genesis::{
            identity_ref_of, kid_of, mock_attestation_root_der, test_key,
        };
        use crate::federation::edition2::names::RowId;
        use crate::federation::edition2::produce::{composite_public_key, signer_identity};
        use crate::signing::LocalSigner;
        use crate::Engine;
        use ciris_keyring::MlDsa65SoftwareSigner;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        fn holder_pen(seed: u8) -> Pen {
            Pen {
                kid: kid_of(seed),
                iss: identity_ref_of(seed),
            }
        }

        fn holder_sign(seed: u8, d: &crate::federation::edition2::emit::Draft) -> Vec<u8> {
            d.assemble(test_key(seed).sign(&d.sig_structure).expect("holder signs"))
        }

        fn now_ms() -> u64 {
            u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
        }

        /// A node holding the one fixture bundle, a grant of two of its three
        /// holders to the node's key, and an acceptance row of the grant's
        /// family that is no root grant.
        async fn world() -> (Engine, RowId, RowId) {
            crate::federation::edition2::genesis::add_test_attestation_root(
                mock_attestation_root_der(),
            );
            let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xD7; 32], "kernel-ends").unwrap();
            let signer = Arc::new(LocalSigner::from_parts(
                SigningKey::from_bytes(&[0xD7; 32]),
                "kernel-ends".into(),
                Some(Arc::new(mldsa)),
                Some("kernel-ends".into()),
            ));
            let node = Engine::with_signer_test_genesis(signer.clone(), "sqlite::memory:")
                .await
                .expect("engine");
            let node_key = node.local_derived_key_id().await.expect("node key");
            let dir = node.federation_directory();
            let bundle = crate::ask::root::in_force(dir.as_ref(), None, None)
                .await
                .expect("in force")
                .bundle
                .expect("one bundle")
                .0;
            let g = pipeline_grant(
                &holder_pen(1),
                &node_key,
                &["infra:attest"],
                &["agent"],
                &bundle,
                now_ms(),
            )
            .expect("grant");
            let g1 = holder_sign(1, &g);
            let g2 = holder_sign(2, &further_voice(&g1, &holder_pen(2)).expect("voice"));
            for st in [&g1, &g2] {
                node.put_edition2_statement(st, None).await.expect("grant");
            }
            let grant = RowId::of_statement(&g1).expect("grant row");
            // The owner's acceptance (a key other than the grantee's signs
            // it), a row of the grant's family that is no root grant.
            let omldsa =
                MlDsa65SoftwareSigner::from_seed_bytes(&[0xD8; 32], "kernel-ends-o").unwrap();
            let osigner = Arc::new(LocalSigner::from_parts(
                SigningKey::from_bytes(&[0xD8; 32]),
                "kernel-ends-owner".into(),
                Some(Arc::new(omldsa)),
                Some("kernel-ends-o".into()),
            ));
            let owner = Engine::with_signer_pre_genesis(osigner.clone(), "sqlite::memory:")
                .await
                .expect("owner engine");
            let (kid, iss) = signer_identity(&osigner).await.expect("identity");
            let okey = composite_public_key(&osigner).await.expect("key");
            let rec = key_record_draft(&okey, &["user"], 0, None, None).expect("record draft");
            let rec = owner.sign_draft(&rec).await.expect("sign record");
            node.put_edition2_statement(&rec, None)
                .await
                .expect("the owner's key record");
            let acc = grant_acceptance(&Pen { kid, iss }, &node_key, &grant.0, &[9; 32], now_ms())
                .expect("acceptance");
            let acc = owner.sign_draft(&acc).await.expect("sign");
            node.put_edition2_statement(&acc, None).await.expect("held");
            let acceptance = RowId::of_statement(&acc).expect("acceptance row");
            (node, grant, acceptance)
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn the_kernel_ends_a_standing_only_where_the_grant_is_not_in_force() {
            let (node, grant, acceptance) = world().await;
            let dir = node.federation_directory();
            let bundles = held_bundles(dir.as_ref()).await.expect("bundles");
            // A valid grant at one bundle: the kernel ends nothing.
            assert_eq!(
                kernel_ends(dir.as_ref(), &grant, &bundles).await.unwrap(),
                None
            );
            // A row of the family that is no root grant.
            assert_eq!(
                kernel_ends(dir.as_ref(), &acceptance, &bundles)
                    .await
                    .unwrap()
                    .as_deref(),
                Some(GRANT_NOT_PRESENTABLE)
            );
            // A grant that is not held: an error, never a verdict.
            let err = kernel_ends(dir.as_ref(), &RowId([0x42; 32]), &bundles)
                .await
                .unwrap_err();
            assert!(matches!(err, RootError::Waiting { .. }), "{err}");
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_listing_asks_the_kernel_once_per_grant() {
            let (node, grant, _) = world().await;
            let dir = node.federation_directory();
            let bundles = held_bundles(dir.as_ref()).await.expect("bundles");
            for _ in 0..5 {
                kernel_ends(dir.as_ref(), &grant, &bundles).await.unwrap();
            }
            let asked = bundles.kernel.lock().unwrap();
            assert_eq!(asked.asks, 1, "five manifests under one grant: one ask");
        }
    }
}
