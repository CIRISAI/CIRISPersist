//! v62.8.0 (Constitution rc24, CC 3.3.6 and CC 3.1.2.1) — **the build a
//! claim's signer ran**, and **the rows a read route serves for a claim**.
//!
//! Persist decides nothing here and adds no rule. It finds the signer's
//! occurrence row in the claim's causal past, reads the build that row names,
//! and asks the build's standing twice with the reading it already has
//! ([`crate::ask::builds::build_standing_in`], Verify's
//! `evaluate_build_standing`): once over the rows of the occurrence's own
//! causal past, once over everything held.
//!
//! WHICH OCCURRENCE ROW. The spec: "A trace also names its signer's
//! occurrence row under the also role `cites`, so the build the agent ran is
//! in the trace's causal past" (CC 3.3.6), and "a reader takes the build from
//! the signer's occurrence row in the claim's causal past, never from a
//! version string the claim's producer asserts". The rows are the ones the
//! claim cites under `refs.also.cites` that are `identity:occurrence` rows
//! of a key that signed it, an addressed one (`for_key_id`) left out. A
//! reader never searches by key: "A claim that names no occurrence names no
//! build". No payload member of the claim is read.
//!
//! WHAT THE TEXT LEAVES, kept and not decided here:
//! - several cited occurrence rows (a fork): one build among them is one
//!   answer; different builds are [`ClaimBuild::Forked`], never a pick;
//! - one of `build_manifest_hash` and the cited build row present without the
//!   other: [`ClaimBuild::Unnamed`] ("A row with both members absent names no
//!   build", and it "counts ... only where" the hash equals, so a half names
//!   nothing it can count);
//! - the ends read as of the registration: see [`build_of_claim`].

use crate::ask::builds::{self, BuildEntry, BUILD_MANIFEST_FAMILY};
use crate::ask::root::RootError;
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::{BlobStorage, FederationDirectory};
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::BTreeSet;

/// The most rows a claim's causal past may hold for these reads; more is
/// [`rows::Error::PastLimit`], never a truncation.
pub const CLAIM_PAST_LIMIT: usize = 4096;

const OCCURRENCE_FAMILY: &str = "identity:occurrence";
const KEY_RECORD: &str = "key:record";
/// The family of the row that approves an agent's build (CC 3.1.9.1).
const AGENT_BUILD_FAMILY: &str = "agent_files:build:{target}";
/// The `refs` role an occurrence names its build row under.
const CITES: &str = "also:cites";

/// What a claim shows of the build its signer ran.
#[derive(Clone, Debug)]
pub enum ClaimBuild {
    /// "A claim that names no occurrence names no build, and is never read as
    /// naming a failed one." Also an occurrence row with both
    /// `build_manifest_hash` and `build_manifest_ref` absent: "A row with
    /// both members absent names no build."
    NoBuild,
    /// "A claim whose cited chain is not yet held waits." The rows lacking
    /// (the claim, its occurrence row, or a row the chain names), or, for an
    /// agent's occurrence, the `agent_files:build:{target}` row whose
    /// standing is not read here yet.
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
    /// The claim cites several occurrence rows of its signer that name
    /// different builds (a fork): never a pass, and never a pick of one.
    Forked {
        /// The cited occurrence rows.
        occurrences: Vec<RowId>,
    },
    /// The occurrence row names one of the build members and not the other,
    /// or more than one build row. It concludes nothing.
    Unnamed {
        /// The occurrence row.
        occurrence: RowId,
    },
    /// "It counts at a node only where that row is Rooted there and its
    /// manifest hash equals `build_manifest_hash`, and otherwise concludes
    /// nothing": the cited row's manifest hash is not the occurrence's.
    HashMismatch {
        /// The occurrence row.
        occurrence: RowId,
        /// The cited build row.
        build_row: RowId,
        /// What the occurrence names.
        named: [u8; 32],
        /// What the build row publishes.
        published: [u8; 32],
    },
    /// The build the occurrence names, and two answers never merged: "whether
    /// the build's chain held as of the occurrence's registration, which is as
    /// far as the claim's causal past reaches", and "whether it holds at the
    /// reader's own head, where alone an end issued after that registration
    /// shows".
    Named {
        /// The signer's occurrence row.
        occurrence: RowId,
        /// The `provenance:build_manifest:{target}` row it cites.
        build_row: RowId,
        /// The standing read with the ends of the occurrence's causal past
        /// only.
        at_registration: Box<BuildEntry>,
        /// The standing as [`builds::build_standing`] gives it.
        at_head: Box<BuildEntry>,
    },
}

/// What a read route serves for a claim ("A read from a claim", CC 3.1.2.1).
#[derive(Clone, Debug)]
pub struct ClaimRead {
    /// Every row served: the claim, every row its `refs` reach, the signer's
    /// occurrence row and the rows it supersedes, the signer's key record,
    /// and the owner-binding the claim names.
    pub rows: BTreeSet<RowId>,
    /// "what the list above holds for each manifest row among them": each
    /// build manifest row among `rows`, with its standing.
    pub builds: Vec<BuildEntry>,
}

/// A digest member as the row states it: `[-16, bytes32]` or 32 bytes.
fn digest_of(v: &Value) -> Option<[u8; 32]> {
    let d = match v {
        Value::Bytes(b) => b.as_slice(),
        Value::Array(a) => match a.as_slice() {
            [alg, d] if alg.as_i64() == Some(-16) => d.as_bytes()?,
            _ => return None,
        },
        _ => return None,
    };
    <[u8; 32]>::try_from(d).ok()
}

/// `ids` and what they name, transitively, within the limit.
async fn past_within<D>(dir: &D, seeds: &BTreeSet<RowId>) -> Result<BTreeSet<RowId>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let mut set = rows::past(dir, seeds).await?;
    set.extend(seeds.iter().copied());
    if set.len() > CLAIM_PAST_LIMIT {
        return Err(rows::Error::PastLimit {
            limit: CLAIM_PAST_LIMIT,
        }
        .into());
    }
    Ok(set)
}

/// **What build did the signer of `claim` run?** See [`ClaimBuild`].
///
/// The occurrence row is found in the claim's causal past, and the build row
/// it cites is read through the one place that knows the family of a cited
/// row ([`BuildFamily::of`]). `at_head` is [`builds::build_standing`];
/// `at_registration` is the same standing with the pipeline's ends (the
/// withdrawals of its grant, the owner's answers and their withdrawals, the
/// owner bindings, and any later grant) read only from the causal past of the
/// occurrence row. NOT restricted, so read as held in both: the key records
/// (a key's revocation or lapse), the withdrawal of an owner binding, and the
/// bundles the grant is counted over. An end of those kinds issued after the
/// registration therefore shows in `at_registration` too, which can only make
/// it stricter, never more lenient, than the registration was. RESIDUAL: a
/// key revoked after the registration makes `at_registration` say the chain
/// did not hold then, which is wrong in that one direction; closing it means
/// `admit::gather_keys` taking the row set (not changed yet).
///
/// # Errors
/// [`RootError`]: a read failure or a past over [`CLAIM_PAST_LIMIT`], never a
/// verdict.
pub async fn build_of_claim<D>(dir: &D, claim: &RowId) -> Result<ClaimBuild, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(c) = rows::load_row(dir, claim).await? else {
        return Ok(ClaimBuild::Waiting {
            lacks: vec![*claim],
        });
    };
    let signers: BTreeSet<String> = rows::heads(dir, &[*claim])
        .await?
        .remove(claim)
        .map(|h| h.keys.clone())
        .unwrap_or_default();
    let cited: Vec<RowId> = c
        .refs
        .iter()
        .filter(|n| n.role == CITES)
        .map(|n| n.row)
        .collect();
    let heads = rows::heads(dir, &cited).await?;
    let mut mine: Vec<RowId> = Vec::new();
    for id in &cited {
        let Some(h) = heads.get(id) else { continue };
        if h.family != OCCURRENCE_FAMILY || !signers.contains(&h.sub) {
            continue;
        }
        // An addressed occurrence (`for_key_id`) is not the signer's own.
        if let Loaded::Row(o) = rows::load_row(dir, id).await? {
            if o.payload
                .as_ref()
                .is_some_and(|p| p.get_text("for_key_id").is_some())
            {
                continue;
            }
        }
        if !mine.contains(id) {
            mine.push(*id);
        }
    }
    let mut answers = Vec::new();
    for o in &mine {
        answers.push(build_of_occurrence(dir, *o).await?);
    }
    Ok(combine(mine, answers))
}

/// One answer for the occurrence rows a claim cites: none names none; one
/// is its own; several naming one build are one; several that differ are
/// [`ClaimBuild::Forked`]. A wait is a wait.
fn combine(occurrences: Vec<RowId>, mut answers: Vec<ClaimBuild>) -> ClaimBuild {
    if answers.len() <= 1 {
        return answers.pop().unwrap_or(ClaimBuild::NoBuild);
    }
    let lacks: Vec<RowId> = answers
        .iter()
        .flat_map(|a| match a {
            ClaimBuild::Waiting { lacks } => lacks.clone(),
            _ => Vec::new(),
        })
        .collect();
    if !lacks.is_empty() {
        return ClaimBuild::Waiting { lacks };
    }
    if answers.iter().all(|a| matches!(a, ClaimBuild::NoBuild)) {
        return ClaimBuild::NoBuild;
    }
    let first = match &answers[0] {
        ClaimBuild::Named { build_row, .. } => Some(*build_row),
        _ => None,
    };
    let same = first.is_some()
        && answers
            .iter()
            .all(|a| matches!(a, ClaimBuild::Named { build_row, .. } if Some(*build_row) == first));
    if same {
        return answers.swap_remove(0);
    }
    ClaimBuild::Forked { occurrences }
}

/// What the occurrence row `occurrence` names, and the build's two standings.
async fn build_of_occurrence<D>(dir: &D, occurrence: RowId) -> Result<ClaimBuild, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(occ) = rows::load_row(dir, &occurrence).await? else {
        return Ok(ClaimBuild::Waiting {
            lacks: vec![occurrence],
        });
    };
    let named: Option<[u8; 32]> = occ
        .payload
        .as_ref()
        .and_then(|p| p.get_text("build_manifest_hash"))
        .and_then(digest_of);
    // The rows the occurrence cites: a cited row not held is waited on.
    let cited: Vec<RowId> = occ
        .refs
        .iter()
        .filter(|n| n.role == CITES)
        .map(|n| n.row)
        .collect();
    let cited_heads = rows::heads(dir, &cited).await?;
    let lacks: Vec<RowId> = cited
        .iter()
        .filter(|c| !cited_heads.contains_key(c))
        .copied()
        .collect();
    if !lacks.is_empty() {
        return Ok(ClaimBuild::Waiting { lacks });
    }
    let builds: Vec<(RowId, BuildFamily)> = cited
        .iter()
        .filter_map(|c| Some((*c, BuildFamily::of(&cited_heads.get(c)?.family)?)))
        .collect();
    let (build_row, family) = match (named, builds.as_slice()) {
        (None, []) => return Ok(ClaimBuild::NoBuild),
        (Some(_), [one]) => *one,
        _ => return Ok(ClaimBuild::Unnamed { occurrence }),
    };
    let Some(named) = named else {
        return Ok(ClaimBuild::Unnamed { occurrence });
    };
    match family {
        // SEAM (the agent's build, CC 3.1.9.1): an agent's occurrence names
        // the `agent_files:build:{target}` row that approves its build, and
        // `build_manifest_hash` is the digest of the file list that row
        // cites. That row's standing is not built yet: the claim waits on it.
        BuildFamily::AgentApproval => Ok(ClaimBuild::Waiting {
            lacks: vec![build_row],
        }),
        BuildFamily::Provenance => {
            let Loaded::Row(b) = rows::load_row(dir, &build_row).await? else {
                return Ok(ClaimBuild::Waiting {
                    lacks: vec![build_row],
                });
            };
            let published = b.payload.as_ref().and_then(builds::manifest_hash_of);
            if published != Some(named) {
                return Ok(ClaimBuild::HashMismatch {
                    occurrence,
                    build_row,
                    named,
                    published: published.unwrap_or([0; 32]),
                });
            }
            let mut as_of = past_within(dir, &BTreeSet::from([occurrence])).await?;
            as_of.remove(&occurrence);
            let at_registration =
                match builds::build_standing_in(dir, &build_row, Some(&as_of)).await {
                    Ok(e) => e,
                    Err(RootError::Waiting { lacks }) => return Ok(ClaimBuild::Waiting { lacks }),
                    Err(e) => return Err(e),
                };
            let at_head = match builds::build_standing(dir, &build_row).await {
                Ok(e) => e,
                Err(RootError::Waiting { lacks }) => return Ok(ClaimBuild::Waiting { lacks }),
                Err(e) => return Err(e),
            };
            Ok(ClaimBuild::Named {
                occurrence,
                build_row,
                at_registration: Box::new(at_registration),
                at_head: Box::new(at_head),
            })
        }
    }
}

/// The two families an occurrence's cited build row may be in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BuildFamily {
    /// `provenance:build_manifest:{target}`.
    Provenance,
    /// `agent_files:build:{target}` (an agent's approval).
    AgentApproval,
}

impl BuildFamily {
    /// THE ONE PLACE a cited row's family decides which standing is read.
    fn of(family: &str) -> Option<Self> {
        if family == family_id(BUILD_MANIFEST_FAMILY) {
            Some(Self::Provenance)
        } else if family == family_id(AGENT_BUILD_FAMILY) {
            Some(Self::AgentApproval)
        } else {
            None
        }
    }
}

/// **The rows a read route serves for `claim`** (CC 3.1.2.1, "A read from a
/// claim"): "every row the claim's `refs` reach" (the closure, within
/// [`CLAIM_PAST_LIMIT`]), "the signer's occurrence row and the rows that row
/// supersedes" (both in that closure: the occurrence is in the claim's past
/// and names the row it supersedes), "the signer's key record, and the
/// owner-binding the claim names" (in the closure where the claim names it
/// under `refs.head`), "with what the list above holds for each manifest row
/// among them": each build manifest row's standing.
///
/// The walk stops at a signed object (a genesis bundle): its id is served,
/// the rows it names are not.
///
/// # Errors
/// [`RootError`]: a read failure, a past over the limit, or the claim not held
/// ([`RootError::Waiting`]).
pub async fn read_from_claim<D>(dir: &D, claim: &RowId) -> Result<ClaimRead, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(head) = rows::heads(dir, &[*claim]).await?.remove(claim) else {
        return Err(RootError::Waiting {
            lacks: vec![*claim],
        });
    };
    let mut served = past_within(dir, &BTreeSet::from([*claim])).await?;
    for key in &head.keys {
        served.extend(rows::rows_about_in_family(dir, &family_id(KEY_RECORD), key).await?);
    }
    let ids: Vec<RowId> = served.iter().copied().collect();
    let heads = rows::heads(dir, &ids).await?;
    let mut builds_out = Vec::new();
    for (id, h) in &heads {
        if BuildFamily::of(&h.family) == Some(BuildFamily::Provenance) {
            builds_out.push(builds::build_standing(dir, id).await?);
        }
    }
    Ok(ClaimRead {
        rows: served,
        builds: builds_out,
    })
}

// ---- THE OCCURRENCE THAT CITES ITS BUILD --------------------------------

/// What an occurrence that cites its build comes to for the seat lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OccurrenceBuild {
    /// "It counts at a node only where that row is Rooted there and its
    /// manifest hash equals `build_manifest_hash`": the occurrence is read as
    /// if it did not cite the manifest row.
    Counts,
    /// "The occurrence waits for the provenance row it cites": the row is
    /// not held, or its standing waits.
    Waits {
        /// What it waits on.
        lacks: Vec<RowId>,
    },
    /// "and otherwise concludes nothing": the row fails within the
    /// occurrence's past, the hash differs, the row is withdrawn or
    /// superseded within that past, or equivocates with a held peer. The
    /// occurrence is left out; nothing is recorded against its key.
    Nothing,
}

tokio::task_local! {
    /// The occurrences being judged on this task: a safety guard (a judgement
    /// reads only strictly earlier occurrences, so it ends by construction).
    static JUDGING: BTreeSet<RowId>;
}

/// **Does the occurrence `occurrence` count, wait, or conclude nothing?**
/// Judged ONCE, over the occurrence's own causal past (`rows::past` of it,
/// itself left out): its build row stands there (Verify's reading,
/// [`builds::build_standing_over`]) and its manifest hash equals the
/// occurrence's `build_manifest_hash`. A later end never unseats it. Held
/// slot peers of the build row are asked for equivocation (all of them) and
/// for a withdrawal or supersede (those in the past only). `Counts` and
/// `Nothing` are kept in the read door's kept state; a wait never is.
///
/// SEAM (the blob): Verify's `evaluate_build_standing` cannot be called
/// without the manifest blob, so a blob not held answers `Waits` here; when
/// Verify makes it optional for a build row, the row alone counts. For an
/// agent's `agent_files:build:{target}` approval the standing is not built
/// yet: `Waits` on that row ([`BuildFamily::of`] is the one seam).
///
/// # Errors
/// [`RootError`]: a read failure, never a verdict.
pub async fn occurrence_counts<D>(dir: &D, occurrence: &RowId) -> Result<OccurrenceBuild, RootError>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(counts) = rows::kept_verdict(occurrence) {
        return Ok(if counts {
            OccurrenceBuild::Counts
        } else {
            OccurrenceBuild::Nothing
        });
    }
    let mut judging = JUDGING.try_with(Clone::clone).unwrap_or_default();
    if !judging.insert(*occurrence) {
        return Ok(OccurrenceBuild::Waits {
            lacks: vec![*occurrence],
        });
    }
    crate::ask::counters::bump(&crate::ask::counters::OCCURRENCE_VERDICTS);
    let verdict = JUDGING.scope(judging, judge(dir, occurrence)).await?;
    match &verdict {
        OccurrenceBuild::Counts => rows::keep_verdict(*occurrence, true),
        OccurrenceBuild::Nothing => rows::keep_verdict(*occurrence, false),
        OccurrenceBuild::Waits { .. } => {}
    }
    Ok(verdict)
}

/// THE one read of a build row's slot peers (the signer's other build rows):
/// every held one, and those among `allowed`. SEAM: `registry-fold`'s
/// `builds::slot_peers` replaces the body.
async fn slot_peer_statements<D>(
    dir: &D,
    signer: &str,
    allowed: &BTreeSet<RowId>,
) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), RootError>
where
    D: FederationDirectory + ?Sized,
{
    let peers = rows::rows_about_in_family(dir, &family_id(BUILD_MANIFEST_FAMILY), signer).await?;
    let mut all_view: Vec<Vec<u8>> = Vec::new();
    let mut past_view: Vec<Vec<u8>> = Vec::new();
    for p in &peers {
        let v = dir.edition2_voices(p).await?;
        if allowed.contains(p) {
            past_view.extend(v.iter().cloned());
        }
        all_view.extend(v);
    }
    Ok((all_view, past_view))
}

async fn judge<D>(dir: &D, occurrence: &RowId) -> Result<OccurrenceBuild, RootError>
where
    D: FederationDirectory + ?Sized,
{
    use ciris_verify_core::edition2::build_standing as bs;
    let waits = |r: RowId| Ok(OccurrenceBuild::Waits { lacks: vec![r] });
    let Loaded::Row(occ) = rows::load_row(dir, occurrence).await? else {
        return waits(*occurrence);
    };
    let named: Option<[u8; 32]> = occ
        .payload
        .as_ref()
        .and_then(|p| p.get_text("build_manifest_hash"))
        .and_then(digest_of);
    let cited: Vec<RowId> = occ
        .refs
        .iter()
        .filter(|n| n.role == CITES)
        .map(|n| n.row)
        .collect();
    let heads = rows::heads(dir, &cited).await?;
    let lacks: Vec<RowId> = cited
        .iter()
        .filter(|c| !heads.contains_key(c))
        .copied()
        .collect();
    if !lacks.is_empty() {
        return Ok(OccurrenceBuild::Waits { lacks });
    }
    let builds: Vec<(RowId, BuildFamily)> = cited
        .iter()
        .filter_map(|c| Some((*c, BuildFamily::of(&heads.get(c)?.family)?)))
        .collect();
    let Some(named) = named else {
        // one member without the other names no build it can count
        return Ok(OccurrenceBuild::Nothing);
    };
    // An agent's approval row: its standing is not built yet (CC 3.1.9.1).
    if let [(approval, BuildFamily::AgentApproval)] = builds.as_slice() {
        // SEAM: the approval's standing (registry fold).
        return waits(*approval);
    }
    // The cited manifest rows may include others (a row a bundle names, or a
    // row that supersedes it): the one the occurrence names is the one whose
    // manifest hash is `build_manifest_hash`.
    let mut matching: Vec<RowId> = Vec::new();
    for (row, fam) in &builds {
        if *fam != BuildFamily::Provenance {
            continue;
        }
        let Loaded::Row(b) = rows::load_row(dir, row).await? else {
            return waits(*row);
        };
        if b.payload.as_ref().and_then(builds::manifest_hash_of) == Some(named) {
            matching.push(*row);
        }
    }
    let [build_row] = matching.as_slice() else {
        // none: the hash differs; several: no one build is named
        return Ok(OccurrenceBuild::Nothing);
    };
    let build_row = *build_row;
    let Loaded::Row(b) = rows::load_row(dir, &build_row).await? else {
        return waits(build_row);
    };
    // The occurrence's own past, itself left out: a judgement reads only
    // strictly earlier rows.
    let mut allowed = past_within(dir, &BTreeSet::from([*occurrence])).await?;
    allowed.remove(occurrence);
    // SEAM (Verify optional blob): without the blob the evaluation cannot be
    // asked, so the row waits.
    let blob = match dir.manifest_blobs_surface() {
        Some(s) => s.manifest_blob(&named).await?,
        None => None,
    };
    if blob.is_none() {
        return waits(build_row);
    }
    let entry = match builds::build_standing_over(dir, &build_row, Some(&allowed), blob).await {
        Ok(e) => e,
        Err(RootError::Waiting { lacks }) => return Ok(OccurrenceBuild::Waits { lacks }),
        Err(e) => return Err(e),
    };
    if !entry.standing.stands {
        return Ok(if entry.standing.refusal.is_some() {
            OccurrenceBuild::Nothing
        } else {
            OccurrenceBuild::Waits {
                lacks: vec![build_row],
            }
        });
    }
    // The row's state under the slot peers the pipeline holds: a withdrawal
    // or supersede counts only inside the occurrence's past; an
    // equivocation, wherever the peer sits.
    let statements = dir.edition2_voices(&build_row).await?;
    let Some(statement) = statements.first() else {
        return waits(build_row);
    };
    let keys =
        crate::ask::admit::key_directory_over_in(dir, &[statement.as_slice()], Some(&allowed))
            .await?;
    let bs::Reading::Valid(brow) = bs::read_build_row(statement, &keys) else {
        return Ok(OccurrenceBuild::Nothing);
    };
    let (all_view, past_view) = slot_peer_statements(dir, &b.sub, &allowed).await?;
    let all_refs: Vec<&[u8]> = all_view.iter().map(Vec::as_slice).collect();
    let past_refs: Vec<&[u8]> = past_view.iter().map(Vec::as_slice).collect();
    if bs::build_row_state(&brow, Some(&all_refs), &keys).equivocation == Some(true) {
        return Ok(OccurrenceBuild::Nothing);
    }
    match bs::build_row_state(&brow, Some(&past_refs), &keys).withdrawal_state {
        bs::WithdrawalState::Withdrawn | bs::WithdrawalState::Superseded => {
            Ok(OccurrenceBuild::Nothing)
        }
        _ => Ok(OccurrenceBuild::Counts),
    }
}
