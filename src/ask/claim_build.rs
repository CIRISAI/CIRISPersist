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
        /// Held rows that cannot be presented yet, each with why.
        not_presentable: Vec<(RowId, String)>,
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
        /// The row's slot state with every slot peer held (v62.8.0): an
        /// equivocated, superseded or withdrawn row is never a build that
        /// "stands", whatever the standing says.
        slot_at_head: SlotState,
        /// The row's slot state as of the registration: equivocation with any
        /// held peer, a supersede or withdrawal only inside the occurrence's
        /// past.
        slot_at_registration: SlotState,
    },
}

/// A build row's state among the signer's other rows of the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    /// No peer equivocates, supersedes or withdraws it.
    Clear,
    /// The row's signer withdrew it.
    Withdrawn,
    /// A later row of its slot supersedes it.
    Superseded,
    /// A peer of the slot has another build, outside one `supersedes` chain
    /// (CC 2.7.7 rule 2).
    Equivocated,
    /// The row does not read as a build row.
    Unreadable,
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
/// occurrence row. A key record that renews an earlier one is read only
/// where it is in that past (`admit::key_directory_over_in`); the first record
/// of a key, the withdrawal of an owner binding and the bundles the grant is
/// counted over are read as held in both. RESIDUAL: the key directory reads no
/// key revocation at all, so a key ended after the registration is not seen in
/// either reading. A claim is matched to an occurrence row by the row's
/// `occurrence_key_id` being a key that signed the claim.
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
            not_presentable: Vec::new(),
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
        // The occurrence is the signer's by its OCCURRENCE key (a device's
        // occurrence row has the person as `sub`).
        let key = h.occurrence_key_id.as_ref().unwrap_or(&h.sub);
        if h.family != OCCURRENCE_FAMILY || !signers.contains(key) {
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
    let mut lacks: Vec<RowId> = Vec::new();
    let mut not_presentable: Vec<(RowId, String)> = Vec::new();
    for a in &answers {
        if let ClaimBuild::Waiting {
            lacks: l,
            not_presentable: n,
        } = a
        {
            lacks.extend(l.iter().copied());
            not_presentable.extend(n.iter().cloned());
        }
    }
    if !lacks.is_empty() || !not_presentable.is_empty() {
        return ClaimBuild::Waiting {
            lacks,
            not_presentable,
        };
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
            not_presentable: Vec::new(),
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
        return Ok(ClaimBuild::Waiting {
            lacks,
            not_presentable: Vec::new(),
        });
    }
    let builds: Vec<(RowId, BuildFamily)> = cited
        .iter()
        .filter_map(|c| Some((*c, BuildFamily::of(&cited_heads.get(c)?.family)?)))
        .collect();
    let named = match (named, builds.is_empty()) {
        (None, true) => return Ok(ClaimBuild::NoBuild),
        (Some(n), false) => n,
        _ => return Ok(ClaimBuild::Unnamed { occurrence }),
    };
    match pick_build(dir, &builds, named).await? {
        // SEAM (the agent's build, CC 3.1.9.1): an agent's occurrence names
        // the `agent_files:build:{target}` row that approves its build, and
        // `build_manifest_hash` is the digest of the file list that row
        // cites. That row's standing is not built yet: the claim waits on it.
        Pick::Approval(r) | Pick::Missing(r) => Ok(ClaimBuild::Waiting {
            lacks: vec![r],
            not_presentable: Vec::new(),
        }),
        Pick::Ambiguous => Ok(ClaimBuild::Unnamed { occurrence }),
        Pick::Mismatch(build_row, published) => Ok(ClaimBuild::HashMismatch {
            occurrence,
            build_row,
            named,
            published,
        }),
        Pick::Row(build_row) => {
            let mut as_of = past_within(dir, &BTreeSet::from([occurrence])).await?;
            as_of.remove(&occurrence);
            let wait = |e: RootError| match e {
                RootError::Waiting {
                    lacks,
                    not_presentable,
                } => Ok(ClaimBuild::Waiting {
                    lacks,
                    not_presentable,
                }),
                e => Err(e),
            };
            let at_registration =
                match builds::build_standing_in(dir, &build_row, Some(&as_of)).await {
                    Ok(e) => e,
                    Err(e) => return wait(e),
                };
            let at_head = match builds::build_standing(dir, &build_row).await {
                Ok(e) => e,
                Err(e) => return wait(e),
            };
            let slot_at_registration = match slot_state(dir, &build_row, Some(&as_of)).await {
                Ok(s) => s,
                Err(e) => return wait(e),
            };
            let slot_at_head = match slot_state(dir, &build_row, None).await {
                Ok(s) => s,
                Err(e) => return wait(e),
            };
            Ok(ClaimBuild::Named {
                occurrence,
                build_row,
                at_registration: Box::new(at_registration),
                at_head: Box::new(at_head),
                slot_at_head,
                slot_at_registration,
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
            not_presentable: Vec::new(),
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

/// What the cited rows of an occurrence come to for `named`.
enum Pick {
    /// The one provenance row whose manifest hash is `named`.
    Row(RowId),
    /// A single provenance row cited, with another manifest hash.
    Mismatch(RowId, [u8; 32]),
    /// An agent's `agent_files:build` approval row alone (SEAM).
    Approval(RowId),
    /// A cited row is not held.
    Missing(RowId),
    /// No one build is named.
    Ambiguous,
}

/// THE row selection, shared by [`build_of_claim`] and the seat verdict.
async fn pick_build<D>(
    dir: &D,
    builds: &[(RowId, BuildFamily)],
    named: [u8; 32],
) -> Result<Pick, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let provenance: Vec<RowId> = builds
        .iter()
        .filter(|(_, f)| *f == BuildFamily::Provenance)
        .map(|(r, _)| *r)
        .collect();
    if provenance.is_empty() {
        return Ok(match builds {
            [(r, BuildFamily::AgentApproval)] => Pick::Approval(*r),
            _ => Pick::Ambiguous,
        });
    }
    let mut matching: Vec<RowId> = Vec::new();
    let mut published: [u8; 32] = [0; 32];
    for row in &provenance {
        let Loaded::Row(b) = rows::load_row(dir, row).await? else {
            return Ok(Pick::Missing(*row));
        };
        let h = b
            .payload
            .as_ref()
            .and_then(|p| builds::manifest_hash_of(p, "build"));
        if h == Some(named) {
            matching.push(*row);
        }
        published = h.unwrap_or([0; 32]);
    }
    Ok(match (matching.as_slice(), provenance.as_slice()) {
        ([one], _) => Pick::Row(*one),
        ([], [only]) => Pick::Mismatch(*only, published),
        _ => Pick::Ambiguous,
    })
}

/// The slot state of `build_row`: equivocation with ANY held peer; a
/// supersede or withdrawal among the peers in `allowed` (every peer where
/// `None`). `Err(Waiting)` where the row is not readable yet or the signer
/// holds more than `builds::SLOT_PEERS_CAP` peers.
async fn slot_state<D>(
    dir: &D,
    build_row: &RowId,
    allowed: Option<&BTreeSet<RowId>>,
) -> Result<SlotState, RootError>
where
    D: FederationDirectory + ?Sized,
{
    use ciris_verify_core::edition2::build_standing as bs;
    let wait = || RootError::Waiting {
        lacks: vec![*build_row],
        not_presentable: Vec::new(),
    };
    let statements = dir.edition2_voices(build_row).await?;
    let Some(statement) = statements.first() else {
        return Err(wait());
    };
    let keys =
        crate::ask::admit::key_directory_over_in(dir, &[statement.as_slice()], allowed).await?;
    let brow = match bs::read_build_row(statement, &keys) {
        bs::Reading::Valid(r) => r,
        bs::Reading::Waiting(_) => return Err(wait()),
        bs::Reading::Refused(_) => return Ok(SlotState::Unreadable),
    };
    let (all_view, past_view) = slot_peer_statements(dir, build_row, allowed).await?;
    let all_refs: Vec<&[u8]> = all_view.iter().map(Vec::as_slice).collect();
    let past_refs: Vec<&[u8]> = past_view.iter().map(Vec::as_slice).collect();
    if bs::build_row_state(&brow, Some(&all_refs), &keys).equivocation == Some(true) {
        return Ok(SlotState::Equivocated);
    }
    Ok(
        match bs::build_row_state(&brow, Some(&past_refs), &keys).withdrawal_state {
            bs::WithdrawalState::Withdrawn => SlotState::Withdrawn,
            bs::WithdrawalState::Superseded => SlotState::Superseded,
            _ => SlotState::Clear,
        },
    )
}

/// THE one read of a build row's slot peers: every held one, and those among
/// `allowed` (every one where `None`), as Verify's `build_row_state` reads
/// them. SEAM: slot peers -- the read is `builds::slot_peers` (the indexed
/// read of the signer's rows in the family, bounded at `SLOT_PEERS_CAP`, which
/// waits past it); this function only splits its answer into the two views.
async fn slot_peer_statements<D>(
    dir: &D,
    build_row: &RowId,
    allowed: Option<&BTreeSet<RowId>>,
) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), RootError>
where
    D: FederationDirectory + ?Sized,
{
    let sp = builds::slot_peers(dir, build_row, "build").await?;
    if sp.over_cap {
        return Err(RootError::Waiting {
            lacks: vec![*build_row],
            not_presentable: Vec::new(),
        });
    }
    let mut all_view: Vec<Vec<u8>> = Vec::new();
    let mut past_view: Vec<Vec<u8>> = Vec::new();
    for (id, bytes) in sp.peers {
        if allowed.is_none_or(|a| a.contains(&id)) {
            past_view.push(bytes.clone());
        }
        all_view.push(bytes);
    }
    Ok((all_view, past_view))
}

async fn judge<D>(dir: &D, occurrence: &RowId) -> Result<OccurrenceBuild, RootError>
where
    D: FederationDirectory + ?Sized,
{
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
    let build_row = match pick_build(dir, &builds, named).await? {
        Pick::Row(r) => r,
        // SEAM: the approval's standing (registry fold).
        Pick::Approval(r) | Pick::Missing(r) => return waits(r),
        // the hash differs, or no one build is named
        Pick::Mismatch(..) | Pick::Ambiguous => return Ok(OccurrenceBuild::Nothing),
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
        Err(RootError::Waiting { lacks, .. }) => return Ok(OccurrenceBuild::Waits { lacks }),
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
    Ok(match slot_state(dir, &build_row, Some(&allowed)).await {
        Ok(SlotState::Clear) => OccurrenceBuild::Counts,
        Ok(_) => OccurrenceBuild::Nothing,
        Err(RootError::Waiting { lacks, .. }) => OccurrenceBuild::Waits { lacks },
        Err(e) => return Err(e),
    })
}
