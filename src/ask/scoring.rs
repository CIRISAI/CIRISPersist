//! Lane SCORING (v62.0.3; CIRISServer#915, Server 0.6 REV16): the producers,
//! reads and plumbing behind four Server 0.5 surfaces v62 lost, restored onto
//! the statement layer.
//!
//! 1. **Capacity scores** ([`capacity_score`], [`capacity_rows_about`],
//!    [`capacity_rows_by`]): a `capacity:{factor}`, `capacity:composite` or
//!    `capacity:relay_delivery` row (row type `scores`), as the 0.5 scorer
//!    emitted through `emit_attestation_self`, and the read 0.5's
//!    `GET /v1/my-data/capacity` served.
//! 2. **The retraction ledger** ([`retraction_ledger`]): per attester, how
//!    many of the rows it retracted it retracted by `withdraws` and how many
//!    by `recants` (CC 4.1.4), one per target, the target's retractions
//!    collapsed by the crate's `derived::fold_default` (`recants` over
//!    `withdraws`). 0.5's `withdraws_arbitrage` ledger, on rows.
//! 3. **Trace holding** ([`trace_holding`], [`trace_holding_by_hash`]): the
//!    facts a trace delivery receipt states: how many of an agent's traces
//!    this node holds as rows, the newest, and whether a named one is held.
//! 4. **Equivocation** ([`equivocations`], [`Equivocation::hard_case`]): two
//!    rows of one signer about one subject, under one dimension, at one
//!    signed instant, neither in the other's past (CC 6.1.1 N4): the crate's
//!    `derived::claims` answer `Split`. The `hard_case` row records it
//!    (`Engine::record_equivocations`).
//!
//! WHAT IS NOT HERE. No verdict: whether a capacity row still stands, whether
//! an attester's ratio is arbitrage, whether a receipt counts, the composite
//! of a subject's factors, and the subject's consent to be scored are not
//! decided. Each is either the crate's answer (called) or named in the
//! release notes as a reading the crate does not yet give. Every read returns
//! the facts a caller needs to ask it.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

use super::produce::Pen;
use super::rows::{self, load_row, past_of, rows_about_in_family, Loaded, Scan};
use crate::federation::edition2::emit::{
    draft_row, family_of_dimension, produce_error, sorted_map, Draft,
};
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::{Error, FederationDirectory};
use crate::present::{k5, PRow};

/// The capacity families (the Constitution's registry, as written there).
pub const CAPACITY_FAMILIES: [&str; 3] = [
    "capacity:{factor}",
    "capacity:composite",
    "capacity:relay_delivery",
];

/// The relay-delivery family; only its rows carry [`RelayDelivery`]'s members.
pub const CAPACITY_RELAY_DELIVERY: &str = "capacity:relay_delivery";

/// The most rows one causal past is read to (a row and what it names).
pub const PAST_LIMIT: usize = 4_096;

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn invalid(m: impl std::fmt::Display) -> Error {
    Error::InvalidArgument(format!("edition2_payload_invalid: {m}"))
}

// ---- 1. CAPACITY -------------------------------------------------------------

/// The measurement members a capacity row may carry (the registry's body for
/// the three families, CC 2.1 and CC 8.11.9). Every one is optional; absent
/// ones are left out of the row.
///
/// The `number` members are stated as a plain integer when integral and a
/// tag-4 decimal fraction otherwise (`payloads::body_number`): CC 2.6.1.5
/// states no floats.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CapacityMeasure {
    /// `sample_size` (uint): the rows the window held.
    pub sample_size: Option<u64>,
    /// `feature_dim` (uint): the features the window covered.
    pub feature_dim: Option<u64>,
    /// `window` (uint): the window's width, in rows.
    pub window: Option<u64>,
    /// `sample_size_gate` (uint): the fewest rows a window scores on.
    pub sample_size_gate: Option<u64>,
    /// `min_feature_dim` (uint): the fewest features a window scores on.
    pub min_feature_dim: Option<u64>,
    /// `n_eff_pr` (number): the participation-ratio effective rank.
    pub n_eff_pr: Option<f64>,
    /// `n_eff_h` (number): the entropy effective rank.
    pub n_eff_h: Option<f64>,
    /// `target_n_eff` (number): the rank the score saturates at.
    pub target_n_eff: Option<f64>,
    /// `n_eff_floor` (number): the rank the band starts from.
    pub n_eff_floor: Option<f64>,
}

/// The members only a `capacity:relay_delivery` row carries (CC 3.1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayDelivery<'a> {
    /// `advertiser_key_id`: the relay that advertised the stream.
    pub advertiser_key_id: &'a str,
    /// `stream_id`: the stream delivered.
    pub stream_id: &'a str,
    /// `epoch`: the stream's epoch.
    pub epoch: u64,
}

/// One capacity score, as its producer states it.
#[derive(Clone, Debug, PartialEq)]
pub struct CapacityScore<'a> {
    /// The scored key (an identity reference): the row's CWT `sub` and its
    /// one `subject_key_ids` entry. Never the signer (CC 3.4.5).
    pub subject: &'a str,
    /// The versioned dimension, e.g. `capacity:sustained_coherence:v1`; it
    /// names the family.
    pub dimension: &'a str,
    /// The score, stated at the fixed scale of 10^6 (CC 2.6.1.5).
    pub score: f64,
    /// The signed instant, POSIX ms.
    pub asserted_at_ms: u64,
    /// `expires_at`, POSIX ms, where the producer bounds the row.
    pub expires_at_ms: Option<u64>,
    /// The measurement members.
    pub measure: CapacityMeasure,
    /// A relay-delivery row's own members; `None` on the other families.
    pub relay: Option<RelayDelivery<'a>>,
}

/// The family id (as written in a row header) of each capacity family.
fn capacity_family_ids() -> [String; 3] {
    CAPACITY_FAMILIES.map(family_id)
}

fn number(v: f64, member: &str) -> Result<Value, Error> {
    let n = serde_json::Number::from_f64(v)
        .ok_or_else(|| invalid(format!("`{member}` is not a finite number")))?;
    crate::federation::edition2::payloads::body_number(&n)
}

/// **A capacity score**: the row a scorer states about a subject (row type
/// `scores`, family by the dimension, `sub` = the subject, placed at the
/// commons: no `cohort_scope`), for `pen` to sign. 0.5's scorer row, less
/// the members the registry does not list for the family (`attestation_type`,
/// `attesting_key_id`, `attested_key_id` are the row's headers;
/// `valid_until` is `expires_at`; `consent_basis` is not stated, see the
/// release notes).
///
/// # Errors
/// `edition2_payload_invalid` for a dimension of no capacity family, a
/// subject that is the signer (CC 3.4.5, no self-score), a score that is not
/// finite, relay members on another family or missing on a relay row, and
/// the payload check's refusals.
pub fn capacity_score(pen: &Pen, s: &CapacityScore<'_>) -> Result<Draft, Error> {
    let family = family_of_dimension(s.dimension).ok_or_else(|| {
        invalid(format!(
            "{:?} resolves to no registered family",
            s.dimension
        ))
    })?;
    let ids = capacity_family_ids();
    if !ids.contains(&family) {
        return Err(invalid(format!(
            "{:?} is no capacity dimension (its family is {family})",
            s.dimension
        )));
    }
    if s.subject == pen.iss {
        return Err(invalid(
            "a capacity score is about another key: the signer may not score itself (CC 3.4.5)",
        ));
    }
    if !s.score.is_finite() {
        return Err(invalid("the score is not finite"));
    }
    let relay_family = family_id(CAPACITY_RELAY_DELIVERY);
    match (&s.relay, family == relay_family) {
        (Some(_), false) => {
            return Err(invalid(format!(
                "relay members ride a {CAPACITY_RELAY_DELIVERY} row only"
            )))
        }
        (None, true) => {
            return Err(invalid(format!(
                "a {CAPACITY_RELAY_DELIVERY} row names its advertiser, stream and epoch"
            )))
        }
        _ => {}
    }
    #[allow(clippy::cast_possible_truncation)]
    let fixed6 = (s.score * 1_000_000.0).round() as i64;
    let score = if fixed6 >= 0 {
        Value::Uint(fixed6.unsigned_abs())
    } else {
        Value::Nint(fixed6.unsigned_abs() - 1)
    };
    let mut m = vec![
        (t("dimension"), t(s.dimension)),
        (t("asserted_at"), Value::Uint(s.asserted_at_ms)),
        (t("score"), score),
        (t("subject_key_ids"), Value::Array(vec![t(s.subject)])),
    ];
    if crate::federation::edition2::emit::family_is_authored(&family, Some(s.dimension)) {
        m.push((t("author"), t(&pen.iss)));
    }
    if let Some(e) = s.expires_at_ms {
        m.push((t("expires_at"), Value::Uint(e)));
    }
    let me = &s.measure;
    for (name, v) in [
        ("sample_size", me.sample_size),
        ("feature_dim", me.feature_dim),
        ("window", me.window),
        ("sample_size_gate", me.sample_size_gate),
        ("min_feature_dim", me.min_feature_dim),
    ] {
        if let Some(v) = v {
            m.push((t(name), Value::Uint(v)));
        }
    }
    for (name, v) in [
        ("n_eff_pr", me.n_eff_pr),
        ("n_eff_h", me.n_eff_h),
        ("target_n_eff", me.target_n_eff),
        ("n_eff_floor", me.n_eff_floor),
    ] {
        if let Some(v) = v {
            m.push((t(name), number(v, name)?));
        }
    }
    if let Some(r) = &s.relay {
        m.push((t("advertiser_key_id"), t(r.advertiser_key_id)));
        m.push((t("stream_id"), t(r.stream_id)));
        m.push((t("epoch"), Value::Uint(r.epoch)));
    }
    draft_row(
        &pen.kid,
        &pen.iss,
        s.subject,
        attestation_type::SCORES,
        &family,
        &sorted_map(m),
    )
    .map_err(|e| produce_error("capacity_score", e))
}

/// A held row that names another under `refs.target`: a retraction
/// (`withdraws`, `recants`) or a replacement (`supersedes`). A fact; whether
/// it ends the row is the crate's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedBy {
    /// Its row id.
    pub row_id: RowId,
    /// Its row type.
    pub row_type: String,
    /// Its signer (the presenting statement's key, an identity reference).
    pub signer: String,
    /// Its signed instant, POSIX ms.
    pub asserted_at_ms: i64,
}

/// One held capacity row, as stored. No standing is decided.
#[derive(Clone, Debug, PartialEq)]
pub struct CapacityRow {
    /// The row id.
    pub row_id: RowId,
    /// The scorer: the presenting statement's key (an identity reference).
    pub attester: String,
    /// The scorer's `iss`.
    pub attester_iss: String,
    /// The scored key: the CWT `sub`.
    pub subject: String,
    /// The family id, as written.
    pub family: String,
    /// The `dimension`.
    pub dimension: String,
    /// The score (fixed6 read back as a real); `None` where the row states
    /// none.
    pub score: Option<f64>,
    /// The signed instant, POSIX ms.
    pub asserted_at_ms: i64,
    /// `expires_at`, POSIX ms.
    pub expires_at_ms: Option<u64>,
    /// Every held row naming this one under `refs.target`.
    pub named_by: Vec<NamedBy>,
}

fn text_of(p: &Value, k: &str) -> Option<String> {
    p.get_text(k).and_then(Value::as_text).map(str::to_owned)
}

fn fixed6(p: &Value, k: &str) -> Option<f64> {
    let n = p.get_text(k).and_then(Value::as_i64)?;
    #[allow(clippy::cast_precision_loss)]
    Some(n as f64 / 1_000_000.0)
}

fn presenting_iss(p: &PRow) -> String {
    p.voices.first().map(|v| v.iss.clone()).unwrap_or_default()
}

async fn named_by<D>(dir: &D, id: &RowId) -> Result<Vec<NamedBy>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for n in rows::rows_naming_role(dir, id, "target").await? {
        if let Loaded::Row(r) = load_row(dir, &n).await? {
            out.push(NamedBy {
                row_id: r.id,
                row_type: r.row_type.clone(),
                signer: r.signer.clone(),
                asserted_at_ms: r.asserted_at_ms,
            });
        }
    }
    out.sort_by_key(|a| a.row_id);
    Ok(out)
}

async fn capacity_row_of<D>(dir: &D, id: &RowId) -> Result<Option<CapacityRow>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(r) = load_row(dir, id).await? else {
        return Ok(None);
    };
    let Some(p) = r.payload.as_ref() else {
        return Ok(None);
    };
    Ok(Some(CapacityRow {
        row_id: r.id,
        attester: r.signer.clone(),
        attester_iss: presenting_iss(&r),
        subject: r.sub.clone(),
        family: r.family.clone(),
        dimension: text_of(p, "dimension").unwrap_or_default(),
        score: fixed6(p, "score"),
        asserted_at_ms: r.asserted_at_ms,
        expires_at_ms: p.get_text("expires_at").and_then(Value::as_u64),
        named_by: named_by(dir, &r.id).await?,
    }))
}

/// **Every held capacity row about `subject`** (any attester, any of the
/// three families), newest first, by the indexed read
/// (`edition2_statements_about`). A row a canonical attested about one of
/// this operator's keys is returned exactly as one this node attested: the
/// read is by subject, never by attester (0.5 `capacity_read`).
///
/// # Errors
/// [`rows::Error`].
pub async fn capacity_rows_about<D>(dir: &D, subject: &str) -> Result<Vec<CapacityRow>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for fam in capacity_family_ids() {
        for id in rows_about_in_family(dir, &fam, subject).await? {
            if let Some(row) = capacity_row_of(dir, &id).await? {
                out.push(row);
            }
        }
    }
    newest_first(&mut out);
    Ok(out)
}

/// **Every held capacity row `attester` signed** (any subject), newest first:
/// the roster of keys a scorer carries (0.5 `capacity_read`'s third
/// responsible-key source).
// SLOW(lead): a scan; needs an indexed read by signer and family.
///
/// # Errors
/// [`rows::Error`].
pub async fn capacity_rows_by<D>(dir: &D, attester: &str) -> Result<Vec<CapacityRow>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let fams = capacity_family_ids();
    let scan = Scan::of(dir).await?;
    let ids: Vec<RowId> = scan
        .rows
        .iter()
        .filter(|(_, r)| r.keys.contains(attester) && fams.contains(&r.family))
        .map(|(id, _)| *id)
        .collect();
    let mut out = Vec::new();
    for id in ids {
        if let Some(row) = capacity_row_of(dir, &id).await? {
            out.push(row);
        }
    }
    newest_first(&mut out);
    Ok(out)
}

fn newest_first(v: &mut [CapacityRow]) {
    v.sort_by(|a, b| {
        b.asserted_at_ms
            .cmp(&a.asserted_at_ms)
            .then_with(|| a.row_id.cmp(&b.row_id))
    });
}

// ---- shared: a set of rows with their pasts ---------------------------------

/// `ids` with every row each names, transitively: the rows the crate is asked
/// over. A row whose past is not all held (or past [`PAST_LIMIT`]) is left
/// out and named in the second list: the crate is never asked over fewer
/// rows than an answer reads.
async fn with_pasts<D>(
    dir: &D,
    ids: &[RowId],
) -> Result<(BTreeMap<RowId, PRow>, Vec<RowId>), rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut set: BTreeMap<RowId, PRow> = BTreeMap::new();
    let mut waiting = Vec::new();
    for id in ids {
        let past = match past_of(dir, id, PAST_LIMIT).await {
            Ok(p) => p,
            Err(rows::Error::PastLimit { .. }) => {
                waiting.push(*id);
                continue;
            }
            Err(e) => return Err(e),
        };
        if past.complete().is_err() || !past.objects.is_empty() {
            waiting.push(*id);
            continue;
        }
        set.extend(past.rows);
    }
    Ok((set, waiting))
}

// ---- 2. THE RETRACTION LEDGER -----------------------------------------------

/// How a target ended, as the crate's fold collapsed its retractions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RetractionKind {
    /// The winning row is a `withdraws`: retracted, no error admitted.
    Withdraws,
    /// The winning row is a `recants`: false at issuance (CC 2.4.1.3).
    Recants,
}

/// One retracted target: the crate's winner among the attester's
/// retractions of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetractionGroup {
    /// The row retracted.
    pub target: RowId,
    /// The winning retraction.
    pub winner: RowId,
    /// Its kind.
    pub kind: RetractionKind,
}

/// An attester's retractions in a window, one per target (CC 4.1.4's
/// `withdraws:recants` ledger). Counts only: whether the ratio is arbitrage
/// is not decided here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetractionLedger {
    /// Targets whose winning retraction is a `withdraws`.
    pub withdraws: usize,
    /// Targets whose winning retraction is a `recants`.
    pub recants: usize,
    /// Each retracted target, by target.
    pub groups: Vec<RetractionGroup>,
    /// The attester's retractions in the window whose causal past is not all
    /// held: not counted. A ledger with any is not the whole ledger.
    pub waiting: Vec<RowId>,
}

fn rank(r: &PRow) -> u8 {
    match r.row_type.as_str() {
        "recants" => 2,
        "withdraws" => 1,
        _ => 0,
    }
}

fn target_of(r: &PRow) -> Option<RowId> {
    r.refs.iter().find(|n| n.role == "target").map(|n| n.row)
}

/// **The retraction ledger of `attester`** (an identity reference) over its
/// `withdraws` and `recants` rows signed at or after `since_ms`: per target,
/// the winner of the crate's `derived::fold_default` (`recants` over
/// `withdraws`; one signer's chain read on its own), counted on the winner's
/// side. A `supersedes` replaces a row and is on neither side.
// SLOW(lead): a scan; needs an indexed read by signer of the rows that name a
// target.
///
/// # Errors
/// [`rows::Error`].
pub async fn retraction_ledger<D>(
    dir: &D,
    attester: &str,
    since_ms: i64,
) -> Result<RetractionLedger, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::of(dir).await?;
    let mut ids = Vec::new();
    for (id, r) in &scan.rows {
        if !r.keys.contains(attester) || r.targets.is_empty() {
            continue;
        }
        if let Loaded::Row(p) = load_row(dir, id).await? {
            if rank(&p) > 0 && p.signer == attester && p.asserted_at_ms >= since_ms {
                ids.push(*id);
            }
        }
    }
    let (set, waiting) = with_pasts(dir, &ids).await?;
    let rows_v: Vec<PRow> = set.into_values().collect();
    let kept = k5::layers::kept(&rows_v, |_| true);
    let c = k5::layers::conclude(kept, |_| true, None);
    let idx: Vec<usize> = ids
        .iter()
        .filter(|id| !waiting.contains(id))
        .filter_map(|id| c.g.idx(id))
        .collect();
    let winners = k5::derived::fold_default(&c, &idx, target_of, rank, |r: &PRow| r.asserted_at_ms);
    let mut ledger = RetractionLedger {
        waiting,
        ..RetractionLedger::default()
    };
    for ((_, target), w) in winners {
        let row = c.g.row(w);
        let kind = match rank(row) {
            2 => RetractionKind::Recants,
            1 => RetractionKind::Withdraws,
            _ => continue,
        };
        match kind {
            RetractionKind::Recants => ledger.recants += 1,
            RetractionKind::Withdraws => ledger.withdraws += 1,
        }
        ledger.groups.push(RetractionGroup {
            target,
            winner: row.id,
            kind,
        });
    }
    ledger.groups.sort_by_key(|a| a.target);
    Ok(ledger)
}

// ---- 3. TRACE HOLDING -------------------------------------------------------

/// One held `trace:complete:v1` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldTrace {
    /// The row id.
    pub row_id: RowId,
    /// The payload's `trace_id`.
    pub trace_id: String,
    /// The payload's `agent_id_hash`.
    pub agent_id_hash: String,
    /// The signing agent key (the CWT `sub`, the trace's `iss`).
    pub agent_key: String,
    /// The signed instant (the trace's `completed_at`), POSIX ms.
    pub asserted_at_ms: i64,
}

/// What this node holds of one agent's traces, as rows: the facts a delivery
/// receipt states. Whether a receipt counts is not decided here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceHolding {
    /// How many of the agent's trace rows are held.
    pub held: usize,
    /// The newest held (by signed instant, then trace id).
    pub newest: Option<HeldTrace>,
    /// The trace asked about, and whether a row of it is held.
    pub asked: Option<(String, bool)>,
}

fn trace_family() -> String {
    family_id(crate::ingest::TRACE_FAMILY_ID)
}

fn held_trace(p: &PRow) -> Option<HeldTrace> {
    let pl = p.payload.as_ref()?;
    if text_of(pl, "dimension").as_deref() != Some(crate::ingest::TRACE_COMPLETE_DIMENSION) {
        return None;
    }
    Some(HeldTrace {
        row_id: p.id,
        trace_id: text_of(pl, "trace_id")?,
        agent_id_hash: text_of(pl, "agent_id_hash")?,
        agent_key: p.sub.clone(),
        asserted_at_ms: p.asserted_at_ms,
    })
}

fn holding(traces: Vec<HeldTrace>, trace_id: Option<&str>) -> TraceHolding {
    let asked = trace_id.map(|w| (w.to_owned(), traces.iter().any(|x| x.trace_id == w)));
    let newest = traces
        .iter()
        .max_by(|a, b| {
            a.asserted_at_ms
                .cmp(&b.asserted_at_ms)
                .then_with(|| a.trace_id.cmp(&b.trace_id))
        })
        .cloned();
    let ids: BTreeSet<&str> = traces.iter().map(|x| x.trace_id.as_str()).collect();
    TraceHolding {
        held: ids.len(),
        newest,
        asked,
    }
}

/// **The trace rows of `agent_key` this node holds** (the shared copies:
/// `trace:complete:v1` rows; a trace kept local only has no row and is not
/// counted), by the indexed read (`sub` = the agent). With `trace_id`, says
/// whether a row of that trace is held. On a producer, over its own agent's
/// key, it is the "authored here" side of 0.5's receipt.
///
/// # Errors
/// [`rows::Error`].
pub async fn trace_holding<D>(
    dir: &D,
    agent_key: &str,
    trace_id: Option<&str>,
) -> Result<TraceHolding, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut traces = Vec::new();
    for id in rows_about_in_family(dir, &trace_family(), agent_key).await? {
        if let Loaded::Row(p) = load_row(dir, &id).await? {
            traces.extend(held_trace(&p));
        }
    }
    Ok(holding(traces, trace_id))
}

/// [`trace_holding`] by the trace's `agent_id_hash` (0.5's receipt question).
// SLOW(lead): a scan; needs an indexed read of trace rows by agent_id_hash.
///
/// # Errors
/// [`rows::Error`].
pub async fn trace_holding_by_hash<D>(
    dir: &D,
    agent_id_hash: &str,
    trace_id: Option<&str>,
) -> Result<TraceHolding, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let fam = trace_family();
    let scan = Scan::of(dir).await?;
    let mut traces = Vec::new();
    for (id, r) in &scan.rows {
        if r.family != fam {
            continue;
        }
        if let Loaded::Row(p) = load_row(dir, id).await? {
            traces.extend(held_trace(&p).filter(|x| x.agent_id_hash == agent_id_hash));
        }
    }
    Ok(holding(traces, trace_id))
}

// ---- 4. EQUIVOCATION --------------------------------------------------------

/// The `hard_case:{kind}` an equivocation is recorded under (0.5 Server's
/// token; see the release notes on the registry).
pub const EQUIVOCATION_KIND: &str = crate::federation::hard_case::kind::ATTESTATION_EQUIVOCATION;

/// Two or more rows of one signer about one subject under one dimension at
/// one signed instant, none in another's past: the crate's
/// `derived::claims` answer `Split` (the signer "says two things").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Equivocation {
    /// The signer (an identity reference).
    pub signer: String,
    /// The subject (the CWT `sub`).
    pub subject: String,
    /// The dimension.
    pub dimension: String,
    /// The signed instant all the rows state, POSIX ms.
    pub asserted_at_ms: i64,
    /// The rows, ascending by row id.
    pub rows: Vec<RowId>,
}

impl Equivocation {
    /// The idempotency key: the kind and the sorted row ids, nothing
    /// time-varying, so a re-scan records nothing new and two nodes holding
    /// the same rows name one event.
    #[must_use]
    pub fn event_id(&self) -> String {
        let ids: Vec<String> = self.rows.iter().map(RowId::hex).collect();
        format!("{EQUIVOCATION_KIND}:{}", ids.join(":"))
    }

    /// The `hard_case` event (CC 6.1.1 N4: retain and surface, never
    /// reconcile): `target_key_id` the signer, `subject_key_id` the subject.
    #[must_use]
    pub fn hard_case(
        &self,
        emitted_at: chrono::DateTime<chrono::Utc>,
    ) -> crate::federation::hard_case::HardCaseEvent {
        crate::federation::hard_case::HardCaseEvent {
            event_id: self.event_id(),
            kind: EQUIVOCATION_KIND.to_owned(),
            target_key_id: Some(self.signer.clone()),
            subject_key_id: Some(self.subject.clone()),
            detail: serde_json::json!({
                "signer": self.signer,
                "subject_key_id": self.subject,
                "dimension": self.dimension,
                "signed_asserted_at_ms": self.asserted_at_ms,
                "row_ids": self.rows.iter().map(RowId::hex).collect::<Vec<_>>(),
                "rule": "CC 6.1.1 N4",
                "reading": "ciris-kernel derived::claims Split",
            }),
            emitted_at,
            emitter_key_id: String::new(),
        }
    }
}

/// What one equivocation pass saw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EquivocationScan {
    /// The rows compared (held rows sharing a signer, subject and family with
    /// another).
    pub compared: usize,
    /// The equivocations, by first row id.
    pub found: Vec<Equivocation>,
    /// Candidate rows whose causal past is not all held: not compared.
    pub waiting: Vec<RowId>,
}

type Coordinate = (String, String, i64);

fn coordinate(r: &PRow) -> Option<Coordinate> {
    if rank(r) > 0 || r.row_type == "supersedes" {
        return None;
    }
    let dim = text_of(r.payload.as_ref()?, "dimension")?;
    Some((r.sub.clone(), dim, r.asserted_at_ms))
}

/// The rows of `set` with their key-lane facts (`present::keys::derive`):
/// a key record's predecessor key (the key of the record its `refs.target`
/// names, from the set), and each other row's cover: the record of its
/// signer's key whose window holds the row's instant (the greatest end, then
/// the latest), or any record of the key the set holds when none does (the
/// crate concludes it false), named among the row's names. A row whose
/// signer has no record in the set is
/// presented as no statement. A record whose target is not in the set is
/// left out (it waits).
pub(crate) fn present_key_lane(set: &BTreeMap<RowId, PRow>) -> Vec<PRow> {
    use crate::present::keys::{derive, KeyCtx};
    let records: Vec<&PRow> = set.values().filter(|p| p.family == "key:record").collect();
    let window = |p: &PRow| {
        let until = p
            .payload
            .as_ref()
            .and_then(|pl| pl.get_text("valid_until"))
            .and_then(Value::as_i64);
        (p.asserted_at_ms, until)
    };
    let mut out = Vec::with_capacity(set.len());
    for p in set.values() {
        let mut row = p.clone();
        let mut ctx = KeyCtx::default();
        if p.family == "key:record" {
            if let Some(t) = p.refs.iter().find(|n| n.role == "target") {
                match set.get(&t.row) {
                    Some(target) => ctx.predecessor_key = Some(target.sub.clone()),
                    None => continue,
                }
            }
        } else if p.family != "key:revocation" {
            let own: Vec<&&PRow> = records.iter().filter(|r| r.sub == p.signer).collect();
            let covering = own
                .iter()
                .filter(|r| {
                    let (from, until) = window(r);
                    from <= p.asserted_at_ms && until.is_none_or(|u| p.asserted_at_ms < u)
                })
                .max_by_key(|r| {
                    let (from, until) = window(r);
                    (until.unwrap_or(i64::MAX), from, r.id)
                });
            ctx.cover = covering.or_else(|| own.first()).map(|r| r.id);
            // The crate reads a statement's cover among its concluded
            // ancestors (`key_end::conclude_rule`, `Past::get`); no row names
            // its cover on the wire (WIRE_MAP G26), so it is presented among
            // the row's names, as the crate's own key-view fixtures present it.
            if let Some(c) = ctx.cover {
                if !row.names.contains(&c) {
                    row.names.push(c);
                }
            }
        }
        if derive(&mut row, &ctx).is_ok() {
            out.push(row);
        }
    }
    out
}

/// `key`'s key lane (its records, rotations, revocations and self-roster
/// rows, with their pasts), presented for the crate's key view
/// ([`present_key_lane`]); `None` when any of it is not all held.
///
/// # Errors
/// [`rows::Error`].
pub(crate) async fn key_lane_rows<D>(dir: &D, key: &str) -> Result<Option<Vec<PRow>>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let lane = rows::key_lane_of(dir, &[key.to_owned()]).await?;
    let (set, waiting) = with_pasts(dir, &lane).await?;
    if !waiting.is_empty() {
        return Ok(None);
    }
    Ok(Some(present_key_lane(&set)))
}

/// **Has `key` revoked itself, as read at `at_ms`?** The crate's
/// `key_end::revoked_at` over the key's concluded key lane (a revocation by
/// the key itself that no rotation stands in the way of; it takes effect at
/// its `revoked_after`, a revoke-all from the first; with `at_ms` `None`, any
/// revocation). The same set `projection::project_key` writes to
/// `federation_revocations`. `None` when the lane is not all held.
///
/// # Errors
/// [`rows::Error`].
pub async fn key_revoked_at<D>(
    dir: &D,
    key: &str,
    at_ms: Option<i64>,
) -> Result<Option<bool>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(rows_v) = key_lane_rows(dir, key).await? else {
        return Ok(None);
    };
    let kept = k5::layers::kept(&rows_v, |_| true);
    let c = k5::layers::conclude(kept, k5::key_end::conclude_rule_with_seat, None);
    Ok(Some(k5::key_end::revoked_at(&c, &key.to_owned(), at_ms)))
}

/// **Every equivocation among the rows this node holds** (0.5 Server's
/// detector, now persist's): rows that state a `dimension`, grouped by
/// signer, subject, dimension and signed instant; the crate's
/// `derived::claims` over each group with its causal past says which are
/// `Split`. A trace row is keyed by its own `trace_id`, not by its instant,
/// so the trace family is not compared. Only rows that count by the crate's
/// END RULE (`key_end::counts`, over each signer's key lane: a revocation's
/// bound included) are compared. No consequence is attached.
// SLOW(lead): a scan, and every candidate row loaded.
///
/// # Errors
/// [`rows::Error`].
pub async fn equivocations<D>(dir: &D) -> Result<EquivocationScan, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let trace = trace_family();
    let scan = Scan::of(dir).await?;
    // Candidates: rows sharing a key, a subject and a family with another.
    let mut by: BTreeMap<(String, String, String), Vec<RowId>> = BTreeMap::new();
    for (id, r) in &scan.rows {
        if r.family == trace || !r.targets.is_empty() {
            continue;
        }
        for k in &r.keys {
            by.entry((k.clone(), r.sub.clone(), r.family.clone()))
                .or_default()
                .push(*id);
        }
    }
    let mut groups: BTreeMap<(String, Coordinate), Vec<RowId>> = BTreeMap::new();
    let mut compared = BTreeSet::new();
    for ids in by.values().filter(|v| v.len() > 1) {
        for id in ids {
            if let Loaded::Row(p) = load_row(dir, id).await? {
                if let Some(co) = coordinate(&p) {
                    compared.insert(*id);
                    groups.entry((p.signer.clone(), co)).or_default().push(*id);
                }
            }
        }
    }
    let candidates: Vec<RowId> = groups
        .values()
        .filter(|v| v.len() > 1)
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (mut set, mut waiting) = with_pasts(dir, &candidates).await?;
    // Each candidate signer's key lane (its records, rotations and
    // revocations), so the crate's END RULE (`key_end::counts`) reads every
    // revocation bound: a row a key's revocation excludes does not count,
    // and a thief's two rows do not accuse the owner. A signer whose lane is
    // not all held leaves its candidates waiting.
    let signers: BTreeSet<String> = candidates
        .iter()
        .filter_map(|id| set.get(id).map(|p| p.signer.clone()))
        .collect();
    let mut lane_unheld: BTreeSet<String> = BTreeSet::new();
    for s in &signers {
        let lane = rows::key_lane_of(dir, std::slice::from_ref(s)).await?;
        let (lane_rows, lane_waiting) = with_pasts(dir, &lane).await?;
        if !lane_waiting.is_empty() {
            lane_unheld.insert(s.clone());
        }
        set.extend(lane_rows);
    }
    for id in &candidates {
        if set.get(id).is_some_and(|p| lane_unheld.contains(&p.signer)) && !waiting.contains(id) {
            waiting.push(*id);
        }
    }
    let rows_v = present_key_lane(&set);
    let kept = k5::layers::kept(&rows_v, |_| true);
    let c = k5::layers::conclude(kept, k5::key_end::conclude_rule_with_seat, None);
    let idx: Vec<usize> = candidates
        .iter()
        .filter(|id| !waiting.contains(id))
        .filter_map(|id| c.g.idx(id))
        .filter(|&i| k5::key_end::counts(&c, i))
        .collect();
    let claims = k5::derived::claims(&c, &idx, coordinate, |r: &PRow| rank(r) > 0);
    let mut found = Vec::new();
    for ((signer, (subject, dimension, at)), claim) in claims {
        if let k5::derived::Claim::Split(heads) = claim {
            let mut rows: Vec<RowId> = heads.iter().map(|&i| c.g.row(i).id).collect();
            rows.sort();
            found.push(Equivocation {
                signer,
                subject,
                dimension,
                asserted_at_ms: at,
                rows,
            });
        }
    }
    found.sort_by(|a, b| a.rows.cmp(&b.rows));
    Ok(EquivocationScan {
        compared: compared.len(),
        found,
        waiting,
    })
}
