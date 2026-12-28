//! A duty holder's takedown on the bytes plane (v62.0.3, lane-takedown;
//! CC 4.5.3, CC 4.5.5, CC 2.4.1.1). Restores the v55–v61 door onto the v62
//! statement layer.
//!
//! THE SPLIT. The signed, replicated object is the NOTICE: a
//! `takedown_notice:{basis}:v1` row ([`crate::ask::produce::takedown_notice`]),
//! admitted at the statement door like any row. Whether it COUNTS (its
//! signer holds the `takedown` duty over the room, it names a content row of
//! the room, it is not reversed by a `review` holder's
//! `reconsideration:{grounds}`, not lifted by the members, its signer's
//! standing is live) is the rule crate's answer
//! ([`crate::ask::seats::takedown_reading`], `seat::act_in_force`). Nothing
//! here decides it.
//!
//! What persist keeps is the TOMBSTONE: this node's own record of executing
//! an admitted notice (CC 4.5.3 "One tombstone row for takedown and purge":
//! plane, target digest, the notice's id; never content). It is NOT a signed
//! row and does not replicate: every member's node executes the replicated
//! notice itself ([`sweep`]). One header in `purge_executions` (`notice_id`
//! the notice's row id, hex) and ONE tombstone in `purge_tombstones` on the
//! bytes plane, `record_ref` the content digest. A duty holder's takedown
//! reaches the bytes plane only. The steward purge (`crate::ask::steward`)
//! writes the same header and tombstones and reads through the same
//! withhold, refusal and finalize doors here.
//!
//! WITHHELD IS READ, NEVER STORED (CC 4.5.3: "Whether bytes are withheld is
//! computed when they are read, never stored as a flag"). [`withheld`] asks
//! the crate, per notice whose tombstone names the digest, whether it is in
//! force now. A notice the crate cannot read here (its room or content row
//! not held) leaves its tombstone standing: the deletion duty fails closed.
//!
//! A small file (a `file:v1` row carrying its `bytes`, at most 16,384) IS
//! its bytes: while a standing tombstone names its digest the row is
//! withheld whole, a re-offer of it is refused (`purge_tombstoned`), and
//! [`finalize`] drops the row whole.
//!
//! The windows: an immediate-removal basis destroys on receipt; a
//! counter-notice basis withholds at once and is hard-deleted by
//! [`finalize`] after its window, counted on THIS node from the instant it
//! executed the tombstone (`purge_not_settled` before). The basis table is
//! CC 4.5.3's (`federation::takedown_tombstone::basis_disposition`).

use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError, TakedownReading};
use crate::federation::edition2::names::RowId;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use crate::federation::steward_purge::ReversedTakedowns;
use crate::federation::steward_purge::{self as sp, PurgeExecution, PurgePlane, PurgeTombstone};
use crate::federation::takedown_tombstone::{basis_disposition, TakedownDisposition};
use crate::federation::{BlobStorage, Error, FederationDirectory};
use crate::present::k5::moderation::ReportState;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use serde::{Deserialize, Serialize};

/// The refusal tokens of this door, each the `kind()` of an
/// [`Error::PurgeRefused`].
pub mod token {
    /// The notice does not count here: the crate does not read it in force
    /// (its signer holds no `takedown` duty over the room at its head, it
    /// names no content row of the room, it was reversed or lifted), or its
    /// basis is no duty holder's. Body: `{notice_id, reason, concluded}`.
    pub const UNAUTHORISED: &str = "takedown_unauthorised";
    /// RETRYABLE — the crate cannot read the notice here yet: the notice,
    /// its room or its content row is not held. Body: `{notice_id, lacks,
    /// retryable: true}`.
    pub const WAITING: &str = crate::federation::steward_purge::token::CONTENT_UNBOUND;
    /// The row asked about is not a held `takedown_notice:{basis}` row.
    pub const NOT_A_NOTICE: &str = "takedown_not_a_notice";
    /// A re-offer of bytes (or of a small file's row) a standing tombstone
    /// names. Body: `{record_id, notice_id}`.
    pub const TOMBSTONED: &str = crate::federation::steward_purge::token::TOMBSTONED;
    /// `finalize` before the window closed. Body: `{notice_id, executed_at,
    /// settles_at}`.
    pub const NOT_SETTLED: &str = crate::federation::steward_purge::token::NOT_SETTLED;
    /// `finalize` of a notice this node never executed. Body: `{notice_id}`.
    pub const NOTICE_UNKNOWN: &str = crate::federation::steward_purge::token::NOTICE_UNKNOWN;
}

/// Where an execution came from (`purge_executions.origin`).
pub use crate::federation::steward_purge::origin;

const P_TAKEDOWN: &str = "takedown_notice:{basis}";
const FILE_FAMILY: &str = "file:.version";

fn refused(token: &'static str, body: serde_json::Value) -> Error {
    Error::PurgeRefused { token, body }
}

fn hex_id(row: &RowId) -> String {
    hex::encode(row.0)
}

/// A hash-digest member (`[-16, bytes32]`).
fn hash_digest(v: &Value) -> Option<[u8; 32]> {
    match v.as_array()? {
        [alg, d] if alg.as_i64() == Some(-16) => <[u8; 32]>::try_from(d.as_bytes()?).ok(),
        _ => None,
    }
}

/// What a held notice row states (wire facts; nothing judged).
#[derive(Clone, Debug)]
struct NoticeFacts {
    row: RowId,
    basis: String,
    content_sha256: [u8; 32],
    signer: String,
    statements: Vec<Vec<u8>>,
}

async fn notice_facts<D>(dir: &D, notice: &RowId) -> Result<NoticeFacts, Error>
where
    D: FederationDirectory + ?Sized,
{
    let not_a_notice = |why: &str| {
        refused(
            token::NOT_A_NOTICE,
            serde_json::json!({"notice_id": hex_id(notice), "reason": why}),
        )
    };
    let Loaded::Row(n) = rows::load_row(dir, notice).await.map_err(rows_err)? else {
        return Err(refused(
            token::WAITING,
            serde_json::json!({
                "notice_id": hex_id(notice),
                "lacks": [hex_id(notice)],
                "retryable": true,
            }),
        ));
    };
    if n.family != family_id(P_TAKEDOWN) {
        return Err(not_a_notice("not a takedown_notice:{basis} row"));
    }
    let p = n
        .payload
        .as_ref()
        .ok_or_else(|| not_a_notice("no payload"))?;
    let basis = p
        .get_text("legal_basis")
        .and_then(Value::as_text)
        .ok_or_else(|| not_a_notice("no legal_basis"))?
        .to_owned();
    let content_sha256 = p
        .get_text("content_sha256")
        .and_then(hash_digest)
        .ok_or_else(|| not_a_notice("no content_sha256"))?;
    let mut statements = Vec::new();
    for v in &n.voices {
        if let Some(b) = dir.edition2_statement(&v.statement_id).await? {
            statements.push(b);
        }
    }
    Ok(NoticeFacts {
        row: *notice,
        basis,
        content_sha256,
        signer: n.signer.clone(),
        statements,
    })
}

fn rows_err(e: rows::Error) -> Error {
    Error::Backend(format!("takedown: row read: {e}"))
}

fn ask_err(notice: &RowId, e: AskError) -> Error {
    match e {
        AskError::Waiting {
            lacks,
            not_presentable,
        } => refused(
            token::WAITING,
            serde_json::json!({
                "notice_id": hex_id(notice),
                "lacks": lacks.iter().chain(not_presentable.iter().map(|(i, _)| i))
                    .map(hex_id).collect::<Vec<_>>(),
                "retryable": true,
            }),
        ),
        AskError::NoRoom => refused(
            token::WAITING,
            serde_json::json!({
                "notice_id": hex_id(notice),
                "lacks": [],
                "reason": "the notice's room is not held here",
                "retryable": true,
            }),
        ),
        AskError::Directory(e) => *e,
        e => Error::Backend(format!("takedown: the seat lane: {e}")),
    }
}

/// What [`execute`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakedownReport {
    /// The notice row id, lowercase hex: the tombstone's `notice_id`.
    pub notice_id: String,
    /// The content digest taken down, lowercase hex.
    pub content_sha256: String,
    /// The content row the crate reads the notice as taking down, hex.
    pub content_row: Option<String>,
    /// The notice's `legal_basis`.
    pub legal_basis: String,
    /// What the basis does to the bytes.
    pub disposition: TakedownDisposition,
    /// The notice's signer.
    pub signer: String,
    /// `true` when THIS call wrote the tombstone; `false` when it was held
    /// already (a resumed execution), or for the age-gate basis.
    pub tombstoned: bool,
    /// When [`finalize`] may hard-delete (`None`: no tombstone).
    pub settles_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `true` when the bytes were destroyed on receipt (immediate removal).
    pub bytes_destroyed: bool,
}

/// When an executed takedown settles on THIS node: at its execution for an
/// immediate-removal basis, after the basis's window for a counter-notice
/// basis (CC 4.5.3, counted from this node's execution).
#[must_use]
pub fn settles_at(e: &PurgeExecution) -> chrono::DateTime<chrono::Utc> {
    if e.legal_basis == sp::STEWARD_PURGE_BASIS {
        // CC 4.5.3, the purge dwell: W = 72 h after the tombstone.
        return e.executed_at + chrono::Duration::seconds(sp::PURGE_SETTLE_DWELL_SECS);
    }
    match basis_disposition(&e.legal_basis) {
        Some(TakedownDisposition::WithholdThenDelete { window_days }) => {
            e.executed_at + chrono::Duration::days(window_days)
        }
        _ => e.executed_at,
    }
}

/// **Execute an admitted takedown notice on this node** (CC 4.5.3 step 2):
/// ask the crate whether `notice` is in force; if so record THIS node's
/// tombstone (one, on the bytes plane, by the content digest), which
/// withholds the bytes at every read at once. An immediate-removal basis is
/// then finalized now (the bytes destroyed on receipt); a counter-notice
/// basis waits for [`finalize`] after its window; the age-gate basis records
/// nothing. Idempotent on the notice: a held execution is resumed, never
/// re-asked.
///
/// # Errors
/// [`token::UNAUTHORISED`] (the crate does not read it in force, or the basis
/// is no duty holder's); [`token::WAITING`] (retryable: the notice, its room
/// or its content row is not held here); [`token::NOT_A_NOTICE`]; directory
/// errors.
pub async fn execute<D>(
    dir: &D,
    notice: &RowId,
    executed_by: &str,
    from: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<TakedownReport, Error>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let f = notice_facts(dir, notice).await?;
    let notice_id = hex_id(notice);
    let unauth = |reason: &str, concluded: bool| {
        refused(
            token::UNAUTHORISED,
            serde_json::json!({"notice_id": notice_id, "reason": reason, "concluded": concluded}),
        )
    };
    let Some(disposition) = basis_disposition(&f.basis) else {
        return Err(unauth(
            "the legal basis is no duty holder's (CC 3.3.2)",
            false,
        ));
    };
    let mut report = TakedownReport {
        notice_id: notice_id.clone(),
        content_sha256: hex::encode(f.content_sha256),
        content_row: None,
        legal_basis: f.basis.clone(),
        disposition,
        signer: f.signer.clone(),
        tombstoned: false,
        settles_at: None,
        bytes_destroyed: false,
    };
    // A recorded execution resumes: the crate was asked when it was written.
    if let Some(e) = dir.purge_execution(&notice_id).await? {
        report.settles_at = Some(settles_at(&e));
        return Ok(report);
    }
    let reading = seats::takedown_reading(dir, notice)
        .await
        .map_err(|e| ask_err(notice, e))?;
    report.content_row = reading.of.as_ref().map(hex_id);
    if !reading.in_force {
        return Err(unauth(
            if reading.concluded {
                "the notice is not in force (reversed, lifted, or its signer's standing ended)"
            } else {
                "the crate does not conclude the notice: its signer holds no `takedown` duty \
                 over the room at its head, or it names no content row of the room"
            },
            reading.concluded,
        ));
    }
    if disposition == TakedownDisposition::AgeGate {
        return Ok(report);
    }
    let record_id = format!("blob:{}", report.content_sha256);
    let put = dir
        .purge_put_execution(
            &PurgeExecution {
                notice_id: notice_id.clone(),
                selection_digest: sp::selection_digest(&[record_id.as_str()]),
                claimant_key_id: f.signer.clone(),
                legal_basis: f.basis.clone(),
                record_count: 1,
                notice_jcs: sp::edition2_notice_envelope(&f.statements).to_string(),
                // A duty holder's notice is one signer's lone act; no set.
                cosignatures_json: "[]".to_owned(),
                executed_by: executed_by.to_owned(),
                origin: from.to_owned(),
                executed_at: now,
                admitted_at: now,
                finalized_at: None,
            },
            &[PurgeTombstone {
                notice_id: notice_id.clone(),
                ordinal: 0,
                plane: PurgePlane::Blob,
                record_ref: report.content_sha256.clone(),
                derived_from: None,
            }],
        )
        .await?;
    report.tombstoned = put.tombstones_inserted.first().copied().unwrap_or(false);
    let held = dir.purge_execution(&notice_id).await?;
    report.settles_at = held.as_ref().map(settles_at);
    if disposition == TakedownDisposition::DestroyOnReceipt {
        // The withhold stands at once; only the delete waits on a full reading.
        match finalize(dir, notice, now).await {
            Ok(done) => {
                report.bytes_destroyed = done.blobs_evicted > 0 || done.rows_dropped > 0;
            }
            Err(Error::PurgeRefused { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(report)
}

/// v63.8.0 — whether the mark of the act `n` on some bytes binds the row `row`
/// (`None`: bytes that are no row's hidden member, a file's or a trace's), and
/// stands ([`notice_stands`]). The CUT OF A WITHDRAWAL binds the row withdrawn
/// alone: the digests it names are text that row's author typed, and another
/// row may state the same. Every other act binds whatever names its record.
async fn binds<D>(dir: &D, n: &str, row: Option<&RowId>) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    match dir.purge_execution(n).await? {
        Some(e) if e.legal_basis == sp::WITHDRAWAL_DESCENT_BASIS => {
            // The header names the row it cut (`crate::ask::disclosures`).
            let cut = serde_json::from_str::<serde_json::Value>(&e.notice_jcs)
                .ok()
                .and_then(|j| j.get("target").and_then(|t| t.as_str()).map(str::to_owned));
            Ok(row.is_some_and(|r| cut.as_deref() == Some(hex_id(r).as_str())))
        }
        e => notice_stands(dir, n, e.as_ref()).await,
    }
}

/// Whether the tombstones of the notice `n` (hex), executed here as `e`, STAND
/// now: `false` only where the notice is read as lifted. A duty holder's
/// notice: the crate reads it not in force (reversed, lifted, standing ended).
/// A steward purge: a counted ruling reversed it
/// ([`crate::ask::steward::reversed`]). A notice that cannot be read here
/// stands (the deletion duty fails closed).
async fn notice_stands<D>(dir: &D, n: &str, e: Option<&PurgeExecution>) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut id = [0u8; 32];
    if hex::decode_to_slice(n, &mut id).is_err() {
        return Ok(true);
    }
    if e.is_some_and(|e| e.legal_basis == sp::STEWARD_PURGE_BASIS) {
        return Ok(!crate::ask::steward::reversed(dir, &RowId(id)).await?);
    }
    // A members' action names its proposal: its own state decides whether
    // the withhold stands. A report the members kept, or gated, is shown.
    if let Loaded::Row(r) = rows::load_row(dir, &RowId(id))
        .await
        .map_err(|e| ask_err(&RowId(id), AskError::Gather(e)))?
    {
        if r.family != family_id(P_TAKEDOWN) {
            return Ok(!matches!(
                members_report_state(dir, &RowId(id), crate::host::clock::now()).await,
                Ok(ReportState::Keep | ReportState::Gated)
            ));
        }
    }
    Ok(!matches!(
        seats::takedown_reading(dir, &RowId(id)).await,
        Ok(TakedownReading {
            in_force: false,
            ..
        })
    ))
}

/// [`binds`], its type erased. Most records carry no mark, and what one asks (a
/// room, a report's votes) belongs neither in the future of every read of a row's
/// words nor in the `Send` proof of a host that awaits one: the compiler's depth
/// limit counts in the host's crate (`tests/ask_send.rs`).
fn bound<'a, D>(
    dir: &'a D,
    n: &'a str,
    row: Option<&'a RowId>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, Error>> + Send + 'a>>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(binds(dir, n, row))
}

/// The first act whose tombstone on `plane` names `record_ref` and keeps it
/// back from the row `row` now ([`binds`]).
async fn binding_on<D>(
    dir: &D,
    plane: PurgePlane,
    record_ref: &str,
    row: Option<&RowId>,
) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    for n in dir
        .purge_tombstone_notices(plane.as_str(), record_ref)
        .await?
    {
        if bound(dir, &n, row).await? {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// The steward purge that withholds the ROW `row` now (a standing tombstone
/// on the attestation plane names its id), or `None`.
///
/// # Errors
/// Directory reads.
pub async fn withheld_standing<D>(dir: &D, row: &RowId) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    binding_on(dir, PurgePlane::Attestation, &hex_id(row), Some(row)).await
}

/// **`purge_withheld`**: the notice that withholds the bytes `sha256` on this
/// node now, or `None`. Read on every ask, never stored. The cut of a
/// withdrawal withholds no file ([`withheld_from`]).
///
/// # Errors
/// Directory reads.
pub async fn withheld<D>(dir: &D, sha256: &[u8; 32]) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    binding_on(dir, PurgePlane::Blob, &hex::encode(sha256), None).await
}

/// v63.8.0 — the act that keeps the bytes `sha256` back from the row `row`
/// now, or `None`: [`withheld`], and the cut of that row's own withdrawal. What
/// a row's hidden members are read under.
///
/// # Errors
/// Directory reads.
pub(crate) async fn withheld_from<D>(
    dir: &D,
    row: &RowId,
    sha256: &[u8; 32],
) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    binding_on(dir, PurgePlane::Blob, &hex::encode(sha256), Some(row)).await
}

/// The acts whose mark on `sha256` does not keep it from the row `row`
/// (`None`: bytes that are no row's hidden member): lifted, or the cut of
/// another row ([`binds`]). What a byte write's in-transaction tombstone look
/// passes over; a mark that lands after this read is not among them.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn passed_over<D>(
    dir: &D,
    row: Option<&RowId>,
    sha256: &[u8; 32],
) -> Result<ReversedTakedowns, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut over = Vec::new();
    for n in dir
        .purge_tombstone_notices(PurgePlane::Blob.as_str(), &hex::encode(sha256))
        .await?
    {
        if !bound(dir, &n, row).await? {
            over.push(n);
        }
    }
    Ok(ReversedTakedowns::of(over))
}

/// A held `file:v1` row's in-row bytes digest, when it carries its bytes.
async fn small_file_digest<D>(dir: &D, row: &RowId) -> Result<Option<[u8; 32]>, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v63.4.0 — the family first, from the store's own column: a row of any
    // other family carries no file, and loading it proves its voices.
    let heads = rows::heads(dir, &[*row]).await.map_err(rows_err)?;
    if heads.get(row).is_some_and(|h| h.family != FILE_FAMILY) {
        return Ok(None);
    }
    let Loaded::Row(r) = rows::load_row(dir, row).await.map_err(rows_err)? else {
        return Ok(None);
    };
    if r.family != FILE_FAMILY {
        return Ok(None);
    }
    let carries = r
        .payload
        .as_ref()
        .and_then(|p| p.get_text("body"))
        .and_then(|b| b.get_text("bytes"))
        .is_some();
    Ok(if carries {
        seats::file_digest_of(&r)
    } else {
        None
    })
}

/// The notice that withholds the row `row` whole, or `None`: a steward
/// purge's standing tombstone of the row ([`withheld_standing`]), or, for a
/// small file's row (it carries its bytes), a standing tombstone of its
/// digest.
///
/// # Errors
/// Directory reads.
pub async fn withheld_row<D>(dir: &D, row: &RowId) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(n) = withheld_standing(dir, row).await? {
        return Ok(Some(n));
    }
    match small_file_digest(dir, row).await? {
        Some(sha) => withheld(dir, &sha).await,
        None => Ok(None),
    }
}

/// The statement door's refusal of a re-offered small file (a `file:v1` row
/// carrying `bytes`) whose digest a standing tombstone names:
/// [`token::TOMBSTONED`].
///
/// # Errors
/// [`token::TOMBSTONED`]; directory reads.
pub async fn refuse_tombstoned_statement<D>(dir: &D, statement: &[u8]) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    // A row a standing steward purge names (CC 2.4.1.1: a tombstoned record
    // is refused at every door that could bring it back).
    if let Some(row) = RowId::of_statement(statement) {
        if let Some(notice_id) = withheld_standing(dir, &row).await? {
            return Err(refused(
                token::TOMBSTONED,
                serde_json::json!({
                    "record_id": format!("attestation:{}", hex_id(&row)),
                    "notice_id": notice_id,
                }),
            ));
        }
    }
    let Some((family, _)) = crate::federation::edition2::emit::family_of_statement(statement)
    else {
        return Ok(());
    };
    if family != FILE_FAMILY {
        return Ok(());
    }
    let Some((_, payload)) = crate::federation::edition2::liveness::statement_parts(statement)
    else {
        return Ok(());
    };
    let Some(body) = payload.get_text("body") else {
        return Ok(());
    };
    if body.get_text("bytes").is_none() {
        return Ok(());
    }
    let Some(d) = body
        .get_text("digest")
        .and_then(Value::as_text)
        .and_then(|d| d.strip_prefix("sha256:"))
    else {
        return Ok(());
    };
    let mut sha = [0u8; 32];
    if hex::decode_to_slice(d, &mut sha).is_err() {
        return Ok(());
    }
    if let Some(notice_id) = withheld(dir, &sha).await? {
        return Err(refused(
            token::TOMBSTONED,
            serde_json::json!({
                "record_id": format!("blob:{d}"),
                "notice_id": notice_id,
            }),
        ));
    }
    Ok(())
}

/// What [`finalize`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakedownFinalized {
    /// The notice, hex.
    pub notice_id: String,
    /// An earlier call had already finalized it.
    pub already_finalized: bool,
    /// Blobs deleted (0 or 1).
    pub blobs_evicted: u64,
    /// Small-file rows dropped whole (their statements deleted).
    pub rows_dropped: u64,
    /// The row's disclosures (blind members held on the bytes plane) cut
    /// ([`cut_row_disclosures`]).
    #[serde(default)]
    pub disclosures_cut: u64,
    /// The notice was no longer in force (reversed or lifted): nothing was
    /// deleted, and the bytes serve again.
    pub voided: bool,
}

/// **HOOK (CC ruling C26, the disclosure lane wires it at merge)** — cut the
/// DISCLOSURES of the content row `row`: the blind members it commits to that
/// are held on the bytes plane. A takedown's cut reaches every bytes-plane
/// object the row commits to (its blob, its in-row `bytes`, its disclosures);
/// under a duty holder's notice the row's statement itself stays (except a
/// small file's, which is its bytes). The number of disclosures cut. Until
/// the disclosure lane's cut lands this cuts nothing and answers 0.
///
/// # Errors
/// Directory writes (once wired).
#[allow(clippy::unused_async)]
pub async fn cut_row_disclosures<D>(dir: &D, row: &RowId) -> Result<u64, Error>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    // WIRED AT MERGE: the disclosure lane's per-row cut.
    let _ = (dir, row);
    Ok(0)
}

/// How [`finalize`] cuts a small file's IN-ROW bytes (a `file:v1` row that
/// carries `bytes`), at hard delete or at once under an immediate basis.
/// Inside a withhold window nothing is dropped (the row is held, not served).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlineFileCut {
    /// Drop the row whole and keep nothing of it (CC's ruling before
    /// rc23-pre11; the notice can no longer be read).
    DropRow,
    /// Drop the row whole and keep CC 2.7.10's set beside the tombstone: the
    /// row's id, the rows it names, the fields a rule reads, never the
    /// bytes ([`stub_inline_file_row`]), presented as the content row so the
    /// notice stays readable (CC v1.0-rc23-pre11, the stub ruling; Kernel
    /// K31).
    IdOnlyStub,
}

/// THE SWITCH for a small file's in-row bytes. [`InlineFileCut::IdOnlyStub`]
/// is CC's ruling at `v1.0-rc23-pre11`.
pub const INLINE_FILE_CUT: InlineFileCut = InlineFileCut::IdOnlyStub;

/// The kept set of a dropped row (CC 2.7.10), as `purge_row_stubs` stores it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RowStub {
    statement_id: String,
    signer: String,
    iss: String,
    row_type: String,
    family: String,
    sub: String,
    author: Option<String>,
    asserted_at_ms: i64,
    refs: Vec<(String, String)>,
    names: Vec<String>,
    /// The payload as CDE, hex, with `body.bytes` removed.
    payload: String,
}

fn without_bytes(v: &Value) -> Value {
    let Value::Map(m) = v else { return v.clone() };
    Value::Map(
        m.iter()
            .map(|(k, x)| {
                if k.as_text() == Some("body") {
                    let body = match x {
                        Value::Map(b) => Value::Map(
                            b.iter()
                                .filter(|(bk, _)| bk.as_text() != Some("bytes"))
                                .cloned()
                                .collect(),
                        ),
                        other => other.clone(),
                    };
                    (k.clone(), body)
                } else {
                    (k.clone(), x.clone())
                }
            })
            .collect(),
    )
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// Drop a small file's row whole and keep its stub (CC rc23-pre11): the row's
/// kept set is written beside the tombstone, in the same transaction that
/// deletes its statements. The statements deleted.
///
/// # Errors
/// Directory reads and writes.
pub async fn stub_inline_file_row<D>(
    dir: &D,
    row: &RowId,
    sha256_hex: &str,
    notice_id: &str,
) -> Result<u64, Error>
where
    D: FederationDirectory + ?Sized,
{
    stub_and_drop_row(dir, row, PurgePlane::Blob, sha256_hex, notice_id).await
}

/// Drop the row `row` whole and keep its stub, gated on a tombstone on
/// `plane` naming `record_ref` (a small file's digest; a steward purge's row
/// id). The statements deleted.
///
/// # Errors
/// Directory reads and writes.
pub(crate) async fn stub_and_drop_row<D>(
    dir: &D,
    row: &RowId,
    plane: PurgePlane,
    record_ref: &str,
    notice_id: &str,
) -> Result<u64, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(json) = kept_set(dir, row).await? else {
        return Ok(0);
    };
    dir.purge_drop_tombstoned_row(&row.0, plane.as_str(), record_ref, notice_id, Some(&json))
        .await
}

/// The kept set of the held row `row` (CC 2.7.10), as `purge_row_stubs` stores
/// it and [`stub_row`] reads it back: its id, the rows it names, the fields a
/// rule reads, never the bytes. `None` where no presentable row is held.
///
/// # Errors
/// Directory reads.
pub(crate) async fn kept_set<D>(dir: &D, row: &RowId) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(r) = rows::load_row(dir, row).await.map_err(rows_err)? else {
        return Ok(None);
    };
    let Some(lead) = r.voices.first() else {
        return Ok(None);
    };
    let stub = RowStub {
        statement_id: hex::encode(lead.statement_id),
        signer: r.signer.clone(),
        iss: lead.iss.clone(),
        row_type: r.row_type.clone(),
        family: r.family.clone(),
        sub: r.sub.clone(),
        author: r.author.clone(),
        asserted_at_ms: r.asserted_at_ms,
        refs: r
            .refs
            .iter()
            .map(|n| (n.role.clone(), hex_id(&n.row)))
            .collect(),
        names: r.names.iter().map(hex_id).collect(),
        payload: hex::encode(ciris_verify_core::cde::encode(&without_bytes(
            r.payload.as_ref().unwrap_or(&Value::Null),
        ))),
    };
    serde_json::to_string(&stub)
        .map(Some)
        .map_err(|e| Error::Backend(format!("takedown: stub encode: {e}")))
}

/// What this node keeps to NAME a row it dropped whole (a withdrawal its
/// family descends to `row`, a takedown of a small file, a steward purge):
/// the row's kind, and nothing of its content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasedRow {
    /// The registry pattern of the family the row was written under
    /// (`file:.version` for `file:v1`): the family, without its version.
    pub family: String,
    /// The row type, as written.
    pub row_type: String,
    /// The payload's `dimension`, where the row stated one.
    pub dimension: Option<String>,
    /// The row's `asserted_at`, in milliseconds.
    pub asserted_at_ms: i64,
}

/// **The kind of a row this node dropped whole** (CC 2.7.10, CC 6.1.5), read
/// from the kept set written at the drop; no content member is returned.
/// `None` where no kept set is held for `row`: the row is held, was never
/// held, or was erased without one.
///
/// A kept set is written by a takedown's small-file drop, a steward purge of
/// a row, a withdrawal of a family that descends to `row`, and the drop of a
/// small file under its withdrawal ([`crate::ask::blobs::cut_if_withdrawn`]).
/// A small file dropped under a withdrawal by a version before 63.1.0 kept
/// none; there the held `withdraws` row names the kind: it is written under
/// the target's own family and `sub`
/// ([`crate::ask::produce::content_withdraw`]).
///
/// # Errors
/// As [`stub_row`].
pub async fn erased_row<D>(dir: &D, row: &RowId) -> Result<Option<ErasedRow>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(stub_row(dir, row).await?.map(|r| ErasedRow {
        dimension: r
            .payload
            .as_ref()
            .and_then(crate::present::kind::dimension)
            .map(str::to_owned),
        family: r.family,
        row_type: r.row_type,
        asserted_at_ms: r.asserted_at_ms,
    }))
}

/// The kept set of a row a takedown dropped whole, presented as the row (for
/// the rule crate only: it is never served, and the row reads not held
/// everywhere else). `None` when no stub is kept for `row`.
///
/// # Errors
/// Directory reads; a stored stub that no longer decodes.
pub async fn stub_row<D>(dir: &D, row: &RowId) -> Result<Option<crate::present::PRow>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(json) = dir.purge_row_stub(&hex_id(row)).await? else {
        return Ok(None);
    };
    let bad = |why: &str| Error::Backend(format!("takedown: stub {}: {why}", hex_id(row)));
    let s: RowStub = serde_json::from_str(&json).map_err(|e| bad(&e.to_string()))?;
    let payload_bytes = hex::decode(&s.payload).map_err(|e| bad(&e.to_string()))?;
    let payload =
        ciris_verify_core::cde::decode(&payload_bytes).map_err(|e| bad(&format!("{e:?}")))?;
    let statement_id = unhex32(&s.statement_id).ok_or_else(|| bad("statement id"))?;
    let refs = s
        .refs
        .iter()
        .map(|(role, id)| {
            unhex32(id)
                .map(|r| crate::federation::edition2::names::Name {
                    role: role.clone(),
                    row: RowId(r),
                })
                .ok_or_else(|| bad("a ref"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let names = s
        .names
        .iter()
        .map(|id| unhex32(id).map(RowId).ok_or_else(|| bad("a name")))
        // A set kept before v63.7.0 lists every name; the row waits for those
        // in its past alone, as the row itself would.
        .filter(|id| {
            id.as_ref().map_or(true, |id| {
                let mut roles = refs.iter().filter(|n| n.row == *id).peekable();
                roles.peek().is_none()
                    || roles.any(|n| {
                        crate::federation::edition2::index_reads::is_past_name(&s.family, &n.role)
                    })
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(crate::present::PRow {
        id: *row,
        signer: s.signer.clone(),
        names,
        refs,
        row_type: s.row_type,
        family: s.family,
        sub: s.sub,
        author: s.author,
        asserted_at_ms: s.asserted_at_ms,
        payload: Some(payload),
        voices: vec![crate::present::row::PVoice {
            statement_id,
            key: s.signer,
            iss: s.iss,
            iat: u64::try_from(s.asserted_at_ms / 1000).ok(),
            first_held_us: None,
        }],
        seat: Default::default(),
        win: Default::default(),
        key: Default::default(),
        content: Default::default(),
        aud: Default::default(),
        standing: Default::default(),
        mls: Default::default(),
        grant: None,
    }))
}

/// **`purge_finalize`** for a takedown: once its window has closed on THIS
/// node, hard-delete the bytes a standing tombstone names: the blob (its file
/// row is KEPT: the bytes plane only, Kernel K30), a small file's in-row
/// bytes as [`INLINE_FILE_CUT`] says, and the row's disclosures
/// ([`cut_row_disclosures`]). A notice the crate reads as no longer in force
/// deletes nothing (`voided`). The tombstone and header outlive the bytes.
///
/// # Errors
/// [`token::NOTICE_UNKNOWN`]; [`token::NOT_SETTLED`] before the window
/// closes; directory writes.
pub async fn finalize<D>(
    dir: &D,
    notice: &RowId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<TakedownFinalized, Error>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let notice_id = hex_id(notice);
    let e = dir.purge_execution(&notice_id).await?.ok_or_else(|| {
        refused(
            token::NOTICE_UNKNOWN,
            serde_json::json!({"notice_id": notice_id}),
        )
    })?;
    let mut out = TakedownFinalized {
        notice_id: notice_id.clone(),
        ..TakedownFinalized::default()
    };
    if e.finalized_at.is_some() {
        out.already_finalized = true;
        return Ok(out);
    }
    let settles = settles_at(&e);
    if now < settles {
        return Err(refused(
            token::NOT_SETTLED,
            serde_json::json!({
                "notice_id": notice_id,
                "executed_at": e.executed_at.to_rfc3339(),
                "settles_at": settles.to_rfc3339(),
            }),
        ));
    }
    if e.legal_basis == sp::STEWARD_PURGE_BASIS {
        return crate::ask::steward::finalize_settled(dir, notice, out, now).await;
    }
    // The delete follows a COMPLETE reading and nothing less: a wait, an
    // undecided count or an error refuses, retryable, and the purge stays
    // open. Only a reading that concludes the act is not in force voids it.
    // The row the purge names says which it is: a takedown notice, or a
    // members' proposal (a `content_class` row); both carry the basis
    // `community_standards`.
    let is_notice = match rows::load_row(dir, notice)
        .await
        .map_err(|e| ask_err(notice, AskError::Gather(e)))?
    {
        Loaded::Row(r) => r.family == family_id(P_TAKEDOWN),
        _ => true,
    };
    let members_action = !is_notice;
    let content_row: Option<RowId> = if !is_notice {
        // A members' action names its proposal, not a duty holder's notice:
        // the proposal's own state is read again here.
        match members_report_state(dir, notice, now).await? {
            ReportState::Removed => None,
            // A keep-decision or a gate can rest on one ballot its signer may
            // withdraw: nothing is deleted and the purge is not closed.
            ReportState::Keep | ReportState::Gated => {
                out.voided = true;
                return Ok(out);
            }
            ReportState::Open | ReportState::TakenDown => {
                return Err(waiting_on(
                    &notice_id,
                    &[*notice],
                    "the report is not decided yet",
                ));
            }
        }
    } else {
        // A held membership row about the notice's signer that cannot be
        // presented yet leaves the signer's standing open.
        let stalled = seats::stalled_membership_about_signer(dir, notice)
            .await
            .map_err(|e| ask_err(notice, e))?;
        if !stalled.is_empty() {
            return Err(waiting_on(
                &notice_id,
                &stalled,
                "a membership row about the notice's signer is not presentable yet",
            ));
        }
        match seats::takedown_reading(dir, notice).await {
            Ok(r) if r.in_force => r.of,
            Ok(r) if r.concluded => {
                out.voided = true;
                dir.purge_mark_finalized(&notice_id, now).await?;
                return Ok(out);
            }
            Ok(_) => {
                return Err(waiting_on(
                    &notice_id,
                    &[*notice],
                    "the notice is not concluded yet",
                ))
            }
            Err(err) => return Err(ask_err(notice, err)),
        }
    };
    for t in dir.purge_tombstones_of(&notice_id).await? {
        if t.plane != PurgePlane::Blob {
            continue;
        }
        let mut sha = [0u8; 32];
        if hex::decode_to_slice(&t.record_ref, &mut sha).is_err() {
            continue;
        }
        if dir.has_blob(&sha).await.map_err(blob_err)?
            && dir.delete_blob(&sha).await.map_err(blob_err)?
        {
            out.blobs_evicted += 1;
        }
        // A members' action names the flagged item among its rows: each row
        // it names whose in-row bytes are this digest is cut like a file row.
        let mut targets: Vec<RowId> = content_row.iter().copied().collect();
        if members_action {
            if let Loaded::Row(p) = rows::load_row(dir, notice)
                .await
                .map_err(|e| ask_err(notice, AskError::Gather(e)))?
            {
                for n in &p.names {
                    if small_file_digest(dir, n).await? == Some(sha) {
                        targets.push(*n);
                    }
                }
            }
        }
        for row in &targets {
            // CC ruling C26: the cut reaches EVERY bytes-plane object the row
            // commits to. Its disclosures first (read off the row while it is
            // held). A file whose bytes are a blob keeps its row (Kernel K30:
            // a takedown reaches the bytes plane only, so the notice stays
            // readable and a later reversal can lift it). A small file's
            // in-row bytes are cut as INLINE_FILE_CUT says.
            out.disclosures_cut += cut_row_disclosures(dir, row).await?;
            if small_file_digest(dir, row).await? == Some(sha) {
                match INLINE_FILE_CUT {
                    InlineFileCut::DropRow => {
                        out.rows_dropped += u64::from(
                            dir.purge_drop_tombstoned_row(
                                &row.0,
                                PurgePlane::Blob.as_str(),
                                &t.record_ref,
                                &notice_id,
                                None,
                            )
                            .await?
                                > 0,
                        );
                    }
                    InlineFileCut::IdOnlyStub => {
                        out.rows_dropped += u64::from(
                            stub_inline_file_row(dir, row, &t.record_ref, &notice_id).await? > 0,
                        );
                    }
                }
            }
        }
    }
    dir.purge_mark_finalized(&notice_id, now).await?;
    Ok(out)
}

fn waiting_on(notice_id: &str, lacks: &[RowId], reason: &str) -> Error {
    refused(
        token::WAITING,
        serde_json::json!({
            "notice_id": notice_id,
            "lacks": lacks.iter().map(hex_id).collect::<Vec<_>>(),
            "reason": reason,
            "retryable": true,
        }),
    )
}

/// A members' action's state, read again from its proposal row: the room is
/// the one the proposal names.
async fn members_report_state<D>(
    dir: &D,
    proposal: &RowId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ReportState, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, proposal)
        .await
        .map_err(|e| ask_err(proposal, AskError::Gather(e)))?
    else {
        return Err(ask_err(
            proposal,
            AskError::Waiting {
                lacks: vec![*proposal],
                not_presentable: Vec::new(),
            },
        ));
    };
    let room = p
        .payload
        .as_ref()
        .and_then(|v| {
            v.get_text("community_id")
                .or_else(|| v.get_text("family_id"))
        })
        .and_then(Value::as_text)
        .and_then(seats::group_id32)
        .ok_or_else(|| ask_err(proposal, AskError::NoRoom))?;
    crate::ask::moderation::members_report_removed(dir, &room, proposal, now.timestamp_millis())
        .await
        .map_err(|e| ask_err(proposal, e))
}

fn blob_err(e: crate::federation::BlobError) -> Error {
    Error::Backend(format!("takedown: bytes plane: {e}"))
}

/// What [`sweep`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    /// The notices executed by this sweep.
    pub executed: Vec<TakedownReport>,
    /// The held notices not executed, with the refusal token: not in force
    /// (`takedown_unauthorised`) or not yet readable here
    /// (`takedown_content_unbound`, retried next sweep).
    pub skipped: Vec<(String, String)>,
}

/// **The sweep**: every held `takedown_notice:{basis}` row this node has not
/// executed is executed if the crate reads it in force, recorded with origin
/// [`origin::REPLICATED`].
/// Every member's node runs it, so each holder executes the notice itself.
///
/// # Errors
/// Directory reads and writes (a notice's own refusal is a `skipped` entry).
pub async fn sweep<D>(
    dir: &D,
    executed_by: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SweepReport, Error>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut out = SweepReport::default();
    for n in rows::rows_by_family(dir, &family_id(P_TAKEDOWN))
        .await
        .map_err(rows_err)?
    {
        if dir.purge_execution(&hex_id(&n)).await?.is_some() {
            continue;
        }
        // A steward purge is executed with its selection
        // (`crate::ask::steward::execute`), never by this sweep.
        if matches!(notice_facts(dir, &n).await, Ok(f) if f.basis == sp::STEWARD_PURGE_BASIS) {
            continue;
        }
        match execute(dir, &n, executed_by, origin::REPLICATED, now).await {
            Ok(r) => out.executed.push(r),
            Err(Error::PurgeRefused { token, .. }) => {
                out.skipped.push((hex_id(&n), token.to_owned()));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}
