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
//! reaches the bytes plane only; there is no steward-purge route here.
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
    pub const WAITING: &str = "takedown_content_unbound";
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
        let done = finalize(dir, notice, now).await?;
        report.bytes_destroyed = done.blobs_evicted > 0 || done.rows_dropped > 0;
    }
    Ok(report)
}

/// The notices whose bytes-plane tombstone names `sha256`, each with whether
/// it STANDS now: `false` only where the crate reads the notice and says it
/// is not in force (reversed, lifted, standing ended). A notice it cannot
/// read here stands (the deletion duty fails closed).
async fn tombstones_of<D>(dir: &D, sha256: &[u8; 32]) -> Result<Vec<(String, bool)>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for n in dir
        .purge_tombstone_notices(PurgePlane::Blob.as_str(), &hex::encode(sha256))
        .await?
    {
        let mut id = [0u8; 32];
        let stands = if hex::decode_to_slice(&n, &mut id).is_ok() {
            !matches!(
                seats::takedown_reading(dir, &RowId(id)).await,
                Ok(TakedownReading {
                    in_force: false,
                    ..
                })
            )
        } else {
            true
        };
        out.push((n, stands));
    }
    Ok(out)
}

/// **`purge_withheld`**: the notice that withholds the bytes `sha256` on this
/// node now, or `None`. Read on every ask, never stored.
///
/// # Errors
/// Directory reads.
pub async fn withheld<D>(dir: &D, sha256: &[u8; 32]) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(tombstones_of(dir, sha256)
        .await?
        .into_iter()
        .find(|(_, stands)| *stands)
        .map(|(n, _)| n))
}

/// The takedowns naming `sha256` that the crate reads as no longer in force:
/// what a byte write's in-transaction tombstone look passes over.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn lifted_of<D>(dir: &D, sha256: &[u8; 32]) -> Result<ReversedTakedowns, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(ReversedTakedowns::of(
        tombstones_of(dir, sha256)
            .await?
            .into_iter()
            .filter(|(_, stands)| !stands)
            .map(|(n, _)| n),
    ))
}

/// A held `file:v1` row's in-row bytes digest, when it carries its bytes.
async fn small_file_digest<D>(dir: &D, row: &RowId) -> Result<Option<[u8; 32]>, Error>
where
    D: FederationDirectory + ?Sized,
{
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

/// A small file's row (it carries its bytes) whose digest a standing
/// tombstone names: the notice that withholds the row whole, or `None`.
///
/// # Errors
/// Directory reads.
pub async fn withheld_row<D>(dir: &D, row: &RowId) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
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
/// carries `bytes`). AWAITING CC (Kernel K31, 2026-12-01): CC's earlier
/// ruling drops the whole row; Kernel proposes an id-only stub presented with
/// the same `room()` / `obj()` / digest, so the notice stays readable and a
/// later reversal can lift it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlineFileCut {
    /// Drop the row whole (CC's ruling as it stands).
    DropRow,
    /// Keep an id-only stub of the row (Kernel's proposal; not built until
    /// CC rules: [`stub_inline_file_row`]).
    IdOnlyStub,
}

/// THE SWITCH for a small file's in-row bytes: flip to
/// [`InlineFileCut::IdOnlyStub`] once CC rules for Kernel's stub.
pub const INLINE_FILE_CUT: InlineFileCut = InlineFileCut::DropRow;

/// The stub path for a small file's in-row bytes (Kernel K31): replace the
/// row's statements with an id-only stub that presents the same room, object
/// and digest and carries no bytes. NOT BUILT until CC rules on the stub's
/// shape: it refuses (`Unsupported`), so the switch cannot select it
/// silently.
///
/// # Errors
/// [`Error::Unsupported`] until built.
#[allow(clippy::unused_async)]
pub async fn stub_inline_file_row<D>(dir: &D, row: &RowId, sha256_hex: &str) -> Result<u64, Error>
where
    D: FederationDirectory + ?Sized,
{
    let _ = (dir, row, sha256_hex);
    Err(Error::Unsupported {
        method: "stub_inline_file_row (awaiting CC on Kernel K31)",
    })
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
    let reading = seats::takedown_reading(dir, notice).await;
    if let Ok(TakedownReading {
        in_force: false, ..
    }) = reading
    {
        out.voided = true;
        dir.purge_mark_finalized(&notice_id, now).await?;
        return Ok(out);
    }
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
        if let Ok(TakedownReading { of: Some(row), .. }) = &reading {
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
                            dir.purge_drop_tombstoned_file_row(&row.0, &t.record_ref)
                                .await?
                                > 0,
                        );
                    }
                    InlineFileCut::IdOnlyStub => {
                        stub_inline_file_row(dir, row, &t.record_ref).await?;
                    }
                }
            }
        }
    }
    dir.purge_mark_finalized(&notice_id, now).await?;
    Ok(out)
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
