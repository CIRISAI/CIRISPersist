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
//! the notice's row id, hex) and tombstones in `purge_tombstones` on the bytes
//! plane: one whose `record_ref` is the digest the notice names, and one for every
//! other address the content row's bytes and words are kept at, `derived_from` that
//! row ([`content_marks`]). A duty holder's takedown reaches the bytes plane only. The steward purge (`crate::ask::steward`)
//! writes the same header and tombstones and reads through the same
//! withhold, refusal and finalize doors here.
//!
//! A NOTICE COUNTS PER ROW (v63.9.0, CIRISPersist#1393; CC 4.5.3: "A duty
//! holder's notice counts for every row of the room it is placed in that
//! commits to the bytes it names, and for no row of another room"). The
//! tombstone names a digest, and the same bytes can stand under rows of
//! several rooms: so a duty holder's mark, and that of an undefended report,
//! reach the rows of their own room alone ([`Reach`]). A row taken down gives
//! nobody anything it commits to: its blob or its stream, its in-row bytes, its
//! words and its name. What a row commits to is text its author typed: so the
//! other digests of the row a notice names bind that row and no other, and what is
//! destroyed is what came to this node as the row's own content
//! ([`crate::ask::blobs::own_content`]), once no row this node keeps has it too.
//! A root's purge names its records and reaches every row.
//!
//! WITHHELD IS READ, NEVER STORED (CC 4.5.3: "Whether bytes are withheld is
//! computed when they are read, never stored as a flag"). [`covering`] asks
//! the crate, per notice, whether it is in force now. A notice the crate
//! cannot read here (its room or content row not held) leaves its tombstone
//! standing: the deletion duty fails closed.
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
use crate::ask::seats::{self, AskError, GroupId32, TakedownReading};
use crate::federation::edition2::names::RowId;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use crate::federation::steward_purge::ReversedTakedowns;
use crate::federation::steward_purge::{self as sp, PurgeExecution, PurgePlane, PurgeTombstone};
use crate::federation::takedown_tombstone::{basis_disposition, TakedownDisposition};
use crate::federation::{BlobStorage, Error, FederationDirectory};
use crate::present::k5::moderation::ReportState;
use crate::present::PRow;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
pub(crate) const FILE_FAMILY: &str = "file:.version";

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

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

fn plane_err(e: crate::ask::blobs::BlobPlaneError) -> Error {
    match e {
        crate::ask::blobs::BlobPlaneError::Directory(e) => e,
        e => Error::Backend(format!("takedown: bytes plane: {e}")),
    }
}

fn words_err(e: crate::ask::disclosures::DisclosureError) -> Error {
    match e {
        crate::ask::disclosures::DisclosureError::Directory(e) => e,
        e => Error::Backend(format!("takedown: the row's words: {e}")),
    }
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
    /// `true` when the content was destroyed on receipt (immediate removal).
    pub bytes_destroyed: bool,
    /// The rows of OTHER rooms (row ids, hex) for which this node still keeps
    /// the bytes after an immediate removal ([`TakedownFinalized::kept_for`]).
    #[serde(default)]
    pub kept_for: Vec<String>,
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
/// tombstones, on the bytes plane: the digest the notice names, and every
/// other the content row commits to (its words, a file's name). From then on
/// no row of the room that commits to them gives anybody its content. An
/// immediate-removal basis is then finalized now (the content destroyed on
/// receipt); a counter-notice basis waits for [`finalize`] after its window;
/// the age-gate basis records nothing. Idempotent on the notice: a held
/// execution is never re-asked, and one that was to destroy on receipt and was
/// stopped before it did does so now.
///
/// # Errors
/// [`token::UNAUTHORISED`] (the crate does not read it in force, the basis is
/// no duty holder's, or no takedown reaches a row of the content's family);
/// [`token::WAITING`] (retryable: the notice, its room or its content row is
/// not held here); [`token::NOT_A_NOTICE`]; directory errors.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn execute<D>(
    dir: &D,
    notice: &RowId,
    executed_by: &str,
    from: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<TakedownReport, Error>
where
    D: crate::federation::blob_admit::BlobFloorStore,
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
        kept_for: Vec::new(),
    };
    // A recorded execution resumes: the crate was asked when it was written.
    if let Some(e) = dir.purge_execution(&notice_id).await? {
        report.settles_at = Some(settles_at(&e));
        if is_unfinished(&e) {
            destroy_now(dir, notice, now, &mut report).await?;
        }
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
    // A notice in force names its content row, and that row was read for it.
    let content = match reading.of {
        Some(of) => content_row(dir, &of).await?,
        None => None,
    }
    .ok_or_else(|| {
        refused(
            token::WAITING,
            serde_json::json!({
                "notice_id": notice_id,
                "lacks": [report.content_row],
                "reason": "the content row is not held here",
                "retryable": true,
            }),
        )
    })?;
    if !reaches(&content, notice, executed_by) {
        return Err(unauth(
            "no takedown reaches the content of a row of this family (CC 4.5.3)",
            true,
        ));
    }
    let marks = content_marks(dir, &notice_id, &content, Some(&f.content_sha256)).await?;
    let records: Vec<String> = marks.iter().map(PurgeTombstone::record_id).collect();
    let records: Vec<&str> = records.iter().map(String::as_str).collect();
    let put = dir
        .purge_put_execution(
            &PurgeExecution {
                notice_id: notice_id.clone(),
                selection_digest: sp::selection_digest(&records),
                claimant_key_id: f.signer.clone(),
                legal_basis: f.basis.clone(),
                record_count: records.len() as u64,
                notice_jcs: sp::edition2_notice_envelope(&f.statements).to_string(),
                // A duty holder's notice is one signer's lone act; no set.
                cosignatures_json: "[]".to_owned(),
                executed_by: executed_by.to_owned(),
                origin: from.to_owned(),
                executed_at: now,
                admitted_at: now,
                finalized_at: None,
            },
            &marks,
        )
        .await?;
    report.tombstoned = put.header_inserted;
    let held = dir.purge_execution(&notice_id).await?;
    report.settles_at = held.as_ref().map(settles_at);
    if disposition == TakedownDisposition::DestroyOnReceipt {
        destroy_now(dir, notice, now, &mut report).await?;
    }
    Ok(report)
}

/// The delete of a takedown that destroys on receipt, told in `report`. The withhold
/// stands at once; only the delete waits on a full reading.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn destroy_now<D>(
    dir: &D,
    notice: &RowId,
    now: chrono::DateTime<chrono::Utc>,
    report: &mut TakedownReport,
) -> Result<(), Error>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    match finalize(dir, notice, now).await {
        Ok(done) => {
            report.bytes_destroyed = done.destroyed();
            report.kept_for = done.kept_for;
            Ok(())
        }
        Err(Error::PurgeRefused { .. }) => Ok(()),
        Err(e) => Err(e),
    }
}

/// v63.9.0 — a recorded execution that was to destroy on receipt and has not: the node
/// stopped between the mark and the delete, or the act could not be read whole then.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn is_unfinished(e: &PurgeExecution) -> bool {
    e.finalized_at.is_none()
        && basis_disposition(&e.legal_basis) == Some(TakedownDisposition::DestroyOnReceipt)
}

/// The held row `row` as presented, or the stub of one a takedown dropped.
async fn content_row<D>(dir: &D, row: &RowId) -> Result<Option<PRow>, Error>
where
    D: FederationDirectory + ?Sized,
{
    match rows::load_row(dir, row).await.map_err(rows_err)? {
        Loaded::Row(r) => Ok(Some(*r)),
        Loaded::Absent => stub_row(dir, row).await,
        _ => Ok(None),
    }
}

/// Whether the Kernel lets the takedown `notice` erase what `node` holds of `row` on
/// the bytes plane ([`crate::ask::disclosures::takedown_may_erase`]): no takedown
/// reaches a row of a family that nothing erases. Bytes another kept row has too are
/// left to it, address by address ([`cut_content`]).
fn reaches(row: &PRow, notice: &RowId, node: &str) -> bool {
    matches!(
        crate::ask::disclosures::takedown_may_erase(
            row,
            std::slice::from_ref(notice),
            &node.to_owned(),
            false
        ),
        crate::present::k5::erasure::Erase::Erase(_)
    )
}

/// One tombstone per bytes-plane record of `content` for the act `act` (hex): the
/// digest the act names (`named`), and, each derived through the row, every other the
/// row commits to and every address one is sealed at. With no `named`, all of them
/// through the row: the act takes it down and no other.
///
/// # Errors
/// Directory reads.
pub(crate) async fn content_marks<D>(
    dir: &D,
    act: &str,
    content: &PRow,
    named: Option<&[u8; 32]>,
) -> Result<Vec<PurgeTombstone>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut all = seats::committed_digests(content);
    for d in all.clone() {
        all.extend(dir.disclosure_seal_of(&d).await?);
    }
    let through = format!(
        "{}:{}",
        PurgePlane::Attestation.as_str(),
        hex_id(&content.id)
    );
    Ok(named
        .map(|d| (*d, None))
        .into_iter()
        .chain(
            all.into_iter()
                .filter(|d| Some(d) != named)
                .map(|d| (d, Some(through.clone()))),
        )
        .enumerate()
        .map(|(i, (d, derived_from))| PurgeTombstone {
            notice_id: act.to_owned(),
            ordinal: i as u64,
            plane: PurgePlane::Blob,
            record_ref: hex::encode(d),
            derived_from,
        })
        .collect())
}

/// How far a mark reaches (CC 4.5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reach {
    /// Every row that names the record: a root's purge, and an act that cannot
    /// be read here (the deletion duty fails closed).
    Everywhere,
    /// The rows of one room, the one the act is placed in: a duty holder's
    /// notice, and the tombstone of an undefended report.
    Room(GroupId32),
    /// One row: the cut of a withdrawal binds the row withdrawn alone
    /// (v63.8.0). The digests that row names are text its author typed, and
    /// another row may state the same.
    Row(RowId),
}

/// One act's mark on a record, as read now.
#[derive(Clone, Debug)]
struct Mark {
    /// The act (a row id, or a local header's id), hex.
    notice: String,
    /// `false` only where the act is read as lifted.
    stands: bool,
    reach: Reach,
    /// The content row a room's act marked the record through, where it does not
    /// name the record itself ([`content_marks`]): the mark binds that row alone.
    /// The digests it commits to are text its author typed, and can be those of
    /// somebody else's row in the same room.
    through: Option<RowId>,
}

impl Mark {
    /// Does it keep the record back from the row `row` (`None`: bytes that are
    /// no row's, a trace's) of `room` (`None`: of no room)?
    fn holds(&self, row: Option<&RowId>, room: Option<&GroupId32>) -> bool {
        self.stands
            && match &self.reach {
                Reach::Everywhere => true,
                Reach::Room(r) => {
                    room == Some(r) && self.through.as_ref().is_none_or(|t| row == Some(t))
                }
                Reach::Row(r) => row == Some(r),
            }
    }
}

/// The row a tombstone was derived through ([`content_marks`]); `None` where the
/// act names the record itself.
fn through_of(t: &PurgeTombstone) -> Option<RowId> {
    let (plane, id) = t.derived_from.as_deref()?.split_once(':')?;
    if plane != PurgePlane::Attestation.as_str() {
        return None;
    }
    unhex32(id).map(RowId)
}

/// The row the cut of a withdrawal names in its header
/// ([`crate::ask::disclosures`]); `None` where the header names none.
fn cut_row(e: &PurgeExecution) -> Option<RowId> {
    let j: serde_json::Value = serde_json::from_str(&e.notice_jcs).ok()?;
    unhex32(j.get("target")?.as_str()?).map(RowId)
}

/// The room a payload places its row in, by its group id.
fn room_of(payload: Option<&Value>) -> Option<GroupId32> {
    let p = payload?;
    ["community_id", "family_id"]
        .iter()
        .find_map(|m| p.get_text(m).and_then(Value::as_text))
        .and_then(seats::group_id32)
}

/// **The mark of the act `n`** (hex), read now: whether it STANDS (`false`
/// only where it is read as lifted) and how far it reaches. A duty holder's
/// notice: the crate reads it not in force (reversed, lifted, standing ended).
/// A steward purge: a counted ruling reversed it
/// ([`crate::ask::steward::reversed`]). The cut of a withdrawal binds the row it
/// names, and nothing where it names none. An act that cannot be read here
/// stands everywhere (the deletion duty fails closed).
async fn mark_of<D>(dir: &D, n: &str) -> Result<Mark, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mark = |stands, reach| Mark {
        notice: n.to_owned(),
        stands,
        reach,
        through: None,
    };
    let executed = dir.purge_execution(n).await?;
    if let Some(e) = &executed {
        if e.legal_basis == sp::WITHDRAWAL_DESCENT_BASIS {
            return Ok(match cut_row(e) {
                Some(r) => mark(true, Reach::Row(r)),
                None => mark(false, Reach::Everywhere),
            });
        }
    }
    let Some(id) = unhex32(n).map(RowId) else {
        return Ok(mark(true, Reach::Everywhere));
    };
    if executed.is_some_and(|e| e.legal_basis == sp::STEWARD_PURGE_BASIS) {
        let lifted = crate::ask::steward::reversed(dir, &id).await?;
        return Ok(mark(!lifted, Reach::Everywhere));
    }
    let Loaded::Row(r) = rows::load_row(dir, &id)
        .await
        .map_err(|e| ask_err(&id, AskError::Gather(e)))?
    else {
        return Ok(mark(true, Reach::Everywhere));
    };
    let reach = room_of(r.payload.as_ref()).map_or(Reach::Everywhere, Reach::Room);
    // A members' action names its proposal: its own state decides whether
    // the withhold stands. A report the members kept, or gated, is shown; so is one that
    // reads as open: its window closed before this mark was written, so something answered
    // it since (a moderator took a withhold back, its reporter took it back).
    let lifted = if r.family == family_id(P_TAKEDOWN) {
        matches!(
            seats::takedown_reading(dir, &id).await,
            Ok(TakedownReading {
                in_force: false,
                ..
            })
        )
    } else {
        matches!(
            members_report_state(dir, &id, crate::host::clock::now()).await,
            Ok(ReportState::Keep | ReportState::Gated | ReportState::Open)
        )
    };
    Ok(mark(!lifted, reach))
}

/// [`mark_of`], its type erased. Most records carry no mark, and what one asks (a
/// room, a report's votes) belongs neither in the future of every read of a row's
/// words nor in the `Send` proof of a host that awaits one: the compiler's depth
/// limit counts in the host's crate (`tests/ask_send.rs`).
fn mark<'a, D>(
    dir: &'a D,
    n: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Mark, Error>> + Send + 'a>>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(mark_of(dir, n))
}

/// The marks on the record `record_ref` of `plane`, in id order.
async fn marks_on<D>(dir: &D, plane: PurgePlane, record_ref: &str) -> Result<Vec<Mark>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for n in dir
        .purge_tombstone_notices(plane.as_str(), record_ref)
        .await?
    {
        let mut m = mark(dir, &n).await?;
        if matches!(m.reach, Reach::Room(_)) {
            m.through = dir
                .purge_tombstones_of(&n)
                .await?
                .iter()
                .find(|t| t.plane == plane && t.record_ref == record_ref)
                .and_then(through_of);
        }
        out.push(m);
    }
    Ok(out)
}

/// The marks on the bytes `sha256`.
async fn marks_of<D>(dir: &D, sha256: &[u8; 32]) -> Result<Vec<Mark>, Error>
where
    D: FederationDirectory + ?Sized,
{
    marks_on(dir, PurgePlane::Blob, &hex::encode(sha256)).await
}

/// The act that withholds the ROW `row` now (a standing tombstone on the
/// attestation plane names its id), or `None`: a steward purge, or the row's
/// own withdrawal where its family goes whole.
///
/// # Errors
/// Directory reads.
pub async fn withheld_standing<D>(dir: &D, row: &RowId) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(marks_on(dir, PurgePlane::Attestation, &hex_id(row))
        .await?
        .into_iter()
        .find(|m| m.stands && !matches!(&m.reach, Reach::Row(r) if r != row))
        .map(|m| m.notice))
}

/// **The acts that take down the row `row`, of the payload `payload`, now** (CC
/// 4.5.3), ascending: the takedown notices in force, and the tombstones of
/// undefended reports, of the row's own room that name bytes the row commits to. A
/// notice on the row itself counts from the moment it is held and in force,
/// executed here or not. Empty for a row of no room, and where nothing takes it
/// down.
///
/// The crate says whether each notice is in force; which rows of its room
/// commit to its bytes is a lookup.
///
/// # Errors
/// Directory reads.
pub(crate) async fn covering<D>(
    dir: &D,
    row: &RowId,
    payload: Option<&Value>,
) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let digests = payload.map(seats::committed_in).unwrap_or_default();
    let (Some(room), false) = (room_of(payload), digests.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = BTreeSet::new();
    let mut executed = BTreeSet::new();
    for d in &digests {
        for m in marks_of(dir, d).await? {
            let Some(id) = unhex32(&m.notice).map(RowId) else {
                continue;
            };
            executed.insert(id);
            if matches!(m.reach, Reach::Room(_)) && m.holds(Some(row), Some(&room)) {
                out.insert(id);
            }
        }
    }
    let mut named = rows::rows_naming_role(dir, row, "target")
        .await
        .map_err(rows_err)?;
    named.retain(|n| !executed.contains(n));
    if !named.is_empty() {
        out.extend(not_executed_yet(dir, row, &named).await?);
    }
    Ok(out.into_iter().collect())
}

/// Of the held rows `named`, which name `row`, the takedown notices in force that
/// this node has not executed yet.
async fn not_executed_yet<D>(
    dir: &D,
    row: &RowId,
    named: &[RowId],
) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    let family = family_id(P_TAKEDOWN);
    let heads = rows::heads(dir, named).await.map_err(rows_err)?;
    for n in named {
        if heads.get(n).is_none_or(|h| h.family != family) {
            continue;
        }
        let removes = matches!(notice_facts(dir, n).await, Ok(f) if matches!(
            basis_disposition(&f.basis),
            Some(d) if d != TakedownDisposition::AgeGate
        ));
        let stands = match reading(dir, n).await {
            Ok(r) => r.in_force,
            // It may stand: a member's row about it cannot be read ([`mark_of`] says the same).
            Err(AskError::UndecidedAt { what, .. }) => what == seats::WHAT_UNREAD_ABOUT,
            Err(_) => false,
        };
        if !removes || !stands {
            continue;
        }
        if content_row(dir, row)
            .await?
            .is_some_and(|r| reaches(&r, n, ""))
        {
            out.insert(*n);
        }
    }
    Ok(out)
}

/// [`seats::takedown_reading`], its type erased, as [`mark`] is.
fn reading<'a, D>(
    dir: &'a D,
    notice: &'a RowId,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<TakedownReading, AskError>> + Send + 'a>,
>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(seats::takedown_reading(dir, notice))
}

/// **What takes the whole row `row` down now** (hex), or `None`: a root's purge of
/// it ([`withheld_standing`]), or a takedown ([`covering`]). The row then gives
/// nobody anything it commits to, and nothing is taken in for it.
///
/// # Errors
/// Directory reads.
pub(crate) async fn down<D>(
    dir: &D,
    row: &RowId,
    payload: Option<&Value>,
) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(n) = withheld_standing(dir, row).await? {
        return Ok(Some(n));
    }
    Ok(covering(dir, row, payload).await?.first().map(hex_id))
}

/// [`down`], of the row by its id: `None` where neither it nor its kept set is
/// held, and nothing purges it.
///
/// # Errors
/// Directory reads.
pub(crate) async fn is_down<D>(dir: &D, row: &RowId) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let held = content_row(dir, row).await?;
    down(dir, row, held.as_ref().and_then(|r| r.payload.as_ref())).await
}

/// [`token::TOMBSTONED`] where the row `row` [`is_down`].
///
/// # Errors
/// [`token::TOMBSTONED`]; directory reads.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn refuse_if_down<D>(dir: &D, row: &RowId) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    match is_down(dir, row).await? {
        Some(notice_id) => Err(refused(
            token::TOMBSTONED,
            serde_json::json!({
                "record_id": format!("{}:{}", PurgePlane::Attestation.as_str(), hex_id(row)),
                "notice_id": notice_id,
            }),
        )),
        None => Ok(()),
    }
}

/// **What takes the row `row` down** (CC 4.5.3; [`covering`]): the notices in force
/// and the undefended reports of its room, by row id. Empty where nothing does, or
/// neither the row nor its kept set is held.
///
/// # Errors
/// Directory reads.
pub async fn taken_down<D>(dir: &D, row: &RowId) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    match content_row(dir, row).await? {
        Some(r) => covering(dir, row, r.payload.as_ref()).await,
        None => Ok(Vec::new()),
    }
}

/// Whether a takedown of the held row `row` has been carried out here: an act that
/// takes it down now is finalized. Such a row keeps no bytes any more; one inside
/// its window does, for it may be reversed.
///
/// # Errors
/// Directory reads.
pub(crate) async fn carried_out<D>(dir: &D, row: &RowId) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    for n in taken_down(dir, row).await? {
        let e = dir.purge_execution(&hex_id(&n)).await?;
        if e.is_some_and(|e| e.finalized_at.is_some()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The mark on the bytes `sha256` that keeps them back from the row `row`,
/// whatever its room: a root's purge, or the cut of this row's own withdrawal.
/// What takes the whole row down is [`down`]'s to say.
///
/// # Errors
/// Directory reads.
pub(crate) async fn kept_back<D>(
    dir: &D,
    row: &RowId,
    sha256: &[u8; 32],
) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(marks_of(dir, sha256)
        .await?
        .into_iter()
        .find(|m| m.holds(Some(row), None))
        .map(|m| m.notice))
}

/// **The acts that keep the bytes `sha256` back from the row `row`**, of the payload
/// `payload`, now, each with whether it is SETTLED here: what takes the row down
/// ([`covering`]), a root's purge of the row or of the bytes, and the cut of the row's
/// own withdrawal. A windowed takedown can still be reversed, so it is settled once it
/// was carried out; one that destroys on receipt is carried out at once.
///
/// # Errors
/// Directory reads.
pub(crate) async fn acts_against<D>(
    dir: &D,
    row: &RowId,
    payload: Option<&Value>,
    sha256: &[u8; 32],
) -> Result<std::collections::BTreeMap<RowId, bool>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut acts: BTreeSet<RowId> = covering(dir, row, payload).await?.into_iter().collect();
    acts.extend(
        [
            withheld_standing(dir, row).await?,
            kept_back(dir, row, sha256).await?,
        ]
        .into_iter()
        .flatten()
        .filter_map(|n| unhex32(&n).map(RowId)),
    );
    let mut out = std::collections::BTreeMap::new();
    for n in acts {
        let e = dir.purge_execution(&hex_id(&n)).await?;
        out.insert(n, e.is_some_and(|e| e.finalized_at.is_some()));
    }
    Ok(out)
}

/// The act that keeps the bytes `sha256` back from the row `row`, of the payload
/// `payload`, now, or `None`: what takes the row down ([`down`]), or a mark on the
/// bytes ([`kept_back`]).
///
/// # Errors
/// Directory reads.
pub(crate) async fn keeps_back<D>(
    dir: &D,
    row: &RowId,
    payload: Option<&Value>,
    sha256: &[u8; 32],
) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(n) = down(dir, row, payload).await? {
        return Ok(Some(n));
    }
    kept_back(dir, row, sha256).await
}

/// [`keeps_back`], of the row by its id.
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
    let held = content_row(dir, row).await?;
    keeps_back(
        dir,
        row,
        held.as_ref().and_then(|r| r.payload.as_ref()),
        sha256,
    )
    .await
}

/// **`purge_withheld`**: the act that withholds the bytes `sha256` on this
/// node now, or `None`. Bytes that a held row still gives (one of another room)
/// are not withheld; one that was withdrawn gives none. The cut of a withdrawal
/// withholds none (it binds the row withdrawn, [`withheld_from`]). Read on every ask,
/// never stored.
///
/// # Errors
/// Directory reads.
pub async fn withheld<D>(dir: &D, sha256: &[u8; 32]) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut standing = marks_of(dir, sha256).await?;
    standing.retain(|m| m.stands && !matches!(m.reach, Reach::Row(_)));
    if let Some(m) = standing.iter().find(|m| m.reach == Reach::Everywhere) {
        return Ok(Some(m.notice.clone()));
    }
    let Some(first) = standing.first() else {
        return Ok(None);
    };
    for r in crate::ask::blobs::rows_at(dir, sha256)
        .await
        .map_err(plane_err)?
    {
        let withdrawn = crate::ask::disclosures::admitted_withdrawal(dir, &r.id);
        if covering(dir, &r.id, r.payload.as_ref()).await?.is_empty()
            && withdrawn.await.map_err(words_err)?.is_none()
        {
            return Ok(None);
        }
    }
    Ok(Some(first.notice.clone()))
}

/// The acts whose mark on `sha256` does not keep it from the row `row`
/// (`None`: bytes that are no row's, a trace's): lifted, of another room, or
/// the cut of another row. What a byte write's in-transaction tombstone look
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
    let marks = marks_of(dir, sha256).await?;
    let room = match row {
        Some(r) if marks.iter().any(|m| matches!(m.reach, Reach::Room(_))) => content_row(dir, r)
            .await?
            .and_then(|r| room_of(r.payload.as_ref())),
        _ => None,
    };
    Ok(ReversedTakedowns::of(
        marks
            .into_iter()
            .filter(|m| !m.holds(row, room.as_ref()))
            .map(|m| m.notice),
    ))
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
    Ok(if is_a_small_file(&r) {
        seats::file_digest_of(&r)
    } else {
        None
    })
}

/// Whether `r` is a file that carries its bytes in its row (CC 3.1.3.4).
fn is_a_small_file(r: &crate::present::PRow) -> bool {
    let body = r.payload.as_ref().and_then(|p| p.get_text("body"));
    r.family == FILE_FAMILY && body.and_then(|b| b.get_text("bytes")).is_some()
}

/// v63.11.0 (CC 2.7.10, CC 6.1.5) — whether the row `r` goes whole when its author withdraws it, or
/// with a takedown: a small file, and a row of a family that descends to `row`. Whoever did not
/// hold it by then never does, and waits for good with what stands on it.
pub(crate) fn goes_whole(r: &crate::present::PRow) -> bool {
    is_a_small_file(r) || r.family != FILE_FAMILY && may_go_whole(&r.family)
}

/// v63.12.0 (CC 2.7.3) — whether a row of this family may go whole, as whoever has only its
/// withdrawal can tell: a family that descends to `row`, and every file, for nobody can tell a
/// small one then. Such a row carries nothing into the past of a row that names it.
pub(crate) fn may_go_whole(family: &str) -> bool {
    use crate::present::k5::erasure::{descent_of, Descent};
    let pattern = crate::present::audience::registry_pattern(family);
    family == FILE_FAMILY || descent_of(&pattern) == Some(Descent::Row)
}

/// The notice that withholds the row `row` whole, or `None`: a steward
/// purge's standing tombstone of the row ([`withheld_standing`]), or, for a
/// small file's row (it carries its bytes), what takes the row down or a mark
/// on its digest that reaches every row.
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
        Some(sha) => withheld_from(dir, row, &sha).await,
        None => Ok(None),
    }
}

/// The statement door's refusal of a re-offered small file (a `file:v1` row
/// carrying `bytes`) whose digest a tombstone standing in the row's room, or
/// everywhere, names: [`token::TOMBSTONED`].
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
    let room = room_of(Some(&payload));
    let marks = marks_of(dir, &sha).await?;
    let row = RowId::of_statement(statement);
    if let Some(m) = marks
        .into_iter()
        .find(|m| m.holds(row.as_ref(), room.as_ref()))
    {
        return Err(refused(
            token::TOMBSTONED,
            serde_json::json!({
                "record_id": format!("blob:{d}"),
                "notice_id": m.notice,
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
    /// Blobs of files deleted: a file's one, or a chunked file's list and pieces.
    pub blobs_evicted: u64,
    /// Small-file rows dropped whole (their statements deleted).
    pub rows_dropped: u64,
    /// The words cut with them: a message's text, a file's name ([`cut_content`]).
    #[serde(default)]
    pub disclosures_cut: u64,
    /// The notice was no longer in force (reversed or lifted): nothing was
    /// deleted, and the bytes serve again.
    pub voided: bool,
    /// v63.9.0 (CC 4.5.3) — the rows of OTHER rooms (row ids, hex) for which this
    /// node still keeps bytes the act takes down. Under an immediate-removal basis
    /// the host SHOULD tell the node's owner: those bytes go by that room's own duty
    /// holder, or by the root's purge.
    #[serde(default)]
    pub kept_for: Vec<String>,
}

impl TakedownFinalized {
    /// Whether anything was destroyed.
    #[must_use]
    pub fn destroyed(&self) -> bool {
        self.blobs_evicted > 0 || self.rows_dropped > 0 || self.disclosures_cut > 0
    }
}

/// **Destroy what this node holds of the row `row`'s content on the bytes plane**
/// (CC 4.5.3: "every bytes-plane object the row commits to: its blob, its in-row
/// bytes and its disclosures"; the in-row bytes go with the row, which the caller
/// drops after this): its words at each of their addresses, the blob at its digest,
/// the list and the pieces of its stream. What goes is what the row's own withdrawal
/// would take: what came to this node as the row's own content, and no other row
/// this node keeps has too ([`crate::ask::blobs::lets_go`]). Counted into `out`.
///
/// # Errors
/// Directory and byte-store reads and writes; what was destroyed before one stays
/// destroyed, and a second call takes the rest.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn cut_content<D>(
    dir: &D,
    row: &PRow,
    by: &crate::ask::blobs::Cutting<'_>,
    out: &mut TakedownFinalized,
) -> Result<(), Error>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let words = crate::ask::disclosures::addresses_of(dir, row)
        .await
        .map_err(words_err)?;
    let cut = crate::ask::disclosures::cut_words(dir, &row.id, &words, by)
        .await
        .map_err(words_err)?;
    out.disclosures_cut += u64::try_from(cut).unwrap_or(u64::MAX);
    if row.family == FILE_FAMILY {
        let blob = crate::ask::blobs::cut_file(dir, &row.id, by)
            .await
            .map_err(plane_err)?;
        let stream = crate::ask::chunks::cut_stream(dir, &row.id, by)
            .await
            .map_err(stream_err)?;
        out.blobs_evicted += u64::from(blob) + stream;
    }
    Ok(())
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

/// The payload `v` less the bytes a small file has in it.
pub(crate) fn without_bytes(v: &Value) -> Value {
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
/// node, destroy the content of every row the act takes down: the content row it
/// names and every other row of its room that commits to the bytes it names
/// ([`cut_content`]). A file whose bytes are a blob keeps its row (the bytes plane
/// only, Kernel K30: the notice stays readable, and a later reversal can lift it); a
/// small file's in-row bytes are cut as [`INLINE_FILE_CUT`] says. A notice the crate
/// reads as no longer in force deletes nothing (`voided`). The tombstones and the
/// header outlive the bytes. A root's purge is [`crate::ask::steward`]'s.
///
/// # Errors
/// [`token::NOTICE_UNKNOWN`]; [`token::NOT_SETTLED`] before the window
/// closes; [`token::WAITING`] while the act cannot be read whole; directory writes.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn finalize<D>(
    dir: &D,
    notice: &RowId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<TakedownFinalized, Error>
where
    D: crate::federation::blob_admit::BlobFloorStore,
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
    // The row the purge names says which it is: a takedown notice, or a members'
    // proposal (a `content_class` row); both carry the basis `community_standards`.
    let act = match rows::load_row(dir, notice)
        .await
        .map_err(|e| ask_err(notice, AskError::Gather(e)))?
    {
        Loaded::Row(r) => Some(*r),
        _ => None,
    };
    let of = match &act {
        Some(r) if r.family != family_id(P_TAKEDOWN) => {
            match reported(dir, notice, r, now).await? {
                Some(of) => of,
                None => {
                    out.voided = true;
                    return Ok(out);
                }
            }
        }
        _ => match noticed(dir, notice).await? {
            Some(of) => of,
            None => {
                out.voided = true;
                dir.purge_mark_finalized(&notice_id, now).await?;
                return Ok(out);
            }
        },
    };
    let mut first = Vec::new();
    for id in &of {
        first.extend(content_row(dir, id).await?);
    }
    // What the act names itself, and every record it marked.
    let marks = dir.purge_tombstones_of(&notice_id).await?;
    let marked = |all: bool| -> BTreeSet<[u8; 32]> {
        marks
            .iter()
            .filter(|t| t.plane == PurgePlane::Blob && (all || through_of(t).is_none()))
            .filter_map(|t| unhex32(&t.record_ref))
            .collect()
    };
    let (named, every) = (marked(false), marked(true));
    let through: BTreeSet<RowId> = marks.iter().filter_map(through_of).collect();
    first.retain(|r| through.contains(&r.id) || !seats::committed_digests(r).is_disjoint(&named));
    let room = act.as_ref().and_then(|r| room_of(r.payload.as_ref()));
    let mut going = rows_that_go(dir, room.as_ref(), first, &named).await?;
    // A row no takedown reaches keeps what it has, against the others' cut too.
    going.retain(|r| reaches(r, notice, &e.executed_by));
    let ids: BTreeSet<RowId> = going.iter().map(|r| r.id).collect();
    let by = crate::ask::blobs::Cutting {
        node: &e.executed_by,
        going: &ids,
    };
    // Where their content is kept, asked while they are held to say it.
    let mut had = named.clone();
    for row in &going {
        had.extend(addresses_of(dir, row).await?);
    }
    for row in &going {
        // The words first, while the row is held to name them.
        cut_content(dir, row, &by, &mut out).await?;
        if small_file_digest(dir, &row.id).await?.is_some() {
            // It goes by whichever of its digests the act marked.
            if let Some(sha) = seats::committed_digests(row).intersection(&every).next() {
                out.rows_dropped += drop_small_file(dir, &row.id, sha, &notice_id).await?;
            }
        }
    }
    let mut kept: BTreeSet<RowId> = BTreeSet::new();
    for sha in &had {
        if dir.has_blob(sha).await.map_err(blob_err)? {
            let left = crate::ask::blobs::keepers_of(dir, sha, &by).await;
            kept.extend(left.map_err(plane_err)?);
        }
    }
    out.kept_for = kept.iter().map(hex_id).collect();
    dir.purge_mark_finalized(&notice_id, now).await?;
    Ok(out)
}

/// Every address the content of the held row `row` is kept at on the bytes plane, held
/// or not: what [`cut_content`] goes over.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn addresses_of<D>(dir: &D, row: &PRow) -> Result<BTreeSet<[u8; 32]>, Error>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let words = crate::ask::disclosures::addresses_of(dir, row).await;
    let mut out = words.map_err(words_err)?;
    if row.family == FILE_FAMILY {
        out.extend(seats::file_digest_of(row));
        let stream = crate::ask::chunks::blobs_of_stream(dir, &row.id).await;
        out.extend(stream.map_err(stream_err)?);
    }
    Ok(out)
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn stream_err(e: crate::ask::chunks::ChunkError) -> Error {
    Error::Backend(format!("takedown: a chunked file: {e}"))
}

/// The content row the notice `notice` takes down, read WHOLE; `None` where the
/// crate concludes that it is not in force. The delete follows a complete reading
/// and nothing less: a wait, an undecided count or an error refuses, retryable, and
/// the purge stays open.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn noticed<D>(dir: &D, notice: &RowId) -> Result<Option<Vec<RowId>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let notice_id = hex_id(notice);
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
    match reading(dir, notice).await {
        Ok(r) if !r.lift_waits.is_empty() => Err(waiting_on(
            &notice_id,
            &r.lift_waits,
            "a member's row about the notice cannot be read yet",
        )),
        Ok(r) if r.in_force => Ok(Some(r.of.into_iter().collect())),
        Ok(r) if r.concluded => Ok(None),
        Ok(_) => Err(waiting_on(
            &notice_id,
            &[*notice],
            "the notice is not concluded yet",
        )),
        Err(err) => Err(ask_err(notice, err)),
    }
}

/// The rows the members' proposal `p` names, where its report is removed; `None`
/// where it is answered since (kept, gated, or shown again after a withhold or the
/// report itself was taken back): such an answer can rest on one row its signer may
/// withdraw, so nothing is deleted and the purge is not closed.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn reported<D>(
    dir: &D,
    proposal: &RowId,
    p: &PRow,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<Vec<RowId>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    match members_report_state(dir, proposal, now).await? {
        ReportState::Removed => Ok(Some(p.names.clone())),
        ReportState::Keep | ReportState::Gated | ReportState::Open => Ok(None),
        ReportState::TakenDown => Err(waiting_on(
            &hex_id(proposal),
            &[*proposal],
            "a takedown notice stands on the item, and its own window governs the bytes",
        )),
    }
}

/// **The held rows an act of `room` takes down**: of `first`, the rows it names,
/// those of the room, and every other row of the room this node holds that commits to
/// a digest in `named` (CC 4.5.3: it "counts for every row of the room it is placed
/// in that commits to the bytes it names").
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn rows_that_go<D>(
    dir: &D,
    room: Option<&GroupId32>,
    first: Vec<PRow>,
    named: &BTreeSet<[u8; 32]>,
) -> Result<Vec<PRow>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let there = |r: &PRow| room_of(r.payload.as_ref()).as_ref() == room;
    let mut out: std::collections::BTreeMap<RowId, PRow> = first
        .into_iter()
        .filter(|r| there(r))
        .map(|r| (r.id, r))
        .collect();
    for d in named {
        let mut ids: BTreeSet<RowId> =
            rows::rows_at_address(dir, FILE_FAMILY, &rows::digest_address(d))
                .await
                .map_err(rows_err)?
                .into_iter()
                .collect();
        ids.extend(dir.blob_received_under(d).await?);
        // A family's words are kept sealed, at an address of their own.
        if let Some(sealed) = dir.disclosure_seal_of(d).await? {
            ids.extend(dir.blob_received_under(&sealed).await?);
        }
        ids.retain(|i| !out.contains_key(i));
        for id in ids {
            let row = content_row(dir, &id).await?;
            if let Some(r) = row.filter(|r| there(r) && seats::committed_digests(r).contains(d)) {
                out.insert(id, r);
            }
        }
    }
    Ok(out.into_values().collect())
}

/// Cut a small file's in-row bytes as [`INLINE_FILE_CUT`] says: 1 where its row was
/// dropped, else 0.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn drop_small_file<D>(
    dir: &D,
    row: &RowId,
    sha: &[u8; 32],
    notice_id: &str,
) -> Result<u64, Error>
where
    D: FederationDirectory + ?Sized,
{
    let digest = hex::encode(sha);
    let gone = match INLINE_FILE_CUT {
        InlineFileCut::DropRow => {
            dir.purge_drop_tombstoned_row(
                &row.0,
                PurgePlane::Blob.as_str(),
                &digest,
                notice_id,
                None,
            )
            .await?
        }
        InlineFileCut::IdOnlyStub => stub_inline_file_row(dir, row, &digest, notice_id).await?,
    };
    Ok(u64::from(gone > 0))
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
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

#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn blob_err(e: crate::federation::BlobError) -> Error {
    Error::Backend(format!("takedown: bytes plane: {e}"))
}

/// What [`sweep`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    /// The notices executed by this sweep.
    pub executed: Vec<TakedownReport>,
    /// The held notices not executed, with the refusal token: not in force
    /// (`takedown_unauthorised`), not yet readable here
    /// (`takedown_content_unbound`, retried next sweep), or stopped by a failure of the
    /// store ([`SWEEP_FAILED`], retried too).
    pub skipped: Vec<(String, String)>,
}

/// v63.9.0 — the word for a notice whose execution failed in a sweep ([`SweepReport`]);
/// why is in the log.
pub const SWEEP_FAILED: &str = "takedown_failed";

/// **The sweep**: every held `takedown_notice:{basis}` row this node has not
/// executed is executed if the crate reads it in force, recorded with origin
/// [`origin::REPLICATED`]. One that was to destroy on receipt and was stopped before it
/// did is carried on. No notice stops another.
/// Every member's node runs it, so each holder executes the notice itself.
///
/// # Errors
/// The list of notices does not read (what one notice meets is a `skipped` entry).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn sweep<D>(
    dir: &D,
    executed_by: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SweepReport, Error>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let mut out = SweepReport::default();
    for n in rows::rows_by_family(dir, &family_id(P_TAKEDOWN))
        .await
        .map_err(rows_err)?
    {
        let done = dir.purge_execution(&hex_id(&n)).await?;
        if done.is_some_and(|e| !is_unfinished(&e)) {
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
            Err(e) => {
                tracing::warn!(notice = %hex_id(&n), error = %e, "a takedown was not carried out; the next sweep tries again");
                out.skipped.push((hex_id(&n), SWEEP_FAILED.to_owned()));
            }
        }
    }
    Ok(out)
}
