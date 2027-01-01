//! Gathering the rows an answer needs. Lane ROWS.

use crate::ask::admit::Proof;
use crate::ask::touches::{Change, Reads};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::index_reads::{is_past_name, RowHead, RowSelector};
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::{names_of, Name, RowId};
use crate::federation::edition2::receipts::statement_id_of;
use crate::federation::edition2::store::{StatementCursor, MAX_PAGE};
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow, PresentError};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::identity_ref;
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

/// The most statements one [`Scan`] reads before it refuses.
pub const SCAN_LIMIT: usize = 2_000_000;

/// The most passes the key-lane fixpoint makes. Each pass adds a row or a
/// key, so an honest store settles far below this; hitting it is an error,
/// never a truncated set.
pub const KEY_LANE_PASSES: usize = 100_000;

/// Why rows could not be loaded or gathered.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A directory read failed (or the directory has no edition-2 store).
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A held statement's bytes no longer decode as the row they are held
    /// under. Never skipped.
    #[error("a statement of row {row:?} does not decode: {why}")]
    Undecodable {
        /// The row id the statement is held under.
        row: RowId,
        /// What did not read.
        why: &'static str,
    },
    /// A statement read by family and `sub` is not a row statement.
    #[error("a statement held by family and sub is not a row statement")]
    NotARowStatement,
    /// The key lane did not settle within its pass bound.
    #[error("the key lane did not settle in {limit} passes")]
    LaneLimit {
        /// The bound.
        limit: usize,
    },
    /// The causal past holds more rows than the caller's limit.
    #[error("the past holds more than {limit} rows")]
    PastLimit {
        /// The caller's limit.
        limit: usize,
    },
    /// A scan over every held statement passed [`SCAN_LIMIT`].
    #[error("a scan passed {limit} statements")]
    ScanLimit {
        /// The bound.
        limit: usize,
    },
}

impl From<crate::federation::Error> for Error {
    fn from(e: crate::federation::Error) -> Self {
        // v62.7.0 — an indexed read refuses on a held statement that did not
        // decode, as the whole-store scan it replaces did.
        if let Some(row) = crate::federation::edition2::index_reads::undecodable_row_of(&e) {
            return Error::Undecodable {
                row,
                why: "undecodable_row",
            };
        }
        Error::Directory(Box::new(e))
    }
}

// ---- decoding one stored statement -----------------------------------------

/// Decode one STORED statement into an [`AdmittedRow`] without running the
/// door: the bytes were admitted when they were kept, so no key is asked and
/// no rule is judged here. Only the wire is read.
///
/// `role` is not stored and is left `None`: `PRow::from_voices` no longer reads
/// it (the presenting statement is picked by `iss` and statement id).
///
/// # Errors
/// The member that did not read, as a static name.
pub fn decode_statement(bytes: &[u8]) -> Result<AdmittedRow, &'static str> {
    let (protected, payload) = statement_parts(bytes).ok_or("not_cose_sign1")?;
    let row_id = RowId::of_statement(bytes).ok_or("not_a_row_statement")?;
    let statement_id = statement_id_of(bytes).ok_or("statement_id")?;
    let kid = protected
        .get_int(4)
        .and_then(Value::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or("kid")?;
    let claims = protected.get_int(15).ok_or("cwt_claims")?;
    let iss = claims
        .get_int(1)
        .and_then(Value::as_text)
        .ok_or("iss")?
        .to_owned();
    let sub = claims
        .get_int(2)
        .and_then(Value::as_text)
        .ok_or("sub")?
        .to_owned();
    let row_type = protected
        .get_int(-70001)
        .and_then(Value::as_text)
        .ok_or("row_type")?
        .to_owned();
    let family = protected
        .get_int(-70002)
        .and_then(Value::as_text)
        .ok_or("family")?
        .to_owned();
    let author = payload
        .get_text("author")
        .and_then(Value::as_text)
        .map(str::to_owned);
    let asserted_at_ms = payload
        .get_text("asserted_at")
        .and_then(Value::as_u64)
        .ok_or("asserted_at")?;
    let names = names_of(&payload).map_err(|_| "refs")?;
    Ok(AdmittedRow {
        row_id,
        statement_id,
        kid,
        iss,
        sub,
        row_type,
        family,
        author,
        asserted_at_ms,
        payload,
        names,
        // The store keeps no role, and `PRow::from_voices` no longer reads
        // one: `iss == author` decides the presenting statement.
        role: None,
        bytes: bytes.to_vec(),
    })
}

/// `attached_head_digest` as `PRow::names` reads it (a `hash-digest`
/// `[-16, bytes32]`, or the bare 32 bytes).
// DRY(lead): `present::row::digest_of` is private; this is its twin.
pub(crate) fn attached_digest(p: &Value) -> Option<RowId> {
    let v = p.get_text("attached_head_digest")?;
    let d = match v {
        Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice()).ok()?,
        Value::Array(a) => match a.as_slice() {
            [alg, d] if alg.as_i64() == Some(-16) => <[u8; 32]>::try_from(d.as_bytes()?).ok()?,
            _ => return None,
        },
        _ => return None,
    };
    Some(RowId(d))
}

/// What a stored statement is, by its own `typ` header (COSE label 16).
enum Kind {
    Row,
    Object,
    Unreadable,
}

/// A statement is a row when its `typ` is `ceg-row/2` (or carries no `typ`
/// but has the row headers), a signed object when its `typ` is another
/// name, and unreadable when it does not decode as a `COSE_Sign1` at all.
/// An unreadable statement is an error, never an object.
fn kind_of(bytes: &[u8]) -> Kind {
    let Some((protected, _)) = statement_parts(bytes) else {
        return Kind::Unreadable;
    };
    match protected.get_int(16).and_then(Value::as_text) {
        Some(t) if t == crate::federation::edition2::store::ROW_TYP => Kind::Row,
        Some(_) => Kind::Object,
        None if protected.get_int(-70001).is_some() || protected.get_int(-70002).is_some() => {
            Kind::Row
        }
        None => Kind::Unreadable,
    }
}

/// The rows a statement's payload names (every `refs` name, and
/// `attached_head_digest`). A wire fact of the one payload every voice of a
/// row signs; it does not depend on the row being presentable.
fn names_of_bytes(bytes: &[u8]) -> Option<BTreeSet<RowId>> {
    let (_, payload) = statement_parts(bytes)?;
    let mut out: BTreeSet<RowId> = names_of(&payload).ok()?.iter().map(|n| n.row).collect();
    out.extend(attached_digest(&payload));
    Some(out)
}

/// The statement ids of held bytes.
fn statement_ids(held: &[Vec<u8>], row: &RowId) -> Result<BTreeSet<[u8; 32]>, Error> {
    held.iter()
        .map(|b| {
            statement_id_of(b).ok_or(Error::Undecodable {
                row: *row,
                why: "statement_id",
            })
        })
        .collect()
}

// ---- LOAD -------------------------------------------------------------------

/// What one row id holds.
#[derive(Clone, Debug)]
pub enum Loaded {
    /// Presented.
    Row(Box<PRow>),
    /// No statement is held under this id.
    Absent,
    /// Held, and not presentable as one row yet (for example an owner
    /// binding with one statement). The names are wire facts of the one
    /// payload, so they are carried and followed.
    NotPresentable {
        /// Why.
        error: PresentError,
        /// Every row id the payload names.
        names: BTreeSet<RowId>,
        /// Each held statement id.
        statements: BTreeSet<[u8; 32]>,
    },
    /// Held under this id, and a signed object that is not a row (a genesis
    /// bundle): it is not a [`PRow`]. Its names are followed too.
    Object {
        /// Every row id its payload names.
        names: BTreeSet<RowId>,
        /// Each held statement id.
        statements: BTreeSet<[u8; 32]>,
    },
    /// v62.8.0 (CC 2.6.1.7, 2.6.1.8 step 8) — held, and NO held statement of
    /// it is proven (its signature does not verify under the key of its
    /// `kid`, or `kid` is not a key of its `iss`): it is stored and is not a
    /// voice of anyone. It carries NO names: an unproven row's references
    /// are never followed. A reader that asked for the id answers Waiting
    /// naming it; a reader that reached it through an index or as another
    /// row's reference treats it as [`Loaded::Absent`]. It counts from the
    /// first read after its proof is held.
    Unproven {
        /// Each held statement id.
        statements: BTreeSet<[u8; 32]>,
    },
}

/// When this node first held each of `voices`, by statement id.
async fn first_held_of<D>(
    dir: &D,
    row_id: &RowId,
    voices: &[AdmittedRow],
) -> Result<Vec<Option<i64>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let each: BTreeMap<[u8; 32], i64> = match dir.edition2_first_held_each(row_id).await {
        Ok(e) => e.into_iter().collect(),
        Err(crate::federation::Error::Unsupported { .. }) => BTreeMap::new(),
        Err(e) => return Err(e.into()),
    };
    Ok(voices
        .iter()
        .map(|v| each.get(&v.statement_id).copied())
        .collect())
}

/// Is every voice's first-held instant known? It is for every row loaded from
/// a store (v63.5.0, `edition2_first_held_each`; before, only for a row held
/// in ONE statement). Where this is false (a directory that cannot say, an
/// erased row's kept set) the instants are UNKNOWN (`None`), and a rule that
/// reads them must not be asked.
#[must_use]
pub fn first_held_known(row: &PRow) -> bool {
    row.voices.iter().all(|v| v.first_held_us.is_some())
}

/// Load one row: every held statement of `row_id`, as one [`PRow`].
///
/// `first_held_us` per voice is the instant this node first held that
/// statement; `None` where the directory cannot say (never a guess).
///
/// # Errors
/// [`Error::Directory`]; [`Error::Undecodable`] for a held statement that no
/// longer decodes or is held under another row's id.
pub async fn load_row<D>(dir: &D, row_id: &RowId) -> Result<Loaded, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v62.5.1 — under a read door's kept state ([`held`]) a row loaded
    // since it last changed is answered from memory.
    let Ok(kept) = HELD.try_with(Arc::clone) else {
        let (row, keep) = read_row(dir, row_id).await?;
        note_loaded(row_id, &row, keep);
        return Ok(row);
    };
    if let Some(row) = kept.rows.get(row_id) {
        crate::ask::counters::bump(&crate::ask::counters::ROWS_SHARED);
        note_loaded(row_id, &row, true);
        return Ok(row);
    }
    let (row, keep) = read_row(dir, row_id).await?;
    note_loaded(row_id, &row, keep);
    // v62.8.0 — a row read without all of its statements (some unproven) or
    // none proven stays out of the kept state: the next key-plane change can
    // prove more of it, and nothing in the change log names a row whose proof
    // moved.
    if keep {
        kept.rows.put(*row_id, kept.generation.seq, row.clone());
    }
    Ok(row)
}

// ---- WHAT A READING READ ----------------------------------------------------

tokio::task_local! {
    /// What the reading this task is in the middle of has read.
    static NOTED: Arc<std::sync::Mutex<Reads>>;
}

/// `f`, with what it read. One inside another is part of what the outer one read.
pub(crate) async fn noting<F: std::future::Future>(f: F) -> (F::Output, Reads) {
    let mine: Arc<std::sync::Mutex<Reads>> = Arc::default();
    let out = NOTED.scope(mine.clone(), f).await;
    let mut mine = mine
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let reads = std::mem::take(&mut *mine);
    note(|outer| outer.add(&reads));
    (out, reads)
}

/// `f`, none of whose reads the reading around it notes: what it answers says by itself how
/// long it is good for.
pub(crate) async fn unnoted<F: std::future::Future>(f: F) -> F::Output {
    NOTED.scope(Arc::default(), f).await
}

/// Note a read, where a reading is being noted.
pub(crate) fn note(f: impl FnOnce(&mut Reads)) {
    let _ = NOTED.try_with(|n| {
        f(&mut n.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    });
}

/// A row loaded by id. `whole`: every statement held of it is proven.
fn note_loaded(id: &RowId, row: &Loaded, whole: bool) {
    note(|n| {
        n.unsettled |= !whole || matches!(row, Loaded::Unproven { .. });
        n.ids.insert(*id);
    });
}

/// The rows of one family were asked for.
pub(crate) fn note_family(family: &str) {
    note(|n| {
        n.families.insert(family.to_owned());
    });
}

/// The rows of a family at an address were asked for. A family that is not known to have
/// addresses is asked for whole: a change would not say the address.
pub(crate) fn note_address(family: &str, address: &str) {
    if !crate::federation::edition2::store::has_addresses(family) {
        return note_family(family);
    }
    note(|n| {
        n.addresses.insert((family.to_owned(), address.to_owned()));
    });
}

/// The rows a selector finds were asked for.
pub(crate) fn note_selected(selector: &RowSelector, found: &BTreeSet<RowId>) {
    note(|n| match selector {
        RowSelector::LaneRows(k) | RowSelector::OccurrenceKey(k) => {
            n.keys.insert(k.clone());
        }
        RowSelector::TargetedByRecord(id) => {
            n.records_of.insert(*id);
        }
        RowSelector::RoomRoster(group) => {
            n.rooms.insert(*group);
        }
        // What a change is over is told of the seat law's families only ([`change_of`]).
        RowSelector::OverIn(seeds, families)
            if families
                .iter()
                .all(|f| crate::ask::seats::is_seat_family(f)) =>
        {
            n.over_in(families, seeds.iter().copied());
        }
        // Held or not: a row that comes later goes on from there.
        RowSelector::Past(_) => n.ids.extend(found),
        RowSelector::Sub(sub) => {
            n.subs.insert(sub.clone());
        }
        RowSelector::Signer(key) => {
            n.signers.insert(key.clone());
        }
        RowSelector::Naming(id) => {
            n.named.insert(*id);
        }
        RowSelector::OverIn(..) | RowSelector::Targeting | RowSelector::Over(_) => n.wide = true,
    });
}

/// The seat readings kept for this store and the count of its changes, under a read door's
/// kept state ([`held`]).
pub(crate) fn kept_sets_here() -> Option<(Arc<crate::ask::seats::KeptSets>, u64)> {
    HELD.try_with(|k| (k.sets.clone(), k.generation.seq)).ok()
}

/// What the rows `changed`, whose heads are `heads`, say of themselves, as far as it tells
/// which kept readings they touch ([`crate::ask::touches`]). `None` where that cannot be told,
/// or costs more than the readings are worth: one of them is not held any more or is no row,
/// they are many, or too much lies behind them.
async fn change_of<D>(
    dir: &D,
    base: &Kept,
    changed: &[RowId],
    heads: &BTreeMap<RowId, RowHead>,
) -> Result<Option<Change>, Error>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::counters::{bump, SEAT_ENDS_FAR, SEAT_ENDS_GONE, SEAT_ENDS_MANY};
    /// Past this many the readings are made again.
    const MANY: usize = 256;
    /// And past this many rows behind the changed ones.
    const BEHIND: usize = 8_192;
    if changed.len() > MANY {
        bump(&SEAT_ENDS_MANY);
        return Ok(None);
    }
    let (record, revocation) = (family_id("key:record"), family_id("key:revocation"));
    let mut c = Change {
        ids: changed.iter().copied().collect(),
        ..Change::default()
    };
    for id in changed {
        let Some(h) = heads.get(id) else {
            bump(&SEAT_ENDS_GONE);
            return Ok(None);
        };
        c.about.insert((h.family.clone(), h.sub.clone()));
        c.names.extend(&h.names);
        c.signers.extend(h.keys.iter().cloned());
        if let Some(author) = &h.author {
            c.authored.insert((h.family.clone(), author.clone()));
        }
        if h.family == record || h.family == revocation || is_occurrence_family(&h.family) {
            c.keys.insert(h.sub.clone());
            c.keys.extend(
                h.identity_key_id
                    .iter()
                    .chain(&h.occurrence_key_id)
                    .cloned(),
            );
        }
        if h.family == record {
            c.targets.extend(&h.targets);
        }
        let addressed = crate::federation::edition2::store::has_addresses(&h.family);
        if !addressed && !crate::ask::seats::names_groups(&h.family) {
            continue;
        }
        // Every statement of a row states the same payload.
        let held = dir.edition2_voices(id).await?;
        let Some((_, payload)) = held.first().and_then(|st| statement_parts(st)) else {
            return Ok(None);
        };
        if addressed {
            let row = held.first().and_then(|st| decode_statement(st).ok());
            let at = row
                .as_ref()
                .and_then(crate::federation::edition2::store::address_of);
            c.addresses.extend(at.map(|at| (h.family.clone(), at)));
        }
        if !crate::ask::seats::names_groups(&h.family) {
            continue;
        }
        c.groups
            .extend(crate::ask::seats::groups_named_by(&payload));
        c.rooms
            .extend(crate::federation::edition2::index_reads::room_of(
                &h.family, &payload,
            ));
    }
    let families: Vec<String> = crate::ask::seats::seat_families().iter().cloned().collect();
    let over = dir
        .edition2_rows_where(&RowSelector::OverIn(changed.to_vec(), families.clone()))
        .await?;
    if over.is_empty() {
        return Ok(Some(c));
    }
    if over.len() > MANY {
        c.over.extend(families);
    } else {
        let known = |id: &RowId| base.heads.get(id);
        let unknown: Vec<RowId> = over
            .iter()
            .filter(|i| known(i).is_none())
            .copied()
            .collect();
        c.over
            .extend(over.iter().filter_map(known).map(|h| h.family.clone()));
        if !unknown.is_empty() {
            let read = dir.edition2_row_heads(&unknown).await?;
            c.over.extend(read.into_values().map(|h| h.family));
        }
    }
    match dir.edition2_rows_behind(changed, BEHIND).await? {
        Some(behind) => c.behind = behind,
        None => {
            bump(&SEAT_ENDS_FAR);
            return Ok(None);
        }
    }
    Ok(Some(c))
}

/// [`FederationDirectory::edition2_rows_behind`] by the heads of each step.
///
/// # Errors
/// A read failure.
pub(crate) async fn walk_behind<D>(
    dir: &D,
    ids: &[RowId],
    most: usize,
) -> Result<Option<BTreeSet<RowId>>, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: BTreeSet<RowId> = ids.iter().copied().collect();
    let mut step = ids.to_vec();
    while !step.is_empty() {
        let mut next = Vec::new();
        for h in dir.edition2_row_heads(&step).await?.values() {
            next.extend(h.names.iter().filter(|n| out.insert(**n)));
        }
        if out.len() > most {
            return Ok(None);
        }
        step = next;
    }
    Ok(Some(out))
}

/// Test support: what a reading is noted for that asks `dir` itself and not through a door of
/// this module: `[a read nobody describes is good for one state, a fact is a fact, the rows of
/// an author are that and no more]`.
///
/// # Errors
/// A read failure.
#[doc(hidden)]
#[cfg(any(test, feature = "test-anchor"))]
pub async fn the_store_notes_what_it_is_asked<D>(dir: &D) -> Result<[bool; 3], Error>
where
    D: FederationDirectory + ?Sized,
{
    let (r, unsaid) = noting(dir.edition2_rows_of_key("k", None, 1)).await;
    r?;
    let (r, fact) = noting(dir.purge_tombstoned("attestation", "00")).await;
    r?;
    let (r, author) = noting(dir.edition2_rows_authored_in_family("f", "a")).await;
    r?;
    let only = Reads {
        authored: BTreeSet::from([("f".to_owned(), "a".to_owned())]),
        ..Reads::default()
    };
    Ok([unsaid.wide, fact.facts && !fact.wide, author == only])
}

/// Test support: every row held now that answers a question touches a reading that asked it,
/// were that row the change; and so does each row between the rows over one and that one.
/// `Err` names the first that does not. Returns how many were looked at.
///
/// # Errors
/// The question and the row.
#[doc(hidden)]
#[cfg(any(test, feature = "test-anchor"))]
pub async fn answers_touch_their_questions<D>(dir: &D) -> Result<usize, String>
where
    D: FederationDirectory + ?Sized,
{
    async fn asked<F, T>(f: F) -> Result<(T, Reads), String>
    where
        F: std::future::Future<Output = Result<T, Error>>,
    {
        let (out, reads) = noting(f).await;
        Ok((out.map_err(|e| format!("{e:?}"))?, reads))
    }
    let say = |e: &dyn std::fmt::Debug| format!("{e:?}");
    let base = Scan::kept(dir).await.map_err(|e| say(&e))?;
    let base = base.ok_or("no generation")?;
    let scan = Scan::of(dir).await.map_err(|e| say(&e))?;
    let ids: Vec<RowId> = scan.rows.keys().copied().collect();
    let heads = dir.edition2_row_heads(&ids).await.map_err(|e| say(&e))?;
    let mut changes: BTreeMap<RowId, Change> = BTreeMap::new();
    for id in &ids {
        let c = change_of(dir, &base, &[*id], &heads).await;
        let c = c.map_err(|e| say(&e))?;
        changes.insert(*id, c.ok_or(format!("nothing is told of {id:?}"))?);
        // The store's one query, and the walk by heads.
        let asked = dir.edition2_rows_behind(&[*id], ids.len() * 9).await;
        let walked = walk_behind(dir, &[*id], ids.len() * 9).await;
        if asked.map_err(|e| say(&e))? != walked.map_err(|e| say(&e))? {
            return Err(format!("behind {id:?} the store finds other rows"));
        }
    }
    let seat: Vec<String> = crate::ask::seats::seat_families().iter().cloned().collect();
    let mut found: Vec<(String, Reads, BTreeSet<RowId>)> = Vec::new();
    let mut selectors: Vec<RowSelector> = Vec::new();
    let mut about: BTreeSet<(String, String)> = BTreeSet::new();
    let mut groups: BTreeMap<String, BTreeSet<RowId>> = BTreeMap::new();
    for (id, r) in &scan.rows {
        about.insert((r.family.clone(), r.sub.clone()));
        selectors.push(RowSelector::TargetedByRecord(*id));
        selectors.push(RowSelector::OverIn(vec![*id], seat.clone()));
        selectors.push(RowSelector::Naming(*id));
        selectors.push(RowSelector::Sub(r.sub.clone()));
        selectors.extend(r.keys.iter().cloned().map(RowSelector::Signer));
        if let Some(author) = &r.author {
            let asked_of = dir.edition2_rows_authored_in_family(&r.family, author);
            let (rows, reads) = noting(asked_of).await;
            let rows = rows.map_err(|e| say(&e))?;
            let what = format!("{} by {author}", r.family);
            found.push((what, reads, rows.into_iter().collect()));
        }
        for (family, at) in &changes[id].addresses {
            let (rows, reads) = asked(rows_at_address(dir, family, at)).await?;
            found.push((
                format!("{family} at {at}"),
                reads,
                rows.into_iter().collect(),
            ));
        }
        selectors.extend(r.room.map(RowSelector::RoomRoster));
        for k in [
            Some(&r.sub),
            r.identity_key_id.as_ref(),
            r.occurrence_key_id.as_ref(),
        ] {
            for k in k.into_iter().cloned() {
                selectors.push(RowSelector::LaneRows(k.clone()));
                selectors.push(RowSelector::OccurrenceKey(k));
            }
        }
        if crate::ask::seats::names_groups(&r.family) {
            let held = dir.edition2_voices(id).await.map_err(|e| say(&e))?;
            let (_, payload) = statement_parts(&held[0]).ok_or("a payload")?;
            for g in crate::ask::seats::groups_named_by(&payload) {
                groups.entry(g).or_default().insert(*id);
            }
        }
    }
    for s in selectors {
        let (rows, reads) = asked(select(dir, &s)).await?;
        found.push((say(&s), reads, rows));
    }
    for (f, k) in &about {
        let (rows, reads) = asked(rows_about_in_family(dir, f, k)).await?;
        found.push((format!("{f} about {k}"), reads, rows.into_iter().collect()));
        let (rows, reads) = asked(rows_by_family(dir, f)).await?;
        found.push((
            format!("the rows of {f}"),
            reads,
            rows.into_iter().collect(),
        ));
    }
    for (g, rows) in groups {
        let one = BTreeSet::from([g.clone()]);
        let family = seat.iter().find(|f| crate::ask::seats::names_groups(f));
        let family = family.ok_or("a family that names groups")?;
        let (_, reads) = asked(rows_of_groups(dir, family, &one)).await?;
        found.push((format!("the rows that name {g}"), reads, rows));
    }
    let mut looked = 0;
    let mut touch = |what: &str, reads: &Reads, id: &RowId| {
        looked += 1;
        if reads.wide || changes[id].touches(reads) {
            return Ok(());
        }
        Err(format!("{id:?} answers and does not touch: {what}"))
    };
    for (what, reads, rows) in &found {
        for id in rows {
            touch(what, reads, id)?;
        }
    }
    // A row over one of the seat law's, and between it and a row it stands on.
    for s in &ids {
        let q = RowSelector::OverIn(vec![*s], seat.clone());
        let (_, reads) = asked(select(dir, &q)).await?;
        for c in scan.descendants(&BTreeSet::from([*s])) {
            if !changes[&c].over.is_empty() {
                touch(
                    "the rows of the seat law over one, by a row between",
                    &reads,
                    &c,
                )?;
            }
        }
    }
    Ok(looked)
}

/// [`load_row`], read from the directory.
///
/// The flag is whether the answer may be kept by the kept state: false for
/// [`Loaded::Unproven`] and for a row presented from only some of its
/// held statements.
async fn read_row<D>(dir: &D, row_id: &RowId) -> Result<(Loaded, bool), Error>
where
    D: FederationDirectory + ?Sized,
{
    crate::ask::counters::bump(&crate::ask::counters::ROWS_READ);
    let held = dir.edition2_voices(row_id).await?;
    if held.is_empty() {
        return Ok((Loaded::Absent, true));
    }
    let mut voices = Vec::with_capacity(held.len());
    let mut objects = 0usize;
    for bytes in &held {
        match kind_of(bytes) {
            Kind::Unreadable => {
                return Err(Error::Undecodable {
                    row: *row_id,
                    why: "not_cose_sign1",
                })
            }
            Kind::Object => objects += 1,
            Kind::Row => {
                // v62.5.1 — the row id is the decode's own: it was hashed a
                // second time here for every voice of every row loaded.
                let v = decode_statement(bytes)
                    .map_err(|why| Error::Undecodable { row: *row_id, why })?;
                if v.row_id != *row_id {
                    return Err(Error::Undecodable {
                        row: *row_id,
                        why: "held under another row's id, or its headers do not read",
                    });
                }
                voices.push(v);
            }
        }
    }
    if objects > 0 && !voices.is_empty() {
        return Err(Error::Undecodable {
            row: *row_id,
            why: "a row id also holds a non-row statement",
        });
    }
    if voices.is_empty() {
        let mut names = BTreeSet::new();
        for b in &held {
            names.extend(names_of_bytes(b).ok_or(Error::Undecodable {
                row: *row_id,
                why: "refs",
            })?);
        }
        return Ok((
            Loaded::Object {
                names,
                statements: statement_ids(&held, row_id)?,
            },
            true,
        ));
    }
    // v62.8.0 (CC 2.6.1.7, 2.6.1.8 step 8) — a row is presented from its
    // PROVEN statements. An unproven one stays stored and is no voice.
    let all_voices = voices.len();
    let mut proven: Vec<AdmittedRow> = Vec::with_capacity(all_voices);
    let state = proof_state(dir).await;
    // v63.11.0 — one that is proven by what is held now and no longer is as one that is not
    // proven yet: a row that comes can take it away, and nothing in the change log names this one.
    let mut for_now = false;
    for v in voices {
        match crate::ask::voice_gate::proof_of(dir, state.as_deref(), &v).await? {
            Proof::Holds => proven.push(v),
            Proof::HoldsForNow => {
                for_now = true;
                proven.push(v);
            }
            Proof::No => {}
        }
    }
    let partial = proven.len() != all_voices;
    if proven.is_empty() {
        return Ok((
            Loaded::Unproven {
                statements: statement_ids(&held, row_id)?,
            },
            false,
        ));
    }
    let voices = proven;
    let first_held = first_held_of(dir, row_id, &voices).await?;
    let loaded = match PRow::from_voices(&voices, &first_held) {
        Ok(p) => Loaded::Row(Box::new(p)),
        Err(error) => {
            // A voice held and not proven is the reason a binding lacks a
            // voice; the wait says so.
            let error = match error {
                PresentError::Incomplete if partial => PresentError::VoiceUnproven,
                e => e,
            };
            let mut names = BTreeSet::new();
            for v in &voices {
                names.extend(
                    v.names
                        .iter()
                        .filter(|n| is_past_name(&v.family, &n.role))
                        .map(|n| n.row),
                );
                names.extend(attached_digest(&v.payload));
            }
            Loaded::NotPresentable {
                error,
                names,
                statements: voices.iter().map(|v| v.statement_id).collect(),
            }
        }
    };
    Ok((loaded, !partial && !for_now))
}

/// v62.8.0 -- of `ids`, those that are a row yet: not [`Loaded::Unproven`] and
/// not held only as a voice whose author, or for a founding record whose
/// listed members, have stated nothing here
/// ([`crate::present::PresentError::is_no_row_yet`]).
///
/// A reader that collects row ids by a SELECTOR (a scan by family, an index
/// by `sub`, the rows naming X) must not hand the seat lane a row no
/// statement proves, nor a proven voice whose author has said nothing (a key
/// with a record of its own can sign a row naming a victim's row with the
/// payload `author` set to someone else): it is no row yet, is no part of the
/// reading, and does not make it wait. An id the CALLER passed by id still
/// waits on it, so a caller keeps its own ids out of this filter. Loads are
/// kept per generation, so this is cheap.
///
/// # Errors
/// As [`load_row`], at the first id that fails.
pub(crate) async fn drop_unproven<D>(
    dir: &D,
    ids: impl IntoIterator<Item = RowId>,
) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut kept = Vec::new();
    for id in ids {
        let no_row_yet = match load_row(dir, &id).await? {
            Loaded::Unproven { .. } => true,
            Loaded::NotPresentable { error, .. } => error.is_no_row_yet(),
            _ => false,
        };
        if !no_row_yet {
            kept.push(id);
        }
    }
    Ok(kept)
}

/// [`load_row`] for each id, in the order given (an id given twice loads
/// twice).
///
/// # Errors
/// As [`load_row`], at the first id that fails.
pub async fn load_rows<D>(dir: &D, ids: &[RowId]) -> Result<Vec<(RowId, Loaded)>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push((*id, load_row(dir, id).await?));
    }
    Ok(out)
}

/// v62.8.0 — whether a family id is one an occurrence's cited build row is in
/// (a build manifest, its locale sub-manifest, or an agent's approval).
#[must_use]
pub fn is_build_family(family: &str) -> bool {
    family.starts_with("provenance:build_manifest") || family.starts_with("agent_files:build")
}

// ---- THE PAST ---------------------------------------------------------------

/// A row and everything it names, transitively.
#[derive(Clone, Debug, Default)]
pub struct Past {
    /// Every named row that is held and presentable, with the row itself.
    pub rows: BTreeMap<RowId, PRow>,
    /// Named ids with no held statement.
    pub lacks: BTreeSet<RowId>,
    /// Named ids held as a signed object that is not a row.
    pub objects: BTreeSet<RowId>,
    /// Held, named, and not presentable. Their names ARE followed (a wire
    /// fact of the payload).
    pub not_presentable: Vec<(RowId, PresentError)>,
    /// Every statement id held under each held id (row, not presentable, or
    /// object).
    pub statements: BTreeMap<RowId, BTreeSet<[u8; 32]>>,
}

/// What is missing from a gathered set. Returned by `complete`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incomplete {
    /// Ids that are not held.
    pub lacks: Vec<RowId>,
    /// Ids that are held and not presentable, with why.
    pub not_presentable: Vec<(RowId, PresentError)>,
}

fn incomplete(lacks: &BTreeSet<RowId>, np: &[(RowId, PresentError)]) -> Result<(), Incomplete> {
    if lacks.is_empty() && np.is_empty() {
        return Ok(());
    }
    Err(Incomplete {
        lacks: lacks.iter().copied().collect(),
        not_presentable: np.to_vec(),
    })
}

impl Past {
    /// `Ok` only when nothing is lacking or not presentable. A caller MUST
    /// pass this before asking the rule crate anything over this past: a row
    /// left out is not an error the crate can see, the answer is then over
    /// fewer rows. (Objects are held, and are not a gap.)
    ///
    /// # Errors
    /// [`Incomplete`], naming the rows.
    pub fn complete(&self) -> Result<(), Incomplete> {
        incomplete(&self.lacks, &self.not_presentable)
    }
}

fn follow(names: &BTreeSet<RowId>, seen: &mut BTreeSet<RowId>, queue: &mut VecDeque<RowId>) {
    for n in names {
        if seen.insert(*n) {
            queue.push_back(*n);
        }
    }
}

/// The causal past of `row_id`: the row and every row it names, transitively,
/// breadth first. At most `limit` held rows (presented or not); more is
/// [`Error::PastLimit`], never a truncation.
///
/// # Errors
/// [`Error::PastLimit`], and those of [`load_row`].
pub async fn past_of<D>(dir: &D, row_id: &RowId, limit: usize) -> Result<Past, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut past = Past::default();
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    let mut queue: VecDeque<RowId> = VecDeque::new();
    seen.insert(*row_id);
    queue.push_back(*row_id);
    while let Some(id) = queue.pop_front() {
        match load_row(dir, &id).await? {
            Loaded::Row(p) => {
                follow(&p.names.iter().copied().collect(), &mut seen, &mut queue);
                past.rows.insert(id, *p);
            }
            // v62.8.0 — a row nobody has proven is named and not a voice: as
            // an unheld row, the past lacks it.
            Loaded::Absent | Loaded::Unproven { .. } => {
                past.lacks.insert(id);
            }
            Loaded::Object { names, statements } => {
                follow(&names, &mut seen, &mut queue);
                past.statements.insert(id, statements);
                past.objects.insert(id);
            }
            Loaded::NotPresentable {
                error,
                names,
                statements,
            } => {
                follow(&names, &mut seen, &mut queue);
                past.statements.insert(id, statements);
                past.not_presentable.push((id, error));
            }
        }
        if past.rows.len() + past.not_presentable.len() + past.objects.len() > limit {
            return Err(Error::PastLimit { limit });
        }
    }
    Ok(past)
}

// ---- GATHERING --------------------------------------------------------------

/// What a row is, read off its stored statements; no [`PRow`] is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanRow {
    /// The family id, as written.
    pub family: String,
    /// The CWT `sub`.
    pub sub: String,
    /// The payload's `author`.
    pub author: Option<String>,
    /// Every row id the payload names (refs, and `attached_head_digest`).
    pub names: BTreeSet<RowId>,
    /// v63.7.0 — of `names`, the rows that are no part of its past
    /// ([`is_past_name`]).
    pub no_past: BTreeSet<RowId>,
    /// The identity reference of each signing key held.
    pub keys: BTreeSet<Key>,
    /// Each held statement id.
    pub statements: BTreeSet<[u8; 32]>,
    /// The payload's `identity_key_id`.
    pub identity_key_id: Option<String>,
    /// The payload's `occurrence_key_id`.
    pub occurrence_key_id: Option<String>,
    /// The rows named under `refs.target`.
    pub targets: BTreeSet<RowId>,
    /// v62.5.1 — the `destination_hash` bytes the payload's
    /// `transport_destination` states, as written (a route row's address;
    /// 16 bytes where well-formed). `Some` and empty where the payload has a
    /// `transport_destination` whose hash does not read as bytes; `None`
    /// where it has none. A selector only: [`crate::ask::route::route_of`]
    /// reads the route.
    pub destination_hash: Option<Vec<u8>>,
    /// v63.7.0 — the group id a membership record states
    /// ([`crate::federation::edition2::index_reads::room_of`]).
    pub room: Option<[u8; 32]>,
}

impl ScanRow {
    /// Whether this row may state a route at `destination`: its stated hash
    /// is that one, or does not read (and so cannot be ruled out).
    #[must_use]
    pub fn may_be_at(&self, destination: &[u8; 16]) -> bool {
        self.destination_hash
            .as_ref()
            .is_some_and(|d| d.len() != 16 || d.as_slice() == destination)
    }
}

/// v62.5.1 — **what is kept of one store between two changes**: the
/// generation it was read at (for the change log), the rows loaded so far
/// ([`RowCache`]) and the heads read so far ([`HeadCache`]), both carried
/// from one generation to the next while the log names what changed.
///
/// v62.7.0 (CIRISPersist#1330) — it holds NO per-row structure of its own:
/// the seat and audience lookups read the store's indexes
/// ([`FederationDirectory::edition2_rows_where`]), and the two caches are
/// bounded by a byte budget each. The whole-store [`Scan`] is built, on the
/// first asker that needs one, in `scan`; the seat lane and the audience
/// never ask.
#[derive(Debug)]
pub struct Kept {
    generation: crate::federation::edition2::store::Generation,
    rows: Arc<RowCache>,
    heads: Arc<HeadCache>,
    /// v62.8.0 — what each occurrence that cites its build was judged.
    verdicts: Arc<Verdicts>,
    scan: tokio::sync::OnceCell<Arc<Scan>>,
    /// v62.8.0 — the statement ids proven a voice of their `iss`
    /// ([`crate::ask::voice_gate`]), carried across generations of this store.
    proven: Arc<ProofSet>,
    /// v63.4.0 — proven since the store was last told (V317): written at the
    /// end of a read door, or [`PROOFS_BATCH`] at a time.
    proven_new: Arc<std::sync::Mutex<Vec<[u8; 32]>>>,
    /// v62.8.0 — the statement ids read unproven AT this generation.
    unproven: ProofSet,
    /// v63.11.0 — the statement ids proven by what is held AT this generation, and no longer
    /// ([`crate::ask::admit::Proof::HoldsForNow`]).
    proven_for_now: ProofSet,
    /// v63.4.0 — the ROW ids found to state that they are for everyone
    /// (`ask::list_owed`). What a row states never changes, so this is carried
    /// across generations.
    for_everyone: Arc<ProofSet>,
    /// v63.11.0 — the ROW ids with all that is behind them held
    /// (`seats::behind::all_behind_is_held`). A row that is held stays so, or leaves its kept set,
    /// so this is carried across the generations of one store.
    past_is_held: Arc<ProofSet>,
    /// v63.11.0 — of ROW ids of which that is not so, a row behind them that was not held.
    gaps: Arc<std::sync::Mutex<std::collections::HashMap<RowId, RowId>>>,
    /// v63.6.1 (CIRISServer#1143) — what a lane built over the rows of THIS
    /// generation and is asked for again: never carried to another. The
    /// [`MADE_MAX`] last asked for, the newest last.
    made: std::sync::Mutex<Vec<Made>>,
    /// v63.8.0 — the answers of [`answered`], by question, AT this generation.
    answers: std::sync::Mutex<BTreeMap<String, Answer>>,
    /// v63.9.0 — the seat readings, carried over every change that can change none of them.
    sets: Arc<crate::ask::seats::KeptSets>,
}

/// A lane's key and what it built.
type Made = ([u8; 32], Arc<dyn std::any::Any + Send + Sync>);

/// The most a generation keeps in [`Kept::made`]: each may hold a room's rows.
const MADE_MAX: usize = 4;

/// What was built under `key` over the store as this read door sees it
/// ([`held`]). `None` outside one.
pub(crate) fn made_here<T: Send + Sync + 'static>(key: &[u8; 32]) -> Option<Arc<T>> {
    // What went into it is not said again.
    note(|n| n.wide = true);
    HELD.try_with(|k| {
        let mut made = k
            .made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let i = made.iter().position(|(m, _)| m == key)?;
        let one = made.remove(i);
        let got = one.1.clone();
        made.push(one);
        got.downcast::<T>().ok()
    })
    .ok()
    .flatten()
}

/// Keep `v` under `key` for the rest of this generation. `key` must spell out
/// everything `v` was built from beside the store.
pub(crate) fn make_here<T: Send + Sync + 'static>(key: [u8; 32], v: &Arc<T>) {
    let _ = HELD.try_with(|k| {
        let mut made = k
            .made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        made.retain(|(m, _)| *m != key);
        if made.len() >= MADE_MAX {
            made.remove(0);
        }
        made.push((key, v.clone()));
    });
}

/// v63.8.0 — an answer kept by [`answered`].
type Answer = (Arc<dyn std::any::Any + Send + Sync>, Arc<Reads>);

/// v63.8.0 — what [`answered`] runs for an answer it has not kept.
pub(crate) type Asked<'a, T, E> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, E>> + Send + 'a>>;

/// v63.9.0 — the future `f` makes, on the heap from the start: the caller's frame holds a
/// pointer to it. A long reading that awaits its steps in line has a place for each of them
/// in one frame, in a debug build 147 KB for a gather, of the 2 MiB a thread has.
#[inline(never)]
pub(crate) fn apart<'a, T, F>(
    f: impl FnOnce() -> F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>
where
    F: std::future::Future<Output = T> + Send + 'a,
{
    Box::pin(f())
}

/// The most answers one generation keeps; past it they are asked again.
const ANSWERS_MAX: usize = 4_096;

/// v63.8.0 — **the answer to `question`, kept until the store changes**: the
/// one read at this generation, else `ask`'s. `question` spells out everything
/// `ask` reads beside the rows held, and `ask` reads no clock and no reader.
/// Nothing is kept of a failure, nor for a directory that keeps no generation.
/// No lock is held while `ask` runs. Its future is boxed: the readings that
/// keep an answer are asked from inside each other.
pub(crate) async fn answered<'a, D, T, E>(
    dir: &D,
    question: String,
    ask: impl FnOnce() -> Asked<'a, T, E> + Send,
) -> Result<Arc<T>, E>
where
    D: FederationDirectory + ?Sized,
    T: Send + Sync + 'static,
{
    let Some(kept) = proof_state(dir).await else {
        return ask().await.map(Arc::new);
    };
    let answers = || {
        kept.answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let known = answers().get(&question).cloned();
    if let Some((v, reads)) = known {
        if let Ok(v) = v.downcast::<T>() {
            // Who asks second rests on what the first one asked.
            note(|n| n.add(&reads));
            return Ok(v);
        }
    }
    let (v, reads) = noting(ask()).await;
    let v = Arc::new(v?);
    let mut a = answers();
    if a.len() >= ANSWERS_MAX {
        a.clear();
    }
    a.insert(question, (v.clone(), Arc::new(reads)));
    Ok(v)
}

/// How many proofs are written to the store in one go.
pub(crate) const PROOFS_BATCH: usize = 256;

/// v62.8.0 — a bounded set of statement ids; past [`PROOFS_MAX`] it is
/// emptied and the proofs are run again as they are asked.
type ProofSet = std::sync::Mutex<std::collections::HashSet<[u8; 32]>>;

/// The most statement ids a [`ProofSet`] holds.
const PROOFS_MAX: usize = 262_144;

fn proof_set_has(set: &ProofSet, id: &[u8; 32]) -> bool {
    set.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(id)
}

/// v63.4.0 — was `id` found to state that it is for everyone, by a read of
/// this store under a read door ([`held`])? `false`: not known.
pub(crate) fn known_for_everyone(id: &RowId) -> bool {
    HELD.try_with(|k| proof_set_has(&k.for_everyone, &id.0))
        .unwrap_or(false)
}

/// Remember that `id` states that it is for everyone ([`known_for_everyone`]).
pub(crate) fn note_for_everyone(id: &RowId) {
    let _ = HELD.try_with(|k| proof_set_put(&k.for_everyone, id.0));
}

fn proof_set_put(set: &ProofSet, id: [u8; 32]) {
    let mut s = set
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if s.len() >= PROOFS_MAX {
        s.clear();
    }
    s.insert(id);
}

/// v62.8.0 — the kept state a voice proof is remembered in: the one this
/// read runs under ([`held`]), else the store's own at its generation now
/// (one generation read). `None` for a directory that keeps no generation:
/// its proofs are run each time.
pub(crate) async fn proof_state<D>(dir: &D) -> Option<Arc<Kept>>
where
    D: FederationDirectory + ?Sized,
{
    if let Ok(k) = HELD.try_with(Arc::clone) {
        return Some(k);
    }
    Scan::kept(dir).await.ok().flatten()
}

impl Kept {
    /// v62.8.0 — what is remembered of the proof of `statement_id`: `None`
    /// where it was not asked at this generation.
    pub(crate) fn proof_known(&self, statement_id: &[u8; 32]) -> Option<Proof> {
        if proof_set_has(&self.proven, statement_id) {
            Some(Proof::Holds)
        } else if proof_set_has(&self.proven_for_now, statement_id) {
            Some(Proof::HoldsForNow)
        } else if proof_set_has(&self.unproven, statement_id) {
            Some(Proof::No)
        } else {
            None
        }
    }

    /// v63.11.0 — whether all that is behind the row `id` is known to be held.
    pub(crate) fn knows_past_of(&self, id: &RowId) -> bool {
        proof_set_has(&self.past_is_held, &id.0)
    }

    /// v63.11.0 — remember that all behind these is held.
    pub(crate) fn note_past_of(&self, ids: impl IntoIterator<Item = RowId>) {
        for id in ids {
            proof_set_put(&self.past_is_held, id.0);
        }
    }

    /// v63.11.0 — a row behind `id` that was not held when that was last looked at.
    pub(crate) fn gap_behind(&self, id: &RowId) -> Option<RowId> {
        let gaps = self.gaps.lock();
        let gaps = gaps.unwrap_or_else(std::sync::PoisonError::into_inner);
        gaps.get(id).copied()
    }

    /// v63.11.0 — remember that `gap` is behind `id` and not held.
    pub(crate) fn note_gap(&self, id: &RowId, gap: &RowId) {
        let gaps = self.gaps.lock();
        let mut gaps = gaps.unwrap_or_else(std::sync::PoisonError::into_inner);
        if gaps.len() >= PROOFS_MAX {
            gaps.clear();
        }
        gaps.insert(*id, *gap);
    }

    /// v63.11.0 — remember a proof that holds at this generation.
    pub(crate) fn proof_note_for_now(&self, statement_id: [u8; 32]) {
        proof_set_put(&self.proven_for_now, statement_id);
    }

    /// v62.8.0 — remember a proof's answer.
    pub(crate) fn proof_note(&self, statement_id: [u8; 32], proven: bool) {
        if proven {
            proof_set_put(&self.proven, statement_id);
            self.proven_new
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(statement_id);
        } else {
            proof_set_put(&self.unproven, statement_id);
        }
    }

    /// v63.4.0 — write the proofs run since the last write to the store, where
    /// there are at least `at_least`. A store that cannot be written keeps
    /// answering: the proofs are run again after the next start.
    pub(crate) async fn proofs_write<D>(&self, dir: &D, at_least: usize)
    where
        D: FederationDirectory + ?Sized,
    {
        let new = {
            let mut n = self
                .proven_new
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if n.is_empty() || n.len() < at_least {
                return;
            }
            std::mem::take(&mut *n)
        };
        match dir
            .note_voice_proofs(&new, crate::ask::voice_gate::PROOF_RULES)
            .await
        {
            Ok(()) | Err(crate::federation::Error::Unsupported { .. }) => {}
            Err(e) => tracing::warn!(error = %e, proofs = new.len(), "voice proofs were not kept"),
        }
    }
}

/// v62.8.0 — the verdicts on occurrences that cite their build
/// ([`crate::ask::claim_build::occurrence_counts`]): `true` counts, `false`
/// concludes nothing. A verdict is a function of the occurrence's own past,
/// so it stays until a row of a build family is admitted (a slot peer may
/// equivocate); a wait is never kept. `floor` is the generation from which
/// a verdict may be put (a reader of an older generation cannot put one
/// back after a clear).
#[derive(Debug, Default)]
pub(crate) struct Verdicts {
    map: std::sync::Mutex<(BTreeMap<RowId, bool>, u64)>,
}

impl Verdicts {
    fn clear(&self, floor: u64) {
        let mut g = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.0.clear();
        g.1 = g.1.max(floor);
    }

    /// v62.9.0 — no reader of a generation before `floor` may put a verdict:
    /// raised at EVERY change, cleared or not. Raised only on a clear, an
    /// empty cache took no floor, and a reader that began before a key-plane
    /// change put back a verdict judged without it, kept for the process.
    fn raise_floor(&self, floor: u64) {
        let mut g = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.1 = g.1.max(floor);
    }

    fn is_empty(&self) -> bool {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .is_empty()
    }
}

/// The kept verdict on `occurrence`, under a read door's kept state.
pub(crate) fn kept_verdict(occurrence: &RowId) -> Option<bool> {
    // What it was judged by is not said again.
    note(|n| n.wide = true);
    HELD.try_with(|k| {
        k.verdicts
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .get(occurrence)
            .copied()
    })
    .ok()
    .flatten()
}

/// Keep a verdict under the read door's kept state (none: nothing kept).
pub(crate) fn keep_verdict(occurrence: RowId, counts: bool) {
    let _ = HELD.try_with(|k| {
        let mut g = k
            .verdicts
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if k.generation.seq >= g.1 {
            g.0.insert(occurrence, counts);
        }
    });
}

/// v62.6.1 (CIRISPersist#1330) — the bytes a [`RowCache`] holds at most
/// (an estimate: see [`estimate`]). Past it the least recently used entries
/// go. It was a count (32,768) at which every entry was dropped at once,
/// which on a store larger than the cap reloaded everything on a cycle.
const ROW_CACHE_BUDGET: usize = 64 << 20;

/// v62.7.0 — the bytes a [`HeadCache`] holds at most (an estimate, by
/// [`RowHead::weight`]).
const HEAD_CACHE_BUDGET: usize = 16 << 20;

/// v62.7.0 — the changed rows a cache remembers by name. Past it the oldest
/// are forgotten, and every entry read before the newest forgotten change
/// answers no more (a re-read, never a stale answer).
const CHANGES_MAX: usize = 4_096;

/// An estimate of what a loaded row holds in memory: its payload's encoding
/// and a fixed allowance per voice and per entry. A gauge and an eviction
/// weight, not a measurement.
fn estimate(row: &Loaded) -> usize {
    const ENTRY: usize = 512;
    const VOICE: usize = 256;
    match row {
        Loaded::Row(p) => {
            ENTRY + VOICE * p.voices.len() + p.payload.as_ref().map_or(0, |v| cde::encode(v).len())
        }
        Loaded::NotPresentable {
            names, statements, ..
        }
        | Loaded::Object { names, statements } => ENTRY + 32 * (names.len() + statements.len()),
        Loaded::Absent => ENTRY,
        Loaded::Unproven { statements } => ENTRY + 32 * statements.len(),
    }
}

/// What a cache weighs an entry at.
trait Weigh {
    fn weigh(&self) -> usize;
}

impl Weigh for Loaded {
    fn weigh(&self) -> usize {
        estimate(self)
    }
}

impl Weigh for Arc<RowHead> {
    fn weigh(&self) -> usize {
        self.weight()
    }
}

/// One cached value: the generation count that read it, the value, its
/// weight, and when it was last used.
#[derive(Debug)]
struct Cached<V> {
    at: u64,
    value: V,
    bytes: usize,
    used: u64,
}

/// The values read, least recently used first out once the budget is passed.
#[derive(Debug)]
struct Lru<V> {
    entries: BTreeMap<RowId, Cached<V>>,
    /// Use tick → row: the eviction order.
    order: BTreeMap<u64, RowId>,
    tick: u64,
    bytes: usize,
}

impl<V> Default for Lru<V> {
    fn default() -> Self {
        Lru {
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            bytes: 0,
        }
    }
}

impl<V> Lru<V> {
    fn touch(&mut self, id: &RowId) {
        self.tick += 1;
        let tick = self.tick;
        if let Some(c) = self.entries.get_mut(id) {
            self.order.remove(&c.used);
            c.used = tick;
            self.order.insert(tick, *id);
        }
    }

    fn take(&mut self, id: &RowId) {
        if let Some(c) = self.entries.remove(id) {
            self.order.remove(&c.used);
            self.bytes -= c.bytes;
        }
    }
}

/// The gauges and the eviction count one cache reports.
#[derive(Clone, Copy, Debug)]
struct Gauges {
    bytes: &'static std::sync::atomic::AtomicU64,
    rows: &'static std::sync::atomic::AtomicU64,
    evicted: &'static std::sync::atomic::AtomicU64,
}

/// The rows a cache knows changed, each with the count at which a later
/// generation learned of the change; and the floor under which the
/// forgotten ones left it.
#[derive(Debug, Default)]
struct Changes {
    at: BTreeMap<RowId, u64>,
    floor: u64,
}

/// Values kept per row id, each with the generation count of the [`Kept`]
/// that read it, and for each changed row the count at which a later
/// generation learned of the change. An entry answers only if it was read at
/// or after the last change known of its row. A read tagged `s` was made
/// after generation `s` was read, so it holds every change up to `s`; a
/// change after `s` is recorded with a greater count when the kept state
/// advances past it, and the entry then no longer answers.
///
/// v62.7.0 (CIRISPersist#1330) — both parts are bounded: the values by a byte
/// budget (least recently used out), the changes by [`CHANGES_MAX`] (the
/// oldest forgotten, with a floor under which nothing answers). Before, the
/// record of changes held one entry for every row ever changed.
#[derive(Debug)]
struct Cache<V> {
    loaded: std::sync::Mutex<Lru<V>>,
    changed: std::sync::Mutex<Changes>,
    budget: usize,
    gauges: Gauges,
}

/// The rows [`load_row`] has read.
type RowCache = Cache<Loaded>;

/// v62.7.0 — the heads [`heads`] has read.
type HeadCache = Cache<Arc<RowHead>>;

impl<V: Clone + Weigh> Cache<V> {
    fn new(budget: usize, gauges: Gauges) -> Self {
        Cache {
            loaded: std::sync::Mutex::default(),
            changed: std::sync::Mutex::default(),
            budget,
            gauges,
        }
    }

    fn get(&self, id: &RowId) -> Option<V> {
        let need = {
            let c = self
                .changed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            c.at.get(id).copied().unwrap_or(0).max(c.floor)
        };
        let mut lru = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let value = lru
            .entries
            .get(id)
            .filter(|c| c.at >= need)
            .map(|c| c.value.clone())?;
        lru.touch(id);
        Some(value)
    }

    fn put(&self, id: RowId, at: u64, value: V) {
        let mut lru = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Never replace a later read by an earlier one.
        if lru.entries.get(&id).is_some_and(|c| c.at > at) {
            return;
        }
        lru.take(&id);
        let bytes = value.weigh();
        lru.tick += 1;
        let used = lru.tick;
        lru.entries.insert(
            id,
            Cached {
                at,
                value,
                bytes,
                used,
            },
        );
        lru.order.insert(used, id);
        lru.bytes += bytes;
        while lru.bytes > self.budget {
            let Some((_, oldest)) = lru.order.first_key_value().map(|(t, i)| (*t, *i)) else {
                break;
            };
            lru.take(&oldest);
            crate::ask::counters::bump(self.gauges.evicted);
        }
        crate::ask::counters::set(self.gauges.bytes, lru.bytes);
        crate::ask::counters::set(self.gauges.rows, lru.entries.len());
    }

    fn mark(&self, changed: &[RowId], at: u64) {
        let mut c = self
            .changed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for id in changed {
            c.at.insert(*id, at);
        }
        if c.at.len() > CHANGES_MAX {
            // Forget the older half. An entry read before the newest change
            // forgotten may have missed it, so none of those answers.
            let mut by_count: Vec<(u64, RowId)> = c.at.iter().map(|(i, s)| (*s, *i)).collect();
            by_count.sort_unstable();
            let forget = by_count.len() - CHANGES_MAX / 2;
            for (s, i) in &by_count[..forget] {
                c.at.remove(i);
                c.floor = c.floor.max(*s);
            }
        }
    }
}

/// A fresh cache of loaded rows.
fn new_row_cache() -> Arc<RowCache> {
    use crate::ask::counters as c;
    Arc::new(Cache::new(
        ROW_CACHE_BUDGET,
        Gauges {
            bytes: &c::ROW_CACHE_BYTES,
            rows: &c::ROW_CACHE_ROWS,
            evicted: &c::ROW_CACHE_EVICTED,
        },
    ))
}

/// A fresh cache of heads.
fn new_head_cache() -> Arc<HeadCache> {
    use crate::ask::counters as c;
    Arc::new(Cache::new(
        HEAD_CACHE_BUDGET,
        Gauges {
            bytes: &c::HEAD_CACHE_BYTES,
            rows: &c::HEAD_CACHE_ROWS,
            evicted: &c::HEAD_CACHE_EVICTED,
        },
    ))
}

tokio::task_local! {
    /// The kept state a read door runs under ([`held`]): [`load_row`] reads
    /// through its row cache.
    static HELD: Arc<Kept>;
}

/// The whole scan one read door over a directory that keeps NO generation
/// (the capsule proxy) answers every head and selector from.
type DoorScan = Arc<tokio::sync::OnceCell<Arc<Scan>>>;

tokio::task_local! {
    /// v62.7.0 (review) — a read door over a directory with no generation and
    /// so no index: the first head or selector it asks reads ONE scan, and
    /// every later one is answered from that scan (as before 62.7.0), never
    /// one whole-store read per lookup.
    static DOOR: DoorScan;
}

/// v62.5.1 — **run one read door over the store's kept state**: inside `f`,
/// [`load_row`] answers a row already loaded since that row last changed
/// from memory (no directory read, no hashing, no decode), and keeps what it
/// reads. On the seat nearly all the cost was this per-row path, repeated
/// for every id a peer asked about.
///
/// For a READ door over ONE directory only: `f` sees the store as of the
/// kept generation or later, the contract an `AudienceContext` already has
/// ("valid until the next statement is stored"). A door that writes and
/// reads back must not run under it. Nested calls keep the outer state. A
/// directory that keeps no generation, or a scan that cannot be read, runs
/// `f` as before.
pub async fn held<D, F, T>(dir: &D, f: F) -> T
where
    D: FederationDirectory + ?Sized,
    F: std::future::Future<Output = T>,
{
    if HELD.try_with(|_| ()).is_ok() || DOOR.try_with(|_| ()).is_ok() {
        return f.await;
    }
    match Scan::kept(dir).await {
        Ok(Some(k)) => {
            let out = HELD.scope(k.clone(), f).await;
            k.proofs_write(dir, 1).await;
            out
        }
        // v62.7.0 — no generation: one scan for the door, read on first use.
        Ok(None) => DOOR.scope(DoorScan::default(), f).await,
        Err(_) => f.await,
    }
}

/// [`held`] over a kept state the caller already holds (an
/// `AudienceContext`'s): no generation read.
pub(crate) async fn held_in<F, T>(kept: Option<&Arc<Kept>>, f: F) -> T
where
    F: std::future::Future<Output = T>,
{
    match kept {
        Some(k) => HELD.scope(k.clone(), f).await,
        None if HELD.try_with(|_| ()).is_ok() || DOOR.try_with(|_| ()).is_ok() => f.await,
        None => DOOR.scope(DoorScan::default(), f).await,
    }
}

type SharedScan = Arc<tokio::sync::OnceCell<Arc<Kept>>>;

/// A generation token and the state kept for it.
type KeptOf = ([u8; 16], SharedScan);

/// The scans kept by [`Scan::shared`], newest first, by generation token.
static SHARED_SCANS: std::sync::LazyLock<std::sync::Mutex<Vec<KeptOf>>> =
    std::sync::LazyLock::new(Default::default);

/// Test support: forget every kept state, as a process that has just started
/// has none.
#[doc(hidden)]
pub fn forget_kept_for_tests() {
    SHARED_SCANS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// The most generations [`SHARED_SCANS`] keeps: the present one and the one
/// just passed (an asker still reading it, and the base the next advance
/// starts from), plus the newest finished one where both of those are still
/// being built. v62.6.1 (CIRISPersist#1330): was 8; with every generation
/// a whole-store copy, ten were alive on the canonical. A process with
/// several stores (a test binary, a harness) rebuilds more often; it never
/// answers wrong.
const SHARED_SCANS_MAX: usize = 2;

/// The fewest changed rows past which [`Scan::shared`] may read the whole
/// store again and not advance (it advances up to a quarter of the scan).
const ADVANCE_MAX: usize = 64;

/// Every held row statement, read once, for the callers that need every row
/// (scoring, moderation, claims, MLS, the route reads, the accord set) and as
/// the oracle of the indexed reads. One pass over `edition2_statements_since`
/// pages.
///
/// v62.7.0 (CIRISPersist#1330): the seat lane and the audience no longer read
/// one. Their lookups ([`key_lane`], [`over`], [`past`], [`heads`]) are served
/// by the store's own indexes, and nothing with one entry per held row stays
/// in memory between two of their asks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// One entry per held row id. Read it; do not change it: the lookups
    /// below go through an index derived from it ([`ScanIndex`]).
    ///
    /// v62.6.1 (CIRISPersist#1330) — each entry is shared (`Arc`) between the
    /// generations of a kept scan: an advance copies the map's spine and the
    /// rows that changed, never every row's sets and strings. On the
    /// canonical each advance deep-copied the whole store's index (about
    /// 27 MB per admitted row at 14,300 rows) and ten copies were alive.
    pub rows: BTreeMap<RowId, Arc<ScanRow>>,
    /// v62.6.0 — the reverse indexes of `rows`, kept exact by [`Scan::of`]
    /// and [`Scan::advanced`]. Derived, so it takes part in equality: an
    /// advanced scan equals a whole read only if its indexes do too.
    index: ScanIndex,
}

/// v62.6.0 — **what a lookup needs to find rows without walking all of
/// them**, derived from [`Scan::rows`]. Every entry is a set of row ids; a
/// set left empty is removed, so two scans of the same rows hold equal
/// indexes however they were made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScanIndex {
    /// The rows of each CWT `sub`.
    by_sub: BTreeMap<String, IdSet>,
    /// The rows each signing key (identity reference) has a statement of.
    by_signer: BTreeMap<String, IdSet>,
    /// The rows of each family id.
    by_family: BTreeMap<String, IdSet>,
    /// For each row id, the rows that name it (in any `refs` member, or
    /// `attached_head_digest`).
    named_by: BTreeMap<RowId, IdSet>,
    /// For each row id, the `key:record` rows that name it under
    /// `refs.target` (the only rows whose targets a lane reads).
    targeted_by_record: BTreeMap<RowId, IdSet>,
    /// For each key, the occurrence rows (`identity:occurrence` and its
    /// revocation) whose `identity_key_id` or `occurrence_key_id` is it.
    by_occurrence_key: BTreeMap<String, IdSet>,
}

/// v62.6.1 — one index entry's rows, shared between generations: an
/// advance copies a set only when it changes that set (`Arc::make_mut`).
type IdSet = Arc<BTreeSet<RowId>>;

/// Put `id` under `key` in an index map.
fn index_add<K: Ord>(m: &mut BTreeMap<K, IdSet>, key: K, id: RowId) {
    Arc::make_mut(m.entry(key).or_default()).insert(id);
}

/// Take `id` out from under `key`, dropping the entry if it empties.
fn index_remove<K: Ord>(m: &mut BTreeMap<K, IdSet>, key: &K, id: &RowId) {
    if let Some(set) = m.get_mut(key) {
        Arc::make_mut(set).remove(id);
        if set.is_empty() {
            m.remove(key);
        }
    }
}

/// Whether `family` is one of the occurrence families a key lane reads
/// the key fields of.
fn is_occurrence_family(family: &str) -> bool {
    family == family_id("identity:occurrence")
        || family == family_id("identity:occurrence_revocation")
}

impl ScanIndex {
    fn add(&mut self, id: RowId, r: &ScanRow) {
        index_add(&mut self.by_sub, r.sub.clone(), id);
        index_add(&mut self.by_family, r.family.clone(), id);
        for k in &r.keys {
            index_add(&mut self.by_signer, k.clone(), id);
        }
        for n in &r.names {
            index_add(&mut self.named_by, *n, id);
        }
        if r.family == family_id("key:record") {
            for t in &r.targets {
                index_add(&mut self.targeted_by_record, *t, id);
            }
        }
        if is_occurrence_family(&r.family) {
            for k in r.identity_key_id.iter().chain(&r.occurrence_key_id) {
                index_add(&mut self.by_occurrence_key, k.clone(), id);
            }
        }
    }

    fn remove(&mut self, id: &RowId, r: &ScanRow) {
        index_remove(&mut self.by_sub, &r.sub, id);
        index_remove(&mut self.by_family, &r.family, id);
        for k in &r.keys {
            index_remove(&mut self.by_signer, k, id);
        }
        for n in &r.names {
            index_remove(&mut self.named_by, n, id);
        }
        if r.family == family_id("key:record") {
            for t in &r.targets {
                index_remove(&mut self.targeted_by_record, t, id);
            }
        }
        if is_occurrence_family(&r.family) {
            for k in r.identity_key_id.iter().chain(&r.occurrence_key_id) {
                index_remove(&mut self.by_occurrence_key, k, id);
            }
        }
    }
}

impl Scan {
    /// Read every held row statement. A statement that is not a row
    /// statement (a signed object) is not a row and is passed over; a row
    /// statement that does not decode is an error.
    ///
    /// # Errors
    /// [`Error::Directory`], [`Error::Undecodable`], [`Error::ScanLimit`].
    pub async fn of<D>(dir: &D) -> Result<Scan, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let mut rows: BTreeMap<RowId, Arc<ScanRow>> = BTreeMap::new();
        let mut cursor: Option<StatementCursor> = None;
        let mut read = 0usize;
        loop {
            let page = dir
                .edition2_statements_since(cursor.as_ref(), MAX_PAGE)
                .await?;
            let Some(last) = page.last() else { break };
            cursor = Some(last.cursor);
            read += page.len();
            if read > SCAN_LIMIT {
                return Err(Error::ScanLimit { limit: SCAN_LIMIT });
            }
            for s in &page {
                Self::fold(&mut rows, &s.bytes)?;
            }
        }
        crate::ask::counters::bump(&crate::ask::counters::SCANS_BUILT);
        Ok(Scan::from_rows(rows))
    }

    /// v62.6.0 — a scan of `rows`, its indexes derived.
    fn from_rows(rows: BTreeMap<RowId, Arc<ScanRow>>) -> Scan {
        let mut index = ScanIndex::default();
        for (id, r) in &rows {
            index.add(*id, r);
        }
        Scan { rows, index }
    }

    /// Fold one held statement into the rows: a signed object is passed
    /// over, a row statement that does not decode is an error.
    fn fold(rows: &mut BTreeMap<RowId, Arc<ScanRow>>, bytes: &[u8]) -> Result<(), Error> {
        match kind_of(bytes) {
            Kind::Object => return Ok(()),
            Kind::Unreadable => {
                return Err(Error::Undecodable {
                    row: RowId([0; 32]),
                    why: "not_cose_sign1",
                })
            }
            Kind::Row => {}
        }
        // The row id is the decode's own (v62.5.0: it was hashed a second
        // time here, for every held statement of every scan).
        let v = decode_statement(bytes).map_err(|why| Error::Undecodable {
            row: RowId::of_statement(bytes).unwrap_or(RowId([0; 32])),
            why,
        })?;
        let e = rows.entry(v.row_id).or_insert_with(|| {
            Arc::new({
                let mut names: BTreeSet<RowId> = v.names.iter().map(|n: &Name| n.row).collect();
                names.extend(attached_digest(&v.payload));
                let mut behind: BTreeSet<RowId> = v
                    .names
                    .iter()
                    .filter(|n| is_past_name(&v.family, &n.role))
                    .map(|n| n.row)
                    .collect();
                behind.extend(attached_digest(&v.payload));
                ScanRow {
                    family: v.family.clone(),
                    sub: v.sub.clone(),
                    author: v.author.clone(),
                    no_past: names.difference(&behind).copied().collect(),
                    names,
                    keys: BTreeSet::new(),
                    statements: BTreeSet::new(),
                    identity_key_id: text(&v.payload, "identity_key_id"),
                    occurrence_key_id: text(&v.payload, "occurrence_key_id"),
                    room: crate::federation::edition2::index_reads::room_of(&v.family, &v.payload),
                    targets: v
                        .names
                        .iter()
                        .filter(|n| n.role == "target")
                        .map(|n| n.row)
                        .collect(),
                    destination_hash: v.payload.get_text("transport_destination").map(|td| {
                        td.get_text("destination_hash")
                            .and_then(Value::as_bytes)
                            .map(<[u8]>::to_vec)
                            .unwrap_or_default()
                    }),
                }
            })
        });
        let e = Arc::make_mut(e);
        e.keys.insert(identity_ref(&v.kid));
        e.statements.insert(v.statement_id);
        Ok(())
    }

    /// v62.5.1 — **this scan, advanced over the rows that changed**: each of
    /// `changed` is read again from the store (every held voice of it) and
    /// replaces its entry, or leaves if nothing is held under it. Every other
    /// row is kept as it was folded. The result is what [`Scan::of`] reads
    /// where `changed` names every row that changed since this scan was
    /// read (CC 2.7.10: "fold only the rows it has not yet folded").
    ///
    /// # Errors
    /// As [`Scan::of`].
    pub async fn advanced<D>(&self, dir: &D, changed: &[RowId]) -> Result<Scan, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let mut next = self.clone();
        for id in changed {
            if let Some(old) = next.rows.remove(id) {
                next.index.remove(id, &old);
            }
            let mut one = BTreeMap::new();
            for bytes in dir.edition2_voices(id).await? {
                Self::fold(&mut one, &bytes)?;
            }
            // A statement held under `id` folds to `id` (a signed object
            // folds to nothing).
            if let Some(r) = one.remove(id) {
                next.index.add(*id, &r);
                next.rows.insert(*id, r);
            }
        }
        crate::ask::counters::bump(&crate::ask::counters::SCANS_ADVANCED);
        crate::ask::counters::add(&crate::ask::counters::SCAN_ROWS_REFOLDED, changed.len());
        Ok(next)
    }

    /// v62.5.0 — **[`Scan::of`], shared**: the scan of the store's present
    /// generation (`edition2_generation`, V307), built once and handed to
    /// every asker until a statement is stored or removed. A scan is a pure
    /// function of the held statements, and the token moves in the same
    /// transaction as any change to them, so a kept scan is never served
    /// past a change. The token is read BEFORE the scan: a scan may hold
    /// rows newer than its token (the next ask then builds again), never
    /// older. Askers that miss together share one build. A directory that
    /// keeps no generation (the capsule proxy) is scanned each time.
    ///
    /// v62.7.0 (CIRISPersist#1330) — **for callers that need every row**
    /// (scoring, moderation, claims, MLS, the route reads, the accord set).
    /// The seat lane and the audience never ask for one: they read the
    /// store's indexes ([`key_lane`], [`over`], [`past`], [`heads`]), and the
    /// kept state they hold is bounded. A scan is built here only when one of
    /// those callers asks, and is freed with the generation that holds it.
    ///
    /// # Errors
    /// As [`Scan::of`].
    pub async fn shared<D>(dir: &D) -> Result<Arc<Scan>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        note(|n| n.wide = true);
        match Self::kept(dir).await? {
            Some(k) => k.scan(dir).await,
            None => {
                crate::ask::counters::bump(&crate::ask::counters::SCANS_UNSHARED);
                Ok(Arc::new(Self::of(dir).await?))
            }
        }
    }

    /// The store's kept state of its present generation ([`Kept`]: the
    /// caches of loaded rows and heads, and the scan once one is asked for),
    /// or `None` for a directory that keeps no generation. Made by carrying
    /// the newest kept state's caches over the rows the store's change log
    /// says changed, or fresh where the log cannot vouch; no row is read.
    ///
    /// # Errors
    /// [`Error::Directory`].
    pub async fn kept<D>(dir: &D) -> Result<Option<Arc<Kept>>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let Some(generation) = dir.edition2_generation().await? else {
            return Ok(None);
        };
        let cell = {
            let mut kept = SHARED_SCANS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, c)) = kept.iter().find(|(t, _)| *t == generation.token) {
                c.clone()
            } else {
                // The newest first; the oldest generation's state is dropped
                // here and freed when its last asker finishes.
                let c: SharedScan = Arc::default();
                crate::ask::counters::bump(&crate::ask::counters::GENERATIONS_SEEN);
                kept.insert(0, (generation.token, c.clone()));
                // v62.6.1 — keep the newest state whose SCAN is built as
                // well, as the base the next scan advance starts from: under
                // a burst of changes the two newest generations may both
                // still be building, and dropping the last finished one made
                // the next build read the whole store.
                let finished = kept
                    .iter()
                    .position(|(_, c)| c.get().is_some_and(|k| k.scan.initialized()));
                match finished {
                    Some(i) if i >= SHARED_SCANS_MAX => {
                        let base = kept.remove(i);
                        kept.truncate(SHARED_SCANS_MAX);
                        kept.push(base);
                    }
                    _ => kept.truncate(SHARED_SCANS_MAX),
                }
                crate::ask::counters::set(&crate::ask::counters::SCAN_GENERATIONS_KEPT, kept.len());
                c
            }
        };
        if let Some(kept) = cell.get() {
            return Ok(Some(kept.clone()));
        }
        // One build for every asker of this generation; a failed build
        // leaves the cell empty for the next asker.
        let kept = cell
            // What the store is asked here is no question of the reading that came by.
            .get_or_try_init(|| unnoted(Self::advance_kept(dir, generation)))
            .await?;
        Ok(Some(kept.clone()))
    }

    /// The kept state of `generation`: the newest kept state's caches,
    /// carried over the rows changed since it where the store's log can say
    /// which (v62.5.1), else empty caches.
    async fn advance_kept<D>(
        dir: &D,
        generation: crate::federation::edition2::store::Generation,
    ) -> Result<Arc<Kept>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let mut bases: Vec<Arc<Kept>> = SHARED_SCANS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(_, c)| c.get().cloned())
            .collect();
        bases.sort_by_key(|k| std::cmp::Reverse(k.generation.seq));
        for base in bases {
            // `None`: another store's state, a diverged copy's, or one the
            // log no longer reaches back to.
            let Some((head, changed)) = dir.edition2_changed_since(&base.generation).await? else {
                continue;
            };
            // The loaded rows and heads carry over; those that changed
            // answer no more. The head was read BEFORE the rows are.
            base.rows.mark(&changed, head.seq);
            base.heads.mark(&changed, head.seq);
            if !changed.is_empty() {
                base.verdicts.raise_floor(head.seq);
            }
            // v62.8.0 — a verdict stands until a row that can change it is
            // admitted: a build row, or a row that can change WHICH
            // STATEMENTS ARE PROVEN (a `key:record` or an `identity:occurrence`
            // makes a key a key of its identity; an owner binding is what a
            // `standing` refusal depended on). A verdict is computed from
            // proven rows only, so one taken while a statement read unproven
            // would otherwise stay stale for the life of the process.
            let heads = if base.verdicts.is_empty() && base.sets.is_empty() {
                BTreeMap::new()
            } else {
                dir.edition2_row_heads(&changed).await?
            };
            // v63.9.0 — a seat reading stands until a row that can change it comes.
            let change = if base.sets.is_empty() {
                None
            } else {
                change_of(dir, &base, &changed, &heads).await?
            };
            let sets = base.sets.carried(base.generation, head);
            if let Some(sets) = &sets {
                sets.changed(head.seq, change);
            }
            if !base.verdicts.is_empty() {
                let (record, occurrence, ownership) = (
                    family_id("key:record"),
                    family_id("identity:occurrence"),
                    family_id(crate::ask::audience::OWNERSHIP_PREFIX),
                );
                if heads.values().any(|h| {
                    is_build_family(&h.family)
                        || h.family == record
                        || h.family == occurrence
                        || h.family == ownership
                }) {
                    base.verdicts.clear(head.seq);
                }
            }
            return Ok(Arc::new(Kept {
                generation: head,
                rows: base.rows.clone(),
                heads: base.heads.clone(),
                verdicts: base.verdicts.clone(),
                scan: tokio::sync::OnceCell::new(),
                proven: base.proven.clone(),
                proven_new: base.proven_new.clone(),
                for_everyone: base.for_everyone.clone(),
                // these say something of this store, and a copy of it may not hold the same
                past_is_held: (sets.as_ref())
                    .map(|_| base.past_is_held.clone())
                    .unwrap_or_default(),
                gaps: (sets.as_ref())
                    .map(|_| base.gaps.clone())
                    .unwrap_or_default(),
                unproven: ProofSet::default(),
                proven_for_now: ProofSet::default(),
                made: std::sync::Mutex::default(),
                answers: std::sync::Mutex::default(),
                sets: sets.unwrap_or_default(),
            }));
        }
        // v63.4.0 — the proofs an earlier run of this store wrote down.
        let proven: ProofSet = match dir.voice_proofs(crate::ask::voice_gate::PROOF_RULES).await {
            Ok(p) => std::sync::Mutex::new(p.into_iter().take(PROOFS_MAX).collect()),
            Err(crate::federation::Error::Unsupported { .. }) => ProofSet::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Arc::new(Kept {
            generation,
            rows: new_row_cache(),
            heads: new_head_cache(),
            verdicts: Arc::default(),
            scan: tokio::sync::OnceCell::new(),
            proven: Arc::new(proven),
            proven_new: Arc::default(),
            for_everyone: Arc::default(),
            past_is_held: Arc::default(),
            gaps: Arc::default(),
            unproven: ProofSet::default(),
            proven_for_now: ProofSet::default(),
            made: std::sync::Mutex::default(),
            answers: std::sync::Mutex::default(),
            sets: Arc::default(),
        }))
    }

    /// The scan for the kept state `of`: the newest finished scan advanced
    /// over the rows changed since, where the store's log can say which
    /// (v62.5.1), else the whole store read.
    async fn read_or_advance<D>(dir: &D, of: &Kept) -> Result<Arc<Scan>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let mut bases: Vec<Arc<Kept>> = SHARED_SCANS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(_, c)| c.get().cloned())
            .filter(|k| !std::ptr::eq(Arc::as_ptr(k), of) && k.scan.initialized())
            .collect();
        bases.sort_by_key(|k| std::cmp::Reverse(k.generation.seq));
        // Why a whole read follows, where a kept scan was there to advance.
        let mut whole =
            (!bases.is_empty()).then_some(&crate::ask::counters::SCANS_REREAD_UNVOUCHED);
        for base in bases {
            let Some(base_scan) = base.scan.get().cloned() else {
                continue;
            };
            // `None`: another store's scan, a diverged copy's, or one the
            // log no longer reaches back to.
            let Some((_, changed)) = dir.edition2_changed_since(&base.generation).await? else {
                continue;
            };
            // Past this many rows a whole read is the cheaper one.
            if changed.len() > ADVANCE_MAX.max(base_scan.rows.len() / 4) {
                whole = Some(&crate::ask::counters::SCANS_REREAD_MANY);
                break;
            }
            return Ok(Arc::new(base_scan.advanced(dir, &changed).await?));
        }
        if let Some(why) = whole {
            crate::ask::counters::bump(why);
        }
        Ok(Arc::new(Self::of(dir).await?))
    }

    /// v62.6.0 — count `n` rows a lookup looked at, for the witness that a
    /// lookup's work does not grow with the store.
    fn visited(n: usize) {
        crate::ask::counters::add(&crate::ask::counters::SCAN_ROWS_VISITED, n);
    }

    /// Every held row that names `id` in any member of its signed refs (or
    /// `attached_head_digest`).
    #[must_use]
    pub fn naming(&self, id: &RowId) -> BTreeSet<RowId> {
        let out = self
            .index
            .named_by
            .get(id)
            .map(|s| (**s).clone())
            .unwrap_or_default();
        Self::visited(out.len());
        out
    }

    /// v62.6.0 — every held row of `family` (a family id as written), in id
    /// order. Reads the family's own entry, not the store.
    #[must_use]
    pub fn of_family(&self, family: &str) -> BTreeSet<RowId> {
        let out = self
            .index
            .by_family
            .get(family)
            .map(|s| (**s).clone())
            .unwrap_or_default();
        Self::visited(out.len());
        out
    }

    /// v62.6.0 — every held row a statement of which is signed by `key` (an
    /// identity reference).
    fn signed_by(&self, key: &str) -> BTreeSet<RowId> {
        let out = self
            .index
            .by_signer
            .get(key)
            .map(|s| (**s).clone())
            .unwrap_or_default();
        Self::visited(out.len());
        out
    }

    /// v62.6.0 — every held row whose `sub` is `sub`.
    fn about(&self, sub: &str) -> BTreeSet<RowId> {
        let out = self
            .index
            .by_sub
            .get(sub)
            .map(|s| (**s).clone())
            .unwrap_or_default();
        Self::visited(out.len());
        out
    }

    /// Every row whose past contains one of `seeds`, and the seeds held
    /// themselves: the closure of "names", reversed.
    #[must_use]
    pub fn descendants(&self, seeds: &BTreeSet<RowId>) -> BTreeSet<RowId> {
        let mut out: BTreeSet<RowId> = seeds
            .iter()
            .filter(|s| self.rows.contains_key(s))
            .copied()
            .collect();
        let mut queue: VecDeque<RowId> = seeds.iter().copied().collect();
        let mut seen = 0usize;
        while let Some(id) = queue.pop_front() {
            for d in self
                .index
                .named_by
                .get(&id)
                .into_iter()
                .flat_map(|s| s.iter())
            {
                seen += 1;
                if out.insert(*d) {
                    queue.push_back(*d);
                }
            }
        }
        Self::visited(seen + seeds.len());
        out
    }

    /// See [`over_object`].
    #[must_use]
    pub fn over(&self, obj: &Object) -> BTreeSet<RowId> {
        match obj {
            Object::Row(founding) => self.descendants(&BTreeSet::from([*founding])),
            Object::Key(k) => self.descendants(&self.about(k)),
        }
    }

    /// v62.7.0 — what a lookup reads of one row of this scan: the
    /// [`RowHead`] the store's columns give. The default of
    /// [`FederationDirectory::edition2_row_heads`], and the oracle of the
    /// indexed read.
    #[must_use]
    pub fn head_of(&self, id: &RowId) -> Option<RowHead> {
        let r = self.rows.get(id)?;
        Some(RowHead {
            family: r.family.clone(),
            sub: r.sub.clone(),
            author: r.author.clone(),
            names: r.names.clone(),
            keys: r.keys.clone(),
            identity_key_id: r.identity_key_id.clone(),
            occurrence_key_id: r.occurrence_key_id.clone(),
            targets: r.targets.clone(),
        })
    }

    /// v62.7.0 — the rows a [`RowSelector`] finds, in this scan. The default
    /// of [`FederationDirectory::edition2_rows_where`], and the oracle of the
    /// indexed read.
    #[must_use]
    pub fn select(&self, selector: &RowSelector) -> BTreeSet<RowId> {
        let set = |m: &BTreeMap<String, IdSet>, k: &str| {
            m.get(k).map(|s| (**s).clone()).unwrap_or_default()
        };
        match selector {
            RowSelector::Sub(k) => self.about(k),
            RowSelector::Signer(k) => self.signed_by(k),
            RowSelector::OccurrenceKey(k) => set(&self.index.by_occurrence_key, k),
            RowSelector::LaneRows(k) => {
                let lane = [
                    family_id("key:record"),
                    family_id("key:revocation"),
                    family_id("identity:occurrence"),
                    family_id("identity:occurrence_revocation"),
                ];
                let mut out: BTreeSet<RowId> = self
                    .about(k)
                    .into_iter()
                    .filter(|i| self.rows.get(i).is_some_and(|r| lane.contains(&r.family)))
                    .collect();
                out.extend(set(&self.index.by_occurrence_key, k));
                out
            }
            RowSelector::Naming(id) => self.naming(id),
            RowSelector::TargetedByRecord(id) => self
                .index
                .targeted_by_record
                .get(id)
                .map(|s| (**s).clone())
                .unwrap_or_default(),
            RowSelector::Targeting => self
                .rows
                .iter()
                .filter(|(_, r)| !r.targets.is_empty())
                .map(|(id, _)| *id)
                .collect(),
            RowSelector::Past(seeds) => {
                let mut out: BTreeSet<RowId> = seeds.iter().copied().collect();
                let mut queue: VecDeque<RowId> = out.iter().copied().collect();
                while let Some(id) = queue.pop_front() {
                    if let Some(r) = self.rows.get(&id) {
                        for n in r.names.difference(&r.no_past) {
                            if out.insert(*n) {
                                queue.push_back(*n);
                            }
                        }
                    }
                }
                out
            }
            RowSelector::Over(seeds) => self.descendants(&seeds.iter().copied().collect()),
            RowSelector::OverIn(seeds, families) => self
                .descendants(&seeds.iter().copied().collect())
                .into_iter()
                .filter(|i| {
                    self.rows
                        .get(i)
                        .is_some_and(|r| families.contains(&r.family))
                })
                .collect(),
            RowSelector::RoomRoster(group) => self
                .rows
                .iter()
                .filter(|(_, r)| r.room.as_ref() == Some(group))
                .map(|(id, _)| *id)
                .collect(),
        }
    }
}

/// v62.7.0 — count `n` rows an indexed lookup was handed, for the witness
/// that a lookup's work does not grow with the store.
fn visited(n: usize) {
    crate::ask::counters::add(&crate::ask::counters::SCAN_ROWS_VISITED, n);
}

/// v62.7.0 — the default of [`FederationDirectory::edition2_row_heads`]:
/// read from a whole scan.
pub(crate) async fn scan_row_heads<D>(
    dir: &D,
    ids: &[RowId],
) -> Result<BTreeMap<RowId, RowHead>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    Ok(ids
        .iter()
        .filter_map(|i| scan.head_of(i).map(|h| (*i, h)))
        .collect())
}

/// v62.7.0 — the default of [`FederationDirectory::edition2_rows_where`]:
/// read from a whole scan.
pub(crate) async fn scan_rows_where<D>(dir: &D, selector: &RowSelector) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(Scan::shared(dir)
        .await?
        .select(selector)
        .into_iter()
        .collect())
}

/// v62.7.0 (CIRISPersist#1330) — **the heads of `ids`** (a row not held has
/// none), each from the store's columns. Under a read door's kept state
/// ([`held`]) a head read since its row last changed is answered from the
/// head cache (a byte budget), and what is read is kept there.
///
/// # Errors
/// [`Error::Directory`].
pub async fn heads<D>(dir: &D, ids: &[RowId]) -> Result<BTreeMap<RowId, Arc<RowHead>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let kept = HELD.try_with(Arc::clone).ok();
    // v62.7.0 — a door over a directory with no index: its one scan.
    {
        if let Ok(cell) = DOOR.try_with(Arc::clone) {
            let scan = cell.get_or_try_init(|| Scan::shared(dir)).await?;
            let out: BTreeMap<RowId, Arc<RowHead>> = ids
                .iter()
                .filter_map(|i| scan.head_of(i).map(|h| (*i, Arc::new(h))))
                .collect();
            visited(out.len());
            return Ok(out);
        }
    }
    let mut out: BTreeMap<RowId, Arc<RowHead>> = BTreeMap::new();
    let mut miss: BTreeSet<RowId> = BTreeSet::new();
    for id in ids {
        match kept.as_ref().and_then(|k| k.heads.get(id)) {
            Some(h) => {
                out.insert(*id, h);
            }
            None => {
                miss.insert(*id);
            }
        }
    }
    if !miss.is_empty() {
        let miss: Vec<RowId> = miss.into_iter().collect();
        crate::ask::counters::bump(&crate::ask::counters::INDEX_READS);
        for (id, h) in dir.edition2_row_heads(&miss).await? {
            let h = Arc::new(h);
            if let Some(k) = &kept {
                k.heads.put(id, k.generation.seq, h.clone());
            }
            out.insert(id, h);
        }
    }
    visited(out.len());
    note(|n| n.ids.extend(ids));
    Ok(out)
}

/// v62.7.0 (CIRISPersist#1330) — the rows a [`RowSelector`] finds, from the
/// store's indexes.
///
/// # Errors
/// [`Error::Directory`].
pub async fn select<D>(dir: &D, selector: &RowSelector) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    {
        if let Ok(cell) = DOOR.try_with(Arc::clone) {
            let scan = cell.get_or_try_init(|| Scan::shared(dir)).await?;
            let found = scan.select(selector);
            visited(found.len());
            return Ok(found);
        }
    }
    crate::ask::counters::bump(&crate::ask::counters::INDEX_READS);
    let found = dir.edition2_rows_where(selector).await?;
    visited(found.len());
    let found = found.into_iter().collect();
    note_selected(selector, &found);
    Ok(found)
}

/// v62.7.0 — every row whose past contains one of `seeds`, and the held
/// seeds: the closure of "names", reversed ([`RowSelector::Over`]).
///
/// # Errors
/// [`Error::Directory`].
pub async fn over<D>(dir: &D, seeds: &BTreeSet<RowId>) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    select(dir, &RowSelector::Over(seeds.iter().copied().collect())).await
}

/// v62.7.0 — [`over`], kept to the rows of `families` ([`RowSelector::OverIn`]).
///
/// # Errors
/// [`Error::Directory`].
pub async fn over_in<D>(
    dir: &D,
    seeds: &BTreeSet<RowId>,
    families: &BTreeSet<String>,
) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    select(
        dir,
        &RowSelector::OverIn(
            seeds.iter().copied().collect(),
            families.iter().cloned().collect(),
        ),
    )
    .await
}

/// v62.7.0 — `ids` and every row they name, transitively: the closure of
/// "names", forward ([`RowSelector::Past`]).
///
/// # Errors
/// [`Error::Directory`].
pub async fn past<D>(dir: &D, ids: &BTreeSet<RowId>) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    select(dir, &RowSelector::Past(ids.iter().copied().collect())).await
}

/// v62.7.0 — **the key lane** of `keys`: see [`key_lane_of`].
///
/// A FIXPOINT over keys and rows, by names and keys only. Nothing decides
/// which record is live.
///
/// Each pass looks only at the rows a new key or a new lane row can have
/// made a hit (by the store's indexes), in id order. The passes, what each
/// sees of the one before, and so the answer and the pass count, are those of
/// the walk over every row: a row that becomes a candidate ahead of the one
/// being looked at is looked at in the same pass, one behind it in the next,
/// and a record named by a lane record counts from the pass after the lane
/// record joined. What the run holds is its own: the heads it has read and
/// the records targeting each lane row, one entry per row it looked at.
///
/// # Errors
/// [`Error::LaneLimit`]; [`Error::Directory`].
pub async fn key_lane<D>(dir: &D, keys: &[Key]) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    // The run reads heads and selectors through one kept state (or, for a
    // directory with no generation, one scan). v62.7.0 (#1330) — the token the
    // state was made at is checked when the run ends. If the store moved
    // meanwhile the run is made again over the newest state, up to three runs
    // in all. If it is still moving after the third, the last run's answer is
    // returned and `key_lane_unsettled` is counted: never a whole-store read,
    // never a refusal, never a lane made of two states.
    held(dir, async {
        let Some(mut at) = HELD.try_with(|k| k.generation.token).ok() else {
            return key_lane_once(dir, keys).await;
        };
        let mut answer = key_lane_once(dir, keys).await?;
        for _ in 1..KEY_LANE_RUNS {
            if dir
                .edition2_generation()
                .await?
                .is_some_and(|g| g.token == at)
            {
                return Ok(answer);
            }
            let Some(fresh) = Scan::kept(dir).await? else {
                return Ok(answer);
            };
            at = fresh.generation.token;
            answer = HELD.scope(fresh, key_lane_once(dir, keys)).await?;
        }
        if !dir
            .edition2_generation()
            .await?
            .is_some_and(|g| g.token == at)
        {
            crate::ask::counters::bump(&crate::ask::counters::KEY_LANE_UNSETTLED);
        }
        Ok(answer)
    })
    .await
}

/// Runs of the key lane before a still-moving store is given up on.
const KEY_LANE_RUNS: usize = 3;

/// One run of the key lane over the state the caller holds.
async fn key_lane_once<D>(dir: &D, keys: &[Key]) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut run = LaneRun::new(dir);
    for k in keys {
        run.learn_key(k.clone()).await?;
    }
    for _ in 0..KEY_LANE_PASSES {
        if !run.pass().await? {
            visited(run.looked_at);
            return Ok(run.lane);
        }
    }
    visited(run.looked_at);
    Err(Error::LaneLimit {
        limit: KEY_LANE_PASSES,
    })
}

/// v62.6.0 — one [`key_lane`] run: the keys and lane so far, and the rows
/// that may now be hits.
struct LaneRun<'a, D: ?Sized> {
    dir: &'a D,
    rec: String,
    rev: String,
    /// The `identity:occurrence` family (an add).
    occ_add: String,
    ks: BTreeSet<Key>,
    lane: BTreeSet<RowId>,
    /// Rows to look at in this pass, by id.
    here: BTreeSet<RowId>,
    /// Rows to look at in the next pass.
    later: BTreeSet<RowId>,
    /// The row being looked at: a candidate made at or behind it waits for
    /// the next pass. `None` between passes.
    cursor: Option<RowId>,
    /// `key:record` rows that joined the lane in this pass; the records they
    /// target are candidates from the next pass (the original read the
    /// targets of the lane as the pass began).
    joined: BTreeSet<RowId>,
    looked_at: usize,
    /// v62.7.0 — the heads read in this run (`None`: not held).
    heads: BTreeMap<RowId, Option<Arc<RowHead>>>,
    /// v62.7.0 — the `key:record` rows targeting each row asked about.
    targeting: BTreeMap<RowId, Vec<RowId>>,
}

impl<'a, D> LaneRun<'a, D>
where
    D: FederationDirectory + ?Sized,
{
    fn new(dir: &'a D) -> Self {
        LaneRun {
            dir,
            rec: family_id("key:record"),
            rev: family_id("key:revocation"),
            occ_add: family_id("identity:occurrence"),
            ks: BTreeSet::new(),
            lane: BTreeSet::new(),
            here: BTreeSet::new(),
            later: BTreeSet::new(),
            cursor: None,
            joined: BTreeSet::new(),
            looked_at: 0,
            heads: BTreeMap::new(),
            targeting: BTreeMap::new(),
        }
    }

    fn candidate(&mut self, id: RowId) {
        if self.cursor.is_some_and(|c| id <= c) {
            self.later.insert(id);
        } else {
            self.here.insert(id);
        }
    }

    /// Read the heads of the rows this run has not yet read.
    async fn fetch(&mut self, ids: Vec<RowId>) -> Result<(), Error> {
        let miss: Vec<RowId> = ids
            .into_iter()
            .filter(|i| !self.heads.contains_key(i))
            .collect::<BTreeSet<RowId>>()
            .into_iter()
            .collect();
        if miss.is_empty() {
            return Ok(());
        }
        let got = heads(self.dir, &miss).await?;
        for id in miss {
            self.heads.insert(id, got.get(&id).cloned());
        }
        Ok(())
    }

    /// The `key:record` rows that name `id` under `refs.target`.
    async fn targeting_of(&mut self, id: &RowId) -> Result<Vec<RowId>, Error> {
        if let Some(t) = self.targeting.get(id) {
            return Ok(t.clone());
        }
        let t: Vec<RowId> = select(self.dir, &RowSelector::TargetedByRecord(*id))
            .await?
            .into_iter()
            .collect();
        self.targeting.insert(*id, t.clone());
        Ok(t)
    }

    /// A key the lane now holds: the rows signed about it and the occurrence
    /// rows that carry it are candidates. A key already held changes nothing.
    async fn learn_key(&mut self, k: Key) -> Result<(), Error> {
        if self.ks.contains(&k) {
            return Ok(());
        }
        let made = select(self.dir, &RowSelector::LaneRows(k.clone())).await?;
        self.ks.insert(k);
        for id in made {
            self.candidate(id);
        }
        Ok(())
    }

    /// One pass. Whether anything was added to the keys or the lane.
    async fn pass(&mut self) -> Result<bool, Error> {
        let before = (self.ks.len(), self.lane.len());
        // Records the lane's records named at the pass's start.
        for j in std::mem::take(&mut self.joined) {
            let targets: Vec<RowId> = self
                .heads
                .get(&j)
                .and_then(Option::as_ref)
                .map(|h| h.targets.iter().copied().collect())
                .unwrap_or_default();
            for t in targets {
                self.here.insert(t);
            }
        }
        self.cursor = None;
        self.fetch(self.here.iter().copied().collect()).await?;
        loop {
            let next = match self.cursor {
                None => self.here.first().copied(),
                Some(c) => self
                    .here
                    .range((std::ops::Bound::Excluded(c), std::ops::Bound::Unbounded))
                    .next()
                    .copied(),
            };
            let Some(id) = next else { break };
            self.cursor = Some(id);
            self.look(id).await?;
        }
        self.cursor = None;
        self.here = std::mem::take(&mut self.later);
        Ok(before != (self.ks.len(), self.lane.len()))
    }

    async fn look(&mut self, id: RowId) -> Result<(), Error> {
        self.looked_at += 1;
        if self.lane.contains(&id) {
            return Ok(());
        }
        self.fetch(vec![id]).await?;
        let Some(r) = self.heads.get(&id).cloned().flatten() else {
            return Ok(());
        };
        let occ = is_occurrence_family(&r.family);
        let hit = if r.family == self.rec {
            self.ks.contains(&r.sub)
                || self.named_by_lane(&id).await?
                || r.targets.iter().any(|t| self.lane.contains(t))
        } else if r.family == self.rev {
            self.ks.contains(&r.sub)
        } else if occ && !self.is_foreign_add(&r) {
            self.ks.contains(&r.sub)
                || r.identity_key_id
                    .as_ref()
                    .is_some_and(|k| self.ks.contains(k))
                || r.occurrence_key_id
                    .as_ref()
                    .is_some_and(|k| self.ks.contains(k))
        } else {
            false
        };
        if !hit {
            return Ok(());
        }
        self.lane.insert(id);
        // A record that targets ANY lane row is a hit (the walk this replaces
        // read `r.targets.iter().any(|t| lane.contains(t))` for a record,
        // whatever the target's family): records targeting this row are
        // candidates, ahead of it in this pass, behind it in the next.
        for t in self.targeting_of(&id).await? {
            self.candidate(t);
        }
        if r.family == self.rec {
            self.joined.insert(id);
            self.learn_key(r.sub.clone()).await?;
        } else if occ {
            for k in r.identity_key_id.iter().chain(&r.occurrence_key_id) {
                self.learn_key(k.clone()).await?;
            }
            for k in &r.keys {
                self.learn_key(k.clone()).await?;
            }
        }
        Ok(())
    }

    /// An `identity:occurrence` row (an add) is a row of its
    /// identity's roster only when the identity authored it: the structural
    /// rule Verify applies when it judges key-of (`keys.rs`, `occurrence_row`:
    /// the payload's `author` is its `identity_key_id`). A row authored by
    /// another key names an identity and speaks for none; it is never
    /// gathered, so it is never closed over.
    fn is_foreign_add(&self, r: &RowHead) -> bool {
        r.family == self.occ_add && (r.identity_key_id.is_none() || r.author != r.identity_key_id)
    }

    /// Whether a lane record, as the pass began, names `id` as a target.
    async fn named_by_lane(&mut self, id: &RowId) -> Result<bool, Error> {
        Ok(self
            .targeting_of(id)
            .await?
            .iter()
            .any(|j| self.lane.contains(j) && !self.joined.contains(j)))
    }
}

impl Kept {
    /// The whole-store scan of this state's generation: built on the first
    /// ask (advancing the newest finished scan, or reading the store), then
    /// shared. Only the callers that need every row ask ([`Scan::shared`]).
    ///
    /// # Errors
    /// As [`Scan::of`].
    async fn scan<D>(&self, dir: &D) -> Result<Arc<Scan>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        if let Some(s) = self.scan.get() {
            crate::ask::counters::bump(&crate::ask::counters::SCANS_SHARED);
            return Ok(s.clone());
        }
        let s = self
            .scan
            .get_or_try_init(|| Scan::read_or_advance(dir, self))
            .await?;
        crate::ask::counters::set(&crate::ask::counters::SCAN_ROWS, s.rows.len());
        Ok(s.clone())
    }
}

fn text(p: &Value, member: &str) -> Option<String> {
    p.get_text(member)?.as_text().map(str::to_owned)
}

/// A text member of a payload, as the scan reads `identity_key_id` and
/// `occurrence_key_id` (v62.7.0: the store's columns of the same names).
pub(crate) fn payload_text(p: &Value, member: &str) -> Option<String> {
    text(p, member)
}

/// The object an answer is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    /// A group's (or any row-object's) founding row id.
    Row(RowId),
    /// A key, as its identity reference.
    Key(Key),
}

fn sorted(s: BTreeSet<RowId>) -> Vec<RowId> {
    s.into_iter().collect()
}

/// WIRE_MAP section 8 item 1 (key side) and item 2: every held row whose CWT
/// `sub` is `sub`, in any family. v62.7.0 (CIRISPersist#1330): by the
/// store's `(sub, row_id)` index ([`RowSelector::Sub`]), no scan; the read
/// of one family is [`rows_about_in_family`].
///
/// # Errors
/// [`Error::Directory`].
pub async fn rows_about<D>(dir: &D, sub: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(
        select(dir, &RowSelector::Sub(sub.to_owned())).await?,
    ))
}

/// [`rows_about`] for one family, by the indexed read
/// (`edition2_statements_about`: `family`, `sub`).
///
/// # Errors
/// [`Error::Directory`]; [`Error::Undecodable`].
pub async fn rows_about_in_family<D>(dir: &D, family: &str, sub: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    note(|n| {
        n.about.insert((family.to_owned(), sub.to_owned()));
    });
    let mut out = BTreeSet::new();
    for b in dir.edition2_statements_about(family, sub).await? {
        let id = RowId::of_statement(&b).ok_or(Error::NotARowStatement)?;
        out.insert(id);
    }
    Ok(sorted(out))
}

/// WIRE_MAP section 8 item 1: every held row that names `row_id` in ANY
/// member of its signed refs (and as its `attached_head_digest`). The
/// indexed read `edition2_rows_naming` asks for one role at a time and roles
/// are open (`also:*`); v62.7.0 (CIRISPersist#1330): this reads every role
/// by the `(named_row_id, role, row_id)` index ([`RowSelector::Naming`]), no
/// scan.
///
/// # Errors
/// [`Error::Directory`].
pub async fn rows_naming<D>(dir: &D, row_id: &RowId) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(select(dir, &RowSelector::Naming(*row_id)).await?))
}

/// [`rows_naming`] under one role, by the indexed read.
///
/// # Errors
/// [`Error::Directory`].
pub async fn rows_naming_role<D>(dir: &D, row_id: &RowId, role: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    note(|n| {
        n.named.insert(*row_id);
    });
    let mut v = dir.edition2_rows_naming(row_id, role).await?;
    v.sort();
    v.dedup();
    Ok(v)
}

/// WIRE_MAP section 8 item 3 (and 1): every held row with a statement signed
/// by `key` (the key's identity reference, from the statement's `kid`).
/// v62.7.0 (CIRISPersist#1330): by the `(kid, row_id)` index
/// ([`RowSelector::Signer`]), no scan.
///
/// # Errors
/// [`Error::Directory`].
pub async fn rows_by_signer<D>(dir: &D, key: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(
        select(dir, &RowSelector::Signer(key.to_owned())).await?,
    ))
}

/// WIRE_MAP section 8 item 1: every held row of the family `family`, as
/// written. v62.2.0 (V306) — the directory's indexed read
/// ([`FederationDirectory::edition2_rows_of_family`]); a directory without
/// the index reads every held statement ([`scan_rows_of_family`]).
///
/// # Errors
/// [`Error::Directory`].
pub async fn rows_by_family<D>(dir: &D, family: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    note_family(family);
    dir.edition2_rows_of_family(family)
        .await
        .map_err(|e| Error::Directory(Box::new(e)))
}

/// The rows of `family`, for a reader that wants of them those that name one of `groups` in
/// their payload and passes over the others: only such a row touches the reading.
///
/// # Errors
/// [`Error::Directory`].
pub(crate) async fn rows_of_groups<D>(
    dir: &D,
    family: &str,
    groups: &BTreeSet<String>,
) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    debug_assert!(crate::ask::seats::names_groups(family));
    note(|n| n.groups.extend(groups.iter().cloned()));
    // The store would note that every row of the family was asked for.
    unnoted(dir.edition2_rows_of_family(family))
        .await
        .map_err(|e| Error::Directory(Box::new(e)))
}

/// v62.2.0 (V306) — the address a digest is stored under
/// (`edition2::store::address_of`): `sha256:` and 64 lowercase hex.
#[must_use]
pub fn digest_address(sha: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(sha))
}

/// v62.2.0 (V306) — CANDIDATES for the held rows of `family` stored at
/// `address` ([`FederationDirectory::edition2_rows_at_address`]): a superset,
/// ascending by row id; the caller decodes each.
///
/// # Errors
/// [`Error::Directory`].
pub async fn rows_at_address<D>(dir: &D, family: &str, address: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    note_address(family, address);
    dir.edition2_rows_at_address(family, address)
        .await
        .map_err(|e| Error::Directory(Box::new(e)))
}

/// v62.2.0 (V306) — CANDIDATES for the held file rows that may name the blob
/// `sha`: the inline file rows at its digest, and the chunked file rows of
/// every stream whose manifest relation names it (as the manifest or a
/// chunk, [`FederationDirectory::dag_streams_naming`]). Where the directory
/// cannot say which streams, every held file row. A superset, ascending by
/// row id: the caller decodes each and reads its verified manifest.
///
/// # Errors
/// [`Error::Directory`].
pub async fn file_rows_naming<D>(dir: &D, sha: &[u8; 32]) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    const FILE: &str = crate::federation::edition2::store::FILE_FAMILY;
    note(|n| n.wide = true);
    let Some(streams) = dir
        .dag_streams_naming(sha)
        .await
        .map_err(|e| Error::Directory(Box::new(e)))?
    else {
        return rows_by_family(dir, FILE).await;
    };
    let mut out: BTreeSet<RowId> = rows_at_address(dir, FILE, &digest_address(sha))
        .await?
        .into_iter()
        .collect();
    for s in &streams {
        out.extend(rows_at_address(dir, FILE, s).await?);
    }
    Ok(out.into_iter().collect())
}

/// Every held row of the family `family`, by reading every held statement:
/// the default of [`FederationDirectory::edition2_rows_of_family`].
///
/// # Errors
/// As [`Scan::of`].
pub async fn scan_rows_of_family<D>(dir: &D, family: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(Scan::shared(dir).await?.of_family(family)))
}

/// WIRE_MAP section 8 item 1: "every held row over the object".
///
/// Storage facts used: each row's names (signed `refs` members and
/// `attached_head_digest`, as `PRow::names` reads them). For a founding row
/// `g`: `g` itself (if held) and every row whose causal past contains `g`
/// (the reverse transitive closure of "names"): concurrent cuts, contests,
/// tips and held growth all name the founding row through their heads. For a
/// key `k`: the rows whose CWT `sub` is `k`, and every row whose past
/// contains one of those. No row is judged.
///
/// v62.7.0 (CIRISPersist#1330): one recursive query over `ceg_row_names`
/// ([`RowSelector::Over`]), no scan. It ends where the rows do: a row is
/// visited once, so a cycle terminates it, and there is no depth bound.
///
/// # Errors
/// [`Error::Directory`].
pub async fn over_object<D>(dir: &D, obj: &Object) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(over_of(dir, obj).await?))
}

/// The rows over an [`Object`], as a set.
async fn over_of<D>(dir: &D, obj: &Object) -> Result<BTreeSet<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    match obj {
        Object::Row(founding) => over(dir, &BTreeSet::from([*founding])).await,
        Object::Key(k) => {
            let about = select(dir, &RowSelector::Sub(k.clone())).await?;
            over(dir, &about).await
        }
    }
}

/// WIRE_MAP section 8 item 2: for each key, its `key:record` rows (every
/// renewal, and the successor records of a rotation that name its records),
/// its `key:revocation` rows, and its self-roster rows
/// (`identity:occurrence`, `identity:occurrence_revocation`) whose `sub`,
/// `identity_key_id` or `occurrence_key_id` is the key. Families are matched
/// by `namespace_match::family_id`, exactly as `present::seat` does.
///
/// v62.7.0 (CIRISPersist#1330): [`key_lane`], by the store's indexes, no
/// scan.
///
/// # Errors
/// [`Error::LaneLimit`]; [`Error::Directory`].
pub async fn key_lane_of<D>(dir: &D, keys: &[Key]) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(key_lane(dir, keys).await?))
}

/// WIRE_MAP section 8 item 3: the reader's own rows over `obj`: the rows of
/// [`over_object`] with a statement signed by one of `reader_keys`.
///
/// v62.7.0 (CIRISPersist#1330): the rows over the object, kept to those one
/// of the keys signed (each key's rows by the `(kid, row_id)` index), no scan.
///
/// # Errors
/// [`Error::Directory`].
pub async fn signed_by_over<D>(
    dir: &D,
    reader_keys: &[Key],
    obj: &Object,
) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let over = over_of(dir, obj).await?;
    let mut mine: BTreeSet<RowId> = BTreeSet::new();
    for k in reader_keys {
        mine.extend(select(dir, &RowSelector::Signer(k.clone())).await?);
    }
    Ok(sorted(over.intersection(&mine).copied().collect()))
}

// ---- A SET ------------------------------------------------------------------

/// The rows one answer is asked over.
#[derive(Clone, Debug, Default)]
pub struct RowSet {
    /// Presented rows, by id.
    pub rows: BTreeMap<RowId, PRow>,
    /// Asked for and not held.
    pub lacks: BTreeSet<RowId>,
    /// Asked for, held, and not presentable.
    pub not_presentable: Vec<(RowId, PresentError)>,
    /// Asked for, held, and a signed object that is not a row.
    pub objects: BTreeSet<RowId>,
    /// Every statement id held under each not-presentable or object id.
    pub statements: BTreeMap<RowId, BTreeSet<[u8; 32]>>,
    /// v62.8.0 — asked for, held, and with no proven statement
    /// ([`Loaded::Unproven`]): stored, no voice, left out of the answer. One a
    /// presented row names is also in `lacks` (it waits on it, as on an
    /// unheld row); one a reader asked for by id is put in `lacks` by that
    /// reader.
    pub unproven: BTreeSet<RowId>,
    /// Held rows that are presented as a row of no kind (same id, signer,
    /// instant and names): the ask layer decides which, and a reader
    /// presents the set with them.
    pub standins: BTreeSet<RowId>,
    /// Rows of `rows` this node dropped whole, presented from the set it kept
    /// (CC 2.7.10).
    pub(crate) from_kept_set: BTreeSet<RowId>,
}

impl RowSet {
    /// Load and de-duplicate `ids`.
    ///
    /// # Errors
    /// As [`load_row`].
    pub async fn gather<D>(dir: &D, ids: &[RowId]) -> Result<RowSet, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let mut set = RowSet::default();
        let unique: BTreeSet<RowId> = ids.iter().copied().collect();
        for id in unique {
            match load_row(dir, &id).await? {
                Loaded::Row(p) => {
                    set.rows.insert(id, *p);
                }
                // v62.0.3 (CC 2.7.10) — a row dropped whole (a takedown, a
                // withdrawal its family descends to `row`) is presented as
                // its kept set, for the rule crate only.
                Loaded::Absent => match crate::ask::takedown::stub_row(dir, &id)
                    .await
                    .map_err(|e| Error::Directory(Box::new(e)))?
                {
                    Some(stub) => {
                        set.rows.insert(id, stub);
                        set.from_kept_set.insert(id);
                    }
                    None => {
                        set.lacks.insert(id);
                    }
                },
                Loaded::NotPresentable {
                    error, statements, ..
                } => {
                    set.statements.insert(id, statements);
                    set.not_presentable.push((id, error));
                }
                Loaded::Object { statements, .. } => {
                    set.statements.insert(id, statements);
                    set.objects.insert(id);
                }
                // v62.8.0 — not a voice yet: left out, as an unheld row that
                // nobody names.
                Loaded::Unproven { .. } => {
                    set.unproven.insert(id);
                }
            }
        }
        // A presented row that names an unproven row waits on it, as on one
        // that is not held.
        let named: BTreeSet<RowId> = set
            .rows
            .values()
            .flat_map(|r| r.names.iter().copied())
            .collect();
        for id in &set.unproven {
            if named.contains(id) {
                set.lacks.insert(*id);
            }
        }
        Ok(set)
    }

    /// `Ok` only when nothing is lacking or not presentable. A caller MUST
    /// pass this before asking the rule crate anything over this set: a row
    /// left out is not an error the crate can see.
    ///
    /// # Errors
    /// [`Incomplete`], naming the rows.
    pub fn complete(&self) -> Result<(), Incomplete> {
        incomplete(&self.lacks, &self.not_presentable)
    }

    /// v62.1.1 (CIRISPersist#1315) — leave out every held entry that has no
    /// statement by its author, or is a founding record with none by a
    /// member it lists ([`PresentError::is_no_row_yet`]), unless
    /// it was asked for by id (`asked`) or a presented row of this set names
    /// it. The ids left out are returned.
    ///
    /// Such an entry is a voice over a row nobody who could author it has
    /// stated here: it is not yet a row. Where it reached the set only
    /// because a selector matched it (a key lane, the rows over a room), the
    /// set without it is the set as it stood before that voice arrived, so
    /// the answer over it is the earlier answer and not a smaller one. Before
    /// this, one such voice (a peer's device voice whose person's statement
    /// had not landed) made every reading whose key lane reached it wait,
    /// the owner reading of the node itself included.
    ///
    /// An entry asked for by id, or named by a presented row, stays: the
    /// answer needs that row, and waits for its author's statement.
    pub fn leave_out_unauthored(&mut self, asked: &BTreeSet<RowId>) -> Vec<RowId> {
        let named: BTreeSet<RowId> = self
            .rows
            .values()
            .flat_map(|r| r.names.iter().copied())
            .collect();
        let mut left = Vec::new();
        self.not_presentable.retain(|(id, error)| {
            let out = error.is_no_row_yet() && !asked.contains(id) && !named.contains(id);
            if out {
                left.push(*id);
            }
            !out
        });
        for id in &left {
            self.statements.remove(id);
        }
        left
    }

    /// A stable digest of the set: every entry (presented, not presentable,
    /// object) with its sorted statement ids, and the ids that lack. A new
    /// voice on ANY held entry, or a lacking row landing, changes it; input
    /// order does not. It keys the GIVEN ids only: a cache must also drop
    /// its entry when a row arrives that a selector would now return.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        fn entry(h: &mut Sha256, tag: &[u8], id: &RowId, st: &BTreeSet<[u8; 32]>) {
            h.update(tag);
            h.update(id.0);
            h.update((st.len() as u64).to_be_bytes());
            for s in st {
                h.update(s);
            }
        }
        let mut h = Sha256::new();
        h.update(b"ciris-persist/ask-rowset-key/2");
        for (id, row) in &self.rows {
            let st: BTreeSet<[u8; 32]> = row.voices.iter().map(|v| v.statement_id).collect();
            entry(&mut h, b"R", id, &st);
        }
        for (id, _) in &self.not_presentable {
            let st = self.statements.get(id).cloned().unwrap_or_default();
            entry(&mut h, b"N", id, &st);
        }
        for id in &self.objects {
            let st = self.statements.get(id).cloned().unwrap_or_default();
            entry(&mut h, b"O", id, &st);
        }
        for id in &self.lacks {
            h.update(b"L");
            h.update(id.0);
        }
        h.finalize().into()
    }
}

/// **Load a row as it is stored**, with no proof asked of any statement: the
/// loader of 62.7.0. For CARRYING a statement to a peer (the serve doors
/// answer "give peer P the bytes of row R"); never for a reading. A relay
/// that lacks a signer's proof still carries the row to a peer that holds it;
/// what the node itself concludes from the row is [`load_row`]'s.
///
/// # Errors
/// As [`load_row`].
pub async fn load_row_as_stored<D>(dir: &D, row_id: &RowId) -> Result<Loaded, Error>
where
    D: FederationDirectory + ?Sized,
{
    note(|n| {
        n.ids.insert(*row_id);
    });
    let held = dir.edition2_voices(row_id).await?;
    if held.is_empty() {
        return Ok(Loaded::Absent);
    }
    let mut voices = Vec::with_capacity(held.len());
    let mut objects = 0usize;
    for bytes in &held {
        match kind_of(bytes) {
            Kind::Unreadable => {
                return Err(Error::Undecodable {
                    row: *row_id,
                    why: "not_cose_sign1",
                })
            }
            Kind::Object => objects += 1,
            Kind::Row => {
                let v = decode_statement(bytes)
                    .map_err(|why| Error::Undecodable { row: *row_id, why })?;
                if v.row_id != *row_id {
                    return Err(Error::Undecodable {
                        row: *row_id,
                        why: "held under another row's id, or its headers do not read",
                    });
                }
                voices.push(v);
            }
        }
    }
    if objects > 0 && !voices.is_empty() {
        return Err(Error::Undecodable {
            row: *row_id,
            why: "a row id also holds a non-row statement",
        });
    }
    if voices.is_empty() {
        let mut names = BTreeSet::new();
        for b in &held {
            names.extend(names_of_bytes(b).ok_or(Error::Undecodable {
                row: *row_id,
                why: "refs",
            })?);
        }
        return Ok(Loaded::Object {
            names,
            statements: statement_ids(&held, row_id)?,
        });
    }
    let first_held = first_held_of(dir, row_id, &voices).await?;
    Ok(match PRow::from_voices_as_stored(&voices, &first_held) {
        Ok(p) => Loaded::Row(Box::new(p)),
        Err(error) => {
            let mut names = BTreeSet::new();
            for v in &voices {
                names.extend(v.names.iter().map(|n| n.row));
                names.extend(attached_digest(&v.payload));
            }
            Loaded::NotPresentable {
                error,
                names,
                statements: voices.iter().map(|v| v.statement_id).collect(),
            }
        }
    })
}
