//! Gathering the rows an answer needs. Lane ROWS.

use crate::federation::edition2::door::AdmittedRow;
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
fn attached_digest(p: &Value) -> Option<RowId> {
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
}

/// Is every voice's first-held instant known? `load_row` knows it only for a
/// row held in ONE statement: the directory reads the row's least
/// first-held instant (`edition2_first_held_us`), not one per statement.
/// Where this is false the per-voice instants are UNKNOWN (`None`), and a
/// rule that reads them (the root grant's issuance rule) must not be asked.
// MISSING READ: `SELECT statement_id, first_held_us FROM ceg_statements
// WHERE row_id = ?` (pg: cirislens.), as a `FederationDirectory` method.
#[must_use]
pub fn first_held_known(row: &PRow) -> bool {
    row.voices.iter().all(|v| v.first_held_us.is_some())
}

/// Load one row: every held statement of `row_id`, as one [`PRow`].
///
/// `first_held_us` per voice: the directory reads only the row's least
/// first-held instant (`edition2_first_held_us`), so it is given when the
/// row holds ONE statement (it is then that statement's), and `None` for
/// every voice of a row held in several (never a guess).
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
        return read_row(dir, row_id).await;
    };
    if let Some(row) = kept.rows.get(row_id) {
        crate::ask::counters::bump(&crate::ask::counters::ROWS_SHARED);
        return Ok(row);
    }
    let row = read_row(dir, row_id).await?;
    kept.rows.put(*row_id, kept.generation.seq, row.clone());
    Ok(row)
}

/// [`load_row`], read from the directory.
async fn read_row<D>(dir: &D, row_id: &RowId) -> Result<Loaded, Error>
where
    D: FederationDirectory + ?Sized,
{
    crate::ask::counters::bump(&crate::ask::counters::ROWS_READ);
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
        return Ok(Loaded::Object {
            names,
            statements: statement_ids(&held, row_id)?,
        });
    }
    let first_held = if voices.len() == 1 {
        vec![dir.edition2_first_held_us(row_id).await?]
    } else {
        vec![None; voices.len()]
    };
    Ok(match PRow::from_voices(&voices, &first_held) {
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
            Loaded::Absent => {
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

/// v62.5.1 — **what is kept of one store between two changes**: the scan,
/// the generation it was read at (for the change log), and the rows loaded
/// so far ([`RowCache`], carried from one generation to the next while the
/// log names what changed).
#[derive(Debug)]
pub struct Kept {
    generation: crate::federation::edition2::store::Generation,
    scan: Arc<Scan>,
    rows: Arc<RowCache>,
}

type KeptScan = Kept;

/// v62.6.1 (CIRISPersist#1330) — the bytes a [`RowCache`] holds at most
/// (an estimate: see [`estimate`]). Past it the least recently used entries
/// go. It was a count (32,768) at which every entry was dropped at once,
/// which on a store larger than the cap reloaded everything on a cycle.
const ROW_CACHE_BUDGET: usize = 64 << 20;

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
    }
}

/// One loaded row: the generation count that read it, the row, its
/// [`estimate`], and when it was last used.
#[derive(Debug)]
struct Cached {
    at: u64,
    row: Loaded,
    bytes: usize,
    used: u64,
}

/// The rows [`load_row`] has read, least recently used first out once the
/// [`ROW_CACHE_BUDGET`] is passed.
#[derive(Debug, Default)]
struct Lru {
    entries: BTreeMap<RowId, Cached>,
    /// Use tick → row: the eviction order.
    order: BTreeMap<u64, RowId>,
    tick: u64,
    bytes: usize,
}

impl Lru {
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

    fn gauges(&self) {
        crate::ask::counters::set(&crate::ask::counters::ROW_CACHE_BYTES, self.bytes);
        crate::ask::counters::set(&crate::ask::counters::ROW_CACHE_ROWS, self.entries.len());
    }
}

/// The rows [`load_row`] has read, each with the generation count of the
/// [`Kept`] that read it, and for each changed row the count at which a
/// later generation learned of the change. An entry answers only if it was
/// read at or after the last change known of its row. A read tagged `s` was
/// made after generation `s` was read, so it holds every change up to `s`; a
/// change after `s` is recorded with a greater count when the kept state
/// advances past it, and the entry then no longer answers.
#[derive(Debug, Default)]
struct RowCache {
    loaded: std::sync::Mutex<Lru>,
    changed: std::sync::Mutex<BTreeMap<RowId, u64>>,
}

impl RowCache {
    fn get(&self, id: &RowId) -> Option<Loaded> {
        let since = self
            .changed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .copied()
            .unwrap_or(0);
        let mut lru = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let row = lru
            .entries
            .get(id)
            .filter(|c| c.at >= since)
            .map(|c| c.row.clone())?;
        lru.touch(id);
        Some(row)
    }

    fn put(&self, id: RowId, at: u64, row: Loaded) {
        let mut lru = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Never replace a later read by an earlier one.
        if lru.entries.get(&id).is_some_and(|c| c.at > at) {
            return;
        }
        lru.take(&id);
        let bytes = estimate(&row);
        lru.tick += 1;
        let used = lru.tick;
        lru.entries.insert(
            id,
            Cached {
                at,
                row,
                bytes,
                used,
            },
        );
        lru.order.insert(used, id);
        lru.bytes += bytes;
        while lru.bytes > ROW_CACHE_BUDGET {
            let Some((_, oldest)) = lru.order.first_key_value().map(|(t, i)| (*t, *i)) else {
                break;
            };
            lru.take(&oldest);
            crate::ask::counters::bump(&crate::ask::counters::ROW_CACHE_EVICTED);
        }
        lru.gauges();
    }

    fn mark(&self, changed: &[RowId], at: u64) {
        let mut c = self
            .changed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for id in changed {
            c.insert(*id, at);
        }
    }
}

tokio::task_local! {
    /// The kept state a read door runs under ([`held`]): [`load_row`] reads
    /// through its row cache.
    static HELD: Arc<Kept>;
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
    if HELD.try_with(|_| ()).is_ok() {
        return f.await;
    }
    match Scan::kept(dir).await {
        Ok(Some(k)) => HELD.scope(k, f).await,
        _ => f.await,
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
        None => f.await,
    }
}

type SharedScan = Arc<tokio::sync::OnceCell<Arc<KeptScan>>>;

/// A generation token and the state kept for it.
type KeptOf = ([u8; 16], SharedScan);

/// The scans kept by [`Scan::shared`], newest first, by generation token.
static SHARED_SCANS: std::sync::LazyLock<std::sync::Mutex<Vec<KeptOf>>> =
    std::sync::LazyLock::new(Default::default);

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

/// Every held row statement, read once, for selectors the indexed reads do
/// not serve. One pass over `edition2_statements_since` pages.
// SLOW(lead): needs an indexed read (see the report, MISSING READS).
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
                ScanRow {
                    family: v.family.clone(),
                    sub: v.sub.clone(),
                    author: v.author.clone(),
                    names,
                    keys: BTreeSet::new(),
                    statements: BTreeSet::new(),
                    identity_key_id: text(&v.payload, "identity_key_id"),
                    occurrence_key_id: text(&v.payload, "occurrence_key_id"),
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
    /// Every seat reading, owner reading and root lane asked for a whole
    /// scan of its own; on the canonical that was five or more scans (each
    /// hashing every held statement) per feed page per peer.
    ///
    /// # Errors
    /// As [`Scan::of`].
    pub async fn shared<D>(dir: &D) -> Result<Arc<Scan>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        match Self::kept(dir).await? {
            Some(k) => Ok(k.scan.clone()),
            None => {
                crate::ask::counters::bump(&crate::ask::counters::SCANS_UNSHARED);
                Ok(Arc::new(Self::of(dir).await?))
            }
        }
    }

    /// The store's kept state of its present generation ([`Kept`]: the
    /// shared scan and the rows loaded), or `None` for a directory that
    /// keeps no generation.
    ///
    /// # Errors
    /// As [`Scan::of`].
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
                // The newest first; the oldest generation's scan is dropped
                // here and freed when its last asker finishes.
                let c: SharedScan = Arc::default();
                crate::ask::counters::bump(&crate::ask::counters::GENERATIONS_SEEN);
                kept.insert(0, (generation.token, c.clone()));
                // v62.6.1 — keep the newest FINISHED scan as well, as the base
                // the next advance starts from: under a burst of changes the
                // two newest generations may both still be building, and
                // dropping the last finished one made the next build read
                // the whole store (Server's seat run: 11 whole reads where
                // eight kept generations had needed 1).
                let finished = kept.iter().position(|(_, c)| c.initialized());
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
            crate::ask::counters::bump(&crate::ask::counters::SCANS_SHARED);
            return Ok(Some(kept.clone()));
        }
        // One build for every asker of this generation; a failed build
        // leaves the cell empty for the next asker.
        let kept = cell
            .get_or_try_init(|| Self::read_or_advance(dir, generation))
            .await?;
        crate::ask::counters::set(&crate::ask::counters::SCAN_ROWS, kept.scan.rows.len());
        Ok(Some(kept.clone()))
    }

    /// The scan of `generation`: the newest finished scan advanced over the
    /// rows changed since it, where the store's log can say which
    /// (v62.5.1), else the whole store read.
    async fn read_or_advance<D>(
        dir: &D,
        generation: crate::federation::edition2::store::Generation,
    ) -> Result<Arc<KeptScan>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let mut bases: Vec<Arc<KeptScan>> = SHARED_SCANS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(_, c)| c.get().cloned())
            .collect();
        bases.sort_by_key(|k| std::cmp::Reverse(k.generation.seq));
        // Why a whole read follows, where a kept scan was there to advance.
        let mut whole =
            (!bases.is_empty()).then_some(&crate::ask::counters::SCANS_REREAD_UNVOUCHED);
        for base in bases {
            // `None`: another store's scan, a diverged copy's, or one the
            // log no longer reaches back to.
            let Some((head, changed)) = dir.edition2_changed_since(&base.generation).await? else {
                continue;
            };
            // Past this many rows a whole read is the cheaper one.
            if changed.len() > ADVANCE_MAX.max(base.scan.rows.len() / 4) {
                whole = Some(&crate::ask::counters::SCANS_REREAD_MANY);
                break;
            }
            // The head was read BEFORE the rows are: the scan may be newer
            // than `head`, never older.
            let scan = Arc::new(base.scan.advanced(dir, &changed).await?);
            // The loaded rows carry over; those that changed answer no more.
            base.rows.mark(&changed, head.seq);
            return Ok(Arc::new(KeptScan {
                generation: head,
                scan,
                rows: base.rows.clone(),
            }));
        }
        if let Some(why) = whole {
            crate::ask::counters::bump(why);
        }
        Ok(Arc::new(KeptScan {
            generation,
            scan: Arc::new(Self::of(dir).await?),
            rows: Arc::default(),
        }))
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

    /// See [`key_lane_of`]: a FIXPOINT over keys and rows, by names and keys
    /// only. Nothing decides which record is live.
    ///
    /// v62.6.0 — each pass looks only at the rows a new key or a new lane row
    /// can have made a hit (by the indexes), in id order, where it looked at
    /// every row. The passes, what each sees of the one before, and so the
    /// answer and the pass count are the same: a row that becomes a candidate
    /// ahead of the one being looked at is looked at in the same pass, one
    /// behind it in the next, and a record named by a lane record counts from
    /// the pass after the lane record joined.
    ///
    /// # Errors
    /// [`Error::LaneLimit`].
    pub fn key_lane(&self, keys: &[Key]) -> Result<BTreeSet<RowId>, Error> {
        let mut run = LaneRun::new(self);
        for k in keys {
            run.learn_key(k.clone());
        }
        for _ in 0..KEY_LANE_PASSES {
            if !run.pass() {
                Self::visited(run.looked_at);
                return Ok(run.lane);
            }
        }
        Self::visited(run.looked_at);
        Err(Error::LaneLimit {
            limit: KEY_LANE_PASSES,
        })
    }
}

/// v62.6.0 — one [`Scan::key_lane`] run: the keys and lane so far, and the
/// rows that may now be hits.
struct LaneRun<'a> {
    scan: &'a Scan,
    rec: String,
    rev: String,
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
}

impl<'a> LaneRun<'a> {
    fn new(scan: &'a Scan) -> Self {
        LaneRun {
            scan,
            rec: family_id("key:record"),
            rev: family_id("key:revocation"),
            ks: BTreeSet::new(),
            lane: BTreeSet::new(),
            here: BTreeSet::new(),
            later: BTreeSet::new(),
            cursor: None,
            joined: BTreeSet::new(),
            looked_at: 0,
        }
    }

    fn candidate(&mut self, id: RowId) {
        if self.cursor.is_some_and(|c| id <= c) {
            self.later.insert(id);
        } else {
            self.here.insert(id);
        }
    }

    /// A key the lane now holds: the rows signed about it and the occurrence
    /// rows that carry it are candidates. A key already held changes nothing.
    fn learn_key(&mut self, k: Key) {
        if self.ks.contains(&k) {
            return;
        }
        let idx = &self.scan.index;
        let mut made: Vec<RowId> = Vec::new();
        for id in idx.by_sub.get(&k).into_iter().flat_map(|s| s.iter()) {
            made.push(*id);
        }
        for id in idx
            .by_occurrence_key
            .get(&k)
            .into_iter()
            .flat_map(|s| s.iter())
        {
            made.push(*id);
        }
        self.ks.insert(k);
        for id in made {
            self.candidate(id);
        }
    }

    /// One pass. Whether anything was added to the keys or the lane.
    fn pass(&mut self) -> bool {
        let before = (self.ks.len(), self.lane.len());
        // Records the lane's records named at the pass's start.
        for j in std::mem::take(&mut self.joined) {
            let targets: Vec<RowId> = self
                .scan
                .rows
                .get(&j)
                .map(|r| r.targets.iter().copied().collect())
                .unwrap_or_default();
            for t in targets {
                self.here.insert(t);
            }
        }
        self.cursor = None;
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
            self.look(id);
        }
        self.cursor = None;
        self.here = std::mem::take(&mut self.later);
        before != (self.ks.len(), self.lane.len())
    }

    fn look(&mut self, id: RowId) {
        self.looked_at += 1;
        if self.lane.contains(&id) {
            return;
        }
        let scan = self.scan;
        let Some(r) = scan.rows.get(&id) else { return };
        let occ = is_occurrence_family(&r.family);
        let hit = if r.family == self.rec {
            self.ks.contains(&r.sub)
                || self.named_by_lane(&id)
                || r.targets.iter().any(|t| self.lane.contains(t))
        } else if r.family == self.rev {
            self.ks.contains(&r.sub)
        } else if occ {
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
            return;
        }
        self.lane.insert(id);
        // A record that targets ANY lane row is a hit (the walk this replaces
        // read `r.targets.iter().any(|t| lane.contains(t))` for a record,
        // whatever the target's family): records targeting this row are
        // candidates, ahead of it in this pass, behind it in the next.
        let targeting: Vec<RowId> = scan
            .index
            .targeted_by_record
            .get(&id)
            .into_iter()
            .flat_map(|s| s.iter())
            .copied()
            .collect();
        for t in targeting {
            self.candidate(t);
        }
        if r.family == self.rec {
            self.joined.insert(id);
            self.learn_key(r.sub.clone());
        } else if occ {
            for k in r.identity_key_id.iter().chain(&r.occurrence_key_id) {
                self.learn_key(k.clone());
            }
            for k in &r.keys {
                self.learn_key(k.clone());
            }
        }
    }

    /// Whether a lane record, as the pass began, names `id` as a target.
    fn named_by_lane(&self, id: &RowId) -> bool {
        self.scan
            .index
            .targeted_by_record
            .get(id)
            .into_iter()
            .flat_map(|s| s.iter())
            .any(|j| self.lane.contains(j) && !self.joined.contains(j))
    }
}

fn text(p: &Value, member: &str) -> Option<String> {
    p.get_text(member)?.as_text().map(str::to_owned)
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
/// `sub` is `sub`, in any family. Scans (see [`Scan`]); the indexed read is
/// [`rows_about_in_family`].
///
/// # Errors
/// As [`Scan::of`].
pub async fn rows_about<D>(dir: &D, sub: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    Ok(sorted(scan.about(sub)))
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
    let mut out = BTreeSet::new();
    for b in dir.edition2_statements_about(family, sub).await? {
        let id = RowId::of_statement(&b).ok_or(Error::NotARowStatement)?;
        out.insert(id);
    }
    Ok(sorted(out))
}

/// WIRE_MAP section 8 item 1: every held row that names `row_id` in ANY
/// member of its signed refs. The indexed read (`edition2_rows_naming`) asks
/// for one role at a time and roles are open (`also:*`), so this scans.
// SLOW(lead): needs an indexed read.
///
/// # Errors
/// As [`Scan::of`].
pub async fn rows_naming<D>(dir: &D, row_id: &RowId) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(Scan::shared(dir).await?.naming(row_id)))
}

/// [`rows_naming`] under one role, by the indexed read.
///
/// # Errors
/// [`Error::Directory`].
pub async fn rows_naming_role<D>(dir: &D, row_id: &RowId, role: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut v = dir.edition2_rows_naming(row_id, role).await?;
    v.sort();
    v.dedup();
    Ok(v)
}

/// WIRE_MAP section 8 item 3 (and 1): every held row with a statement signed
/// by `key` (the key's identity reference, from the statement's `kid`).
// SLOW(lead): needs an indexed read.
///
/// # Errors
/// As [`Scan::of`].
pub async fn rows_by_signer<D>(dir: &D, key: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(Scan::shared(dir).await?.signed_by(key)))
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
    dir.edition2_rows_of_family(family)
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
// SLOW(lead): needs an indexed read (a recursive walk of `ceg_row_names`).
///
/// # Errors
/// As [`Scan::of`].
pub async fn over_object<D>(dir: &D, obj: &Object) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(Scan::shared(dir).await?.over(obj)))
}

/// WIRE_MAP section 8 item 2: for each key, its `key:record` rows (every
/// renewal, and the successor records of a rotation that name its records),
/// its `key:revocation` rows, and its self-roster rows
/// (`identity:occurrence`, `identity:occurrence_revocation`) whose `sub`,
/// `identity_key_id` or `occurrence_key_id` is the key. Families are matched
/// by `namespace_match::family_id`, exactly as `present::seat` does.
// SLOW(lead): needs an indexed read.
///
/// # Errors
/// As [`Scan::of`].
pub async fn key_lane_of<D>(dir: &D, keys: &[Key]) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(Scan::shared(dir).await?.key_lane(keys)?))
}

/// WIRE_MAP section 8 item 3: the reader's own rows over `obj`: the rows of
/// [`over_object`] with a statement signed by one of `reader_keys`.
// SLOW(lead): needs an indexed read.
///
/// # Errors
/// As [`Scan::of`].
pub async fn signed_by_over<D>(
    dir: &D,
    reader_keys: &[Key],
    obj: &Object,
) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    let over = scan.over(obj);
    Ok(sorted(
        over.into_iter()
            .filter(|id| {
                scan.rows
                    .get(id)
                    .is_some_and(|r| reader_keys.iter().any(|k| r.keys.contains(k)))
            })
            .collect(),
    ))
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
    /// statement by its author ([`PresentError::NoAuthorStatement`]), unless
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
            let out = *error == PresentError::NoAuthorStatement
                && !asked.contains(id)
                && !named.contains(id);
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
