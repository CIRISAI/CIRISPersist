//! Gathering the rows an answer needs. Lane ROWS.

use crate::federation::edition2::door::{second_signer_roles, AdmittedRow};
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::{names_of, Name, RowId};
use crate::federation::edition2::receipts::statement_id_of;
use crate::federation::edition2::store::{StatementCursor, MAX_PAGE};
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow, PresentError};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::identity_ref;
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The most statements one [`Scan`] reads before it refuses.
pub const SCAN_LIMIT: usize = 2_000_000;

/// Why rows could not be loaded or gathered.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A directory read failed (or the directory has no edition-2 store).
    #[error("directory: {0}")]
    Directory(#[from] crate::federation::Error),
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

// ---- decoding one stored statement -----------------------------------------

/// Decode one STORED statement into an [`AdmittedRow`] without running the
/// door: the bytes were admitted when they were kept, so no key is asked and
/// no rule is judged here. Only the wire is read.
///
/// `role` is not stored. It is read by [`PRow::from_voices`] only to tell an
/// author's own statement from a second signer's, so it is set from the
/// bytes: `None` where `iss` is the author (or the row has no author), else
/// the first role the family model names for the row, else `None`.
// DRY(lead): the door's `admit_row` computes `role` from Verify's verdict; the
// store keeps no role column. A `role` column would remove this reading.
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
    let role = match author.as_deref() {
        Some(a) if a != iss => second_signer_roles(bytes)
            .into_iter()
            .next()
            .map(|r| r.role),
        _ => None,
    };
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
        role,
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

// ---- LOAD -------------------------------------------------------------------

/// What one row id holds.
#[derive(Clone, Debug)]
pub enum Loaded {
    /// Presented.
    Row(Box<PRow>),
    /// No statement is held under this id.
    Absent,
    /// Held, and not presentable as one row yet (for example an owner
    /// binding with one statement).
    NotPresentable(PresentError),
    /// Held under this id, and a signed object that is not a row (a genesis
    /// bundle): it is not a [`PRow`].
    Object,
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
    let held = dir.edition2_voices(row_id).await?;
    if held.is_empty() {
        return Ok(Loaded::Absent);
    }
    let mut voices = Vec::with_capacity(held.len());
    let mut objects = 0usize;
    for bytes in &held {
        match RowId::of_statement(bytes) {
            None => objects += 1,
            Some(id) if id == *row_id => {
                let v = decode_statement(bytes)
                    .map_err(|why| Error::Undecodable { row: *row_id, why })?;
                voices.push(v);
            }
            Some(_) => {
                return Err(Error::Undecodable {
                    row: *row_id,
                    why: "held under another row's id",
                })
            }
        }
    }
    if voices.is_empty() {
        return Ok(Loaded::Object);
    }
    if objects > 0 {
        return Err(Error::Undecodable {
            row: *row_id,
            why: "a row id also holds a non-row statement",
        });
    }
    let first_held = if voices.len() == 1 {
        vec![dir.edition2_first_held_us(row_id).await?]
    } else {
        vec![None; voices.len()]
    };
    Ok(match PRow::from_voices(&voices, &first_held) {
        Ok(p) => Loaded::Row(Box::new(p)),
        Err(e) => Loaded::NotPresentable(e),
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
    /// Held, named, and not presentable. Their own names are not followed
    /// (there is no [`PRow`] to read them from).
    pub not_presentable: Vec<(RowId, PresentError)>,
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
                for n in &p.names {
                    if seen.insert(*n) {
                        queue.push_back(*n);
                    }
                }
                past.rows.insert(id, *p);
            }
            Loaded::Absent => {
                past.lacks.insert(id);
            }
            Loaded::Object => {
                past.objects.insert(id);
            }
            Loaded::NotPresentable(e) => past.not_presentable.push((id, e)),
        }
        if past.rows.len() + past.not_presentable.len() > limit {
            return Err(Error::PastLimit { limit });
        }
    }
    Ok(past)
}

// ---- GATHERING --------------------------------------------------------------

/// What a row is, read off its stored statements; no [`PRow`] is built.
#[derive(Clone, Debug)]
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
}

/// Every held row statement, read once, for selectors the indexed reads do
/// not serve. One pass over `edition2_statements_since` pages.
// SLOW(lead): needs an indexed read (see the report, MISSING READS).
#[derive(Clone, Debug, Default)]
pub struct Scan {
    /// One entry per held row id.
    pub rows: BTreeMap<RowId, ScanRow>,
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
        let mut rows: BTreeMap<RowId, ScanRow> = BTreeMap::new();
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
                let Some(row_id) = RowId::of_statement(&s.bytes) else {
                    continue;
                };
                let v = decode_statement(&s.bytes)
                    .map_err(|why| Error::Undecodable { row: row_id, why })?;
                let e = rows.entry(row_id).or_insert_with(|| {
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
                    }
                });
                e.keys.insert(identity_ref(&v.kid));
                e.statements.insert(v.statement_id);
            }
        }
        Ok(Scan { rows })
    }

    fn pick(&self, f: impl Fn(&ScanRow) -> bool) -> BTreeSet<RowId> {
        self.rows
            .iter()
            .filter(|(_, r)| f(r))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Every held row that names `id` in any member of its signed refs (or
    /// `attached_head_digest`).
    #[must_use]
    pub fn naming(&self, id: &RowId) -> BTreeSet<RowId> {
        self.pick(|r| r.names.contains(id))
    }

    /// Every row whose past contains one of `seeds`, and the seeds held
    /// themselves: the closure of "names", reversed.
    #[must_use]
    pub fn descendants(&self, seeds: &BTreeSet<RowId>) -> BTreeSet<RowId> {
        let mut by_name: BTreeMap<RowId, Vec<RowId>> = BTreeMap::new();
        for (id, r) in &self.rows {
            for n in &r.names {
                by_name.entry(*n).or_default().push(*id);
            }
        }
        let mut out: BTreeSet<RowId> = seeds
            .iter()
            .filter(|s| self.rows.contains_key(s))
            .copied()
            .collect();
        let mut queue: VecDeque<RowId> = seeds.iter().copied().collect();
        while let Some(id) = queue.pop_front() {
            for d in by_name.get(&id).into_iter().flatten() {
                if out.insert(*d) {
                    queue.push_back(*d);
                }
            }
        }
        out
    }

    /// See [`over_object`].
    #[must_use]
    pub fn over(&self, obj: &Object) -> BTreeSet<RowId> {
        match obj {
            Object::Row(founding) => self.descendants(&BTreeSet::from([*founding])),
            Object::Key(k) => {
                let seeds = self.pick(|r| r.sub == *k);
                self.descendants(&seeds)
            }
        }
    }

    /// See [`key_lane_of`].
    #[must_use]
    pub fn key_lane(&self, keys: &[Key]) -> BTreeSet<RowId> {
        let rec = family_id("key:record");
        let rev = family_id("key:revocation");
        let occ = family_id("identity:occurrence");
        let occ_rev = family_id("identity:occurrence_revocation");
        let mut out = BTreeSet::new();
        for k in keys {
            let records = self.pick(|r| r.family == rec && r.sub == *k);
            // A rotation away from this key is the SUCCESSOR key's record
            // (its own `sub`), naming this key's record: it ends this key.
            let rotations =
                self.pick(|r| r.family == rec && r.names.iter().any(|n| records.contains(n)));
            out.extend(records);
            out.extend(rotations);
            out.extend(self.pick(|r| r.family == rev && r.sub == *k));
            out.extend(self.pick(|r| {
                (r.family == occ || r.family == occ_rev)
                    && (r.sub == *k
                        || r.identity_key_id.as_deref() == Some(k.as_str())
                        || r.occurrence_key_id.as_deref() == Some(k.as_str()))
            }));
        }
        out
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
    let scan = Scan::of(dir).await?;
    Ok(sorted(scan.pick(|r| r.sub == sub)))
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
    Ok(sorted(Scan::of(dir).await?.naming(row_id)))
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
    Ok(sorted(Scan::of(dir).await?.pick(|r| r.keys.contains(key))))
}

/// WIRE_MAP section 8 item 1: every held row of the family `family`, as
/// written.
// SLOW(lead): needs an indexed read.
///
/// # Errors
/// As [`Scan::of`].
pub async fn rows_by_family<D>(dir: &D, family: &str) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(sorted(Scan::of(dir).await?.pick(|r| r.family == family)))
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
    Ok(sorted(Scan::of(dir).await?.over(obj)))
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
    Ok(sorted(Scan::of(dir).await?.key_lane(keys)))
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
    let scan = Scan::of(dir).await?;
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
                Loaded::Absent => {
                    set.lacks.insert(id);
                }
                Loaded::NotPresentable(e) => set.not_presentable.push((id, e)),
                Loaded::Object => {
                    set.objects.insert(id);
                }
            }
        }
        Ok(set)
    }

    /// A stable digest of what is presented: the sorted presented row ids,
    /// each with its sorted statement ids, then the sorted ids that lack,
    /// are not presentable, or are objects (each under its own tag). A new
    /// voice on a row, or a row landing, changes it; input order does not.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ciris-persist/ask-rowset-key/1");
        for (id, row) in &self.rows {
            h.update(b"R");
            h.update(id.0);
            let ids: BTreeSet<[u8; 32]> = row.voices.iter().map(|v| v.statement_id).collect();
            h.update((ids.len() as u64).to_be_bytes());
            for s in ids {
                h.update(s);
            }
        }
        for id in &self.lacks {
            h.update(b"L");
            h.update(id.0);
        }
        let np: BTreeSet<RowId> = self.not_presentable.iter().map(|(i, _)| *i).collect();
        for id in np {
            h.update(b"N");
            h.update(id.0);
        }
        for id in &self.objects {
            h.update(b"O");
            h.update(id.0);
        }
        h.finalize().into()
    }
}
