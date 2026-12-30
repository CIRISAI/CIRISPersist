//! **Bytes that were to go and are still in a file.** A delete cannot be undone. So where it would rest on "nothing else needs
//! these bytes", and this store knows of something that may, it waits, and the host is told: how often, and here which bytes and why.
//! A takedown or a purge that names the bytes itself is no such guess, and takes them.
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use super::facts::{first_under, hash, or_passed_over, sha_at, under, Sha};
use super::{from_manifests, has_bytes_without_a_row, is_held, notices_of, work, Done};
use crate::ask::rows::decode_statement;
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::store::FILE_FAMILY;
use crate::federation::erasable;
use crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS;
use crate::federation::BlobError;
use crate::store::ceg::footprint::PieceBytes;
use crate::store::ceg::held::Statements;
use crate::store::ceg::lost::Absence;
use crate::store::ceg::{disk_takes_none, erase, spaces, CegBackend, CegStore, Failed};

/// Why bytes that were to go are still in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WhyLeft {
    /// The record that said under which row they came is lost, so what carried out the erasure passed them over.
    NoRecord,
    /// A manifest that is held lists them, and nothing says any more of which stream it is.
    AFileMayNeedThem {
        /// The manifest's hash.
        manifest: [u8; 32],
    },
    /// This held row states their digest and has no record that it had them. Facts were lost and nobody knows which, so the
    /// record may be one of them. **A row that only quotes the digest looks the same.**
    ItsRecordMayBeLost {
        /// The row.
        row: [u8; 32],
    },
    /// This held row is of a public file of the same size, and nothing says which list of chunks it has. Facts were lost, so it may
    /// have the same one, or have been the same file. **A file that never came looks the same.**
    AnotherFileMayHaveThem {
        /// The row.
        row: [u8; 32],
    },
    /// They are of this stream, and the head that says whose it is may be lost.
    NobodyKnowsWhoseStream {
        /// The stream.
        stream: String,
    },
    /// A record that says who needs them is damaged, so nobody can judge it here.
    ADamagedRecordHidesIt,
    /// This row is held, cannot be read, and may need them.
    ADamagedRowMayNeedThem {
        /// The row.
        row: [u8; 32],
    },
}

/// Bytes that were to go and are still in a file ([`CegBackend::bytes_left`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BytesLeft {
    /// Their hash.
    pub sha256: [u8; 32],
    /// How many there are.
    pub len: u64,
    /// The notices whose tombstones name them. While there is one, nobody is given them under the row it is about.
    pub notices: Vec<String>,
    /// What they wait for.
    pub why: WhyLeft,
    /// What ends the wait.
    pub remedy: &'static str,
}

/// The deletes that wait, and what is looked up to say so.
#[derive(Default)]
pub(in crate::store::ceg) struct Waits {
    /// What a delete was asked for since the open and left.
    asked: Mutex<BTreeSet<Sha>>,
    /// Bytes without a row that were to go when somebody asked for them, and the disk took no write.
    later: Mutex<BTreeSet<Sha>>,
    /// The disk was full at the open, and what an open takes away is still there.
    open_left: AtomicBool,
    stated: OnceLock<Stated>,
}

/// What the held rows state of words and files. Made at the first question after an open that says that facts were lost, from
/// every held statement. **A row that comes later is not in it, and need not be:** nothing more is lost before the next open, so
/// that it has no record is true.
#[derive(Default)]
pub(super) struct Stated {
    /// Each digest of hidden words, and the rows.
    words: HashMap<Sha, Vec<Sha>>,
    /// The public files in chunks by their size: row and stream.
    files: HashMap<u64, Vec<(Sha, String)>>,
}

/// The size and the stream of a public file in chunks, as `file_row_of` in `src/ask/blobs.rs` reads them. The list of a sealed one
/// names its stream, so no other file has the same.
fn file_in_chunks(row: &AdmittedRow) -> Option<(u64, String)> {
    let body = row
        .payload
        .get_text("body")
        .filter(|_| row.family == FILE_FAMILY)?;
    if body.get_text("epoch").is_some() || body.get_text("digest").is_some() {
        return None;
    }
    let stream = body.get_text("stream_id")?.as_text()?.to_owned();
    Some((body.get_text("size")?.as_u64()?, stream))
}

/// The name in `News::unfinished`.
const GO_LATER: &str = "taking away bytes that a takedown names";
/// The same, for what an open could not do. How many there are is not known.
const OPEN_LEFT: &str = "taking away bytes without a row, which the open could not";

impl Waits {
    fn later(&self) -> std::sync::MutexGuard<'_, BTreeSet<Sha>> {
        self.later.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// These bytes have no row and were to go. They go with the next upkeep, and the host is told until then.
    pub(super) fn go_later(&self, store: &CegStore, sha: Sha) {
        let mut later = self.later();
        later.insert(sha);
        let left = later.len() as u64;
        store.absence().unfinished(GO_LATER, left, None);
    }

    /// These bytes went after all.
    pub(super) fn has_gone(&self, store: &CegStore, sha: &Sha) {
        let mut later = self.later();
        if later.remove(sha) {
            let left = later.len() as u64;
            store.absence().unfinished(GO_LATER, left, None);
        }
    }

    /// The same for all that a cut delete left: with one blob others can go, a file's list with its pieces.
    pub(super) fn go_later_if_going(&self, store: &CegStore) -> Done<()> {
        for note in under(store, spaces::BLOB_GOING, &[])? {
            let sha = sha_at(&note, 0)?;
            if work::is_going(store, &sha)? {
                self.go_later(store, sha);
            }
        }
        Ok(())
    }

    /// An open could not take away the bytes without a row. The next upkeep does it, and the host is told until then.
    pub(super) fn open_left_some(&self, absence: &Absence) {
        self.open_left.store(true, Ordering::Relaxed);
        absence.unfinished(OPEN_LEFT, 1, None);
    }

    /// Do what the open could not, and take away what [`Self::go_later`] noted, but for what is held again by now, or named by nothing any more.
    pub(in crate::store::ceg) fn go_now(
        &self,
        s: &Statements,
        pieces: Option<&PieceBytes>,
    ) -> Done<()> {
        let store = s.store;
        let _alone = s.lock();
        if self.open_left.load(Ordering::Relaxed) {
            match work::clear(store, store.absence()) {
                Err(e) if disk_takes_none(&e) => return Ok(()),
                done => done?,
            }
            self.open_left.store(false, Ordering::Relaxed);
            store.absence().unfinished(OPEN_LEFT, 0, None);
        }
        self.nothing_is_left(s, pieces, &[]).map(|_| ())
    }

    /// **Is nothing left of bytes that were to go?** The strict one of two questions: `has_blob` says "no" of bytes that nobody is given any
    /// more, also while they still lie in a file, and this says that they are gone. Whoever writes down that an act is carried out to its
    /// end asks this. It takes away what it can: what [`Self::go_later`] noted, what a cut delete left, and `named`, the bytes that the act
    /// names, but nothing that has a row. No: something is there still, for the disk took no removal.
    ///
    /// Where facts were lost, bytes of `named` without a row may be somebody's, and stay without being counted.
    ///
    /// **Call it with the backend's lock held.**
    pub(in crate::store::ceg) fn nothing_is_left(
        &self,
        s: &Statements,
        pieces: Option<&PieceBytes>,
        named: &[Sha],
    ) -> Done<bool> {
        let store = s.store;
        let mut all = self.later().clone();
        let noted = all.len();
        for note in under(store, spaces::BLOB_GOING, &[])? {
            all.insert(sha_at(&note, 0)?);
        }
        if store.absence().sure() {
            all.extend(named);
        }
        let mut left = 0;
        for sha in all {
            let there = store.has_piece(&sha)? || pieces.is_some_and(|p| p.has_file(&sha));
            let to_go = || {
                let named = !notices_of(store, &sha)?.is_empty();
                Done::Ok(named || work::is_going(store, &sha)?)
            };
            if there && !is_held(store, &sha)? && to_go()? {
                match store.remove_piece(&sha) {
                    Err(e) if disk_takes_none(&e) => {
                        self.later().insert(sha);
                        left += 1;
                        continue;
                    }
                    done => _ = done?,
                }
            }
            self.later().remove(&sha);
        }
        if noted > 0 || left > 0 {
            store.absence().unfinished(GO_LATER, left, None);
        }
        Ok(left == 0)
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, BTreeSet<Sha>> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// It reads the whole store the first time, so whoever will ask under the writer's lock
    /// calls it before it takes that.
    pub(super) fn stated(&self, s: &Statements) -> Done<&Stated> {
        if let Some(made) = self.stated.get() {
            return Ok(made);
        }
        let mut stated = Stated::default();
        let mut after = 0;
        loop {
            let page = s.store.feed(after, 256)?;
            let Some(last) = page.last() else { break };
            after = last.number;
            for held in page.into_iter().filter(|h| !h.erased) {
                let Some(bytes) = s.statement(&held.statement)? else {
                    continue;
                };
                // a signed object states none, and neither does what is no row
                let Ok(row) = decode_statement(&bytes) else {
                    continue;
                };
                for digest in erasable::digests(&row.payload) {
                    let rows = stated.words.entry(digest).or_default();
                    if !rows.contains(&held.row) {
                        rows.push(held.row);
                    }
                }
                if let Some((size, stream)) = file_in_chunks(&row) {
                    let files = stated.files.entry(size).or_default();
                    if !files.iter().any(|(row, _)| *row == held.row) {
                        files.push((held.row, stream));
                    }
                }
            }
        }
        Ok(self.stated.get_or_init(|| stated))
    }

    /// Did a delete of these bytes wait since the open, and would it wait now? It counts nothing.
    pub(super) fn still(&self, s: &Statements, absence: &Absence, sha: &Sha) -> Done<bool> {
        let asked = self.asked().contains(sha);
        Ok(asked && why(s, absence, self, sha)?.is_some())
    }

    /// Does a delete of these bytes have to wait? Then it is noted and told.
    pub(super) fn has_to(&self, s: &Statements, absence: &Absence, sha: &Sha) -> Done<bool> {
        let Some(why) = why(s, absence, self, sha)? else {
            self.asked().remove(sha);
            return Ok(false);
        };
        absence.deletion_waits(match why {
            WhyLeft::ADamagedRowMayNeedThem { .. } if notices_of(s.store, sha)?.is_empty() => {
                "bytes left: a damaged row may still need them"
            }
            WhyLeft::ADamagedRowMayNeedThem { .. } => {
                "withdrawn words left: a damaged row may still need them"
            }
            WhyLeft::ItsRecordMayBeLost { .. } => {
                "words left: another row states their digest, and its record may be lost"
            }
            WhyLeft::AnotherFileMayHaveThem { .. } => {
                "bytes of a file left: another file of the same size may have them"
            }
            WhyLeft::NobodyKnowsWhoseStream { .. } => {
                "bytes of a stream left: whose it is may be lost"
            }
            WhyLeft::ADamagedRecordHidesIt => {
                "bytes left: a damaged record hides whether they are needed"
            }
            _ => "a chunk left that a held file may still need",
        });
        self.asked().insert(*sha);
        Ok(true)
    }
}

/// What these bytes have to wait for, and with them the children that a delete of a root takes along. A damaged record in the way is
/// something to wait for too: as an error it would name no bytes, and nobody could end it.
fn why(s: &Statements, absence: &Absence, waits: &Waits, sha: &Sha) -> Done<Option<WhyLeft>> {
    match judged(s, absence, waits, sha) {
        Err(Failed::Store(ceg_store::Error::Damaged { .. })) => {
            Ok(Some(WhyLeft::ADamagedRecordHidesIt))
        }
        judged => judged,
    }
}

fn judged(s: &Statements, absence: &Absence, waits: &Waits, sha: &Sha) -> Done<Option<WhyLeft>> {
    let mut withdrawn = BTreeSet::new();
    for notice in notices_of(s.store, sha)? {
        // A header that is lost or cannot be read says nothing, and then the bytes stay.
        let header = erase::header_of(s.store, &notice).map_err(|e| match e {
            Failed::Store(e) => Failed::Store(e),
            Failed::Own(e) => BlobError::Backend(e.to_string()).into(),
        })?;
        let Some(header) = header else { continue };
        if header.legal_basis != WITHDRAWAL_DESCENT_BASIS {
            return Ok(None);
        }
        withdrawn.extend(target_of(&header.notice_jcs));
    }
    let mut going = vec![*sha];
    for k in under(s.store, spaces::ROOT_CHILD, sha)? {
        if let Some(child) = s.store.fact(spaces::ROOT_CHILD, &k)? {
            going.push(sha_at(&child, 0)?);
        }
    }
    for one in &going {
        if let Some(row) = s.damaged_row_that_needs(one)? {
            return Ok(Some(WhyLeft::ADamagedRowMayNeedThem { row: row.0 }));
        }
    }
    if let Some(why) = another_row(s, absence, waits, sha, &withdrawn)? {
        return Ok(Some(why));
    }
    if !absence.sure() && is_held(s.store, sha)? {
        let listed = from_manifests::that_list(s.store, sha)?;
        let other = another_file(s, waits, sha, &listed)?;
        if let Some(l) = listed.into_iter().find(|l| l.streams.is_empty()) {
            let manifest = l.manifest;
            return Ok(Some(WhyLeft::AFileMayNeedThem { manifest }));
        }
        if other.is_some() {
            return Ok(other);
        }
    }
    if !is_held(s.store, sha)? {
        return Ok(None);
    }
    // of a stream as its chunk, or as the manifest of it: the keys say which
    let mut streams = BTreeSet::new();
    for space in [spaces::STREAM_OF_CHUNK, spaces::DAG_CHUNK] {
        for k in under(s.store, space, sha)? {
            streams.insert(sha_at(&k, 32)?);
        }
    }
    for of in &streams {
        let known = match first_under(s.store, spaces::STREAM_HEAD, of)? {
            // a damaged one names nobody, and that is known also where nothing is lost
            Some(head) => or_passed_over(s.store.fact(spaces::STREAM_HEAD, &head))?.is_some(),
            None => absence.sure(),
        };
        if !known {
            return Ok(Some(match super::name_of(s.store, of)? {
                Some(stream) => WhyLeft::NobodyKnowsWhoseStream { stream },
                None => WhyLeft::ADamagedRecordHidesIt,
            }));
        }
    }
    Ok(None)
}

/// The row that a withdrawal's header is about, as `src/ask/disclosures.rs` writes it.
fn target_of(notice: &str) -> Option<Sha> {
    let notice: serde_json::Value = serde_json::from_str(notice).ok()?;
    let mut row = Sha::default();
    hex::decode_to_slice(notice.get("target")?.as_str()?, &mut row).ok()?;
    Some(row)
}

/// Where facts were lost: a held row that may have had these words too, though no record says so. Not a row whose words are
/// withdrawn, by its header.
///
/// A lost record whose key the index still has is no such case: it is in the list of the rows that had the words. **Where nobody knows
/// the key, each held row counts that has the digest among its hidden words and no record**.
fn another_row(
    s: &Statements,
    absence: &Absence,
    waits: &Waits,
    sha: &Sha,
    withdrawn: &BTreeSet<Sha>,
) -> Done<Option<WhyLeft>> {
    if absence.sure() {
        return Ok(None);
    }
    // a sealed copy is at an address of its own, and its seal says of which words it is
    let mut digests = BTreeSet::from([*sha]);
    for k in under(s.store, spaces::SEAL_AT, sha)? {
        digests.insert(sha_at(&k, 32)?);
    }
    let mut known = withdrawn.clone();
    for k in under(s.store, spaces::BLOBS_RECEIVED, sha)? {
        known.insert(sha_at(&k, 32)?);
    }
    let stated = waits.stated(s)?;
    for row in digests.iter().filter_map(|d| stated.words.get(d)).flatten() {
        // it may have been erased since
        if !known.contains(row) && s.store.voices(row)?.iter().any(|v| !v.erased) {
            return Ok(Some(WhyLeft::ItsRecordMayBeLost { row: *row }));
        }
    }
    Ok(None)
}

/// Where facts were lost: a held row of a public file that may have the same list of chunks, for it states the same size, and
/// nothing tells whoever deletes that this list or this chunk is of its stream. Not if its stream has a list of its own.
fn another_file(
    s: &Statements,
    waits: &Waits,
    sha: &Sha,
    listed: &[from_manifests::Lists],
) -> Done<Option<WhyLeft>> {
    let mut manifests: BTreeSet<Sha> = listed.iter().map(|l| l.manifest).collect();
    if work::row_of(s.store, sha)?.is_some_and(|r| r.kind == "chunk_dag") {
        manifests.insert(*sha);
    }
    // the streams that the reads before a delete name
    let mut told: BTreeSet<Sha> = listed
        .iter()
        .flat_map(|l| &l.streams)
        .map(|s| hash(s))
        .collect();
    for k in under(s.store, spaces::STREAM_OF_CHUNK, sha)? {
        told.insert(sha_at(&k, 32)?);
    }
    for k in under(s.store, spaces::DAG_CHUNK, sha)? {
        told.insert(sha_at(&k, 32)?);
    }
    let stated = waits.stated(s)?;
    for manifest in &manifests {
        let Some(row) = work::row_of(s.store, manifest)?.filter(|r| r.is_clear_manifest()) else {
            continue;
        };
        let size = u64::try_from(row.size).unwrap_or_default();
        for (row, stream) in stated.files.get(&size).into_iter().flatten() {
            let of = hash(stream);
            if told.contains(&of) || s.store.voices(row)?.iter().all(|v| v.erased) {
                continue;
            }
            let mut its_own = false;
            for k in under(s.store, spaces::DAG_OF_STREAM, &of)? {
                let its = sha_at(&k, 32)?;
                its_own |= !manifests.contains(&its) && is_held(s.store, &its)?;
            }
            if !its_own {
                return Ok(Some(WhyLeft::AnotherFileMayHaveThem { row: *row }));
            }
        }
    }
    Ok(None)
}

impl CegBackend {
    /// **Bytes that were to go and are still in a file**, each once, with why, and with what ends the wait. No bytes are lost by it.
    /// Ask it when the store's news has something in `waiting`, or has lost records, and not at each turn: it looks at every blob, and
    /// after a loss, the first time, at every held statement.
    ///
    /// A wait ends by itself where the damaged row is offered again and can be read: the next
    /// [`Engine::withdrawal_sweep`](crate::Engine::withdrawal_sweep) knows then whether that row needs the bytes, and takes them if
    /// not. Where nobody has the row, somebody judges it, and says [`CegBackend::delete_bytes_left`].
    ///
    /// Not listed after a new open, until the sweep has asked for them again: bytes that no tombstone names, such as a file's.
    ///
    /// # Errors
    /// The store's.
    pub async fn bytes_left(&self) -> Result<Vec<BytesLeft>, BlobError> {
        let absence = self.absence();
        let files = self.news().bytes_without_record.unwrap_or_default();
        let open = self.open.clone();
        self.statements("bytes_left", move |s| {
            let mut left = vec![];
            for (sha256, len) in files {
                // found by the open, and gone since
                if open.pieces.as_ref().is_some_and(|p| !p.has_file(&sha256)) {
                    continue;
                }
                let notices = notices_of(s.store, &sha256)?;
                if notices.is_empty() || is_held(s.store, &sha256)? {
                    continue;
                }
                let why = why(&s, &absence, &open.waits, &sha256)?.unwrap_or(WhyLeft::NoRecord);
                left.push(BytesLeft::of(sha256, len, notices, why));
            }
            // the lists of chunks behind the chunks: without its list nothing says any more that a chunk has to wait
            let mut lists = vec![];
            let asked = open.waits.asked().clone();
            for k in under(s.store, spaces::BLOB, &[])? {
                let sha256 = sha_at(&k, 0)?;
                let notices = notices_of(s.store, &sha256)?;
                if notices.is_empty() && !asked.contains(&sha256) {
                    continue;
                }
                if let Some(why) = why(&s, &absence, &open.waits, &sha256)? {
                    let row = work::row_of(s.store, &sha256)?;
                    let len = row.as_ref().and_then(|r| r.piece).unwrap_or_default();
                    let is_list = row.is_some_and(|r| r.kind == "chunk_dag");
                    let to = if is_list { &mut lists } else { &mut left };
                    to.push(BytesLeft::of(sha256, len, notices, why));
                }
            }
            left.append(&mut lists);
            Ok(left)
        })
        .await
    }

    /// **Somebody has judged that nothing needs these bytes any more**: they go now, for good. Only what is in
    /// [`CegBackend::bytes_left`] goes; for all else the answer is `false`, and nothing was done.
    ///
    /// # Errors
    /// The store's.
    pub async fn delete_bytes_left(&self, sha256: &[u8; 32]) -> Result<bool, BlobError> {
        let (sha, absence, open) = (*sha256, self.absence(), self.open.clone());
        self.statements("delete_bytes_left", move |s| {
            if !absence.sure() {
                open.waits.stated(&s)?;
            }
            let alone = s.lock();
            let no_row = has_bytes_without_a_row(s, &absence, open.pieces.as_deref(), &sha)?;
            let asked = open.waits.asked().contains(&sha) || !notices_of(s.store, &sha)?.is_empty();
            let waits =
                asked && is_held(s.store, &sha)? && why(&s, &absence, &open.waits, &sha)?.is_some();
            if !no_row && !waits {
                return Ok(false);
            }
            work::delete(s.store, &alone, &sha)?;
            open.waits.asked().remove(&sha);
            Ok(true)
        })
        .await
    }
}

impl BytesLeft {
    fn of(sha256: Sha, len: u64, notices: Vec<String>, why: WhyLeft) -> Self {
        let remedy = match why {
            WhyLeft::NoRecord | WhyLeft::ADamagedRecordHidesIt => {
                "judge whether another row needs them, then Engine::delete_bytes_left with this hash"
            }
            WhyLeft::AFileMayNeedThem { .. } => {
                "judge whether the file of this manifest is still wanted, then Engine::delete_bytes_left with this hash"
            }
            WhyLeft::ItsRecordMayBeLost { .. } => {
                "this row offered again with its words, and they are its; or judge that it never had them, then Engine::delete_bytes_left with this hash"
            }
            WhyLeft::AnotherFileMayHaveThem { .. } => {
                "judge whether the file of this row has the same bytes. If not: Engine::delete_bytes_left with each hash in the order of the list, or with that of the manifest and then Engine::withdrawal_sweep"
            }
            WhyLeft::NobodyKnowsWhoseStream { .. } => {
                "judge whose file it is. If it is to stay: Engine::delete_bytes_left with the hash of its manifest alone, and the manifest offered again with its head, which is not taken in while that is held. If not: with each hash"
            }
            WhyLeft::ADamagedRowMayNeedThem { .. } => {
                "the damaged row offered again, then Engine::withdrawal_sweep; or judge that row, then Engine::delete_bytes_left with this hash"
            }
        };
        Self {
            sha256,
            len,
            notices,
            why,
            remedy,
        }
    }
}
