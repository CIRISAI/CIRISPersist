//! **Bytes that were to go and are still in a file.** A delete cannot be undone. So where it would rest on "nothing else needs
//! these bytes", and this store knows of something that may, it waits, and the host is told: how often, and here which bytes and why.
//! A takedown or a purge that names the bytes itself is no such guess, and takes them.
use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use super::facts::{first_under, hash, is_there, links_of, or_passed_over, sha_at, under, Sha};
use super::{from_manifests, has_bytes_without_a_row, is_held, notices_of, work, Done};
use crate::federation::edition2::store::ROW_TYP;
use crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS;
use crate::federation::BlobError;
use crate::store::ceg::held::Statements;
use crate::store::ceg::lost::Absence;
use crate::store::ceg::rule::typ_of;
use crate::store::ceg::{erase, spaces, CegBackend, Failed};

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
    /// This held row had these words too, by a record that is among the lost ones.
    ItsRecordIsLost {
        /// The row.
        row: [u8; 32],
    },
    /// This held row states their digest and has no record that it had them. Facts were lost and nobody knows which, so the
    /// record may be one of them. **A row that only quotes the digest looks the same.**
    ItsRecordMayBeLost {
        /// The row.
        row: [u8; 32],
    },
    /// They are of this stream, and the head that says whose it is may be lost.
    NobodyKnowsWhoseStream {
        /// The stream.
        stream: String,
    },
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

/// What a delete was asked for since the open and left.
#[derive(Default)]
pub(in crate::store::ceg) struct Waits(Mutex<BTreeSet<Sha>>);

impl Waits {
    fn all(&self) -> std::sync::MutexGuard<'_, BTreeSet<Sha>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does a delete of these bytes have to wait? Then it is noted and told.
    pub(super) fn has_to(&self, s: &Statements, absence: &Absence, sha: &Sha) -> Done<bool> {
        let Some(why) = why(s, absence, sha)? else {
            self.all().remove(sha);
            return Ok(false);
        };
        absence.deletion_waits(match why {
            WhyLeft::ADamagedRowMayNeedThem { .. } if notices_of(s.store, sha)?.is_empty() => {
                "bytes left: a damaged row may still need them"
            }
            WhyLeft::ADamagedRowMayNeedThem { .. } => {
                "withdrawn words left: a damaged row may still need them"
            }
            WhyLeft::ItsRecordIsLost { .. } => {
                "words left: the record that another row had them is lost"
            }
            WhyLeft::ItsRecordMayBeLost { .. } => {
                "words left: another row states their digest, and its record may be lost"
            }
            WhyLeft::NobodyKnowsWhoseStream { .. } => {
                "bytes of a stream left: whose it is may be lost"
            }
            _ => "a chunk left that a held file may still need",
        });
        self.all().insert(*sha);
        Ok(true)
    }
}

/// What these bytes have to wait for, and with them the children that a delete of a root takes along.
fn why(s: &Statements, absence: &Absence, sha: &Sha) -> Done<Option<WhyLeft>> {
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
    if let Some(why) = another_row(s, absence, sha, &withdrawn)? {
        return Ok(Some(why));
    }
    if !absence.sure() && is_held(s.store, sha)? {
        let listed = from_manifests::that_list(s.store, sha)?;
        if let Some(l) = listed.into_iter().find(|l| l.stream.is_none()) {
            let manifest = l.manifest;
            return Ok(Some(WhyLeft::AFileMayNeedThem { manifest }));
        }
        // of a stream as its chunk, or as the manifest of it
        let mut streams = vec![];
        for k in under(s.store, spaces::STREAM_OF_CHUNK, sha)? {
            let stream = or_passed_over(s.store.fact(spaces::STREAM_OF_CHUNK, &k))?;
            streams.extend(stream.map(|s| String::from_utf8_lossy(&s).into_owned()));
        }
        streams.extend(links_of(s.store, sha)?.into_iter().map(|l| l.2));
        for stream in streams {
            let of = hash(&stream);
            let there = first_under(s.store, spaces::STREAM_HEAD, &of)?.is_some();
            // where the store knows what it lost, and this is not among it, there never was one
            let never = absence
                .lost_under(spaces::STREAM_HEAD, &of)
                .is_some_and(|lost| lost.is_empty());
            if !there && !never {
                return Ok(Some(WhyLeft::NobodyKnowsWhoseStream { stream }));
            }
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
/// Where the store knows which facts it lost, only a lost record counts. **Where it does not, each held row counts that has the
/// digest in it and no record**, and to find one it reads every held statement.
fn another_row(
    s: &Statements,
    absence: &Absence,
    sha: &Sha,
    withdrawn: &BTreeSet<Sha>,
) -> Done<Option<WhyLeft>> {
    if absence.sure() {
        return Ok(None);
    }
    if let Some(lost) = absence.lost_under(spaces::BLOBS_RECEIVED, sha) {
        for key in lost {
            let row = sha_at(&key, 32)?;
            // come again since, or gone, or withdrawn
            let has_it = is_there(s.store, spaces::BLOBS_RECEIVED, &key)?;
            let held = s.store.voices(&row)?.iter().any(|v| !v.erased);
            if !has_it && held && !withdrawn.contains(&row) {
                return Ok(Some(WhyLeft::ItsRecordIsLost { row }));
            }
        }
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
    let mut after = 0;
    loop {
        let page = s.store.feed(after, 256)?;
        let Some(last) = page.last() else {
            return Ok(None);
        };
        after = last.number;
        for held in page {
            if held.erased || known.contains(&held.row) {
                continue;
            }
            let Some(bytes) = s.statement(&held.statement)? else {
                continue;
            };
            let has_one = bytes
                .windows(32)
                .any(|w| Sha::try_from(w).is_ok_and(|w| digests.contains(&w)));
            if has_one && typ_of(&bytes).is_none_or(|t| t == ROW_TYP) {
                return Ok(Some(WhyLeft::ItsRecordMayBeLost { row: held.row }));
            }
        }
    }
}

impl CegBackend {
    /// **Bytes that were to go and are still in a file**, each once, with why, and with what ends the wait. No bytes are lost by it.
    /// Ask it when the store's news has something in `waiting`, or has lost records, and not at each turn: it looks at every blob, and
    /// where nobody knows which facts were lost it reads every held statement for each that a tombstone names.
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
                let why = why(&s, &absence, &sha256)?.unwrap_or(WhyLeft::NoRecord);
                left.push(BytesLeft::of(sha256, len, notices, why));
            }
            let asked = open.waits.all().clone();
            for k in under(s.store, spaces::BLOB, &[])? {
                let sha256 = sha_at(&k, 0)?;
                let notices = notices_of(s.store, &sha256)?;
                if notices.is_empty() && !asked.contains(&sha256) {
                    continue;
                }
                if let Some(why) = why(&s, &absence, &sha256)? {
                    let row = work::row_of(s.store, &sha256)?;
                    let len = row.and_then(|r| r.piece).unwrap_or_default();
                    left.push(BytesLeft::of(sha256, len, notices, why));
                }
            }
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
            let alone = s.lock();
            let no_row = has_bytes_without_a_row(s, &absence, open.pieces.as_deref(), &sha)?;
            let asked = open.waits.all().contains(&sha) || !notices_of(s.store, &sha)?.is_empty();
            let waits = asked && is_held(s.store, &sha)? && why(&s, &absence, &sha)?.is_some();
            if !no_row && !waits {
                return Ok(false);
            }
            work::delete(s.store, &alone, &sha)?;
            open.waits.all().remove(&sha);
            Ok(true)
        })
        .await
    }
}

impl BytesLeft {
    fn of(sha256: Sha, len: u64, notices: Vec<String>, why: WhyLeft) -> Self {
        let remedy = match why {
            WhyLeft::NoRecord => {
                "judge whether another row needs them, then CegBackend::delete_bytes_left with this hash"
            }
            WhyLeft::AFileMayNeedThem { .. } => {
                "judge whether the file of this manifest is still wanted, then CegBackend::delete_bytes_left with this hash"
            }
            WhyLeft::ItsRecordIsLost { .. } | WhyLeft::ItsRecordMayBeLost { .. } => {
                "this row offered again with its words, and they are its; or judge that it never had them, then CegBackend::delete_bytes_left with this hash"
            }
            WhyLeft::NobodyKnowsWhoseStream { .. } => {
                "judge whose file it is. If it is to stay: CegBackend::delete_bytes_left with the hash of its manifest alone, and the manifest offered again with its head, which is not taken in while that is held. If not: with each hash"
            }
            WhyLeft::ADamagedRowMayNeedThem { .. } => {
                "the damaged row offered again, then Engine::withdrawal_sweep; or judge that row, then CegBackend::delete_bytes_left with this hash"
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
