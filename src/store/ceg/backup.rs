//! **A copy of the store while the node runs** (CIRISPersist#1389; `design/ceg-store/COPY.md`): made, looked at, and told of once it was put back. The work is the store's
//! own (`ceg_store::store::Copying`). Here is what the backend adds: its one lock for writers, the time, and words for a host.
use std::fmt;
use std::path::{Path, PathBuf};

use ceg_store::store::{check_copy_in, place_for_a_copy, Copied, NotRight, Settings};
use chrono::{DateTime, Utc};

use super::lost::Place;
use super::rule::CegRule;
use super::{said, spaces, Broke, CegBackend};

/// The time as the store keeps it.
pub(super) fn now() -> u64 {
    u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0)
}

fn time(ms: u64) -> DateTime<Utc> {
    let ms = i64::try_from(ms).unwrap_or_default();
    DateTime::from_timestamp_millis(ms).unwrap_or_default()
}

/// **This store was put back from a copy** ([`super::News::from_a_copy`]). It has an older state of everything: statements that were erased since the copy was made are there
/// again, and so are keys that this device had deleted and tasks that were done. What was written since is not there, **and others may have been told of it**: that this node halted, took or
/// gave up a seat, revoked a key, erased something, which number the last key of a room had, and where its streams and logs ended.
///
/// **So let the node fetch from its peers first. Until then mint no room key, sign no head of a stream or a log, change no seat, and take no "there is no halt" as true.** Then say that it is
/// judged ([`crate::Engine::copy_was_judged`]). `design/ceg-store/COPY.md` has what to look at.
///
/// Both times are 1970 if the file that has them is damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct FromACopy {
    /// When the copy was made: the state was that of this moment.
    pub made: DateTime<Utc>,
    /// When a node was started on it for the first time.
    pub put_back: DateTime<Utc>,
    /// The host has said that it is judged. Until then [`super::News::is_well`] is false.
    pub judged: bool,
}

impl From<ceg_store::store::FromACopy> for FromACopy {
    fn from(f: ceg_store::store::FromACopy) -> Self {
        Self {
            made: time(f.made),
            put_back: time(f.put_back),
            judged: f.judged,
        }
    }
}

/// A copy, by what it says of itself ([`crate::Engine::copy_store`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct StoreCopy {
    /// The state is that of this moment.
    pub made: DateTime<Utc>,
    /// How many statements, the erased ones among them. `None`: the store's index was broken, and the copy is whole all the same.
    pub statements: Option<u64>,
    /// How many records of this device, those of blobs among them. `None`: the same.
    pub records: Option<u64>,
    /// How many files.
    pub files: u64,
    /// How many bytes they have.
    pub bytes: u64,
    /// What lay in the store's folder, is none of the store's files, and is not in the copy.
    pub left_out: Vec<String>,
}

impl From<Copied> for StoreCopy {
    fn from(c: Copied) -> Self {
        Self {
            made: time(c.made),
            statements: c.statements,
            records: c.facts,
            files: c.files,
            bytes: c.bytes,
            left_out: c.left_out,
        }
    }
}

/// What a look at a copy found ([`crate::Engine::check_store_copy`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreCopyChecked {
    /// What the copy says of itself.
    pub copy: StoreCopy,
    /// How many statements there are.
    pub statements: u64,
    /// How many records of this device, those of blobs among them.
    pub records: u64,
    /// How many blobs. Each was read.
    pub blobs: u64,
    /// **What is not as it should be, by its name.** Empty: all is there and all of it reads. In words: `to_string`.
    pub wrong: Vec<WrongInCopy>,
}

/// Something that is wrong in a copy. The store that it was made from may have had it then already, and says so in its news. Its `Debug` has no key of a record.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrongInCopy {
    /// This file is missing, has another length, or is none of the copy's. **A node does not start on such a copy.**
    File(String),
    /// This file has its length, and not the bytes that were copied: some went wrong since, or it is a file of another copy. A node starts on such a copy and may not see it.
    Bytes(String),
    /// What the copy says of itself is there twice, and one of the two is damaged. The other is enough.
    OwnWord,
    /// Damage in a log or a note.
    Damage(Place),
    /// This statement is there by its id and cannot be read.
    Statement([u8; 32]),
    /// This record of the device is there and cannot be read: its kind, and its key, which can be secret. So the words have only the kind.
    Record(&'static str, Vec<u8>),
    /// These bytes are there by their hash, and not all of them can be read.
    Blob([u8; 32]),
    /// There is a file of bytes with this hash, and no record names it. Where no records are lost the first start removes it.
    BlobWithoutRecord([u8; 32]),
    /// Statements are lost, and nobody knows which.
    StatementsLost,
    /// Records of this device are lost, and nobody knows which.
    RecordsLost,
    /// The index is of no use. The first start makes it again from the logs, and nothing is lost by it.
    NoIndex(Option<Broke>),
    /// The index says something else than the logs. Here it is in words, without a text and without a key of a record.
    Index(String),
    /// The index could not be compared to its end.
    IndexNotCompared,
    /// There are not as many statements or records as the copy says.
    Numbers,
}

impl fmt::Debug for WrongInCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // what it is, in words that have no key
        write!(f, "WrongInCopy({self})")
    }
}

impl fmt::Display for WrongInCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(name) => write!(f, "the file {name} is not as when the copy was made"),
            Self::Bytes(name) => write!(
                f,
                "the file {name} has other bytes than when the copy was made"
            ),
            Self::OwnWord => f.write_str("one of the two places of the file `copied` is damaged"),
            Self::Damage(place) => write!(f, "{:?} in {} at {}", place.kind, place.file, place.at),
            Self::Statement(id) => write!(f, "the statement {} cannot be read", hex::encode(id)),
            Self::Record(kind, _) => write!(f, "a record of the kind {kind} cannot be read"),
            Self::Blob(hash) => write!(f, "the bytes {} cannot be read", hex::encode(hash)),
            Self::BlobWithoutRecord(hash) => {
                write!(f, "no record names the bytes {}", hex::encode(hash))
            }
            Self::StatementsLost => f.write_str("statements are lost, and nobody knows which"),
            Self::RecordsLost => f.write_str("records are lost, and nobody knows which"),
            Self::NoIndex(Some(why)) => write!(f, "the index is of no use ({why:?})"),
            Self::NoIndex(None) => f.write_str("the index is of no use"),
            Self::Index(what) => write!(f, "the index: {what}"),
            Self::IndexNotCompared => f.write_str("the index could not be compared to its end"),
            Self::Numbers => f.write_str("there is not as much as the copy says"),
        }
    }
}

impl From<NotRight> for WrongInCopy {
    fn from(wrong: NotRight) -> Self {
        match wrong {
            NotRight::File(name) => Self::File(name),
            NotRight::Bytes(name) => Self::Bytes(name),
            NotRight::OwnWord => Self::OwnWord,
            NotRight::Damage(d) => Self::Damage(Place::from(&d)),
            NotRight::Statement(id) => Self::Statement(id),
            NotRight::Fact(space, key) => Self::Record(spaces::name_of(space), key),
            NotRight::Piece(hash) => Self::Blob(hash),
            NotRight::NoRecord(hash) => Self::BlobWithoutRecord(hash),
            NotRight::StatementsLost => Self::StatementsLost,
            NotRight::FactsLost => Self::RecordsLost,
            NotRight::NoIndex(why) => Self::NoIndex(why),
            NotRight::Index(difference) => Self::Index(difference.to_string()),
            NotRight::IndexNotCompared => Self::IndexNotCompared,
            NotRight::Numbers => Self::Numbers,
        }
    }
}

impl CegBackend {
    /// [`crate::Engine::copy_store`].
    ///
    /// # Errors
    /// There is something in that place, it lies in the store's own folder, or another copy is being made, as by a call that was cancelled: that one goes on to its end. Or there is not room, or the disk's. Nothing is left of the copy then, as
    /// far as its disk lets it go.
    pub async fn copy_store(
        &self,
        to: impl Into<PathBuf>,
    ) -> Result<StoreCopy, crate::store::Error> {
        let (from, to) = (self.open.path.clone(), to.into());
        self.statements("copy_store", move |s| {
            // what waits to be written too, before the copy is begun
            s.store.flush().or_else(|e| match e {
                // a store that takes no writes can be copied
                ceg_store::Error::Stopped
                | ceg_store::Error::Full
                | ceg_store::Error::IndexBroken => Ok(()),
                e => Err(e),
            })?;
            let target = place_for_a_copy(&from, &to)?;
            let mut copying = s.store.begin_copy(&target)?;
            {
                // so that no work of several commits is copied in its middle
                let _lock = s.lock();
                copying.take_logs(now())?;
            }
            Ok(copying.finish()?.into())
        })
        .await
    }

    /// [`crate::Engine::copy_was_judged`].
    ///
    /// # Errors
    /// The store's. Then it is as before.
    pub async fn copy_was_judged(&self) -> Result<bool, crate::store::Error> {
        let absence = self.absence();
        self.store("copy_was_judged", move |store| {
            let said = store.copy_was_judged()?;
            absence.copy_is_judged();
            Ok(said)
        })
        .await
    }

    /// [`crate::Engine::check_store_copy`].
    ///
    /// # Errors
    /// The folder does not say that it is a whole copy, or the disk's.
    pub async fn check_store_copy(
        folder: impl Into<PathBuf>,
    ) -> Result<StoreCopyChecked, crate::store::Error> {
        let folder = folder.into();
        crate::host::rt::dispatch_blocking(move || Self::check_now(&folder)).await
    }

    fn check_now(folder: &Path) -> Result<StoreCopyChecked, crate::store::Error> {
        let found = check_copy_in(folder, CegRule::default(), Settings::default())
            .map_err(|e| match e {
                // any folder can be asked for, also a store
                ceg_store::Error::CopyNotWhole { file: None } => crate::store::Error::Backend(
                    "ceg: check_store_copy: this folder does not say that it is a whole copy: it was cut off, or it was put back \
                     and is a store now, or it never was a copy"
                        .into(),
                ),
                e => said("check_store_copy", &e),
            })?;
        Ok(StoreCopyChecked {
            copy: found.said.into(),
            statements: found.statements,
            records: found.facts,
            blobs: found.pieces,
            wrong: found.wrong.into_iter().map(WrongInCopy::from).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ceg_store::log::Change;
    use std::time::Duration;

    /// A call that was cancelled holds its place until its thread has ended: a second one is told so and leaves nothing, and a later one makes a copy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_copy_holds_its_place() {
        let home = tempfile::tempdir().unwrap();
        let store = CegBackend::open(home.path().join("store")).await.unwrap();
        let (held, is_held) = std::sync::mpsc::channel();
        let (go, goes) = std::sync::mpsc::channel::<()>();
        let work = store.statements::<_, crate::store::Error, _>("a test", move |s| {
            let _lock = s.lock();
            held.send(()).unwrap();
            goes.recv().unwrap();
            Ok(())
        });
        let others = async {
            tokio::task::spawn_blocking(move || is_held.recv().unwrap())
                .await
                .unwrap();
            let first = store.copy_store(home.path().join("first"));
            assert!(tokio::time::timeout(Duration::from_secs(2), first)
                .await
                .is_err());
            let second = home.path().join("second");
            let refused = tokio::time::timeout(Duration::from_secs(60), store.copy_store(&second));
            let refused = refused.await.expect("it waits for the first one");
            let refused = refused.unwrap_err().to_string();
            assert!(refused.contains("cancelled"), "{refused}");
            assert!(!second.join("copying").exists() && !second.join("copied").exists());
            go.send(()).unwrap();
        };
        let (worked, ()) = tokio::join!(work, others);
        worked.unwrap();
        let later = home.path().join("later");
        let mut made = store.copy_store(&later).await;
        for _ in 0..200 {
            if made.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            made = store.copy_store(&later).await;
        }
        made.unwrap();
        for copy in ["first", "later"] {
            let found = CegBackend::check_store_copy(home.path().join(copy)).await;
            assert_eq!(found.unwrap().wrong, [], "{copy}");
        }
    }

    /// Each open of a store that came from a copy warns of it in the log, once and with both times, and sends a signal, until it is judged. Then the log has an information,
    /// which asks for nothing. Another store says nothing of it.
    #[test]
    fn the_log_says_it_until_it_is_judged() {
        use crate::store::ceg::Signal;
        #[derive(Clone, Default)]
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let says = |from_a_copy| {
            let sink = Sink::default();
            let to = sink.clone();
            let log = tracing_subscriber::fmt()
                .with_writer(move || to.clone())
                .with_ansi(false)
                .finish();
            let opening = ceg_store::store::Opening {
                from_a_copy,
                ..Default::default()
            };
            let absence = tracing::subscriber::with_default(log, || {
                crate::store::ceg::lost::Absence::new(&opening, None)
            });
            let mut signals = absence.signals();
            let sent: Vec<_> = std::iter::from_fn(|| signals.try_recv().ok()).collect();
            let said = sink.0.lock().unwrap().clone();
            (String::from_utf8(said).unwrap(), sent)
        };
        let from = |judged| ceg_store::store::FromACopy {
            made: 86_400_000,
            put_back: 2 * 86_400_000,
            judged,
        };
        let (said, sent) = says(Some(from(false)));
        assert_eq!(sent, [Signal::PutBackFromACopy]);
        assert_eq!(said.matches("PUT BACK FROM A COPY").count(), 1, "{said}");
        assert!(
            said.contains("WARN") && said.contains("copy_was_judged"),
            "{said}"
        );
        assert!(
            said.contains("1970-01-02") && said.contains("1970-01-03"),
            "{said}"
        );
        let (said, sent) = says(Some(from(true)));
        assert_eq!(sent, []);
        assert!(said.contains("INFO") && !said.contains("WARN"), "{said}");
        assert!(
            said.contains("1970-01-03") && !said.contains("copy_was_judged"),
            "{said}"
        );
        assert_eq!(says(None), (String::new(), vec![]));
    }

    /// The key of a record can be secret, and is in no words.
    #[test]
    fn no_words_have_the_key_of_a_record() {
        let key = b"a secret key".to_vec();
        let wrong = WrongInCopy::from(NotRight::Fact(spaces::TASKS, key.clone()));
        let words = format!(
            "{wrong:?} {wrong} {:?}",
            NotRight::Fact(spaces::TASKS, key.clone())
        );
        assert!(
            !words.contains("secret") && !words.contains(&format!("{key:?}")),
            "{words}"
        );
    }

    /// Work of two commits under the backend's lock is in a copy whole, or not at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_work_is_copied_in_its_middle() {
        let home = tempfile::tempdir().unwrap();
        let store = CegBackend::open(home.path().join("store")).await.unwrap();
        let (half, is_half) = std::sync::mpsc::channel();
        let work = store.statements::<_, crate::store::Error, _>("a test", move |s| {
            let _lock = s.lock();
            let put = |key: &[u8]| {
                let (space, value) = (spaces::TASKS, Some(&b"x"[..]));
                s.store.change(&[Change { space, key, value }])
            };
            put(b"first")?;
            half.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(1500));
            put(b"second")?;
            Ok(())
        });
        let to = home.path().join("copy");
        let copy = async {
            tokio::task::spawn_blocking(move || is_half.recv().unwrap())
                .await
                .unwrap();
            store.copy_store(&to).await.unwrap();
        };
        let (worked, ()) = tokio::join!(work, copy);
        worked.unwrap();
        let copy = CegBackend::open(&to).await.unwrap();
        let has = copy.store::<_, crate::store::Error, _>("a test", |s| {
            Ok(s.facts(spaces::TASKS, &[], 9)?)
        });
        assert_eq!(has.await.unwrap(), [b"first".to_vec(), b"second".to_vec()]);
    }
}
