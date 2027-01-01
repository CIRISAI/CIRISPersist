//! **A copy of the store while the node runs** (CIRISPersist#1389; `design/ceg-store/COPY.md`): made, looked at, and told of once it was put back. The work is the store's
//! own (`ceg_store::store::Copying`). Here is what the backend adds: its one lock for writers, the time, and words for a host.
use std::fmt;
use std::path::{Path, PathBuf};

use ceg_store::store::{check_copy_in, Copied, NotRight, Settings, ToFolder};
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
/// again, and so are keys that this device had deleted and tasks that were done. What was written since is not there.
///
/// Both times are 1970 if the file that has them is damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct FromACopy {
    /// When the copy was made: the state was that of this moment.
    pub made: DateTime<Utc>,
    /// When a node was started on it for the first time.
    pub put_back: DateTime<Utc>,
}

impl From<ceg_store::store::FromACopy> for FromACopy {
    fn from(f: ceg_store::store::FromACopy) -> Self {
        Self {
            made: time(f.made),
            put_back: time(f.put_back),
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

/// Something that is wrong in a copy. The store that it was made from may have had it then already, and says so in its news.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrongInCopy {
    /// This file is missing, has another length, or is none of the copy's. **A node does not start on such a copy.**
    File(String),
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

impl fmt::Display for WrongInCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(name) => write!(f, "the file {name} is not as when the copy was made"),
            Self::OwnWord => f.write_str("one of the two places of the file `copied` is damaged"),
            Self::Damage(place) => write!(f, "{:?} in {} at {}", place.kind, place.file, place.at),
            Self::Statement(id) => write!(f, "the statement {} cannot be read", hex::encode(id)),
            Self::Record(kind, _) => write!(f, "a record of the kind {kind} cannot be read"),
            Self::Blob(hash) => write!(f, "the bytes {} cannot be read", hex::encode(hash)),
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
            NotRight::OwnWord => Self::OwnWord,
            NotRight::Damage(d) => Self::Damage(Place::from(&d)),
            NotRight::Statement(id) => Self::Statement(id),
            NotRight::Fact(space, key) => Self::Record(spaces::name_of(space), key),
            NotRight::Piece(hash) => Self::Blob(hash),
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
    /// There is something in that place, it lies in the store's own folder, or another copy is being made; there is not room; or the disk's. Nothing is left of the copy then, as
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
            let target = ToFolder::new(&from, &to)?;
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
