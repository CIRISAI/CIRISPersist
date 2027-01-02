//! **A copy of the store while the node runs** (CIRISPersist#1389). The page for an operator is `design/ceg-store/COPY.md`.
use std::path::PathBuf;

use super::{BackendDispatch, Engine};
use crate::store::ceg::{CegBackend, StoreCopy, StoreCopyChecked};

impl Engine {
    /// **Copy the store into the folder `to`, while the node runs.** `to` must not be there, or have no file in it, and must not lie in the store's own folder. The copy has the state of one moment,
    /// [`StoreCopy::made`]: all that was confirmed until then, and nothing else. `None` for SQLite and Postgres, which have a way of their own.
    ///
    /// Reads go on all the time, and so do writers while nearly all is copied. **Writers wait only while what was written meanwhile is copied.**
    /// It asks for as much room as the store takes, and 16 MB more, all of it before it begins.
    ///
    /// Only one copy is made at a time. **If this call is cancelled the copy goes on to its end**, and until then another one is refused.
    ///
    /// A folder is a copy only once this has returned: one that was cut off says so itself, and no node starts on it. Look at each with [`Self::check_store_copy`].
    ///
    /// **To put it back:** stop the node, move the store's folder away, put the copy in its place, start the node. From then on [`Self::store_news`] says it at every start
    /// (`from_a_copy`), for the copy has an older state of everything, and the news are not well until [`Self::copy_was_judged`].
    ///
    /// **No erasure reaches a copy, and nobody can make it so.** What a person had erased, what was taken down, and every key that this device deleted after the copy was made are in it still, whatever was
    /// promised. So whoever makes copies has to let them go in time. And **a copy is to be kept as the store itself is**: the key that opens this device's private content (the content master) lies in it
    /// as it lies in the store, in plain where the node has a software key. Where hardware keeps the key it is not in the copy, and neither is this node's signing key anywhere: without those a copy gives back a store that
    /// cannot open its own private content.
    ///
    /// **Never start two nodes from one store and its copy**: both would sign and count as the same device.
    ///
    /// # Errors
    /// There is something in that place, or not enough room, or another copy is being made; or the disk's. Then nothing of it is left, as far as the disk lets it go, and the store goes on.
    pub async fn copy_store(
        &self,
        to: impl Into<PathBuf>,
    ) -> Result<Option<StoreCopy>, crate::store::Error> {
        match &self.backend {
            BackendDispatch::Ceg(b) => b.copy_store(to).await.map(Some),
            _ => Ok(None),
        }
    }

    /// **The host has judged what it means that this store was put back from a copy** ([`crate::store::ceg::FromACopy`]): what the peers have was fetched, and what this node had already said to others and does not
    /// know any more is dealt with. [`Self::store_news`] goes on saying where the store came from, and is well again. `false`: it came from no copy, or that was said before, as always on SQLite and Postgres.
    ///
    /// **Nobody but the host can know this**, and Persist never calls it by itself.
    ///
    /// # Errors
    /// The store's. Then it is as before.
    pub async fn copy_was_judged(&self) -> Result<bool, crate::store::Error> {
        match &self.backend {
            BackendDispatch::Ceg(b) => b.copy_was_judged().await,
            _ => Ok(false),
        }
    }

    /// **Look at a copy before it is needed**: every file is there as the copy says, by its length and its checksum, every statement, record and blob can be read, and the index says what the logs say. It needs no engine of that store, and it changes nothing
    /// in the folder. What is wrong is named in [`StoreCopyChecked::wrong`], without any text; if that is empty the copy can be put back. **Look at it where it lies before it is used**: a start compares only the lengths.
    ///
    /// It reads all of the copy, and holds an index of all its statements in memory: for 200,000 some 500 MB. So run it where there is room for that, and not on a phone.
    ///
    /// # Errors
    /// The folder is no whole copy: it was cut off, or it was put back and is a store now. Or the disk's.
    pub async fn check_store_copy(
        folder: impl Into<PathBuf>,
    ) -> Result<StoreCopyChecked, crate::store::Error> {
        CegBackend::check_store_copy(folder).await
    }
}
