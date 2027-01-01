//! **The author's own copy**, the Engine's verbs over [`crate::ask::own_copy`]:
//! the keys this device holds, the rows waiting for them, the person's answer,
//! and the read-only question "would the author's copy stay here?".

use super::{BackendDispatch, Engine};
use crate::ask::own_copy::{self, Answer, Decision, WaitsFor};
use crate::federation::edition2::names::RowId;
use crate::federation::Error;
use crate::present::Key;
use std::collections::{BTreeMap, BTreeSet};

macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc.as_ref();
                $e
            }
        }
    };
}

/// The scan, boxed: its state is large.
type ScanFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<Vec<(RowId, RowId, Decision, Option<i64>)>, Error>>
            + Send
            + 'a,
    >,
>;

/// A withdrawn row whose copy waits for this device's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnCopyWaiting {
    /// The withdrawn row.
    pub row: RowId,
    /// The withdrawal that waits.
    pub withdrawal: RowId,
    /// When the withdrawal was first held here, microseconds since the epoch.
    pub since_us: Option<i64>,
}

/// What the host has told this node about the keys it holds. An empty set
/// is an answer ("no person's device here"); it is never "never told".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalDeviceKeys {
    /// The host has not reported yet: withdrawn copies of an author wait.
    NeverTold,
    /// The host reported this set (empty: none of the author's keys here).
    Told(BTreeSet<Key>),
}

/// What [`Engine::own_copy_answer`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnCopyAnswered {
    /// Rows the answer was recorded for.
    pub answered: u64,
    /// Rows a delete cut something from.
    pub cut: u64,
}

/// Why nothing of the author's copy would stay here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoneBecause {
    /// The row is not held here.
    NotHeld,
    /// This device holds no key of the author's device list.
    NotADeviceOfTheAuthor,
    /// The person answered delete.
    PersonDeleted,
}

/// "If the author withdrew this row now, would this device's copy stay?"
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnCopyReading {
    /// It stays: the words are here, and for a file the bytes are given
    /// separately (`None`: not a file).
    Stays {
        /// The row's words are held here.
        words_here: bool,
        /// A file's bytes are held here (in the row, or as a blob).
        file_bytes_here: Option<bool>,
    },
    /// Nothing would stay here.
    Gone(GoneBecause),
    /// The device keys were never reported, or the author's device list
    /// cannot be read now.
    NotKnownYet(String),
}

impl Engine {
    /// **Report the keys this device holds** (the author's device keys that
    /// live on it). Replaces the set; callable at any time; an empty set is
    /// an answer (a home server that holds no key of the author's).
    ///
    /// The call **carries out the withdrawals that waited**: it runs
    /// [`Self::withdrawal_sweep`] at once and returns its result, so a
    /// withdrawn message does not stay on other people's nodes until the
    /// next daily run, after a first start or after the set changes.
    ///
    /// # Errors
    /// The sweep's directory errors; the keys are reported either way.
    pub async fn set_local_device_keys(
        &self,
        keys: BTreeSet<Key>,
    ) -> Result<super::WithdrawalSweep, Error> {
        if let Ok(mut g) = self.local_device_keys.write() {
            *g = Some(keys.clone());
        }
        // The CEG store asks whose device this is where a person's word may be lost.
        #[cfg(feature = "ceg")]
        if let BackendDispatch::Ceg(b) = &self.backend {
            let mut keys = keys;
            keys.extend(self.local_derived_key_id().await.ok());
            b.set_device_keys(keys);
        }
        self.withdrawal_sweep().await
    }

    /// What the host has reported: [`LocalDeviceKeys::NeverTold`] until it
    /// does, and [`LocalDeviceKeys::Told`] after, an empty set included.
    #[must_use]
    pub fn local_device_keys(&self) -> LocalDeviceKeys {
        match self.reported_keys() {
            Some(k) => LocalDeviceKeys::Told(k),
            None => LocalDeviceKeys::NeverTold,
        }
    }

    /// The devices of `person` as THIS device reads them
    /// ([`crate::ask::seats::Reader::Device`] from the reported keys; none, or
    /// more than one key reported: [`crate::ask::seats::Reader::Everyone`],
    /// with a verdict line).
    ///
    /// # Errors
    /// As [`crate::ask::seats::devices_of`].
    pub async fn devices_of_for_this_device(
        &self,
        person: &Key,
        history: bool,
    ) -> Result<Vec<crate::ask::seats::Device>, crate::ask::seats::AskError> {
        let keys = self.reported_keys();
        let dir = self.federation_directory();
        crate::ask::seats::devices_of(
            dir.as_ref(),
            person,
            history,
            crate::ask::seats::Reader::of_keys(keys.as_ref()),
        )
        .await
    }

    /// Whether `key_thumbprint` is a member of `room`, as this device reads
    /// the room. See [`Self::devices_of_for_this_device`] for the reader.
    ///
    /// # Errors
    /// As [`crate::ask::seats::room_member`].
    pub async fn room_member_for_this_device(
        &self,
        room: &crate::ask::seats::GroupId32,
        key_thumbprint: [u8; 32],
    ) -> Result<crate::ask::seats::Member, crate::ask::seats::AskError> {
        let keys = self.reported_keys();
        let dir = self.federation_directory();
        crate::ask::seats::room_member(
            dir.as_ref(),
            room,
            key_thumbprint,
            crate::ask::seats::Reader::of_keys(keys.as_ref()),
        )
        .await
    }

    /// Whether `node` answers for `person`, as this device reads it: the
    /// mailbox claim. See [`crate::ask::seats::answers_for`].
    ///
    /// # Errors
    /// As [`crate::ask::seats::answers_for`].
    pub async fn node_answers_for_person(
        &self,
        node: &Key,
        person: &Key,
    ) -> Result<crate::ask::seats::Answers, crate::ask::seats::AskError> {
        let keys = self.reported_keys();
        let dir = self.federation_directory();
        crate::ask::seats::answers_for(
            dir.as_ref(),
            node,
            person,
            crate::ask::seats::Reader::of_keys(keys.as_ref()),
        )
        .await
    }

    /// The reported keys, `None` while never reported.
    pub(super) fn reported_keys(&self) -> Option<BTreeSet<Key>> {
        self.local_device_keys.read().ok().and_then(|g| g.clone())
    }

    /// Shares the cell the reported keys live in with another view of the
    /// same node (the Python surface builds a view per call).
    #[must_use]
    pub(crate) fn with_device_keys_cell(
        mut self,
        cell: std::sync::Arc<std::sync::RwLock<Option<BTreeSet<Key>>>>,
    ) -> Self {
        self.local_device_keys = cell;
        self
    }

    /// Runs `f` with the reported keys in scope, so every cut asks the one
    /// rule ([`own_copy::decide`]).
    pub(super) fn with_own_copy_keys<'a, F>(
        &'a self,
        f: F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = F::Output> + Send + 'a>>
    where
        F: std::future::Future + Send + 'a,
        F::Output: Send + 'a,
    {
        let keys = self.reported_keys();
        Box::pin(own_copy::with_device_keys(keys, f))
    }

    /// Runs `f`, a read of this device's own copy: the CEG store does not withhold a row from it that waits for the person's
    /// word. Never for a door that gives something to anybody else. On the other stores it is `f`.
    pub(super) fn own_reading<'a, F>(
        f: F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = F::Output> + Send + 'a>>
    where
        F: std::future::Future + Send + 'a,
        F::Output: Send + 'a,
    {
        #[cfg(feature = "ceg")]
        let f = crate::store::ceg::for_the_devices_own_reading(f);
        Box::pin(f)
    }

    /// Every held withdrawal's target with the rule's answer for this device.
    pub(super) fn own_copy_scan(&self) -> ScanFuture<'_> {
        Box::pin(self.own_copy_scan_inner())
    }

    async fn own_copy_scan_inner(
        &self,
    ) -> Result<Vec<(RowId, RowId, Decision, Option<i64>)>, Error> {
        use crate::federation::edition2::index_reads::RowSelector;
        let node = self.local_derived_key_id().await.unwrap_or_default();
        self.with_own_copy_keys(async {
            on_backend!(self, b => {
                let ids = crate::ask::rows::select(b, &RowSelector::Targeting)
                    .await
                    .map_err(|e| Error::Backend(format!("own_copy_scan: {e}")))?;
                let mut out = Vec::new();
                for id in ids {
                    let Ok(crate::ask::rows::Loaded::Row(w)) =
                        crate::ask::rows::load_row(b, &id).await
                    else {
                        continue;
                    };
                    if w.row_type != "withdraws" {
                        continue;
                    }
                    let Some(statement) = crate::federation::FederationDirectory::edition2_voices(b, &id)
                        .await?
                        .into_iter()
                        .next()
                    else {
                        continue;
                    };
                    let Some((_, payload)) =
                        crate::federation::edition2::liveness::statement_parts(&statement)
                    else {
                        continue;
                    };
                    let Ok(names) = crate::federation::edition2::names::names_of(&payload) else {
                        continue;
                    };
                    for n in names.iter().filter(|n| n.role == "target") {
                        let Ok(crate::ask::rows::Loaded::Row(t)) =
                            crate::ask::rows::load_row(b, &n.row).await
                        else {
                            continue;
                        };
                        // A withdrawal after which a holder drops nothing asks
                        // nobody whether to keep a copy: a moderator who lays the
                        // duty down withdraws the room's own record.
                        let drops = crate::ask::disclosures::descent_of(b, &n.row)
                            .await
                            .map_err(|e| Error::Backend(format!("own_copy_scan: {e}")))?;
                        if drops
                            == crate::federation::namespace::family_table::WithdrawalDescent::Nothing
                        {
                            continue;
                        }
                        // A withdrawal that does not count asks nobody
                        // anything; one not told yet is the sweep's wait.
                        let read = Box::pin(crate::ask::withdrawals::read_over(
                            b,
                            &t,
                            std::slice::from_ref(&*w),
                        ))
                        .await
                        .map_err(|e| Error::Backend(format!("own_copy_scan: {e}")))?;
                        let Ok(Some((_, between))) = read else {
                            continue;
                        };
                        let (author, by) = own_copy::persons(&t, &w, &between);
                        let d = own_copy::decide(b, &n.row, &author, &by, &node, false).await?;
                        let since =
                            crate::federation::FederationDirectory::edition2_first_held_us(b, &id)
                                .await
                                .ok()
                                .flatten();
                        out.push((n.row, id, d, since));
                    }
                }
                Ok(out)
            })
        })
        .await
    }

    /// **The rows whose copy waits for this device's keys**, with since when:
    /// the author withdrew them, and the host has not yet reported the keys
    /// this device holds. The app asks the person ([`Self::own_copy_answer`]).
    ///
    /// # Errors
    /// A directory read failure.
    pub async fn own_copies_waiting(&self) -> Result<Vec<OwnCopyWaiting>, Error> {
        Ok(self
            .own_copy_scan()
            .await?
            .into_iter()
            .filter(|(_, _, d, _)| matches!(d, Decision::Waits(WaitsFor::DeviceKeys)))
            .map(|(row, withdrawal, _, since_us)| OwnCopyWaiting {
                row,
                withdrawal,
                since_us,
            })
            .collect())
    }

    /// **The person's answer**, for exactly the `rows` the person saw (an
    /// empty list does nothing): keep or delete. The answer is recorded once
    /// per row and the sweep does not decide it again; a delete also cuts
    /// now. Serves the same call for a device removed from the list. A copy
    /// that arrives while the person reads the list is never answered unseen.
    ///
    /// # Errors
    /// A directory read or write failure.
    pub async fn own_copy_answer(
        &self,
        rows: &[RowId],
        answer: Answer,
    ) -> Result<OwnCopyAnswered, Error> {
        let targets: Vec<RowId> = rows.to_vec();
        let node = self.local_derived_key_id().await.unwrap_or_default();
        let at = crate::host::clock::now();
        let mut out = OwnCopyAnswered::default();
        for row in targets {
            on_backend!(self, b => own_copy::record(b, &row, answer, &node, at).await)?;
            out.answered += 1;
            if answer == Answer::Delete {
                let w = self.cut_withdrawn_row(&row).await;
                out.cut += u64::from(w);
            }
        }
        Ok(out)
    }

    /// **Would the author's copy of `row` stay here if the author withdrew it
    /// now?** Read-only; the same rule as the real cut.
    ///
    /// # Errors
    /// A directory read failure.
    pub async fn own_copy_after_withdrawal(&self, row: &RowId) -> Result<OwnCopyReading, Error> {
        Ok(self
            .own_copy_after_withdrawal_many(std::slice::from_ref(row))
            .await?
            .into_iter()
            .next()
            .map_or(OwnCopyReading::Gone(GoneBecause::NotHeld), |(_, r)| r))
    }

    /// [`Self::own_copy_after_withdrawal`] for many rows, reading each
    /// author's device list once.
    ///
    /// # Errors
    /// A directory read failure.
    pub async fn own_copy_after_withdrawal_many(
        &self,
        rows: &[RowId],
    ) -> Result<Vec<(RowId, OwnCopyReading)>, Error> {
        let node = self.local_derived_key_id().await.unwrap_or_default();
        let reported = self.reported_keys();
        on_backend!(self, b => {
            let mine = match &reported {
                Some(keys) => Some(own_copy::mine(b, keys, &node).await),
                None => None,
            };
            let mut asked: BTreeMap<Key, Result<bool, String>> = BTreeMap::new();
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let Ok(crate::ask::rows::Loaded::Row(t)) = crate::ask::rows::load_row(b, row).await
                else {
                    out.push((*row, OwnCopyReading::Gone(GoneBecause::NotHeld)));
                    continue;
                };
                match own_copy::recorded(b, row).await? {
                    Some(Answer::Delete) => {
                        out.push((*row, OwnCopyReading::Gone(GoneBecause::PersonDeleted)));
                        continue;
                    }
                    Some(Answer::Keep) => {
                        out.push((*row, stays(b, row).await));
                        continue;
                    }
                    None => {}
                }
                let Some(mine) = &mine else {
                    out.push((
                        *row,
                        OwnCopyReading::NotKnownYet("this device's keys were never reported".into()),
                    ));
                    continue;
                };
                let author = match own_copy::person_of_row(b, &t).await {
                    Ok(p) => p,
                    Err(e) => {
                        out.push((*row, OwnCopyReading::NotKnownYet(e)));
                        continue;
                    }
                };
                if !asked.contains_key(&author) {
                    let r = own_copy::holds(b, mine, &author).await;
                    asked.insert(author.clone(), r);
                }
                match &asked[&author] {
                    Err(e) => out.push((*row, OwnCopyReading::NotKnownYet(e.clone()))),
                    Ok(true) => out.push((*row, stays(b, row).await)),
                    Ok(false) => out.push((
                        *row,
                        OwnCopyReading::Gone(GoneBecause::NotADeviceOfTheAuthor),
                    )),
                }
            }
            Ok(out)
        })
    }
}

impl Engine {
    /// The three cuts for one withdrawn row, under the one rule. `true` when
    /// something was cut.
    pub(super) async fn cut_withdrawn_row(&self, row: &RowId) -> bool {
        let node = self.local_derived_key_id().await.unwrap_or_default();
        let at = crate::host::clock::now();
        let cut = self.with_own_copy_keys(async {
            let mut cut = false;
            let d = on_backend!(self, b => crate::ask::disclosures::cut_if_withdrawn(b, row, &node, at).await);
            cut |= matches!(
                d,
                Ok(crate::ask::disclosures::Cut::Dropped { .. }
                    | crate::ask::disclosures::Cut::Tombstoned { .. })
            );
            let f = on_backend!(self, b => crate::ask::blobs::cut_if_withdrawn(b, row, &node).await);
            cut |= f.unwrap_or(false);
            cut |= self.cut_withdrawn_file_chunks(row).await.unwrap_or(false);
            cut
        });
        Box::pin(self.cutting(&[*row], cut)).await
    }
}

/// What would stay of `row` here: its words, and a file's bytes.
async fn stays<D>(dir: &D, row: &RowId) -> OwnCopyReading
where
    D: crate::federation::FederationDirectory + crate::federation::BlobStorage + ?Sized,
{
    let file = crate::ask::blobs::file_row_of(dir, row)
        .await
        .ok()
        .flatten();
    let file_bytes_here = match file {
        None => None,
        Some(f) => Some(match (&f.bytes, &f.address) {
            (Some(_), _) => true,
            (None, crate::ask::blobs::FileAddress::Digest(sha)) => {
                dir.holds_blob(sha).await.unwrap_or(false)
            }
            _ => false,
        }),
    };
    OwnCopyReading::Stays {
        words_here: true,
        file_bytes_here,
    }
}
