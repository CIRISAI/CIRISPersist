//! What a store takes on disk ([`crate::Engine::store_space`], [`crate::Engine::storage_summary`]): the lengths of its files, and no file is read for it.
//!
//! In the store's own folder are few files: the segments of the two logs, the index, the lock and small notes. Each
//! call asks for their lengths. **The pieces of bytes are one file each and can be many.** They are counted once, at the
//! first call, folder by folder (there are 256), and from then on the layer of files says what changes ([`PieceBytes`]).
//!
//! No lock of the store or of the backend is taken, so no writer waits for this.
//! `design/ceg-store/step2/BLOBS.md`, section 7a, says what each number means and what it costs.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::{BackendError, CegBackend, Failed};
use crate::maintenance::StoreFootprint;
use crate::retention::{RetentionError, StorageSummary, TableUsage};

/// Where the store keeps the pieces (`ceg-store/src/log/pieces.rs`): `bytes/`, a folder by the first byte of the hash,
/// and the hash in hex.
const PIECES: &str = "bytes";

/// How long the files of the pieces are together, for each of their folders.
pub(crate) struct PieceBytes {
    folder: PathBuf,
    parts: Vec<Mutex<Part>>,
}

#[derive(Default)]
struct Part {
    /// `None`: not counted yet.
    bytes: Option<u64>,
    /// Changes that have begun and not ended.
    under_way: u32,
    /// How many have begun.
    changes: u64,
}

/// A change of one piece's file that is under way.
pub(super) struct Changing<'a> {
    part: &'a Mutex<Part>,
    file: PathBuf,
    /// Its length before, where the folder is counted already.
    before: Option<u64>,
}

fn lock(part: &Mutex<Part>) -> MutexGuard<'_, Part> {
    part.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A file that is not there has none.
fn length(file: &Path) -> u64 {
    std::fs::metadata(file).map_or(0, |m| if m.is_file() { m.len() } else { 0 })
}

/// The files directly in this folder. One that goes meanwhile is not counted.
fn lengths(folder: &Path) -> std::io::Result<u64> {
    let entries = match std::fs::read_dir(folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        entries => entries?,
    };
    let mut all = 0;
    for entry in entries {
        all += length(&entry?.path());
    }
    Ok(all)
}

impl PieceBytes {
    pub(super) fn new(folder: &Path) -> Self {
        Self {
            folder: folder.to_owned(),
            parts: (0..256).map(|_| Mutex::default()).collect(),
        }
    }

    /// Is there a file of this piece, whether the store has a record of it or not? An empty one is what a delete left that a
    /// power cut took back.
    pub(super) fn has_file(&self, hash: &[u8; 32]) -> bool {
        let hex = hex::encode(hash);
        length(&self.folder.join(PIECES).join(&hex[..2]).join(&hex)) > 0
    }

    /// Say that this file is going to change. The change has ended when what this gives is dropped. `None`: it is no
    /// piece's.
    pub(super) fn changing(&self, name: &str) -> Option<Changing<'_>> {
        let mut parts = name.split('/');
        if parts.next() != Some(PIECES) {
            return None;
        }
        let part = u8::from_str_radix(parts.next()?, 16).ok()?;
        let part = self.parts.get(usize::from(part))?;
        let file = self.folder.join(name);
        let mut p = lock(part);
        p.under_way += 1;
        p.changes += 1;
        // While a change is under way nobody finishes a count, so what is not counted now is not until this ends.
        let before = p.bytes.is_some().then(|| length(&file));
        drop(p);
        Some(Changing { part, file, before })
    }

    /// All of them.
    fn all(&self) -> std::io::Result<u64> {
        let mut all = 0;
        for (n, part) in self.parts.iter().enumerate() {
            let begun = {
                let p = lock(part);
                if let Some(bytes) = p.bytes {
                    all += bytes;
                    continue;
                }
                (p.under_way == 0).then_some(p.changes)
            };
            // not under the lock, for a writer would wait
            let bytes = lengths(&self.folder.join(PIECES).join(format!("{n:02x}")))?;
            let mut p = lock(part);
            if begun == Some(p.changes) {
                p.bytes = Some(bytes);
            }
            // else somebody changed something meanwhile: it is right for this answer, and is counted again next time
            all += bytes;
        }
        Ok(all)
    }
}

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        let after = self.before.map(|_| length(&self.file));
        let mut p = lock(self.part);
        p.under_way -= 1;
        if let (Some(before), Some(after), Some(bytes)) = (self.before, after, p.bytes) {
            p.bytes = Some((bytes + after).saturating_sub(before));
        }
    }
}

impl CegBackend {
    /// The files of the store on disk, by their lengths. A put that has returned is in it, for the log is written before
    /// a put returns.
    ///
    /// - `database_bytes`: all of them: both logs, the index, the pieces of bytes.
    /// - `wal_bytes`, `shm_bytes`, `temp_bytes`: 0. There are no such files. The log is the store itself and no
    ///   second place beside it.
    /// - `free_inside_bytes`: **0, which means "not known" and not "none"**. An erased text leaves its room in the log until
    ///   its segment is tidied, and the store cannot say how much that is without reading the segments.
    ///
    /// A store "in memory" is a folder among the system's temporary files, and says what that takes. SQLite says 0 there.
    pub(super) async fn footprint<E: BackendError + Send + 'static>(
        &self,
        function: &'static str,
    ) -> Result<StoreFootprint, E> {
        let Some(pieces) = self.open.pieces.clone() else {
            return Ok(StoreFootprint::default()); // a simulated disk, in a test
        };
        self.store(function, move |_| {
            let own = lengths(&pieces.folder).map_err(ceg_store::Error::from)?;
            let bytes = pieces.all().map_err(ceg_store::Error::from)?;
            Ok::<_, Failed<E>>(StoreFootprint::of(own + bytes, 0, 0, 0))
        })
        .await
    }

    /// What `Engine::storage_summary` and `Engine::storage_summary_with_table_bytes` say here, both the same.
    ///
    /// - `total_disk_bytes`: what the content takes: the lengths of the store's files, as `footprint.total_bytes`. There is
    ///   no second log that holds a page once for each commit.
    /// - **This store has no tables.** So `tables` is empty, and each table that the summary has a field for reads as one that
    ///   is not there: no rows, no bytes, no times. That says nothing of what is held: keys are here, for one, and
    ///   `federation_keys` says 0.
    /// - `bytes_measurable`: false, and `dark_bytes` then is the whole, as from SQLite's cheap summary.
    pub(super) async fn summary(
        &self,
        function: &'static str,
    ) -> Result<StorageSummary, RetentionError> {
        let footprint = self.footprint::<RetentionError>(function).await?;
        let none = TableUsage::default;
        Ok(StorageSummary {
            trace_events: none(),
            trace_llm_calls: none(),
            detection_events: none(),
            audit_log: none(),
            edge_outbound_queue: none(),
            federation_keys: none(),
            tables: BTreeMap::new(),
            dark_bytes: footprint.total_bytes,
            bytes_measurable: false,
            footprint,
            total_disk_bytes: footprint.total_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintenance::Error;
    use crate::store::ceg::{files::HostFiles, spaces};
    use ceg_store::files::{Durability, File as _, Files as _};

    /// All of the pieces' files, counted anew.
    fn walked(folder: &Path) -> u64 {
        PieceBytes::new(folder).all().unwrap()
    }

    /// Whatever writes, cuts and deletes files of pieces, from several threads and while somebody asks: at the end the
    /// count is what the files say.
    #[test]
    fn the_count_is_what_the_files_say() {
        for asked_before in [false, true] {
            let folder = tempfile::tempdir().unwrap();
            let files = HostFiles::new(folder.path(), Durability::BestEffort).unwrap();
            // there already when the count begins
            let old = files.open("bytes/07/old", true).unwrap().unwrap();
            old.write_at(&[1; 5000], 0).unwrap();
            drop(old);
            let files = HostFiles::new(folder.path(), Durability::BestEffort).unwrap();
            let pieces = files.pieces().unwrap();
            if asked_before {
                assert_eq!(pieces.all().unwrap(), 5000);
            }
            let done = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|s| {
                for thread in 0..4u64 {
                    let (files, done) = (&files, &done);
                    s.spawn(move || {
                        for n in 0..400u64 {
                            // few folders, so that they meet
                            let name = format!("bytes/{:02x}/{thread}-{n}", n % 5);
                            let file = files.open(&name, true).unwrap().unwrap();
                            file.write_at(&vec![2; (n * 7) as usize], 0).unwrap();
                            file.write_at(&[3; 100], n * 7).unwrap();
                            if n % 3 == 0 {
                                file.truncate(n).unwrap();
                            }
                            drop(file);
                            if n % 4 == 0 {
                                files.delete(&name).unwrap();
                            }
                        }
                        done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    });
                }
                let mut seen = std::collections::BTreeSet::new();
                while done.load(std::sync::atomic::Ordering::SeqCst) < 4 {
                    seen.insert(pieces.all().unwrap());
                }
                assert!(seen.len() >= 5, "asked while they write: {seen:?}");
            });
            files.delete("bytes/07/old").unwrap();
            let files_say = walked(folder.path());
            assert!(files_say > 1_000_000);
            assert_eq!(pieces.all().unwrap(), files_say);
            assert_eq!(pieces.all().unwrap(), files_say, "and it stays");
            let counted = |p: &Mutex<Part>| lock(p).bytes.is_some();
            assert!(pieces.parts.iter().all(counted), "none is walked again");
        }
    }

    /// Somebody writes while the first count walks through the folder: that count is not kept, for nobody knows whether it
    /// saw the change.
    #[test]
    fn a_change_during_the_first_count() {
        let folder = tempfile::tempdir().unwrap();
        let files = || HostFiles::new(folder.path(), Durability::BestEffort).unwrap();
        // a change that has begun before and ends after it
        let layer = files();
        let file = layer.open("bytes/00/slow", true).unwrap().unwrap();
        let pieces = layer.pieces().unwrap();
        let changing = pieces.changing("bytes/00/slow");
        assert_eq!(pieces.all().unwrap(), 0);
        std::fs::write(folder.path().join("bytes/00/slow"), [1; 700]).unwrap();
        drop(changing);
        assert_eq!(pieces.all().unwrap(), 700);
        drop(file);

        // one that begins and ends in the middle of it: somebody writes until the count is through
        for n in 0..500 {
            std::fs::write(folder.path().join(format!("bytes/00/{n}")), [1; 10]).unwrap();
        }
        let mut met = 0;
        for round in 0..5_000u64 {
            if met == 30 {
                break;
            }
            let layer = files();
            let pieces = layer.pieces().unwrap();
            let counted = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|s| {
                s.spawn(|| {
                    pieces.all().unwrap();
                    counted.store(true, std::sync::atomic::Ordering::SeqCst);
                });
                s.spawn(|| {
                    let file = layer.open("bytes/00/quick", true).unwrap().unwrap();
                    let mut at = round * 90;
                    while !counted.load(std::sync::atomic::Ordering::SeqCst) {
                        file.write_at(&[2; 90], at).unwrap();
                        at += 90;
                    }
                });
            });
            // a count that somebody wrote beside is not kept
            met += usize::from(lock(&pieces.parts[0]).bytes.is_none());
            assert_eq!(
                pieces.all().unwrap(),
                walked(folder.path()),
                "round {round}"
            );
        }
        assert_eq!(met, 30, "somebody wrote in the middle of a count");
    }

    /// Facts that are written over leave their room in the log until it is tidied. Then the number falls.
    #[tokio::test]
    async fn a_tidying_shows() {
        let ceg = CegBackend::open_in_memory().await.unwrap();
        let put = |fill: u8| {
            ceg.store("test", move |store| {
                for n in 0..12u8 {
                    store.change(&[ceg_store::log::Change {
                        space: spaces::DEVICE,
                        key: &[n],
                        value: Some(&vec![fill; 1 << 20]),
                    }])?;
                }
                Ok::<_, Failed<Error>>(())
            })
        };
        let empty = ceg.footprint::<Error>("test").await.unwrap().total_bytes;
        put(1).await.unwrap();
        put(2).await.unwrap();
        let full = ceg.footprint::<Error>("test").await.unwrap();
        assert!(full.total_bytes >= empty + (24 << 20), "{full:?}");
        let tidied = ceg.store("test", |store| {
            store.flush()?;
            while store.tidy_facts(false)? {
                let usage = store.usage_facts()?;
                if usage.live + (4 << 20) > usage.whole {
                    break;
                }
                store.flush()?;
            }
            Ok::<_, Failed<Error>>(())
        });
        tidied.await.unwrap();
        let after = ceg.footprint::<Error>("test").await.unwrap();
        assert!(
            after.total_bytes < full.total_bytes - (6 << 20),
            "{after:?}"
        );
    }

    /// The index's file grows in steps and not with each row.
    #[tokio::test]
    #[ignore = "a measurement"]
    async fn how_the_index_grows() {
        let ceg = CegBackend::open_in_memory().await.unwrap();
        let index = ceg.open.path.join("index");
        let mut last = length(&index);
        for n in 0..200u32 {
            let puts = ceg.store("test", move |store| {
                let keys: Vec<_> = (0..1000u32)
                    .map(|k| crate::store::ceg::blobs::facts::hash(&format!("{n} {k}")))
                    .collect();
                let fact = |key| ceg_store::log::Change {
                    space: spaces::DEVICE,
                    key,
                    value: Some(b"a value"),
                };
                let facts: Vec<_> = keys.iter().map(|k| fact(&k[..])).collect();
                Ok::<_, Failed<Error>>(store.change(&facts)?)
            });
            puts.await.unwrap();
            let now = length(&index);
            if now != last {
                println!("{} facts: the index {last} -> {now}", (n + 1) * 1000);
                last = now;
            }
        }
    }

    /// `cargo test --release .. how_long_it_takes -- --ignored --nocapture`
    #[test]
    #[ignore = "a measurement"]
    fn how_long_it_takes() {
        const PIECES: usize = 100_000;
        let folder = tempfile::tempdir().unwrap();
        for n in 0..256 {
            std::fs::create_dir_all(folder.path().join(format!("bytes/{n:02x}"))).unwrap();
        }
        for n in 0..PIECES {
            let file = folder.path().join(format!("bytes/{:02x}/{n}", n % 256));
            std::fs::write(file, [1]).unwrap();
        }
        // the segments of 1,000,000 rows of 4 KB
        for n in 0..70 {
            std::fs::write(folder.path().join(format!("log-{n:08}")), [1]).unwrap();
        }
        let pieces = PieceBytes::new(folder.path());
        for _ in 0..3 {
            let begun = std::time::Instant::now();
            let own = lengths(folder.path()).unwrap();
            let bytes = pieces.all().unwrap();
            println!("{own} {bytes}: {:?}", begun.elapsed());
        }
    }
}
