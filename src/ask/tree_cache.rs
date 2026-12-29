//! v63.0.0 -- **the file-tree blob cache**: the manifest blobs kept by
//! [`Engine::put_file_tree_bytes`](crate::Engine::put_file_tree_bytes), their
//! last-served minute, and their eviction under a byte budget. Only those
//! blobs are listed (`file_tree_cache`, V311); no other blob kind is touched.
//!
//! Persist reads no disk pressure: the caller passes the budget.
//! Eviction takes the least recently served first, until the cached bytes
//! held are within the budget, and never takes a blob whose tree row this
//! node's own key authored, a blob being served now (a [`TreeServeGuard`]
//! is live for it), or a blob a typed `custody:ack:v1` `here` row of the
//! earlier form cites.
//!
//! v63.4.0 -- two more things are asked before a blob is taken
//! ([`BeforeTake`]). Bytes that a held file row or a trace row also names are
//! not the cache's to take. And a node that has signed that it holds the blob
//! (its own `here`, which the manifest doors now sign) first signs that it
//! holds no copy: a blob whose receipt cannot be ended stays.

use crate::federation::BlobError;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// What one eviction pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeCacheEviction {
    /// The digests evicted, least recently served first.
    pub evicted: Vec<[u8; 32]>,
    /// The bytes those blobs held.
    pub bytes_freed: u64,
    /// The cached bytes still held after the pass.
    pub held_bytes: u64,
}

/// One cached blob as the store lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CacheEntry {
    pub sha256: [u8; 32],
    pub size_bytes: u64,
    pub own: bool,
    pub last_served_min: i64,
}

struct Registry {
    /// Serves in flight, by digest.
    in_flight: HashMap<[u8; 32], usize>,
    /// The minute last written for a digest (no write while it is unchanged).
    written: HashMap<[u8; 32], i64>,
}

fn registry() -> &'static Mutex<Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(|| {
        Mutex::new(Registry {
            in_flight: HashMap::new(),
            written: HashMap::new(),
        })
    })
}

/// A blob being served: while it lives, eviction skips the blob. Taken by
/// [`Engine::file_bytes`](crate::Engine::file_bytes) for the length of the
/// read, and by a caller that streams the bytes on
/// ([`Engine::file_tree_serve_guard`](crate::Engine::file_tree_serve_guard)).
#[derive(Debug)]
pub struct TreeServeGuard {
    sha256: [u8; 32],
}

impl TreeServeGuard {
    pub(crate) fn new(sha256: &[u8; 32]) -> Self {
        let mut r = registry().lock().unwrap_or_else(|e| e.into_inner());
        *r.in_flight.entry(*sha256).or_insert(0) += 1;
        Self { sha256: *sha256 }
    }
}

impl Drop for TreeServeGuard {
    fn drop(&mut self) {
        let mut r = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = r.in_flight.get_mut(&self.sha256) {
            *n -= 1;
            if *n == 0 {
                r.in_flight.remove(&self.sha256);
            }
        }
    }
}

fn serving(sha256: &[u8; 32]) -> bool {
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .in_flight
        .contains_key(sha256)
}

/// The current minute, POSIX.
pub(crate) fn now_minute() -> i64 {
    crate::host::clock::now().timestamp().div_euclid(60)
}

/// The table's executor, one per backend.
#[async_trait::async_trait]
pub(crate) trait TreeCacheStore: Send + Sync {
    /// List `sha256` as a cached tree blob (or refresh its row).
    async fn tree_cache_note(
        &self,
        sha256: &[u8; 32],
        row_hex: &str,
        own: bool,
        size_bytes: u64,
        minute: i64,
    ) -> Result<(), BlobError>;
    /// Set the last-served minute where it is earlier than `minute`.
    async fn tree_cache_touch(&self, sha256: &[u8; 32], minute: i64) -> Result<(), BlobError>;
    /// The listed blobs the store still holds.
    async fn tree_cache_entries(&self) -> Result<Vec<CacheEntry>, BlobError>;
    /// Unlist `sha256` where the store no longer holds the blob. A blob kept
    /// again since it was taken (a put that landed between the take and
    /// this) stays listed, in one statement with the look.
    async fn tree_cache_forget(&self, sha256: &[u8; 32]) -> Result<(), BlobError>;
    /// Delete the blob unless a custody claim cites it.
    async fn tree_cache_delete_blob(&self, sha256: &[u8; 32]) -> Result<bool, BlobError>;
}

/// List a blob just kept by `put_file_tree_bytes`.
pub(crate) async fn note<S: TreeCacheStore + ?Sized>(
    store: &S,
    sha256: &[u8; 32],
    row_hex: &str,
    own: bool,
    size: u64,
) -> Result<(), BlobError> {
    let minute = now_minute();
    store
        .tree_cache_note(sha256, row_hex, own, size, minute)
        .await?;
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .written
        .insert(*sha256, minute);
    Ok(())
}

/// A serve: write the minute only when it has changed.
pub(crate) async fn touch<S: TreeCacheStore + ?Sized>(
    store: &S,
    sha256: &[u8; 32],
) -> Result<(), BlobError> {
    let minute = now_minute();
    {
        let r = registry().lock().unwrap_or_else(|e| e.into_inner());
        if r.written.get(sha256) == Some(&minute) {
            return Ok(());
        }
    }
    store.tree_cache_touch(sha256, minute).await?;
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .written
        .insert(*sha256, minute);
    Ok(())
}

/// The cached bytes held.
pub(crate) async fn held_bytes<S: TreeCacheStore + ?Sized>(store: &S) -> Result<u64, BlobError> {
    Ok(store
        .tree_cache_entries()
        .await?
        .iter()
        .map(|e| e.size_bytes)
        .sum())
}

/// v63.4.0 -- what an eviction pass asks of the engine before it takes a
/// blob.
#[async_trait::async_trait]
pub(crate) trait BeforeTake: Send + Sync {
    /// May the blob at `sha256` go? `None`: it stays (another kept row names
    /// the bytes, or this node's own `here` for it could not be ended).
    /// `Some(rows)`: it may, and `rows` are the manifest rows this node has
    /// just signed a `none` for (empty where no `here` of its own was in
    /// force).
    async fn before_take(
        &self,
        sha256: &[u8; 32],
    ) -> Option<Vec<crate::federation::edition2::names::RowId>>;
    /// Has this node said that it does not hold the blob ([`crate::ask::blobs::said_not_held`])?
    async fn said_not_held(&self, sha256: &[u8; 32]) -> bool;
    /// The blob stayed after [`Self::before_take`] signed a `none` for
    /// `rows`: say `here` again.
    async fn not_taken(&self, rows: &[crate::federation::edition2::names::RowId]);
}

/// Evict, least recently served first, until the held bytes are within
/// `budget`. `ask` is asked of each blob the pass would take
/// ([`BeforeTake`]).
pub(crate) async fn evict<S: TreeCacheStore + ?Sized>(
    store: &S,
    budget: u64,
    ask: &dyn BeforeTake,
) -> Result<TreeCacheEviction, BlobError> {
    let mut entries = store.tree_cache_entries().await?;
    let mut held: u64 = entries.iter().map(|e| e.size_bytes).sum();
    entries.sort_by(|a, b| {
        a.last_served_min
            .cmp(&b.last_served_min)
            .then(a.sha256.cmp(&b.sha256))
    });
    let mut out = TreeCacheEviction::default();
    for e in entries {
        if held <= budget {
            break;
        }
        if e.own || serving(&e.sha256) {
            continue;
        }
        let Some(ended) = ask.before_take(&e.sha256).await else {
            continue;
        };
        let taken = match store.tree_cache_delete_blob(&e.sha256).await {
            Ok(taken) => taken,
            Err(err) => {
                ask.not_taken(&ended).await;
                return Err(err);
            }
        };
        if taken {
            unlist(store, &e.sha256).await?;
            held -= e.size_bytes;
            out.bytes_freed += e.size_bytes;
            out.evicted.push(e.sha256);
        } else {
            ask.not_taken(&ended).await;
        }
    }
    out.held_bytes = held;
    Ok(out)
}

/// The blob is gone: take it off the list.
async fn unlist<S: TreeCacheStore + ?Sized>(store: &S, sha256: &[u8; 32]) -> Result<(), BlobError> {
    store.tree_cache_forget(sha256).await?;
    let mut r = registry().lock().unwrap_or_else(|e| e.into_inner());
    r.written.remove(sha256);
    Ok(())
}

/// **Finish the evictions that were cut** (#1389): [`evict`] signs that the node does not hold a
/// blob and deletes it after, so that no peer counts on a copy that is gone. Where the power
/// goes between the two, the bytes stay and the node says it has none of them, until some
/// later pass comes to that blob. At an open they are deleted, whatever the budget. Returns
/// the digests deleted.
///
/// For an open alone: a put that runs at the same time keeps its bytes before it signs its
/// `here`, and would look the same. A put that was cut there, or whose `here` was refused, is
/// not told apart from a cut eviction: its bytes go too. They are a cache's, and are fetched
/// again.
pub(crate) async fn finish_cut<S: TreeCacheStore + ?Sized>(
    store: &S,
    ask: &dyn BeforeTake,
) -> Result<Vec<[u8; 32]>, BlobError> {
    let mut out = Vec::new();
    for e in store.tree_cache_entries().await? {
        if e.own || serving(&e.sha256) || !ask.said_not_held(&e.sha256).await {
            continue;
        }
        // What an eviction asks too: a file row or a trace row may need the bytes. No receipt
        // is signed here, for there is no `here` to end.
        if ask.before_take(&e.sha256).await.is_some()
            && store.tree_cache_delete_blob(&e.sha256).await?
        {
            unlist(store, &e.sha256).await?;
            out.push(e.sha256);
        }
    }
    Ok(out)
}

#[cfg(feature = "sqlite")]
#[async_trait::async_trait]
impl TreeCacheStore for crate::store::sqlite::SqliteBackend {
    async fn tree_cache_note(
        &self,
        sha256: &[u8; 32],
        row_hex: &str,
        own: bool,
        size_bytes: u64,
        minute: i64,
    ) -> Result<(), BlobError> {
        let (sha, row) = (sha256.to_vec(), row_hex.to_owned());
        let size = i64::try_from(size_bytes).unwrap_or(i64::MAX);
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO file_tree_cache (sha256, row_id, own, size_bytes, last_served_min) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(sha256) DO UPDATE SET row_id = excluded.row_id, \
                   own = excluded.own, size_bytes = excluded.size_bytes, \
                   last_served_min = excluded.last_served_min",
                rusqlite::params![sha, row, own, size, minute],
            )
            .map(|_| ())
        })
        .await
        .map_err(|e| BlobError::Backend(format!("tree_cache_note: {e}")))
    }

    async fn tree_cache_touch(&self, sha256: &[u8; 32], minute: i64) -> Result<(), BlobError> {
        let sha = sha256.to_vec();
        self.write(move |conn| {
            conn.execute(
                "UPDATE file_tree_cache SET last_served_min = ?2 \
                 WHERE sha256 = ?1 AND last_served_min < ?2",
                rusqlite::params![sha, minute],
            )
            .map(|_| ())
        })
        .await
        .map_err(|e| BlobError::Backend(format!("tree_cache_touch: {e}")))
    }

    async fn tree_cache_entries(&self) -> Result<Vec<CacheEntry>, BlobError> {
        self.read(|conn| -> Result<Vec<CacheEntry>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT c.sha256, c.size_bytes, c.own, c.last_served_min \
                 FROM file_tree_cache c JOIN federation_blobs b ON b.sha256 = c.sha256",
            )?;
            let rows = stmt.query_map([], |r| {
                let sha: Vec<u8> = r.get(0)?;
                Ok((
                    sha,
                    r.get::<_, i64>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (sha, size, own, last) = row?;
                if let Ok(sha256) = <[u8; 32]>::try_from(sha.as_slice()) {
                    out.push(CacheEntry {
                        sha256,
                        size_bytes: u64::try_from(size).unwrap_or(0),
                        own,
                        last_served_min: last,
                    });
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| BlobError::Backend(format!("tree_cache_entries: {e}")))
    }

    async fn tree_cache_forget(&self, sha256: &[u8; 32]) -> Result<(), BlobError> {
        let sha = sha256.to_vec();
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM file_tree_cache WHERE sha256 = ?1 AND NOT EXISTS \
                 (SELECT 1 FROM federation_blobs b WHERE b.sha256 = ?1)",
                rusqlite::params![sha],
            )
            .map(|_| ())
        })
        .await
        .map_err(|e| BlobError::Backend(format!("tree_cache_forget: {e}")))
    }

    async fn tree_cache_delete_blob(&self, sha256: &[u8; 32]) -> Result<bool, BlobError> {
        self.delete_blob_unless_claimed(sha256).await
    }
}

#[cfg(feature = "postgres")]
#[async_trait::async_trait]
impl TreeCacheStore for crate::store::postgres::PostgresBackend {
    async fn tree_cache_note(
        &self,
        sha256: &[u8; 32],
        row_hex: &str,
        own: bool,
        size_bytes: u64,
        minute: i64,
    ) -> Result<(), BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(format!("pool get: {e}")))?;
        let sha = sha256.to_vec();
        let size = i64::try_from(size_bytes).unwrap_or(i64::MAX);
        client
            .execute(
                "INSERT INTO cirislens.file_tree_cache \
                   (sha256, row_id, own, size_bytes, last_served_min) \
                 VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (sha256) DO UPDATE SET row_id = EXCLUDED.row_id, \
                   own = EXCLUDED.own, size_bytes = EXCLUDED.size_bytes, \
                   last_served_min = EXCLUDED.last_served_min",
                &[&sha, &row_hex, &own, &size, &minute],
            )
            .await
            .map(|_| ())
            .map_err(|e| BlobError::Backend(format!("tree_cache_note: {e}")))
    }

    async fn tree_cache_touch(&self, sha256: &[u8; 32], minute: i64) -> Result<(), BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(format!("pool get: {e}")))?;
        let sha = sha256.to_vec();
        client
            .execute(
                "UPDATE cirislens.file_tree_cache SET last_served_min = $2 \
                 WHERE sha256 = $1 AND last_served_min < $2",
                &[&sha, &minute],
            )
            .await
            .map(|_| ())
            .map_err(|e| BlobError::Backend(format!("tree_cache_touch: {e}")))
    }

    async fn tree_cache_entries(&self) -> Result<Vec<CacheEntry>, BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(format!("pool get: {e}")))?;
        let rows = client
            .query(
                "SELECT c.sha256 AS sha, c.size_bytes AS size, c.own AS own, \
                        c.last_served_min AS last \
                 FROM cirislens.file_tree_cache c \
                 JOIN cirislens.federation_blobs b ON b.sha256 = c.sha256",
                &[],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("tree_cache_entries: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            let sha: Vec<u8> = r
                .try_get("sha")
                .map_err(|e| BlobError::Backend(format!("tree_cache_entries column sha: {e}")))?;
            let size: i64 = r
                .try_get("size")
                .map_err(|e| BlobError::Backend(format!("tree_cache_entries column size: {e}")))?;
            let own: bool = r
                .try_get("own")
                .map_err(|e| BlobError::Backend(format!("tree_cache_entries column own: {e}")))?;
            let last: i64 = r
                .try_get("last")
                .map_err(|e| BlobError::Backend(format!("tree_cache_entries column last: {e}")))?;
            if let Ok(sha256) = <[u8; 32]>::try_from(sha.as_slice()) {
                out.push(CacheEntry {
                    sha256,
                    size_bytes: u64::try_from(size).unwrap_or(0),
                    own,
                    last_served_min: last,
                });
            }
        }
        Ok(out)
    }

    async fn tree_cache_forget(&self, sha256: &[u8; 32]) -> Result<(), BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(format!("pool get: {e}")))?;
        let sha = sha256.to_vec();
        client
            .execute(
                "DELETE FROM cirislens.file_tree_cache WHERE sha256 = $1 AND NOT EXISTS \
                 (SELECT 1 FROM cirislens.federation_blobs b WHERE b.sha256 = $1)",
                &[&sha],
            )
            .await
            .map(|_| ())
            .map_err(|e| BlobError::Backend(format!("tree_cache_forget: {e}")))
    }

    async fn tree_cache_delete_blob(&self, sha256: &[u8; 32]) -> Result<bool, BlobError> {
        self.delete_blob_unless_claimed(sha256).await
    }
}
