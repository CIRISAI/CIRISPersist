//! The steps and the reads about bytes: files kept as one blob or in chunks,
//! through the engine's doors, and what the byte store itself says.

use super::reads::{text, Ans, Read};
use super::side::Side;
use super::world::{node_ref, Ending, Op};
use ciris_persist::ask::blobs;
use ciris_persist::ask::own_copy::with_device_keys;
use ciris_persist::engine::piece_doors::{Begun, Wrote};
use ciris_persist::federation::{BlobRange, BlobStorage as _};
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use sha2::{Digest as _, Sha256};

/// Run `$e` with `$b` bound to the side's own store.
macro_rules! on_store {
    ($s:expr, $b:ident => $e:expr) => {
        match $s.engine().backend() {
            ciris_persist::engine::BackendDispatch::Sqlite(b) => {
                let $b = b.as_ref();
                $e
            }
            #[cfg(feature = "ceg")]
            ciris_persist::engine::BackendDispatch::Ceg(b) => {
                let $b = b.as_ref();
                $e
            }
            #[allow(unreachable_patterns)]
            _ => panic!("no store of this test"),
        }
    };
}
pub(super) use on_store;

/// Bytes as a value to compare and to print: their length and their hash.
fn print(b: &[u8]) -> (usize, String) {
    (b.len(), hex::encode(Sha256::digest(b)))
}

fn some(b: Option<Vec<u8>>) -> Option<(usize, String)> {
    b.as_deref().map(print)
}

/// A step about bytes; `None` when `op` is another one.
pub async fn act(side: &Side, op: &Op) -> Option<Ans> {
    let e = side.engine();
    Some(match op {
        Op::KeepBytes(row, b) => text(e.put_file_bytes(row, b).await),
        Op::Manifest(row, b, head) => {
            let head = serde_json::from_str(head).expect("a signed head");
            text(e.put_file_manifest(row, b, &head).await)
        }
        Op::Chunk(row, seq, b) => text(e.put_file_chunk(row, *seq, b).await),
        Op::Cut(row) => text((
            e.cut_withdrawn_file_chunks(row).await,
            // It knows the device's keys only where its caller says them, and waits
            // for them otherwise.
            with_device_keys(side.keys(), e.cut_withdrawn_file_blob(row, &node_ref())).await,
        )),
        Op::Receive {
            row,
            id,
            declared,
            parts,
            end,
        } => {
            let mut to = match e.begin_blob(row, id, *declared).await {
                Ok(Begun::Receiver(r)) => r,
                Ok(Begun::Here(v)) => return Some(text(("here", v))),
                Ok(Begun::Refused(why)) => return Some(text(("refused", why))),
                Err(why) => return Some(text(("begin", why))),
            };
            let mut wrote = Vec::new();
            for p in parts {
                match to.write(p).await {
                    Ok(Wrote::Taken { missing }) => wrote.push(Some(missing)),
                    Ok(Wrote::TooMany) => wrote.push(None),
                    Err(why) => return Some(text(("write", why))),
                }
            }
            match end {
                Ending::Finish => text((wrote, to.finish().await)),
                Ending::Abort => text((wrote, "given up", to.abort().await)),
                Ending::Drop => {
                    drop(to);
                    text((wrote, "dropped"))
                }
            }
        }
        _ => return None,
    })
}

/// Take a blob out of the store past every door: a planted difference.
pub async fn lose(side: &Side, sha: &[u8; 32]) -> bool {
    on_store!(side, b => b.delete_blob(sha).await.expect("a delete"))
}

/// The reads about bytes, by name. `r`: an address, or the file row (then an
/// address); `k`: a stream or a peer; `n`: numbers.
pub const NAMES: [&str; 35] = [
    // of an address
    "blob",
    "blob_len",
    "has_blob",
    "file_bytes",
    "blob_range",
    "stored_range",
    "blob_head",
    "blob_provenance",
    "blob_associations",
    "blob_first_seen",
    "blob_received_under",
    "blob_is_a_disclosure",
    "file_blobs_of",
    "dag_chunks",
    "chunk_positions",
    "may_offer_blob",
    "may_receive_blob",
    "may_offer_file_blob",
    "may_receive_file_blob",
    // of a file row
    "file_manifest",
    "file_head",
    "file_plan",
    "file_chunks",
    "file_chunk",
    "file_holdings",
    "file_received_by",
    "file_holders",
    "read_file",
    "may_serve",
    // of a stream, and of the whole store
    "stream_chunks",
    "stream_head",
    "file_rows_of_stream",
    "owed_files",
    "seals",
    "seal_recipients",
];

/// Put `q`, one of [`NAMES`], to `side`.
#[allow(clippy::too_many_lines)]
pub async fn ask(side: &Side, q: &Read) -> Ans {
    let (e, d) = (side.engine(), side.dir());
    let me = node_ref();
    let sha = || &q.r[0].0;
    let row = || &q.r[0];
    let k = |i: usize| &q.k[i];
    let n = |i: usize| q.n[i];
    // Who serves or takes the bytes: the key named, or the stores' own node.
    let by = |i: usize| q.k.get(i).cloned().unwrap_or_else(node_ref);
    let link = |peer: &str| LinkFacts {
        attributed: Some(peer.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: 20_000,
    };
    match q.name {
        "blob" => text(e.blob(sha()).await.map(some)),
        "blob_len" => text(e.blob_len(sha()).await),
        "has_blob" => {
            let all: Vec<[u8; 32]> = q.r.iter().map(|r| r.0).collect();
            text(e.has_blobs(&all).await)
        }
        "file_bytes" => text(e.file_bytes(sha()).await.map(some)),
        "blob_range" => text(
            e.blob_range(sha(), n(0), n(1))
                .await
                .map(|p| p.map(|p| (print(&p.bytes), p.blob_len))),
        ),
        // The byte store's own range, its last byte included; also turned round.
        "stored_range" => text(
            on_store!(side, b => b.get_blob_range(sha(), n(0), n(1)).await).map(|r| {
                r.map(|r| match r {
                    BlobRange::Inline(b) => format!("{:?}", print(&b)),
                    other => format!("{other:?}"),
                })
            }),
        ),
        "blob_head" => text(on_store!(side, b => b.blob_head(sha()).await)),
        "blob_provenance" => text(on_store!(side, b => b.blob_provenance(sha()).await)),
        "blob_associations" => text(on_store!(side, b => b.blob_associations(sha()).await)),
        // SQLite takes the system's clock here: see `reads::HIDDEN`.
        "blob_first_seen" => {
            text(on_store!(side, b => b.blob_first_seen_ms(sha()).await).map(|t| t.is_some()))
        }
        "blob_received_under" => text(d.blob_received_under(sha()).await),
        "blob_is_a_disclosure" => text(d.held_blob_is_a_disclosure(sha()).await),
        "file_blobs_of" => text(e.file_blobs_of(sha()).await),
        "dag_chunks" => text(
            on_store!(side, b => b.dag_chunks_of_manifest(sha()).await).map(|v| {
                v.into_iter()
                    .map(|(i, h)| (i, hex::encode(h)))
                    .collect::<Vec<_>>()
            }),
        ),
        "chunk_positions" => text(on_store!(side, b => b.stream_positions_of_chunk(sha()).await)),
        "may_offer_blob" => {
            let held = e.has_blobs(&[*sha()]).await.is_ok_and(|h| h == [true]);
            text(blobs::may_offer_blob(d, &by(1), k(0), sha(), &link(k(0)), held).await)
        }
        "may_receive_blob" => {
            text(blobs::may_receive_blob(d, &by(1), k(0), sha(), &link(k(0))).await)
        }
        "may_offer_file_blob" => {
            let held = e.has_blobs(&[*sha()]).await.is_ok_and(|h| h == [true]);
            text(
                e.may_offer_file_blob(&by(2), k(0), k(1), sha(), &link(k(0)), held)
                    .await,
            )
        }
        "may_receive_file_blob" => text(
            e.may_receive_file_blob(&by(2), k(0), k(1), sha(), &link(k(0)))
                .await,
        ),
        "file_manifest" => text(e.file_manifest(row()).await.map(|m| {
            m.map(|m| {
                (
                    print(&m.bytes),
                    hex::encode(m.sha256),
                    m.producer,
                    m.head_tree_size,
                    hex::encode(m.head_root),
                )
            })
        })),
        "file_head" => text(
            e.file_head(row())
                .await
                .map(|h| h.map(|h| serde_json::to_string(&h).expect("json"))),
        ),
        "file_plan" => text(e.file_plan(row()).await),
        "file_chunks" => text(
            e.file_chunks(row(), n(0), usize::try_from(n(1)).expect("small"))
                .await,
        ),
        "file_chunk" => text(e.file_chunk(row(), n(0)).await.map(some)),
        "file_holdings" => text(e.file_holdings(row()).await),
        "file_received_by" => text(e.file_received_by(row()).await),
        "file_holders" => text(e.file_holders(&me, row()).await),
        "read_file" => text(e.read_file(row(), &[]).await.map(some)),
        "may_serve" => text(blobs::may_serve(d, k(0), row(), &q.r[1].0).await),
        "stream_chunks" => text(on_store!(side, b => b.stream_chunks(k(0)).await)),
        "stream_head" => text(
            on_store!(side, b => b.latest_stream_sth(k(0)).await)
                .map(|h| h.map(|h| serde_json::to_string(&h).expect("json"))),
        ),
        "file_rows_of_stream" => text(e.file_rows_of_stream(k(0)).await),
        "owed_files" => {
            let limit = usize::try_from(n(0)).expect("small");
            text(e.owed_files(&me, q.r.first().copied(), limit, None).await)
        }
        "seals" | "seal_recipients" => {
            // An envelope's address is random (`reads::HIDDEN`): the rows and the
            // people it is sealed for stand for it.
            let v = match d.list_disclosure_seals().await {
                Ok(v) => v,
                Err(why) => return text(why),
            };
            let mut out = Vec::new();
            for (digest, at, row) in v {
                let about = if q.name == "seals" {
                    format!("{:?}", on_store!(side, b => b.has_blob(&at).await))
                } else {
                    let to = on_store!(side, b => b.list_at_rest_grant_recipients(&at).await);
                    format!("{to:?}")
                };
                out.push(format!("{} {row} {about}", hex::encode(digest)));
            }
            out.sort();
            text(out)
        }
        other => panic!("no read is called {other}"),
    }
}
