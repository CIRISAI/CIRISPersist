//! The tables of: blobs, manifests, streams, content keys, seals, the cache of file trees (`super`; `design/ceg-store/step4/FACTS.md`).
//!
//! Each fact is made with the encoder that the part's own door uses (`blobs/facts.rs`, `sealed.rs`, `own_keys.rs`): the same structs, the same `key`,
//! `number` and `hash`, the same `encode`. A time is kept as the doors keep it, `to_rfc3339` of the instant, so the text is the same whether SQLite's
//! column was written by the clock or by its default.
//!
//! **What is not carried over, and why,** is in [`LEFT_OUT`]. Two things are worth saying here:
//! - an epoch binding that the sweep of a community had evicted is moved as a binding that is there, for the new store has no place for the mark
//!   (`evicted_at`), and nothing reads it there yet (`community_dek_blob_epoch` and `community_dek_epoch_object_count` are "not yet"). The mark only
//!   ever keeps a key from being destroyed when it is missing, so the mistake of leaving it out is on the safe side;
//! - `federation_manifest_children` is written by no door of the new store yet, so its two spaces follow the test that writes them
//!   (`cuts/sequences.rs`, `a_root_goes_with_its_children`) and `BLOBS.md`, section 1.
//!
//! **No text of a person is in the name of a line** (`Table::key`): a stream's id, a scope, a group and a recipient are read from the line, but the host is told
//! the hash of a blob and the count of the lines before it.
use rusqlite::types::ValueRef;
use rusqlite::Row;
use serde::Serialize;
use zeroize::Zeroizing;

use super::super::blobs::facts::{
    encode, hash, key, link_value, number, room, BlobRow, Bound, Cached, Head, Place, Room, Stream,
    ONLY,
};
use super::super::blobs::head_key;
use super::super::own_keys::{Master, Pair};
use super::super::sealed::{grant_key, Grant, Seal};
use super::super::spaces::{
    BLOB, BLOB_EPOCH, BLOB_GRANT, BLOB_ROOM, CHILD_ROOT, CONTENT_KEM, CONTENT_MASTER, DAG_CHUNK,
    DAG_OF_CHUNK, DAG_OF_STREAM, ROOT_CHILD, SEAL, SEAL_AT, STREAM, STREAM_CHUNK, STREAM_COUNT,
    STREAM_HEAD, STREAM_OF_CHUNK, TREE_CACHE,
};
use crate::federation::at_rest_cascade::{WRAP_ALGORITHM_CONTENT_MASTER, WRAP_ALGORITHM_V2};
use crate::federation::types::cohort_scope::CryptoTier;
use crate::store::moving::facts::{
    column, count, id, instant, instant_or_none, yes_or_no, Fact, Given, NotRead, Piece, Table,
    PLAIN,
};

/// The content master and the key pair go first: nothing else of this file needs them, but the host asks for them first.
pub(super) const TABLES: &[Table] = &[
    Table {
        name: "federation_content_master",
        select: "SELECT * FROM federation_content_master ORDER BY id",
        key: &["id"],
        facts: of_the_master,
        ..PLAIN
    },
    Table {
        name: "federation_content_kem_identity",
        select: "SELECT * FROM federation_content_kem_identity ORDER BY id",
        key: &["id"],
        facts: of_the_pair,
        ..PLAIN
    },
    Table {
        name: "federation_blobs",
        // not the counters of reads, and not the two columns that nothing reads: they are not asked for, so no line is held up by them
        select: "SELECT sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, first_seen_at, cohort_scope, crypto_tier, \
                        author_key_id, group_key_id \
                 FROM federation_blobs ORDER BY sha256",
        key: &["sha256"],
        facts: of_a_blob,
        piece: Some(the_bytes_of_a_blob),
        ..PLAIN
    },
    Table {
        name: "federation_blob_associations",
        select: "SELECT *, row_number() OVER (PARTITION BY sha256 ORDER BY cohort_scope, group_key_id) - 1 AS nth \
                 FROM federation_blob_associations ORDER BY sha256, cohort_scope, group_key_id",
        key: &["sha256", "nth"],
        facts: of_a_room,
        ..PLAIN
    },
    Table {
        name: "federation_community_blob_epoch",
        select: "SELECT * FROM federation_community_blob_epoch ORDER BY at_rest_sha256",
        key: &["at_rest_sha256"],
        facts: of_a_binding,
        ..PLAIN
    },
    // Since V320 one manifest can be under two streams, so a line is named by the count of those that come before it at its place
    Table {
        name: "federation_dag_chunks",
        select: "SELECT *, row_number() OVER (PARTITION BY manifest_sha256, seq ORDER BY stream_id) - 1 AS nth \
                 FROM federation_dag_chunks ORDER BY manifest_sha256, seq, stream_id",
        key: &["manifest_sha256", "seq", "nth"],
        facts: of_a_link,
        ..PLAIN
    },
    Table {
        name: "federation_manifest_children",
        select: "SELECT * FROM federation_manifest_children ORDER BY root_sha256, child_index",
        key: &["root_sha256", "child_index"],
        facts: of_a_child,
        ..PLAIN
    },
    // An abandoned stream stays
    Table {
        name: "federation_streams",
        select: "SELECT *, row_number() OVER (ORDER BY stream_id) - 1 AS nth FROM federation_streams ORDER BY stream_id",
        key: &["nth"],
        facts: of_a_stream,
        ..PLAIN
    },
    // A place whose blob has gone stays: SQLite's delete of a blob leaves it, and so does the new store's
    Table {
        name: "federation_stream_chunks",
        select: "SELECT *, row_number() OVER (PARTITION BY chunk_sha ORDER BY stream_id, seq) - 1 AS nth \
                 FROM federation_stream_chunks ORDER BY chunk_sha, stream_id, seq",
        key: &["chunk_sha", "nth"],
        facts: of_a_place,
        ..PLAIN
    },
    Table {
        name: "federation_stream_epoch_counts",
        select: "SELECT *, row_number() OVER (ORDER BY stream_id, epoch) - 1 AS nth FROM federation_stream_epoch_counts ORDER BY stream_id, epoch",
        key: &["nth"],
        facts: of_a_count,
        ..PLAIN
    },
    Table {
        name: "federation_stream_sth",
        select: "SELECT *, row_number() OVER (ORDER BY stream_id, tree_size) - 1 AS nth FROM federation_stream_sth ORDER BY stream_id, tree_size",
        key: &["tree_size", "nth"],
        facts: of_a_head,
        ..PLAIN
    },
    // The blob can be gone: SQLite never deletes a grant with it
    Table {
        name: "federation_blob_key_grants",
        select: "SELECT *, row_number() OVER (PARTITION BY at_rest_sha256 ORDER BY recipient_key_id) - 1 AS nth \
                 FROM federation_blob_key_grants ORDER BY at_rest_sha256, recipient_key_id",
        key: &["at_rest_sha256", "nth"],
        facts: of_a_grant,
        ..PLAIN
    },
    Table {
        name: "disclosure_seals",
        select: "SELECT * FROM disclosure_seals ORDER BY digest",
        key: &["digest"],
        facts: of_a_seal,
        ..PLAIN
    },
    Table {
        name: "file_tree_cache",
        select: "SELECT * FROM file_tree_cache ORDER BY sha256",
        key: &["sha256"],
        facts: of_a_cached_tree,
        ..PLAIN
    },
];

/// Columns that no fact has: the table, the column, the reason.
#[cfg(test)]
pub(super) const LEFT_OUT: &[(&str, &str, &str)] = &[
    (
        "federation_blobs",
        "access_count",
        "a counter of reads, which only `sweep_candidates` read and nobody calls; the new store keeps none (BLOBS.md, section 2)",
    ),
    (
        "federation_blobs",
        "last_accessed_at",
        "the time of the last read, the same: nobody reads it (BLOBS.md, section 2). `federation_scope_blobs` has its own and is not this table",
    ),
    (
        "federation_blobs",
        "regions_held",
        "nothing in this crate writes or reads it: it is '[]' in every line the doors made",
    ),
    (
        "federation_blobs",
        "key_grant_emitted_at",
        "nothing in this crate writes or reads it, and the new store's row has no place for it (BLOBS.md calls it a grant mark, and no code of it is left)",
    ),
    (
        "federation_community_blob_epoch",
        "evicted_at",
        "the new store's `Bound` has no place for it and nothing reads it there yet; no release since 62.0.0 writes it. A binding that was evicted \
         is moved as one that is there: it can only keep a key from being destroyed",
    ),
    (
        "federation_stream_chunks",
        "sealed_at",
        "informational: written when a stream is sealed, read by nobody, and the new store's `Place` has none",
    ),
    (
        "federation_stream_sth",
        "epoch",
        "the door writes 0 for it and nothing reads it; the new store's `Head` has none",
    ),
    (
        "federation_content_kem_identity",
        "key_kind",
        "the key pair says nothing of it in the new store: it was 'software' whenever the sealing master is software, and the master's own record says that",
    ),
];

// ---- reading a line

/// A time as the doors keep it.
fn when(line: &Row<'_>, name: &'static str) -> Result<String, NotRead> {
    Ok(instant(line, name)?.to_rfc3339())
}

fn when_or_none(line: &Row<'_>, name: &'static str) -> Result<Option<String>, NotRead> {
    Ok(instant_or_none(line, name)?.map(|t| t.to_rfc3339()))
}

fn text(line: &Row<'_>, name: &'static str) -> Result<String, NotRead> {
    column(line, name)
}

fn text_or_none(line: &Row<'_>, name: &'static str) -> Result<Option<String>, NotRead> {
    column(line, name)
}

fn integer(line: &Row<'_>, name: &'static str) -> Result<i64, NotRead> {
    column(line, name)
}

/// A count that SQLite's check keeps from being below 0, as the number that the doors keep.
fn counted(line: &Row<'_>, name: &'static str) -> Result<i64, NotRead> {
    i64::try_from(count(line, name)?).map_err(|_| NotRead(name))
}

/// One of the words that the column's check allows, and nothing else.
fn word(line: &Row<'_>, name: &'static str, of: &[&str]) -> Result<String, NotRead> {
    let word = text(line, name)?;
    match of.contains(&word.as_str()) {
        true => Ok(word),
        false => Err(NotRead(name)),
    }
}

/// The value of a fact, by the door's own `encode`. Nothing of it is in the error.
fn value<T: Serialize>(what: &'static str, v: &T) -> Result<Vec<u8>, NotRead> {
    encode(v).map_err(|_| NotRead(what))
}

/// The places that a blob's `cohort_scope` can be (the column's check).
const SCOPES: [&str; 7] = [
    "self",
    "family",
    "community",
    "affiliations",
    "species",
    "biosphere",
    "federation",
];

// ---- the content keys

/// The record of the content master. **The key is in plain here, as SQLite keeps it** (BLOBS.md, section 1): it is held in `Zeroizing` while the
/// record is built, and no error, no `Debug` and no name of a line has it.
fn of_the_master(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    // the only line there can be (`id = 0`); another is not this device's
    if integer(line, "id")? != 0 {
        return Err(NotRead("id"));
    }
    let key = text_or_none(line, "master_key_b64")?.map(Zeroizing::new);
    let master = Master {
        kind: word(line, "key_kind", &["software", "hardware"])?,
        key,
        descriptor: text(line, "descriptor")?,
        made: when(line, "created_at")?,
    };
    // the fact is wiped when the mover has put it (`Fact`), and `master` here
    Ok(vec![Fact {
        space: CONTENT_MASTER,
        key: ONLY.to_vec(),
        value: value("the content master", &master)?,
    }])
}

/// The key pair that others wrap a content key for. **The private halves are copied as they are sealed**: nothing opens them here.
fn of_the_pair(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    if integer(line, "id")? != 0 {
        return Err(NotRead("id"));
    }
    let pair = Pair {
        x25519: text(line, "content_x25519_pubkey_b64")?,
        ml_kem_768: text(line, "content_ml_kem_768_pubkey_b64")?,
        x25519_sealed: text(line, "content_x25519_privkey_sealed_b64")?,
        ml_kem_768_sealed: text(line, "content_ml_kem_768_privkey_sealed_b64")?,
        made: when(line, "created_at")?,
    };
    Ok(vec![Fact {
        space: CONTENT_KEM,
        key: ONLY.to_vec(),
        value: value("the key pair", &pair)?,
    }])
}

// ---- blobs

/// The bytes that a line carries, as they lie in it and without a copy. The mover looks whether they are those of its hash.
fn bytes_of<'a>(line: &'a Row<'_>) -> Result<Option<&'a [u8]>, NotRead> {
    match line.get_ref("bytes_inline") {
        Ok(ValueRef::Null) => Ok(None),
        Ok(ValueRef::Blob(bytes)) => Ok(Some(bytes)),
        _ => Err(NotRead("bytes_inline")),
    }
}

/// The row of a blob. Its first time is the time that SQLite kept for it: the first holding keeps it, so a blob held again after the move is not new.
fn of_a_blob(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let sha = id(line, "sha256")?;
    let tier = text(line, "crypto_tier")?;
    if CryptoTier::parse_str(&tier).is_none() {
        return Err(NotRead("crypto_tier"));
    }
    let row = BlobRow {
        kind: word(
            line,
            "storage_kind",
            &["inline", "s3", "external_url", "chunk_dag"],
        )?,
        // a blob kept elsewhere has no bytes
        piece: bytes_of(line)?.map(|b| b.len() as u64),
        external: text_or_none(line, "external_ref")?,
        size: integer(line, "size_bytes")?,
        media: text_or_none(line, "media_type")?,
        first_seen: when(line, "first_seen_at")?,
        scope: word(line, "cohort_scope", &SCOPES)?,
        tier,
        author: text_or_none(line, "author_key_id")?,
        group: text_or_none(line, "group_key_id")?,
    };
    Ok(vec![Fact {
        space: BLOB,
        key: sha.to_vec(),
        value: value("a blob", &row)?,
    }])
}

fn the_bytes_of_a_blob(line: &Row<'_>) -> Result<Option<Piece>, NotRead> {
    let hash = id(line, "sha256")?;
    Ok(bytes_of(line)?.map(|bytes| Piece {
        hash,
        bytes: bytes.to_vec(),
    }))
}

/// The room of a blob. An empty group is no group.
fn of_a_room(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let sha = id(line, "sha256")?;
    let (scope, group) = (text(line, "cohort_scope")?, text(line, "group_key_id")?);
    Ok(vec![Fact {
        space: BLOB_ROOM,
        key: key(&[&sha, &room(&scope, &group)]),
        value: value("a room", &Room { scope, group })?,
    }])
}

/// The epoch a blob is sealed under, evicted or not (see the top of this file).
fn of_a_binding(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let bound = Bound {
        community: text(line, "community_key_id")?,
        minter: text(line, "minter_key_id")?,
        epoch: counted(line, "epoch")?,
        made: when(line, "created_at")?,
    };
    Ok(vec![Fact {
        space: BLOB_EPOCH,
        key: id(line, "at_rest_sha256")?.to_vec(),
        value: value("a binding", &bound)?,
    }])
}

// ---- manifests

/// One link of a manifest to a chunk, under one stream: the three facts that `link` writes. The third is the same for every link of the manifest under that
/// stream, with the same (empty) value, so a copy that writes it more than once writes it once.
fn of_a_link(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let (manifest, chunk) = (id(line, "manifest_sha256")?, id(line, "chunk_sha256")?);
    let (stream, seq) = (text(line, "stream_id")?, counted(line, "seq")?);
    let of_stream = key(&[&manifest, &hash(&stream)]);
    let at = key(&[&of_stream, &number(seq)]);
    Ok(vec![
        Fact {
            space: DAG_OF_CHUNK,
            key: key(&[&chunk, &at]),
            value: vec![],
        },
        Fact {
            space: DAG_OF_STREAM,
            key: key(&[&hash(&stream), &manifest]),
            value: vec![],
        },
        Fact {
            space: DAG_CHUNK,
            key: at,
            value: link_value(&chunk, &stream),
        },
    ])
}

/// A child of a large manifest, and the way back from it.
fn of_a_child(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let (root, child) = (id(line, "root_sha256")?, id(line, "child_sha256")?);
    let index = number(counted(line, "child_index")?);
    Ok(vec![
        Fact {
            space: ROOT_CHILD,
            key: key(&[&root, &index]),
            value: child.to_vec(),
        },
        Fact {
            space: CHILD_ROOT,
            key: key(&[&child, &root, &index]),
            value: vec![],
        },
    ])
}

// ---- streams

fn of_a_stream(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let stream = text(line, "stream_id")?;
    let row = Stream {
        stream: stream.clone(),
        scope: text(line, "cohort_scope")?,
        community: text_or_none(line, "community_key_id")?,
        owner: text_or_none(line, "owner_key_id")?,
        made: when(line, "created_at")?,
        // an abandoned stream takes nothing more, and that is kept
        abandoned: when_or_none(line, "abandoned_at")?,
    };
    Ok(vec![Fact {
        space: STREAM,
        key: hash(&stream).to_vec(),
        value: value("a stream", &row)?,
    }])
}

/// A place in a stream, and the way back from its chunk. Whether the chunk's blob is still held is not asked.
fn of_a_place(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let (stream, seq) = (text(line, "stream_id")?, counted(line, "seq")?);
    let chunk = id(line, "chunk_sha")?;
    let place = Place {
        chunk,
        epoch: integer(line, "epoch")?,
        size: integer(line, "size_bytes")?,
        plain: integer(line, "plaintext_size_bytes")?,
        made: when(line, "created_at")?,
    };
    let at = key(&[&hash(&stream), &number(seq)]);
    Ok(vec![
        Fact {
            space: STREAM_OF_CHUNK,
            key: key(&[&chunk, &at]),
            value: stream.into_bytes(),
        },
        Fact {
            space: STREAM_CHUNK,
            key: at,
            value: value("a place", &place)?,
        },
    ])
}

fn of_a_count(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let stream = text(line, "stream_id")?;
    let (epoch, chunks) = (integer(line, "epoch")?, counted(line, "chunk_count")?);
    Ok(vec![Fact {
        space: STREAM_COUNT,
        key: key(&[&hash(&stream), &number(epoch)]),
        value: value("a count", &chunks)?,
    }])
}

/// A signed head. Its key counts down from the largest number, so that the newest of a stream is the first.
fn of_a_head(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let stream = text(line, "stream_id")?;
    let size = counted(line, "tree_size")?;
    let witnesses = text(line, "witness_signatures")?;
    // a list, as the reads of a head ask for it
    if serde_json::from_str::<Vec<serde_json::Value>>(&witnesses).is_err() {
        return Err(NotRead("witness_signatures"));
    }
    let head = Head {
        size,
        root: id(line, "root_hash")?.to_vec(),
        signed_at: when(line, "signed_at")?,
        producer: text(line, "producer_key_id")?,
        signature: column(line, "signature_blob")?,
        witnesses,
    };
    Ok(vec![Fact {
        space: STREAM_HEAD,
        key: head_key(&hash(&stream), size),
        value: value("a head", &head)?,
    }])
}

// ---- grants, seals, the cache

/// The key of one blob, wrapped for one recipient. The wrap is kept as it came: nothing opens it. The column `grant_row` is empty for a slot that was
/// never stamped.
fn of_a_grant(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let (at, to) = (id(line, "at_rest_sha256")?, text(line, "recipient_key_id")?);
    let grant = Grant {
        to: to.clone(),
        algorithm: word(
            line,
            "wrap_algorithm",
            &[WRAP_ALGORITHM_V2, WRAP_ALGORITHM_CONTENT_MASTER],
        )?,
        wrapped: text(line, "wrapped_dek")?,
        scope: text(line, "cohort_scope")?,
        row: text_or_none(line, "grant_row")?,
        made: when(line, "created_at")?,
    };
    Ok(vec![Fact {
        space: BLOB_GRANT,
        key: grant_key(&at, &to),
        value: value("a grant", &grant)?,
    }])
}

/// The seal of a private word, and the way to it by the address of its sealed bytes.
fn of_a_seal(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let (digest, at) = (id(line, "digest")?, id(line, "at_rest_sha256")?);
    let row = text(line, "row_id")?;
    let seal = Seal {
        at: hex::encode(at),
        row: row.clone(),
        made: when(line, "created_at")?,
    };
    Ok(vec![
        Fact {
            space: SEAL_AT,
            key: key(&[&at, &digest]),
            value: row.into_bytes(),
        },
        Fact {
            space: SEAL,
            key: digest.to_vec(),
            value: value("a seal", &seal)?,
        },
    ])
}

/// A file tree in the cache. If its blob is gone the line stays: the reads join the blob, as SQLite's did.
fn of_a_cached_tree(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let sha = id(line, "sha256")?;
    let cached = Cached {
        row: text(line, "row_id")?,
        own: yes_or_no(line, "own")?,
        size: integer(line, "size_bytes")?,
        minute: integer(line, "last_served_min")?,
    };
    Ok(vec![Fact {
        space: TREE_CACHE,
        key: sha.to_vec(),
        value: value("a cached tree", &cached)?,
    }])
}

#[cfg(test)]
pub(super) mod tests;
