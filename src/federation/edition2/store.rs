//! The edition-2 statement store: the shape the E2b baseline creates.
//!
//! The tables are E2b's, created in the edition-2 schema baseline
//! (`cirislens.` on postgres). This module writes and reads against these
//! column names, which stay stable:
//!
//! - `ceg_statements`. One row per voice, keyed by `statement_id`, with an
//!   index on `row_id`. `row_id` is the row id or, for a signed object that
//!   is not a row, the object id. `row_type`, `family`, `sub` and
//!   `asserted_at_ms` are NULL exactly when `typ` is not `ceg-row/2`.
//!   `author` is the identity-ref text, NULL on a counted row. `bytes` is the
//!   statement as received.
//! - `ceg_row_names`. `(row_id, named_row_id, role)`: what each row names,
//!   from its signed `refs`. There is no FK, because a named row may not be
//!   held yet.
//!
//! The tables are created by `V300__edition2_baseline` on both dialects
//! (`store::edition_baseline::EDITION_TWO_ADDITIONS`); nothing here creates
//! them. I1906 checks the columns against what the baseline creates.

use super::door::AdmittedRow;

/// The `ceg_statements` columns, in the baseline's order.
pub const STATEMENT_COLUMNS: [&str; 13] = [
    "statement_id",
    "row_id",
    "typ",
    "row_type",
    "family",
    "kid",
    "iss",
    "sub",
    "author",
    "asserted_at_ms",
    "bytes",
    "admitted_us",
    // AU-fix3 — written once at insert, never updated.
    "first_held_us",
];

/// The `ceg_row_names` columns.
pub const NAME_COLUMNS: [&str; 3] = ["row_id", "named_row_id", "role"];

/// The `typ` of a row statement.
pub const ROW_TYP: &str = ciris_verify_core::edition2::ROW_TYP;

/// THIS node's next admission position (POSIX µs): the host clock, or one
/// past the last position handed out when the clock is not ahead of it
/// (`monotonic_admission_instant`'s rule at µs). A backward clock step never
/// stamps a statement below one already served.
#[must_use]
pub fn next_admitted_us(now: chrono::DateTime<chrono::Utc>, last: Option<i64>) -> i64 {
    let now = now.timestamp_micros();
    match last {
        Some(l) if l >= now => l.saturating_add(1),
        _ => now,
    }
}

/// Where a reader of [`FederationDirectory::edition2_statements_since`]
/// resumes: the last served statement's admission position and id.
///
/// [`FederationDirectory::edition2_statements_since`]: crate::federation::FederationDirectory::edition2_statements_since
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StatementCursor {
    /// The admission position, POSIX µs.
    pub admitted_us: i64,
    /// The statement id.
    pub statement_id: [u8; 32],
}

/// One held statement, served as received (CC 2.6.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedStatement {
    /// Its position: pass the last one served back as the cursor.
    pub cursor: StatementCursor,
    /// The statement's bytes as received.
    pub bytes: Vec<u8>,
}

/// The most statements one page serves.
pub const MAX_PAGE: u32 = 1000;

/// `asserted_at_ms` as the BIGINT the columns hold. An instant above
/// `i64::MAX` ms is refused at the door rather than wrapped.
///
/// # Errors
/// `edition2_statement_invalid` (`malformed:asserted_at`).
pub fn asserted_at_column(row: &AdmittedRow) -> Result<i64, crate::federation::Error> {
    i64::try_from(row.asserted_at_ms).map_err(|_| {
        crate::federation::Error::malformed_row(
            super::door::PLANE,
            crate::federation::malformed_row::EDITION2_STATEMENT_INVALID,
            "malformed:asserted_at (above i64::MAX ms)",
        )
    })
}

/// v62.0.3 (person_rows constant work) — the two placement columns of a
/// stored row, read from the already-decoded row: `placement`, the stated
/// `cohort_scope` (`None` where the row states none: unknown, treated as a
/// candidate), and `recipient`, the key an ADDRESSED row is for (`for_key_id`;
/// the joiner named in `sub` of an `mls:welcome`). Decides no audience: it
/// only bounds which rows the person read LOADS for a stranger.
#[must_use]
pub fn placement_of(row: &AdmittedRow) -> (Option<String>, Option<String>) {
    let text = |m: &str| {
        row.payload
            .get_text(m)
            .and_then(ciris_verify_core::cde::Value::as_text)
            .map(str::to_owned)
    };
    let placement = text("cohort_scope");
    let recipient = text("for_key_id").or_else(|| {
        let welcome = ciris_verify_core::namespace_match::family_id(crate::present::mls::P_WELCOME);
        (row.family == welcome
            && row
                .sub
                .starts_with(ciris_verify_core::edition2::IDENTITY_REF_PREFIX))
        .then(|| row.sub.clone())
    });
    (placement, recipient)
}

/// The family of a file row (`file:{version}`).
pub const FILE_FAMILY: &str = "file:.version";

/// v62.3.0 (CIRISPersist#1323; CC 4.4.3.22) — the address of one epoch mint,
/// `(community, minter, epoch)`: every `key_grant:epoch:v1` row of the mint is
/// indexed under it, so "the keys a mint reached" is one indexed read.
#[must_use]
pub fn mint_address(community: &str, minter: &str, epoch: u64) -> String {
    format!("mint:{epoch}:{community}:{minter}")
}

/// Whether [`address_of`] gives rows of `family` an address.
#[must_use]
pub fn has_addresses(family: &str) -> bool {
    use ciris_verify_core::namespace_match::family_id;
    static FAMILIES: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
        let custody = crate::federation::custody_ack::CUSTODY_ACK_DIMENSION;
        let mut all = vec![
            FILE_FAMILY.to_owned(),
            crate::ingest::TRACE_FAMILY_ID.to_owned(),
            family_id(crate::ask::builds::BUILD_MANIFEST_FAMILY),
            family_id(crate::ask::file_trees::FILE_MANIFEST_FAMILY),
        ];
        all.extend(super::emit::family_of_dimension(custody));
        all.extend(super::emit::family_of_dimension("key_grant:epoch:v1"));
        all
    });
    FAMILIES.iter().any(|f| f == family)
}

/// v62.2.0 (V306; Edge's file wiring) — the `address` column of a stored
/// row, read from the already-decoded row: a file row's body `digest` (as
/// `sha256:` and 64 lowercase hex) or `stream_id`, a trace row's
/// `manifest.content_hash`, a custody report's one `evidence_refs` digest
/// (each as `sha256:` and 64 lowercase hex). `None` for
/// any other row, and for a file or trace row whose member is not of that
/// form (such a row is no file the blob plane reads, `ask::blobs::file_row_of`).
/// v62.3.0: an epoch key grant's mint ([`mint_address`]).
/// v63.4.0: a build manifest row's and a file-tree manifest row's
/// `manifest_hash` (CC 3.1.2.1), as `sha256:` and 64 lowercase hex.
/// Decides nothing: the address reads decode every row they are handed.
#[must_use]
pub fn address_of(row: &AdmittedRow) -> Option<String> {
    use ciris_verify_core::cde::Value;
    let digest = |v: Option<&Value>| {
        let hex = v?.as_text()?.strip_prefix("sha256:")?;
        let b = hex::decode(hex).ok()?;
        (b.len() == 32).then(|| format!("sha256:{}", hex::encode(b)))
    };
    if row.family == FILE_FAMILY {
        let body = row.payload.get_text("body")?;
        return match (body.get_text("digest"), body.get_text("stream_id")) {
            (Some(d), None) => digest(Some(d)),
            (None, Some(s)) => s.as_text().map(str::to_owned),
            _ => None,
        };
    }
    if row.family == crate::ingest::TRACE_FAMILY_ID {
        return digest(
            row.payload
                .get_text("manifest")
                .and_then(|m| m.get_text("content_hash")),
        );
    }
    // A custody report names its one digest in `evidence_refs`
    // (`present::blob::PCustody::of`).
    static CUSTODY_FAMILY: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let custody = crate::federation::custody_ack::CUSTODY_ACK_DIMENSION;
    if CUSTODY_FAMILY
        .get_or_init(|| super::emit::family_of_dimension(custody))
        .as_deref()
        == Some(row.family.as_str())
        && row.payload.get_text("dimension").and_then(Value::as_text) == Some(custody)
    {
        let d = crate::present::blob::one_digest(row.payload.get_text("evidence_refs")?)?;
        return Some(format!("sha256:{}", hex::encode(d)));
    }
    // v63.4.0 (CIRISServer#1074) -- a build manifest row and a file-tree
    // manifest row name their blob by digest (`build.manifest_hash`,
    // `tree.manifest_hash`, CC 3.1.2.1), never in the row. Stored under it, the
    // blob gates find the rows naming a digest by one read. A row stored
    // before this has no address and stays a candidate of every address read
    // of its family.
    static MANIFEST_FAMILIES: std::sync::OnceLock<[(String, &str); 2]> = std::sync::OnceLock::new();
    let manifests = MANIFEST_FAMILIES.get_or_init(|| {
        let id = ciris_verify_core::namespace_match::family_id;
        [
            (id(crate::ask::builds::BUILD_MANIFEST_FAMILY), "build"),
            (id(crate::ask::file_trees::FILE_MANIFEST_FAMILY), "tree"),
        ]
    });
    if let Some((_, descriptor)) = manifests.iter().find(|(f, _)| *f == row.family) {
        return crate::ask::builds::manifest_hash_of(&row.payload, descriptor)
            .map(|d| format!("sha256:{}", hex::encode(d)));
    }
    // An epoch key grant: its mint.
    let text = |m: &str| row.payload.get_text(m).and_then(Value::as_text);
    if text("dimension") == Some("key_grant:epoch:v1") {
        let epoch = match row.payload.get_text("epoch")? {
            Value::Uint(e) => *e,
            _ => return None,
        };
        return Some(mint_address(text("community")?, text("minter")?, epoch));
    }
    None
}

/// sqlite: the next admission position, read in the caller's write
/// transaction (BEGIN IMMEDIATE serialises it).
#[cfg(feature = "sqlite")]
fn next_admitted_us_sqlite(tx: &rusqlite::Connection) -> Result<i64, rusqlite::Error> {
    let last: Option<i64> =
        tx.query_row("SELECT MAX(admitted_us) FROM ceg_statements", [], |r| {
            r.get(0)
        })?;
    Ok(next_admitted_us(crate::host::clock::now(), last))
}

/// postgres: the next admission position, read in the caller's transaction.
#[cfg(feature = "postgres")]
async fn next_admitted_us_postgres<C>(client: &C) -> Result<i64, tokio_postgres::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let last: Option<i64> = client
        .query_one("SELECT MAX(admitted_us) FROM cirislens.ceg_statements", &[])
        .await?
        .try_get(0)?;
    Ok(next_admitted_us(crate::host::clock::now(), last))
}

/// v62.0.0 (v62 P8) — sqlite: **re-stamp a row's statements at THIS node's
/// next admission position**, in the caller's write transaction, when the
/// row crosses into the mesh (`enter_mesh` over an edition-2 row). A local
/// row's statement was stamped when it was put, and the serve filter withheld
/// it then (local tier) while a peer's cursor moved past it; without the
/// re-stamp a peer that already paged past that position would never be
/// served the crossed row. Returns the statements re-stamped (none for a row
/// whose id is not an edition-2 row id).
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn restamp_row_sqlite(
    tx: &rusqlite::Connection,
    row_id_hex: &str,
) -> Result<usize, rusqlite::Error> {
    let Some(row_id) = id_of_hex(row_id_hex) else {
        return Ok(0);
    };
    let admitted = next_admitted_us_sqlite(tx)?;
    tx.execute(
        "UPDATE ceg_statements SET admitted_us = ?1 WHERE row_id = ?2",
        rusqlite::params![admitted, &row_id[..]],
    )
}

/// v62.0.0 (v62 P8) — postgres: [`restamp_row_sqlite`], in the caller's
/// transaction.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn restamp_row_postgres<C>(
    client: &C,
    row_id_hex: &str,
) -> Result<u64, tokio_postgres::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let Some(row_id) = id_of_hex(row_id_hex) else {
        return Ok(0);
    };
    let admitted = next_admitted_us_postgres(client).await?;
    client
        .execute(
            "UPDATE cirislens.ceg_statements SET admitted_us = $1 WHERE row_id = $2",
            &[&admitted, &&row_id[..]],
        )
        .await
}

/// v62.0.0 (P10; CC 2.7.11, RFC 9942) — sqlite: **merge the receipts a
/// later copy of a held statement carries** into the held bytes, in the
/// caller's write transaction ([`super::receipts::merged`]: the union, never
/// a replacement; the statement id and row id are unchanged, both outside
/// the unprotected header). A merge that changes the bytes re-stamps the
/// statement at THIS node's next admission position, so a peer that paged
/// past it is served it again WITH the receipts. Returns whether it merged.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn merge_receipts_sqlite(
    tx: &rusqlite::Connection,
    statement_id: &[u8; 32],
    offered: &[u8],
) -> Result<bool, rusqlite::Error> {
    use rusqlite::OptionalExtension as _;
    if super::receipts::receipts_of(offered).is_empty() {
        return Ok(false);
    }
    let held: Option<Vec<u8>> = tx
        .query_row(
            "SELECT bytes FROM ceg_statements WHERE statement_id = ?1",
            rusqlite::params![&statement_id[..]],
            |r| r.get(0),
        )
        .optional()?;
    let Some(merged) = held.and_then(|h| super::receipts::merged(&h, offered)) else {
        return Ok(false);
    };
    let admitted = next_admitted_us_sqlite(tx)?;
    let n = tx.execute(
        "UPDATE ceg_statements SET bytes = ?1, admitted_us = ?2 WHERE statement_id = ?3",
        rusqlite::params![merged, admitted, &statement_id[..]],
    )?;
    Ok(n == 1)
}

/// v62.0.0 (P10) — postgres: [`merge_receipts_sqlite`], in the caller's
/// transaction.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn merge_receipts_postgres<C>(
    client: &C,
    statement_id: &[u8; 32],
    offered: &[u8],
) -> Result<bool, tokio_postgres::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    if super::receipts::receipts_of(offered).is_empty() {
        return Ok(false);
    }
    let held: Option<Vec<u8>> = client
        .query_opt(
            "SELECT bytes FROM cirislens.ceg_statements WHERE statement_id = $1 FOR UPDATE",
            &[&&statement_id[..]],
        )
        .await?
        .map(|r| r.try_get::<_, Vec<u8>>(0))
        .transpose()?;
    let Some(merged) = held.and_then(|h| super::receipts::merged(&h, offered)) else {
        return Ok(false);
    };
    let admitted = next_admitted_us_postgres(client).await?;
    let n = client
        .execute(
            "UPDATE cirislens.ceg_statements SET bytes = $1, admitted_us = $2 WHERE \
             statement_id = $3",
            &[&merged, &admitted, &&statement_id[..]],
        )
        .await?;
    Ok(n == 1)
}

/// sqlite: store an admitted row's statement and its names, idempotently, in
/// the caller's transaction. Returns whether the statement was new.
///
/// # Errors
/// sqlite errors; the door's `asserted_at` bound.
#[cfg(feature = "sqlite")]
pub fn put_row_sqlite(
    tx: &rusqlite::Connection,
    row: &AdmittedRow,
) -> Result<bool, crate::federation::Error> {
    let at = asserted_at_column(row)?;
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let admitted = next_admitted_us_sqlite(tx).map_err(be)?;
    // v62.0.0 (P10 fix1; CC 2.7.11) — the bytes held: an item of the
    // unprotected `receipts` parameter that is no receipt is ignored, never a
    // fault (`receipts::held_bytes`).
    let held = super::receipts::held_bytes(&row.bytes);
    let (placement, recipient) = placement_of(row);
    let address = stored_address(row);
    // v62.7.0 (V309) — the columns the seat's lookups select on.
    let cols = super::index_reads::scan_columns_of(row);
    let n = tx
        .execute(
            "INSERT OR IGNORE INTO ceg_statements (statement_id, row_id, typ, row_type, family, \
             kid, iss, sub, author, asserted_at_ms, bytes, admitted_us, first_held_us, placement, \
             recipient, address, identity_key_id, occurrence_key_id, index_v) VALUES (?1, ?2, \
             ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, ?13, ?14, ?15, ?16, ?17, 1)",
            rusqlite::params![
                &row.statement_id[..],
                &row.row_id.0[..],
                ROW_TYP,
                row.row_type,
                row.family,
                &row.kid[..],
                row.iss,
                row.sub,
                row.author,
                at,
                held,
                admitted,
                placement,
                recipient,
                address,
                cols.identity_key_id,
                cols.occurrence_key_id,
            ],
        )
        .map_err(be)?;
    // v62.0.0 (P10) — a held statement takes a later copy's receipts.
    if n == 0 {
        merge_receipts_sqlite(tx, &row.statement_id, &row.bytes).map_err(be)?;
    }
    // v63.7.0 (V318) — a room's membership record, by the room's group id.
    if super::index_reads::room_families().contains(&row.family) {
        let group = super::index_reads::room_of(&row.family, &row.payload);
        tx.execute(
            "INSERT OR IGNORE INTO ceg_room_rows (statement_id, group_id) VALUES (?1, ?2)",
            rusqlite::params![&row.statement_id[..], group.as_ref().map(|g| &g[..])],
        )
        .map_err(be)?;
    }
    // v62.7.0 (V309) — the attached head, as one more name of the row.
    if let Some(att) = cols.attached {
        tx.execute(
            "INSERT OR IGNORE INTO ceg_row_names (row_id, named_row_id, role) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                &row.row_id.0[..],
                &att.0[..],
                super::index_reads::ATTACHED_ROLE
            ],
        )
        .map_err(be)?;
    }
    for name in &row.names {
        tx.execute(
            "INSERT OR IGNORE INTO ceg_row_names (row_id, named_row_id, role) VALUES (?1, ?2, ?3)",
            rusqlite::params![&row.row_id.0[..], &name.row.0[..], name.role],
        )
        .map_err(be)?;
    }
    Ok(n == 1)
}

/// sqlite: the held statements of `family` about `sub`, as received.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn statements_about_sqlite(
    conn: &rusqlite::Connection,
    family: &str,
    sub: &str,
) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let mut st = conn
        .prepare_cached(
            "SELECT bytes FROM ceg_statements WHERE family = ?1 AND sub = ?2 ORDER BY \
             statement_id",
        )
        .map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![family, sub], |r| r.get::<_, Vec<u8>>(0))
        .map_err(be)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(be)
}

/// sqlite: the row ids of the statements of `family` authored by `author`.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_authored_sqlite(
    conn: &rusqlite::Connection,
    family: &str,
    author: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let mut st = conn
        .prepare_cached(&format!("{ROWS_AUTHORED_SQLITE} ORDER BY row_id"))
        .map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![family, author], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(be)?;
    rows.map(|r| {
        let b = r.map_err(be)?;
        <[u8; 32]>::try_from(b.as_slice())
            .map(super::names::RowId)
            .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
    })
    .collect()
}

/// The statement [`rows_authored_sqlite`] runs (the plan witness reads it).
pub const ROWS_AUTHORED_SQLITE: &str =
    "SELECT DISTINCT row_id FROM ceg_statements WHERE family = ?1 AND author = ?2";

/// The statement [`rows_authored_postgres`] runs (the plan witness reads it).
pub const ROWS_AUTHORED_POSTGRES: &str =
    "SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE family = $1 AND author = $2";

/// postgres: the row ids of the statements of `family` authored by `author`.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_authored_postgres<C>(
    client: &C,
    family: &str,
    author: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let rows = client
        .query(
            &format!("{ROWS_AUTHORED_POSTGRES} ORDER BY row_id"),
            &[&family, &author],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
    rows.iter()
        .map(|r| {
            <[u8; 32]>::try_from(r.get::<_, Vec<u8>>(0).as_slice())
                .map(super::names::RowId)
                .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
        })
        .collect()
}

/// The statement [`rows_of_key_sqlite`] runs (the plan witness reads it): one
/// ordered, bounded, covering-index search per side, merged.
pub const ROWS_OF_KEY_SQLITE: &str = "SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM ceg_statements WHERE author = ?1 AND row_id > ?2 \
     ORDER BY row_id LIMIT ?3) \
     UNION \
     SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM ceg_statements WHERE sub = ?1 AND row_id > ?2 \
     ORDER BY row_id LIMIT ?3) \
     ORDER BY row_id LIMIT ?3";

/// The statement [`rows_of_key_postgres`] runs (the plan witness reads it).
pub const ROWS_OF_KEY_POSTGRES: &str = "SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE author = $1 AND row_id > $2 \
     ORDER BY row_id LIMIT $3) a \
     UNION \
     SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE sub = $1 AND row_id > $2 \
     ORDER BY row_id LIMIT $3) s \
     ORDER BY row_id LIMIT $3";

/// sqlite: one page of the row ids `key` authored or is the subject of,
/// ascending, strictly after `after`, at most `limit`.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_of_key_sqlite(
    conn: &rusqlite::Connection,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let after: Vec<u8> = after.map(|r| r.0.to_vec()).unwrap_or_default();
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut st = conn.prepare_cached(ROWS_OF_KEY_SQLITE).map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![key, after, limit], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(be)?;
    rows.map(|r| {
        let b = r.map_err(be)?;
        <[u8; 32]>::try_from(b.as_slice())
            .map(super::names::RowId)
            .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
    })
    .collect()
}

/// postgres: one page of the row ids `key` authored or is the subject of.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_of_key_postgres<C>(
    client: &C,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let after: Vec<u8> = after.map(|r| r.0.to_vec()).unwrap_or_default();
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = client
        .query(ROWS_OF_KEY_POSTGRES, &[&key, &after, &limit])
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
    rows.iter()
        .map(|r| {
            <[u8; 32]>::try_from(r.get::<_, Vec<u8>>(0).as_slice())
                .map(super::names::RowId)
                .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
        })
        .collect()
}

/// The statement [`rows_open_of_key_sqlite`] runs (the plan witness reads it):
/// the same two ordered searches as [`ROWS_OF_KEY_SQLITE`], over the partial
/// indexes that leave out every row stating `self` placement.
pub const ROWS_OPEN_OF_KEY_SQLITE: &str = "SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM ceg_statements INDEXED BY ceg_statements_author_open \
     WHERE author = ?1 AND row_id > ?2 AND (placement IS NULL OR placement <> 'self') \
     ORDER BY row_id LIMIT ?3) \
     UNION \
     SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM ceg_statements INDEXED BY ceg_statements_sub_open \
     WHERE sub = ?1 AND row_id > ?2 AND (placement IS NULL OR placement <> 'self') \
     ORDER BY row_id LIMIT ?3) \
     ORDER BY row_id LIMIT ?3";

/// The statement [`rows_open_of_key_postgres`] runs.
pub const ROWS_OPEN_OF_KEY_POSTGRES: &str = "SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE author = $1 AND row_id > $2 \
     AND (placement IS NULL OR placement <> 'self') ORDER BY row_id LIMIT $3) a \
     UNION \
     SELECT row_id FROM (\
     SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE sub = $1 AND row_id > $2 \
     AND (placement IS NULL OR placement <> 'self') ORDER BY row_id LIMIT $3) s \
     ORDER BY row_id LIMIT $3";

/// The statement [`rows_addressed_to_sqlite`] runs.
pub const ROWS_ADDRESSED_TO_SQLITE: &str = "SELECT DISTINCT row_id FROM ceg_statements \
     INDEXED BY ceg_statements_recipient_row WHERE recipient = ?1 AND row_id > ?2 \
     ORDER BY row_id LIMIT ?3";

/// The statement [`rows_addressed_to_postgres`] runs.
pub const ROWS_ADDRESSED_TO_POSTGRES: &str = "SELECT DISTINCT row_id FROM \
     cirislens.ceg_statements WHERE recipient = $1 AND row_id > $2 \
     ORDER BY row_id LIMIT $3";

#[cfg(feature = "sqlite")]
fn page_ids_sqlite(
    conn: &rusqlite::Connection,
    sql: &str,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let after: Vec<u8> = after.map(|r| r.0.to_vec()).unwrap_or_default();
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut st = conn.prepare_cached(sql).map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![key, after, limit], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(be)?;
    rows.map(|r| {
        let b = r.map_err(be)?;
        <[u8; 32]>::try_from(b.as_slice())
            .map(super::names::RowId)
            .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
    })
    .collect()
}

#[cfg(feature = "postgres")]
async fn page_ids_postgres<C>(
    client: &C,
    sql: &str,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let after: Vec<u8> = after.map(|r| r.0.to_vec()).unwrap_or_default();
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = client
        .query(sql, &[&key, &after, &limit])
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
    rows.iter()
        .map(|r| {
            <[u8; 32]>::try_from(r.get::<_, Vec<u8>>(0).as_slice())
                .map(super::names::RowId)
                .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
        })
        .collect()
}

/// sqlite: one page of the row ids `key` authored or is the subject of whose
/// placement is NOT `self` (unknown counts), ascending, after `after`.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_open_of_key_sqlite(
    conn: &rusqlite::Connection,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    page_ids_sqlite(conn, ROWS_OPEN_OF_KEY_SQLITE, key, after, limit)
}

/// postgres: [`rows_open_of_key_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_open_of_key_postgres<C>(
    client: &C,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    page_ids_postgres(client, ROWS_OPEN_OF_KEY_POSTGRES, key, after, limit).await
}

/// sqlite: one page of the row ids ADDRESSED to `key` (`recipient = key`).
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_addressed_to_sqlite(
    conn: &rusqlite::Connection,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    page_ids_sqlite(conn, ROWS_ADDRESSED_TO_SQLITE, key, after, limit)
}

/// postgres: [`rows_addressed_to_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_addressed_to_postgres<C>(
    client: &C,
    key: &str,
    after: Option<&super::names::RowId>,
    limit: usize,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    page_ids_postgres(client, ROWS_ADDRESSED_TO_POSTGRES, key, after, limit).await
}

/// The statement [`rows_of_family_sqlite`] runs.
pub const ROWS_OF_FAMILY_SQLITE: &str = "SELECT DISTINCT row_id FROM ceg_statements \
     INDEXED BY ceg_statements_family_row WHERE family = ?1 ORDER BY row_id";

/// The statement [`rows_of_family_postgres`] runs.
pub const ROWS_OF_FAMILY_POSTGRES: &str = "SELECT DISTINCT row_id FROM \
     cirislens.ceg_statements WHERE family = $1 ORDER BY row_id";

/// The statement [`rows_at_address_sqlite`] runs: the rows of the family at
/// the address, and the family's rows of unknown address (V306).
pub const ROWS_AT_ADDRESS_SQLITE: &str = "SELECT DISTINCT row_id FROM ceg_statements \
     INDEXED BY ceg_statements_address_row WHERE address = ?2 AND family = ?1 ORDER BY row_id";

/// The statement [`rows_at_address_postgres`] runs.
pub const ROWS_AT_ADDRESS_POSTGRES: &str = "SELECT DISTINCT row_id FROM \
     cirislens.ceg_statements WHERE address = $2 AND family = $1 ORDER BY row_id";

/// v63.4.0 — the address column of a row that has none: no address read asks
/// for it. `NULL` was read as "not known", and every such row of a family was
/// a candidate of every address read of it.
pub const NO_ADDRESS: &str = "none";

/// [`address_of`], or [`NO_ADDRESS`].
pub(crate) fn stored_address(row: &AdmittedRow) -> String {
    address_of(row).unwrap_or_else(|| NO_ADDRESS.to_owned())
}

/// v62.5.0 (V307), v62.5.1 (V308) — the store's generation: a random token
/// that changes with every change to `ceg_statements`, and the count of those
/// changes. Both are written in the change's own transaction. The TOKEN
/// names the state (two copies of a store share it only while their
/// statements are the same); `seq` orders the changes of one store and finds
/// them in `ceg_changes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Generation {
    /// 16 random bytes, new at every change.
    pub token: [u8; 16],
    /// How many changes the store has seen.
    pub seq: u64,
}

/// What a changed-since read answers: the head generation and the row ids
/// changed after the asked one, or `None` where the store cannot say.
pub type Changed = Option<(Generation, Vec<super::names::RowId>)>;

/// One row of the changed-since query.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
type ChangeRow = (Vec<u8>, i64, Option<i64>, Option<Vec<u8>>, Option<Vec<u8>>);

/// Read the answer of the one changed-since query (`token`, `seq` of the
/// head, then each log entry from the asked seq on: its seq, token, row id).
/// See [`crate::federation::FederationDirectory::edition2_changed_since`].
#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn changed_since_of(
    from: &Generation,
    rows: &[ChangeRow],
) -> Result<Changed, crate::federation::Error> {
    let bad = |what: &str| crate::federation::Error::Backend(format!("ceg_changes: {what}"));
    let Some((token, seq, ..)) = rows.first() else {
        return Err(bad("no generation row"));
    };
    let head = Generation {
        token: <[u8; 16]>::try_from(token.as_slice()).map_err(|_| bad("token"))?,
        seq: u64::try_from(*seq).map_err(|_| bad("seq"))?,
    };
    if head == *from {
        return Ok(Some((head, Vec::new())));
    }
    if head.seq <= from.seq {
        return Ok(None);
    }
    let mut out: Vec<super::names::RowId> = Vec::new();
    let mut next = from.seq;
    for (_, _, cseq, ctoken, row) in rows {
        let (Some(cseq), Some(ctoken), Some(row)) = (cseq, ctoken, row) else {
            return Ok(None);
        };
        // Every entry from the asked one to the head, none missing.
        if u64::try_from(*cseq).ok() != Some(next) {
            return Ok(None);
        }
        if next == from.seq {
            // The reader's own entry: the store's history holds its state.
            if ctoken.as_slice() != from.token.as_slice() {
                return Ok(None);
            }
        } else {
            let id = super::names::RowId(
                <[u8; 32]>::try_from(row.as_slice()).map_err(|_| bad("row_id"))?,
            );
            if !out.contains(&id) {
                out.push(id);
            }
        }
        next += 1;
    }
    if next != head.seq + 1 {
        return Ok(None);
    }
    Ok(Some((head, out)))
}

/// sqlite: the store's [`Generation`].
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn generation_sqlite(
    conn: &rusqlite::Connection,
) -> Result<Generation, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_generation: {e}"));
    let (b, seq): (Vec<u8>, i64) = conn
        .prepare_cached("SELECT token, seq FROM ceg_generation")
        .map_err(be)?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(be)?;
    let bad = || crate::federation::Error::Backend("ceg_generation: token or seq".into());
    Ok(Generation {
        token: <[u8; 16]>::try_from(b.as_slice()).map_err(|_| bad())?,
        seq: u64::try_from(seq).map_err(|_| bad())?,
    })
}

/// v62.5.1 (V308) — sqlite: the rows changed after `from`, with the head
/// generation, in one statement (one snapshot).
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn changed_since_sqlite(
    conn: &rusqlite::Connection,
    from: &Generation,
) -> Result<Changed, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_changes: {e}"));
    let seq = i64::try_from(from.seq)
        .map_err(|_| crate::federation::Error::Backend("ceg_changes: seq".into()))?;
    let mut st = conn
        .prepare_cached(
            "SELECT g.token, g.seq, c.seq, c.token, c.row_id FROM ceg_generation g \
             LEFT JOIN ceg_changes c ON c.seq >= ?1 ORDER BY c.seq",
        )
        .map_err(be)?;
    let rows = st
        .query_map([seq], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .map_err(be)?
        .collect::<Result<Vec<ChangeRow>, _>>()
        .map_err(be)?;
    changed_since_of(from, &rows)
}

/// postgres: [`generation_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn generation_postgres<C>(client: &C) -> Result<Generation, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_generation: {e}"))
    };
    let row = client
        .query_one("SELECT token, seq FROM cirislens.ceg_generation", &[])
        .await
        .map_err(be)?;
    let b: Vec<u8> = row.try_get(0).map_err(be)?;
    let seq: i64 = row.try_get(1).map_err(be)?;
    let bad = || crate::federation::Error::Backend("ceg_generation: token or seq".into());
    Ok(Generation {
        token: <[u8; 16]>::try_from(b.as_slice()).map_err(|_| bad())?,
        seq: u64::try_from(seq).map_err(|_| bad())?,
    })
}

/// postgres: [`changed_since_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn changed_since_postgres<C>(
    client: &C,
    from: &Generation,
) -> Result<Changed, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be =
        |e: tokio_postgres::Error| crate::federation::Error::Backend(format!("ceg_changes: {e}"));
    let seq = i64::try_from(from.seq)
        .map_err(|_| crate::federation::Error::Backend("ceg_changes: seq".into()))?;
    let found = client
        .query(
            "SELECT g.token, g.seq, c.seq, c.token, c.row_id FROM cirislens.ceg_generation g \
             LEFT JOIN cirislens.ceg_changes c ON c.seq >= $1 ORDER BY c.seq",
            &[&seq],
        )
        .await
        .map_err(be)?;
    let mut rows: Vec<ChangeRow> = Vec::with_capacity(found.len());
    for r in &found {
        rows.push((
            r.try_get(0).map_err(be)?,
            r.try_get(1).map_err(be)?,
            r.try_get(2).map_err(be)?,
            r.try_get(3).map_err(be)?,
            r.try_get(4).map_err(be)?,
        ));
    }
    changed_since_of(from, &rows)
}

#[cfg(feature = "sqlite")]
pub(super) fn ids_sqlite(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let mut st = conn.prepare_cached(sql).map_err(be)?;
    let rows = st
        .query_map(params, |r| r.get::<_, Vec<u8>>(0))
        .map_err(be)?;
    rows.map(|r| {
        let b = r.map_err(be)?;
        <[u8; 32]>::try_from(b.as_slice())
            .map(super::names::RowId)
            .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
    })
    .collect()
}

#[cfg(feature = "postgres")]
pub(super) async fn ids_postgres<C>(
    client: &C,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_statements: {e}"))
    };
    let rows = client.query(sql, params).await.map_err(be)?;
    rows.iter()
        .map(|r| {
            let b: Vec<u8> = r.try_get(0).map_err(be)?;
            <[u8; 32]>::try_from(b.as_slice())
                .map(super::names::RowId)
                .map_err(|_| crate::federation::Error::Backend("ceg_statements: row_id".into()))
        })
        .collect()
}

/// v62.2.0 (V306) — sqlite: the held rows of `family`, ascending by row id,
/// read through the `(family, row_id)` index.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_of_family_sqlite(
    conn: &rusqlite::Connection,
    family: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    ids_sqlite(conn, ROWS_OF_FAMILY_SQLITE, &[&family])
}

/// postgres: [`rows_of_family_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_of_family_postgres<C>(
    client: &C,
    family: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    ids_postgres(client, ROWS_OF_FAMILY_POSTGRES, &[&family]).await
}

/// The statement [`subs_of_family_sqlite`] runs: the distinct `sub` of the
/// family's rows after one, ascending in byte order, by the `(family, sub)`
/// index (V312).
pub const SUBS_OF_FAMILY_SQLITE: &str = "SELECT DISTINCT sub FROM ceg_statements \
     INDEXED BY ceg_statements_family_sub WHERE family = ?1 AND sub > ?2 \
     ORDER BY sub LIMIT ?3";

/// The statement [`subs_of_family_postgres`] runs (byte order, as the index).
pub const SUBS_OF_FAMILY_POSTGRES: &str = "SELECT DISTINCT (sub COLLATE \"C\") AS sub FROM \
     cirislens.ceg_statements WHERE family = $1 AND (sub COLLATE \"C\") > $2 \
     ORDER BY sub LIMIT $3";

/// v63.0.0 (V312) — sqlite: one page of the distinct `sub` of the rows of
/// `family`, ascending in byte order, strictly after `after` (`None`: from the
/// first), at most `limit`. By the `(family, sub)` index.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn subs_of_family_sqlite(
    conn: &rusqlite::Connection,
    family: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<String>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut st = conn.prepare_cached(SUBS_OF_FAMILY_SQLITE).map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![family, after.unwrap_or(""), limit], |r| {
            r.get::<_, String>(0)
        })
        .map_err(be)?;
    rows.map(|r| r.map_err(be)).collect()
}

/// postgres: [`subs_of_family_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn subs_of_family_postgres<C>(
    client: &C,
    family: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<String>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_statements: {e}"))
    };
    let after = after.unwrap_or("");
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = client
        .query(SUBS_OF_FAMILY_POSTGRES, &[&family, &after, &limit])
        .await
        .map_err(be)?;
    rows.iter().map(|r| r.try_get(0).map_err(be)).collect()
}

/// v62.2.0 (V306) — sqlite: the held rows of `family` whose stored
/// [`address_of`] is `address`, and the family's rows whose address is
/// unknown (NULL: held before V306), ascending by row id. Candidates: the
/// caller decodes each.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_at_address_sqlite(
    conn: &rusqlite::Connection,
    family: &str,
    address: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    ids_sqlite(conn, ROWS_AT_ADDRESS_SQLITE, &[&family, &address])
}

/// postgres: [`rows_at_address_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_at_address_postgres<C>(
    client: &C,
    family: &str,
    address: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    ids_postgres(client, ROWS_AT_ADDRESS_POSTGRES, &[&family, &address]).await
}

/// sqlite: the rows that name `named` under `role`.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn rows_naming_sqlite(
    conn: &rusqlite::Connection,
    named: &super::names::RowId,
    role: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_row_names: {e}"));
    let mut st = conn
        .prepare_cached(
            "SELECT row_id FROM ceg_row_names WHERE named_row_id = ?1 AND role = ?2 ORDER BY \
             row_id",
        )
        .map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![&named.0[..], role], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(be)?;
    rows.map(|r| {
        let b = r.map_err(be)?;
        <[u8; 32]>::try_from(b.as_slice())
            .map(super::names::RowId)
            .map_err(|_| crate::federation::Error::Backend("ceg_row_names: row_id length".into()))
    })
    .collect()
}

/// postgres: store an admitted row's statement and its names, idempotently.
/// Returns whether the statement was new.
///
/// # Errors
/// postgres errors; the door's `asserted_at` bound.
#[cfg(feature = "postgres")]
pub async fn put_row_postgres<C>(
    client: &C,
    row: &AdmittedRow,
) -> Result<bool, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let at = asserted_at_column(row)?;
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_statements: {e}"))
    };
    let admitted = next_admitted_us_postgres(client).await.map_err(be)?;
    // v62.0.0 (P10 fix1; CC 2.7.11) — the bytes held: an item of the
    // unprotected `receipts` parameter that is no receipt is ignored, never a
    // fault (`receipts::held_bytes`).
    let held = super::receipts::held_bytes(&row.bytes);
    let (placement, recipient) = placement_of(row);
    let address = stored_address(row);
    // v62.7.0 (V309) — the columns the seat's lookups select on.
    let cols = super::index_reads::scan_columns_of(row);
    let n = client
        .execute(
            "INSERT INTO cirislens.ceg_statements (statement_id, row_id, typ, row_type, family, \
             kid, iss, sub, author, asserted_at_ms, bytes, admitted_us, first_held_us, placement, \
             recipient, address, identity_key_id, occurrence_key_id, index_v) VALUES ($1, $2, \
             $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12, $13, $14, $15, $16, $17, 1) ON \
             CONFLICT (statement_id) DO NOTHING",
            &[
                &&row.statement_id[..],
                &&row.row_id.0[..],
                &ROW_TYP,
                &row.row_type,
                &row.family,
                &&row.kid[..],
                &row.iss,
                &row.sub,
                &row.author,
                &at,
                &held,
                &admitted,
                &placement,
                &recipient,
                &address,
                &cols.identity_key_id,
                &cols.occurrence_key_id,
            ],
        )
        .await
        .map_err(be)?;
    // v62.0.0 (P10) — a held statement takes a later copy's receipts.
    if n == 0 {
        merge_receipts_postgres(client, &row.statement_id, &row.bytes)
            .await
            .map_err(be)?;
    }
    // v63.7.0 (V318) — a room's membership record, by the room's group id.
    if super::index_reads::room_families().contains(&row.family) {
        let group = super::index_reads::room_of(&row.family, &row.payload).map(|g| g.to_vec());
        client
            .execute(
                "INSERT INTO cirislens.ceg_room_rows (statement_id, group_id) VALUES ($1, $2) \
                 ON CONFLICT DO NOTHING",
                &[&&row.statement_id[..], &group],
            )
            .await
            .map_err(be)?;
    }
    // v62.7.0 (V309) — the attached head, as one more name of the row.
    if let Some(att) = cols.attached {
        client
            .execute(
                "INSERT INTO cirislens.ceg_row_names (row_id, named_row_id, role) VALUES ($1, \
                 $2, $3) ON CONFLICT DO NOTHING",
                &[
                    &&row.row_id.0[..],
                    &&att.0[..],
                    &super::index_reads::ATTACHED_ROLE,
                ],
            )
            .await
            .map_err(be)?;
    }
    for name in &row.names {
        client
            .execute(
                "INSERT INTO cirislens.ceg_row_names (row_id, named_row_id, role) VALUES ($1, $2, \
                 $3) ON CONFLICT DO NOTHING",
                &[&&row.row_id.0[..], &&name.row.0[..], &name.role],
            )
            .await
            .map_err(be)?;
    }
    Ok(n == 1)
}

/// postgres: the held statements of `family` about `sub`, as received.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn statements_about_postgres<C>(
    client: &C,
    family: &str,
    sub: &str,
) -> Result<Vec<Vec<u8>>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let rows = client
        .query(
            "SELECT bytes FROM cirislens.ceg_statements WHERE family = $1 AND sub = $2 ORDER BY \
             statement_id",
            &[&family, &sub],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
    Ok(rows.iter().map(|r| r.get::<_, Vec<u8>>(0)).collect())
}

/// postgres: the rows that name `named` under `role`.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn rows_naming_postgres<C>(
    client: &C,
    named: &super::names::RowId,
    role: &str,
) -> Result<Vec<super::names::RowId>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let rows = client
        .query(
            "SELECT row_id FROM cirislens.ceg_row_names WHERE named_row_id = $1 AND role = $2 \
             ORDER BY row_id",
            &[&&named.0[..], &role],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_row_names: {e}")))?;
    rows.iter()
        .map(|r| {
            let b: Vec<u8> = r.get(0);
            <[u8; 32]>::try_from(b.as_slice())
                .map(super::names::RowId)
                .map_err(|_| {
                    crate::federation::Error::Backend("ceg_row_names: row_id length".into())
                })
        })
        .collect()
}

/// sqlite: every held voice (statement) of one row id, as received.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn voices_of_sqlite(
    conn: &rusqlite::Connection,
    row_id: &super::names::RowId,
) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let mut st = conn
        .prepare_cached("SELECT bytes FROM ceg_statements WHERE row_id = ?1 ORDER BY statement_id")
        .map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![&row_id.0[..]], |r| r.get::<_, Vec<u8>>(0))
        .map_err(be)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(be)
}

/// v62.0.0 (AU-fix1, AU-fix3) — sqlite: the least `first_held_us` (written
/// once at insert, never updated) over the held voices of one row id (`None` when none is held).
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn first_held_us_sqlite(
    conn: &rusqlite::Connection,
    row_id: &super::names::RowId,
) -> Result<Option<i64>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    conn.prepare_cached("SELECT MIN(first_held_us) FROM ceg_statements WHERE row_id = ?1")
        .map_err(be)?
        .query_row(rusqlite::params![&row_id.0[..]], |r| {
            r.get::<_, Option<i64>>(0)
        })
        .map_err(be)
}

/// v63.5.0 — sqlite: `first_held_us` of each held voice of one row id.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn first_held_each_sqlite(
    conn: &rusqlite::Connection,
    row_id: &super::names::RowId,
) -> Result<Vec<([u8; 32], i64)>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let mut st = conn
        .prepare_cached(
            "SELECT statement_id, first_held_us FROM ceg_statements WHERE row_id = ?1 \
             ORDER BY statement_id",
        )
        .map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![&row_id.0[..]], |r| {
            Ok((r.get::<_, [u8; 32]>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(be)?;
    rows.collect::<Result<_, _>>().map_err(be)
}

/// v63.5.0 — postgres: [`first_held_each_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn first_held_each_postgres<C>(
    client: &C,
    row_id: &super::names::RowId,
) -> Result<Vec<([u8; 32], i64)>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: String| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    client
        .query(
            "SELECT statement_id, first_held_us FROM cirislens.ceg_statements WHERE row_id = $1 \
             ORDER BY statement_id",
            &[&&row_id.0[..]],
        )
        .await
        .map_err(|e| be(e.to_string()))?
        .into_iter()
        .map(|r| {
            let id: Vec<u8> = r.get(0);
            <[u8; 32]>::try_from(id)
                .map(|id| (id, r.get::<_, i64>(1)))
                .map_err(|_| be("a statement id is not 32 bytes".to_owned()))
        })
        .collect()
}

/// v62.0.0 (AU-fix1, AU-fix3) — postgres: the least `first_held_us`
/// (written once at insert, never updated) over the held voices of one row id (`None` when none is held).
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn first_held_us_postgres<C>(
    client: &C,
    row_id: &super::names::RowId,
) -> Result<Option<i64>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let row = client
        .query_one(
            "SELECT MIN(first_held_us) FROM cirislens.ceg_statements WHERE row_id = $1",
            &[&&row_id.0[..]],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
    Ok(row.get::<_, Option<i64>>(0))
}

/// postgres: every held voice (statement) of one row id, as received.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn voices_of_postgres<C>(
    client: &C,
    row_id: &super::names::RowId,
) -> Result<Vec<Vec<u8>>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let rows = client
        .query(
            "SELECT bytes FROM cirislens.ceg_statements WHERE row_id = $1 ORDER BY statement_id",
            &[&&row_id.0[..]],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
    Ok(rows.iter().map(|r| r.get::<_, Vec<u8>>(0)).collect())
}

/// A verified voice of a signed object that is not a row (a
/// `ceg-genesis-bundle/2` voice), as `ceg_statements` holds it:
/// `row_type`, `family`, `sub` and `asserted_at_ms` NULL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldObject {
    /// The object id (in the `row_id` column).
    pub object_id: super::names::RowId,
    /// This voice's statement id.
    pub statement_id: [u8; 32],
    /// The `typ`.
    pub typ: String,
    /// The signer's kid.
    pub kid: [u8; 32],
    /// The CWT `iss`.
    pub iss: String,
    /// The statement as received.
    pub bytes: Vec<u8>,
}

/// sqlite: store an object voice, idempotently, in the caller's write
/// transaction. Returns whether it was new.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn put_object_sqlite(
    conn: &rusqlite::Connection,
    o: &HeldObject,
) -> Result<bool, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let admitted = next_admitted_us_sqlite(conn).map_err(be)?;
    // v62.0.0 (P10 fix1; CC 2.7.11) — the bytes held: an item of the
    // unprotected `receipts` parameter that is no receipt is ignored, never a
    // fault (`receipts::held_bytes`).
    let held = super::receipts::held_bytes(&o.bytes);
    let n = conn
        .execute(
            "INSERT OR IGNORE INTO ceg_statements (statement_id, row_id, typ, kid, iss, bytes, \
             admitted_us, first_held_us, index_v) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1)",
            rusqlite::params![
                &o.statement_id[..],
                &o.object_id.0[..],
                o.typ,
                &o.kid[..],
                o.iss,
                held,
                admitted,
            ],
        )
        .map_err(be)?;
    // v62.0.0 (P10) — a held object voice takes a later copy's receipts.
    if n == 0 {
        merge_receipts_sqlite(conn, &o.statement_id, &o.bytes).map_err(be)?;
    }
    Ok(n == 1)
}

/// sqlite: drop one held bundle voice by its statement id (CIRISPersist#1319:
/// the per-key limit on voices held short of their count), in the caller's
/// write transaction. Only a `ceg-genesis-bundle/2` voice is ever dropped.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn drop_object_sqlite(
    conn: &rusqlite::Connection,
    statement_id: &[u8; 32],
) -> Result<(), crate::federation::Error> {
    conn.execute(
        "DELETE FROM ceg_statements WHERE statement_id = ?1 AND typ = ?2",
        rusqlite::params![&statement_id[..], super::genesis::GENESIS_BUNDLE_TYP],
    )
    .map(|_| ())
    .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))
}

/// postgres: [`drop_object_sqlite`] in the caller's transaction.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn drop_object_postgres<C>(
    client: &C,
    statement_id: &[u8; 32],
) -> Result<(), crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    client
        .execute(
            "DELETE FROM cirislens.ceg_statements WHERE statement_id = $1 AND typ = $2",
            &[&&statement_id[..], &super::genesis::GENESIS_BUNDLE_TYP],
        )
        .await
        .map(|_| ())
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))
}

/// sqlite: every held voice of objects of `typ`, as received.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn objects_of_sqlite(
    conn: &rusqlite::Connection,
    typ: &str,
) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let mut st = conn
        .prepare_cached(
            "SELECT bytes FROM ceg_statements INDEXED BY ceg_statements_typ WHERE typ = ?1 \
             ORDER BY statement_id",
        )
        .map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![typ], |r| r.get::<_, Vec<u8>>(0))
        .map_err(be)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(be)
}

/// postgres: store an object voice, idempotently, in the caller's
/// transaction. Returns whether it was new.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn put_object_postgres<C>(
    client: &C,
    o: &HeldObject,
) -> Result<bool, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_statements: {e}"))
    };
    let admitted = next_admitted_us_postgres(client).await.map_err(be)?;
    // v62.0.0 (P10 fix1; CC 2.7.11) — the bytes held: an item of the
    // unprotected `receipts` parameter that is no receipt is ignored, never a
    // fault (`receipts::held_bytes`).
    let held = super::receipts::held_bytes(&o.bytes);
    let n = client
        .execute(
            "INSERT INTO cirislens.ceg_statements (statement_id, row_id, typ, kid, iss, bytes, \
             admitted_us, first_held_us, index_v) VALUES ($1, $2, $3, $4, $5, $6, $7, $7, 1) ON \
             CONFLICT (statement_id) DO NOTHING",
            &[
                &&o.statement_id[..],
                &&o.object_id.0[..],
                &o.typ,
                &&o.kid[..],
                &o.iss,
                &held,
                &admitted,
            ],
        )
        .await
        .map_err(be)?;
    // v62.0.0 (P10) — a held object voice takes a later copy's receipts.
    if n == 0 {
        merge_receipts_postgres(client, &o.statement_id, &o.bytes)
            .await
            .map_err(be)?;
    }
    Ok(n == 1)
}

/// postgres: every held voice of objects of `typ`, as received.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn objects_of_postgres<C>(
    client: &C,
    typ: &str,
) -> Result<Vec<Vec<u8>>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let rows = client
        .query(
            "SELECT bytes FROM cirislens.ceg_statements WHERE typ = $1 ORDER BY statement_id",
            &[&typ],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
    Ok(rows.iter().map(|r| r.get::<_, Vec<u8>>(0)).collect())
}

fn served(
    admitted_us: i64,
    id: &[u8],
    bytes: Vec<u8>,
) -> Result<ServedStatement, crate::federation::Error> {
    let statement_id = <[u8; 32]>::try_from(id).map_err(|_| {
        crate::federation::Error::Backend("ceg_statements: statement_id length".into())
    })?;
    Ok(ServedStatement {
        cursor: StatementCursor {
            admitted_us,
            statement_id,
        },
        bytes,
    })
}

/// sqlite: the held statements after `cursor` (from the first with none), in
/// admission order, at most `limit` (clamped to [`MAX_PAGE`]).
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn statements_since_sqlite(
    conn: &rusqlite::Connection,
    cursor: Option<&StatementCursor>,
    limit: u32,
) -> Result<Vec<ServedStatement>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let limit = i64::from(limit.min(MAX_PAGE));
    let (at, id) = cursor.map_or((i64::MIN, Vec::new()), |c| {
        (c.admitted_us, c.statement_id.to_vec())
    });
    let mut st = conn
        .prepare_cached(
            "SELECT admitted_us, statement_id, bytes FROM ceg_statements \
             WHERE admitted_us > ?1 OR (admitted_us = ?1 AND statement_id > ?2) \
             ORDER BY admitted_us, statement_id LIMIT ?3",
        )
        .map_err(be)?;
    let rows = st
        .query_map(rusqlite::params![at, id, limit], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(be)?;
    rows.map(|r| {
        let (a, id, bytes) = r.map_err(be)?;
        served(a, &id, bytes)
    })
    .collect()
}

/// postgres: the held statements after `cursor` (from the first with none),
/// in admission order, at most `limit` (clamped to [`MAX_PAGE`]).
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn statements_since_postgres<C>(
    client: &C,
    cursor: Option<&StatementCursor>,
    limit: u32,
) -> Result<Vec<ServedStatement>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_statements: {e}"))
    };
    let limit = i64::from(limit.min(MAX_PAGE));
    let (at, id) = cursor.map_or((i64::MIN, Vec::new()), |c| {
        (c.admitted_us, c.statement_id.to_vec())
    });
    let rows = client
        .query(
            "SELECT admitted_us, statement_id, bytes FROM cirislens.ceg_statements \
             WHERE admitted_us > $1 OR (admitted_us = $1 AND statement_id > $2) \
             ORDER BY admitted_us, statement_id LIMIT $3",
            &[&at, &id, &limit],
        )
        .await
        .map_err(be)?;
    rows.iter()
        .map(|r| {
            let a: i64 = r.try_get(0).map_err(be)?;
            let id: Vec<u8> = r.try_get(1).map_err(be)?;
            let bytes: Vec<u8> = r.try_get(2).map_err(be)?;
            served(a, &id, bytes)
        })
        .collect()
}

// ─── v62.0.0 (JSON-cut slice B) — serving by statement id / row id ─────────

/// The wire-index kind of an edition-2 statement: its hash is the
/// statement id (lowercase hex). `lookup_signed_record_by_content_hash` and
/// `list_wire_hashes_since` serve this kind from `ceg_statements`, the bytes
/// as received (CC 2.6.1.2).
pub const STATEMENT_KIND: &str = "Statement";
/// The lookup kind of an edition-2 row: its hash is the row id (lowercase
/// hex), and the bytes served are the statement that admitted the row.
pub const ROW_KIND: &str = "Row";

/// A 64-hex id as 32 bytes.
#[must_use]
pub fn id_of_hex(hex_id: &str) -> Option<[u8; 32]> {
    if hex_id.len() != 64 || hex_id.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    <[u8; 32]>::try_from(hex::decode(hex_id).ok()?).ok()
}

/// **The edition-2 point read** behind `lookup_signed_record_by_content_hash`:
/// `None` when `kind` is not an edition-2 kind (the caller reads its earlier
/// index), `Some(None)` for an id that is malformed or not held, else the
/// statement's bytes as received.
///
/// # Errors
/// Directory read failures.
pub async fn lookup_by_id<F>(
    dir: &F,
    kind: &str,
    id_hex: &str,
) -> Result<Option<Option<Vec<u8>>>, crate::federation::Error>
where
    F: crate::federation::FederationDirectory + ?Sized,
{
    match kind {
        STATEMENT_KIND => {
            let Some(id) = id_of_hex(id_hex) else {
                return Ok(Some(None));
            };
            let held = dir.edition2_statement(&id).await?;
            Ok(Some(served_anonymously(dir, held).await?))
        }
        ROW_KIND => {
            let Some(id) = id_of_hex(id_hex) else {
                return Ok(Some(None));
            };
            // The statement that admitted the row (its mapped row carries
            // it); a key-plane row, which maps to no typed row, is served by
            // its first voice.
            let held = match dir.get_attestation(id_hex).await? {
                Some(row) => super::emit::carried_statement(&row),
                None => None,
            };
            // v62.0.0 (P10) — the held voice of that statement, which
            // carries the receipts merged since the row was mapped.
            let held = match held {
                Some(st) => match super::receipts::statement_id_of(&st) {
                    Some(sid) => dir.edition2_statement(&sid).await?.or(Some(st)),
                    None => Some(st),
                },
                None => None,
            };
            let held = match held {
                Some(st) => Some(st),
                None => dir
                    .edition2_voices(&super::names::RowId(id))
                    .await?
                    .into_iter()
                    .next(),
            };
            Ok(Some(served_anonymously(dir, held).await?))
        }
        _ => Ok(None),
    }
}

/// The point read and the wire index are anonymous (no requester is named
/// at this surface): a statement is served only when an anonymous read may
/// be served it ([`super::serve::servable_to`] with no requester: the
/// commons, the key plane and signed objects).
async fn served_anonymously<F>(
    _dir: &F,
    _held: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>, crate::federation::Error>
where
    F: crate::federation::FederationDirectory + ?Sized,
{
    Ok(None)
}

/// **The statement-id wire index, filtered**: [`FederationDirectory::edition2_statement_ids_since`]
/// with each id kept only when an anonymous read may be served its statement.
///
/// [`FederationDirectory::edition2_statement_ids_since`]: crate::federation::FederationDirectory::edition2_statement_ids_since
///
/// # Errors
/// Directory reads.
pub async fn served_statement_ids_since<F>(
    dir: &F,
    after: Option<&[u8; 32]>,
    limit: u32,
) -> Result<Vec<String>, crate::federation::Error>
where
    F: crate::federation::FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in dir.edition2_statement_ids_since(after, limit).await? {
        let Some(raw) = id_of_hex(&id) else { continue };
        if served_anonymously(dir, dir.edition2_statement(&raw).await?)
            .await?
            .is_some()
        {
            out.push(id);
        }
    }
    Ok(out)
}

/// sqlite: one held statement by its statement id.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn statement_by_id_sqlite(
    conn: &rusqlite::Connection,
    statement_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, crate::federation::Error> {
    use rusqlite::OptionalExtension as _;
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    conn.prepare_cached("SELECT bytes FROM ceg_statements WHERE statement_id = ?1")
        .map_err(be)?
        .query_row(rusqlite::params![&statement_id[..]], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .optional()
        .map_err(be)
}

/// postgres: one held statement by its statement id.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn statement_by_id_postgres<C>(
    client: &C,
    statement_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_statements: {e}"))
    };
    let row = client
        .query_opt(
            "SELECT bytes FROM cirislens.ceg_statements WHERE statement_id = $1",
            &[&&statement_id[..]],
        )
        .await
        .map_err(be)?;
    row.map(|r| r.try_get::<_, Vec<u8>>(0).map_err(be))
        .transpose()
}

/// sqlite: the held statement ids after `after` (lowercase hex, in id
/// order), at most `limit` (clamped to [`MAX_PAGE`]): the statement-id wire
/// index.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn statement_ids_since_sqlite(
    conn: &rusqlite::Connection,
    after: Option<&[u8; 32]>,
    limit: u32,
) -> Result<Vec<String>, crate::federation::Error> {
    let be = |e: rusqlite::Error| crate::federation::Error::Backend(format!("ceg_statements: {e}"));
    let after = after.map_or_else(Vec::new, |a| a.to_vec());
    let mut st = conn
        .prepare_cached(
            "SELECT statement_id FROM ceg_statements WHERE statement_id > ?1 \
             ORDER BY statement_id LIMIT ?2",
        )
        .map_err(be)?;
    let rows = st
        .query_map(
            rusqlite::params![after, i64::from(limit.min(MAX_PAGE))],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .map_err(be)?;
    rows.map(|r| r.map(hex::encode).map_err(be)).collect()
}

/// postgres: [`statement_ids_since_sqlite`].
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn statement_ids_since_postgres<C>(
    client: &C,
    after: Option<&[u8; 32]>,
    limit: u32,
) -> Result<Vec<String>, crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let be = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("ceg_statements: {e}"))
    };
    let after = after.map_or_else(Vec::new, |a| a.to_vec());
    let rows = client
        .query(
            "SELECT statement_id FROM cirislens.ceg_statements WHERE statement_id > $1 \
             ORDER BY statement_id LIMIT $2",
            &[&after, &i64::from(limit.min(MAX_PAGE))],
        )
        .await
        .map_err(be)?;
    rows.iter()
        .map(|r| r.try_get::<_, Vec<u8>>(0).map(hex::encode).map_err(be))
        .collect()
}
