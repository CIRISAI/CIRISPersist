//! The secrets that an agent keeps, sealed ([`SecretsService`]).
//!
//! What is sealed, and by which key, is `secrets/sealing.rs`, which SQLite's store uses too: a secret that one of them has
//! sealed opens in the other.
//!
//! - **Nothing is sealed or opened under the writers' lock**, for that takes about 100 ms each. So a new secret is sealed
//!   first, and written only if the master key is still the active one. Else it is sealed once more, under the one that is.
//! - **A change of the master key is one commit**: every secret under its new key, the old key put away, the new one active.
//!   A cut leaves all of it or nothing.
//! - Who looked at a secret is written in the same commit as what was done. A look that changes nothing else is answered
//!   also where the disk takes no write.
//! - The record of a master key that is damaged or may be lost is never "there is none", for a host begins anew then.
//! - No text of a secret, no name and no uuid is in a key, a log line or an error.
//! - **Nothing that is made from the HMAC of a text is in a key.** The log writes over the value of a fact that was replaced or deleted,
//!   and not over its key, and who has the master key could try every short text against it. So a text is known again by a walk
//!   over the records ([`known`]), and not by a list.
//! - What was forgotten is gone from every file, but for two things. What was noted of it: a name that a caller gave stays until the
//!   upkeep drops that look ([`drop_old_looks`]), 30 days later. And **a plain hash of its name, of its pattern and of its source**, for these
//!   are keys of lists: it stays in the log's file until the upkeep tidies that, and who has the files can try names against it, without
//!   any key. The number of a look is never given twice.
//! - Where this store was moved from one of SQLite, a change of the key empties the old file first, and so does the forgetting of a secret that the
//!   old file has.
//! - **Nothing binds the sealed bytes to the uuid or the name**, here and on SQLite: who can write the files can exchange the sealed columns
//!   of two secrets. A change of the key makes `content_hmac` anew from the text that it finds, so after it the HMAC fits that text too
//!   and does not show the exchange (CIRISPersist#1434).
//!
//! **Times are compared as SQLite compares them, which is as texts.** What the table fills in is `2027-01-01 12:00:00.000`,
//! and what a filter brings has a `T` between the date and the time. So of one day each secret is before each time that is
//! asked for ([`in_order`]).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{down, named, up, walk, Kept, KeyedBy, Row, Table, Unread};
use crate::pipeline::classify::Sensitivity;
use crate::secrets::key_cache::{software_keys_get, software_keys_put};
use crate::secrets::sealing::{
    access_op_from_str, access_op_str, check_detected, content_hmac, fmt_datetime, key_ref_of,
    new_master_bytes, opened_active, parse_datetime, sensitivity_from_str, sensitivity_str,
    state_of_active, ActiveRow, AuditRecord, Sealed, StoredUnder,
};
use crate::secrets::types::{
    AccessLogEntry, AccessOp, DecapsulationContext, DetectedSecret, FilterConfig,
    FilterUpdateRequest, FilterUpdateResult, MasterKeyRef, MasterKeyState, RotationResult,
    SecretRecallResult, SecretReference, SecretsListFilter, SecretsServiceStats,
};
use crate::secrets::{hardware, SecretsError, SecretsService};
use crate::store::ceg::blobs::facts::{get, is_there, number, or_passed_over, under, Batch};
use crate::store::ceg::lost::Absence;
use crate::store::ceg::older::Goes;
use crate::store::ceg::{disk_takes_none, spaces, CegBackend, CegStore, Failed};
use crate::ClaimResult;

type Done<T> = Result<T, Failed<SecretsError>>;

pub(crate) const SECRETS: Table = Table {
    name: "cirislens_secrets_secrets",
    rows: spaces::SECRETS,
    lists: spaces::SECRETS_LISTED,
    keyed_by: KeyedBy::Texts(&["secret_uuid"]),
    places: |row| {
        let (at, nth) = when_stored(row);
        let at = down(at);
        let mut places = vec![[&[ALL_SECRETS][..], &at, &down(nth)].concat()];
        for (list, column) in [
            (OF_SENSITIVITY, "sensitivity_level"),
            (OF_PATTERN, "detected_pattern"),
            (OF_SOURCE, "source_message_id"),
            (OF_NAME, "description"),
        ] {
            if let Ok(Some(text)) = row.text_opt(column) {
                places.push([&of(list, text.as_bytes())[..], &at, &up(nth)].concat());
            }
        }
        if nth > 0 {
            places.push([&[IN_TURN][..], &down(nth)].concat());
        }
        places.push(of(UNDER_KEY, text_of(row, "encryption_key_ref").as_bytes()));
        places
    },
};
/// The newest first, in each of these lists. Of one moment the last stored is the first in the list of all, and the first stored in each other,
/// as SQLite gives them.
const ALL_SECRETS: u8 = 0;
const OF_SENSITIVITY: u8 = 1;
const OF_PATTERN: u8 = 2;
const OF_SOURCE: u8 = 3;
const OF_NAME: u8 = 4;
const UNDER_KEY: u8 = 5;
/// The last stored first.
const IN_TURN: u8 = 6;

/// The number in which the order of storing is kept. SQLite's table has it too, without naming it.
const NTH: &str = "rowid";

/// When a secret was stored: its time, and its number, for two can have one time.
fn when_stored(row: &Row) -> (i64, i64) {
    let at = in_order(text_of(row, "created_at")).unwrap_or(0);
    (at, row.int(NTH).unwrap_or(0))
}

/// The number of the next secret: behind the highest that is there, as SQLite gives it.
fn next_nth(store: &CegStore) -> Kept<i64> {
    let first = store.facts(SECRETS.lists, &[IN_TURN], 1)?.pop();
    let first = first.filter(|place| place.starts_with(&[IN_TURN]));
    let highest = first.and_then(|place| Some(number_of(place.get(1..9)?.try_into().ok()?)));
    Ok(highest.unwrap_or(0).saturating_add(1))
}

/// Back from [`down`].
fn number_of(down: [u8; 8]) -> i64 {
    i64::MAX - i64::from_be_bytes(down)
}

/// Who looked at a secret.
pub(crate) const LOOKS: Table = Table {
    name: "cirislens_secrets_access_log",
    rows: spaces::SECRETS_LOOKED_AT,
    lists: spaces::SECRETS_LOOKED_AT_LISTED,
    keyed_by: KeyedBy::Number("log_id"),
    places: |row| {
        let latest_first = down(row.int("log_id").unwrap_or(0));
        let mut places = vec![[&[ALL_LOOKS][..], &latest_first].concat()];
        if let Ok(Some(uuid)) = row.text_opt("secret_uuid") {
            places.push([&of(AT_SECRET, uuid.as_bytes())[..], &latest_first].concat());
        }
        if ["store", "recall"].contains(&text_of(row, "operation")) {
            let at = up(in_order(text_of(row, "created_at")).unwrap_or(0));
            places.push([&[MATCHES][..], &at].concat());
        }
        // what has no time never gets old
        if let Some(at) = in_order(text_of(row, "created_at")) {
            places.push([&[BY_TIME][..], &up(at)].concat());
        }
        places
    },
};
const ALL_LOOKS: u8 = 0;
const AT_SECRET: u8 = 1;
/// What the statistics count, the oldest first.
const MATCHES: u8 = 2;
/// The oldest first. What is old goes by this list ([`drop_old_looks`]).
const BY_TIME: u8 = 3;
/// No list: one fact with a value, the highest number that was given. It is written when looks are dropped, for until then the
/// highest one that is there says it.
const HIGHEST: u8 = 4;

/// The master keys: of which kind each is, and since when and until when it was the active one. The key itself is in no record.
pub(crate) const KEYS: Table = Table {
    name: "cirislens_secrets_master_key_meta",
    rows: spaces::SECRETS_KEYS,
    lists: spaces::SECRETS_KEYS_LISTED,
    keyed_by: KeyedBy::Texts(&["key_ref"]),
    places: |_| vec![],
};

pub(crate) const FILTER: Table = Table {
    name: "cirislens_secrets_filter_config",
    rows: spaces::SECRETS_FILTER,
    lists: spaces::SECRETS_FILTER_LISTED,
    keyed_by: KeyedBy::Texts(&["config_id"]),
    places: |_| vec![],
};

/// The list of the records that have this in the column it is made of.
fn of(list: u8, value: &[u8]) -> Vec<u8> {
    [&[list][..], &named(&[value])].concat()
}

/// The text in a column, or an empty one.
fn text_of<'a>(row: &'a Row, column: &str) -> &'a str {
    row.text_opt(column).ok().flatten().unwrap_or_default()
}

fn text_is(row: &Row, column: &str, want: &str) -> bool {
    row.text_opt(column).is_ok_and(|is| is == Some(want))
}

const DAY: i64 = 86_400_000_000;

/// A number for a time in a row that is in the order of the texts: the day, then whether there is a `T`, then the time of day.
/// `None` for what is no time or has no year of four digits.
fn in_order(text: &str) -> Option<i64> {
    let year = text.as_bytes().get(..4)?;
    if !year.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let at = parse_datetime(text).ok()?.timestamp_micros();
    let (day, time) = (at.div_euclid(DAY), at.rem_euclid(DAY));
    Some((2 * day + i64::from(text.contains('T'))) * DAY + time)
}

/// The microseconds of the time that has this number.
fn moment_of(in_order: i64) -> i64 {
    in_order.div_euclid(2 * DAY) * DAY + in_order.rem_euclid(DAY)
}

/// A time as the tables of SQLite fill it in.
fn filled_in(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

fn now() -> DateTime<Utc> {
    crate::host::clock::now()
}

fn time(row: &Row, column: &str) -> Result<DateTime<Utc>, Unread> {
    parse_datetime(row.text(column)?).map_err(|_| Unread(format!("the column {column} is no time")))
}

/// The latest of the times in this column, by their texts.
fn latest(rows: &[Row], column: &str) -> Result<Option<DateTime<Utc>>, Unread> {
    let latest = rows
        .iter()
        .max_by(|a, b| text_of(a, column).cmp(text_of(b, column)));
    latest
        .filter(|row| row.cell(column).is_some())
        .map(|row| time(row, column))
        .transpose()
}

fn owned(text: Option<&str>) -> Option<String> {
    text.map(str::to_owned)
}

fn reference(row: &Row) -> Done<SecretReference> {
    let actions = row.text("auto_decapsulate_for_actions")?;
    let actions = match actions.trim() {
        "" => vec![],
        actions => serde_json::from_str(actions).map_err(|_| {
            Unread("the column auto_decapsulate_for_actions is no list of texts".into())
        })?,
    };
    Ok(SecretReference {
        uuid: row.text("secret_uuid")?.to_owned(),
        description: row.text("description")?.to_owned(),
        context_hint: owned(row.text_opt("context_hint")?),
        sensitivity: sensitivity_from_str(row.text("sensitivity_level")?)?,
        detected_pattern: row.text("detected_pattern")?.to_owned(),
        auto_decapsulate_actions: actions,
        created_at: time(row, "created_at")?,
        last_accessed: match row.cell("last_accessed") {
            Some(_) => Some(time(row, "last_accessed")?),
            None => None,
        },
    })
}

fn look(row: &Row) -> Done<AccessLogEntry> {
    Ok(AccessLogEntry {
        log_id: row.int("log_id")?,
        secret_uuid: owned(row.text_opt("secret_uuid")?),
        accessor: row.text("accessor")?.to_owned(),
        operation: access_op_from_str(row.text("operation")?)?,
        action_type: owned(row.text_opt("action_type")?),
        purpose: owned(row.text_opt("purpose")?),
        success: row.flag("success")?,
        error: owned(row.text_opt("error")?),
        trace_id: owned(row.text_opt("trace_id")?),
        thought_id: owned(row.text_opt("thought_id")?),
        created_at: time(row, "created_at")?,
    })
}

/// The number of the next look. One that was given is never given again, also where the look that had it was dropped. Only where the
/// record of the highest one is damaged and every look is gone too it begins anew.
fn next_look(store: &CegStore) -> Kept<i64> {
    let highest = or_passed_over(store.fact(LOOKS.lists, &[HIGHEST]))?;
    let highest = highest.and_then(|n| Some(i64::from_be_bytes(n.try_into().ok()?)));
    Ok(LOOKS
        .next_number(store)?
        .max(highest.unwrap_or(0).saturating_add(1)))
}

/// So many looks are dropped in one commit at the most.
const AT_ONCE: usize = 1000;

/// Under the lock: drop what was noted before this time, as SQLite's upkeep does, the oldest first. How many went, and whether there
/// can be more. **What a look said of a secret that was forgotten goes with it.**
pub(in crate::store::ceg) fn drop_old_looks(
    store: &CegStore,
    before: DateTime<Utc>,
) -> Kept<(usize, bool)> {
    // SQLite compares whole milliseconds
    let before = before.timestamp_millis();
    let last_day = before.div_euclid(DAY / 1000);
    let mut old = vec![];
    walk(store, LOOKS.lists, &[BY_TIME], &[BY_TIME], &mut |place| {
        // the time is in the place, so a damaged one goes too
        let at = place.get(1..9).and_then(|at| at.try_into().ok());
        let at = moment_of(at.map_or(i64::MAX, i64::from_be_bytes));
        if at.div_euclid(1000) < before {
            old.push(place.to_vec());
        }
        // of one day those with a `T` are behind all others, so the whole day is looked at
        Ok(at.div_euclid(DAY) <= last_day && old.len() < AT_ONCE)
    })?;
    if old.is_empty() {
        return Ok((0, false));
    }
    let (mut batch, more) = (Batch::default(), old.len() == AT_ONCE);
    let highest = next_look(store)? - 1;
    batch.put(LOOKS.lists, vec![HIGHEST], number(highest).to_vec());
    let (mut gone, mut lost, mut left) = (0, BTreeSet::new(), BTreeSet::new());
    for place in old {
        match LOOKS.delete(store, &mut batch, &place[9..])? {
            true => gone += 1,
            // a place without its look goes too, or it would be found again each time
            false => {
                lost.insert(place[9..].to_vec());
                left.insert(place);
            }
        }
    }
    if !lost.is_empty() {
        // and with it the look's places in the other lists
        walk(store, LOOKS.lists, &[], &[], &mut |place| {
            let key = place.len().checked_sub(LOOKS.key_len());
            if key.is_some_and(|at| at > 0 && lost.contains(&place[at..])) {
                left.insert(place.to_vec());
            }
            Ok(true)
        })?;
    }
    for place in left {
        batch.delete(LOOKS.lists, place);
    }
    batch.write(store)?;
    Ok((gone, more))
}

/// Write down who did what, with the next number.
fn note(
    store: &CegStore,
    batch: &mut Batch,
    did: &AuditRecord,
    success: bool,
    error: Option<&str>,
) -> Kept<()> {
    let mut row = Row::default();
    row.set("log_id", next_look(store)?)
        .set("secret_uuid", did.secret_uuid.map(|u| u.to_string()))
        .set("accessor", did.accessor.as_str())
        .set("operation", access_op_str(did.operation))
        .set("action_type", did.action_type.clone())
        .set("purpose", did.purpose.clone())
        .set("success", success)
        .set("error", error)
        .set("trace_id", did.trace_id.clone())
        .set("thought_id", did.thought_id.clone())
        .set("created_at", filled_in(now()));
    LOOKS.put(store, batch, &row)
}

/// Write what says only that somebody looked. Where the disk takes none, the answer goes out all the same.
fn write_a_look(store: &CegStore, batch: Batch) -> Kept<()> {
    match batch.write(store) {
        Err(e) if disk_takes_none(&e) => {
            tracing::warn!(error = %e, "ceg: who looked at a secret was not written down");
            Ok(())
        }
        done => done,
    }
}

/// A look is over. `opened`: its secret was given out, and that is counted.
async fn looked(ceg: &CegBackend, function: &'static str, did: AuditRecord, opened: bool) {
    let done: Result<(), SecretsError> = ceg
        .statements(function, move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            if let Some(uuid) = did.secret_uuid.filter(|_| opened) {
                let key = SECRETS.at(&[&uuid.to_string()]);
                // it may have been forgotten, or be under another key since
                if let Some(mut row) = SECRETS.get(store, &key)? {
                    let times = row.int("access_count")?.saturating_add(1);
                    row.set("access_count", times)
                        .set("last_accessed", fmt_datetime(now()));
                    SECRETS.put(store, &mut batch, &row)?;
                }
            }
            note(store, &mut batch, &did, true, None)?;
            Ok(write_a_look(store, batch)?)
        })
        .await;
    // the answer is there, and does not fail for this
    if let Err(e) = done {
        tracing::warn!(error = %e, "ceg: who looked at a secret was not written down");
    }
}

/// Every record of a master key that can be read, and the keys of those that cannot.
fn keys(store: &CegStore) -> Kept<(Vec<Row>, Vec<Vec<u8>>)> {
    let (mut rows, mut damaged) = (vec![], vec![]);
    walk(store, KEYS.rows, &[], &[], &mut |key| {
        match KEYS.get(store, key) {
            Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => {
                damaged.push(key.to_vec());
            }
            row => rows.extend(row?),
        }
        Ok(true)
    })?;
    Ok((rows, damaged))
}

fn is_active(key: &Row) -> bool {
    key.cell("activated_at").is_some() && key.cell("deactivated_at").is_none()
}

fn is_sealed(key: &Row) -> bool {
    text_of(key, "key_kind") == hardware::KIND
}

/// What the store says of its active master key. "None" is said only where it is sure: a host begins anew then.
fn active(store: &CegStore, absence: &Absence) -> Done<Option<ActiveRow>> {
    let (keys, damaged) = keys(store)?;
    let mut active = keys.iter().filter(|key| is_active(key));
    let Some(key) = active.next() else {
        if !damaged.is_empty() || !absence.sure() {
            return Err(SecretsError::Backend(
                "ceg: the record of the active master key is damaged or may be lost. What is stored is left as it is; \
                 rotate_master_key makes a new key beside it"
                    .into(),
            )
            .into());
        }
        return Ok(None);
    };
    if active.next().is_some() {
        return Err(SecretsError::Internal(
            "more than one active master key; expected exactly 1".into(),
        )
        .into());
    }
    Ok(Some(ActiveRow {
        key_ref: key.text("key_ref")?.to_owned(),
        kind: key.text("key_kind")?.to_owned(),
    }))
}

/// The key that this secret is under. Where the key's record is damaged or may be lost, it is looked for as a sealed one: that
/// it is the right one is seen when the secret opens.
fn stored_under(store: &CegStore, absence: &Absence, secret: &Row) -> Done<StoredUnder> {
    let key_ref = secret.text("encryption_key_ref")?.to_owned();
    let kind = match KEYS.get(store, &KEYS.at(&[&key_ref])) {
        Ok(Some(key)) => owned(key.text_opt("key_kind")?),
        Ok(None) if absence.sure() => None,
        Ok(None) | Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => {
            Some(hardware::KIND.to_owned())
        }
        Err(e) => return Err(e.into()),
    };
    Ok(StoredUnder { key_ref, kind })
}

fn sealed_of(row: &Row) -> Result<Sealed, Unread> {
    Ok(Sealed {
        ciphertext: row.bytes("encrypted_value")?.to_vec(),
        salt: row.bytes("salt")?.to_vec(),
        nonce: row.bytes("nonce")?.to_vec(),
    })
}

fn set_sealed(row: &mut Row, sealed: Sealed, key_ref: &str) {
    row.set("encrypted_value", sealed.ciphertext)
        .set("encryption_key_ref", key_ref)
        .set("salt", sealed.salt)
        .set("nonce", sealed.nonce);
}

/// Whether a secret is under this master key.
fn has_some(store: &CegStore, key_ref: &str) -> Kept<bool> {
    let list = of(UNDER_KEY, key_ref.as_bytes());
    let mut some = false;
    walk(store, SECRETS.lists, &list, &list, &mut |place| {
        some = SECRETS.has(store, &place[place.len() - 32..])?;
        Ok(!some)
    })?;
    Ok(some)
}

/// Why no new seed is made where the one of the seal is missing: something is under it already, or may be. `None`: nothing is. Beside
/// what SQLite asks, a secret that is under a sealed key counts also where that key is not the active one, and so does what cannot be read.
pub(in crate::store::ceg) fn no_new_seed(
    store: &CegStore,
    absence: &Absence,
) -> Kept<Option<&'static str>> {
    #[derive(serde::Deserialize)]
    struct ContentMaster {
        kind: String,
    }
    let (keys, damaged) = keys(store)?;
    for key in keys.iter().filter(|key| is_sealed(key)) {
        if is_active(key) || has_some(store, text_of(key, "key_ref"))? {
            return Ok(Some("secrets of this store are under it"));
        }
    }
    let mut may_be = None;
    for place in under(store, spaces::CONTENT_MASTER, &[])? {
        match get::<ContentMaster>(store, spaces::CONTENT_MASTER, &place) {
            Ok(Some(master)) if master.kind != hardware::KIND => {}
            Ok(None) => {}
            Ok(Some(_)) => return Ok(Some("a content master of this store is under it")),
            Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => {
                may_be = Some("the record of a content master is damaged, and it may be under it");
            }
            Err(e) => return Err(e),
        }
    }
    if !damaged.is_empty() {
        may_be = Some(
            "the record of a master key is damaged, and secrets may be under it. A change of all secrets to a new software key \
             (rotate_master_key, then reencrypt_all) takes that record away",
        );
    }
    if !absence.sure() {
        may_be = Some(
            "this store lost records, and one of them may be of a key under it. Without the old seed the secrets stay under a \
             software key",
        );
    }
    Ok(may_be)
}

/// [`active`] as it is at one moment: a change of the key between two records would show none as the active one, or two.
async fn active_now(
    ceg: &CegBackend,
    function: &'static str,
) -> Result<Option<ActiveRow>, SecretsError> {
    let absence = ceg.absence();
    ceg.listing(function, move |store| active(store, &absence))
        .await
}

/// What needs the active master key, on a thread where it may take its time.
async fn with_active<T: Send + 'static>(
    ceg: &CegBackend,
    function: &'static str,
    work: impl FnOnce(&str, &[u8]) -> Result<T, SecretsError> + Send + 'static,
) -> Result<T, SecretsError> {
    let row = active_now(ceg, function).await?;
    crate::host::rt::dispatch_blocking(move || {
        let master = opened_active(row)?;
        work(&master.key_ref, &master.bytes)
    })
    .await
}

/// A secret that is to be kept.
struct New {
    /// Its record, without what is sealed and without its time.
    row: Row,
    uuid: Uuid,
    text: Zeroizing<String>,
    /// It is kept once: who brings the same text again gets the one that is there.
    once: bool,
    accessor: String,
    /// The purpose in the note of it: it was stored, it was there, its id was another's.
    purposes: [String; 3],
}

enum Came {
    /// And whether a record could not be read that may have the same text.
    Stored(Row, bool),
    WasThere(Row),
    IdIsTaken,
}

/// A record with what SQLite's table fills in.
fn new_row(uuid: Uuid, description: &str, sensitivity: Sensitivity, pattern: &str) -> Row {
    let mut row = Row::default();
    row.set("secret_uuid", uuid.to_string())
        .set("description", description)
        .set("sensitivity_level", sensitivity_str(sensitivity))
        .set("detected_pattern", pattern)
        .set("access_count", 0)
        .set("auto_decapsulate_for_actions", "[]")
        .set("manual_access_only", false)
        .set("record_schema_version", "1.0");
    row
}

fn actions_text(actions: &[String]) -> Result<String, SecretsError> {
    serde_json::to_string(actions)
        .map_err(|e| SecretsError::Internal(format!("actions serialize: {e}")))
}

fn id_is_taken() -> SecretsError {
    SecretsError::InvalidArgument("secret_uuid already in use for a different plaintext".into())
}

impl New {
    /// Under the lock: keep it, or find the one that is there: the oldest that has one of these HMACs. Of a record that cannot be read nobody
    /// knows the text, so the same text is kept a second time then. Its id goes to no other secret before it is forgotten.
    fn kept(
        &self,
        store: &CegStore,
        absence: &Absence,
        mut row: Row,
        hmacs: &[Vec<u8>],
    ) -> Done<Came> {
        let mut batch = Batch::default();
        let key = SECRETS.key_of(&row)?;
        let (there, passed_over) = match self.once {
            true => known(store, hmacs)?,
            false => (None, false),
        };
        let came = match there {
            Some(there) => Came::WasThere(there),
            None => match SECRETS.get(store, &key)? {
                Some(_) => Came::IdIsTaken,
                None => {
                    row.set("created_at", filled_in(now()))
                        .set(NTH, next_nth(store)?);
                    if !absence.sure() {
                        let new = SECRETS.places_of(&row, &key);
                        for place in places_left(store, &key)? {
                            if !new.contains(&place) {
                                batch.delete(SECRETS.lists, place);
                            }
                        }
                    }
                    SECRETS.put(store, &mut batch, &row)?;
                    Came::Stored(row, passed_over)
                }
            },
        };
        let [stored, was_there, is_taken] = &self.purposes;
        let (purpose, uuid, error) = match &came {
            Came::Stored(..) => (stored, self.uuid, None),
            Came::WasThere(there) => {
                let uuid = Uuid::parse_str(there.text("secret_uuid")?);
                let uuid = uuid.map_err(|_| Unread("the column secret_uuid is no uuid".into()))?;
                (was_there, uuid, None)
            }
            Came::IdIsTaken => (is_taken, self.uuid, Some(id_is_taken().to_string())),
        };
        let did = AuditRecord::new(AccessOp::Store, &self.accessor)
            .with_secret(uuid)
            .with_purpose(purpose);
        note(store, &mut batch, &did, error.is_none(), error.as_deref())?;
        match &came {
            Came::Stored(..) => batch.write(store)?,
            _ => write_a_look(store, batch)?,
        }
        Ok(came)
    }
}

/// The oldest secret that has one of these HMACs, and whether a record was passed over that cannot be read. Every record is looked at, for no
/// key may tell what a text is. A store that came from SQLite can have a text twice, for there a change of the key ended the knowing-again.
fn known(store: &CegStore, hmacs: &[Vec<u8>]) -> Kept<(Option<Row>, bool)> {
    let (mut oldest, mut passed_over) = (None::<Row>, false);
    walk(store, SECRETS.rows, &[], &[], &mut |key| {
        match SECRETS.get(store, key) {
            Ok(None) => {}
            Ok(Some(row)) => {
                let hmac = row.bytes_opt("content_hmac").ok().flatten();
                let is_it = hmac.is_some_and(|hmac| hmacs.iter().any(|h| h[..] == *hmac));
                let is_older = |than: &Row| when_stored(&row) < when_stored(than);
                if is_it && oldest.as_ref().is_none_or(is_older) {
                    oldest = Some(row);
                }
            }
            Err(e @ (ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_))) => {
                if matches!(e, ceg_store::Error::Invalid(_)) {
                    store.absence().damaged_fact(SECRETS.rows, key);
                }
                passed_over = true;
            }
            Err(e) => return Err(e),
        }
        Ok(true)
    })?;
    Ok((oldest, passed_over))
}

/// The master keys beside the active one that secrets are under, as after a change that left some behind. A text that is there can be
/// known by the HMAC of each of them. The secrets name them, so one whose own record is damaged is among them.
fn others(store: &CegStore, absence: &Absence, active: &str) -> Done<Vec<StoredUnder>> {
    let (mut others, mut from) = (vec![], vec![UNDER_KEY]);
    loop {
        // the first place behind those of the key before
        let place = store.facts(SECRETS.lists, &from, 1)?.pop();
        let Some(place) = place.filter(|place| place.starts_with(&[UNDER_KEY])) else {
            return Ok(others);
        };
        let list = &place[..33];
        let mut one = None;
        walk(store, SECRETS.lists, list, list, &mut |place| {
            if let There::Readable(row) = there_at(store, &place[33..])? {
                one = Some(row);
            }
            Ok(one.is_none())
        })?;
        if let Some(row) = one.filter(|row| text_of(row, "encryption_key_ref") != active) {
            others.push(stored_under(store, absence, &row)?);
        }
        from = [list, &[0xFF; 33]].concat();
    }
}

/// Seal a new secret and keep it.
async fn keep(ceg: &CegBackend, function: &'static str, new: New) -> Result<Came, SecretsError> {
    let new = Arc::new(new);
    loop {
        let (once, absence) = (new.once, ceg.absence());
        let beside = ceg
            .listing(function, move |store| {
                let active = active(store, &absence)?.filter(|_| once);
                let others = active.map(|active| others(store, &absence, &active.key_ref));
                Ok(others.transpose()?.unwrap_or_default())
            })
            .await?;
        let refs: Vec<String> = beside.iter().map(|key| key.key_ref.clone()).collect();
        let this = Arc::clone(&new);
        let (key_ref, row, hmacs) = with_active(ceg, function, move |key_ref, master| {
            let mut row = this.row.clone();
            set_sealed(
                &mut row,
                Sealed::new(master, this.text.as_bytes())?,
                key_ref,
            );
            let mut hmacs = vec![];
            if this.once {
                hmacs.push(content_hmac(master, &this.text));
                row.set("content_hmac", hmacs[0].clone());
            }
            // what is under a key that does not open is no answer to who asks for the text, and is not looked for
            for other in beside.iter().filter_map(|key| key.master_bytes().ok()) {
                hmacs.push(content_hmac(&other, &this.text));
            }
            Ok((key_ref.to_owned(), row, hmacs))
        })
        .await?;
        let (this, absence) = (Arc::clone(&new), ceg.absence());
        let came = ceg
            .statements(function, move |s| {
                let (store, _alone) = (s.store, s.lock());
                let now = active(store, &absence)?;
                if now.is_none_or(|now| now.key_ref != key_ref) {
                    // another key became the active one meanwhile, and under the old one it would be left behind
                    return Ok(None);
                }
                if once {
                    let now = others(store, &absence, &key_ref)?;
                    if !now.iter().map(|key| &key.key_ref).eq(&refs) {
                        // some went under another key meanwhile, and this text may be among them
                        return Ok(None);
                    }
                }
                this.kept(store, &absence, row, &hmacs).map(Some)
            })
            .await?;
        if let Some(came) = came {
            return Ok(came);
        }
    }
}

fn claimed(came: Came) -> Result<ClaimResult<SecretReference>, SecretsError> {
    const SAID: &str = "a secret that was kept";
    Ok(match came {
        Came::Stored(row, _) => ClaimResult::Stored(reference(&row).map_err(|e| e.said(SAID))?),
        Came::WasThere(row) => {
            ClaimResult::AlreadyClaimed(reference(&row).map_err(|e| e.said(SAID))?)
        }
        Came::IdIsTaken => return Err(id_is_taken()),
    })
}

/// A secret as it was found when the master key was to be changed: its key, its nonce, which no other sealing has, and the rest.
struct Found {
    key: Vec<u8>,
    nonce: Vec<u8>,
    /// `None`: its columns cannot be read.
    sealed: Option<(Sealed, StoredUnder)>,
}

/// Each secret that was sealed anew, by its key: the nonce it had before, and what it is now with the HMAC of its text. `None`: it did not open.
type Anew = HashMap<Vec<u8>, (Vec<u8>, Option<(Sealed, Vec<u8>)>)>;

/// The secrets that are not among `anew`, or were sealed by somebody else since, the oldest first. One that was forgotten and stored again
/// under its id has another text, and by its nonce it is found.
fn not_yet_anew(store: &CegStore, absence: &Absence, anew: &Anew) -> Done<Vec<Found>> {
    let mut found = vec![];
    for (key, row) in secrets(store)? {
        let Some(row) = row else { continue };
        let nonce = nonce_of(&row);
        if anew.get(&key).is_some_and(|(was, _)| *was == nonce) {
            continue;
        }
        let sealed = sealed_of(&row)
            .ok()
            .zip(stored_under(store, absence, &row).ok());
        found.push(Found { key, nonce, sealed });
    }
    Ok(found)
}

fn nonce_of(row: &Row) -> Vec<u8> {
    let nonce = row.bytes_opt("nonce").ok().flatten();
    nonce.unwrap_or_default().to_vec()
}

/// What is at the key of a secret.
enum There {
    Nothing,
    Readable(Row),
    /// Its bytes are damaged, or are no record of this key.
    Unreadable,
}

fn there_at(store: &CegStore, key: &[u8]) -> Kept<There> {
    Ok(match SECRETS.get(store, key) {
        Ok(None) => There::Nothing,
        Ok(Some(row)) if SECRETS.key_of(&row)? == key => There::Readable(row),
        Ok(Some(_)) | Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => {
            There::Unreadable
        }
        Err(e) => return Err(e),
    })
}

/// The key of a record, where this is one as [`RotationResult::failures`] names a record that cannot be read.
fn key_named(name: &str) -> Option<Vec<u8>> {
    hex::decode(name).ok().filter(|key| key.len() == 32)
}

/// All of them, the oldest first, each with its key. `None`: its record cannot be read, and those are behind all others. **It goes by the
/// records and not by a list**, so one that is missing in the lists is among them.
fn secrets(store: &CegStore) -> Kept<Vec<(Vec<u8>, Option<Row>)>> {
    let mut all = vec![];
    walk(store, SECRETS.rows, &[], &[], &mut |key| {
        match there_at(store, key)? {
            There::Readable(row) => all.push((key.to_vec(), Some(row))),
            There::Unreadable => all.push((key.to_vec(), None)),
            // it was forgotten since its key was read
            There::Nothing => {}
        }
        Ok(true)
    })?;
    all.sort_by_key(|(_, row)| row.as_ref().map_or((i64::MAX, 0), when_stored));
    Ok(all)
}

/// Write a record, and each of its places that is missing though the record was there.
fn put_whole(store: &CegStore, batch: &mut Batch, row: &Row) -> Kept<()> {
    let key = SECRETS.key_of(row)?;
    let (old, new) = (
        SECRETS.places_now(store, &key)?,
        SECRETS.places_of(row, &key),
    );
    for place in old.into_iter().filter(|place| new.contains(place)) {
        if !is_there(store, SECRETS.lists, &place)? {
            batch.put(SECRETS.lists, place, vec![]);
        }
    }
    SECRETS.put(store, batch, row)
}

/// The places that have this record's key behind them, in all lists, whether or not the record is there.
fn places_left(store: &CegStore, key: &[u8]) -> Kept<Vec<Vec<u8>>> {
    let mut all = under(store, SECRETS.lists, &[])?;
    all.retain(|place| place.ends_with(key));
    Ok(all)
}

/// Seal these anew under the master key `to`.
fn seal_anew(found: Vec<Found>, to: &[u8], anew: &mut Anew) -> Result<(), SecretsError> {
    // each old key is looked for once
    let mut old: HashMap<String, Option<Zeroizing<Vec<u8>>>> = HashMap::new();
    for Found { key, nonce, sealed } in found {
        let now = match sealed {
            None => None,
            Some((sealed, under)) => {
                let bytes = old.entry(under.key_ref.clone()).or_insert_with(|| {
                    let bytes = under.master_bytes();
                    bytes
                        .inspect_err(|e| {
                            tracing::warn!(why = e.kind(), "ceg: a master key does not open");
                        })
                        .ok()
                });
                match bytes {
                    Some(bytes) => match sealed.text(bytes) {
                        Ok(text) => Some((Sealed::new(to, &text)?, content_hmac(to, &text))),
                        Err(_) => None,
                    },
                    None => None,
                }
            }
        };
        anew.insert(key, (nonce, now));
    }
    Ok(())
}

/// So often the secrets that came meanwhile are sealed anew beside the work of others. What is left then is done under the
/// lock: where many are stored at a time, each round finds more than the one before it.
const ROUNDS: usize = 3;

/// What the note of a change of the key says where the store lost records. The answer does not say it: `failures` has only what
/// `forget_secret` takes, and the store says at each open that it lost something.
const SOME_LOST: &str = "this store lost records, and a secret that was among them cannot be named. This is of those that are there";

/// **Every secret under the master key `to`, and that one the active one**, in one commit. Where some do not open, the others
/// go and the active key stays, as on SQLite. **So it is where the record of one cannot be read**, for it may be read again one day,
/// and then the old key opens it: until it is forgotten no key is put away that it can be under. `new`: the key's record, if it is not in the store yet.
async fn all_under(
    ceg: &CegBackend,
    function: &'static str,
    to: String,
    new: Option<Row>,
    accessor: String,
) -> Result<RotationResult, SecretsError> {
    let start = crate::host::clock::monotonic_now();
    let bytes = software_keys_get(&to).ok_or_else(|| {
        SecretsError::Crypto("new master key not loaded — call rotate_master_key first".into())
    })?;
    let bytes = Arc::new(Zeroizing::new(bytes));
    let mut anew = Anew::new();
    let mut round = 0;
    loop {
        round += 1;
        let absence = ceg.absence();
        let (found, back) = ceg
            .store(function, move |store| {
                Ok((not_yet_anew(store, &absence, &anew)?, anew))
            })
            .await?;
        anew = back;
        let key = Arc::clone(&bytes);
        anew = crate::host::rt::dispatch_blocking(move || {
            seal_anew(found, &key, &mut anew)?;
            Ok::<_, SecretsError>(anew)
        })
        .await?;
        let (key, to, new, accessor) = (
            Arc::clone(&bytes),
            to.clone(),
            new.clone(),
            accessor.clone(),
        );
        let absence = ceg.absence();
        let (done, back) = ceg
            .statements(function, move |s| {
                let (store, _alone) = (s.store, s.lock());
                let came = not_yet_anew(store, &absence, &anew)?;
                if !came.is_empty() {
                    if round < ROUNDS {
                        return Ok((None, anew));
                    }
                    seal_anew(came, &key, &mut anew)?;
                }
                let lost = !absence.sure();
                let done = change_key(store, &to, new, &accessor, &mut anew, lost)?;
                Ok((Some(done), anew))
            })
            .await?;
        anew = back;
        if let Some((secrets_reencrypted, failures)) = done {
            return Ok(RotationResult {
                success: failures.is_empty(),
                secrets_reencrypted,
                failures,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    }
}

/// The commit of [`all_under`]: how many were sealed anew, and which were not.
///
/// Where all were, the key `to` is the active one, also if it was put away once, and the one that was active is put away. **Another key that waits for
/// a change of its own goes on waiting**, so after any order of changes there is exactly one active key. Then nothing is under a key
/// whose record cannot be read, and that record goes: what it said, its name too, is not known any more, so none is written in its place.
/// The note of the change and the log say that it went.
fn change_key(
    store: &CegStore,
    to: &str,
    new: Option<Row>,
    accessor: &str,
    anew: &mut Anew,
    lost: bool,
) -> Done<(u64, Vec<String>)> {
    let (mut batch, now) = (Batch::default(), fmt_datetime(now()));
    let (mut keys, damaged) = keys(store)?;
    let is_new = new.is_some();
    keys.extend(new);
    if !keys.iter().any(|key| text_of(key, "key_ref") == to) {
        // its bytes are in this process, for another store
        return Err(SecretsError::Backend(
            "ceg: reencrypt_all: this store has no record of that master key that can be read"
                .into(),
        )
        .into());
    }
    let (mut done, mut failures) = (0, vec![]);
    for (key, row) in secrets(store)? {
        let Some(mut row) = row else {
            // its place in the list of its key is there. Its uuid is not known, so it is named by its own key, which `forget_secret` takes
            if !is_there(
                store,
                SECRETS.lists,
                &[&of(UNDER_KEY, to.as_bytes())[..], &key].concat(),
            )? {
                failures.push(hex::encode(&key));
            }
            continue;
        };
        match anew.remove(&key) {
            Some((_, Some((sealed, hmac)))) => {
                set_sealed(&mut row, sealed, to);
                if row.cell("content_hmac").is_some() {
                    // the old one would tell who has the old key whether this is the text
                    row.set("content_hmac", hmac);
                }
                put_whole(store, &mut batch, &row)?;
                done += 1;
            }
            _ => failures.push(row.text("secret_uuid")?.to_owned()),
        }
    }
    for key in &mut keys {
        let is_it = text_of(key, "key_ref") == to;
        let mut changed = is_it && is_new;
        // one that does not open is still under its old key, and a call again can end it
        if failures.is_empty() {
            if is_it && !is_active(key) {
                if key.cell("activated_at").is_none() {
                    key.set("activated_at", now.as_str());
                }
                key.set("deactivated_at", None::<&str>)
                    .set("rotated_to", None::<&str>);
                changed = true;
            } else if !is_it && is_active(key) {
                key.set("deactivated_at", now.as_str())
                    .set("rotated_to", to);
                changed = true;
            }
        }
        if changed {
            KEYS.put(store, &mut batch, key)?;
        }
    }
    let mut said = vec![];
    if failures.is_empty() {
        for key in &damaged {
            KEYS.delete(store, &mut batch, key)?;
        }
        said.extend(went_damaged(damaged.len()));
        said.extend(lost.then(|| SOME_LOST.to_owned()));
    } else {
        said.push(format!("{} failures", failures.len()));
    }
    let said = (!said.is_empty()).then(|| said.join(". "));
    let did = AuditRecord::new(AccessOp::Reencrypt, accessor);
    note(
        store,
        &mut batch,
        &did,
        failures.is_empty(),
        said.as_deref(),
    )?;
    if done > 0 {
        // the older store's file has the secrets under the old key, and their old HMACs
        store.older().goes_first(Goes::Another)?;
    }
    batch.write(store)?;
    if let Some(said) = went_damaged(damaged.len()).filter(|_| failures.is_empty()) {
        tracing::warn!("ceg: a change of the master key: {said}");
    }
    Ok((done, failures))
}

/// What a host hears of records of master keys that a change took away.
fn went_damaged(n: usize) -> Option<String> {
    match n {
        0 => None,
        1 => Some("1 damaged record of a master key was deleted".into()),
        n => Some(format!("{n} damaged records of master keys were deleted")),
    }
}

impl SecretsService for CegBackend {
    async fn store_secret(
        &self,
        key: String,
        value: String,
        accessor: String,
    ) -> Result<(), SecretsError> {
        let uuid = Uuid::new_v4();
        let new = New {
            row: new_row(uuid, &key, Sensitivity::Medium, "manual"),
            uuid,
            text: Zeroizing::new(value),
            once: false,
            accessor,
            purposes: std::array::from_fn(|_| format!("manual-keyed: {key}")),
        };
        match keep(self, "store_secret", new).await? {
            Came::IdIsTaken => Err(id_is_taken()),
            Came::Stored(..) | Came::WasThere(_) => Ok(()),
        }
    }

    async fn retrieve_secret(
        &self,
        key: &str,
        accessor: String,
    ) -> Result<Option<String>, SecretsError> {
        let (list, absence) = (of(OF_NAME, key.as_bytes()), self.absence());
        let found = self
            .listing("retrieve_secret", move |store| {
                let row = SECRETS.first_in(store, &list)?;
                // also where one is found: a newer one of this name may be lost
                absence.may_lack("retrieve_secret");
                let Some(row) = row else {
                    return Ok(None);
                };
                let uuid = row.text("secret_uuid")?.to_owned();
                let under = stored_under(store, &absence, &row)?;
                Ok(Some((uuid, sealed_of(&row)?, under)))
            })
            .await?;
        let mut did = AuditRecord::new(AccessOp::Retrieve, accessor).with_purpose(key);
        let Some((uuid, sealed, under)) = found else {
            looked(self, "retrieve_secret", did, false).await;
            return Ok(None);
        };
        did.secret_uuid = Some(
            Uuid::parse_str(&uuid)
                .map_err(|e| SecretsError::Internal(format!("uuid parse: {e}")))?,
        );
        let text = crate::host::rt::dispatch_blocking(move || {
            sealed.open(&sealed.key(&under.master_bytes()?)?)
        })
        .await?;
        let text = String::from_utf8(text)
            .map_err(|_| SecretsError::Internal("ciphertext was not utf8".into()))?;
        looked(self, "retrieve_secret", did, true).await;
        Ok(Some(text))
    }

    async fn recall_secret(
        &self,
        uuid: &str,
        purpose: String,
        accessor: String,
        decrypt: bool,
    ) -> Result<Option<SecretRecallResult>, SecretsError> {
        let uuid = Uuid::parse_str(uuid)
            .map_err(|e| SecretsError::InvalidArgument(format!("uuid parse: {e}")))?;
        let (key, absence) = (SECRETS.at(&[&uuid.to_string()]), self.absence());
        let found = self
            .store("recall_secret", move |store| {
                let Some(row) = SECRETS.get(store, &key)? else {
                    absence.may_lack("recall_secret");
                    return Ok(None);
                };
                let under = stored_under(store, &absence, &row)?;
                Ok(Some((sealed_of(&row)?, under)))
            })
            .await?;
        let mut answer = SecretRecallResult {
            found: found.is_some(),
            value: None,
            error: None,
        };
        if let Some((sealed, under)) = found.filter(|_| decrypt) {
            let opened = crate::host::rt::dispatch_blocking(move || {
                let key = sealed.key(&under.master_bytes()?)?;
                Ok::<_, SecretsError>(sealed.open(&key))
            })
            .await?;
            match opened {
                Ok(text) => {
                    let text = String::from_utf8(text)
                        .map_err(|_| SecretsError::Internal("ciphertext not utf8".into()))?;
                    answer.value = Some(text);
                }
                Err(e) => answer.error = Some(e.to_string()),
            }
        }
        let did = AuditRecord::new(AccessOp::Recall, accessor)
            .with_secret(uuid)
            .with_purpose(purpose);
        looked(self, "recall_secret", did, answer.value.is_some()).await;
        Ok(Some(answer))
    }

    async fn list_stored_secrets(
        &self,
        limit: usize,
        filter: SecretsListFilter,
    ) -> Result<Vec<SecretReference>, SecretsError> {
        let (limit, absence) = (limit.min(10_000), self.absence());
        self.listing("list_stored_secrets", move |store| {
            absence.may_lack("list_stored_secrets");
            let wants = [
                (
                    "source_message_id",
                    OF_SOURCE,
                    filter.source_message_id.as_deref(),
                ),
                ("detected_pattern", OF_PATTERN, filter.pattern.as_deref()),
                (
                    "sensitivity_level",
                    OF_SENSITIVITY,
                    filter.sensitivity.map(sensitivity_str),
                ),
            ];
            let after = filter.created_after.map(fmt_datetime);
            let before = filter.created_before.map(fmt_datetime);
            let fits = |row: &Row| {
                let at = text_of(row, "created_at");
                wants
                    .iter()
                    .all(|(column, _, want)| want.is_none_or(|want| text_is(row, column, want)))
                    && after.as_deref().is_none_or(|after| at >= after)
                    && before.as_deref().is_none_or(|before| at < before)
            };
            // the list of the first thing that is asked for, from the newest that can fit to the oldest
            let asked = wants
                .iter()
                .find_map(|(_, list, want)| want.map(|want| of(*list, want.as_bytes())));
            let list = asked.unwrap_or_else(|| vec![ALL_SECRETS]);
            let mut from = list.clone();
            if let Some(before) = before.as_deref().and_then(in_order) {
                from.extend(down(before));
            }
            let oldest = after.as_deref().and_then(in_order);
            let (mut all, mut wrong) = (vec![], None);
            if limit == 0 {
                return Ok(all);
            }
            // one that cannot be read hides no other, for who wants to forget one needs its uuid
            let serving = SECRETS.serving("list_stored_secrets");
            serving.each_in(store, &list, &from, &mut |row| {
                let at = in_order(text_of(&row, "created_at"));
                if oldest.zip(at).is_some_and(|(oldest, at)| at < oldest) {
                    return Ok(false);
                }
                if fits(&row) {
                    match reference(&row) {
                        Ok(row) => all.push(row),
                        Err(e) => wrong = Some(e),
                    }
                }
                Ok(wrong.is_none() && all.len() < limit)
            })?;
            wrong.map_or(Ok(all), Err)
        })
        .await
    }

    async fn forget_secret(&self, uuid: &str, accessor: String) -> Result<bool, SecretsError> {
        let did = AuditRecord::new(AccessOp::Forget, accessor);
        // The uuid of a record that cannot be read is not known, so the log says its key
        let (key, did, by_key) = match key_named(uuid) {
            Some(key) => {
                let purpose = format!("a record that cannot be read: {}", hex::encode(&key));
                (key, did.with_purpose(purpose), true)
            }
            None => {
                let uuid = Uuid::parse_str(uuid)
                    .map_err(|e| SecretsError::InvalidArgument(format!("uuid parse: {e}")))?;
                let key = SECRETS.at(&[&uuid.to_string()]);
                (key, did.with_secret(uuid), false)
            }
        };
        let absence = self.absence();
        self.statements("forget_secret", move |s| {
            let (store, _alone) = (s.store, s.lock());
            if by_key && matches!(there_at(store, &key)?, There::Readable(_)) {
                return Err(SecretsError::InvalidArgument(
                    "this record can be read: its secret is forgotten by its uuid".into(),
                )
                .into());
            }
            let mut batch = Batch::default();
            let was_there = SECRETS.delete(store, &mut batch, &key)?;
            // of a record that was lost its places can be left
            let left = match was_there {
                true => vec![],
                false => places_left(store, &key)?,
            };
            let changes = was_there || !left.is_empty();
            if changes || !absence.sure() {
                // It may be in the older store's file too, and then that is emptied. Where that cannot be done now, nothing is forgotten, and the caller
                // hears it. Of a record that cannot be read the uuid is not known, so the file cannot be asked
                let uuid = did.secret_uuid.map(|uuid| uuid.to_string());
                let goes = uuid.as_deref().map_or(Goes::Another, Goes::Secret);
                store.older().goes_first(goes)?;
            }
            for place in left {
                batch.delete(SECRETS.lists, place);
            }
            note(store, &mut batch, &did, was_there, None)?;
            match changes {
                true => batch.write(store)?,
                false => write_a_look(store, batch)?,
            }
            if !was_there {
                absence.may_lack("forget_secret");
            }
            Ok(was_there)
        })
        .await
    }

    async fn decapsulate_secrets_in_parameters(
        &self,
        _action_type: &str,
        _action_params: serde_json::Value,
        _ctx: DecapsulationContext,
    ) -> Result<serde_json::Value, SecretsError> {
        // as the other stores answer it: nothing does this yet
        Err(SecretsError::Internal(
            "decapsulate_secrets_in_parameters is not written for any store".into(),
        ))
    }

    async fn encrypt(&self, plaintext: &str) -> Result<String, SecretsError> {
        let text = Zeroizing::new(plaintext.to_owned());
        let sealed = with_active(self, "encrypt", move |_, master| {
            Ok(Sealed::new(master, text.as_bytes())?.packed())
        })
        .await?;
        let did = AuditRecord::new(AccessOp::Encrypt, "direct").with_purpose("direct encrypt");
        looked(self, "encrypt", did, false).await;
        Ok(sealed)
    }

    async fn decrypt(&self, ciphertext: &str) -> Result<String, SecretsError> {
        let sealed = Sealed::unpacked(ciphertext)?;
        let text = with_active(self, "decrypt", move |_, master| {
            sealed.open(&sealed.key(master)?)
        })
        .await?;
        let text = String::from_utf8(text)
            .map_err(|_| SecretsError::Internal("ciphertext not utf8".into()))?;
        let did = AuditRecord::new(AccessOp::Decrypt, "direct").with_purpose("direct decrypt");
        looked(self, "decrypt", did, false).await;
        Ok(text)
    }

    async fn get_filter_config(&self) -> Result<FilterConfig, SecretsError> {
        let absence = self.absence();
        self.store("get_filter_config", move |store| {
            let Some(row) = FILTER.get(store, &FILTER.at(&["global"]))? else {
                absence.may_lack("get_filter_config");
                return Ok(FilterConfig {
                    config_id: "global".into(),
                    config_value: serde_json::json!({}),
                    version: 0,
                    updated_at: now(),
                    updated_by: "default".into(),
                });
            };
            Ok(FilterConfig {
                config_id: row.text("config_id")?.to_owned(),
                config_value: row
                    .json_opt("config_value")?
                    .ok_or_else(|| Unread("the column config_value is empty".into()))?,
                version: version_of(&row)?,
                updated_at: time(&row, "updated_at")?,
                updated_by: row.text("updated_by")?.to_owned(),
            })
        })
        .await
    }

    async fn update_filter_config(
        &self,
        updates: FilterUpdateRequest,
        accessor: String,
    ) -> Result<FilterUpdateResult, SecretsError> {
        let value = serde_json::to_string(&updates.new_config)
            .map_err(|e| SecretsError::Internal(format!("config_value serialize: {e}")))?;
        // what goes in has to come out again
        if serde_json::from_str::<serde_json::Value>(&value).is_err() {
            return Err(SecretsError::InvalidArgument(
                "new_config is nested so deep that it could not be read again".into(),
            ));
        }
        let mut row = Row::default();
        row.set("config_id", updates.config_id)
            .set("config_value", value)
            .set("updated_at", fmt_datetime(now()))
            .set("updated_by", accessor);
        self.statements("update_filter_config", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let before = match FILTER.get(store, &FILTER.key_of(&row)?) {
                // one that cannot be read is written anew
                Ok(Some(before)) => version_of(&before).unwrap_or(0),
                Ok(None) | Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => {
                    0
                }
                Err(e) => return Err(e.into()),
            };
            let new_version = before.saturating_add(1);
            row.set("version", new_version);
            let mut batch = Batch::default();
            FILTER.put(store, &mut batch, &row)?;
            batch.write(store)?;
            Ok(FilterUpdateResult {
                new_version,
                updated_at: time(&row, "updated_at")?,
            })
        })
        .await
    }

    async fn get_service_stats(&self) -> Result<SecretsServiceStats, SecretsError> {
        const NAME: &str = "get_service_stats";
        let absence = self.absence();
        let mut stats = self
            .listing(NAME, move |store| {
                absence.may_lack("get_service_stats");
                // settings and keys that cannot be read are not counted: where the master key is has to be told all the same
                let (mut filters, serving) = (vec![], FILTER.serving("get_service_stats"));
                walk(store, FILTER.rows, &[], &[], &mut |key| {
                    filters.extend(serving.get(store, key)?);
                    Ok(true)
                })?;
                let (mut put_away, damaged) = keys(store)?;
                if !damaged.is_empty() {
                    absence.left_out("get_service_stats");
                }
                put_away.retain(|key| key.cell("deactivated_at").is_some());
                // SQLite's `datetime('now', '-24 hours')`
                let since = now() - chrono::Duration::hours(24);
                let since = since.format("%Y-%m-%d %H:%M:%S").to_string();
                let since = [&[MATCHES][..], &up(in_order(&since).unwrap_or(0))].concat();
                let mut matches = 0;
                walk(store, LOOKS.lists, &[MATCHES], &since, &mut |_| {
                    matches += 1;
                    Ok(true)
                })?;
                let is_empty = |row: &&Row| text_of(row, "config_value") == "{}";
                Ok::<_, Failed<SecretsError>>(SecretsServiceStats {
                    total_secrets: SECRETS.count(store)?,
                    active_filters: filters.iter().filter(|f| !is_empty(f)).count() as u64,
                    filter_matches_today: matches,
                    last_filter_update: latest(&filters, "updated_at")?,
                    encryption_enabled: false,
                    hardware_key_active: false,
                    master_key: MasterKeyState::Unknown,
                    last_rotation: latest(&put_away, "activated_at")?,
                    rotation_count: put_away.len() as u64,
                })
            })
            .await?;
        let key = active_now(self, NAME).await;
        (stats.master_key, stats.hardware_key_active) =
            crate::host::rt::dispatch_blocking(move || state_of_active(key)).await;
        stats.encryption_enabled = stats.master_key == MasterKeyState::Usable;
        Ok(stats)
    }

    async fn is_healthy(&self) -> Result<bool, SecretsError> {
        let absence = self.absence();
        // a store that cannot be read is an error, and a key that is not there or not known is a "no"
        let active = self
            .listing("is_healthy", move |store| match active(store, &absence) {
                Err(Failed::Own(_)) => Ok(None),
                active => active,
            })
            .await?;
        let opened = move || Ok::<_, SecretsError>(opened_active(active).is_ok());
        crate::host::rt::dispatch_blocking(opened).await
    }

    async fn get_access_logs(
        &self,
        secret_uuid: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AccessLogEntry>, SecretsError> {
        let list = match secret_uuid {
            Some(uuid) => {
                let uuid = Uuid::parse_str(uuid)
                    .map_err(|e| SecretsError::InvalidArgument(format!("uuid parse: {e}")))?;
                of(AT_SECRET, uuid.to_string().as_bytes())
            }
            None => vec![ALL_LOOKS],
        };
        let (limit, absence) = (limit.min(10_000), self.absence());
        self.listing("get_access_logs", move |store| {
            absence.may_lack("get_access_logs");
            let (mut all, mut wrong) = (vec![], None);
            if limit == 0 {
                return Ok(all);
            }
            // one that cannot be read does not hide who looked at all the others
            let serving = LOOKS.serving("get_access_logs");
            serving.each_in(store, &list, &list, &mut |row| {
                match look(&row) {
                    Ok(row) => all.push(row),
                    Err(e) => wrong = Some(e),
                }
                Ok(wrong.is_none() && all.len() < limit)
            })?;
            wrong.map_or(Ok(all), Err)
        })
        .await
    }

    async fn reencrypt_all(
        &self,
        new_master_key_ref: MasterKeyRef,
        accessor: String,
    ) -> Result<RotationResult, SecretsError> {
        let to = key_ref_of(&new_master_key_ref).to_owned();
        self.absence().may_lack("reencrypt_all");
        all_under(self, "reencrypt_all", to, None, accessor).await
    }

    async fn rotate_master_key(
        &self,
        new_master: Option<Vec<u8>>,
        accessor: String,
    ) -> Result<MasterKeyRef, SecretsError> {
        let bytes = new_master_bytes(new_master)?;
        let handle = Uuid::new_v4().to_string();
        // before the record is there, and it stays if the write fails: then the record may be there all the same
        software_keys_put(handle.clone(), bytes)?;
        let key_ref = handle.clone();
        self.statements("rotate_master_key", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let now = fmt_datetime(now());
            // the first one is the active one at once. Another waits for `reencrypt_all`
            let (keys, _) = keys(store)?;
            let first = !keys.iter().any(is_active);
            let mut row = Row::default();
            row.set("key_ref", key_ref)
                .set("key_kind", "software")
                .set("created_at", now.as_str())
                .set("activated_at", first.then_some(now));
            let mut batch = Batch::default();
            KEYS.put(store, &mut batch, &row)?;
            let did = AuditRecord::new(AccessOp::Rotate, accessor);
            note(store, &mut batch, &did, true, None)?;
            Ok::<_, Failed<SecretsError>>(batch.write(store)?)
        })
        .await?;
        Ok(MasterKeyRef::Software { handle })
    }

    async fn test_encryption(&self) -> Result<bool, SecretsError> {
        let probe = "ciris-encryption-health-probe";
        let sealed = self.encrypt(probe).await?;
        Ok(self.decrypt(&sealed).await? == probe)
    }

    async fn migrate_to_hardware_key(
        &self,
        accessor: String,
    ) -> Result<MasterKeyRef, SecretsError> {
        const NAME: &str = "migrate_to_hardware_key";
        let absence = self.absence();
        let (master, descriptor) = self
            .statements(NAME, move |s| {
                // under the lock, as the first content master asks it: nothing comes under the seal between the question and the answer
                let (store, _alone) = (s.store, s.lock());
                let why = no_new_seed(store, &absence)?;
                let derived = hardware::derive_hardware_master_key(why.is_none());
                let derived = derived.map_err(|e| match (e, why) {
                    (SecretsError::HardwareKeyUnavailable(m), Some(why)) => {
                        SecretsError::HardwareKeyUnavailable(format!(
                            "{m} No new one is made: {why}"
                        ))
                    }
                    (e, _) => e,
                });
                Ok::<_, Failed<SecretsError>>(derived?)
            })
            .await?;
        let key_id = Uuid::new_v4().to_string();
        software_keys_put(key_id.clone(), master)?;
        let mut row = Row::default();
        row.set("key_ref", key_id.as_str())
            .set("key_kind", hardware::KIND)
            .set("descriptor", descriptor.as_str())
            .set("created_at", fmt_datetime(now()));
        let done = all_under(self, NAME, key_id.clone(), Some(row), accessor).await?;
        self.absence().may_lack("migrate_to_hardware_key");
        if !done.success {
            return Err(SecretsError::Crypto(format!(
                "hardware migration re-encrypted {} secret(s) but {} failed — \
                 the secrets store is partially migrated; resolve the failed rows and retry",
                done.secrets_reencrypted,
                done.failures.len(),
            )));
        }
        Ok(MasterKeyRef::Hardware { key_id, descriptor })
    }

    async fn try_claim_secret(
        &self,
        plaintext: &str,
        description: &str,
        sensitivity: Sensitivity,
        auto_decapsulate_for_actions: Vec<String>,
        accessor: String,
    ) -> Result<ClaimResult<SecretReference>, SecretsError> {
        let uuid = Uuid::new_v4();
        let mut row = new_row(uuid, description, sensitivity, "manual");
        row.set(
            "auto_decapsulate_for_actions",
            actions_text(&auto_decapsulate_for_actions)?,
        );
        let new = New {
            row,
            uuid,
            text: Zeroizing::new(plaintext.to_owned()),
            once: true,
            accessor,
            purposes: ["stored", "already_claimed", "failed"]
                .map(|how| format!("try_claim_secret {how}: {description}")),
        };
        let came = keep(self, "try_claim_secret", new).await?;
        match came {
            Came::Stored(_, true) => self.absence().left_out("try_claim_secret"),
            Came::Stored(_, false) => self.absence().may_lack("try_claim_secret"),
            _ => {}
        }
        claimed(came)
    }

    async fn store_detected_secret(
        &self,
        payload: DetectedSecret,
        accessor: String,
    ) -> Result<ClaimResult<SecretReference>, SecretsError> {
        let uuid = check_detected(&payload)?;
        let pattern = &payload.detected_pattern;
        let mut row = new_row(uuid, &payload.description, payload.sensitivity, pattern);
        row.set("context_hint", payload.context_hint)
            .set("source_message_id", payload.source_message_id)
            .set(
                "auto_decapsulate_for_actions",
                actions_text(&payload.auto_decapsulate_for_actions)?,
            )
            .set("manual_access_only", payload.manual_access_only);
        let new = New {
            row,
            uuid,
            purposes: ["stored", "already_claimed", "failed"]
                .map(|how| format!("store_detected_secret {how}: {pattern}")),
            text: Zeroizing::new(payload.value),
            once: true,
            accessor,
        };
        let came = keep(self, "store_detected_secret", new).await?;
        match came {
            Came::Stored(_, true) => self.absence().left_out("store_detected_secret"),
            Came::Stored(_, false) => self.absence().may_lack("store_detected_secret"),
            _ => {}
        }
        claimed(came)
    }
}

fn version_of(row: &Row) -> Result<i32, Unread> {
    i32::try_from(row.int("version")?).map_err(|_| Unread("the column version is too large".into()))
}

#[cfg(test)]
mod tests;
