//! The reads that are compared. A [`Read`] is a value (a name and what it is
//! asked about), so a failing one can be printed, kept in a file and asked
//! again. [`ask`] puts it to one side and gives the answer back as a value,
//! order included. An error is an answer too: its text.
//!
//! What is NOT compared as it stands, and why, is in [`HIDDEN`].

use super::bytes;
use super::roots;
use super::secrets;
use super::side::Side;
use super::small;
use ciris_persist::ask::concluded::SeatsConcluded;
use ciris_persist::ask::seats::{self, Reader};
use ciris_persist::ask::{admit, audience, claims, in_force, person, rows, takedown, withdrawals};
use ciris_persist::federation::edition2::fold::held_rows_listed;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::Generation;
use ciris_persist::federation::edition2::verdict::row_state;
use ciris_persist::federation::steward_purge::{
    selection_digest, PurgeExecution, PurgePlane, PurgeTombstone,
};
use ciris_persist::federation::FederationDirectory;
use serde_json::{json, Value as Json};
use sha2::{Digest as _, Sha256};
use std::time::Duration;

/// The fields left out of a comparison, each with its reason. The lead of the
/// work decides whether one stays here.
pub const HIDDEN: [(&str, &str); 5] = [
    (
        "Generation::token",
        "16 random bytes of the store. Compared instead, within one open: whether it \
         moved since the last ask and since a mark, and by how much `seq` moved. Checked \
         on each side: the same when asked twice, and no token for two states.",
    ),
    (
        "PurgeTombstone::record_ref and PurgeExecution::selection_digest, where a record \
         is the sealed envelope of a row's words",
        "The words are sealed under a random key, so the envelope's address is random. \
         Compared instead: the rows the envelope is of, and whether the digest is the \
         one its tombstones give.",
    ),
    (
        "BlobStorage::blob_first_seen_ms",
        "SQLite takes this instant from the system's clock, the new store from the \
         host's, which the test sets. Compared instead: whether there is one.",
    ),
    (
        "the order of a graph node's edges of one instant",
        "SQLite leaves it open; the new store puts the lower id first. Compared \
         instead: the edges, and the order of the instants.",
    ),
    (
        "the order of the nodes that were shut out at one instant",
        "SQLite leaves it open; the new store goes by their hash. Compared \
         instead: the nodes, and the order of the instants.",
    ),
];

/// A read since a mark that is not there (a shortened list of steps).
pub const NO_MARK: &str = "no such mark";
/// `edition2_changed_since` where the change log does not reach.
pub const CANNOT_SAY: &str = "the store cannot say";

/// Before the answer of a read since a mark of an earlier open.
pub const OLD_OPEN: &str = "a mark from before an open: ";
/// In the text that stands for a sealed envelope's address.
const ENVELOPE: &str = "the envelope of the words of";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ans {
    Ids(Vec<RowId>),
    Bytes(Vec<Vec<u8>>),
    Text(String),
}

/// The next `n` bytes of `m`, taken off it.
fn take<'a>(m: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, b) = m.split_at_checked(n)?;
    *m = b;
    Some(a)
}

fn take_len(m: &mut &[u8]) -> Option<usize> {
    let b: [u8; 4] = take(m, 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(b) as usize)
}

fn put_len(n: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&u32::try_from(n).expect("under 4 GiB").to_be_bytes());
}

impl Ans {
    /// Write the answer, after the time it took.
    pub fn put(&self, took: Duration, out: &mut Vec<u8>) {
        put_len(usize::try_from(took.as_micros()).expect("fits"), out);
        match self {
            Ans::Ids(v) => {
                out.push(0);
                put_len(v.len(), out);
                v.iter().for_each(|r| out.extend_from_slice(&r.0));
            }
            Ans::Bytes(v) => {
                out.push(1);
                put_len(v.len(), out);
                for b in v {
                    put_len(b.len(), out);
                    out.extend_from_slice(b);
                }
            }
            Ans::Text(s) => {
                out.push(2);
                put_len(s.len(), out);
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    /// Read what [`Ans::put`] wrote, and take it off `m`.
    pub fn take(m: &mut &[u8]) -> Option<(Duration, Ans)> {
        let us = take_len(m)?;
        let kind = take(m, 1)?[0];
        let n = take_len(m)?;
        let a = match kind {
            0 => Ans::Ids(
                (0..n)
                    .map(|_| Some(RowId(take(m, 32)?.try_into().ok()?)))
                    .collect::<Option<_>>()?,
            ),
            1 => Ans::Bytes(
                (0..n)
                    .map(|_| {
                        let k = take_len(m)?;
                        Some(take(m, k)?.to_vec())
                    })
                    .collect::<Option<_>>()?,
            ),
            _ => Ans::Text(String::from_utf8(take(m, n)?.to_vec()).ok()?),
        };
        Some((Duration::from_micros(us as u64), a))
    }

    /// Does the answer hold anything? A read that is always empty compares
    /// nothing, so a run counts these ([`super::run::Stats`]).
    pub fn says(&self) -> bool {
        match self {
            Ans::Ids(v) => !v.is_empty(),
            Ans::Bytes(v) => !v.is_empty(),
            Ans::Text(s) => {
                let bare = s.replace(['"', '(', ')', '[', ']', '{', '}', ' '], "");
                !matches!(bare.as_str(), "" | "Ok" | "None" | "OkNone" | "Okfalse")
                    && !s.starts_with("Err(")
                    && s != NO_MARK
                    && s != CANNOT_SAY
            }
        }
    }

    /// What kind of answer it is, for a count: its first names, without what they
    /// hold (`Ok Refuse NoFileRow`, `Err Audience Waiting`), and `none` for one
    /// that holds nothing.
    pub fn kind(&self) -> String {
        let some = if self.says() { "some" } else { "none" };
        let Ans::Text(s) = self else {
            return some.to_owned();
        };
        let mut names = Vec::new();
        for w in s.split_inclusive(['(', ')', ' ', '{', '[', '"', ',']) {
            let name = w.trim_end_matches(['(', ')', ' ', '{', '[', '"', ',']);
            // A number, or an id cut short.
            let id = name.len() == 12 && name.chars().all(|c| c.is_ascii_hexdigit());
            if id || name.starts_with(|c: char| c.is_ascii_digit()) {
                break;
            }
            if !name.is_empty() && !name.contains(':') {
                names.push(name);
            }
            if w.ends_with(['{', '[', '"', ',']) || names.len() == 5 {
                break;
            }
        }
        match names[..] {
            [] | ["Ok"] => format!("{} {some}", names.join(" ")).trim().to_owned(),
            _ => names.join(" "),
        }
    }

    /// The index in [`HIDDEN`] of a value this answer to `name` leaves out.
    pub fn hides(&self, name: &str) -> Option<usize> {
        match self {
            _ if name.starts_with("changed_since") || name == "generation" => Some(0),
            Ans::Text(s) if s.contains(ENVELOPE) => Some(1),
            _ if name.starts_with("seal") && self.says() => Some(1),
            _ if name == "blob_first_seen" => Some(2),
            _ if name == "shut_out" && self.says() => Some(4),
            _ if name == "graph_edges" && self.says() => Some(3),
            _ => None,
        }
    }

    /// For a person: as one text.
    fn text(&self) -> String {
        match self {
            Ans::Ids(v) => format!(
                "{} ids: [{}]",
                v.len(),
                v.iter().map(RowId::hex).collect::<Vec<_>>().join(", ")
            ),
            Ans::Bytes(v) => format!(
                "{} statements: [{}]",
                v.len(),
                v.iter()
                    .map(|b| {
                        let h = hex::encode(Sha256::digest(b));
                        format!("{} bytes sha256:{}", b.len(), &h[..16])
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Ans::Text(s) => s.clone(),
        }
    }

    /// Two answers for a person: each around the place where they part.
    pub fn show(a: &Ans, b: &Ans) -> (String, String) {
        const BEFORE: usize = 300;
        const AFTER: usize = 900;
        let (a, b) = (a.text(), b.text());
        let same = a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
        let cut = |s: String| {
            let edge = |mut k: usize| {
                k = k.min(s.len());
                while !s.is_char_boundary(k) {
                    k -= 1;
                }
                k
            };
            let (from, to) = (edge(same.saturating_sub(BEFORE)), edge(same + AFTER));
            format!(
                "{}{}{}",
                if from > 0 {
                    format!("({from} bytes the same) ...")
                } else {
                    String::new()
                },
                &s[from..to],
                if to < s.len() {
                    format!("... ({} bytes in all)", s.len())
                } else {
                    String::new()
                },
            )
        };
        (cut(a), cut(b))
    }
}

/// One read: its name, and the rows, texts and numbers it is asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    pub name: &'static str,
    pub r: Vec<RowId>,
    pub k: Vec<String>,
    pub n: Vec<u64>,
}

impl Read {
    pub fn to_json(&self) -> Json {
        json!({
            "name": self.name,
            "rows": self.r.iter().map(RowId::hex).collect::<Vec<_>>(),
            "texts": self.k,
            "numbers": self.n,
        })
    }

    pub fn from_json(v: &Json) -> Option<Read> {
        let name = v["name"].as_str()?;
        let hex32 = |s: &str| {
            let mut b = [0u8; 32];
            hex::decode_to_slice(s, &mut b).ok()?;
            Some(RowId(b))
        };
        Some(Read {
            name: known(name)?,
            r: v["rows"]
                .as_array()?
                .iter()
                .map(|x| hex32(x.as_str()?))
                .collect::<Option<_>>()?,
            k: v["texts"]
                .as_array()?
                .iter()
                .map(|x| x.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
            n: v["numbers"]
                .as_array()?
                .iter()
                .map(Json::as_u64)
                .collect::<Option<_>>()?,
        })
    }
}

/// A read's name, if there is one of that name.
pub fn known(name: &str) -> Option<&'static str> {
    let all = [
        &NAMES[..],
        &bytes::NAMES,
        &secrets::NAMES,
        &roots::NAMES,
        &small::NAMES,
    ];
    all.into_iter().flatten().copied().find(|n| *n == name)
}

pub fn read(name: &'static str, r: &[RowId], k: &[&str], n: &[u64]) -> Read {
    debug_assert!(known(name).is_some(), "{name} is not in NAMES");
    Read {
        name,
        r: r.to_vec(),
        k: k.iter().map(|s| (*s).to_owned()).collect(),
        n: n.to_vec(),
    }
}

fn ids<E: std::fmt::Debug>(r: Result<Vec<RowId>, E>) -> Ans {
    match r {
        Ok(v) => Ans::Ids(v),
        Err(e) => Ans::Text(format!("Err({e:?})")),
    }
}

fn listed<E: std::fmt::Debug>(r: Result<Vec<Vec<u8>>, E>) -> Ans {
    match r {
        Ok(v) => Ans::Bytes(v),
        Err(e) => Ans::Text(format!("Err({e:?})")),
    }
}

pub fn text(r: impl std::fmt::Debug) -> Ans {
    Ans::Text(format!("{r:?}"))
}

/// Every read there is, but for those about bytes
/// ([`bytes::NAMES`]) and secrets ([`secrets::NAMES`]). The first part asks the store,
/// the second the readings above it.
pub const NAMES: [&str; 76] = [
    // the store
    "statement",
    "voices",
    "first_held",
    "first_held_each",
    "heads",
    "where_sub",
    "where_signer",
    "where_occurrence_key",
    "where_lane",
    "where_naming",
    "where_targeted_by_record",
    "where_targeting",
    "where_past",
    "where_over",
    "where_over_in",
    "family",
    "subs_of_family",
    "naming",
    "of_key",
    "open_of_key",
    "addressed_to",
    "at_address",
    "authored_in_family",
    "about",
    "statements_since",
    "statement_ids_since",
    "objects",
    "generation",
    "changed_since",
    "changed_since_foreign",
    "tombstoned",
    "tombstone_notices",
    "tombstones_of",
    "purge_execution",
    "purge_executions_since",
    "row_stub",
    "public_key",
    "revocations_for",
    // above it
    "recheck",
    "held_reason",
    "held_rows",
    "voice_status",
    "voice_readings",
    "load_row",
    "lacks",
    "waiting_on",
    "rows_about_in_family",
    "key_lane",
    "over_key",
    "row_reading",
    "occurrence_concluded",
    "may_receive",
    "placement",
    "withdrawals",
    "erased_row",
    "withheld_row",
    "person_keys",
    "person_of_key",
    "devices",
    "key_ends",
    "linked_keys",
    "rooms_of",
    "contacts",
    "person_rows",
    "person_directory",
    "list_waiting",
    "device_grants_to",
    "device_grants_by",
    "refused_peers",
    "live_config",
    "room",
    "roster_heads",
    "pending_of",
    "duty_holders",
    "withheld_bytes",
    "statement_for_peer",
];

/// The reads that say whether somebody may have or do something.
pub const GATES: [&str; 14] = [
    "may_receive",
    "statement_for_peer",
    "may_offer_blob",
    "may_receive_blob",
    "may_offer_file_blob",
    "may_receive_file_blob",
    "may_serve",
    "grantable",
    "mint_is_open",
    "mls_package_servable",
    "mls_branch_standing",
    "mls_welcome_counts",
    "halt_in_force",
    "fetch_disclosures",
];

/// Is this blob the sealed envelope of a row's words? The rows it is of.
async fn envelope_of(d: &dyn FederationDirectory, t: &PurgeTombstone) -> Option<Vec<String>> {
    let mut sha = [0u8; 32];
    if t.plane != PurgePlane::Blob || hex::decode_to_slice(&t.record_ref, &mut sha).is_err() {
        return None;
    }
    let rows = d.disclosure_seal_rows_at(&sha).await.ok()?;
    (!rows.is_empty()).then_some(rows)
}

/// The tombstones of a notice as a value: see [`HIDDEN`] for an envelope's
/// address. The list is in the order of its ordinals either way.
async fn tombstones(d: &dyn FederationDirectory, v: Vec<PurgeTombstone>) -> String {
    let in_order = v.iter().zip(0..).all(|(t, i)| t.ordinal == i);
    let (mut sealed, mut out) = (false, Vec::new());
    for mut t in v {
        if let Some(rows) = envelope_of(d, &t).await {
            sealed = true;
            t.record_ref = format!("{ENVELOPE} {rows:?}");
        }
        out.push(t);
    }
    if sealed {
        // The addresses are random, and the ordinals follow their order.
        out.iter_mut().for_each(|t| t.ordinal = 0);
        out.sort_by_key(|t| format!("{t:?}"));
    }
    format!("ordinals in order: {in_order}; {out:?}")
}

/// An execution header with its tombstones, as a value: see [`HIDDEN`] for its
/// digest. (The id of an erasure's header is made by the node, so its
/// tombstones are found through the header alone.)
async fn execution(d: &dyn FederationDirectory, mut e: PurgeExecution) -> String {
    let v = match d.purge_tombstones_of(&e.notice_id).await {
        Ok(v) => v,
        Err(why) => return format!("{why:?}"),
    };
    let mut sealed = false;
    for t in &v {
        sealed |= envelope_of(d, t).await.is_some();
    }
    let of = tombstones(d, v.clone()).await;
    if sealed {
        let ids: Vec<String> = v.iter().map(PurgeTombstone::record_id).collect();
        let derived = selection_digest(&ids) == e.selection_digest;
        e.selection_digest = format!("the digest of its tombstones: {derived}");
    }
    format!("{e:?}; {of}")
}

/// Put `q` to `side`. `now_ms` is the world's clock.
#[allow(clippy::too_many_lines)]
pub async fn ask(side: &Side, q: &Read, now_ms: i64) -> Ans {
    if bytes::NAMES.contains(&q.name) {
        return bytes::ask(side, q).await;
    }
    if secrets::NAMES.contains(&q.name) {
        return secrets::ask(side, q).await;
    }
    if small::NAMES.contains(&q.name) {
        return small::ask(side, q).await;
    }
    if roots::NAMES.contains(&q.name) {
        return roots::ask(side, q, now_ms).await;
    }
    let d = side.dir();
    let r0 = || q.r[0];
    let k0 = || q.k[0].clone();
    let limit = || usize::try_from(q.n[0]).expect("small");
    let limit32 = || u32::try_from(q.n[0]).expect("small");
    let after = || q.r.first();
    let now = u64::try_from(now_ms).expect("after 1970");
    let sel = |s: RowSelector| async move { ids(d.edition2_rows_where(&s).await) };
    let mark = || side.marks.iter().rev().find(|m| m.n == q.n[0]);
    match q.name {
        "statement" => text(
            d.edition2_statement(&r0().0)
                .await
                .map(|s| s.map(hex::encode)),
        ),
        "voices" => listed(d.edition2_voices(&r0()).await),
        "first_held" => text(d.edition2_first_held_us(&r0()).await),
        "first_held_each" => text(d.edition2_first_held_each(&r0()).await),
        "heads" => text(d.edition2_row_heads(&q.r).await),
        "where_sub" => sel(RowSelector::Sub(k0())).await,
        "where_signer" => sel(RowSelector::Signer(k0())).await,
        "where_occurrence_key" => sel(RowSelector::OccurrenceKey(k0())).await,
        "where_lane" => sel(RowSelector::LaneRows(k0())).await,
        "where_naming" => sel(RowSelector::Naming(r0())).await,
        "where_targeted_by_record" => sel(RowSelector::TargetedByRecord(r0())).await,
        "where_targeting" => sel(RowSelector::Targeting).await,
        "where_past" => sel(RowSelector::Past(q.r.clone())).await,
        "where_over" => sel(RowSelector::Over(q.r.clone())).await,
        "where_over_in" => sel(RowSelector::OverIn(q.r.clone(), q.k.clone())).await,
        "family" => ids(d.edition2_rows_of_family(&q.k[0]).await),
        "subs_of_family" => text(
            d.edition2_subs_of_family(&q.k[0], q.k.get(1).map(String::as_str), limit())
                .await,
        ),
        "naming" => ids(d.edition2_rows_naming(&r0(), &q.k[0]).await),
        "of_key" => ids(d.edition2_rows_of_key(&q.k[0], after(), limit()).await),
        "open_of_key" => ids(d.edition2_rows_open_of_key(&q.k[0], after(), limit()).await),
        "addressed_to" => ids(d
            .edition2_rows_addressed_to(&q.k[0], after(), limit())
            .await),
        "at_address" => ids(d.edition2_rows_at_address(&q.k[0], &q.k[1]).await),
        "authored_in_family" => ids(d.edition2_rows_authored_in_family(&q.k[0], &q.k[1]).await),
        "about" => listed(d.edition2_statements_about(&q.k[0], &q.k[1]).await),
        "statements_since" => {
            let Some(m) = mark() else {
                return Ans::Text(NO_MARK.into());
            };
            let limit = u32::try_from(q.n[1]).expect("small");
            match d.edition2_statements_since(m.cursor.as_ref(), limit).await {
                Ok(v) => text(
                    v.iter()
                        .map(|s| (s.cursor, hex::encode(&s.bytes)))
                        .collect::<Vec<_>>(),
                ),
                Err(e) => Ans::Text(format!("Err({e:?})")),
            }
        }
        "statement_ids_since" => text(
            d.edition2_statement_ids_since(after().map(|r| &r.0), limit32())
                .await,
        ),
        "objects" => listed(d.edition2_objects(&q.k[0]).await),
        "generation" => match (d.edition2_generation().await, d.edition2_generation().await) {
            (Ok(Some(a)), Ok(Some(b))) => {
                let since_last = side.asked(a);
                let since_mark = match mark() {
                    Some(m) if m.open == side.opens => {
                        m.generation.map(|g| super::side::moved(&g, &a))
                    }
                    _ => None,
                };
                text((
                    ("the same when asked twice", a == b),
                    ("since the last ask", since_last),
                    ("since the mark", since_mark),
                ))
            }
            other => text(other),
        },
        "changed_since" | "changed_since_foreign" => {
            let Some((mut from, open)) = mark().and_then(|m| m.generation.map(|g| (g, m.open)))
            else {
                return Ans::Text(NO_MARK.into());
            };
            if q.name == "changed_since_foreign" {
                // The place of a copy of the store that went its own way.
                from = Generation {
                    token: [0xF0; 16],
                    seq: from.seq,
                };
            }
            let old = open != side.opens;
            let s = match d.edition2_changed_since(&from).await {
                // The count may have begun anew at the open.
                Ok(Some((_, v))) if old => format!("{v:?}"),
                Ok(Some((g, v))) => format!("{:?}", (g.seq.wrapping_sub(from.seq), v)),
                Ok(None) => CANNOT_SAY.to_owned(),
                Err(e) => format!("Err({e:?})"),
            };
            Ans::Text(if old { format!("{OLD_OPEN}{s}") } else { s })
        }
        "tombstoned" => text(d.purge_tombstoned("attestation", &r0().hex()).await),
        "tombstone_notices" => text(d.purge_tombstone_notices(&q.k[0], &q.k[1]).await),
        "tombstones_of" => match d.purge_tombstones_of(&q.k[0]).await {
            Ok(v) => text(tombstones(d, v).await),
            Err(e) => text(e),
        },
        "purge_execution" => match d.purge_execution(&q.k[0]).await {
            Ok(Some(e)) => text(execution(d, e).await),
            other => text(other),
        },
        "purge_executions_since" => match d.list_purge_executions_since(None, limit32()).await {
            Ok(v) => {
                let mut out = Vec::new();
                for e in v {
                    out.push(execution(d, e).await);
                }
                text(out)
            }
            Err(e) => text(e),
        },
        "row_stub" => text(d.purge_row_stub(&r0().hex()).await),
        "public_key" => text(d.lookup_public_key(&q.k[0]).await),
        "revocations_for" => text(d.revocations_for(&q.k[0]).await),

        // The door's own look at a held statement, with its error if it has one.
        "recheck" => {
            let concluded = SeatsConcluded::new(d);
            text(admit::recheck(d, &r0().0, &concluded, now).await)
        }
        "held_reason" => text(row_state(d, &r0()).await),
        "held_rows" => text(held_rows_listed(d, after(), limit32()).await),
        "voice_status" => text(d.voice_status(&r0()).await),
        "voice_readings" => text(side.engine().voice_readings(&r0().0).await),
        "load_row" => text(rows::load_row(d, &r0()).await),
        "lacks" => ids(admit::lacks(d, &r0()).await),
        "waiting_on" => ids(admit::waiting_on(d, &r0()).await),
        "rows_about_in_family" => ids(rows::rows_about_in_family(d, &q.k[0], &q.k[1]).await),
        "key_lane" => ids(rows::key_lane_of(d, &q.k).await),
        "over_key" => ids(rows::over_object(d, &rows::Object::Key(k0())).await),
        "row_reading" => text(seats::row_reading(d, &r0()).await),
        "occurrence_concluded" => text(seats::occurrence_concluded(d, &r0()).await),
        "may_receive" => match audience::AudienceContext::load(d).await {
            Ok(ctx) => text(audience::may_receive_in(d, &ctx, &r0(), &q.k[0]).await),
            Err(e) => text(e),
        },
        "placement" => text(audience::placement_of(d, &r0()).await),
        "withdrawals" => text(withdrawals::withdrawals_naming(d, &r0()).await),
        "erased_row" => text(takedown::erased_row(d, &r0()).await),
        "withheld_row" => text(takedown::withheld_row(d, &r0()).await),
        "person_keys" => text(seats::person_keys(d, &q.k[0]).await),
        "person_of_key" => text(seats::person_of_key(d, &q.k[0], Reader::Everyone).await),
        "devices" => text(seats::devices_of(d, &q.k[0], true, Reader::Everyone).await),
        "key_ends" => text(seats::key_ends_of(d, &q.k[0]).await),
        "linked_keys" => text(seats::linked_keys_of(d, &q.k[0]).await),
        "rooms_of" => text(seats::rooms_of(d, &q.k[0]).await),
        "contacts" => text((
            person::contacts_of(d, &q.k[0]).await,
            person::contact_ends(d, &q.k[0]).await,
        )),
        "person_rows" => text(person::person_rows(d, &q.k[0], &q.k[1], limit(), after()).await),
        "person_directory" => text(person::person_directory(d, &q.k[0]).await),
        "list_waiting" => text(side.engine().list_waiting(&q.k[0], &[]).await),
        "device_grants_to" => text(in_force::device_grants_to(d, &q.k[0], now).await),
        "device_grants_by" => text(in_force::device_grants_by(d, &q.k[0], now).await),
        "refused_peers" => text(claims::refusals_in_force(d, &q.k[0]).await),
        "live_config" => text(claims::live_config(d, &q.k[0]).await),
        "room" => {
            let gid = seats::group_id32(&q.k[0]).expect("a group id");
            match seats::concluded_room(d, &gid).await {
                Ok(c) => text((
                    (c.room(), c.kind(), c.over()),
                    c.roster(),
                    c.keys_of(),
                    c.wrap_to(),
                    c.removals(),
                    c.presented()
                        .rows()
                        .iter()
                        .map(|r| r.id)
                        .collect::<Vec<_>>(),
                )),
                Err(e) => Ans::Text(format!("Err({e:?})")),
            }
        }
        "roster_heads" => {
            let gid = seats::group_id32(&q.k[0]).expect("a group id");
            text(seats::roster_heads(d, &gid).await)
        }
        "pending_of" => {
            let gid = seats::group_id32(&q.k[0]).expect("a group id");
            text(seats::pending_of(d, &gid).await)
        }
        "duty_holders" => text(in_force::duty_holders(d, &q.k[0]).await),
        "withheld_bytes" => text(takedown::withheld(d, &r0().0).await),
        "statement_for_peer" => text(
            side.engine()
                .statement_for_peer(&q.k[0], &r0())
                .await
                .map(|s| s.map(hex::encode)),
        ),
        other => panic!("no read is called {other}"),
    }
}
