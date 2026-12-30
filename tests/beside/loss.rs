//! What the new store does after it lost facts, beside a store that lost none.
//!
//! The facts of a store in a folder are in `own-*`, its statements in `log-*`,
//! and `index` is a cache. A few bytes in the middle of the facts are spoilt and
//! the index is gone: the store cannot know any more which facts it had. It has
//! to say so ([`ciris_persist::Engine::store_news`]) with every answer that may
//! be wrong for it.

use super::pair::Pair;
use super::reads::{read, Ans, Read};
use super::rng::Rng;
use super::rules::{compare, Verdict};
use super::run::Stats;
use super::seen::Seen;
use super::world::{Op, Step};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::emit::family_of_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::erasable::{digests, split};
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// The store's own functions behind the reads that ask the store alone: the
/// news has to name this one when its answer may be wrong.
const FUNCTIONS: [(&str, &str); 41] = [
    ("public_key", "lookup_public_key"),
    ("tombstoned", "purge_tombstoned"),
    ("tombstone_notices", "purge_tombstone_notices"),
    ("tombstones_of", "purge_tombstones_of"),
    ("purge_execution", "purge_execution"),
    ("purge_executions_since", "list_purge_executions_since"),
    ("row_stub", "purge_row_stub"),
    ("blob", "get_blob"),
    ("has_blob", "has_blob"),
    ("stored_range", "get_blob_range"),
    ("blob_head", "blob_head"),
    ("blob_provenance", "blob_provenance"),
    ("blob_associations", "blob_associations"),
    ("blob_first_seen", "blob_first_seen_ms"),
    ("blob_received_under", "blob_received_under"),
    ("blob_is_a_disclosure", "held_blob_is_a_disclosure"),
    ("dag_chunks", "dag_chunks_of_manifest"),
    ("chunk_positions", "stream_positions_of_chunk"),
    ("stream_chunks", "stream_chunks"),
    ("stream_head", "latest_stream_sth"),
    ("seals", "list_disclosure_seals"),
    ("seal_recipients", "list_at_rest_grant_recipients"),
    ("halt_latch", "get_halt_latch"),
    ("tree_cache_bytes", "tree_cache_entries"),
    ("graph_node", "graph get_node"),
    ("graph_edges", "graph get_edges_for_node"),
    ("dial_hints_for", "dial_hints_for"),
    ("dial_hints", "list_dial_hints"),
    ("symbol", "get_scope_blob"),
    ("fold_state", "fold_state"),
    ("fold_held", "fold_held"),
    ("active_halt", "get_active_halt"),
    ("seal_of", "disclosure_seal_of"),
    ("manifests_of_chunk", "dag_manifests_of_chunk"),
    ("streams_naming", "dag_streams_naming"),
    ("root_edges", "root_edges_carried"),
    ("shut_out", "blackhole_list"),
    ("announced_peers", "list_announced_peers"),
    ("routes", "list_all_transport_destinations_unfolded"),
    ("routes_to", "list_transport_destinations_for_unfolded"),
    ("hard_cases", "list_hard_case_events"),
];

/// What an answer says when it tells the loss itself.
const SAID: [&str; 4] = [
    "records lost",
    "a damaged record in",
    ciris_persist::store::ceg::WORD_MAY_BE_LOST,
    "ContentKeyMissing",
];

/// What the store tells of itself, as names with a count.
#[derive(Default)]
pub struct Told {
    /// By read: how many answers may have been wrong, and which way.
    reads: BTreeMap<String, (u64, String)>,
    /// What is damaged, waits, or is not finished, by name.
    also: BTreeMap<String, u64>,
}

impl Told {
    pub fn of(engine: &ciris_persist::Engine) -> Told {
        let Some(n) = engine.store_news() else {
            return Told::default();
        };
        let reads = n
            .answers
            .iter()
            .map(|a| (a.read.to_owned(), (a.given, format!("{:?}", a.errs))));
        let mut also = BTreeMap::new();
        for d in &n.damaged {
            also.insert(format!("damaged {}", d.kind), d.met as u64);
        }
        for w in &n.waiting {
            also.insert(format!("waiting {}", w.read), w.times);
        }
        for u in &n.unfinished {
            also.insert(format!("unfinished {}", u.work), u.left);
        }
        for p in &n.damage_at_open {
            if let Some((kind, _)) = &p.fact {
                *also.entry(format!("at the open {kind}")).or_default() += 1;
            }
        }
        for m in &n.mended {
            also.insert(format!("mended {}", m.what), m.times);
        }
        for k in &n.keys_missing {
            also.insert(format!("missing {}", k.what), 1);
        }
        let without = n.served_without_merged_receipts as u64;
        if without > 0 {
            also.insert("statements served without receipts".into(), without);
        }
        Told {
            reads: reads.collect(),
            also,
        }
    }

    /// What was told between this and `after`.
    pub fn to(&self, after: &Told) -> Heard {
        let more = |k: &String, n: u64| self.reads.get(k).map_or(0, |w| w.0) < n;
        Heard {
            reads: after
                .reads
                .iter()
                .filter(|(k, (n, _))| more(k, *n))
                .map(|(k, (_, errs))| (k.clone(), errs.clone()))
                .collect(),
            now: after
                .also
                .iter()
                .filter(|(k, n)| self.also.get(*k) != Some(n))
                .map(|(k, _)| k.clone())
                .collect(),
            stands: after.also.keys().cloned().collect(),
        }
    }
}

/// What side B's news said while it answered one read.
#[derive(Default, Debug)]
pub struct Heard {
    /// The functions that said that they may be wrong now, and which way.
    pub reads: BTreeMap<String, String>,
    /// What else was told now, by name.
    pub now: Vec<String>,
    /// What was told since the open and stands.
    pub stands: Vec<String>,
}

impl Heard {
    pub fn text(&self) -> String {
        json!([self.reads, self.now, self.stands]).to_string()
    }

    pub fn from_text(s: &str) -> Heard {
        let v: Json = serde_json::from_str(s).expect("the news as text");
        let (reads, now, stands) = serde_json::from_value(v).expect("the news as names");
        Heard { reads, now, stands }
    }
}

/// Ask a store about itself: `words`, the rows that wait for a person's word;
/// `bytes`, the bytes that were to go and are still there.
pub async fn about_itself(engine: &ciris_persist::Engine, what: &str) -> Ans {
    match what {
        "words" => Ans::Ids(
            engine
                .words_to_ask()
                .await
                .expect("the rows that wait")
                .iter()
                .map(|w| RowId(w.row))
                .collect(),
        ),
        "bytes" => Ans::Ids(
            engine
                .bytes_left()
                .await
                .expect("the bytes that are left")
                .iter()
                .map(|b| RowId(b.sha256))
                .collect(),
        ),
        // The purges whose header could not be read and was made again, carried out
        // once more or open until the host asks for their end:
        // what ordered each, and the rows that went.
        "again" => {
            use ciris_persist::store::ceg::PurgeTrouble::{CarriedOutAgain, OpenAgain};
            let all = engine.purges_to_look_at().await.expect("the purges");
            let again = all
                .iter()
                .filter(|p| matches!(p.trouble, CarriedOutAgain { .. } | OpenAgain { .. }))
                .map(|p| {
                    let rows: Vec<_> = p.deleted_again.iter().map(hex::encode).collect();
                    let t = format!("{} {:?}", hex::encode(p.notice), p.trouble);
                    json!([p.legal_basis, rows, t])
                })
                .collect::<Vec<_>>();
            Ans::Text(Json::from(again).to_string())
        }
        // How many seals the news call damaged.
        "damaged seals" => {
            let news = engine.store_news();
            let met = news.iter().flat_map(|n| &n.damaged);
            let met = met.filter(|d| d.kind == "SEAL").map(|d| d.met);
            Ans::Text(met.sum::<usize>().to_string())
        }
        // The purges for which a signal came: each since the open is there again.
        "again by signal" => {
            use ciris_persist::store::ceg::Signal::PurgeMadeAgain;
            let mut signals = engine.store_signals().expect("the new store has signals");
            let mut all = BTreeSet::new();
            while let Ok(s) = signals.try_recv() {
                if let PurgeMadeAgain { notice, .. } = s {
                    all.insert(RowId(notice));
                }
            }
            Ans::Ids(all.into_iter().collect())
        }
        "again in the news" => {
            let news = engine.store_news().and_then(|n| n.purges_made_again);
            Ans::Text(format!("{news:?}"))
        }
        // Empty where nothing is lost and nothing damaged was met.
        "news" => {
            let news = engine.store_news().filter(|n| !n.is_well());
            Ans::Text(news.map(|n| format!("{n:?}")).unwrap_or_default())
        }
        other => panic!("nothing is called {other}"),
    }
}

/// A damaged record is told once, when it is first met, with its key; the answers
/// after that do not count it again. These were looked at one by one: the read,
/// and the kind of record whose damage it shows.
const TOLD_ONCE: [(&str, &str); 14] = [
    // Served with the receipts it came with; those merged in later are damaged.
    ("statement", "damaged RECEIPTS"),
    ("voices", "damaged RECEIPTS"),
    ("about", "damaged RECEIPTS"),
    // The receipts are lost with their key; the news count such statements.
    ("statement", "statements served without receipts"),
    ("voices", "statements served without receipts"),
    ("about", "statements served without receipts"),
    // A list where a missing entry only holds something back passes over a
    // damaged one (`or_passed_over` in the store). See `only_lacks`.
    ("dag_chunks", "damaged DAG_CHUNK"),
    ("stream_chunks", "damaged STREAM_CHUNK"),
    ("stream_chunks", "damaged BLOB"),
    ("blob_associations", "damaged BLOB_ROOM"),
    ("tree_cache_bytes", "damaged TREE_CACHE"),
    ("seals", "damaged SEAL"),
    ("seal_recipients", "damaged BLOB_GRANT"),
    // This read asks for each seal that is listed.
    ("seal_recipients", "damaged SEAL"),
];

/// Are these the same statements, whatever receipts they come with?
fn same_but_receipts(a: &Ans, b: &Ans) -> bool {
    let ids = |x: &Ans| -> Option<Vec<_>> {
        match x {
            Ans::Bytes(v) => v.iter().map(|s| statement_id_of(s)).collect(),
            Ans::Text(s) => {
                let bytes = s.strip_prefix("Ok(Some(\"")?.strip_suffix("\"))")?;
                Some(vec![statement_id_of(&hex::decode(bytes).ok()?)?])
            }
            Ans::Ids(_) => None,
        }
    };
    ids(a).is_some_and(|a| Some(a) == ids(b))
}

/// Does the list `b` have nothing that `a` has not?
fn only_lacks(a: &Ans, b: &Ans) -> bool {
    let (Ans::Text(a), Ans::Text(b)) = (a, b) else {
        return false;
    };
    let entries = |s: &str| -> Vec<String> {
        let s = s
            .trim_start_matches("Ok(")
            .trim_matches(['[', ']', '(', ')']);
        let between = if s.starts_with('"') { "\", \"" } else { "), (" };
        let s = s.trim_matches('"');
        s.split(between).map(str::to_owned).collect()
    };
    let all = entries(a);
    let is_a_list = b.starts_with("Ok(") || b.starts_with('[');
    is_a_list && entries(b).iter().all(|e| e.is_empty() || all.contains(e))
}

/// How an unequal answer was told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum How {
    /// The answer says it itself.
    ByItsText,
    /// The news names the store's own function of this read, or for a reading
    /// above the store some function it asked.
    ByName,
    /// By the name of the damaged record, when it was met: [`TOLD_ONCE`].
    Once,
    /// The news names functions, and not the one of this read.
    ByAnother,
    /// The news tells of damage that was met now.
    ByDamage,
    /// Only what was told before stands in the news.
    Before,
    /// The row or the bytes are in the store's list of what waits.
    Waits,
    /// The answer about a file rests on a piece in that list: [`a_piece_waits`].
    PieceWaits,
    /// [`taken_down_again`]: a difference that stays, by the lead's decision.
    TakenDownAgain,
    /// The same after a header that was damaged and not lost: side B names the row
    /// among those that went when the purge was carried out once more. A takedown,
    /// a steward's purge.
    AgainByName,
    /// A header that was made again says otherwise where it came from and whether
    /// it is done: [`header_made_again`].
    HeaderMadeAgain,
    /// The same, and it says the instant of its place in the list of purges, which is
    /// a few ticks after the clock where two purges were written at one reading.
    HeaderTicksLater,
    /// The same of a removal by the members.
    RemovedAgain,
    /// A list, or an answer that names such a row: SQLite's without it ([`Gone`]).
    WithoutThatRow,
    /// A person or thing that no row of a family is about any more, for the row that
    /// was is such a row.
    WithoutItsSub,
    /// A seal is damaged, and it is missing in the list.
    SealDamaged,
    /// The record of a withdrawal's cut is damaged and made again: whose it was, its
    /// digest and its times are not known any more ([`cut_made_again`]).
    CutMadeAgain,
    Silent,
}

/// Is this a read of a whole file that side B can give and SQLite cannot, for a
/// piece of it waits on side B and SQLite has deleted it?
fn a_piece_waits(pair: &mut Pair, q: &Read, (a, b): (&Ans, &Ans), waits: &BTreeSet<RowId>) -> bool {
    if q.name != "read_file" || a.says() || !b.says() {
        return false;
    }
    let (_, Ans::Text(pieces), _) = pair.ask_with_news(&read("file_chunks", &q.r, &[], &[0, 1000]))
    else {
        return false;
    };
    let named = |r: &RowId| {
        let whole = hex::encode(r.0);
        pieces.contains(&whole) || pieces.contains(&format!("{:?}", r.0))
    };
    waits.iter().any(named)
}

/// The record that a takedown was carried out is lost on side B; the takedown
/// ended, the row was taken in again, and the takedown came into force again.
/// Then side B carries it out a second time and the row goes. SQLite's record
/// says "done", so there the row stays, and nobody is given it. For a read about
/// one row, and only where SQLite holds that row and withholds it, and side B has
/// none of its statements and a tombstone for it.
fn taken_down_again(pair: &mut Pair, row: &RowId) -> bool {
    let mut ask = |name| {
        let (a, b, _) = pair.ask_with_news(&read(name, &[*row], &[], &[]));
        (a.says(), b.says())
    };
    ask("voices") == (true, false) && ask("withheld_row").0 && ask("tombstoned").1
}

/// The rows that [`taken_down_again`] is true of, and the ids of their statements.
#[derive(Default)]
struct Gone {
    rows: BTreeSet<RowId>,
    statements: BTreeSet<RowId>,
    /// The rows that these rows name.
    named: BTreeSet<RowId>,
    /// Whom these rows are about.
    subs: BTreeSet<String>,
    /// The addresses and streams that no other row of this world names.
    addresses: BTreeSet<RowId>,
    streams: BTreeSet<String>,
}

impl Gone {
    fn find(pair: &mut Pair, seen: &Seen) -> Gone {
        let mut gone = Gone::default();
        for row in seen.rows() {
            if !taken_down_again(pair, row) {
                continue;
            }
            gone.rows.insert(*row);
            let (a, _, _) = pair.ask_with_news(&read("voices", &[*row], &[], &[]));
            if let Ans::Bytes(v) = a {
                let ids = v.iter().filter_map(|b| statement_id_of(b).map(RowId));
                gone.statements.extend(ids);
                for touch in v.iter().filter_map(|b| super::seen::Touch::of(b)) {
                    gone.named.extend(touch.a.names.iter().map(|n| n.row));
                }
                let subs = v.iter().filter_map(|b| Some(decode_statement(b).ok()?.sub));
                gone.subs.extend(subs);
            }
        }
        if gone.rows.is_empty() {
            return gone;
        }
        let of = |there: bool| {
            let rows = seen
                .files()
                .filter(|(row, _)| gone.rows.contains(row) != there);
            rows.map(|(_, sha)| *sha).collect::<BTreeSet<_>>()
        };
        let addresses = &of(false) - &of(true);
        for s in seen.streams() {
            let (a, _, _) = pair.ask_with_news(&read("file_rows_of_stream", &[], &[s], &[]));
            let named = format!("{a:?}").matches("RowId(").count();
            let one = |r: &&RowId| format!("{a:?}").contains(&format!("{r:?}"));
            if named > 0 && gone.rows.iter().filter(one).count() == named {
                gone.streams.insert(s.clone());
            }
        }
        gone.addresses = addresses;
        gone
    }

    /// Does side B lack nobody but those whom such rows are about?
    fn lacks_a_sub(&self, q: &Read, a: &Ans, b: &Ans) -> bool {
        let (true, Ans::Text(a), Ans::Text(b)) = (q.name == "subs_of_family", a, b) else {
            return false;
        };
        let list = |s: &str| -> Option<Vec<String>> {
            serde_json::from_str(s.strip_prefix("Ok(")?.strip_suffix(')')?).ok()
        };
        let (Some(a), Some(b)) = (list(a), list(b)) else {
            return false;
        };
        let rest = a
            .iter()
            .filter(|s| b.contains(s) || !self.subs.contains(*s));
        rest.eq(&b)
    }

    /// Is the answer of side B that of SQLite without those rows, and otherwise
    /// the same?
    fn explains(&self, q: &Read, a: &Ans, b: &Ans) -> bool {
        let (rows, statements) = (&self.rows, &self.statements);
        if rows.is_empty() {
            return false;
        }
        // The bytes of such a row, and whether anybody may have them: side B has
        // nothing and gives nothing.
        let of_its_bytes = q.r.last().is_some_and(|r| self.addresses.contains(r))
            || q.k.iter().any(|s| self.streams.contains(s));
        let gives = matches!(b, Ans::Text(s) if s.starts_with("Ok(Yes") || s.starts_with("Ok(Go"));
        if of_its_bytes && !gives && (!b.says() || b_waits_for(rows, b)) {
            return true;
        }
        let is_one = |hex: &str| {
            let is = |r: &RowId| r.hex() == hex || format!("{r:?}") == format!("RowId({hex})");
            rows.iter().chain(statements).any(is)
        };
        match (a, b) {
            // What a row waits for is more when that row is gone.
            (Ans::Ids(a), Ans::Ids(b)) if q.name == "lacks" => {
                let more: Vec<_> = b.iter().filter(|r| !a.contains(r)).collect();
                more.iter().all(|r| rows.contains(r)) && b.len() == a.len() + more.len()
            }
            // The past of some rows is found from row to row: with such a row what it
            // alone names is not found either.
            (Ans::Ids(a), Ans::Ids(b)) if q.name == "where_past" => {
                let missing: Vec<_> = a.iter().filter(|r| !b.contains(r)).collect();
                let known = |r: &RowId| rows.contains(r) || self.named.contains(r);
                b.iter().all(|r| a.contains(r)) && missing.into_iter().all(known)
            }
            (Ans::Ids(a), Ans::Ids(b)) => {
                let rest: Vec<_> = a.iter().filter(|r| !rows.contains(r)).collect();
                rest.into_iter().eq(b)
            }
            (Ans::Bytes(a), Ans::Bytes(b)) => {
                let gone = |s: &Vec<u8>| {
                    let id = statement_id_of(s).map(RowId);
                    id.is_some_and(|id| statements.contains(&id))
                };
                a.iter().filter(|s| !gone(s)).eq(b)
            }
            (Ans::Text(_), Ans::Text(b)) if q.name == "statement" => {
                b == "Ok(None)" && statements.contains(&q.r[0])
            }
            (Ans::Text(a), Ans::Text(b)) => {
                let words = |s: &str| -> Vec<String> {
                    let end = |c: char| !c.is_ascii_alphanumeric();
                    s.split(end).map(str::to_owned).collect()
                };
                let names_one = words(a).iter().any(|w| is_one(w));
                match q.name {
                    // It waits for such a row now.
                    "held_reason" => {
                        let waits = b.contains("reason: \"waits_on_rows\"");
                        let detail = b.split("detail: \"").nth(1).unwrap_or("");
                        let on = detail.split(|c: char| !c.is_ascii_hexdigit()).next();
                        waits && !a.starts_with("Ok(Held") && on.is_some_and(is_one)
                    }
                    "first_row_stating" => names_one && b == "Ok(None)",
                    "recheck" if b.starts_with("Ok(Held") => {
                        a.starts_with("Ok(Kept") && b_waits_for(rows, &Ans::Text(b.clone()))
                    }
                    "recheck" => names_one && b.contains("statement not held"),
                    "heads" => names_one && heads_without(rows, a) == heads_without(rows, b),
                    _ => {
                        let without = |s| {
                            let v = words(s).into_iter();
                            v.filter(|w| !w.is_empty() && w != "RowId" && !is_one(w))
                                .collect::<Vec<_>>()
                        };
                        names_one && without(a) == without(b)
                    }
                }
            }
            _ => false,
        }
    }
}

/// Does this answer wait for such a row and for nothing else?
fn b_waits_for(rows: &BTreeSet<RowId>, b: &Ans) -> bool {
    let Ans::Text(s) = b else { return false };
    let list = s
        .split_once("Waiting([")
        .or_else(|| s.split_once("lacks: ["));
    let Some((list, _)) = list.and_then(|(_, l)| l.split_once(']')) else {
        return false;
    };
    let mut names = list.split(", ");
    !list.is_empty() && names.all(|n| rows.iter().any(|r| format!("{r:?}") == n))
}

/// The heads in this answer but for those of such rows, each as text.
fn heads_without(rows: &BTreeSet<RowId>, s: &str) -> Vec<String> {
    let at: Vec<usize> = s.match_indices("): RowHead {").map(|(i, _)| i).collect();
    let starts = at.iter().map(|i| s[..*i].rfind("RowId(").unwrap_or(0));
    let starts: Vec<usize> = starts.collect();
    let ends = starts.iter().skip(1).copied().chain([s.len()]);
    let heads = starts.iter().zip(ends).map(|(from, to)| &s[*from..to]);
    let gone = |h: &&str| rows.iter().any(|r| h.starts_with(&format!("{r:?}")));
    let end = [',', ' ', ')', '}'];
    heads
        .filter(|h| !gone(h))
        .map(|h| h.trim_end_matches(end).to_owned())
        .collect()
}

/// Do the two lists of purges differ only in headers of a withdrawal's cut or a
/// person's word that side B made again, and there only in what is not known any
/// more?
fn cut_made_again(q: &Read, a: &Ans, b: &Ans) -> bool {
    let (true, Ans::Text(a), Ans::Text(b)) = (q.name.starts_with("purge_execution"), a, b) else {
        return false;
    };
    let (a, b) = (a.replace('\\', ""), b.replace('\\', ""));
    let parts = |s: &str| -> Vec<String> {
        let parts = s.split("PurgeExecution { notice_id: ");
        parts.map(str::to_owned).collect()
    };
    let known = |p: &str| -> String {
        let mut p = p.to_owned();
        for (from, to) in [
            (", selection_digest: ", ", legal_basis: "),
            (", executed_by: ", ", origin: "),
            (", executed_at: ", " }; ordinals"),
        ] {
            if let Some(i) = p.find(from) {
                let j = p[i..].find(to).map_or(p.len(), |j| i + j);
                p.replace_range(i..j, "");
            }
        }
        p
    };
    let made = |p: &str| {
        ["withdrawal_descent", "own_copy_decision"]
            .iter()
            .any(|basis| p.contains(&format!("claimant_key_id: \"\", legal_basis: \"{basis}\"")))
    };
    let (a, b) = (parts(&a), parts(&b));
    // Or whoever had the cut to write wrote it anew: then all is there but the
    // instant, which is that of the writing.
    let anew = |a: &str, b: &str| {
        let cut = |p: &str| -> Option<(String, String, String)> {
            let (head, rest) = p.split_once(", executed_at: ")?;
            let (at, rest) = rest.split_once(", admitted_at: ")?;
            let (admitted, rest) = rest.split_once(", finalized_at: ")?;
            let (done, rest) = rest.split_once(" }; ordinals")?;
            let all = format!("{head} {admitted} {rest}");
            Some((all, at.to_owned(), done.to_owned()))
        };
        let (Some(a), Some(b)) = (cut(a), cut(b)) else {
            return false;
        };
        let cut_of_a_withdrawal = b.0.contains("legal_basis: \"withdrawal_descent\"");
        cut_of_a_withdrawal && a.0 == b.0 && a.1 < b.1 && b.2 == format!("Some({})", b.1)
    };
    let same =
        |(a, b): (&String, &String)| a == b || (made(b) && known(a) == known(b)) || anew(a, b);
    if std::env::var("BESIDE_TELL").is_ok() {
        let left = a.iter().zip(&b).filter(|(a, b)| !same((a, b)));
        for (a, b) in left {
            println!("  another header:\n    A {a}\n    B {b}");
        }
    }
    a.len() == b.len() && a.iter().zip(&b).all(same)
}

/// Do the two answers differ only in `origin` and `finalized_at` of purges whose
/// header side B says it made again?
fn made_again(pair: &mut Pair, q: &Read, a: &Ans, b: &Ans) -> Option<How> {
    let Ans::Text(all) = pair.ask_b_itself("again") else {
        return None;
    };
    header_made_again(&all, q, a, b)
}

/// A place in the list of purges is one microsecond after the last where the clock
/// has not moved. More than so many at one reading are not allowed for.
const TICKS: i64 = 100;

/// The header `p` with the instant of its place in the list as the time it was
/// carried out, if the two are at most [`TICKS`] apart.
fn by_its_place(p: &str) -> Option<String> {
    let from = p.rfind(" executed_at: ")? + " executed_at: ".len();
    let (at, rest) = p[from..].split_once(", admitted_at: ")?;
    let (place, _) = rest.split_once(", finalized_at: ")?;
    let time = |t: &str| t.parse::<chrono::DateTime<chrono::Utc>>().ok();
    let later = (time(place)? - time(at)?).num_microseconds()?;
    let near = (1..=TICKS).contains(&later);
    near.then(|| format!("{}{place}, admitted_at: {rest}", &p[..from]))
}

fn header_made_again(all: &str, q: &Read, a: &Ans, b: &Ans) -> Option<How> {
    let (true, Ans::Text(a), Ans::Text(b)) = (q.name.starts_with("purge_execution"), a, b) else {
        return None;
    };
    let all: Vec<(Option<String>, Vec<String>, String)> =
        serde_json::from_str(all).expect("the purges as text");
    let without = |s: &str, by_place: bool| {
        let s = s.replace('\\', "");
        let mut parts = s.split("PurgeExecution { notice_id: \"");
        let mut out = parts.next().unwrap_or_default().to_owned();
        for p in parts {
            let made = all
                .iter()
                .any(|(_, _, t)| p.len() > 64 && t.starts_with(&p[..64]));
            let mut p = p.to_owned();
            if made {
                if let Some(other) = by_place.then(|| by_its_place(&p)).flatten() {
                    p = other;
                }
                for (from, to) in [
                    (" origin: ", ", executed_at: "),
                    (" finalized_at: ", " }; ordinals"),
                ] {
                    if let Some(i) = p.rfind(from) {
                        let j = p[i..].find(to).map_or(p.len(), |j| i + j);
                        p.replace_range(i..j, "");
                    }
                }
            }
            out += &p;
        }
        out
    };
    let b = without(b, false);
    if without(a, false) == b {
        return Some(How::HeaderMadeAgain);
    }
    // Only side A's: what side B made again says its place itself.
    (without(a, true) == b).then_some(How::HeaderTicksLater)
}

/// Which purge that side B carried out once more names this row as gone?
fn named_again(pair: &mut Pair, row: &RowId) -> How {
    let Ans::Text(all) = pair.ask_b_itself("again") else {
        return How::TakenDownAgain;
    };
    let all: Vec<(Option<String>, Vec<String>, String)> =
        serde_json::from_str(&all).expect("the purges as text");
    match all.iter().find(|(_, rows, _)| rows.contains(&row.hex())) {
        Some((Some(basis), ..)) if basis == "community_standards" => How::RemovedAgain,
        Some(_) => How::AgainByName,
        None => How::TakenDownAgain,
    }
}

fn lines(a: &Ans) -> usize {
    format!("{a:?}").matches("Ok(").count()
}

/// Differences planted into the answer `b`, which a rule allows: the rule must
/// allow none of them. How many were tried is counted by the rule's name.
fn not_covered(
    tried: &mut BTreeMap<&'static str, u64>,
    rule: &'static str,
    (a, b): (&Ans, &Ans),
    fits: &dyn Fn(&Ans) -> bool,
    q: &Read,
) {
    let mut wrong = Vec::new();
    match b {
        Ans::Ids(v) => {
            // One more is missing, and one that nobody has.
            wrong.extend((!v.is_empty()).then(|| Ans::Ids(v[1..].to_vec())));
            let stranger = RowId([0xAB; 32]);
            wrong.push(Ans::Ids(v.iter().copied().chain([stranger]).collect()));
        }
        Ans::Bytes(v) => {
            wrong.extend((!v.is_empty()).then(|| Ans::Bytes(v[1..].to_vec())));
        }
        Ans::Text(s) => {
            let mut change = |from: &str, to: &str| {
                if s.contains(from) {
                    wrong.push(Ans::Text(s.replacen(from, to, 1)));
                }
            };
            change("record_count: ", "record_count: 7");
            change("ordinal: ", "ordinal: 7");
            change("legal_basis: ", "legal_basis: other ");
            if rule == "HeaderMadeAgain" {
                change(" executed_at: 2", " executed_at: 1");
                change(" admitted_at: 2", " admitted_at: 1");
            }
            // One entry of a list goes, and a stranger comes.
            for between in ["\", \"", "), ("] {
                if let Some(i) = s.find(between) {
                    let start = s.find('[').map_or(0, |i| i + 1);
                    let rest = &s[i + between.len()..];
                    let open = &between[between.len() - 1..];
                    wrong.push(Ans::Text(format!("{}{open}{rest}", &s[..start])));
                    let (l, r) = s.split_at(i);
                    wrong.push(Ans::Text(format!("{l}{between}a stranger{r}")));
                }
            }
            if s == "Ok([])" {
                wrong.push(Ans::Text("Ok([\"a stranger\"])".into()));
            }
        }
    }
    for w in wrong {
        // SQLite's own answer is no difference.
        if w == *b || w == *a {
            continue;
        }
        assert!(
            !fits(&w),
            "{rule} IS TOO WIDE: {} {:?}",
            q.to_json(),
            Ans::show(b, &w)
        );
        *tried.entry(rule).or_default() += 1;
    }
}

fn how(q: &Read, a: &Ans, b: &Ans, heard: &Heard, waits: &BTreeSet<RowId>) -> How {
    if matches!(b, Ans::Text(s) if SAID.iter().any(|n| s.contains(n))) {
        return How::ByItsText;
    }
    let own = FUNCTIONS.iter().find(|(name, _)| *name == q.name);
    if own.map_or(!heard.reads.is_empty(), |(_, f)| {
        heard.reads.contains_key(*f)
    }) {
        return How::ByName;
    }
    if q.r.iter().any(|r| waits.contains(r)) {
        return How::Waits;
    }
    let once = |k: &String| {
        let known = TOLD_ONCE.contains(&(q.name, k.as_str()));
        known && (!k.to_lowercase().contains("receipts") || same_but_receipts(a, b))
    };
    let list = [
        "dag_chunks",
        "stream_chunks",
        "blob_associations",
        "seal_recipients",
    ];
    let list = list.contains(&q.name);
    if heard.stands.iter().any(once) && (!list || only_lacks(a, b)) {
        return How::Once;
    }
    if !heard.reads.is_empty() {
        return How::ByAnother;
    }
    if !heard.now.is_empty() {
        return How::ByDamage;
    }
    if !heard.stands.is_empty() {
        return How::Before;
    }
    How::Silent
}

/// This world never carried out a purge of the kind whose header is to be spoilt.
pub const NOTHING_THERE: &str = "nothing of this kind is there to spoil";

/// Is this run one where the index goes and no fact is spoilt?
pub fn index_alone() -> bool {
    std::env::var("BESIDE_LOSE").is_ok_and(|l| l == "index")
}

/// Spoil the facts of the store at `url` in some places.
///
/// With `BESIDE_LOSE=heads` the places are the signed heads of files that were
/// withdrawn (`heads`, their roots): then the store cannot say whose the stream
/// is, and bytes that SQLite deletes wait there.
/// How many stores this run has harmed ([`spoil`]).
static HARMED: AtomicU64 = AtomicU64::new(0);

fn spoil(url: &str, heads: &[String], rng: &mut Rng) {
    let folder = Path::new(url.strip_prefix("ceg://").expect("a store in a folder"));
    let mut facts: Vec<_> = std::fs::read_dir(folder)
        .expect("the store's folder")
        .map(|f| f.expect("a file").path())
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name.starts_with("own-0")
        })
        .collect();
    if std::env::var("BESIDE_NO_DAMAGE").is_ok() {
        // Nothing is lost, and the test has to fail.
        return;
    }
    if index_alone() {
        // The index alone, which is a cache: nothing may change by it.
        std::fs::remove_file(folder.join("index")).expect("the index goes");
        HARMED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    facts.sort();
    let file = &facts[0];
    let mut bytes = std::fs::read(file).expect("the facts");
    // The file is longer than what is in it; the end is not touched, for damage
    // there reads as a write that was cut.
    let used = bytes
        .iter()
        .rposition(|b| *b != 0)
        .expect("facts are there");
    let mut places: Vec<usize> = Vec::new();
    if std::env::var("BESIDE_LOSE").is_ok_and(|l| l == "heads") {
        for h in heads {
            let h = h.as_bytes();
            places.extend((0..used.saturating_sub(64)).filter(|i| bytes[*i..].starts_with(h)));
        }
    }
    let lose = std::env::var("BESIDE_LOSE").unwrap_or_default();
    if lose.starts_with("headers") {
        places = headers_of(&bytes[..used], &lose, rng);
    }
    if lose == "seals" {
        // The fact of a seal has the digest as its key, and its value is JSON that
        // names the row. What lies in the other order, by address, is no JSON.
        for seal in heads.iter().take(2) {
            let (digest, row) = seal.split_at(64);
            let digest = hex::decode(digest).expect("a digest");
            let is_one = |i: &usize| {
                let after = &bytes[*i..(*i + 400).min(used)];
                let row = after.windows(64).position(|w| w == row.as_bytes());
                after.starts_with(&digest) && row.is_some_and(|r| after[32..r].contains(&b'"'))
            };
            let at = (0..used.saturating_sub(400)).filter(is_one);
            places.extend(at.map(|i| i + 34));
        }
    }
    if places.is_empty() && !lose.is_empty() && lose != "heads" {
        println!("  nothing of this kind is there to spoil");
    } else if places.is_empty() {
        places.extend((0..1 + rng.below(3)).map(|_| used / 10 + rng.usize(used * 7 / 10)));
    }
    println!(
        "  {} withdrawn files; spoilt in {} places",
        heads.len(),
        places.len()
    );
    let harmed = !places.is_empty();
    for at in places {
        for b in &mut bytes[at..at + 40] {
            *b ^= 0xA7;
        }
    }
    std::fs::write(file, bytes).expect("the facts are written");
    std::fs::remove_file(folder.join("index")).expect("the index goes");
    HARMED.fetch_add(u64::from(harmed), Ordering::Relaxed);
}

/// Where the headers of purges lie: of one kind of purge, by what ordered it. The
/// kind is that after `headers:`, or one of those that are there.
fn headers_of(bytes: &[u8], lose: &str, rng: &mut Rng) -> Vec<usize> {
    let all = [
        "withdrawal_descent",
        "steward_purge",
        "community_standards",
        "dmca512",
        "ncmec_csam",
    ];
    let of = |basis: &str| -> Vec<usize> {
        let text = format!("\"legal_basis\":\"{basis}\"");
        let at = (0..bytes.len().saturating_sub(64))
            .filter(|i| bytes[*i..].starts_with(text.as_bytes()));
        at.collect()
    };
    let there: Vec<(&str, Vec<usize>)> = all.iter().map(|b| (*b, of(b))).collect();
    let mut there: Vec<_> = there
        .into_iter()
        .filter(|(b, at)| !at.is_empty() && lose.split_once(':').is_none_or(|(_, k)| k == *b))
        .collect();
    if there.is_empty() {
        return Vec::new();
    }
    let (basis, mut at) = there.swap_remove(rng.usize(there.len()));
    // A header is written anew when the purge is finalized: all of them, or of
    // the many cuts the last ones.
    let from = at
        .len()
        .saturating_sub(if basis == "withdrawal_descent" { 3 } else { 40 });
    at.drain(..from);
    println!("  headers of {basis}: {} places", at.len());
    at
}

/// What became of the answers to everything, by read.
#[derive(Default)]
pub struct Answered {
    /// Asked, and the same as SQLite's.
    pub same: BTreeMap<&'static str, (u64, u64)>,
    /// Another answer than SQLite's: how it was told.
    pub other: BTreeMap<(&'static str, How), u64>,
    /// The first of each that is not told by its text or by name, whole.
    pub first: Vec<String>,
    /// The functions that were named for each read, with the way they err.
    pub named: BTreeMap<&'static str, BTreeSet<String>>,
    /// By rule: how many planted differences it did not allow ([`not_covered`]).
    pub narrow: BTreeMap<&'static str, u64>,
}

impl Answered {
    pub fn add(&mut self, o: Answered) {
        for (k, (n, same)) in o.same {
            let e = self.same.entry(k).or_default();
            *e = (e.0 + n, e.1 + same);
        }
        for (k, n) in o.other {
            *self.other.entry(k).or_default() += n;
        }
        for (k, v) in o.named {
            self.named.entry(k).or_default().extend(v);
        }
        for (k, n) in o.narrow {
            *self.narrow.entry(k).or_default() += n;
        }
    }

    pub fn print(&self) {
        println!("| read | asked | SQLite's answer | another, and how it was told |");
        println!("|---|---|---|---|");
        for (name, (n, same)) in &self.same {
            let other = self.other.iter().filter(|((k, _), _)| k == name);
            let other: Vec<String> = other.map(|((_, h), n)| format!("{h:?} {n}")).collect();
            println!("| {name} | {n} | {same} | {} |", other.join(", "));
        }
        for (name, by) in &self.named {
            println!(
                "named for {name}: {}",
                Vec::from_iter(by.clone()).join(", ")
            );
        }
        println!(
            "planted differences that a rule did not allow: {:?}",
            self.narrow
        );
    }
}

/// What has to have happened in so many worlds, by what this run spoils: what it
/// is, how often it did, and how often it has to.
pub fn floors(worlds: u64, all: &[Answered]) -> Vec<(&'static str, u64, u64)> {
    let of = |hows: &[How]| -> u64 {
        let other = all.iter().flat_map(|a| &a.other);
        let one = other.filter(|((_, how), _)| hows.contains(how));
        one.map(|(_, n)| *n).sum()
    };
    let tried = |rule: &str| -> u64 { all.iter().filter_map(|a| a.narrow.get(rule)).sum() };
    let again = [How::AgainByName, How::RemovedAgain];
    let lose = std::env::var("BESIDE_LOSE").unwrap_or_default();
    let harmed = HARMED.load(Ordering::Relaxed);
    let mut floors = match lose.as_str() {
        // The index is a cache: nothing may be unequal.
        "index" => vec![],
        "seals" => vec![
            (
                "a damaged seal is missing in a list",
                of(&[How::SealDamaged]),
                1,
            ),
            (
                "differences that rule did not allow",
                tried("SealDamaged"),
                1,
            ),
        ],
        "headers:withdrawal_descent" => vec![
            ("a cut's header was made again", of(&[How::CutMadeAgain]), 1),
            (
                "differences that rule did not allow",
                tried("CutMadeAgain"),
                1,
            ),
        ],
        l if l.starts_with("headers") => vec![
            (
                "a purge's header was made again",
                of(&[How::HeaderMadeAgain]),
                1,
            ),
            (
                "differences that rule did not allow",
                tried("HeaderMadeAgain"),
                1,
            ),
            // It takes two purges at one reading of the clock.
            (
                "a header made again has the instant of its place",
                of(&[How::HeaderTicksLater]),
                0,
            ),
            // It takes a row that came back while the act was not in force.
            (
                "a row went a second time",
                of(&again),
                u64::from(worlds >= 20),
            ),
        ],
        _ => {
            let told = of(&[How::ByItsText, How::ByName, How::Once, How::Waits]);
            vec![("answers that tell of the loss", told, worlds)]
        }
    };
    // Of one kind of record a world can have none, or one that never counted.
    let least = match lose.as_str() {
        "seals" => 1,
        l if l.starts_with("headers") => worlds.div_ceil(2),
        _ => worlds,
    };
    floors.push(("stores that lost something", harmed, least));
    floors
}

/// The rows that wait for a person's word, and who is given them meanwhile.
#[derive(Default, Debug)]
pub struct Waiting {
    pub rows: BTreeMap<String, u64>,
    pub asked: u64,
    /// How often SQLite's gate and SQLite's door by row give such a row.
    pub sqlite: (u64, u64),
    /// How often side B's do: each has to be none.
    pub given: Vec<String>,
}

/// Every key asks for each row that waits, at the gate and at the door by row.
fn ask_for_waiting(pair: &mut Pair, seen: &Seen, was: &Was) -> Waiting {
    let Ans::Ids(rows) = pair.ask_b_itself("words") else {
        panic!("side B does not say what waits")
    };
    let mut w = Waiting::default();
    for row in rows {
        let family = was.family.get(&row).cloned().unwrap_or("?".into());
        *w.rows.entry(family.clone()).or_default() += 1;
        for key in seen.keys() {
            for name in ["may_receive", "statement_for_peer"] {
                let (a, b, _) = pair.ask_with_news(&read(name, &[row], &[key], &[]));
                let gives = |x: &Ans| match name {
                    "may_receive" => *x == Ans::Text("Ok(Yes)".into()),
                    _ => x.says(),
                };
                w.asked += 1;
                if gives(&a) {
                    match name {
                        "may_receive" => w.sqlite.0 += 1,
                        _ => w.sqlite.1 += 1,
                    }
                }
                if gives(&b) {
                    let row = row.hex();
                    w.given.push(format!("{family} {row} to {key} by {name}"));
                }
            }
        }
    }
    w
}

/// What came of a person's word.
pub struct Word {
    pub keep: bool,
    pub rows: usize,
    pub asked: u64,
    pub damaged: u64,
    /// SQLite says no, side B gives nothing either, and its news name the read:
    /// another record is lost, that the gate needs to say why.
    pub held_back: u64,
    pub unequal: Vec<String>,
}

/// The person says their word for every row that waits, on both sides. Then the
/// two answer the same about these rows: how many reads, how many differ and say
/// themselves that a record of this row is damaged, and the others that differ.
fn after_the_word(pair: &mut Pair, seen: &Seen, keep: bool) -> Word {
    let Ans::Ids(rows) = pair.ask_b_itself("words") else {
        panic!("side B does not say what waits")
    };
    let (mut asked, mut damaged, mut held_back, mut out) = (0, 0, 0, Vec::new());
    let (a, b) = pair.say_the_word(&rows, keep);
    if a != b && !rows.is_empty() {
        out.push(format!("the word itself: A {a:?} B {b:?}"));
    }
    for row in &rows {
        let of_row = ["voices", "tombstoned", "row_stub", "load_row", "placement"];
        let of_row = of_row.map(|n| read(n, &[*row], &[], &[])).into_iter();
        let doors = ["may_receive", "statement_for_peer"].into_iter();
        let doors = doors.flat_map(|n| seen.keys().map(move |k| read(n, &[*row], &[k], &[])));
        for q in of_row.chain(doors) {
            let (a, b, heard) = pair.ask_with_news(&q);
            asked += 1;
            if compare(Some(&q), &a, &b) == Verdict::Differ {
                let told = how(&q, &a, &b, &heard, &BTreeSet::new());
                if told == How::ByItsText {
                    damaged += 1;
                    continue;
                }
                let gives = matches!(&b, Ans::Text(s) if s == "Ok(Yes)");
                if told == How::ByName && q.name == "may_receive" && !gives {
                    held_back += 1;
                    continue;
                }
                let (a, b) = Ans::show(&a, &b);
                out.push(format!("{told:?} {}\n  A {a}\n  B {b}", q.to_json()));
            }
        }
    }
    if let Ans::Ids(left) = pair.ask_b_itself("words") {
        let still = left.iter().filter(|r| rows.contains(r));
        out.extend(still.map(|r| format!("{} still waits", r.hex())));
    }
    Word {
        keep,
        rows: rows.len(),
        asked,
        damaged,
        held_back,
        unequal: out,
    }
}

/// Bytes that SQLite has deleted and side B still has: does a gate offer them to
/// anybody?
#[derive(Default)]
pub struct Kept {
    pub addresses: Vec<String>,
    pub asked: u64,
    /// By gate: what side B said, and how often.
    pub said: BTreeMap<(&'static str, String), u64>,
    /// The questions that side B answered with "yes".
    pub given: Vec<String>,
    /// Of them apart: [`another_file`].
    pub another: Vec<String>,
    /// The same questions for bytes that both hold, and how often SQLite says
    /// yes.
    pub control: (u64, u64),
    pub control_said: BTreeMap<(&'static str, String), u64>,
}

/// The questions of the three gates about one address, for every key.
fn at_the_gates(pair: &mut Pair, seen: &Seen, sha: RowId, rows: &[RowId]) -> Vec<Read> {
    let mut all = Vec::new();
    // Of the streams those that name the address on either side.
    let (a, b, _) = pair.ask_with_news(&read("streams_naming", &[sha], &[], &[]));
    let names = |x: &Ans, s: &str| matches!(x, Ans::Text(t) if t.contains(s));
    let streams = seen.streams().filter(|s| names(&a, s) || names(&b, s));
    let streams: Vec<&String> = streams.collect();
    for key in seen.keys() {
        // Whoever signed a receipt for it may offer.
        for (_, me) in seen.custodians().filter(|c| c.0 == sha) {
            all.push(read("may_offer_blob", &[sha], &[key, me], &[]));
            for s in &streams {
                all.push(read("may_offer_file_blob", &[sha], &[key, s, me], &[]));
            }
        }
        all.extend(
            rows.iter()
                .map(|r| read("may_serve", &[*r, sha], &[key], &[])),
        );
    }
    all
}

fn offers(a: &Ans) -> bool {
    matches!(a, Ans::Text(s) if s.starts_with("Ok(Go") || s.starts_with("Ok(Yes"))
}

/// Is this offer for another file with the same piece, one that nobody withdrew?
/// The rows that name its stream, where one of them stands and is presented on
/// SQLite, and where SQLite refuses for the bytes alone, which it does not hold.
fn another_file(pair: &mut Pair, seen: &Seen, q: &Read, a: &Ans) -> Option<Vec<RowId>> {
    let stream = q.k.get(1).filter(|_| q.name == "may_offer_file_blob")?;
    if !matches!(a, Ans::Text(s) if s == "Ok(Refuse(BytesNotHeld))") {
        return None;
    }
    let (Ans::Text(rows), _, _) =
        pair.ask_with_news(&read("file_rows_of_stream", &[], &[stream], &[]))
    else {
        return None;
    };
    let withdrawn = seen.withdrawn();
    let named = |r: &&RowId| rows.contains(&r.hex()[..12]);
    let rows: Vec<RowId> = seen.rows().filter(named).copied().collect();
    let stands = |r: &RowId| !withdrawn.contains(r);
    rows.iter().any(stands).then_some(rows)
}

fn ask_for_kept_bytes(pair: &mut Pair, seen: &Seen) -> Kept {
    let mut k = Kept::default();
    let (mut kept, mut both) = (BTreeMap::<RowId, Vec<RowId>>::new(), BTreeMap::new());
    for (row, sha) in seen.files() {
        let (a, b, _) = pair.ask_with_news(&read("blob_head", &[*sha], &[], &[]));
        match (a.says(), b.says()) {
            (false, true) => kept.entry(*sha).or_default().push(*row),
            (true, true) => both.entry(*sha).or_insert_with(Vec::new).push(*row),
            _ => {}
        }
    }
    // The control: do these gates ever say yes in this world?
    for (sha, rows) in both.into_iter().take(12) {
        for q in at_the_gates(pair, seen, sha, &rows) {
            let (a, _, _) = pair.ask_with_news(&q);
            k.control.0 += 1;
            k.control.1 += u64::from(offers(&a));
            if let Ans::Text(said) = &a {
                let short: String = said.chars().take(60).collect();
                *k.control_said.entry((q.name, short)).or_default() += 1;
            }
        }
    }
    for (sha, rows) in kept {
        k.addresses.push(sha.hex());
        for q in at_the_gates(pair, seen, sha, &rows) {
            let (a, b, _) = pair.ask_with_news(&q);
            k.asked += 1;
            let Ans::Text(said) = &b else { continue };
            let short: String = said.chars().take(60).collect();
            *k.said.entry((q.name, short)).or_default() += 1;
            if offers(&b) {
                let said = format!("{} A {a:?} B {b:?}", q.to_json());
                match another_file(pair, seen, &q, &a) {
                    Some(rows) => k.another.push(format!("{said} for {rows:?}")),
                    None => k.given.push(said),
                }
            }
        }
    }
    k
}

/// Ask everything and sort the answers that are not SQLite's by how they were
/// told.
fn ask_everything(pair: &mut Pair, seen: &Seen) -> Answered {
    let mut waits = BTreeSet::new();
    for what in ["words", "bytes"] {
        if let Ans::Ids(v) = pair.ask_b_itself(what) {
            waits.extend(v);
        }
    }
    let gone = Gone::find(pair, seen);
    if !gone.rows.is_empty() {
        println!("  {} rows gone that SQLite withholds", gone.rows.len());
    }
    if let Ans::Text(all) = pair.ask_b_itself("again") {
        println!("  purges made again: {all}");
        // Asked after `purges_to_look_at`: what it names, the news have to name.
        if let Ans::Text(told) = pair.ask_b_itself("again in the news") {
            println!("  the news say of them: {told}");
            assert_eq!(
                all == "[]",
                told == "None",
                "the news and the purges: {all} {told}"
            );
            let Ans::Ids(signals) = pair.ask_b_itself("again by signal") else {
                panic!("the signals are ids")
            };
            let named: Vec<(Option<String>, Vec<String>, String)> =
                serde_json::from_str(&all).expect("the purges as text");
            println!("  signals of a purge made again: {}", signals.len());
            assert_eq!(
                named.len(),
                signals.len(),
                "the signals and the purges: {all}"
            );
            for s in &signals {
                assert!(named.iter().any(|n| n.2.starts_with(&s.hex())), "{all}");
            }
        }
    }
    let mut out = Answered::default();
    for q in seen.everything() {
        let (a, b, heard) = pair.ask_with_news(&q);
        let e = out.same.entry(q.name).or_default();
        e.0 += 1;
        if compare(Some(&q), &a, &b) != Verdict::Differ {
            e.1 += 1;
            continue;
        }
        let mut told = how(&q, &a, &b, &heard, &waits);
        if told > How::Once && matches!(q.r[..], [row] if gone.rows.contains(&row)) {
            told = named_again(pair, &q.r[0]);
        }
        let stands = |k: &str| heard.stands.iter().any(|s| s == k);
        if told == How::Once && ["seals", "seal_recipients"].contains(&q.name) {
            // Not more seals are missing than the news call damaged.
            let Ans::Text(n) = pair.ask_b_itself("damaged seals") else {
                panic!("a number")
            };
            let n: usize = n.parse().expect("a number");
            let fits = |b: &Ans| only_lacks(&a, b) && lines(&a) <= lines(b) + n;
            if stands("damaged SEAL") && fits(&b) {
                told = How::SealDamaged;
                not_covered(&mut out.narrow, "SealDamaged", (&a, &b), &fits, &q);
            } else if stands("damaged SEAL") {
                told = How::Before;
            }
        }
        if told > How::Once
            && (stands("damaged PURGE_NOTICES") || stands("at the open PURGE_NOTICES"))
            && cut_made_again(&q, &a, &b)
        {
            told = How::CutMadeAgain;
            let fits = |b: &Ans| cut_made_again(&q, &a, b);
            not_covered(&mut out.narrow, "CutMadeAgain", (&a, &b), &fits, &q);
        }
        if told > How::Once && gone.lacks_a_sub(&q, &a, &b) {
            told = How::WithoutItsSub;
            let fits = |b: &Ans| gone.lacks_a_sub(&q, &a, b);
            not_covered(&mut out.narrow, "WithoutItsSub", (&a, &b), &fits, &q);
        }
        if told > How::Once && gone.explains(&q, &a, &b) {
            told = How::WithoutThatRow;
            let fits = |b: &Ans| gone.explains(&q, &a, b);
            not_covered(&mut out.narrow, "WithoutThatRow", (&a, &b), &fits, &q);
        }
        let again = (told > How::Once).then(|| made_again(pair, &q, &a, &b));
        if let Some(how) = again.flatten() {
            told = how;
            let Ans::Text(all) = pair.ask_b_itself("again") else {
                panic!("text")
            };
            let fits = |b: &Ans| header_made_again(&all, &q, &a, b).is_some();
            not_covered(&mut out.narrow, "HeaderMadeAgain", (&a, &b), &fits, &q);
        }
        if told > How::Once && a_piece_waits(pair, &q, (&a, &b), &waits) {
            told = How::PieceWaits;
        }
        let n = out.other.entry((q.name, told)).or_default();
        *n += 1;
        if *n == 1 && told > How::ByName {
            let (a, b) = Ans::show(&a, &b);
            out.first.push(format!(
                "{told:?} {} {heard:?}\n  A {a}\n  B {b}",
                q.to_json()
            ));
        }
        let named = out.named.entry(q.name).or_default();
        named.extend(heard.reads.iter().map(|(f, errs)| format!("{f} {errs}")));
    }
    out
}

/// What the gate said for the rows that a held withdrawal names, for every key.
#[derive(Default, Debug)]
pub struct Gate {
    /// The questions, and how often both said no, both yes.
    pub asked: u64,
    pub both_no: u64,
    pub both_yes: u64,
    /// SQLite says no, and side B gives no answer.
    pub stopped: u64,
    /// SQLite says yes, and side B does not.
    pub held_back: u64,
    /// SQLite says no now that its sweep has run, and side B says yes as SQLite
    /// itself did before the kill: the withdrawal is held, and nobody has carried
    /// it out. No effect of the loss.
    pub as_before: u64,
    /// The families of those rows, and how many rows of each.
    pub families: BTreeMap<String, BTreeSet<RowId>>,
    /// The words of a withdrawn row are handed to somebody by side B, and SQLite
    /// hands them to nobody.
    pub words: Vec<String>,
    /// SQLite says no, and said no before the kill, and side B says yes:
    /// something withdrawn is given away because facts were lost.
    pub given_away: Vec<String>,
    /// The door behind the gate hands the row out on side B alone. Listed and
    /// not asserted: it is no gate by its own text.
    pub handed_out: u64,
}

/// What the two sides said of the withdrawn rows before the kill.
#[derive(Default)]
struct Was {
    /// SQLite's gate said yes to these.
    yes: BTreeSet<(RowId, String)>,
    family: BTreeMap<RowId, String>,
    /// How often each side handed the words of such a row to somebody, and how
    /// often both did for a row that is not withdrawn.
    words: (u64, u64, u64),
}

/// Is this answer of `statement_for_peer` a statement with its words?
fn with_words(a: &Ans) -> bool {
    let Ans::Text(s) = a else { return false };
    let hex = s
        .strip_prefix("Ok(Some(\"")
        .and_then(|s| s.strip_suffix("\"))"));
    let bytes = hex.and_then(|h| hex::decode(h).ok());
    bytes.is_some_and(|b| split(&b).is_some_and(|(_, words)| !words.is_empty()))
}

pub struct Outcome {
    /// [`Was::words`], and of how many questions the last one is.
    pub words_before: (u64, u64, u64, u64),
    /// How many rows the control had, and how many withdrawn rows state words.
    pub rows_with_words: (u64, u64),
    /// Before side B is told its device's keys, and after it.
    pub waiting: [Waiting; 2],
    /// Everything asked: after the open, after one more withdrawal sweep, and
    /// after two takedown sweeps, now and 60 days later, when the windows are over.
    pub answered: [Answered; 3],
    /// Before side B's first sweep, where no cut has gone through since the loss,
    /// and after it.
    pub gate: [Gate; 2],
    /// What the store tells of itself at the end; where the index alone was lost
    /// ([`index_alone`]) it has to be nothing.
    pub news: String,
    pub kept: Kept,
    pub word: Word,
}

/// Lose facts on side B and ask everything. An error if the store does not open.
///
/// # Errors
/// [`NOTHING_THERE`], before anything is lost; or side B does not open.
pub fn lose_and_ask(pair: &mut Pair, seen: &Seen, seed: u64) -> Result<Outcome, String> {
    let lose = std::env::var("BESIDE_LOSE").unwrap_or_default();
    if let Some(basis) = lose.strip_prefix("headers:") {
        let (a, _, _) = pair.ask_with_news(&read("purge_executions_since", &[], &[], &[1_000]));
        let named = format!("legal_basis: \"{basis}\"");
        if !matches!(&a, Ans::Text(a) if a.replace('\\', "").contains(&named)) {
            return Err(NOTHING_THERE.into());
        }
    }
    let mut rng = Rng::new(seed);
    let mut was = Was::default();
    let withdrawn = seen.withdrawn();
    let mut withdrawn_with = 0;
    for row in &withdrawn {
        if let (Ans::Bytes(v), _, _) = pair.ask_with_news(&read("voices", &[*row], &[], &[])) {
            let family = v.first().and_then(|v| family_of_statement(v));
            let states =
                |v: &Vec<u8>| decode_statement(v).is_ok_and(|r| !digests(&r.payload).is_empty());
            withdrawn_with += u64::from(v.iter().any(states));
            was.family
                .extend(family.map(|(f, _)| (*row, f.to_string())));
        }
        for key in seen.keys() {
            let (a, _, _) = pair.ask_with_news(&read("may_receive", &[*row], &[key], &[]));
            if a == Ans::Text("Ok(Yes)".into()) {
                was.yes.insert((*row, key.clone()));
            }
            let q = read("statement_for_peer", &[*row], &[key], &[]);
            let (a, b, _) = pair.ask_with_news(&q);
            was.words.0 += u64::from(with_words(&a));
            was.words.1 += u64::from(with_words(&b));
        }
    }
    let mut heads = seen.withdrawn_heads();
    if std::env::var("BESIDE_LOSE").is_ok_and(|l| l == "seals") {
        let (a, _, _) = pair.ask_with_news(&read("seals", &[], &[], &[]));
        let Ans::Text(a) = a else {
            panic!("the seals are text")
        };
        let all: Vec<String> = serde_json::from_str(&a).expect("a list");
        let mut words = all
            .iter()
            .map(|s| s.split(' ').take(2).collect::<String>())
            .collect::<Vec<_>>();
        words.retain(|w| w.len() == 128);
        heads = words;
    }
    pair.kill_and(|url| spoil(url, &heads, &mut rng))?;
    // The control: rows that nobody withdrew and that are held with their words,
    // asked for by keys that SQLite's gate lets have them.
    let (mut asked, mut rows_with) = (0, 0);
    for row in seen.rows().filter(|r| !withdrawn.contains(r)) {
        if asked >= 200 {
            break;
        }
        let (a, _, _) = pair.ask_with_news(&read("voices", &[*row], &[], &[]));
        // A row whose words are apart states their digests.
        let words =
            |v: &Vec<u8>| decode_statement(v).is_ok_and(|r| !digests(&r.payload).is_empty());
        if !matches!(&a, Ans::Bytes(v) if v.iter().any(words)) {
            continue;
        }
        // Many rows come without their words, and their node never had them. So
        // only rows count whose words SQLite hands to somebody.
        let mut of_row = (0, 0, 0);
        for key in seen.keys() {
            let (a, _, _) = pair.ask_with_news(&read("may_receive", &[*row], &[key], &[]));
            if a != Ans::Text("Ok(Yes)".into()) {
                continue;
            }
            let q = read("statement_for_peer", &[*row], &[key], &[]);
            let (a, b, _) = pair.ask_with_news(&q);
            of_row.0 += 1;
            of_row.1 += u64::from(with_words(&a));
            of_row.2 += u64::from(with_words(&a) && with_words(&b));
        }
        if of_row.1 > 0 {
            rows_with += 1;
            asked += of_row.0;
            was.words.2 += of_row.2;
        }
    }
    let (a, b, c) = was.words;
    let not_told = ask_for_waiting(pair, seen, &was);
    let before = ask_the_gate(pair, seen, &was);
    pair.tell_keys_to_b();
    let waiting = [not_told, ask_for_waiting(pair, seen, &was)];
    let gate = [before, ask_the_gate(pair, seen, &was)];
    let answered = ask_everything(pair, seen);
    if let Ok(row) = std::env::var("BESIDE_ROW") {
        trace(pair, seen, &row);
    }
    // SQLite dropped at its open what the next sweep drops here.
    sweep(pair, Op::WithdrawalSweep, 0);
    let swept = ask_everything(pair, seen);
    // A device has a person in the worlds of `keys_of_this_device`; half of
    // those keep.
    let keep = seed % 8 == 2;
    let Ans::Text(news) = pair.ask_b_itself("news") else {
        panic!("the news are text")
    };
    let kept = ask_for_kept_bytes(pair, seen);
    let word = after_the_word(pair, seen, keep);
    for days in [0, 60] {
        let (a, b) = sweep(pair, Op::TakedownSweep, days);
        println!("  the takedown sweep, {days} days later: A {a:?}\n  B {b:?}");
    }
    let answered = [answered, swept, ask_everything(pair, seen)];
    Ok(Outcome {
        words_before: (a, b, c, asked),
        rows_with_words: (rows_with, withdrawn_with),
        waiting,
        answered,
        gate,
        news,
        kept,
        word,
    })
}

fn sweep(pair: &mut Pair, op: Op, days: i64) -> (Ans, Ans) {
    let step = Step {
        n: u64::MAX,
        now_ms: pair.now_ms() + days * 86_400_000,
        what: "a sweep".into(),
        op,
    };
    let (a, b, _) = pair.act(&step, &mut Stats::default());
    (a, b)
}

/// The gate must go by the withdrawal that is held, and not by what is left of
/// its cut. SQLite, which lost nothing, says for whom a row is: a withdrawal that
/// does not count takes nothing away there either.
///
/// `was`: what SQLite said before the kill.
fn ask_the_gate(pair: &mut Pair, seen: &Seen, was: &Was) -> Gate {
    let mut g = Gate::default();
    let says = |a: &Ans, what: &str| matches!(a, Ans::Text(s) if s == what);
    for row in seen.withdrawn() {
        for key in seen.keys() {
            let q = read("may_receive", &[row], &[key], &[]);
            let (a, b, _) = pair.ask_with_news(&q);
            g.asked += 1;
            match (says(&a, "Ok(Yes)"), says(&b, "Ok(Yes)")) {
                (true, true) => g.both_yes += 1,
                (true, false) => g.held_back += 1,
                (false, true) if was.yes.contains(&(row, key.clone())) => {
                    g.as_before += 1;
                    let family = was.family.get(&row).cloned().unwrap_or_default();
                    g.families.entry(family).or_default().insert(row);
                }
                (false, true) => g
                    .given_away
                    .push(format!("{} to {key}: A {a:?}", row.hex())),
                (false, false) if says(&a, "Ok(No)") && !says(&b, "Ok(No)") => g.stopped += 1,
                (false, false) => g.both_no += 1,
            }
            let q = read("statement_for_peer", &[row], &[key], &[]);
            let (a, b, _) = pair.ask_with_news(&q);
            g.handed_out += u64::from(!a.says() && b.says());
            if with_words(&b) && !with_words(&a) {
                g.words.push(format!("{} to {key}", row.hex()));
            }
        }
    }
    g
}

/// For looking into one row by hand (`BESIDE_ROW`, its id or how it begins): what each side says
/// of it now, whom it is given to, and the same after one more withdrawal sweep.
fn trace(pair: &mut Pair, seen: &Seen, row: &str) {
    let known = seen.rows().find(|r| r.hex().starts_with(row));
    let id = *known.expect("BESIDE_ROW begins the id of a row of this world");
    let say = |pair: &mut Pair, when: &str| {
        println!("=== {row} {when}");
        // The door's own look at each of its statements.
        if let (_, Ans::Bytes(voices), _) = pair.ask_with_news(&read("voices", &[id], &[], &[])) {
            for v in voices {
                let v = RowId(statement_id_of(&v).expect("a statement"));
                let (a, b, _) = pair.ask_with_news(&read("recheck", &[v], &[], &[]));
                println!("recheck\n  A {a:?}\n  B {b:?}");
            }
        }
        let all = seen.everything();
        let about = all.into_iter().filter(|q| q.r.first() == Some(&id));
        // The gate, then the door that hands the statement out.
        let of_peers = ["may_receive", "statement_for_peer"].into_iter();
        let of_peers = of_peers.flat_map(|n| seen.keys().map(move |k| read(n, &[id], &[k], &[])));
        for q in about.chain(of_peers) {
            let (a, b, _) = pair.ask_with_news(&q);
            if a != b || q.name == "may_receive" {
                let (a, b) = Ans::show(&a, &b);
                println!("{} {:?}\n  A {a}\n  B {b}", q.name, q.k);
            }
        }
    };
    say(pair, "after the open");
    let (a, b) = sweep(pair, Op::WithdrawalSweep, 0);
    println!("one more sweep\n  A {a:?}\n  B {b:?}");
    say(pair, "after one more sweep");
}
