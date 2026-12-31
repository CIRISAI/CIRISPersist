//! The answers of this backend beside SQLite's, on the same statements put in the same order.
//!
//! Every read of `rows.rs` is asked of both after each group of changes. What was seen to fail is said at each test.
use super::super::Failed;
use super::*;
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::receipts::with_receipts;
use crate::federation::edition2::store::HeldObject;
use crate::federation::FederationDirectory;
use crate::store::sqlite::SqliteBackend;
use crate::store::Backend;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
use ciris_verify_core::namespace_match::family_id;

const REF: &str = "urn:ietf:params:oauth:ckt:sha-256:";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// A row of `family` about `sub`, voiced by the key of `seed`, with these members in the payload.
fn row(seed: u8, family: &str, sub: &str, n: u64, members: Vec<(&str, Value)>) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    let mut p = vec![(t("asserted_at"), Value::Uint(1_000 + n))];
    p.extend(members.into_iter().map(|(k, v)| (t(k), v)));
    let family = family_id(family);
    let iss = format!("{REF}me");
    sign_row_statement(&key, &iss, sub, "scores", &family, &Value::Map(p), vec![]).expect("sign")
}

fn refs(names: &[(&str, RowId)]) -> (&'static str, Value) {
    let names = names.iter().map(|(r, id)| (t(r), row_ref(&id.0)));
    ("refs", Value::Map(names.collect()))
}

fn decoded(bytes: &[u8]) -> AdmittedRow {
    decode_statement(bytes).expect("decode")
}

fn receipt(n: u8) -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![n])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    let parts = vec![
        Value::Bytes(vec![0xa0]),
        Value::Map(vec![(Value::int(396), vdp)]),
        Value::Null,
        Value::Bytes(vec![n; 64]),
    ];
    cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

/// The two backends, and what was put into both.
struct Both {
    sqlite: SqliteBackend,
    ceg: CegBackend,
    ids: Vec<Id>,
    rows: Vec<RowId>,
    /// For each read, and each selector: how often it was asked, and how often the answer was not empty.
    asked: std::cell::RefCell<BTreeMap<String, (usize, usize)>>,
}

/// An answer that says nothing: two stores that lack the same thing agree on it.
trait Empty {
    fn says_nothing(&self) -> bool;
}

impl<T> Empty for Vec<T> {
    fn says_nothing(&self) -> bool {
        self.is_empty()
    }
}

impl<K, V> Empty for BTreeMap<K, V> {
    fn says_nothing(&self) -> bool {
        self.is_empty()
    }
}

impl<T> Empty for Option<T> {
    fn says_nothing(&self) -> bool {
        self.is_none()
    }
}

impl Both {
    async fn new() -> Self {
        let sqlite = SqliteBackend::open_in_memory().await.expect("sqlite");
        sqlite.run_migrations().await.expect("migrations");
        let ceg = CegBackend::open_in_memory().await.expect("ceg");
        let mut both = Self {
            sqlite,
            ceg,
            ids: vec![],
            rows: vec![],
            asked: Default::default(),
        };
        // what changed since a store never held anything cannot be said, there and here
        let first = decoded(&row(1, "chat:general", "S", 0, vec![]));
        both.know(first.statement_id, first.row_id);
        let dirs: [&dyn FederationDirectory; 2] = [&both.sqlite, &both.ceg];
        for d in dirs {
            let empty = d.edition2_generation().await.expect("read").expect("one");
            let none = d.edition2_changed_since(&empty).await.expect("read");
            assert_eq!(none, Some((empty, vec![])));
            assert!(d.put_edition2_statement(&first).await.expect("put"));
            assert_eq!(d.edition2_changed_since(&empty).await.expect("read"), None);
        }
        both
    }

    fn know(&mut self, statement: Id, row: RowId) {
        if !self.ids.contains(&statement) {
            self.ids.push(statement);
        }
        if !self.rows.contains(&row) {
            self.rows.push(row);
        }
    }

    async fn put(&mut self, bytes: &[u8]) -> RowId {
        let a = decoded(bytes);
        self.know(a.statement_id, a.row_id);
        let moved = self.moved().await;
        let new = self.sqlite.put_edition2_statement(&a).await.expect("put");
        assert_eq!(self.ceg.put_edition2_statement(&a).await.expect("put"), new);
        self.same_moves(moved).await;
        a.row_id
    }

    /// How many voices went.
    async fn erase(&mut self, row: RowId) -> u64 {
        let moved = self.moved().await;
        hold(&self.sqlite, row).await;
        let n = self.sqlite.drop_held_row(&row).await.expect("drop");
        let erased = self
            .ceg
            .statements("erase", move |s| {
                Ok::<_, super::super::Failed<crate::federation::Error>>(
                    s.erase(&mut s.lock(), &row)?,
                )
            })
            .await
            .expect("erase");
        assert_eq!(erased as u64, n);
        self.same_moves(moved).await;
        n
    }

    async fn moved(&self) -> [Generation; 2] {
        let both: [&dyn FederationDirectory; 2] = [&self.sqlite, &self.ceg];
        let mut now = vec![];
        for d in both {
            now.push(d.edition2_generation().await.expect("read").expect("one"));
        }
        [now[0], now[1]]
    }

    /// Both say the same rows changed, and the token moved in both or in none.
    async fn same_moves(&self, from: [Generation; 2]) {
        let now = self.moved().await;
        let a = self.sqlite.edition2_changed_since(&from[0]).await;
        let b = self.ceg.edition2_changed_since(&from[1]).await;
        let (a, b) = (
            a.expect("read").expect("near"),
            b.expect("read").expect("near"),
        );
        assert_eq!((a.0, b.0), (now[0], now[1]));
        assert_eq!(a.1, b.1, "the changed rows");
        assert_eq!(now[0].seq - from[0].seq, now[1].seq - from[1].seq);
        for (now, from) in now.iter().zip(&from) {
            assert_eq!(now.token == from.token, now.seq == from.seq);
        }
    }

    /// Every read, asked of both.
    async fn same(&self) {
        self.same_in(true).await;
    }

    /// For two backends that got the same statements in another order.
    async fn same_but_the_feed(&self) {
        self.same_in(false).await;
    }

    async fn same_in(&self, feed: bool) {
        let (a, b): (&dyn FederationDirectory, &dyn FederationDirectory) =
            (&self.sqlite, &self.ceg);
        macro_rules! same {
            ($f:ident($($arg:expr),*)) => {{
                let one = a.$f($($arg),*).await.expect("sqlite");
                let two = b.$f($($arg),*).await.expect("ceg");
                let asked = format!("{} {:?}", stringify!($f), ($(&$arg,)*));
                assert_eq!(one, two, "{asked}");
                // a selector is a read of its own
                let words: Vec<_> = asked.split([' ', '(', ',']).filter(|w| !w.is_empty()).collect();
                let which = if words[0] == "edition2_rows_where" { words[1] } else { words[0] };
                let mut all = self.asked.borrow_mut();
                let of = all.entry(which.to_owned()).or_default();
                *of = (of.0 + 1, of.1 + usize::from(!one.says_nothing()));
                one
            }};
        }
        let missing = RowId([0xEE; 32]);
        let mut rows = self.rows.clone();
        rows.push(missing);
        for id in &self.ids {
            same!(edition2_statement(id));
        }
        for row in &rows {
            same!(edition2_voices(row));
            // the times are each backend's own: the same statements have one, and each its smallest
            for d in [a, b] {
                let each = d.edition2_first_held_each(row).await.expect("each");
                let us = d.edition2_first_held_us(row).await.expect("us");
                assert_eq!(each.iter().map(|e| e.1).min(), us);
            }
            let ids = |v: Vec<(Id, i64)>| v.into_iter().map(|e| e.0).collect::<Vec<_>>();
            assert_eq!(
                ids(a.edition2_first_held_each(row).await.expect("each")),
                ids(b.edition2_first_held_each(row).await.expect("each"))
            );
            for role in [
                "target",
                "head",
                "prev",
                "also:cites",
                ATTACHED_ROLE,
                "nothing",
            ] {
                same!(edition2_rows_naming(row, role));
            }
            for selector in [
                RowSelector::Naming(*row),
                RowSelector::TargetedByRecord(*row),
                RowSelector::Past(vec![*row]),
                RowSelector::Over(vec![*row]),
                RowSelector::Over(vec![*row, self.rows[0]]),
                RowSelector::OverIn(vec![*row], vec![]),
                RowSelector::OverIn(vec![*row], vec!["chat:general".into()]),
                // few rows, and names that "over" follows and the past does not
                RowSelector::OverIn(
                    vec![*row],
                    vec![family_id("chat:*"), "membership:.stage".into()],
                ),
                RowSelector::OverIn(vec![*row], vec!["key:record".into(), "none".into()]),
            ] {
                same!(edition2_rows_where(&selector));
            }
        }
        same!(edition2_rows_where(&RowSelector::Targeting));
        for group in [[1; 32], [2; 32], [3; 32], [0; 32]] {
            same!(edition2_rows_where(&RowSelector::RoomRoster(group)));
        }
        // the ids of what a row names, what an object has and no row, and what nobody has
        for digest in rows.iter().map(|r| r.0).chain([[0; 32], [2; 32]]) {
            same!(first_row_stating(&digest));
        }
        same!(edition2_rows_where(&RowSelector::Past(rows.clone())));
        same!(edition2_row_heads(&rows));

        let (mut who, mut families, mut addresses) = (
            BTreeSet::from([String::new(), "nobody".to_owned()]),
            BTreeSet::from(["none".to_owned()]),
            BTreeSet::from([NO_ADDRESS.to_owned(), "nowhere".to_owned()]),
        );
        for row in &rows {
            let Some(bytes) = a.edition2_voices(row).await.expect("voices").pop() else {
                continue;
            };
            let Ok(r) = decode_statement(&bytes) else {
                continue;
            };
            addresses.extend(address_of(&r));
            families.insert(r.family.clone());
            who.extend([r.sub.clone(), identity_ref(&r.kid)]);
            who.extend(r.author.clone());
            for member in ["identity_key_id", "occurrence_key_id", "for_key_id"] {
                let text = r.payload.get_text(member).and_then(Value::as_text);
                who.extend(text.map(str::to_owned));
            }
        }
        for w in &who {
            for selector in [
                RowSelector::Sub(w.clone()),
                RowSelector::Signer(w.clone()),
                RowSelector::OccurrenceKey(w.clone()),
                RowSelector::LaneRows(w.clone()),
            ] {
                same!(edition2_rows_where(&selector));
            }
            for limit in [0, 1, 3, usize::MAX] {
                for f in 0..3 {
                    let mut after = None;
                    loop {
                        let after_ref = after.as_ref();
                        let page = match f {
                            0 => same!(edition2_rows_of_key(w, after_ref, limit)),
                            1 => same!(edition2_rows_open_of_key(w, after_ref, limit)),
                            _ => same!(edition2_rows_addressed_to(w, after_ref, limit)),
                        };
                        let Some(last) = page.last() else { break };
                        after = Some(*last);
                    }
                }
                same!(edition2_rows_of_key(w, Some(&missing), limit));
            }
            for f in &families {
                same!(edition2_statements_about(f, w));
                same!(edition2_rows_authored_in_family(f, w));
            }
        }
        for f in &families {
            same!(edition2_rows_of_family(f));
            for address in &addresses {
                same!(edition2_rows_at_address(f, address));
            }
            for limit in [0, 1, 2, 100] {
                same!(edition2_subs_of_family(f, None::<&str>, limit));
                for w in &who {
                    same!(edition2_subs_of_family(f, Some(w), limit));
                }
            }
        }
        for typ in [ROW_TYP, "ceg-genesis-bundle/2", "other"] {
            same!(edition2_objects(typ));
        }
        for limit in [0, 1, 3, 5000] {
            let mut after: Option<Id> = None;
            loop {
                let page = same!(edition2_statement_ids_since(after.as_ref(), limit));
                let Some(last) = page.last() else { break };
                after = Id::try_from(hex::decode(last).expect("hex")).ok();
            }
            if !feed {
                continue;
            }
            // the feed: the same statements in the same order, and the time always rises
            let mut feeds = vec![];
            for d in [a, b] {
                let (mut all, mut cursor) = (vec![], None);
                loop {
                    let page = d.edition2_statements_since(cursor.as_ref(), limit).await;
                    let page = page.expect("feed");
                    assert!(page.len() <= limit as usize);
                    let Some(last) = page.last() else { break };
                    cursor = Some(last.cursor);
                    all.extend(page);
                }
                assert!(all
                    .windows(2)
                    .all(|w| w[0].cursor.admitted_us < w[1].cursor.admitted_us));
                feeds.push(all);
            }
            let said = |f: &Vec<ServedStatement>| -> Vec<(Id, Vec<u8>)> {
                f.iter()
                    .map(|s| (s.cursor.statement_id, s.bytes.clone()))
                    .collect()
            };
            assert_eq!(said(&feeds[0]), said(&feeds[1]), "the feed by {limit}");
            // from the time of each with a smaller id: that statement again
            for d in [a, b] {
                for s in d.edition2_statements_since(None, 1000).await.expect("feed") {
                    let before = StatementCursor {
                        statement_id: [0; 32],
                        ..s.cursor
                    };
                    let again = d.edition2_statements_since(Some(&before), 1).await;
                    assert_eq!(again.expect("feed"), [s]);
                }
            }
        }
    }
}

/// Say that the fold holds this row, so that SQLite's door drops it.
async fn hold(sqlite: &SqliteBackend, row_id: RowId) {
    let held = crate::federation::edition2::fold::FoldRecord {
        row_id,
        family: "f".into(),
        tier: "local".into(),
        replicated: false,
        plane: "p".into(),
        slot: "s".into(),
        held: Some(("why".into(), "detail".into())),
        reads: BTreeSet::new(),
    };
    sqlite.put_fold_record(&held).await.expect("hold");
}

/// A small world: chats and their names, keys, occurrences, addressed rows, an address, rows with two voices.
async fn world(both: &mut Both) -> Vec<RowId> {
    let me = format!("{REF}me");
    let mut rows = vec![];
    let mut n = 0;
    let mut next = || {
        n += 1;
        n
    };
    let by = |who: &str| ("author", t(who));
    let head = both
        .put(&row(1, "chat:general", &me, next(), vec![by(&me)]))
        .await;
    rows.push(head);
    let mut last = head;
    for i in 0..12u64 {
        let scope = if i % 3 == 0 { "self" } else { "community" };
        let members = vec![
            by(&me),
            ("cohort_scope", t(scope)),
            refs(&[("head", head), ("prev", last)]),
        ];
        last = both
            .put(&row(1, "chat:general", &me, next(), members))
            .await;
        rows.push(last);
    }
    // about others, counted, addressed, with a target, with a target that is not held
    let k = |i: u8| format!("{REF}key-{i}");
    for i in 0..6u8 {
        let sub = k(i % 4);
        let record = row(i + 2, "key:record", &sub, next(), vec![]);
        rows.push(both.put(&record).await);
        let mut members = vec![
            by(&k(i % 2)),
            ("identity_key_id", t(&k(i % 2))),
            ("occurrence_key_id", t(&k(i))),
            ("for_key_id", t(&k(5))),
        ];
        if i % 2 == 0 {
            members.push(refs(&[
                ("target", rows[usize::from(i)]),
                ("prev", RowId([i; 32])),
            ]));
        }
        let family = [
            "identity:occurrence",
            "identity:occurrence_revocation",
            "chat:general",
        ][usize::from(i % 3)];
        rows.push(both.put(&row(1, family, &sub, next(), members)).await);
    }
    let named = vec![refs(&[("target", rows[13]), ("answers", head)])];
    rows.push(both.put(&row(9, "key:record", &k(0), next(), named)).await);
    let missing = vec![by(&me), refs(&[("target", RowId([0xEE; 32]))])];
    rows.push(
        both.put(&row(1, "key:revocation", &k(1), next(), missing))
            .await,
    );
    let attached = vec![
        by(&me),
        ("attached_head_digest", Value::Bytes(head.0.to_vec())),
    ];
    rows.push(
        both.put(&row(1, "chat:general", "S-att", next(), attached))
            .await,
    );
    // rows with an address, two of them at one
    for i in 0..3u8 {
        let digest = format!("sha256:{}", hex::encode([i / 2; 32]));
        let body = Value::Map(vec![(t("digest"), t(&digest))]);
        let file = row(
            1,
            "file:{version}",
            &me,
            next(),
            vec![by(&me), ("body", body)],
        );
        rows.push(both.put(&file).await);
    }
    // a second and a third voice, in both orders
    for (seeds, n) in [([1u8, 2, 3], next()), ([3, 2, 1], next())] {
        for seed in seeds {
            let voiced = row(
                seed,
                "chat:general",
                &k(2),
                n,
                vec![refs(&[("head", head)])],
            );
            rows.push(both.put(&voiced).await);
        }
    }
    let object = HeldObject {
        object_id: RowId([5; 32]),
        statement_id: [6; 32],
        typ: "ceg-genesis-bundle/2".into(),
        kid: [1; 32],
        iss: me,
        bytes: object_bytes("ceg-genesis-bundle/2"),
    };
    both.know(object.statement_id, object.object_id);
    let moved = both.moved().await;
    for new in [true, false] {
        assert_eq!(
            both.sqlite.put_edition2_object(&object).await.expect("put"),
            new
        );
        assert_eq!(
            both.ceg.put_edition2_object(&object).await.expect("put"),
            new
        );
    }
    both.same_moves(moved).await;
    rows
}

/// More rows for [`world`]: every name in the families that read one in their own way, and membership records.
async fn names_and_rooms(both: &mut Both) {
    let me = format!("{REF}me");
    let mut n = 20_000;
    let mut next = || {
        n += 1;
        n
    };
    let by = |who: &str| ("author", t(who));
    // every name a row can have, in the families whose names the past of a row reads in its own way (v63.7.0), and the
    // group each states: two rooms, a text that is no group's, none
    let roles = [
        "prev",
        "further_prev",
        "answers",
        "trusted_through",
        "head",
        "also:cites",
    ];
    let groups = [
        Some(group_text([1; 32])),
        Some(group_text([2; 32])),
        Some("g-1".to_owned()),
        None,
    ];
    for family in [
        "chat:*",
        "file:{version}",
        "membership:{stage}",
        "group:roster",
        "votes:*",
    ] {
        let mut names = vec![];
        for role in roles {
            let named = row(1, "device:label", role, next(), vec![by(&me)]);
            names.push((role, both.put(&named).await));
        }
        for group in &groups {
            let mut members = vec![by(&me), refs(&names)];
            members.extend(group.as_ref().map(|g| ("group", t(g))));
            both.put(&row(1, family, &me, next(), members)).await;
        }
        // and one name alone, so that a selector which takes one role for another is seen
        for (role, id) in names {
            both.put(&row(
                1,
                family,
                "S-one",
                next(),
                vec![by(&me), refs(&[(role, id)])],
            ))
            .await;
        }
    }
    // more records that name a row as their target
    for of in 0..4u8 {
        let to = both.rows[usize::from(of)];
        let record = row(9, "key:record", &me, next(), vec![refs(&[("target", to)])]);
        both.put(&record).await;
    }
}

/// A group id as rows state it.
fn group_text(id: [u8; 32]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id);
    let text = format!(
        "{}{text}",
        ciris_verify_core::edition2::group::GROUP_REF_PREFIX
    );
    assert_eq!(crate::present::seat::group_id_bytes(&text), Some(RowId(id)));
    text
}

/// A signed object as far as its type can be read. Nobody here asks for its signature.
fn object_bytes(typ: &str) -> Vec<u8> {
    let protected = cde::encode(&Value::Map(vec![(Value::int(16), t(typ))]));
    let parts = vec![
        Value::Bytes(protected),
        Value::Map(vec![]),
        Value::Bytes(cde::encode(&Value::Map(vec![]))),
        Value::Bytes(vec![0; 64]),
    ];
    cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

#[tokio::test(flavor = "multi_thread")]
async fn every_read_answers_as_sqlite_does() {
    let mut both = Both::new().await;
    let rows = world(&mut both).await;
    names_and_rooms(&mut both).await;
    both.same().await;

    // what a held row states of a digest: two files at the first, one at the second, none at the third
    let mut stated = vec![];
    for n in 0..3u8 {
        let asked = both.ceg.statements("states", move |s| {
            Ok::<_, super::super::Failed<crate::federation::Error>>(s.states_digest(&[n; 32])?)
        });
        stated.push(asked.await.expect("read"));
    }
    assert_eq!(stated, [true, true, false]);

    // erased: a message, a row with three voices, one that others name; then one of them once more
    let three = *rows.last().expect("rows");
    // the one row about its subject
    let only = rows[27];
    let about = both
        .sqlite
        .edition2_rows_where(&RowSelector::Sub("S-att".into()))
        .await;
    assert_eq!(about.expect("read"), [only]);
    for (row, voices) in [
        (rows[4], 1),
        (three, 3),
        (rows[0], 1),
        (rows[4], 0),
        (only, 1),
        (RowId([0xEE; 32]), 0),
    ] {
        assert_eq!(both.erase(row).await, voices);
    }
    both.same().await;
    let voice = |seed| row(seed, "chat:general", &format!("{REF}key-2"), 7_000, vec![]);
    let again = both.put(&voice(1)).await;
    both.put(&voice(2)).await;
    assert_eq!(both.erase(again).await, 2);
    both.put(&voice(2)).await;
    both.same().await;
    let asked = both.asked.borrow();
    println!("ASKED {asked:?}");
    assert!(asked.len() >= 26, "{}", asked.len());
    for (read, (times, said)) in asked.iter() {
        // two of them are asked once in each of the three rounds
        let least = if *times == 3 { 3 } else { 6 };
        assert!(
            *said >= least,
            "{read}: {said} of {times} answers say anything"
        );
    }
}

/// A genesis: rows and voices of bundles in, and single voices of a bundle out while its others stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_genesis_is_written_and_drops_single_voices_as_sqlite_does() {
    use crate::federation::edition2::genesis::{GenesisWrite, WriteFault};
    let mut both = Both::new().await;
    let rows = world(&mut both).await;
    let voice = |object: u8, n: u8, receipts: &[u8]| {
        let bytes = object_bytes("ceg-genesis-bundle/2");
        let receipts: Vec<_> = receipts.iter().map(|n| receipt(*n)).collect();
        HeldObject {
            object_id: RowId([object; 32]),
            // a made-up id: the store takes the one it is given
            statement_id: [n; 32],
            typ: "ceg-genesis-bundle/2".into(),
            kid: [n; 32],
            iss: "me".into(),
            bytes: with_receipts(&bytes, &receipts).expect("receipts"),
        }
    };
    let a_row = |n| decoded(&row(1, "key:record", "S-genesis", n, vec![]));
    let a_message = both.sqlite.edition2_voices(&rows[1]).await.expect("voices");
    let a_message = decoded(&a_message[0]).statement_id;
    let writes = [
        // three voices of one bundle, two of another, and two rows
        GenesisWrite {
            rows: vec![a_row(1), a_row(2)],
            objects: vec![
                voice(40, 41, &[]),
                voice(40, 42, &[1]),
                voice(40, 43, &[]),
                voice(50, 51, &[]),
                voice(50, 52, &[]),
            ],
            ..GenesisWrite::default()
        },
        // nothing of this one
        GenesisWrite {
            rows: vec![a_row(3)],
            objects: vec![voice(60, 61, &[])],
            drop_voices: vec![[41; 32]],
            fault: WriteFault::BeforeCommit,
            ..GenesisWrite::default()
        },
        // one voice out and another in; one that is not held; a message, which is no bundle's voice
        GenesisWrite {
            rows: vec![a_row(2)],
            objects: vec![voice(60, 61, &[])],
            drop_voices: vec![[42; 32], [99; 32], a_message],
            ..GenesisWrite::default()
        },
        // the last voices of a bundle; and one out that comes in again
        GenesisWrite {
            objects: vec![voice(40, 41, &[])],
            drop_voices: vec![[51; 32], [52; 32], [41; 32]],
            ..GenesisWrite::default()
        },
        // one that was dropped comes again, without the receipts it had
        GenesisWrite {
            objects: vec![voice(40, 42, &[])],
            ..GenesisWrite::default()
        },
    ];
    for write in writes {
        if write.fault == WriteFault::None {
            for r in &write.rows {
                both.know(r.statement_id, r.row_id);
            }
            for o in &write.objects {
                both.know(o.statement_id, o.object_id);
            }
        }
        let from = both.moved().await;
        let one = both.sqlite.put_edition2_genesis(&write).await;
        let two = both.ceg.put_edition2_genesis(&write).await;
        assert_eq!(one.is_ok(), write.fault == WriteFault::None);
        assert_eq!(one.ok(), two.ok());
        // the same rows changed as often. SQLite puts the rows first and drops the voices then
        let now = both.moved().await;
        assert_eq!(now[0].seq - from[0].seq, now[1].seq - from[1].seq);
        let a = both.sqlite.edition2_changed_since(&from[0]).await;
        let b = both.ceg.edition2_changed_since(&from[1]).await;
        let set = |c: crate::federation::edition2::store::Changed| {
            c.expect("near").1.into_iter().collect::<BTreeSet<_>>()
        };
        assert_eq!(set(a.expect("read")), set(b.expect("read")));
        both.same().await;
    }
    // merged receipts go with a voice, and its sister keeps hers
    for o in [voice(40, 42, &[7]), voice(40, 43, &[8])] {
        for d in [&both.sqlite as &dyn FederationDirectory, &both.ceg] {
            assert!(!d.put_edition2_object(&o).await.expect("merge"));
        }
    }
    both.same().await;
    let write = GenesisWrite {
        drop_voices: vec![[42; 32]],
        ..GenesisWrite::default()
    };
    // their proofs too: a waiting one, for nothing is written in between
    for d in [&both.sqlite as &dyn FederationDirectory, &both.ceg] {
        let ids = [[42; 32], [43; 32]];
        d.note_voice_proofs(&ids, "r").await.expect("note");
        assert_eq!(d.voice_proofs("r").await.expect("proofs").len(), 2);
    }
    both.sqlite
        .put_edition2_genesis(&write)
        .await
        .expect("drop");
    both.ceg.put_edition2_genesis(&write).await.expect("drop");
    let facts = both
        .ceg
        .open
        .store
        .facts(spaces::RECEIPTS, &[], ALL)
        .unwrap();
    assert_eq!(facts, [[43u8; 32]]);
    for d in [&both.sqlite as &dyn FederationDirectory, &both.ceg] {
        assert_eq!(d.voice_proofs("r").await.expect("proofs"), [[43; 32]]);
    }
    both.same().await;
}

/// A power cut between the commits of a genesis: the store's folder is copied after each erasure, as it is while the
/// store is open. The copy is opened, and the same write ends there as it ends in SQLite without a cut.
#[tokio::test(flavor = "multi_thread")]
async fn a_genesis_that_was_cut_is_finished_by_the_same_write() {
    use crate::federation::edition2::genesis::GenesisWrite;
    let voice = |object: u8, n: u8| HeldObject {
        object_id: RowId([object; 32]),
        statement_id: [n; 32],
        typ: GENESIS_BUNDLE_TYP.into(),
        kid: [n; 32],
        iss: "me".into(),
        bytes: object_bytes(GENESIS_BUNDLE_TYP),
    };
    let first = GenesisWrite {
        objects: (1..=4).map(|n| voice(40 + n % 2, n)).collect(),
        ..GenesisWrite::default()
    };
    let write = GenesisWrite {
        rows: vec![decoded(&row(1, "key:record", "S", 1, vec![]))],
        objects: vec![voice(50, 9)],
        drop_voices: vec![[1; 32], [2; 32], [3; 32]],
        ..GenesisWrite::default()
    };
    let folder = tempfile::tempdir().expect("folder");
    let ceg = CegBackend::open(folder.path()).await.expect("open");
    ceg.put_edition2_genesis(&first).await.expect("first");
    for cut in 0..=write.drop_voices.len() {
        if cut > 0 {
            let gone = write.drop_voices[cut - 1];
            let erased =
                ceg.statements("drop", move |s| {
                    Ok::<_, super::super::Failed<crate::federation::Error>>(
                        s.erase_voice_of_object(&mut s.lock(), GENESIS_BUNDLE_TYP, &gone)?,
                    )
                });
            assert!(erased.await.expect("erase"));
        }
        let copy = tempfile::tempdir().expect("folder");
        for file in std::fs::read_dir(folder.path()).expect("folder") {
            let file = file.expect("file");
            if file.path().is_file() {
                std::fs::copy(file.path(), copy.path().join(file.file_name())).expect("copy");
            }
        }
        let mut both = Both::new().await;
        both.ceg = CegBackend::open(copy.path()).await.expect("open the copy");
        // the first statement of `Both` is in SQLite only so far
        let only = both.rows[0];
        let bytes = both.sqlite.edition2_voices(&only).await.expect("read");
        let left = both.ceg.edition2_objects(GENESIS_BUNDLE_TYP).await;
        assert_eq!(left.expect("read").len(), 4 - cut);
        let a = decoded(&bytes[0]);
        both.ceg.put_edition2_statement(&a).await.expect("put");
        both.sqlite
            .put_edition2_genesis(&first)
            .await
            .expect("first");
        for d in [&both.sqlite as &dyn FederationDirectory, &both.ceg] {
            d.put_edition2_genesis(&write)
                .await
                .expect("the same write");
        }
        for o in first.objects.iter().chain(&write.objects) {
            both.know(o.statement_id, o.object_id);
        }
        both.know(write.rows[0].statement_id, write.rows[0].row_id);
        both.same_but_the_feed().await;
        // and once more changes nothing
        let from = both.moved().await;
        both.ceg.put_edition2_genesis(&write).await.expect("again");
        assert_eq!(both.moved().await[1], from[1]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn receipts_are_merged_as_sqlite_does() {
    let mut both = Both::new().await;
    world(&mut both).await;
    let bare = |n| row(1, "chat:general", "S", n, vec![]);
    let with = |b: &[u8], r: &[u8]| {
        let r: Vec<_> = r.iter().map(|n| receipt(*n)).collect();
        with_receipts(b, &r).expect("receipts")
    };
    let (one, two) = (bare(8_000), bare(8_001));
    both.put(&one).await;
    both.put(&with(&two, &[7])).await;
    // new, with an item that is no receipt: it is held without that
    let odd = with_receipts(&bare(8_002), &[vec![1, 2, 3], receipt(4)]).expect("one receipt");
    both.put(&odd).await;
    let held = both
        .ceg
        .edition2_statement(&decoded(&odd).statement_id)
        .await;
    assert_eq!(held.expect("read"), Some(with(&bare(8_002), &[4])));
    let first = both.ceg.edition2_first_held_us(&decoded(&one).row_id).await;
    for offered in [
        with(&one, &[1]),
        with(&one, &[1]),
        one.clone(),
        with(&two, &[7]),
        with(&two, &[3, 7]),
        with(&one, &[2, 1]),
        with_receipts(&one, &[vec![1, 2, 3]]).expect("no receipt"),
        // more than are taken
        with(&one, &(10..40).collect::<Vec<u8>>()),
    ] {
        both.put(&offered).await;
        both.same().await;
    }
    let after = both.ceg.edition2_first_held_us(&decoded(&one).row_id).await;
    assert_eq!(
        first.expect("read"),
        after.expect("read"),
        "it was held then"
    );

    // the receipts go with the row, and do not come back with the statement
    assert_eq!(both.erase(decoded(&one).row_id).await, 1);
    both.same().await;
    let facts = |store: &super::super::CegStore| store.facts(spaces::RECEIPTS, &[], ALL).unwrap();
    assert_eq!(facts(&both.ceg.open.store), [decoded(&two).statement_id]);
    both.put(&one).await;
    both.same().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_kept_beside_the_store_is_there_after_an_open() {
    let folder = tempfile::tempdir().expect("folder");
    let one = row(1, "chat:general", "S", 1, vec![]);
    let a = decoded(&one);
    let more = AdmittedRow {
        bytes: with_receipts(&one, &[receipt(1)]).expect("receipt"),
        ..a.clone()
    };
    let left_over = [9u8; 32];
    let (before, feed) = {
        let ceg = CegBackend::open(folder.path()).await.expect("open");
        assert!(ceg.put_edition2_statement(&a).await.expect("put"));
        let second = decoded(&row(1, "chat:general", "S", 2, vec![]));
        assert!(ceg.put_edition2_statement(&second).await.expect("put"));
        assert!(!ceg.put_edition2_statement(&more).await.expect("merge"));
        // as a power cut in an erasure leaves it: the receipts of a statement that is not held
        let fact = [&1i64.to_be_bytes()[..], &0u64.to_be_bytes()].concat();
        let change = ceg_store::log::Change {
            space: spaces::RECEIPTS,
            key: &left_over,
            value: Some(&fact),
        };
        ceg.open.store.change(&[change]).expect("change");
        let feed = ceg.edition2_statements_since(None, 10).await.expect("feed");
        (
            ceg.edition2_generation().await.expect("one").expect("one"),
            feed,
        )
    };
    let ceg = CegBackend::open(folder.path()).await.expect("open");
    let after = ceg.edition2_statements_since(None, 10).await.expect("feed");
    assert_eq!(feed, after);
    assert_eq!(after.last().expect("two").bytes, more.bytes);
    let facts = ceg.open.store.facts(spaces::RECEIPTS, &[], ALL).unwrap();
    assert_eq!(facts, [a.statement_id], "the left-over fact is gone");

    // the generation begins anew, and an old one gets no answer
    let now = ceg.edition2_generation().await.expect("one").expect("one");
    assert_ne!(now.token, before.token);
    assert_eq!(
        ceg.edition2_changed_since(&before).await.expect("read"),
        None
    );
    let none = ceg.edition2_changed_since(&now).await.expect("read");
    assert_eq!(none, Some((now, vec![])));
    // and the next time is behind every one given before
    let third = decoded(&row(1, "chat:general", "S", 3, vec![]));
    assert!(ceg.put_edition2_statement(&third).await.expect("put"));
    let last = ceg
        .edition2_statements_since(Some(&after[1].cursor), 10)
        .await;
    assert_eq!(last.expect("feed").len(), 1);
}

/// More rows of the asked family than a read from them up takes: it goes from the seeds down, to the same answer.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_over_a_row_is_the_same_from_below_and_from_above() {
    let mut both = Both::new().await;
    let head = both.put(&row(1, "chat:general", "S", 1, vec![])).await;
    let (mut last, mut over) = (head, BTreeSet::from([head]));
    let chat = vec!["chat:general".to_owned()];
    // over it too, and of another family
    let other = row(1, "key:record", "S", 9_000, vec![refs(&[("target", head)])]);
    both.put(&other).await;
    // asked once with fewer rows of the family than are read from below, and once with more
    let mut asked = vec![];
    for n in 0..FEW as u64 + 20 {
        // every third one names nobody here
        let named = [("prev", if n % 3 == 0 { RowId([3; 32]) } else { last })];
        let id = both
            .put(&row(1, "chat:general", "S", 2 + n, vec![refs(&named)]))
            .await;
        if n % 3 != 0 && over.contains(&last) {
            over.insert(id);
        }
        if n % 3 != 0 {
            last = id;
        }
        if n as usize == FEW - 40 || n as usize == FEW + 19 {
            let selector = RowSelector::OverIn(vec![head], chat.clone());
            let one = both
                .sqlite
                .edition2_rows_where(&selector)
                .await
                .expect("read");
            let two = both.ceg.edition2_rows_where(&selector).await.expect("read");
            assert_eq!(one, two);
            assert_eq!(two, over.iter().copied().collect::<Vec<_>>());
            let family = both.ceg.edition2_rows_of_family("chat:general").await;
            asked.push(family.expect("read").len() > FEW);
        }
    }
    assert_eq!(asked, [false, true]);
}

/// A row whose text is damaged is over nothing, and no way leads through it: the same from the few rows of the asked
/// family down, from the seeds up, and with no family asked. Put again, it is as before.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread")]
async fn no_way_leads_through_a_damaged_row() {
    let ceg = CegBackend::open_in_memory().await.expect("open");
    let chat = |n: u64, named: &[(&str, RowId)]| {
        decoded(&row(1, "chat:general", "S", n, vec![refs(named)]))
    };
    let seed = decoded(&row(1, "chat:general", "S", 1, vec![]));
    let mid = decoded(&row(
        1,
        "key:record",
        "S",
        2,
        vec![refs(&[("target", seed.row_id)])],
    ));
    // over the seed: by the row to be damaged alone, by it and by itself, and over the first of these
    let through = chat(3, &[("prev", mid.row_id)]);
    let both_ways = chat(4, &[("prev", mid.row_id), ("target", seed.row_id)]);
    let further = chat(5, &[("prev", through.row_id)]);
    for r in [&seed, &mid, &through, &both_ways, &further] {
        assert!(ceg.put_edition2_statement(r).await.expect("put"));
    }
    let asked = |of: Vec<RowId>, families: Option<&str>| {
        let selector = match families {
            Some(f) => RowSelector::OverIn(of, vec![f.to_owned()]),
            None => RowSelector::Over(of),
        };
        let ceg = &ceg;
        async move {
            let rows = ceg.edition2_rows_where(&selector).await.expect("read");
            rows.into_iter().collect::<BTreeSet<_>>()
        }
    };
    let ids = |rows: &[&AdmittedRow]| rows.iter().map(|r| r.row_id).collect::<BTreeSet<_>>();
    let all = ids(&[&seed, &through, &both_ways, &further]);
    let all_and_mid = ids(&[&seed, &mid, &through, &both_ways, &further]);
    let of = || vec![seed.row_id];
    let damage = async |r: &AdmittedRow| {
        let done = ceg.for_tests().damage_statement(&r.statement_id).await;
        done.expect("damaged");
    };

    for many in [false, true] {
        if many {
            // more of the family than a read from them down takes, over nothing asked about
            for n in 0..FEW as u64 {
                let one = chat(1_000 + n, &[("prev", RowId([3; 32]))]);
                assert!(ceg.put_edition2_statement(&one).await.expect("put"));
            }
        }
        assert_eq!(asked(of(), Some("chat:general")).await, all, "many: {many}");
        assert_eq!(asked(of(), None).await, all_and_mid, "many: {many}");
        damage(&mid).await;
        let left = ids(&[&seed, &both_ways]);
        assert_eq!(
            asked(of(), Some("chat:general")).await,
            left,
            "many: {many}"
        );
        assert_eq!(asked(of(), None).await, left, "many: {many}");
        // asked about itself it is no answer, and what names it is
        let it = || vec![mid.row_id];
        assert!(asked(it(), Some("key:record")).await.is_empty());
        let above = ids(&[&through, &both_ways, &further]);
        assert_eq!(
            asked(it(), Some("chat:general")).await,
            above,
            "many: {many}"
        );
        assert_eq!(asked(it(), None).await, above, "many: {many}");
        assert!(ceg.put_edition2_statement(&mid).await.expect("mended"));
        assert_eq!(asked(of(), Some("chat:general")).await, all, "many: {many}");
        assert_eq!(asked(of(), None).await, all_and_mid, "many: {many}");
    }

    // a damaged seed of the asked family is no answer itself either way
    let ends = ids(&[&through, &both_ways, &further]);
    damage(&seed).await;
    assert_eq!(asked(of(), Some("chat:general")).await, ends);
    assert_eq!(
        asked(of(), None).await,
        ids(&[&mid, &through, &both_ways, &further])
    );
}

/// SQLite knows no damage. Here a damaged statement is missing where its bytes are asked for, and is held again once
/// it is put again.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_statement_is_missing_until_it_is_put_again() {
    let folder = tempfile::tempdir().expect("folder");
    let mut rows = vec![];
    for n in 0..3 {
        rows.push(decoded(&row(1, "chat:general", "S", n, vec![])));
    }
    let hurt = rows[1].clone();
    {
        let ceg = CegBackend::open(folder.path()).await.expect("open");
        for r in &rows {
            assert!(ceg.put_edition2_statement(r).await.expect("put"));
        }
    }
    // one bit in its signature, wherever the log has it
    let mut found = 0;
    for file in std::fs::read_dir(folder.path()).expect("folder") {
        let path = file.expect("file").path();
        if !path.is_file() {
            continue;
        }
        let mut bytes = std::fs::read(&path).expect("read");
        let at = bytes
            .windows(hurt.bytes.len())
            .position(|w| w == hurt.bytes);
        if let Some(at) = at {
            bytes[at + hurt.bytes.len() - 9] ^= 1;
            std::fs::write(&path, bytes).expect("write");
            found += 1;
        }
    }
    assert_eq!(found, 1, "the statement is in one file");

    let ceg = CegBackend::open(folder.path()).await.expect("open");
    let (id, row_id) = (hurt.statement_id, hurt.row_id);
    let feed = |after: Option<StatementCursor>| {
        let ceg = &ceg;
        async move {
            let page = ceg.edition2_statements_since(after.as_ref(), 10).await;
            page.expect("feed")
        }
    };
    let ids = |feed: &[ServedStatement]| {
        feed.iter()
            .map(|s| s.cursor.statement_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ceg.edition2_statement(&id).await.expect("read"), None);
    assert!(ceg.edition2_voices(&row_id).await.expect("read").is_empty());
    assert!(ceg
        .edition2_row_heads(&[row_id])
        .await
        .expect("read")
        .is_empty());
    assert_eq!(
        ids(&feed(None).await),
        [rows[0].statement_id, rows[2].statement_id]
    );
    let first = ceg.edition2_first_held_us(&row_id).await.expect("read");
    let end = feed(None).await.last().expect("two").cursor;

    let before = ceg.edition2_generation().await.expect("one").expect("one");
    assert!(
        ceg.put_edition2_statement(&hurt).await.expect("put"),
        "written again"
    );
    assert!(
        !ceg.put_edition2_statement(&hurt).await.expect("put"),
        "and held"
    );
    let (_, changed) = ceg
        .edition2_changed_since(&before)
        .await
        .expect("read")
        .expect("near");
    assert_eq!(changed, [row_id]);
    assert_eq!(
        ceg.edition2_voices(&row_id).await.expect("read"),
        std::slice::from_ref(&hurt.bytes)
    );
    assert_eq!(
        ids(&feed(None).await),
        [0, 2, 1].map(|n: usize| rows[n].statement_id)
    );
    assert_eq!(
        ids(&feed(Some(end)).await),
        [id],
        "at its new place, and once"
    );
    let list = ceg
        .edition2_rows_of_family("chat:general")
        .await
        .expect("read");
    assert_eq!(list.len(), 3, "each row once");
    let since = ceg.edition2_first_held_us(&row_id).await.expect("read");
    assert_eq!(since, first, "this device did hold it then");
}

/// Where facts were lost and nobody knows which, the list of rows is what is left, and each such answer is counted: one that
/// is missing lets bytes go out, or be deleted. Out of that state nothing is counted.
#[cfg(feature = "ceg-under-test")]
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread")]
async fn a_blobs_rows_are_counted_where_facts_were_lost() {
    for index_is_kept in [false, true] {
        a_blobs_rows_with_lost_facts(index_is_kept).await;
    }
}

#[cfg(feature = "ceg-under-test")]
async fn a_blobs_rows_with_lost_facts(index_is_kept: bool) {
    let folder = tempfile::tempdir().expect("folder");
    let (one, two, none) = ([0xA1; 32], [0xB2; 32], [0xC3; 32]);
    let row = |n: u8| RowId([n; 32]);
    let fact = |sha: [u8; 32], row: RowId| [sha, row.0].concat();
    {
        let ceg = CegBackend::open(folder.path()).await.expect("open");
        // below the door, which asks whether the blob is held
        // the last commit of the log is not the one that is lost: damage there reads as a write that was cut
        for key in [fact(two, row(3)), fact(two, row(2)), fact(one, row(1))] {
            let put = ceg.open.store.change(&[ceg_store::log::Change {
                space: spaces::BLOBS_RECEIVED,
                key: &key,
                value: Some(&[]),
            }]);
            put.expect("put");
        }
        let said = |sha| {
            let ceg = &ceg;
            async move { ceg.blob_received_under(&sha).await.expect("read") }
        };
        assert_eq!(said(one).await, [row(1)]);
        assert_eq!(said(two).await, [row(2), row(3)]);
        assert!(said(none).await.is_empty());
    }
    let (index, copy) = (folder.path().join("index"), tempfile::tempdir().unwrap());
    std::fs::copy(&index, copy.path().join("index")).expect("copy");
    // the last commit is lost where the index is kept: no open reads the log up to there then
    let which = if index_is_kept {
        fact(one, row(1))
    } else {
        fact(two, row(3))
    };
    let lost = super::super::for_tests::lose_fact(folder.path(), &which);
    assert!(lost.expect("lose") > 0);
    if index_is_kept {
        // `lose_fact` takes it away
        std::fs::copy(copy.path().join("index"), &index).expect("copy");
    }
    let ceg = CegBackend::open(folder.path()).await.expect("open");
    if index_is_kept {
        assert!(!ceg.news().records_lost);
        // the index knows every key, and these facts have nothing but a key
        for (sha, rows) in [
            (one, vec![row(1)]),
            (two, vec![row(2), row(3)]),
            (none, vec![]),
        ] {
            assert_eq!(ceg.blob_received_under(&sha).await.expect("read"), rows);
        }
        return;
    }
    // the one that was lost, one that is whole, and one that never was: nobody can tell them apart
    for (n, (sha, rows)) in [(two, vec![row(2)]), (one, vec![row(1)]), (none, vec![])]
        .into_iter()
        .enumerate()
    {
        assert_eq!(ceg.blob_received_under(&sha).await.expect("read"), rows);
        let given = ceg.absence().given("blob_received_under");
        assert_eq!(given, n as u64 + 1);
    }
}

/// What is said of damaged statements: the family, first those whose loss lets something through, and whether the row can
/// still be read. One that is mended or erased is not named any more.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_statement_is_named_by_its_family() {
    let folder = tempfile::tempdir().expect("folder");
    let ceg = CegBackend::open(folder.path()).await.expect("open");
    let me = format!("{REF}me");
    let target = decoded(&row(1, "chat:general", &me, 1, vec![]));
    let withdrawal = row(
        1,
        "chat:general",
        &me,
        2,
        vec![refs(&[("target", target.row_id)])],
    );
    let object = HeldObject {
        object_id: RowId([5; 32]),
        statement_id: [6; 32],
        typ: GENESIS_BUNDLE_TYP.into(),
        kid: [1; 32],
        iss: me.clone(),
        bytes: object_bytes(GENESIS_BUNDLE_TYP),
    };
    let rows = [
        target.clone(),
        decoded(&row(2, "chat:general", &me, 1, vec![])),
        decoded(&withdrawal),
        decoded(&row(1, "key:revocation", &me, 3, vec![])),
        decoded(&row(1, "a:family:nobody:knows", &me, 4, vec![])),
        decoded(&row(
            1,
            "accord:invoke:constitutional:{halt_id}",
            &me,
            5,
            vec![],
        )),
    ];
    for r in &rows {
        assert!(ceg.put_edition2_statement(r).await.expect("put"));
    }
    ceg.put_edition2_object(&object).await.expect("put");
    assert_eq!(ceg.damaged_statements().await.expect("read"), []);
    for id in rows
        .iter()
        .skip(1)
        .map(|r| r.statement_id)
        .chain([object.statement_id])
    {
        ceg.for_tests().damage_statement(&id).await.expect("damage");
        // a reader has to meet it
        assert_eq!(ceg.edition2_statement(&id).await.expect("read"), None);
    }
    let said = |all: Vec<super::super::DamagedStatement>| {
        let one = |d: super::super::DamagedStatement| {
            (d.family, d.stopped, d.acts_on_another, d.row_can_be_read)
        };
        all.into_iter().map(one).collect::<Vec<_>>()
    };
    let is = |family: &str, stopped, acts, read| (Some(family_id(family)), stopped, acts, read);
    let all = said(ceg.damaged_statements().await.expect("read"));
    let (grave, rest) = all.split_at(3);
    assert_eq!(
        grave,
        [
            is(
                "accord:invoke:constitutional:{halt_id}",
                Some("a halt"),
                false,
                false
            ),
            is("key:revocation", Some("a key revoked"), false, false),
            // it names a target, so it may withdraw that row. "chat:general" is a name under "chat:*"
            (None, None, true, false),
        ]
    );
    let mut rest = rest.to_vec();
    rest.sort();
    let typ = Some(GENESIS_BUNDLE_TYP.to_owned());
    let mut others = vec![
        (None, None, false, true),
        (None, None, false, false),
        (typ, None, false, false),
    ];
    others.sort();
    assert_eq!(rest, others);

    // mended, and erased
    assert!(ceg.put_edition2_statement(&rows[3]).await.is_ok());
    let halt = rows[5].row_id;
    ceg.for_tests().erase_row(&halt.0).await.expect("erase");
    assert_eq!(ceg.damaged_statements().await.expect("read").len(), 4);
}

/// Bytes that a damaged row may still need: by the digest it states, by its stream, by the manifest that lists them, and by
/// this device's record of what they came under. A row with a voice that can be read is there for every reader.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_row_that_needs_bytes_is_found() {
    let ceg = CegBackend::open_in_memory().await.expect("open");
    let me = format!("{REF}me");
    let sha = [0xAB; 32];
    let other = [0xCD; 32];
    let digest = |sha: [u8; 32]| t(&format!("sha256:{}", hex::encode(sha)));
    let file = |seed, n, name, value| {
        let body = Value::Map(vec![(t(name), value)]);
        decoded(&row(
            seed,
            "file:{version}",
            &me,
            n,
            vec![("author", t(&me)), ("body", body)],
        ))
    };
    let by_digest = file(1, 1, "digest", digest(sha));
    let second_voice = file(2, 1, "digest", digest(sha));
    let by_stream = file(1, 2, "stream_id", t("a stream"));
    let by_manifest = file(1, 3, "digest", digest(other));
    let received = decoded(&row(1, "chat:general", &me, 4, vec![]));
    let sealed = decoded(&row(1, "chat:general", &me, 5, vec![]));
    let needs = || async {
        let found = ceg.statements("needs", move |s| {
            Ok::<_, super::super::Failed<crate::federation::Error>>(s.damaged_row_that_needs(&sha)?)
        });
        found.await.expect("read")
    };
    let fact = |space, key: Vec<u8>, value: &'static [u8]| {
        let put = ceg.open.store.change(&[ceg_store::log::Change {
            space,
            key: &key,
            value: Some(value),
        }]);
        put.expect("fact");
    };
    fact(
        spaces::STREAM_OF_CHUNK,
        [sha, [1; 32]].concat(),
        b"a stream",
    );
    fact(
        spaces::DAG_OF_CHUNK,
        [&sha[..], &other, &[0; 8]].concat(),
        b"",
    );
    fact(
        spaces::BLOBS_RECEIVED,
        [sha, received.row_id.0].concat(),
        b"",
    );
    let digest_of_words = [9; 32];
    ceg.put_disclosure_seal(
        &digest_of_words,
        &sha,
        &sealed.row_id.hex(),
        "wrapped",
        "self",
    )
    .await
    .expect("seal");
    for one in [&by_digest, &by_stream, &by_manifest, &received, &sealed] {
        ceg.put_edition2_statement(one).await.expect("put");
        assert_eq!(needs().await, None);
        ceg.for_tests()
            .damage_statement(&one.statement_id)
            .await
            .expect("damage");
        assert_eq!(needs().await, Some(one.row_id));
        if one.row_id == second_voice.row_id {
            ceg.put_edition2_statement(&second_voice)
                .await
                .expect("put");
            assert_eq!(needs().await, None, "another voice can be read");
        }
        ceg.for_tests()
            .erase_row(&one.row_id.0)
            .await
            .expect("erase");
        assert_eq!(needs().await, None, "erased, it needs nothing");
    }
}

/// An edge that was carried over an upgrade and lost: "none" is the answer, and it is counted, once for each question that
/// found less than it asked for.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread")]
async fn a_carried_edge_that_may_be_lost_is_counted() {
    for lost in [false, true] {
        let folder = tempfile::tempdir().expect("folder");
        let (kept, gone) = (RowId([0xD1; 32]), RowId([0xE2; 32]));
        {
            let ceg = CegBackend::open(folder.path()).await.expect("open");
            for edge in [gone, kept] {
                let put = ceg.open.store.change(&[ceg_store::log::Change {
                    space: spaces::ROOT_EDGES,
                    key: &edge.0,
                    value: Some(&[]),
                }]);
                put.expect("put");
            }
        }
        if lost {
            let places = super::super::for_tests::lose_fact(folder.path(), &gone.0);
            assert!(places.expect("lose") > 0);
        }
        let ceg = CegBackend::open(folder.path()).await.expect("open");
        let given = || ceg.absence().given("root_edges_carried");
        let ask = |ids: Vec<RowId>| {
            let ceg = &ceg;
            async move { ceg.root_edges_carried(&ids).await.expect("read").len() }
        };
        assert_eq!((ask(vec![kept]).await, given()), (1, 0));
        let found = if lost { 1 } else { 2 };
        assert_eq!(
            (ask(vec![kept, gone]).await, given()),
            (found, u64::from(lost))
        );
        let news = ceg.news();
        let line = news
            .answers
            .iter()
            .find(|a| a.read == "root_edges_carried")
            .expect("a line");
        assert_eq!(
            (line.given, line.errs),
            (u64::from(lost), super::super::Errs::HoldsBack)
        );
    }
}

/// Somebody panics between two steps, with the lock. The lock goes on to the next writer, and the same call from another
/// thread ends the work: both backends are the same then, and nobody was told that nothing had changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_writer_that_panicked_is_finished_by_the_same_call() {
    use super::super::held::Step;
    use crate::federation::edition2::genesis::GenesisWrite;
    type Failed = super::super::Failed<crate::federation::Error>;
    let mut both = Both::new().await;
    let one = row(1, "chat:general", "S", 1, vec![]);
    let with = with_receipts(&one, &[receipt(1)]).expect("receipt");
    let object = |n: u8| HeldObject {
        object_id: RowId([40; 32]),
        statement_id: [n; 32],
        typ: GENESIS_BUNDLE_TYP.into(),
        kid: [n; 32],
        iss: "me".into(),
        bytes: object_bytes(GENESIS_BUNDLE_TYP),
    };
    let genesis = |new: &[u8], out: &[u8]| GenesisWrite {
        objects: new.iter().map(|n| object(*n)).collect(),
        drop_voices: out.iter().map(|n| [*n; 32]).collect(),
        ..GenesisWrite::default()
    };
    both.know([41; 32], RowId([40; 32]));
    both.know([42; 32], RowId([40; 32]));
    let (a, more) = (decoded(&one), decoded(&with));
    both.know(a.statement_id, a.row_id);
    let row_id = a.row_id;
    for step in [Step::Put, Step::Merge, Step::EraseVoice, Step::Erase] {
        if step == Step::EraseVoice {
            for d in [&both.sqlite as &dyn FederationDirectory, &both.ceg] {
                d.put_edition2_genesis(&genesis(&[41], &[]))
                    .await
                    .expect("one voice");
            }
        }
        Statements {
            store: &both.ceg.open.store,
            state: &both.ceg.open.held,
        }
        .panic_at(step);
        let before = both.moved().await[1];
        for again in [false, true] {
            let (ceg, a, more) = (&both.ceg, a.clone(), more.clone());
            let write = genesis(&[42], &[41]);
            // each try on a thread of its own, as two callers have
            let done = std::thread::scope(|scope| {
                let runtime = tokio::runtime::Handle::current();
                let work = async move {
                    match step {
                        Step::Put => ceg.put_edition2_statement(&a).await.map(|_| ()),
                        Step::Merge => ceg.put_edition2_statement(&more).await.map(|_| ()),
                        Step::EraseVoice => ceg.put_edition2_genesis(&write).await.map(|_| ()),
                        Step::Erase => {
                            let erase = move |s: Statements| {
                                Ok::<_, Failed>(s.erase(&mut s.lock(), &row_id)?)
                            };
                            ceg.statements("erase", erase).await.map(|_| ())
                        }
                    }
                };
                scope.spawn(move || runtime.block_on(work)).join()
            });
            assert_eq!(done.is_ok(), again, "{step:?}");
            if again {
                done.expect("joined").expect("the same call");
            } else {
                // the store has it already, and so nobody may go on with what was kept before
                let now = both.moved().await[1];
                assert!(
                    now.token != before.token,
                    "{step:?}: the generation stood still"
                );
            }
        }
        match step {
            Step::Put => assert!(both.sqlite.put_edition2_statement(&a).await.expect("put")),
            Step::Merge => assert!(!both
                .sqlite
                .put_edition2_statement(&more)
                .await
                .expect("put")),
            Step::EraseVoice => {
                let write = genesis(&[42], &[41]);
                both.sqlite
                    .put_edition2_genesis(&write)
                    .await
                    .expect("genesis");
            }
            Step::Erase => {
                let sqlite = &both.sqlite;
                hold(sqlite, row_id).await;
                assert_eq!(sqlite.drop_held_row(&row_id).await.expect("drop"), 1);
            }
        }
        both.same().await;
    }
    let facts = both
        .ceg
        .open
        .store
        .facts(spaces::RECEIPTS, &[], ALL)
        .unwrap();
    assert!(facts.is_empty(), "the receipts went with the row");
}

/// A damaged fact of merged receipts: the store opens, the statement is served as it came and at its first place, and the
/// same receipts from a peer mend it. The other statement keeps hers.
#[tokio::test(flavor = "multi_thread")]
async fn damaged_receipts_leave_the_statement_as_it_came() {
    for (index_is_kept, erased) in [(true, false), (false, false), (true, true)] {
        let folder = tempfile::tempdir().expect("folder");
        let rows: Vec<_> = (0..3)
            .map(|n| row(1, "chat:general", "S", n, vec![]))
            .collect();
        let with = |n: usize, r: u8| with_receipts(&rows[n], &[receipt(r)]).expect("receipt");
        let ids: Vec<Id> = rows.iter().map(|b| decoded(b).statement_id).collect();
        {
            let ceg = CegBackend::open(folder.path()).await.expect("open");
            for bytes in rows.iter().cloned().chain([with(0, 0xA7), with(1, 0xB8)]) {
                ceg.put_edition2_statement(&decoded(&bytes))
                    .await
                    .expect("put");
            }
        }
        damage_receipt(folder.path(), 0xA7);
        if !index_is_kept {
            std::fs::remove_file(folder.path().join("index")).expect("remove");
        }

        let ceg = CegBackend::open(folder.path())
            .await
            .expect("one damaged fact keeps no store shut");
        assert_eq!(
            ceg.news().served_without_merged_receipts,
            1,
            "and the host can count it"
        );
        let feed = || async {
            let page = ceg.edition2_statements_since(None, 10).await.expect("feed");
            page.into_iter()
                .map(|s| (s.cursor.statement_id, s.bytes))
                .collect::<Vec<_>>()
        };
        let (a, b, c) = (
            (ids[0], rows[0].clone()),
            (ids[1], with(1, 0xB8)),
            (ids[2], rows[2].clone()),
        );
        assert_eq!(
            feed().await,
            [a.clone(), c.clone(), b.clone()],
            "index kept: {index_is_kept}"
        );
        assert_eq!(
            ceg.edition2_statement(&ids[0]).await.expect("read"),
            Some(a.1)
        );
        let offered = decoded(&with(0, 0xA7));
        if erased {
            // the damaged fact goes with its statement
            let row = offered.row_id;
            let done = ceg.statements("erase", move |s| {
                Ok::<_, super::super::Failed<crate::federation::Error>>(
                    s.erase(&mut s.lock(), &row)?,
                )
            });
            assert_eq!(done.await.expect("erase"), 1);
            let facts = ceg.open.store.facts(spaces::RECEIPTS, &[], ALL).unwrap();
            assert_eq!(facts, [ids[1]]);
            assert_eq!(ceg.news().served_without_merged_receipts, 0);
            continue;
        }
        assert!(!ceg.put_edition2_statement(&offered).await.expect("again"));
        assert_eq!(
            feed().await,
            [c.clone(), b.clone(), (ids[0], offered.bytes.clone())]
        );
        drop(ceg);
        let ceg = CegBackend::open_anew(folder.path()).await.expect("open");
        let read = ceg.edition2_statement(&ids[0]).await.expect("read");
        assert_eq!(read, Some(offered.bytes), "and it stays mended");
        assert_eq!(ceg.news().served_without_merged_receipts, 0);
    }
}

/// One byte in this receipt, where the log of facts has it.
fn damage_receipt(folder: &std::path::Path, n: u8) {
    let mut found = 0;
    for file in std::fs::read_dir(folder).expect("folder") {
        let path = file.expect("file").path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !name.starts_with("own-") {
            continue;
        }
        let mut bytes = std::fs::read(&path).expect("read");
        let at = bytes.windows(40).position(|w| w == [n; 40]);
        if let Some(at) = at {
            bytes[at + 5] ^= 1;
            std::fs::write(&path, bytes).expect("write");
            found += 1;
        }
    }
    assert_eq!(found, 1);
}

/// What is lost with a damaged fact is one statement's merged receipts, and no voice. The host can count it, also when
/// the damage comes while the store is open.
#[tokio::test(flavor = "multi_thread")]
async fn damaged_receipts_are_counted_and_take_no_voice() {
    let folder = tempfile::tempdir().expect("folder");
    let ceg = CegBackend::open(folder.path()).await.expect("open");
    let row_id = RowId([40; 32]);
    // three voices of one signed object, the second with a receipt that came later
    let text = |n: u8| object_bytes(if n == 1 { GENESIS_BUNDLE_TYP } else { "x" });
    let voice = |n: u8, bytes: Vec<u8>| HeldObject {
        object_id: row_id,
        statement_id: [n; 32],
        typ: "x".into(),
        kid: [n; 32],
        iss: "me".into(),
        bytes,
    };
    let with = with_receipts(&text(2), &[receipt(0xA7)]).expect("receipt");
    for (n, bytes) in [(1, text(1)), (2, text(2)), (3, text(3)), (2, with.clone())] {
        ceg.put_edition2_object(&voice(n, bytes))
            .await
            .expect("put");
    }
    let voices = || async {
        let mut all = ceg.edition2_voices(&row_id).await.expect("voices");
        all.sort();
        all
    };
    let sorted = |mut all: Vec<Vec<u8>>| {
        all.sort();
        all
    };
    assert_eq!(voices().await, sorted(vec![text(1), with.clone(), text(3)]));
    assert_eq!(ceg.news().served_without_merged_receipts, 0);

    damage_receipt(folder.path(), 0xA7);
    for _ in 0..2 {
        assert_eq!(voices().await, sorted(vec![text(1), text(2), text(3)]));
        assert_eq!(
            ceg.news().served_without_merged_receipts,
            1,
            "one statement, however often read"
        );
    }
    ceg.put_edition2_object(&voice(2, with.clone()))
        .await
        .expect("again");
    assert_eq!(voices().await, sorted(vec![text(1), with, text(3)]));
    assert_eq!(ceg.news().served_without_merged_receipts, 0, "mended");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_changes_reach_as_far_back_as_sqlites() {
    let ceg = CegBackend::open_in_memory().await.expect("open");
    let a = decoded(&row(1, "chat:general", "S", 1, vec![]));
    ceg.put_edition2_statement(&a).await.expect("put");
    let from = ceg.edition2_generation().await.expect("one").expect("one");
    // `tests/ceg_rows_probe.rs` has SQLite's numbers
    let more = |n: usize| {
        ceg.statements("move", move |s| {
            s.move_for_a_test(n);
            Ok::<_, super::super::Failed<crate::federation::Error>>(())
        })
    };
    more(4095).await.expect("move");
    let changed = ceg.edition2_changed_since(&from).await.expect("read");
    assert_eq!(changed.expect("near").1.len(), 1);
    more(1).await.expect("move");
    assert_eq!(ceg.edition2_changed_since(&from).await.expect("read"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn proofs_are_kept_by_their_rules_and_go_with_the_statement() {
    let mut both = Both::new().await;
    world(&mut both).await;
    let mut ids = both.ids.clone();
    ids.push([7; 32]);
    let dirs: [&dyn FederationDirectory; 2] = [&both.sqlite, &both.ceg];
    for (some, rules) in [(&ids[..], "r1"), (&ids[2..5], "r2")] {
        for d in dirs {
            d.note_voice_proofs(some, rules).await.expect("note");
        }
    }
    for rules in ["r1", "r2", "r3"] {
        let mut said = vec![];
        for d in dirs {
            said.push(d.voice_proofs(rules).await.expect("proofs"));
        }
        assert_eq!(said[0], said[1], "{rules}");
    }
    let row = both.rows[3];
    assert_eq!(both.erase(row).await, 1);
    let left = both.ceg.voice_proofs("r2").await.expect("proofs");
    assert_eq!(left, both.sqlite.voice_proofs("r2").await.expect("proofs"));
}

/// A proof goes with its statement, whether it was written already or waits, and does not come back when the statement does.
/// The same after an open whose index was made again.
#[tokio::test(flavor = "multi_thread")]
async fn a_statement_that_comes_again_is_not_proven_by_an_old_proof() {
    let folder = tempfile::tempdir().expect("folder");
    let rows = [1, 2, 3].map(|n| decoded(&row(1, "chat:general", "S", n, vec![])));
    let ids = rows.each_ref().map(|r| r.statement_id);
    let sorted = |ids: &[[u8; 32]]| ids.iter().copied().collect::<BTreeSet<_>>();
    let proven = async |ceg: &CegBackend, rules: &str| {
        let all = ceg.voice_proofs(rules).await.expect("proofs");
        all.into_iter().collect::<BTreeSet<_>>()
    };
    let erase = async |ceg: &CegBackend, r: &AdmittedRow| {
        let row = r.row_id;
        let gone = ceg.statements("test", move |s| {
            Ok::<_, Failed<crate::store::Error>>(s.erase(&mut s.lock(), &row)?)
        });
        assert_eq!(gone.await.expect("erased"), 1);
    };
    let write_all = async |ceg: &CegBackend| {
        // any commit of facts takes along what waits
        ceg.removal_ack_put(&RowId([9; 32]), 1)
            .await
            .expect("a fact");
    };

    let ceg = CegBackend::open(folder.path()).await.expect("open");
    for r in &rows {
        assert!(ceg.put_edition2_statement(r).await.expect("put"));
    }
    ceg.note_voice_proofs(&ids, "r1").await.expect("note");
    assert_eq!(proven(&ceg, "r1").await, sorted(&ids), "while they wait");
    // the first goes while its proof waits, the second after it was written
    erase(&ceg, &rows[0]).await;
    assert_eq!(proven(&ceg, "r1").await, sorted(&ids[1..]));
    write_all(&ceg).await;
    assert_eq!(proven(&ceg, "r1").await, sorted(&ids[1..]));
    erase(&ceg, &rows[1]).await;
    assert_eq!(proven(&ceg, "r1").await, sorted(&ids[2..]));
    for r in &rows[..2] {
        assert!(ceg.put_edition2_statement(r).await.expect("put"));
    }
    assert_eq!(
        proven(&ceg, "r1").await,
        sorted(&ids[2..]),
        "they came again"
    );

    // under other rules a statement has its proof there alone; one that nobody proves again keeps the old one
    ceg.note_voice_proofs(&ids[1..], "r1").await.expect("note");
    write_all(&ceg).await;
    ceg.note_voice_proofs(&ids[1..2], "r2").await.expect("note");
    for written in [false, true] {
        assert_eq!(
            proven(&ceg, "r1").await,
            sorted(&ids[2..]),
            "written: {written}"
        );
        assert_eq!(
            proven(&ceg, "r2").await,
            sorted(&ids[1..2]),
            "written: {written}"
        );
        write_all(&ceg).await;
    }
    drop(ceg);
    std::fs::remove_file(folder.path().join("index")).expect("the index goes");
    let ceg = CegBackend::open_anew(folder.path()).await.expect("open");
    assert_eq!(proven(&ceg, "r1").await, sorted(&ids[2..]));
    assert_eq!(proven(&ceg, "r2").await, sorted(&ids[1..2]));
    // and an erasure finds the proof under whatever rules, though this process has noted none
    erase(&ceg, &rows[1]).await;
    erase(&ceg, &rows[2]).await;
    for rules in ["r1", "r2"] {
        assert!(proven(&ceg, rules).await.is_empty(), "{rules}");
    }
}

/// After a release that moved the rules of the proofs: the open makes nothing again, no proof of the old rules is given out, and the proof
/// that a read makes then takes the old one's place.
#[tokio::test(flavor = "multi_thread")]
async fn proofs_of_other_rules_are_not_given_out() {
    let folder = tempfile::tempdir().expect("folder");
    let rows = [1, 2].map(|n| decoded(&row(1, "chat:general", "S", n, vec![])));
    let ids = rows.each_ref().map(|r| r.statement_id);
    let ceg = CegBackend::open(folder.path()).await.expect("open");
    for r in &rows {
        assert!(ceg.put_edition2_statement(r).await.expect("put"));
    }
    ceg.note_voice_proofs(&ids, "verify-1").await.expect("note");
    drop(ceg);
    let ceg = CegBackend::open_anew(folder.path()).await.expect("open");
    assert!(ceg.news().mended.is_empty(), "{:?}", ceg.news().mended);
    let under = async |rules: &str| ceg.voice_proofs(rules).await.expect("proofs");
    assert_eq!(under("verify-2").await, [[0u8; 32]; 0]);
    assert_eq!(under("verify-1").await.len(), 2);
    ceg.note_voice_proofs(&ids[..1], "verify-2")
        .await
        .expect("note");
    assert_eq!(under("verify-2").await, ids[..1]);
    assert_eq!(under("verify-1").await, ids[1..]);
}

/// A proof that was left behind, as by a note beside an erasure, goes when its statement comes again.
#[tokio::test(flavor = "multi_thread")]
async fn a_proof_left_behind_goes_when_its_statement_comes() {
    let ceg = CegBackend::open_in_memory().await.expect("open");
    let one = decoded(&row(1, "chat:general", "S", 1, vec![]));
    let (id, of) = (one.statement_id, one.row_id);
    let proven = async || ceg.voice_proofs("r1").await.expect("proofs");
    ceg.note_voice_proofs(&[id], "r1").await.expect("note");
    assert!(proven().await.is_empty(), "it is not held");
    assert!(ceg.put_edition2_statement(&one).await.expect("put"));
    ceg.note_voice_proofs(&[id], "r1").await.expect("note");
    let left = ceg.statements("test", move |s| {
        // the erasure of the store alone, as after a cut
        s.store.erase(&of.0)?;
        Ok::<_, Failed<crate::store::Error>>(())
    });
    left.await.expect("left");
    assert_eq!(proven().await, [id], "it was left behind");
    assert!(ceg.put_edition2_statement(&one).await.expect("put"));
    assert!(proven().await.is_empty(), "it came anew");
}

/// The rule reads what somebody else wrote: it gives nothing for what it cannot read, and never panics.
#[test]
fn the_rule_reads_any_bytes() {
    use ceg_store::types::{Reading, Rule};
    let rule = super::super::rule::CegRule::default();
    let good = row(
        1,
        "chat:general",
        "S",
        1,
        vec![("author", t("A")), refs(&[("target", RowId([1; 32]))])],
    );
    assert_eq!(rule.read(&good).names, [[1; 32]]);
    let mut x = super::super::shifted(1);
    let mut random = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let mut read = 0;
    for _ in 0..3000 {
        let mut bad = good.clone();
        // the head and the payload; most of the rest is the signature
        for _ in 0..=random(3) {
            let at = random(400.min(bad.len()));
            bad[at] = random(256) as u8;
        }
        if random(3) == 0 {
            bad.truncate(random(good.len()));
        }
        read += usize::from(rule.read(&bad) != Reading::default());
    }
    println!("READ {read} of 3000");
    assert!((300..2700).contains(&read), "{read} of 3000 are read");
    for n in 0..good.len().min(500) {
        assert_eq!(rule.read(&good[..n]), Reading::default());
    }
    assert_eq!(rule.read(&[]), Reading::default());
}

/// A disk with this much room left refuses one step or another. **The generation moves for what was written and for nothing else**, and the
/// list of changes names no other row: a kept reading takes a named row that is not held for one that went. Asked again of the store that
/// has stopped, it is the same.
#[test]
fn a_refused_change_moves_nothing() {
    use super::super::held::New;
    use ceg_store::sim::SimFiles;
    let (new, held) = (
        row(1, "chat:general", "S", 1, vec![]),
        row(1, "chat:general", "S", 2, vec![]),
    );
    let more = with_receipts(&held, &[receipt(1)]).expect("a receipt");
    let all = [&new, &held].map(|b| decoded(b));
    let put = |s: Statements, bytes: &[&Vec<u8>]| {
        let of: Vec<_> = bytes.iter().map(|b| decoded(b)).collect();
        let new: Vec<New> = (of.iter().zip(bytes))
            .map(|(of, bytes)| New {
                statement: of.statement_id,
                row: of.row_id.0,
                bytes,
            })
            .collect();
        let put = s.put(&mut s.lock(), &new);
        put.map(|_| ())
    };
    let seen = |s: Statements| {
        all.each_ref()
            .map(|r| s.statement(&r.statement_id).unwrap())
    };
    // what was refused with nothing written, by the change and whether it was asked again; and with half of it written
    let (mut nothing, mut half) = (BTreeMap::new(), 0);
    let mut written = BTreeMap::new();
    for step in ["put", "merge", "both", "erase"] {
        for free in (0..90).map(|n| n * 50) {
            let files = SimFiles::new().deletes_are_safe();
            let ceg = CegBackend::open_on(&files).expect("a new store");
            let s = Statements {
                store: &ceg.open.store,
                state: &ceg.open.held,
            };
            put(s, &[&held]).expect("room");
            files.set_free(Some(free));
            for again in [false, true] {
                let (from, before) = (s.generation(), seen(s));
                let done = match step {
                    "put" => put(s, &[&new]),
                    "merge" => put(s, &[&more]),
                    "both" => put(s, &[&more, &new]),
                    _ => s.erase(&mut s.lock(), &all[1].row_id).map(|_| ()),
                };
                let after = seen(s);
                let changed = (0..2).filter(|n| before[*n] != after[*n]);
                let changed: BTreeSet<RowId> = changed.map(|n| all[n].row_id).collect();
                let (now, said) = s.changed_since(&from).expect("near");
                let said: BTreeSet<RowId> = said.into_iter().collect();
                assert_eq!(said, changed, "{step}, {free} bytes, {again}: {done:?}");
                assert_eq!(now == from, changed.is_empty(), "{step}, {free} bytes");
                *written.entry(step).or_insert(0) +=
                    usize::from(done.is_ok() && !changed.is_empty());
                if done.is_err() {
                    match changed.len() {
                        0 => *nothing.entry((step, again)).or_insert(0) += 1,
                        n => half += usize::from(step == "both" && n == 1),
                    }
                }
            }
        }
    }
    println!("refused with nothing written: {nothing:?}; half of it: {half}");
    println!("written: {written:?}");
    assert!(
        written.len() == 4 && written.values().all(|n| *n >= 10),
        "{written:?}"
    );
    assert_eq!(
        nothing.len(),
        6,
        "each but the erasure was refused, and once more: {nothing:?}"
    );
    // the store keeps room for an erasure, so none is refused
    assert_eq!(written["erase"], 90, "{written:?}");
    // a merge needs little room, so few sizes refuse it
    assert!(nothing.values().all(|n| *n >= 5), "{nothing:?}");
    assert!(nothing.values().sum::<usize>() >= 300, "{nothing:?}");
    assert!(half >= 5, "half of it: {half}");
}

/// **The index breaks while the node runs, and with it goes the id of a statement that is damaged.** Nobody had read that one, so nothing names it: only the
/// number of the losses says it. As after an open, nothing is deleted before the host has seen that number, and its word for it counts at once.
#[tokio::test]
async fn a_loss_that_comes_while_the_node_runs_holds_a_delete_back() {
    use crate::federation::FederationDirectory as _;
    use ceg_store::sim::{Fault, SimFiles};
    let (mut broke, mut lost) = (0, 0);
    for at in 0..40 {
        for hurt in [false, true] {
            let files = SimFiles::new().deletes_are_safe();
            let ceg = CegBackend::open_on(&files).expect("a new store");
            let all: Vec<_> = (0..4)
                .map(|n| decoded(&row(1, "chat:general", "S", n, vec![])))
                .collect();
            for one in &all {
                assert!(ceg.put_edition2_statement(one).await.unwrap());
            }
            if hurt {
                // in the head of its record
                let disk = files.disk();
                let id = |w: &[u8]| w == all[1].statement_id;
                let place = disk.0["log-00000001"].windows(32).position(id);
                assert!(files.damage("log-00000001", place.unwrap() as u64, 1));
            }
            files.fail_at(files.operations() + at, Fault::Sync);
            _ = ceg.open.store.flush();
            files.heal();
            let news = ceg.open.store.index_news();
            if news.iter().all(|n| n.made_again != Some(true)) {
                continue;
            }
            broke += 1;
            let said = news.iter().any(|n| n.statements_lost);
            assert_eq!(said, hurt, "{at}: {news:?}");
            let act = hex::encode([7; 32]);
            // as who judges the act asks it
            let tombstones = async || ceg.deleting(ceg.purge_tombstones_of(&act)).await.0;
            assert_eq!(tombstones().await.is_err(), hurt, "{at}");
            if hurt {
                lost += 1;
                let losses = ceg.news().losses.statements;
                let seen = ceg.lost_statements_were_looked_at(losses, &[]).await;
                assert!(losses > 0 && seen.unwrap(), "{at}: {losses}");
                assert!(tombstones().await.unwrap().is_empty());
            }
        }
    }
    println!("the index broke {broke} times, and a statement went with it {lost} times");
    assert!(broke > lost && lost > 0, "{broke}, {lost}");
}

/// **A statement is lost and nobody knows which, and at the start the disk has only so much room.** The store does not open then, or it has written the loss
/// down and nothing is deleted. With room again the next open says the same.
#[tokio::test]
async fn a_loss_on_a_full_disk_holds_a_delete_back() {
    use crate::federation::FederationDirectory as _;
    use ceg_store::sim::SimFiles;
    let files = SimFiles::new().deletes_are_safe();
    let ceg = CegBackend::open_on(&files).expect("a new store");
    let all: Vec<_> = (0..4)
        .map(|n| decoded(&row(1, "chat:general", "S", n, vec![])))
        .collect();
    for one in &all {
        assert!(ceg.put_edition2_statement(one).await.unwrap());
    }
    drop(ceg);
    let mut disk = files.disk();
    let mut log = (*disk.0["log-00000001"]).clone();
    let id = |w: &[u8]| w == all[1].statement_id;
    let place = log.windows(32).position(id).expect("its record");
    log[place] ^= 1;
    disk.0
        .insert("log-00000001".into(), std::sync::Arc::new(log));
    disk.0.remove("index");
    let act = hex::encode([7; 32]);
    let held_back = async |ceg: &CegBackend| {
        let said = ceg.deleting(ceg.purge_tombstones_of(&act)).await.0;
        said.is_err() && ceg.news().losses.statements > 0
    };
    let (mut shut, mut full, mut open) = (0, 0, 0);
    for free in (0..200).map(|n| n * 2048) {
        let files = SimFiles::from_disk(disk.clone(), false).deletes_are_safe();
        files.set_free(Some(free));
        match CegBackend::open_on(&files) {
            Err(_) => shut += 1,
            Ok(ceg) => {
                assert!(held_back(&ceg).await, "{free}: {:?}", ceg.news().losses);
                let put = ceg.put_edition2_statement(&all[1]).await;
                full += usize::from(put.is_err());
                open += 1;
            }
        }
        files.set_free(None);
        let ceg = CegBackend::open_on(&files).expect("there is room");
        assert!(held_back(&ceg).await, "{free}, with room again");
    }
    println!("no room to open: {shut}; open: {open}, and too full for one more row: {full}");
    assert!(shut > 0 && open > 0, "{shut}, {open}");
}

/// Who judges an act can read its header more than once, and those of others in between. What was met since the first time counts, and what another act was
/// judged by does not.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn what_was_met_since_the_judging_began_holds_a_delete_back() {
    use crate::federation::FederationDirectory as _;
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let one = decoded(&row(1, "quarantine:{state}", "a", 1, vec![]));
    assert!(ceg.put_edition2_statement(&one).await.unwrap());
    let damaged = ceg.for_tests().damage_statement(&one.statement_id).await;
    damaged.unwrap();
    let act = |n: u8| hex::encode([n; 32]);
    let judged = async {
        let dir: &dyn crate::federation::FederationDirectory = &ceg;
        // the first act meets it, and is held back though its header is read again
        dir.purge_execution(&act(1)).await.unwrap();
        assert!(dir.edition2_voices(&one.row_id).await.unwrap().is_empty());
        dir.purge_execution(&act(2)).await.unwrap();
        dir.purge_execution(&act(1)).await.unwrap();
        let held = dir.purge_tombstones_of(&act(1)).await;
        assert!(held.unwrap_err().to_string().contains("damaged"));
        // asked again without meeting it, it goes on, and so does another one
        assert!(dir.purge_tombstones_of(&act(1)).await.unwrap().is_empty());
        dir.purge_execution(&act(2)).await.unwrap();
        assert!(dir.purge_tombstones_of(&act(2)).await.unwrap().is_empty());
    };
    let ((), met) = ceg.deleting(judged).await;
    assert_eq!(met.unwrap(), [one.row_id]);
    // and outside of such a call nothing is held back
    let dir: &dyn crate::federation::FederationDirectory = &ceg;
    assert!(dir.edition2_voices(&one.row_id).await.unwrap().is_empty());
    assert!(dir.purge_tombstones_of(&act(1)).await.unwrap().is_empty());
}
