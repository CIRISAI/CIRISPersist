//! What SQLite answers for statements, and how each is found: the claims of
//! `design/ceg-store/step2/ROWS.md` that were run (CIRISPersist#1389).
//!
//! The second backend has to give the same answers. This file pins them on SQLite as it is.
// These are SQLite's own numbers and tables. `src/store/ceg/rows/tests.rs` asks both backends.
#![cfg(all(feature = "sqlite", not(feature = "ceg-under-test")))]

use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::fold::FoldRecord;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::with_receipts;
use ciris_persist::federation::edition2::store::{Generation, HeldObject, StatementCursor};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const ME: &str = "urn:ietf:params:oauth:ckt:sha-256:me";
const CHAT: &str = "chat:general";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

/// Row `n` by `ME` about `sub`, as the key of `seed` voices it.
fn row(seed: u8, sub: &str, n: u64, more: Vec<(&str, Value)>) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    let mut p = vec![("asserted_at", Value::Uint(1_000 + n)), ("author", t(ME))];
    p.extend(more);
    sign_row_statement(&key, ME, sub, "scores", CHAT, &map(p), vec![]).expect("sign")
}

fn refs(names: &[(&str, RowId)]) -> Vec<(&'static str, Value)> {
    let names = names.iter().map(|(r, id)| (*r, row_ref(&id.0))).collect();
    vec![("refs", map(names))]
}

fn id_of(bytes: &[u8]) -> [u8; 32] {
    decode_statement(bytes).expect("decode").statement_id
}

/// Put a statement: its row, its id, and whether it was new.
async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> (RowId, [u8; 32], bool) {
    let a = decode_statement(bytes).expect("decode");
    let new = d.put_edition2_statement(&a).await.expect("put");
    (a.row_id, a.statement_id, new)
}

async fn generation(d: &dyn FederationDirectory) -> Generation {
    let g = d.edition2_generation().await.expect("generation");
    g.expect("sqlite keeps one")
}

/// How many times the generation moved since `from`, and the rows it says changed.
async fn moved(d: &dyn FederationDirectory, from: &Generation) -> (u64, Vec<RowId>) {
    let (now, rows) = d
        .edition2_changed_since(from)
        .await
        .expect("changed")
        .expect("near enough");
    assert_eq!(now, generation(d).await);
    assert_eq!(now.token == from.token, now.seq == from.seq);
    (now.seq - from.seq, rows)
}

/// The smallest thing the store takes for a receipt.
fn receipt(n: u8) -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![n])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(vec![0xa0]),
            Value::Map(vec![(Value::int(396), vdp)]),
            Value::Null,
            Value::Bytes(vec![n; 64]),
        ])),
    ))
}

fn rising<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

struct Open {
    engine: Engine,
    home: tempfile::TempDir,
}

impl Open {
    async fn new() -> Self {
        let home = tempfile::tempdir().expect("tempdir");
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x62; 32]),
            "ceg-rows-probe".into(),
            None,
            None,
        ));
        let dsn = format!("sqlite:///{}", home.path().join("p.db").display());
        let engine = Engine::with_signer(signer, &dsn).await.expect("engine");
        Open { engine, home }
    }

    fn sql(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.home.path().join("p.db")).expect("open the file")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_generation_moves_with_each_changed_statement_and_with_nothing_else() {
    let open = Open::new().await;
    let dir = open.engine.federation_directory();
    let d = dir.as_ref();

    let g = generation(d).await;
    assert_eq!(moved(d, &g).await, (0, vec![]));
    let one = row(1, ME, 1, vec![]);
    let (r, s, new) = put(d, &one).await;
    assert!(new);
    assert_eq!(moved(d, &g).await, (1, vec![r]));

    let g = generation(d).await;
    assert!(!put(d, &one).await.2);
    assert_eq!(moved(d, &g).await, (0, vec![]), "put again");
    assert_eq!(put(d, &row(2, ME, 1, vec![])).await.0, r);
    assert_eq!(moved(d, &g).await, (1, vec![r]), "a second voice");

    // Proofs and the fold's records do not move it. A proof of a statement not held is passed over.
    let g = generation(d).await;
    d.note_voice_proofs(&[s, [7; 32]], "r1")
        .await
        .expect("note");
    assert_eq!(d.voice_proofs("r1").await.expect("proofs"), [s]);
    d.note_voice_proofs(&[s], "r2").await.expect("note");
    assert!(d.voice_proofs("r1").await.expect("proofs").is_empty());
    assert_eq!(d.voice_proofs("r2").await.expect("proofs"), [s]);
    hold(d, r).await;
    assert_eq!(moved(d, &g).await, (0, vec![]));

    // A drop moves it once for each voice, and names the row once.
    assert_eq!(d.drop_held_row(&r).await.expect("drop"), 2);
    assert_eq!(moved(d, &g).await, (2, vec![r]));
    assert!(d.voice_proofs("r2").await.expect("proofs").is_empty());

    // A signed object moves it. It is in the feed and has voices, and it is no row.
    let o = HeldObject {
        object_id: RowId([5; 32]),
        statement_id: [6; 32],
        typ: "ceg-genesis-bundle/2".into(),
        kid: [1; 32],
        iss: ME.into(),
        bytes: vec![1, 2, 3],
    };
    let g = generation(d).await;
    assert!(d.put_edition2_object(&o).await.expect("put"));
    assert_eq!(moved(d, &g).await, (1, vec![o.object_id]));
    let feed = d.edition2_statements_since(None, 1000).await.expect("feed");
    assert_eq!(feed.last().expect("one").bytes, o.bytes);
    assert_eq!(
        d.edition2_voices(&o.object_id).await.expect("voices").len(),
        1
    );
    let heads = d.edition2_row_heads(&[o.object_id]).await.expect("heads");
    assert!(heads.is_empty());
    let signed = RowSelector::Signer(identity_ref(&o.kid));
    assert!(d
        .edition2_rows_where(&signed)
        .await
        .expect("signer")
        .is_empty());

    // It reaches 4,095 changes back.
    let (sql, far) = (open.sql(), generation(d).await);
    let change = || {
        sql.execute(
            "UPDATE ceg_statements SET iss = iss WHERE statement_id = ?1",
            [&o.statement_id[..]],
        )
        .expect("change")
    };
    (0..4095).for_each(|_| assert_eq!(change(), 1));
    assert_eq!(moved(d, &far).await, (4095, vec![o.object_id]));
    change();
    assert_eq!(d.edition2_changed_since(&far).await.expect("changed"), None);
}

/// Say that the fold holds this row, so that it can be dropped.
async fn hold(d: &dyn FederationDirectory, row_id: RowId) {
    let record = FoldRecord {
        row_id,
        family: CHAT.into(),
        tier: "local".into(),
        replicated: false,
        plane: "p".into(),
        slot: "s".into(),
        held: Some(("why".into(), "detail".into())),
        reads: Default::default(),
    };
    d.put_fold_record(&record).await.expect("fold record");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_later_receipt_changes_the_held_bytes_and_the_place_in_the_feed() {
    let open = Open::new().await;
    let dir = open.engine.federation_directory();
    let d = dir.as_ref();
    let one = row(1, ME, 1, vec![]);
    let (r, s, _) = put(d, &one).await;
    put(d, &row(1, ME, 2, vec![])).await;
    let held = d.edition2_first_held_each(&r).await.expect("first held");

    let g = generation(d).await;
    let with_one = with_receipts(&one, &[receipt(1)]).expect("receipt");
    assert!(!put(d, &with_one).await.2, "not a new statement");
    assert_eq!(moved(d, &g).await, (1, vec![r]));
    assert_eq!(
        d.edition2_statement(&s).await.expect("read"),
        Some(with_one.clone())
    );
    assert_eq!(
        d.edition2_first_held_each(&r).await.expect("first held"),
        held
    );
    let feed = d.edition2_statements_since(None, 1000).await.expect("feed");
    let last = feed.last().expect("one");
    assert_eq!((last.cursor.statement_id, &last.bytes), (s, &with_one));
    assert_eq!(
        feed.iter().filter(|x| x.cursor.statement_id == s).count(),
        1
    );

    let g = generation(d).await;
    put(d, &with_one).await;
    put(d, &one).await;
    assert_eq!(moved(d, &g).await, (0, vec![]), "nothing that is not held");
    put(d, &with_receipts(&one, &[receipt(2)]).expect("receipt")).await;
    let both = with_receipts(&one, &[receipt(1), receipt(2)]);
    assert_eq!(d.edition2_statement(&s).await.expect("read"), both);

    // What is no receipt is not held.
    let bare = row(1, ME, 3, vec![]);
    let odd = with_receipts(&bare, &[vec![1, 2, 3]]).expect("no receipt");
    assert_ne!(odd, bare);
    let (_, s, _) = put(d, &odd).await;
    assert_eq!(d.edition2_statement(&s).await.expect("read"), Some(bare));
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_are_in_order_of_id_and_after_is_left_out() {
    let open = Open::new().await;
    let dir = open.engine.federation_directory();
    let d = dir.as_ref();
    let to = |scope: &str| vec![("cohort_scope", t(scope)), ("for_key_id", t("K-to"))];
    for n in 0..50u64 {
        let scope = if n % 3 == 0 { "self" } else { "federation" };
        put(d, &row(1, &format!("S-{}", n % 7), n, to(scope))).await;
    }
    let two = |seed| row(seed, ME, 90, vec![]);
    let (r, ..) = put(d, &two(1)).await;
    put(d, &two(2)).await;

    let all = d
        .edition2_rows_of_key(ME, None, usize::MAX)
        .await
        .expect("rows");
    assert_eq!((all.len(), rising(&all)), (51, true));
    // from every row: one has the key as `sub` too, and is found from both sides
    for (n, after) in all.iter().enumerate() {
        let page = d.edition2_rows_of_key(ME, Some(after), 3).await;
        let page = page.expect("page");
        assert_eq!(page, all[n + 1..all.len().min(n + 4)]);
    }
    assert!(d
        .edition2_rows_of_key(ME, None, 0)
        .await
        .expect("none")
        .is_empty());
    let open_rows = d
        .edition2_rows_open_of_key(ME, None, 1000)
        .await
        .expect("open");
    // 17 of the 50 state `self`; the row that states nothing is open
    assert_eq!((open_rows.len(), rising(&open_rows)), (34, true));
    let addressed = d.edition2_rows_addressed_to("K-to", None, 1000).await;
    let addressed = addressed.expect("addressed");
    assert_eq!((addressed.len(), rising(&addressed)), (50, true));
    assert_eq!(d.edition2_rows_of_family(CHAT).await.expect("family"), all);
    let authored = d.edition2_rows_authored_in_family(CHAT, ME).await;
    assert_eq!(authored.expect("authored"), all);
    // the word for "no address" is an address like any other
    let none = d
        .edition2_rows_at_address(CHAT, "none")
        .await
        .expect("none");
    assert_eq!(none, all);

    let subs = d
        .edition2_subs_of_family(CHAT, None, 100)
        .await
        .expect("subs");
    assert_eq!(subs, ["S-0", "S-1", "S-2", "S-3", "S-4", "S-5", "S-6", ME]);
    let subs = d.edition2_subs_of_family(CHAT, Some("S-3"), 2).await;
    assert_eq!(subs.expect("subs"), ["S-4", "S-5"]);

    let ids = |v: Vec<Vec<u8>>| v.iter().map(|b| id_of(b)).collect::<Vec<_>>();
    let about = ids(d
        .edition2_statements_about(CHAT, "S-1")
        .await
        .expect("about"));
    assert_eq!((about.len(), rising(&about)), (7, true));
    let voices = ids(d.edition2_voices(&r).await.expect("voices"));
    assert_eq!((voices.len(), rising(&voices)), (2, true));

    let hex = d
        .edition2_statement_ids_since(None, 5000)
        .await
        .expect("ids");
    assert!(rising(&hex) && hex.len() >= 52);
    let first = <[u8; 32]>::try_from(hex::decode(&hex[0]).expect("hex")).expect("32 bytes");
    let next = d.edition2_statement_ids_since(Some(&first), 1).await;
    assert_eq!(next.expect("ids"), hex[1..2]);

    let feed = d.edition2_statements_since(None, 5000).await.expect("feed");
    let times: Vec<i64> = feed.iter().map(|x| x.cursor.admitted_us).collect();
    assert_eq!((feed.len(), rising(&times)), (hex.len(), true));
    let next = d.edition2_statements_since(Some(&feed[3].cursor), 2).await;
    assert_eq!(next.expect("feed"), feed[4..6]);
    let before = StatementCursor {
        statement_id: [0; 32],
        ..feed[3].cursor
    };
    let next = d.edition2_statements_since(Some(&before), 1).await;
    assert_eq!(next.expect("feed"), feed[3..4], "time and id are one pair");
}

#[tokio::test(flavor = "multi_thread")]
async fn names_missing_rows_and_dropped_rows() {
    let open = Open::new().await;
    let dir = open.engine.federation_directory();
    let d = dir.as_ref();
    let ask = |s: RowSelector| async move { d.edition2_rows_where(&s).await.expect("selector") };
    let naming = |id: RowId, role: &'static str| async move {
        d.edition2_rows_naming(&id, role).await.expect("naming")
    };
    let (missing, unknown) = (RowId([9; 32]), RowId([8; 32]));
    let head = put(d, &row(1, ME, 0, vec![])).await.0;
    let named = refs(&[("target", head), ("prev", head)]);
    let w = put(d, &row(1, ME, 1, named)).await.0;
    let x = put(d, &row(1, ME, 2, refs(&[("target", missing)]))).await.0;

    assert_eq!(naming(head, "target").await, [w]);
    assert_eq!(naming(head, "prev").await, [w]);
    assert!(naming(head, "head").await.is_empty());
    assert!(ask(RowSelector::Past(vec![x])).await.contains(&missing));
    assert_eq!(ask(RowSelector::Past(vec![unknown])).await, [unknown]);
    assert!(ask(RowSelector::Over(vec![unknown])).await.is_empty());
    assert_eq!(ask(RowSelector::Over(vec![missing])).await, [x]);

    // A dropped row answers as if it had never been held.
    hold(d, w).await;
    assert_eq!(d.drop_held_row(&w).await.expect("drop"), 1);
    assert!(naming(head, "target").await.is_empty());
    assert!(d.edition2_voices(&w).await.expect("voices").is_empty());
    assert!(d.edition2_row_heads(&[w]).await.expect("heads").is_empty());
    assert_eq!(ask(RowSelector::Over(vec![head])).await, [head]);
    assert_eq!(d.edition2_first_held_us(&w).await.expect("held"), None);
    assert!(d
        .edition2_first_held_each(&w)
        .await
        .expect("held")
        .is_empty());

    // This door leaves the names, so one read still answers the row and the selector does not. No code calls
    // it: the known difference of the new backend, which does not copy this.
    let voice = |seed| row(seed, ME, 3, refs(&[("target", head)]));
    let y = put(d, &voice(1)).await.0;
    put(d, &voice(2)).await;
    let first = d.edition2_first_held_us(&y).await.expect("held");
    let tombstone = "INSERT INTO purge_tombstones (notice_id, ordinal, plane, record_ref) \
                     VALUES ('n', 0, 'attestation', ?1)";
    open.sql().execute(tombstone, [y.hex()]).expect("tombstone");
    let gone = d.purge_delete_tombstoned_statements(&y.hex()).await;
    assert_eq!(gone.expect("purge"), 2);
    assert_eq!(naming(head, "target").await, [y]);
    assert!(ask(RowSelector::Naming(head)).await.is_empty());

    // Put again, it is a new one with a new time.
    assert!(put(d, &voice(1)).await.2);
    assert!(d.edition2_first_held_us(&y).await.expect("held") > first);
}
