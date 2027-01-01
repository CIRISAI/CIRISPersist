//! CIRISPersist#1362: the result observation producer.
//! `ask::produce::result_observation` drafts `observation:result:{kind}:v1`
//! (CC 3.1.9.4), the node's key signs it, Verify's family check passes it, the
//! statement door lands it, and it reads back with its members: for a node with
//! no owner, and for the same node once a person owns it. On sqlite, and on
//! postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_kernel5::signers::{may_sign, Answer as MaySign, Refusal, SignerFacts};
use ciris_persist::ask::produce::{
    claim_withdraw, further_voice, owner_binding, result_observation, BindingScope,
    BytesDescriptor, Pen, ResultObservation,
};
use ciris_persist::ask::rows::{decode_statement, load_row, Loaded};
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::edition2::emit::{draft_row, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::{hash_digest_value, Digest32};
use erase_scene::{person, typed_person, Person};
use sha2::{Digest, Sha256};

const REQUEST: &[u8] = b"GET https://api.met.no/weather?key=secret:met-no";
const RESPONSE: &[u8] = b"{\"air_temperature\": 3.5}";
const KINDS: [&str; 3] = ["llm", "search", "http"];

fn sha(b: &[u8]) -> Digest32 {
    Sha256::digest(b).into()
}

fn family() -> String {
    ciris_verify_core::namespace_match::family_id("observation:result:{kind}")
}

/// The digests one answered call is described by.
struct Call {
    call: Digest32,
    unit: Digest32,
    request: Digest32,
    response: Digest32,
}

fn call() -> Call {
    Call {
        call: sha(b"the call's fingerprint"),
        unit: sha(b"the adapter"),
        request: sha(REQUEST),
        response: sha(RESPONSE),
    }
}

fn obs<'a>(c: &'a Call, kind: &'a str, status: &'a str, at: u64) -> ResultObservation<'a> {
    ResultObservation {
        kind,
        call: &c.call,
        unit: &c.unit,
        endpoint: "api.met.no/weather",
        request: BytesDescriptor {
            digest: &c.request,
            size: REQUEST.len() as u64,
        },
        response: Some(BytesDescriptor {
            digest: &c.response,
            size: RESPONSE.len() as u64,
        }),
        status,
        further_evidence: &[],
        asserted_at_ms: at,
        at: BindingScope::SelfScope,
        head: None,
        replaces: None,
    }
}

fn payload_of(d: &Draft) -> Value {
    cde::decode(&d.payload).expect("payload decodes")
}

fn descriptor(digest: &Digest32, size: usize) -> Value {
    let mut m = vec![
        (Value::Text("digest".into()), hash_digest_value(digest)),
        (Value::Text("size".into()), Value::Uint(size as u64)),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    Value::Map(m)
}

/// `refs.{role}` as the row's own reference.
fn names(payload: &Value, role: &str) -> Option<Value> {
    payload.get_text("refs")?.get_text(role).cloned()
}

fn row_reference(id: &Digest32) -> Value {
    Value::Array(vec![Value::Uint(2), hash_digest_value(id)])
}

fn verdict(what: &str, statement: &[u8], kd: &KeyRecordDirectory) -> Digest32 {
    let ctx = SelectContext {
        act: Some(Act::Own),
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, .. } => row.row_id,
        FamilyVerdict::Waiting(m) => panic!("{what}: Verify says Waiting on {m:?}"),
        FamilyVerdict::Invalid(i) => panic!("{what}: Verify says Invalid: {i:?}"),
        FamilyVerdict::FamilyInvalid(f) => panic!("{what}: Verify says FamilyInvalid: {f:?}"),
    }
}

/// Signs `o` as `n`, asks Verify and the door, and reads the row back whole.
/// Returns its statement and id.
async fn lands(
    n: &Person,
    kd: &KeyRecordDirectory,
    c: &Call,
    o: &ResultObservation<'_>,
) -> (Vec<u8>, RowId) {
    let e = &n.engine;
    let what = format!("{} {} head={}", o.kind, o.status, o.head.is_some());
    let d = result_observation(&n.pen, o).expect("draft");
    let st = e.sign_draft(&d).await.expect("the node signs");
    let id = RowId(verdict(&what, &st, kd));
    let out = e.put_edition2_statement(&st, None).await.expect("landed");
    assert!(
        matches!(out, StatementOutcome::Row { row_id, new: true } if row_id == id),
        "{what}: {out:?}"
    );
    let dir = e.federation_directory();
    let held = dir.edition2_voices(&id).await.unwrap();
    assert_eq!(held.len(), 1, "{what}: one voice, the node's");
    let r = decode_statement(&held[0]).expect("decodes");
    // First-person: attesting = attested = signer, and nobody else is named.
    assert_eq!((r.iss.as_str(), r.sub.as_str()), (&*n.pen.iss, &*n.pen.iss));
    assert_eq!(
        r.row_type,
        if o.replaces.is_some() {
            "supersedes"
        } else {
            "scores"
        }
    );
    assert_eq!(r.asserted_at_ms, o.asserted_at_ms);
    let p = &r.payload;
    let text = |m: &str| p.get_text(m).and_then(Value::as_text).map(str::to_owned);
    assert_eq!(text("witness_relation").as_deref(), Some("self"));
    assert_eq!(text("cohort_scope").as_deref(), Some("self"));
    assert_eq!(
        text("dimension"),
        Some(format!("observation:result:{}:v1", o.kind))
    );
    assert_eq!(text("endpoint").as_deref(), Some(o.endpoint));
    assert_eq!(text("status").as_deref(), Some(o.status));
    assert_eq!(p.get_text("call"), Some(&hash_digest_value(&c.call)));
    assert_eq!(p.get_text("unit"), Some(&hash_digest_value(&c.unit)));
    assert_eq!(
        p.get_text("request"),
        Some(&descriptor(&c.request, REQUEST.len()))
    );
    // what came back, and where nothing did neither it nor any evidence
    let came = o.response.map(|r| (r.digest, r.size as usize));
    let response = came.map(|(digest, size)| descriptor(digest, size));
    assert_eq!(p.get_text("response"), response.as_ref(), "{what}");
    let cited = p.get_text("evidence_refs").and_then(Value::as_array);
    assert_eq!(cited.is_some(), came.is_some(), "{what}");
    if let (Some(cited), Some((digest, _))) = (cited, came) {
        assert_eq!(cited[0], hash_digest_value(digest), "{what}");
        assert_eq!(cited.len(), 1 + o.further_evidence.len());
    }
    assert!(p.get_text("subject_key_ids").is_none());
    assert!(p.get_text("valid_until").is_none());
    assert_eq!(
        names(p, "head"),
        o.head.map(row_reference),
        "{what}: refs.head"
    );
    (st, id)
}

/// `owner` owns `node`: the binding the owner signs and the node accepts.
async fn owns(owner: &Person, node: &Person) {
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .unwrap();
    let offered = owner.engine.sign_draft(&d).await.unwrap();
    let voice = further_voice(&offered, &node.pen).unwrap();
    let accepted = node.engine.sign_draft(&voice).await.unwrap();
    for st in [&offered, &accepted] {
        node.engine.put_edition2_statement(st, None).await.unwrap();
    }
}

/// `by` writes, by hand, a row about `about` with the members of `like`.
async fn forged(by: &Person, author: &Pen, about: &Pen, row_type: &str, like: &Draft) -> Vec<u8> {
    let Value::Map(mut m) = payload_of(like) else {
        panic!("payload map")
    };
    for (k, v) in &mut m {
        if k.as_text() == Some("author") {
            *v = Value::Text(author.iss.clone());
        }
    }
    let d = draft_row(
        &by.pen.kid,
        &by.pen.iss,
        &about.iss,
        row_type,
        &family(),
        &Value::Map(m),
    )
    .expect("hand draft");
    by.engine.sign_draft(&d).await.unwrap()
}

/// No fact speaks for the signer beside its own key.
struct NoFacts;
impl SignerFacts for NoFacts {
    fn seat_role(&self, _: &str) -> bool {
        false
    }
    fn roster_member(&self) -> bool {
        false
    }
    fn minter(&self) -> bool {
        false
    }
    fn steward(&self) -> bool {
        false
    }
    fn registered(&self) -> bool {
        true
    }
    fn delegated(&self, _: &str) -> bool {
        false
    }
}

/// The kernel's `signer_rule` for a held row: its signer over its subject.
fn signer_counts(statement: &[u8]) -> MaySign {
    let r = decode_statement(statement).unwrap();
    let dimension = r
        .payload
        .get_text("dimension")
        .and_then(Value::as_text)
        .unwrap();
    let name = dimension.strip_suffix(":v1").unwrap();
    may_sign(name, &r.iss, Some(&r.sub), None, &NoFacts)
}

async fn withdrawn(n: &Person, id: &RowId) -> bool {
    let dir = n.engine.federation_directory();
    let Loaded::Row(r) = load_row(dir.as_ref(), id).await.unwrap() else {
        panic!("row not held")
    };
    matches!(withdrawn_held(dir.as_ref(), &r).await.unwrap(), Ok(Some(_)))
}

/// `n` is the node on `dsn`; `s` seeds the keys.
async fn run(dsn: &str, s: u8) {
    let c = call();
    let n = typed_person(s, dsn, "node").await;
    let owner = person(s + 1, "sqlite::memory:").await;
    let other = typed_person(s + 2, "sqlite::memory:", "node").await;
    let e = &n.engine;
    let mut kd = KeyRecordDirectory::new();
    for r in [&n.record, &owner.record, &other.record] {
        kd.insert(r.clone()).expect("record filed");
        e.put_edition2_statement(r, None).await.expect("key record");
    }
    let dir = e.federation_directory();

    // 1. A node nobody owns: it has no binding to state, and each kind lands.
    assert!(e
        .trace_owner_heads(&n.pen.iss)
        .await
        .unwrap()
        .head
        .is_none());
    for (i, kind) in KINDS.into_iter().enumerate() {
        lands(&n, &kd, &c, &obs(&c, kind, "answered", 1_000 + i as u64)).await;
    }

    // 2. The same node, owned: the row states the binding it signs under.
    owns(&owner, &n).await;
    let head = e
        .trace_owner_heads(&n.pen.iss)
        .await
        .unwrap()
        .head
        .expect("the owner's binding")
        .0;
    let extra = [c.request];
    for (i, kind) in KINDS.into_iter().enumerate() {
        let mut o = obs(&c, kind, "answered", 2_000 + i as u64);
        o.head = Some(&head);
        o.further_evidence = &extra;
        lands(&n, &kd, &c, &o).await;
    }
    // The door asks no head of it: a row drafted before the owner was read, or
    // by a caller that forgets it, lands too.
    lands(&n, &kd, &c, &obs(&c, "http", "answered", 2_100)).await;
    // Nothing came back: Verify and the door take the row without a response.
    for (i, status) in ["refused", "failed"].into_iter().enumerate() {
        let mut o = obs(&c, "http", status, 2_200 + i as u64);
        (o.response, o.head) = (None, Some(&head));
        lands(&n, &kd, &c, &o).await;
    }

    // 3. Two rows of one call are both held, and neither ends the other.
    let mut o = obs(&c, "http", "answered", 3_000);
    o.head = Some(&head);
    let (first, first_id) = lands(&n, &kd, &c, &o).await;
    o.asserted_at_ms = 3_001;
    let (_, second_id) = lands(&n, &kd, &c, &o).await;
    for id in [&first_id, &second_id] {
        assert_eq!(dir.edition2_voices(id).await.unwrap().len(), 1);
        assert!(dir
            .edition2_rows_naming(id, "target")
            .await
            .unwrap()
            .is_empty());
    }

    // 4. A replacement names its target. Another key cannot draft one, and one it
    // writes by hand counts for nothing.
    let mut r = obs(&c, "http", "failed", 4_000);
    r.head = Some(&head);
    r.replaces = Some(&first);
    assert!(result_observation(&other.pen, &r).is_err());
    let (_, replacement) = lands(&n, &kd, &c, &r).await;
    let held = dir.edition2_voices(&replacement).await.unwrap();
    assert_eq!(
        names(&decode_statement(&held[0]).unwrap().payload, "target"),
        Some(row_reference(&first_id.0))
    );
    assert_eq!(
        dir.edition2_rows_naming(&first_id, "target").await.unwrap(),
        vec![replacement]
    );

    let plain = result_observation(&n.pen, &o).unwrap();
    let ends = result_observation(&n.pen, &r).unwrap();
    // Written in the node's own name: refused at the door.
    for (ty, like) in [("scores", &plain), ("supersedes", &ends)] {
        let st = forged(&other, &n.pen, &n.pen, ty, like).await;
        let err = e
            .put_edition2_statement(&st, None)
            .await
            .expect_err("another key in the node's name");
        assert!(err.to_string().contains("iss_not_in_role"), "{err}");
    }
    // Written about the node in the other key's own name: THE DOOR TAKES IT, and
    // the kernel's signer rule for the family (`self`) refuses its signer, so a
    // reader that asks it, or that reads only rows whose signer is their subject,
    // is never told that the node was answered so.
    for (ty, like) in [("scores", &plain), ("supersedes", &ends)] {
        let st = forged(&other, &other.pen, &n.pen, ty, like).await;
        e.put_edition2_statement(&st, None).await.expect("held");
        assert_eq!(
            signer_counts(&st),
            MaySign::Refused(Refusal::NotTheSigner),
            "{ty}"
        );
    }
    let about = dir
        .edition2_statements_about(&family(), &n.pen.iss)
        .await
        .unwrap();
    let (own, foreign): (Vec<_>, Vec<_>) = about
        .iter()
        .partition(|st| decode_statement(st).unwrap().iss == n.pen.iss);
    assert_eq!((own.len(), foreign.len()), (12, 2));
    assert!(own.iter().all(|st| signer_counts(st) == MaySign::Admitted));

    // 5. No row above needed its bytes here: persist holds neither.
    for digest in [&c.response, &c.request] {
        assert_eq!(e.blob_len(digest).await.unwrap(), None);
    }

    // 6. The signer withdraws a row of its own, though the family's card names no
    // such act: it lands, the row reads as withdrawn, and the node keeps its copy.
    assert!(!withdrawn(&n, &second_id).await);
    let second = dir.edition2_voices(&second_id).await.unwrap().remove(0);
    let w = claim_withdraw(&n.pen, &second, None, 5_000).unwrap();
    let w = e.sign_draft(&w).await.unwrap();
    e.put_edition2_statement(&w, None).await.expect("withdrawn");
    assert!(withdrawn(&n, &second_id).await);
    assert!(!withdrawn(&n, &first_id).await);
    e.set_local_device_keys([n.pen.iss.clone()].into())
        .await
        .unwrap();
    assert_eq!(dir.edition2_voices(&second_id).await.unwrap().len(), 1);
}

fn some_pen() -> Pen {
    Pen {
        kid: [1; 32],
        iss: "urn:ietf:params:oauth:ckt:sha-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
    }
}

#[test]
fn a_status_maps_to_its_score_and_nothing_else_is_drafted() {
    let (c, pen) = (call(), some_pen());
    for (word, v) in [
        ("answered", Value::Uint(1_000_000)),
        ("refused", Value::Uint(0)),
        ("failed", Value::Nint(999_999)),
    ] {
        let d = result_observation(&pen, &obs(&c, "llm", word, 1_000)).unwrap();
        let p = payload_of(&d);
        assert_eq!(p.get_text("score"), Some(&v), "{word}");
        assert_eq!(p.get_text("status").and_then(Value::as_text), Some(word));
    }
    for bad in ["", "Answered", "ok", "1", "unknown"] {
        assert!(result_observation(&pen, &obs(&c, "llm", bad, 1_000)).is_err());
    }
    for bad in ["", "LLM", "tool", "http:v1", "{kind}"] {
        assert!(result_observation(&pen, &obs(&c, bad, "answered", 1_000)).is_err());
    }
    let (fits, long) = ("a".repeat(2048), "a".repeat(2049));
    for (endpoint, is_taken) in [
        ("", false),
        (pen.iss.as_str(), false),
        ("api.met.no/weather?lat=1", false),
        (long.as_str(), false),
        (fits.as_str(), true),
    ] {
        let mut o = obs(&c, "llm", "answered", 1_000);
        o.endpoint = endpoint;
        let taken = result_observation(&pen, &o).is_ok();
        assert_eq!(taken, is_taken, "endpoint {endpoint:.40}");
    }
}

/// The response is cited first and once, and what stands beside it as it was given: a sequence
/// (CC 2.6.1.4).
#[test]
fn the_response_is_cited_first_and_once() {
    let (c, pen) = (call(), some_pen());
    for other in [[0; 32], [0xFF; 32]] {
        let further = [other, c.response, c.request, other];
        let mut o = obs(&c, "llm", "answered", 1_000);
        o.further_evidence = &further;
        let p = payload_of(&result_observation(&pen, &o).unwrap());
        let cited = p.get_text("evidence_refs").and_then(Value::as_array);
        let wanted = [c.response, other, c.request];
        let wanted: Vec<_> = wanted.iter().map(hash_digest_value).collect();
        assert_eq!(cited.unwrap(), &wanted);
    }
}

/// Nothing came back: the row states no response and cites nothing (CIRISConstitution#334). An
/// answer has one, if only an empty one.
#[test]
fn where_nothing_came_back_no_response_is_stated() {
    let (c, pen) = (call(), some_pen());
    for (word, is_drafted) in [("refused", true), ("failed", true), ("answered", false)] {
        let mut o = obs(&c, "http", word, 1_000);
        o.response = None;
        let d = result_observation(&pen, &o);
        assert_eq!(d.is_ok(), is_drafted, "{word}");
        if let Ok(d) = d {
            let p = payload_of(&d);
            assert!(p.get_text("response").is_none() && p.get_text("evidence_refs").is_none());
            assert!(p.get_text("request").is_some());
        }
        let beside = [c.request];
        o.further_evidence = &beside;
        assert!(result_observation(&pen, &o).is_err(), "{word}: evidence");
    }
    let (empty, mut o) = (sha(b""), obs(&c, "http", "answered", 1_000));
    o.response = Some(BytesDescriptor {
        digest: &empty,
        size: 0,
    });
    let p = payload_of(&result_observation(&pen, &o).unwrap());
    assert_eq!(p.get_text("response"), Some(&descriptor(&empty, 0)));
}

/// In a room or a family the row names the roster version (CC 2.4.1.1).
#[test]
fn a_wider_placement_without_its_head_is_refused() {
    let (c, pen) = (call(), some_pen());
    for at in [
        BindingScope::Family("fam-1"),
        BindingScope::Community("room-1"),
    ] {
        let mut o = obs(&c, "search", "answered", 1_000);
        o.at = at;
        let err = result_observation(&pen, &o).expect_err("no head");
        assert!(err.to_string().contains("act_names_no_head"), "{err}");
        let head = [7; 32];
        o.head = Some(&head);
        let p = payload_of(&result_observation(&pen, &o).unwrap());
        assert_eq!(names(&p, "head"), Some(row_reference(&head)));
    }
}

/// A replacement is of the same kind, at the same placement.
#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_keeps_the_kind_and_the_placement() {
    let c = call();
    let n = typed_person(0x71, "sqlite::memory:", "node").await;
    let d = result_observation(&n.pen, &obs(&c, "llm", "answered", 1_000)).unwrap();
    let st = n.engine.sign_draft(&d).await.unwrap();
    let mut o = obs(&c, "llm", "refused", 2_000);
    o.replaces = Some(&st);
    assert!(result_observation(&n.pen, &o).is_ok());
    o.kind = "http";
    assert!(result_observation(&n.pen, &o).is_err(), "another kind");
    o.kind = "llm";
    o.at = BindingScope::Federation;
    assert!(result_observation(&n.pen, &o).is_err(), "wider");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_what_a_node_was_answered_lands_and_reads_back_owned_or_not() {
    run("sqlite::memory:", 0x61).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_what_a_node_was_answered_lands_and_reads_back_owned_or_not() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn, 0x65).await;
    fresh_pg::drop_pg(&base, &name).await;
}
