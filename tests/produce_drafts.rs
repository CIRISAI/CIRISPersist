//! The producers of `ciris_persist::ask::produce`, witnessed.
//!
//! (a) SHAPE: for the rows that have a real minted vector (`tests/vectors/
//!     kernel_cases/`, form `ciris-verify-minted-cases/1`), a draft built for
//!     the same inputs has exactly the same payload member NAMES and value
//!     TYPES and the same protected-header labels as the real row (values
//!     differ). For a chat row and the three composers no vector exists: the
//!     CDDL alone is the authority, and the test says so.
//! (b) VERDICT: the assembled statement, signed by an engine's own key
//!     standing for the person, is judged by CIRISVerify's row check AND
//!     family check (`verify_row_in_family_with`) over a key directory that
//!     holds the signers' key records and no revocation. Valid passes;
//!     Waiting passes only where the test knowingly did not supply what the
//!     row waits on (printed); Invalid fails with Verify's token.
//!
//! The persist door is NOT consulted for a verdict.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, content_edit, content_recant, content_row, content_withdraw,
    counted_removal, counted_widening, evict_device, found_room, further_voice, key_grant,
    key_grants, key_record, occurrence, owner_binding, resign, BindingScope, Change, ContentFacts,
    Eviction, Founder, Founding, GrantAt, GrantAxis, GrantPlacement, GroupKind, KeyRecord,
    Occurrence, OccurrenceKind, OccurrenceTransport, Pen, ResignRefs, Retraction, RoomKeyFacts,
    RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

// ------------------------------------------------------------------ vectors

fn vdir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/kernel_cases")
}

fn load(name: &str) -> serde_json::Value {
    let p = vdir().join(name);
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}")))
        .unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

/// The real statement labelled `label` of the minted case `case`.
fn real(case: &str, label: &str) -> Vec<u8> {
    let index = load("seats_minted.json");
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let c = index["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == case)
        .unwrap_or_else(|| panic!("no case {case}"));
    let s = c["statements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["label"] == label)
        .unwrap_or_else(|| panic!("no statement {label} in {case}"));
    hex::decode(&pools[s["statement"].as_str().unwrap()]).expect("hex")
}

fn parts(statement: &[u8]) -> (Value, Value) {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a tag-18 statement");
    };
    let a = inner.as_array().expect("array");
    (
        cde::decode(a[0].as_bytes().expect("protected")).expect("protected cbor"),
        cde::decode(a[2].as_bytes().expect("payload")).expect("payload cbor"),
    )
}

/// The shape of a value: member names (recursive) and value types; an array
/// by the shape of its first element (a set of any size has one shape).
fn shape(v: &Value) -> String {
    match v {
        Value::Uint(_) => "uint".into(),
        Value::Nint(_) => "nint".into(),
        Value::Bytes(_) => "bytes".into(),
        Value::Text(_) => "text".into(),
        Value::Bool(_) => "bool".into(),
        Value::Null => "null".into(),
        Value::Simple(_) => "simple".into(),
        Value::Tag(n, x) => format!("tag{n}({})", shape(x)),
        Value::Array(a) => format!("[{}]", a.first().map(shape).unwrap_or_default()),
        Value::Map(m) => {
            let mut e: Vec<String> = m
                .iter()
                .map(|(k, x)| {
                    let key = match k {
                        Value::Text(s) => s.clone(),
                        Value::Uint(n) => n.to_string(),
                        Value::Nint(n) => format!("-{}", n + 1),
                        other => format!("{other:?}"),
                    };
                    format!("{key}:{}", shape(x))
                })
                .collect();
            e.sort();
            format!("{{{}}}", e.join(","))
        }
    }
}

/// The protected header's labels (the claims map's too), values dropped.
fn header_labels(protected: &Value) -> String {
    fn labels(v: &Value) -> String {
        match v {
            Value::Map(m) => {
                let mut e: Vec<String> = m
                    .iter()
                    .map(|(k, x)| {
                        let key = match k {
                            Value::Text(s) => s.clone(),
                            Value::Uint(n) => n.to_string(),
                            Value::Nint(n) => format!("-{}", n + 1),
                            other => format!("{other:?}"),
                        };
                        match x {
                            Value::Map(_) => format!("{key}:{}", labels(x)),
                            _ => key,
                        }
                    })
                    .collect();
                e.sort();
                format!("{{{}}}", e.join(","))
            }
            _ => String::new(),
        }
    }
    labels(protected)
}

fn without(v: Value, skip: &[&str]) -> Value {
    match v {
        Value::Map(m) => Value::Map(
            m.into_iter()
                .filter(|(k, _)| !k.as_text().is_some_and(|k| skip.contains(&k)))
                .collect(),
        ),
        o => o,
    }
}

fn assert_same_shape(what: &str, mine: &[u8], real_statement: &[u8], skip: &[&str]) {
    let (mp, my) = parts(mine);
    let (rp, ry) = parts(real_statement);
    let (my, ry) = (without(my, skip), without(ry, skip));
    println!(
        "SHAPE {what}\n  real payload {}\n  mine payload {}",
        shape(&ry),
        shape(&my)
    );
    assert_eq!(
        shape(&my),
        shape(&ry),
        "{what}: payload member names/types differ"
    );
    assert_eq!(
        header_labels(&mp),
        header_labels(&rp),
        "{what}: protected-header labels differ"
    );
    // The header's family and row type are values the shape must also agree on.
    let ft = |p: &Value| {
        (
            p.get_int(-70002)
                .and_then(Value::as_text)
                .map(str::to_owned),
            p.get_int(-70001)
                .and_then(Value::as_text)
                .map(str::to_owned),
        )
    };
    assert_eq!(ft(&mp), ft(&rp), "{what}: family / row type differ");
}

// ------------------------------------------------------------------ persons

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(seed: u8) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "produce-drafts").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("produce-drafts-{seed}"),
        Some(Arc::new(mldsa)),
        Some("produce-drafts".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    // The person's own key record: a `user`, asserted before every row below.
    let rec: Draft = key_record_draft(&key, &["user"], 500, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

fn keys_of(people: &[&Person]) -> KeyRecordDirectory {
    let mut kd = KeyRecordDirectory::new();
    for p in people {
        kd.insert(p.record.clone()).expect("record filed");
    }
    kd
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// Verify's verdict: the row id when Valid. Anything else fails the test,
/// printing Verify's answer. `identity` is the identity set the door reads
/// from a held key record, where a family's authorship turns on it.
fn verdict(
    what: &str,
    statement: &[u8],
    kd: &KeyRecordDirectory,
    identity: Option<Vec<String>>,
) -> Digest32 {
    let (_, payload) = parts(statement);
    let ctx = SelectContext {
        act: Some(if payload.get_text("author").is_some() {
            Act::Own
        } else {
            Act::Group
        }),
        identity,
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, role } => {
            println!(
                "VERDICT {what}: Valid (role {role:?}) row {}",
                hex::encode(row.row_id)
            );
            row.row_id
        }
        FamilyVerdict::Waiting(missing) => panic!("{what}: Verify says Waiting on {missing:?}"),
        FamilyVerdict::Invalid(i) => panic!("{what}: Verify says Invalid: {i:?}"),
        FamilyVerdict::FamilyInvalid(f) => panic!("{what}: Verify says FamilyInvalid: {f:?}"),
    }
}

fn hash(b: u8) -> Digest32 {
    [b; 32]
}

// -------------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread")]
async fn the_room_ceremony_drafts_have_the_shape_of_the_minted_rows_and_verify_passes_them() {
    let a = person(0x11).await;
    let b = person(0x12).await;
    let c = person(0x13).await;
    let kd = keys_of(&[&a, &b, &c]);

    // 1. FOUND A ROOM. Oracle: seat.duty.three_founders g/A.
    let founders: Vec<Founder> = [&a, &b, &c]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let duties: Vec<(&str, Vec<&str>)> = vec![
        ("review", vec![a.pen.iss.as_str()]),
        ("moderate", vec![a.pen.iss.as_str(), b.pen.iss.as_str()]),
    ];
    let duty_refs: Vec<(&str, &[&str])> = duties.iter().map(|(d, w)| (*d, w.as_slice())).collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "g",
            founders: &founders,
            duty_holders: &duty_refs,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[7; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let founding_a = sign(&a, &founded.draft).await;
    assert_same_shape(
        "found_room",
        &founding_a,
        &real("seat.duty.three_founders", "g/A"),
        &[],
    );
    let founding_row = verdict("found_room voice A", &founding_a, &kd, None);
    // Two voices of ONE row: a second founder's draft over the same payload.
    let voice_b = further_voice(&founding_a, &b.pen).expect("voice");
    assert_eq!(voice_b.payload, founded.draft.payload, "one payload");
    let founding_b = sign(&b, &voice_b).await;
    let row_b = verdict("found_room voice B", &founding_b, &kd, None);
    assert_eq!(founding_row, row_b, "two voices, one row id");
    let group = founded.group.clone();

    // 2. ACCEPT AN INVITATION. Oracle: acc.md/D. The proposal row is not
    // supplied (no proposal producer is asked of this lane).
    let proposal = hash(0xA1);
    let acc = accept_invitation(
        &c.pen,
        GroupKind::Community,
        &group,
        &proposal,
        None,
        &RoomVoice::Public,
        3000,
    )
    .expect("accept");
    let acc_st = sign(&c, &acc).await;
    assert_same_shape(
        "accept_invitation",
        &acc_st,
        &real("seat.duty.r5_resignation_ends_duty_seats", "acc.md/D"),
        &[],
    );
    verdict("accept_invitation", &acc_st, &kd, None);

    // 3. A COUNTED REMOVAL, two voices. Oracle: xd/A.
    let rm = counted_removal(
        &a.pen,
        &Change {
            kind: GroupKind::Community,
            group: &group,
            member: &c.pen.iss,
            head: &founding_row,
            effective_at_ms: 7000,
            asserted_at_ms: 7000,
            voice: RoomVoice::Public,
        },
        7000,
        &[],
        None,
    )
    .expect("removal");
    let rm_a = sign(&a, &rm).await;
    assert_same_shape(
        "counted_removal",
        &rm_a,
        &real("seat.duty.r6_removal_ends_duty_seats", "xd/A"),
        &[],
    );
    let rm_row_a = verdict("counted_removal voice A", &rm_a, &kd, None);
    let rm_b = sign(&b, &further_voice(&rm_a, &b.pen).expect("voice")).await;
    let rm_row_b = verdict("counted_removal voice B", &rm_b, &kd, None);
    assert_eq!(rm_row_a, rm_row_b, "two voices, one removal row");

    // 4. A RESIGNATION, under the member's own key. Oracle: wd/D. The
    // schema has no table for it: the vector is the oracle.
    let rs = resign(
        &c.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &founding_row,
        },
        9000,
    )
    .expect("resign");
    let rs_st = sign(&c, &rs).await;
    assert_same_shape(
        "resign",
        &rs_st,
        &real("seat.duty.r5_resignation_ends_duty_seats", "wd/D"),
        &[],
    );
    verdict("resign", &rs_st, &kd, None);

    // 7. THE COUNTED ADMISSION, two voices. Oracle: md/A.
    let wd = counted_widening(
        &a.pen,
        &Change {
            kind: GroupKind::Community,
            group: &group,
            member: &c.pen.iss,
            head: &founding_row,
            effective_at_ms: 4000,
            asserted_at_ms: 4000,
            voice: RoomVoice::Public,
        },
        &hash(0xA2),
        None,
        4000,
    )
    .expect("widening");
    let wd_a = sign(&a, &wd).await;
    assert_same_shape(
        "counted_widening",
        &wd_a,
        &real("seat.duty.r5_resignation_ends_duty_seats", "md/A"),
        &[],
    );
    let wd_row_a = verdict("counted_widening voice A", &wd_a, &kd, None);
    let wd_b = sign(&b, &further_voice(&wd_a, &b.pen).expect("voice")).await;
    let wd_row_b = verdict("counted_widening voice B", &wd_b, &kd, None);
    assert_eq!(wd_row_a, wd_row_b, "two voices, one widening row");
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

const GROUP: &str = "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const V2: &str = "x25519_mlkem768_aes256_gcm_hkdf_sha256";
const XWING: &str = "xwing_hpke_aes256_gcm_hkdf_sha256";

fn text_of(st: &[u8], member: &str) -> Option<String> {
    parts(st)
        .1
        .get_text(member)
        .and_then(Value::as_text)
        .map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread")]
async fn key_grants_state_their_placement_and_pass_verify() {
    let a = person(0x41).await;
    let b = person(0x42).await;
    let kd = keys_of(&[&a, &b]);
    let axis = GrantAxis::Epoch {
        community: GROUP,
        minter: &b.pen.iss,
        epoch: 3,
    };
    let roster = hash(0x33);
    let room = GrantAt::Room {
        kind: GroupKind::Community,
        id: GROUP,
        head: &roster,
    };
    // One row per recipient; the signer is a recipient too.
    let drafts = key_grants(
        &a.pen,
        &[
            (&b.pen.iss, b"wrapped-for-b"),
            (&a.pen.iss, b"wrapped-for-a"),
        ],
        &axis,
        &room,
        V2,
        2000,
    )
    .expect("grants");
    assert_eq!(drafts.len(), 2);
    for (i, d) in drafts.iter().enumerate() {
        let st = sign(&a, d).await;
        assert_eq!(text_of(&st, "cohort_scope").as_deref(), Some("community"));
        assert_eq!(text_of(&st, "community_id").as_deref(), Some(GROUP));
        assert_eq!(
            parts(&st)
                .1
                .get_text("refs")
                .and_then(|r| r.get_text("head")),
            Some(&ciris_verify_core::edition2::row_ref(&roster)),
            "refs.head is the roster head"
        );
        verdict(&format!("key_grant {i}"), &st, &kd, None);
    }
    // An epoch grant is placed at the community its key names, nowhere else.
    for bad in [
        GrantAt::Room {
            kind: GroupKind::Community,
            id: "group-OTHER",
            head: &roster,
        },
        GrantAt::Room {
            kind: GroupKind::Family,
            id: GROUP,
            head: &roster,
        },
        GrantAt::SelfScope,
    ] {
        assert!(key_grant(&a.pen, &b.pen.iss, &axis, &bad, V2, b"w", 1).is_err());
    }
    let family_room = GrantAt::Room {
        kind: GroupKind::Family,
        id: GROUP,
        head: &roster,
    };
    let c = GrantAxis::Content {
        at_rest_sha256: hash(9),
        owner: &a.pen.iss,
    };
    let st = sign(
        &a,
        &key_grant(&a.pen, &b.pen.iss, &c, &family_room, V2, b"w", 2000).unwrap(),
    )
    .await;
    assert_eq!(text_of(&st, "cohort_scope").as_deref(), Some("family"));
    assert_eq!(text_of(&st, "family_id").as_deref(), Some(GROUP));
    verdict("key_grant content, family", &st, &kd, None);
    let s = GrantAxis::Stream {
        stream_id: "s1",
        epoch: 1,
        owner: &a.pen.iss,
    };
    let st = sign(
        &a,
        &key_grant(&a.pen, &b.pen.iss, &s, &GrantAt::SelfScope, V2, b"w", 2000).unwrap(),
    )
    .await;
    assert_eq!(text_of(&st, "cohort_scope").as_deref(), Some("self"));
    verdict("key_grant stream, self", &st, &kd, None);
    // The X-Wing string the CDDL allows now drafts and reads Valid.
    let st = sign(
        &a,
        &key_grant(&a.pen, &b.pen.iss, &axis, &room, XWING, b"w", 2000).unwrap(),
    )
    .await;
    verdict("key_grant xwing", &st, &kd, None);
    assert!(key_grant(&a.pen, &b.pen.iss, &axis, &room, "rot13", b"w", 1).is_err());
    assert!(key_grant(&a.pen, &b.pen.iss, &axis, &room, V2, b"", 1).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn private_founding_has_the_shape_of_the_private_vector_row() {
    // Oracle: seat.private.removed_room_key_not_reseated g/m1 (a private
    // founding: top-level `membership`, `refs.also.cites` and `.voice`).
    let a = person(0x51).await;
    let kd = keys_of(&[&a]);
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: None,
    }];
    let (cite, voice) = (hash(0xD1), hash(0xD2));
    let mod_a: [&str; 1] = [a.pen.iss.as_str()];
    let duties: Vec<(&str, &[&str])> = vec![("moderate", &mod_a)];
    let d = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "g",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[7; 32],
            membership: Some("private"),
            cites: &[cite],
            voice: Some(&voice),
        },
    )
    .expect("private founding");
    let st = sign(&a, &d.draft).await;
    assert_same_shape(
        "private founding",
        &st,
        &real("seat.private.removed_room_key_not_reseated", "g/m1"),
        &[],
    );
    assert_eq!(text_of(&st, "membership").as_deref(), Some("private"));
    assert!(parts(&st).1.get_text("policy").is_none());
    verdict("private founding", &st, &kd, None);
    assert!(found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "g",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[7; 32],
            membership: Some("secret"),
            cites: &[],
            voice: None,
        },
    )
    .is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn private_room_membership_rows_carry_the_voice() {
    // Oracle: acc.aq/q (also.voice on an acceptance) of the private case.
    let a = person(0x61).await;
    let kd = keys_of(&[&a]);
    let voice = hash(0xD3);
    let d = accept_invitation(
        &a.pen,
        GroupKind::Community,
        GROUP,
        &hash(0xD4),
        None,
        &RoomVoice::Private(&voice),
        3000,
    )
    .expect("accept");
    let st = sign(&a, &d).await;
    assert_same_shape(
        "private acceptance",
        &st,
        &real("seat.private.removed_room_key_not_reseated", "acc.aq/q"),
        &[],
    );
    verdict("private acceptance", &st, &kd, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn content_rows_pass_verify_and_the_body_bytes_are_as_written_by_hand() {
    // No minted vector of a content row exists; the body is an open map
    // named upstream, carried as given (Constitution, 2026-11-29).
    let a = person(0x21).await;
    let kd = keys_of(&[&a]);
    let head = hash(0xB1);
    let reply = hash(0xB2);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: Some(&reply),
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };

    // Hand-written expected bytes for the body {"a": 1}: the text key
    // "body" (64 62 6f 64 79) then the map (a1 61 61 01).
    let small = Value::Map(vec![(t("a"), Value::Uint(1))]);
    let d = content_row(&a.pen, "chat:message:v1", &small, &facts).expect("small");
    let expected: [u8; 9] = [0x64, 0x62, 0x6f, 0x64, 0x79, 0xa1, 0x61, 0x61, 0x01];
    assert!(
        d.payload.windows(expected.len()).any(|w| w == expected),
        "the payload does not hold the hand-written body bytes"
    );

    let body = Value::Map(vec![
        (t("zz"), Value::Bytes(vec![1, 2, 3])),
        (
            t("nested"),
            Value::Map(vec![
                (t("list"), Value::Array(vec![Value::Uint(7), t("x")])),
                (t("flag"), Value::Bool(true)),
            ]),
        ),
        (t("aa"), t("opaque")),
    ]);
    let mut target_st = Vec::new();
    for dim in ["chat:message:v1", "chat:call:v1"] {
        let d = content_row(&a.pen, dim, &body, &facts).expect("content");
        let st = sign(&a, &d).await;
        assert_eq!(
            parts(&st)
                .1
                .get_text("refs")
                .and_then(|r| r.get_text("head")),
            Some(&ciris_verify_core::edition2::row_ref(&head)),
            "a content row names the roster head"
        );
        verdict(dim, &st, &kd, None);
        if dim == "chat:message:v1" {
            target_st = st;
        }
    }
    let facts2 = ContentFacts {
        answers: None,
        asserted_at_ms: 2500,
        ..facts
    };
    let ed = content_edit(&a.pen, "chat:message:v1", &target_st, &body, &facts2).expect("edit");
    verdict("content_edit", &sign(&a, &ed).await, &kd, None);
    let r = Retraction {
        target_statement: &target_st,
        head: &head,
        voice: RoomVoice::Public,
        asserted_at_ms: 3000,
    };
    let wd = content_withdraw(&a.pen, &r).expect("withdraw");
    verdict("content_withdraw", &sign(&a, &wd).await, &kd, None);
    let rc = content_recant(
        &a.pen,
        &Retraction {
            asserted_at_ms: 3500,
            ..r
        },
    )
    .expect("recant");
    verdict("content_recant", &sign(&a, &rc).await, &kd, None);

    // Refusals: a stranger's retraction, an undecodable target.
    let m = person(0x22).await;
    assert!(content_withdraw(&m.pen, &r).is_err(), "not the author");
    assert!(content_edit(&m.pen, "chat:message:v1", &target_st, &body, &facts2).is_err());
    let junk = Retraction {
        target_statement: b"junk",
        ..r
    };
    assert!(content_recant(&a.pen, &junk).is_err(), "undecodable");
}

#[tokio::test(flavor = "multi_thread")]
async fn private_room_content_and_its_retraction_carry_scope_and_voice() {
    let a = person(0x71).await;
    let kd = keys_of(&[&a]);
    let (head, voice) = (hash(0xE1), hash(0xE2));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Private(&voice),
        asserted_at_ms: 2000,
    };
    let body = Value::Map(vec![(t("sealed"), Value::Bytes(vec![9; 8]))]);
    let msg = sign(
        &a,
        &content_row(&a.pen, "chat:message:v1", &body, &facts).expect("private row"),
    )
    .await;
    verdict("private content row", &msg, &kd, None);
    let wd = sign(
        &a,
        &content_withdraw(
            &a.pen,
            &Retraction {
                target_statement: &msg,
                head: &head,
                voice: RoomVoice::Private(&voice),
                asserted_at_ms: 3000,
            },
        )
        .expect("withdraw"),
    )
    .await;
    assert_eq!(text_of(&wd, "cohort_scope").as_deref(), Some("community"));
    assert_eq!(text_of(&wd, "community_id").as_deref(), Some(GROUP));
    let target_voice = parts(&msg)
        .1
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .cloned();
    let wd_voice = parts(&wd)
        .1
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .cloned();
    assert!(
        target_voice.is_some() && target_voice == wd_voice,
        "voice copied"
    );
    verdict("private withdraw", &wd, &kd, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_voice_signed_by_another_kid_keeps_the_row_id() {
    let a = person(0x81).await;
    let b = person(0x82).await;
    let st = sign(
        &a,
        &content_row(
            &a.pen,
            "chat:message:v1",
            &Value::Map(vec![(t("a"), Value::Uint(1))]),
            &ContentFacts {
                kind: GroupKind::Community,
                group: GROUP,
                head: &hash(0xF1),
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 1,
            },
        )
        .unwrap(),
    )
    .await;
    // A pen whose kid is NOT the thumbprint its iss names (a device or a
    // rotated key): the header must carry the pen's kid. Verify's own
    // check of such a statement needs an occurrence the test does not hold,
    // so this asserts the header and the row id only.
    let device = Pen {
        kid: b.pen.kid,
        iss: a.pen.iss.clone(),
    };
    let d = further_voice(&st, &device).expect("voice");
    let voice_st = d.assemble(vec![0; 4]);
    let (p, _) = parts(&voice_st);
    assert_eq!(
        p.get_int(4).and_then(Value::as_bytes),
        Some(&b.pen.kid[..]),
        "the header names the pen's kid"
    );
    use ciris_persist::federation::edition2::names::RowId;
    assert_eq!(RowId::of_statement(&voice_st), RowId::of_statement(&st));
}

#[tokio::test(flavor = "multi_thread")]
async fn evict_device_passes_verify() {
    let a = person(0x91).await;
    let b = person(0x92).await;
    let kd = keys_of(&[&a, &b]);
    let ev = evict_device(
        &a.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &b.pen.iss,
            author: Some(&a.pen.iss),
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            asserted_at_ms: 2000,
        },
    )
    .expect("evict");
    // The door reads the identity set from a held key record; a node's
    // revocation is authored.
    let st = sign(&a, &ev).await;
    assert_eq!(text_of(&st, "cohort_scope").as_deref(), Some("self"));
    assert!(text_of(&st, "community_id").is_none());
    verdict("evict_device", &st, &kd, Some(vec!["node".to_owned()]));

    // A room key evicted from a voice's roster sits at the room.
    let room_ev = evict_device(
        &a.pen,
        &Eviction {
            placement: GrantPlacement::Group(GroupKind::Community, GROUP),
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &b.pen.iss,
            author: Some(&a.pen.iss),
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            asserted_at_ms: 2000,
        },
    )
    .expect("room eviction");
    let st = sign(&a, &room_ev).await;
    assert_eq!(text_of(&st, "cohort_scope").as_deref(), Some("community"));
    assert_eq!(text_of(&st, "community_id").as_deref(), Some(GROUP));
    verdict(
        "evict_device, room",
        &st,
        &kd,
        Some(vec!["node".to_owned()]),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn evict_device_counted_path_two_voices_one_row() {
    // A user self's revocation is COUNTED: no author, several statements over
    // one payload (CDDL `occurrence-revocation`; family model
    // `identity=user => counted`).
    let a = person(0xA1).await;
    let b = person(0xA2).await;
    let c = person(0xA3).await;
    let kd = keys_of(&[&a, &b, &c]);
    let ev = evict_device(
        &a.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &c.pen.iss,
            author: None,
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            asserted_at_ms: 2000,
        },
    )
    .expect("evict");
    let user = || Some(vec!["user".to_owned()]);
    let st_a = sign(&a, &ev).await;
    assert!(
        parts(&st_a).1.get_text("author").is_none(),
        "counted: no author"
    );
    let id_a = verdict("evict counted voice A", &st_a, &kd, user());
    let st_b = sign(&b, &further_voice(&st_a, &b.pen).expect("voice")).await;
    let id_b = verdict("evict counted voice B", &st_b, &kd, user());
    assert_eq!(id_a, id_b, "two voices, one row id");
}

#[test]
fn the_call_leaf_is_room_content_today() {
    // Ruled 2026-11-29 (KERNEL_ANSWERS_SEAT.md section 20): `chat:call:v1` is
    // room content as a message is. A key package is not.
    use ciris_persist::federation::edition2::room_content::is_room_content;
    let chat = ciris_verify_core::namespace_match::family_id("chat:*");
    assert!(is_room_content(&chat, Some("chat:call:v1"), "community"));
    assert!(is_room_content(&chat, Some("chat:message:v1"), "community"));
    assert!(!is_room_content(&chat, Some("chat:call:v1"), "self"));
    assert!(!is_room_content(
        &chat,
        Some("chat:key_package:v1"),
        "community"
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_takes_the_targets_placement_and_refuses_another() {
    let a = person(0xB1).await;
    let kd = keys_of(&[&a]);
    let (head, voice) = (hash(0xE1), hash(0xE2));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Private(&voice),
        asserted_at_ms: 2000,
    };
    let body = Value::Map(vec![(t("sealed"), Value::Bytes(vec![1; 4]))]);
    let msg = sign(
        &a,
        &content_row(&a.pen, "chat:message:v1", &body, &facts).unwrap(),
    )
    .await;
    // The same placement: copied from the target, and Valid.
    let ed = sign(
        &a,
        &content_edit(&a.pen, "chat:message:v1", &msg, &body, &facts).unwrap(),
    )
    .await;
    assert_eq!(text_of(&ed, "community_id").as_deref(), Some(GROUP));
    assert_eq!(
        parts(&ed)
            .1
            .get_text("refs")
            .and_then(|r| r.get_text("also")),
        parts(&msg)
            .1
            .get_text("refs")
            .and_then(|r| r.get_text("also")),
        "voice carried from the target"
    );
    verdict("private edit", &ed, &kd, None);
    // A private target edited as if public (no voice head): refused.
    let no_voice = ContentFacts {
        voice: RoomVoice::Public,
        ..facts
    };
    assert!(content_edit(&a.pen, "chat:message:v1", &msg, &body, &no_voice).is_err());
    // Another room or kind: refused. (A different voice HEAD is the signer's
    // own and is allowed; only the privacy must match the target's.)
    for other in [
        ContentFacts {
            group: "group-OTHER",
            ..facts
        },
        ContentFacts {
            kind: GroupKind::Family,
            ..facts
        },
    ] {
        assert!(content_edit(&a.pen, "chat:message:v1", &msg, &body, &other).is_err());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn roster_members_are_exactly_as_the_cddl_states_them() {
    use ciris_persist::federation::edition2::emit::with_member;
    use ciris_persist::federation::edition2::payloads::check_by_id;
    let a = person(0xC1).await;
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: None,
    }];
    let base = |kind| {
        let d = found_room(
            &a.pen,
            &Founding {
                kind,
                name: "g",
                founders: &founders,
                duty_holders: &[],
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &[7; 32],
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .unwrap();
        cde::decode(&d.draft.payload).unwrap()
    };
    let fam = ciris_verify_core::namespace_match::family_id("group:roster");
    let check = |p: &Value| check_by_id(&fam, "scores", p).map_err(|e| e.to_string());
    let refs = |n: u8| -> Vec<Value> {
        let mut v: Vec<Value> = (0..n)
            .map(|i| t(&ciris_verify_core::edition2::identity_ref(&[0x40 + i; 32])))
            .collect();
        v.sort_by_key(cde::encode);
        v
    };
    let holders = |who: Vec<Value>| Value::Map(vec![(t("moderate"), Value::Array(who))]);

    // duty_holders: a community's first version only.
    let community = base(GroupKind::Community);
    assert!(
        check(&with_member(community.clone(), "duty_holders", holders(refs(2))).unwrap()).is_ok()
    );
    let family = base(GroupKind::Family);
    assert!(check(&with_member(family, "duty_holders", holders(refs(2))).unwrap()).is_err());
    let later = with_member(community.clone(), "version", Value::Uint(2)).unwrap();
    assert!(check(&with_member(later, "duty_holders", holders(refs(2))).unwrap()).is_err());
    for bad in [
        Value::Map(vec![]),
        holders(vec![]),
        holders(vec![t("not-an-identity-ref")]),
        holders(vec![refs(2)[1].clone(), refs(2)[0].clone()]),
        Value::Map(vec![(t("moderate"), t("x"))]),
    ] {
        assert!(check(&with_member(community.clone(), "duty_holders", bad).unwrap()).is_err());
    }

    // transparency_services [2* identity-ref] and receipt_quorum = n/2+1,
    // together or not at all.
    let with = |n: u8, q: Option<u64>| {
        let mut p = with_member(
            community.clone(),
            "transparency_services",
            Value::Array(refs(n)),
        )
        .unwrap();
        if let Some(q) = q {
            p = with_member(p, "receipt_quorum", Value::Uint(q)).unwrap();
        }
        p
    };
    assert!(check(&with(3, Some(2))).is_ok());
    assert!(check(&with(2, Some(2))).is_ok(), "floor(2/2)+1 = 2");
    assert!(check(&with(4, Some(3))).is_ok(), "floor(4/2)+1 = 3");
    assert!(check(&with(3, Some(3))).is_err(), "quorum is exactly n/2+1");
    assert!(check(&with(2, Some(3))).is_err());
    assert!(check(&with(3, Some(1))).is_err(), "quorum is at least 2");
    assert!(check(&with(1, Some(1))).is_err(), "at least two services");
    assert!(check(&with(3, None)).is_err(), "services without a quorum");
    let alone = with_member(community, "receipt_quorum", Value::Uint(2)).unwrap();
    assert!(check(&alone).is_err(), "a quorum without services");
}

#[test]
fn refs_name_one_row_for_under_stands_on_and_voice() {
    // `signed_object_v2.cddl` 189-196; Verify v23.8.1 `edition2/mod.rs`
    // 694-721: each is a set of exactly one row reference.
    use ciris_persist::federation::edition2::produce::check_refs;
    use ciris_verify_core::edition2::row_ref;
    let refs = |role: &str, n: u8| {
        let mut ids: Vec<Value> = (0..n).map(|i| row_ref(&[i + 1; 32])).collect();
        ids.sort_by_key(cde::encode);
        Value::Map(vec![(
            t("also"),
            Value::Map(vec![(t(role), Value::Array(ids))]),
        )])
    };
    for role in ["under", "stands_on", "voice"] {
        assert!(check_refs(&refs(role, 1)).is_ok(), "{role}: one");
        assert!(check_refs(&refs(role, 2)).is_err(), "{role}: two");
    }
    assert!(check_refs(&refs("cites", 2)).is_ok(), "cites stays a set");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_voice_on_a_counted_row_is_what_verify_says() {
    // The second voice is signed by `b`'s own key, named as `a`'s identity
    // (`iss` a, `kid` b). Both key records are held; no occurrence is.
    use ciris_verify_core::edition2::Invalid;
    let a = person(0xD1).await;
    let b = person(0xD2).await;
    let kd = keys_of(&[&a, &b]);
    let st = sign(
        &a,
        &counted_removal(
            &a.pen,
            &Change {
                kind: GroupKind::Community,
                group: GROUP,
                member: &a.pen.iss,
                head: &hash(0x77),
                effective_at_ms: 7000,
                asserted_at_ms: 7000,
                voice: RoomVoice::Public,
            },
            7000,
            &[],
            None,
        )
        .unwrap(),
    )
    .await;
    let device = Pen {
        kid: b.pen.kid,
        iss: a.pen.iss.clone(),
    };
    let v = sign(&b, &further_voice(&st, &device).unwrap()).await;
    let got = verify_row_in_family_with(&v, &kd, &VendoredFamilyModel, &SelectContext::default());
    println!("DEVICE VOICE verdict: {got:?}");
    // Verify answers KidNotOfIss even with the device's key record held: a
    // device's voice on a counted row needs the occurrence concluded
    // (KERNEL_ANSWERS_SEAT.md section 18). Not worked around.
    assert!(
        matches!(got, FamilyVerdict::Invalid(Invalid::KidNotOfIss)),
        "{got:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn private_room_grant_and_resignation_name_the_voice_head() {
    // No minted case exists; the Constitution's ruling of 2026-11-30
    // (CALLER_DUTIES.md) states the shape. Verify's verdict is printed and
    // asserted as Valid.
    let a = person(0xE1).await;
    let b = person(0xE2).await;
    let kd = keys_of(&[&a, &b]);
    let voice = hash(0xF2);
    let axis = GrantAxis::Epoch {
        community: GROUP,
        minter: &a.pen.iss,
        epoch: 2,
    };
    let roster = hash(0x34);
    let private = GrantAt::PrivateRoom {
        kind: GroupKind::Community,
        id: GROUP,
        head: &roster,
        voice: &voice,
    };
    let st = sign(
        &a,
        &key_grant(&a.pen, &b.pen.iss, &axis, &private, XWING, b"w", 2000).unwrap(),
    )
    .await;
    let refs = parts(&st).1.get_text("refs").cloned().unwrap();
    assert_eq!(
        cde::encode(&refs),
        cde::encode(&Value::Map(vec![
            (t("head"), ciris_verify_core::edition2::row_ref(&roster)),
            (
                t("also"),
                Value::Map(vec![(
                    t("voice"),
                    Value::Array(vec![ciris_verify_core::edition2::row_ref(&voice)])
                )])
            ),
        ])),
        "refs = {{head: roster head, also: {{voice: [one head]}}}}"
    );
    verdict("private key grant", &st, &kd, None);
    // An identity room's grant names the roster head and no voice head.
    let public = GrantAt::Room {
        kind: GroupKind::Community,
        id: GROUP,
        head: &roster,
    };
    let st = sign(
        &a,
        &key_grant(&a.pen, &b.pen.iss, &axis, &public, V2, b"w", 2000).unwrap(),
    )
    .await;
    let refs = parts(&st).1.get_text("refs").cloned().unwrap();
    assert_eq!(
        cde::encode(&refs),
        cde::encode(&Value::Map(vec![(
            t("head"),
            ciris_verify_core::edition2::row_ref(&roster)
        )]))
    );

    // Resignation: private names the roster head and the voice head; public the head.
    let r = resign(
        &a.pen,
        GroupKind::Community,
        GROUP,
        &ResignRefs::PrivateRoom {
            head: &hash(0xF3),
            voice: &voice,
        },
        3000,
    )
    .unwrap();
    let st = sign(&a, &r).await;
    let p = parts(&st).1;
    let rr = p.get_text("refs").unwrap();
    assert!(rr.get_text("head").is_some() && rr.get_text("target").is_none());
    assert!(rr
        .get_text("also")
        .and_then(|x| x.get_text("voice"))
        .is_some());
    verdict("private resignation", &st, &kd, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn found_room_refuses_a_repeated_founder_and_a_holder_who_is_not_listed() {
    // CDDL `group-roster`: `members` is a set (line 17); a duty holder is a
    // listed member (line 26).
    let a = person(0xF1).await;
    let b = person(0xF2).await;
    let f = |k: &str| Founder {
        key: k.to_owned(),
        role: None,
    };
    let go = |founders: &[Founder], duties: &[(&str, &[&str])]| {
        found_room(
            &a.pen,
            &Founding {
                kind: GroupKind::Community,
                name: "g",
                founders,
                duty_holders: duties,
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &[7; 32],
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .is_ok()
    };
    assert!(!go(&[f(&a.pen.iss), f(&a.pen.iss)], &[]), "repeated");
    let outsider: [&str; 1] = [b.pen.iss.as_str()];
    assert!(!go(&[f(&a.pen.iss)], &[("moderate", &outsider)]));
    let insider: [&str; 1] = [a.pen.iss.as_str()];
    assert!(go(&[f(&a.pen.iss)], &[("moderate", &insider)]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_private_row_cannot_be_drafted_without_its_head_nor_a_public_row_with_one() {
    let a = person(0xE5).await;
    let voice = hash(0xF4);
    let head = hash(0xF5);
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: None,
    }];
    // Founding: private needs the head; public refuses one.
    let found = |membership: Option<&'static str>, v: Option<&Digest32>| {
        found_room(
            &a.pen,
            &Founding {
                kind: GroupKind::Community,
                name: "g",
                founders: &founders,
                duty_holders: &[],
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &[7; 32],
                membership,
                cites: &[],
                voice: v,
            },
        )
        .is_ok()
    };
    assert!(found(Some("private"), Some(&voice)));
    assert!(!found(Some("private"), None), "private founding, no head");
    assert!(
        !found(Some("public"), Some(&voice)),
        "public founding, head"
    );
    assert!(!found(None, Some(&voice)), "public (absent) founding, head");
    assert!(found(None, None));

    // Acceptance, removal, widening, content: the type carries the head
    // with the privacy, so a private row has one by construction; the
    // public arm states none. The private rows draft; the targets' checks
    // below refuse a mismatch.
    let change = |voice| Change {
        kind: GroupKind::Community,
        group: GROUP,
        member: &a.pen.iss,
        head: &head,
        effective_at_ms: 1,
        asserted_at_ms: 1,
        voice,
    };
    for v in [RoomVoice::Public, RoomVoice::Private(&voice)] {
        let rm = counted_removal(&a.pen, &change(v), 1, &[], None).unwrap();
        let wd = counted_widening(&a.pen, &change(v), &hash(1), None, 1).unwrap();
        let ac =
            accept_invitation(&a.pen, GroupKind::Community, GROUP, &hash(2), None, &v, 1).unwrap();
        // Both privacies read Valid at Verify (a counted row's single voice).
        let kd_a = keys_of(&[&a]);
        for (what, d) in [("removal", &rm), ("widening", &wd), ("acceptance", &ac)] {
            verdict(&format!("{what} {v:?}"), &sign(&a, d).await, &kd_a, None);
        }
        for d in [rm, wd, ac] {
            let refs = cde::decode(&d.payload).unwrap();
            let has = refs
                .get_text("refs")
                .and_then(|r| r.get_text("also"))
                .and_then(|x| x.get_text("voice"))
                .is_some();
            assert_eq!(has, matches!(v, RoomVoice::Private(_)));
        }
    }

    // Retraction and edit: the stated privacy must be the target's.
    let facts = |v| ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: v,
        asserted_at_ms: 2,
    };
    let body = Value::Map(vec![(t("a"), Value::Uint(1))]);
    let private_msg = sign(
        &a,
        &content_row(
            &a.pen,
            "chat:message:v1",
            &body,
            &facts(RoomVoice::Private(&voice)),
        )
        .unwrap(),
    )
    .await;
    let public_msg = sign(
        &a,
        &content_row(&a.pen, "chat:message:v1", &body, &facts(RoomVoice::Public)).unwrap(),
    )
    .await;
    fn retraction<'a>(st: &'a [u8], head: &'a Digest32, v: RoomVoice<'a>) -> Retraction<'a> {
        Retraction {
            target_statement: st,
            head,
            voice: v,
            asserted_at_ms: 3,
        }
    }
    assert!(content_withdraw(
        &a.pen,
        &retraction(&private_msg, &head, RoomVoice::Private(&voice))
    )
    .is_ok());
    assert!(content_withdraw(&a.pen, &retraction(&private_msg, &head, RoomVoice::Public)).is_err());
    assert!(content_recant(
        &a.pen,
        &retraction(&public_msg, &head, RoomVoice::Private(&voice))
    )
    .is_err());
    assert!(content_recant(&a.pen, &retraction(&public_msg, &head, RoomVoice::Public)).is_ok());
    assert!(content_edit(
        &a.pen,
        "chat:message:v1",
        &public_msg,
        &body,
        &facts(RoomVoice::Private(&voice))
    )
    .is_err());

    // A private resignation names both heads; the type has no arm without
    // either.
    let r = resign(
        &a.pen,
        GroupKind::Community,
        GROUP,
        &ResignRefs::PrivateRoom {
            head: &head,
            voice: &voice,
        },
        4,
    )
    .unwrap();
    let rr = cde::decode(&r.payload).unwrap();
    let refs = rr.get_text("refs").unwrap();
    assert!(refs.get_text("head").is_some() && refs.get_text("also").is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_room_key_eviction_is_a_private_room_row_with_its_head_in_refs_head() {
    let a = person(0xE7).await;
    let b = person(0xE8).await;
    let kd = keys_of(&[&a, &b]);
    let ignored = hash(0xF9);
    let ev = evict_device(
        &a.pen,
        &Eviction {
            placement: GrantPlacement::PrivateRoom(GroupKind::Community, GROUP, &ignored),
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &b.pen.iss,
            author: Some(&a.pen.iss),
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            asserted_at_ms: 2000,
        },
    )
    .expect("accepted");
    let st = sign(&a, &ev).await;
    assert_eq!(text_of(&st, "community_id").as_deref(), Some(GROUP));
    let refs = parts(&st).1.get_text("refs").cloned().unwrap();
    assert!(refs.get_text("head").is_some(), "the head is in refs.head");
    assert!(
        refs.get_text("also")
            .and_then(|x| x.get_text("voice"))
            .is_none(),
        "no also.voice"
    );
    verdict("room-key eviction", &st, &kd, Some(vec!["node".to_owned()]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retraction_names_the_signers_voice_head_not_the_targets() {
    let a = person(0xEA).await;
    let kd = keys_of(&[&a]);
    let (old, new, head) = (hash(0xF6), hash(0xF7), hash(0xF8));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Private(&old),
        asserted_at_ms: 2,
    };
    let body = Value::Map(vec![(t("a"), Value::Uint(1))]);
    let msg = sign(
        &a,
        &content_row(&a.pen, "chat:message:v1", &body, &facts).unwrap(),
    )
    .await;
    let voice_of = |st: &[u8]| {
        cde::encode(
            parts(st)
                .1
                .get_text("refs")
                .and_then(|r| r.get_text("also"))
                .unwrap(),
        )
    };
    let want = cde::encode(&Value::Map(vec![(
        t("voice"),
        Value::Array(vec![ciris_verify_core::edition2::row_ref(&new)]),
    )]));
    let r = Retraction {
        target_statement: &msg,
        head: &head,
        voice: RoomVoice::Private(&new),
        asserted_at_ms: 3,
    };
    for d in [
        content_withdraw(&a.pen, &r).unwrap(),
        content_recant(&a.pen, &r).unwrap(),
    ] {
        let st = sign(&a, &d).await;
        assert_eq!(voice_of(&st), want, "the caller's head, not the target's");
        verdict("retraction under a newer voice head", &st, &kd, None);
    }
    let edit_facts = ContentFacts {
        voice: RoomVoice::Private(&new),
        asserted_at_ms: 4,
        ..facts
    };
    let ed = sign(
        &a,
        &content_edit(&a.pen, "chat:message:v1", &msg, &body, &edit_facts).unwrap(),
    )
    .await;
    assert_eq!(voice_of(&ed), want);
    verdict("edit under a newer voice head", &ed, &kd, None);
    // An edit's family is the target's: a call dimension is another family
    // leaf but the same family `chat:.`; a file dimension is another family.
    assert!(content_edit(&a.pen, "file:v1", &msg, &body, &edit_facts).is_err());
}

/// The rows `fixture_trust_root` builds (reached through its `pub` path under
/// the `test-anchor` feature) and `accept_root`'s, read by Verify 23.8.1.
#[cfg(feature = "test-anchor")]
#[tokio::test(flavor = "multi_thread")]
async fn trust_edges_carry_no_scope_and_read_valid() {
    use ciris_persist::ask::produce::accept_root;
    use ciris_persist::federation::edition2::emit::self_key_record_payload;
    use ciris_persist::federation::edition2::fixture_switch as e2;
    use ciris_persist::federation::edition2::fixture_trust_root as ftr;
    use ciris_verify_core::edition2::sign_row_statement;

    // The owner's own key and its record (a `user`).
    let key = e2::signing_key("r7-owner");
    let iss = e2::kid("r7-owner");
    let payload = self_key_record_payload(key.public_key(), &["user"], 500, None, None).unwrap();
    let record = sign_row_statement(
        &key,
        &iss,
        &iss,
        "scores",
        ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY,
        &payload,
        vec![],
    )
    .unwrap();
    let mut kd = KeyRecordDirectory::new();
    kd.insert(record).expect("record filed");

    let head = hash(0x5A);
    let head_hex = hex::encode(head);
    let user = || Some(vec!["user".to_owned()]);

    // The fixture's acceptance edge, with and without a head.
    for h in [Some(head_hex.as_str()), None] {
        let st = ftr::root_acceptance_statement(&key, &iss, "r7-lineage", h, 2000).unwrap();
        assert!(parts(&st).1.get_text("scope").is_none(), "no scope");
        verdict("fixture acceptance edge", &st, &kd, user());
    }
    // The fixture's counted root grant keeps its `scope` (trust:confers).
    let g = ftr::grant_voice(&key, &iss, "grantee-x", &["infra:serve"], &head, 2100);
    assert!(parts(&g).1.get_text("scope").is_some());
    verdict("fixture root grant voice", &g, &kd, user());

    // The producer: the same edge, drafted, signed by a person's key.
    let owner = person(0x5B).await;
    let kd_owner = keys_of(&[&owner]);
    for h in [Some(&head), None] {
        let d = accept_root(&owner.pen, "r7-lineage", h, &["admission", "relay"], 2200).unwrap();
        let st = sign(&owner, &d).await;
        let p = parts(&st).1;
        assert!(p.get_text("scope").is_none() && p.get_text("refs").is_none());
        verdict("accept_root", &st, &kd_owner, user());
    }
    assert!(accept_root(&owner.pen, "r", None, &["a", "a"], 1).is_err());
    assert!(accept_root(&owner.pen, "r", None, &["transparency"], 1).is_err());
}

/// The owner binding as `fixture_switch` states it (the builder behind
/// `row_of` / `statement_of` and every `owner_binding_attestation` fixture):
/// `cohort_scope` is written even at `federation`, and Verify 23.8.1 reads the
/// owner's statement Valid. Reachable from an integration test through
/// `fixture_switch::statement_of`, a `pub` fn under the `test-anchor` feature.
#[cfg(feature = "test-anchor")]
#[tokio::test(flavor = "multi_thread")]
async fn the_fixtures_owner_binding_states_its_cohort_scope() {
    use ciris_persist::federation::edition2::emit::self_key_record_payload;
    use ciris_persist::federation::edition2::fixture_switch as e2;
    use ciris_persist::federation::self_at_login::{owner_binding_draft_envelope, scope_set};
    use ciris_persist::federation::types::{attestation_tier, attestation_type, owner_binding};
    use ciris_persist::federation::Attestation;
    use ciris_verify_core::edition2::sign_row_statement;

    // The production producer states it (the audit's Valid path).
    let env = owner_binding_draft_envelope("node", &["infra:serve".to_owned()]).unwrap();
    assert_eq!(env["cohort_scope"], "federation");

    let key = e2::signing_key("r8-owner");
    let owner = e2::kid("r8-owner");
    let node = e2::kid("r8-node");
    let payload = self_key_record_payload(key.public_key(), &["user"], 500, None, None).unwrap();
    let record = sign_row_statement(
        &key,
        &owner,
        &owner,
        "scores",
        ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY,
        &payload,
        vec![],
    )
    .unwrap();
    let mut kd = KeyRecordDirectory::new();
    kd.insert(record).expect("record filed");

    let now = chrono::Utc::now();
    let row = |cohort: &str| Attestation {
        attestation_id: "r8".to_owned(),
        attesting_key_id: owner.clone(),
        attested_key_id: node.clone(),
        attestation_type: attestation_type::DELEGATES_TO.to_owned(),
        weight: Some(1.0),
        asserted_at: now,
        expires_at: None,
        attestation_envelope: serde_json::json!({
            "dimension": owner_binding::DIMENSION,
            "delegation_purpose": owner_binding::PURPOSE,
            "scope": scope_set(&["infra:serve".to_owned(), "infra:network_presence".to_owned()]),
        }),
        original_content_hash: String::new(),
        scrub_signature_classical: String::new(),
        scrub_signature_pqc: None,
        scrub_key_id: owner.clone(),
        scrub_timestamp: now,
        pqc_completed_at: None,
        persist_row_hash: String::new(),
        subject_key_ids: Vec::new(),
        withdraws_admission_rule: None,
        cohort_scope: cohort.to_owned(),
        tier: attestation_tier::FEDERATION.to_owned(),
        promoted_at: None,
        additional_scrubs: Vec::new(),
    };
    let st = e2::statement_of(&row("federation"), "r8-owner");
    assert_eq!(text_of(&st, "cohort_scope").as_deref(), Some("federation"));
    verdict(
        "fixture owner binding at federation",
        &st,
        &kd,
        Some(vec!["user".to_owned()]),
    );
}

// ------------------------------------------------------------------ round 10

/// The raw protected-header and payload bytes of a statement.
fn raw_parts(statement: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a statement");
    };
    let a = inner.as_array().expect("array");
    (
        a[0].as_bytes().expect("protected").to_vec(),
        a[2].as_bytes().expect("payload").to_vec(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn key_records_equal_what_the_old_producer_stores_and_read_valid() {
    for ty in ["user", "node", "agent"] {
        let p = person(0xB0 + ty.len() as u8).await;
        // The old producer: it signs and stores the node's own record.
        p.engine
            .register_self_federation_key(ty, None, None)
            .await
            .unwrap_or_else(|e| panic!("{ty}: {e}"));
        let held = p
            .engine
            .federation_directory()
            .edition2_statements_about(
                ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY,
                &p.pen.iss,
            )
            .await
            .unwrap();
        let old = held
            .iter()
            .find(|st| {
                parts(st)
                    .1
                    .get_text("identity_type")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|x| x.as_text() == Some(ty)))
            })
            .unwrap_or_else(|| panic!("{ty}: the old record is held"));
        let at = parts(old)
            .1
            .get_text("asserted_at")
            .and_then(Value::as_u64)
            .unwrap();
        let d = key_record(&KeyRecord {
            key: &p.key,
            identity_types: &[ty],
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: None,
        })
        .unwrap();
        let (old_protected, old_payload) = raw_parts(old);
        assert_eq!(
            d.payload, old_payload,
            "{ty}: payload bytes equal the old row's"
        );
        assert_eq!(d.protected, old_protected, "{ty}: protected header equal");
        let st = sign(&p, &d).await;
        let mut kd = KeyRecordDirectory::new();
        kd.insert(st.clone()).expect("filed");
        println!(
            "{ty}: valid_until {:?}",
            parts(&st).1.get_text("valid_until")
        );
        verdict(&format!("key_record {ty}"), &st, &kd, None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_room_key_record_has_the_shape_of_the_vector_and_the_voice_form_is_what_verify_says() {
    let a = person(0xC4).await;
    let b = person(0xC5).await;
    let (xw, commit) = (vec![0x42u8; 1216], hash(0x43));
    let first = key_record(&KeyRecord {
        key: &a.key,
        identity_types: &["user"],
        asserted_at_ms: 600,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: GROUP,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commit,
            voice: None,
        }),
    })
    .unwrap();
    let st = sign(&a, &first).await;
    // Oracle: rec.q/q, a voice's first room key record.
    assert_same_shape(
        "room key record",
        &st,
        &real("seat.private.removed_room_key_not_reseated", "rec.q/q"),
        &[],
    );
    let mut kd = KeyRecordDirectory::new();
    kd.insert(st.clone()).expect("filed");
    verdict("first room key record", &st, &kd, None);
    assert!(key_record(&KeyRecord {
        room: Some(RoomKeyFacts {
            room: GROUP,
            kem_xwing_pubkey: &xw[..10],
            seat_commitment: &commit,
            voice: None,
        }),
        key: &a.key,
        identity_types: &["user"],
        asserted_at_ms: 600,
        valid_until_ms: None,
        evidence: None,
    })
    .is_err());
    // A FURTHER room key: iss = the voice. Verify answers per the add order
    // of section 25 (the key is not yet of the voice); printed and asserted.
    let further = key_record(&KeyRecord {
        key: &b.key,
        identity_types: &["user"],
        asserted_at_ms: 700,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: GROUP,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commit,
            voice: Some(&a.pen.iss),
        }),
    })
    .unwrap();
    let fst = sign(&b, &further).await;
    let mut kd2 = KeyRecordDirectory::new();
    kd2.insert(st).expect("filed");
    kd2.insert(fst.clone()).expect("filed");
    let got =
        verify_row_in_family_with(&fst, &kd2, &VendoredFamilyModel, &SelectContext::default());
    println!("FURTHER ROOM KEY RECORD verdict: {got:?}");
    assert!(
        matches!(
            got,
            FamilyVerdict::Invalid(ciris_verify_core::edition2::Invalid::KidNotOfIss)
        ),
        "{got:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_binding_equals_the_old_draft_and_reads_valid_with_the_nodes_voice() {
    let owner = person(0xD4).await;
    let node = person(0xD5).await;
    let kd = keys_of(&[&owner, &node]);
    let scopes = vec![
        "infra:serve".to_owned(),
        "infra:network_presence".to_owned(),
    ];
    let old = owner
        .engine
        .owner_binding_draft(
            &node.pen.iss,
            &scopes,
            &owner.pen.iss,
            &hex::encode(owner.pen.kid),
            5000,
        )
        .await
        .expect("old producer");
    let mine = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &scopes,
        &BindingScope::Federation,
        5000,
    )
    .unwrap();
    assert_eq!(
        mine.payload, old.payload,
        "payload bytes equal the old draft's"
    );
    assert_eq!(mine.protected, old.protected, "protected header equal");
    let st = sign(&owner, &mine).await;
    let user = || Some(vec!["user".to_owned()]);
    let id = verdict("owner binding, owner", &st, &kd, user());
    let node_st = sign(&node, &further_voice(&st, &node.pen).unwrap()).await;
    let id2 = verdict("owner binding, node voice", &node_st, &kd, user());
    assert_eq!(id, id2, "two voices, one row");
    // Every one of the seven scopes reads Valid with the id it needs.
    for at in [
        BindingScope::SelfScope,
        BindingScope::Family(GROUP),
        BindingScope::Community(GROUP),
        BindingScope::Affiliations(GROUP),
        BindingScope::Species,
        BindingScope::Biosphere,
        BindingScope::Federation,
    ] {
        let d = owner_binding(&owner.pen, &node.pen.iss, &scopes, &at, 5000).unwrap();
        verdict(
            &format!("owner binding at {at:?}"),
            &sign(&owner, &d).await,
            &kd,
            user(),
        );
    }
    assert!(owner_binding(&owner.pen, &node.pen.iss, &[], &BindingScope::Federation, 1).is_err());
    assert!(owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["serve".to_owned()],
        &BindingScope::Federation,
        1
    )
    .is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn occurrence_rows_equal_the_old_bind_and_read_what_verify_says() {
    use ciris_persist::federation::edition2::names::RowId;
    use ciris_persist::federation::edition2::occurrence::{bind_draft, BindTerms, BindTransport};
    use ciris_verify_core::edition2::fedcode::Hint;
    let person_a = person(0xE4).await;
    let node = person(0xE5).await;
    let device = person(0xE6).await;
    let kd = keys_of(&[&person_a, &node, &device]);
    let head = hash(0x91);
    let record_id = hash(0x92);
    let hints = [Hint::Tcp {
        host: "10.0.0.1".to_owned(),
        port: 4242,
    }];
    let aspects = vec!["node".to_owned(), "route".to_owned()];
    let (rx, re, tx, oh) = ([1u8; 32], [2u8; 32], vec![3u8; 1216], vec![4u8; 1216]);

    // A node's own route row (the self pair).
    let terms = BindTerms {
        author: node.pen.iss.clone(),
        identity_key_id: node.pen.iss.clone(),
        occurrence_key_id: node.pen.iss.clone(),
        device_class: "server".to_owned(),
        asserted_at_ms: 6000,
        valid_until_ms: Some(9_000_000),
        transport: Some(BindTransport {
            reticulum_x25519_pubkey: rx.to_vec(),
            reticulum_ed25519_pubkey: re.to_vec(),
            app_name: "ciris".to_owned(),
            aspects: aspects.clone(),
            transit_xwing_pubkey: Some(tx.clone()),
            onion_hop_xwing_pubkey: Some(oh.clone()),
        }),
        head: Some(RowId(head)),
        dial_hints: hints.to_vec(),
        ..BindTerms::default()
    };
    let old = bind_draft(&terms, &node.pen.iss).unwrap();
    let mine = occurrence(
        &node.pen,
        &Occurrence {
            kind: OccurrenceKind::SelfRoute,
            identity_key_id: &node.pen.iss,
            occurrence_key_id: &node.pen.iss,
            device_class: "server",
            asserted_at_ms: 6000,
            valid_until_ms: Some(9_000_000),
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: Some(OccurrenceTransport {
                reticulum_x25519_pubkey: &rx,
                reticulum_ed25519_pubkey: &re,
                app_name: "ciris",
                aspects: &aspects,
                transit_xwing_pubkey: Some(&tx),
                onion_hop_xwing_pubkey: Some(&oh),
            }),
            dial_hints: &hints,
            head: &head,
            further_heads: &[],
            cites: &[],
        },
    )
    .unwrap();
    assert_eq!(mine.payload, old.payload, "self route: payload bytes equal");
    assert_eq!(mine.protected, old.protected, "self route: protected equal");
    assert!(parts(&sign(&node, &mine).await)
        .1
        .get_text("cohort_scope")
        .is_none());
    let st = sign(&node, &mine).await;
    let got = verify_row_in_family_with(&st, &kd, &VendoredFamilyModel, &SelectContext::default());
    println!("SELF ROUTE verdict: {got:?}");
    assert!(matches!(got, FamilyVerdict::Valid { .. }), "{got:?}");

    // A device add under a person.
    let dterms = BindTerms {
        author: person_a.pen.iss.clone(),
        identity_key_id: person_a.pen.iss.clone(),
        occurrence_key_id: device.pen.iss.clone(),
        device_class: "phone".to_owned(),
        asserted_at_ms: 6100,
        head: Some(RowId(head)),
        cites: vec![RowId(record_id)],
        ..BindTerms::default()
    };
    let old = bind_draft(&dterms, &person_a.pen.iss).unwrap();
    let dmine = occurrence(
        &person_a.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &person_a.pen.iss,
            occurrence_key_id: &device.pen.iss,
            device_class: "phone",
            asserted_at_ms: 6100,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head,
            further_heads: &[],
            cites: &[record_id],
        },
    )
    .unwrap();
    assert_eq!(
        dmine.payload, old.payload,
        "device add: payload bytes equal"
    );
    assert_eq!(
        dmine.protected, old.protected,
        "device add: protected equal"
    );
    let pst = sign(&person_a, &dmine).await;
    let got = verify_row_in_family_with(&pst, &kd, &VendoredFamilyModel, &SelectContext::default());
    println!("DEVICE ADD, person's voice verdict: {got:?}");
    let dst = sign(&device, &further_voice(&pst, &device.pen).unwrap()).await;
    let got2 =
        verify_row_in_family_with(&dst, &kd, &VendoredFamilyModel, &SelectContext::default());
    println!("DEVICE ADD, device's own voice verdict: {got2:?}");

    // Refusals: a machine key or the agent class under a person; a self route
    // whose keys are not one.
    let under_person = |types: &'static [&'static str], class: &'static str| {
        occurrence(
            &person_a.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: types,
                },
                identity_key_id: &person_a.pen.iss,
                occurrence_key_id: &device.pen.iss,
                device_class: class,
                asserted_at_ms: 1,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head,
                further_heads: &[],
                cites: &[],
            },
        )
        .is_err()
    };
    assert!(under_person(&["node"], "phone"));
    assert!(under_person(&["agent"], "phone"));
    assert!(under_person(&["user"], "agent"));
    assert!(!under_person(&["user"], "laptop"));
}
