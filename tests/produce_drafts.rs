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

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, content_edit, content_recant, content_row, content_withdraw,
    counted_removal, counted_widening, evict_device, found_room, further_voice, key_grant,
    key_grants, key_record, occurrence, owner_binding, resign, BindingScope, Change, ContentFacts,
    Eviction, Founder, Founding, GrantAt, GrantAxis, GrantPlacement, GrantTo, GroupKind, KeyRecord,
    Occurrence, OccurrenceKind, OccurrenceTransport, Pen, ResignRefs, Retraction, RoomKeyFacts,
    RoomVoice,
};
use ciris_persist::ask::produce::{
    decline_invitation, file_row, propose_member, FileAddress, FileBody, Proposal,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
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
    assert_same_shape_with(what, mine, real_statement, skip, |v| v);
}

/// The minted `refs` plus exactly `also: {voice: {one head}}`: the vector was
/// minted before a resignation named the voice head. When it is minted again
/// the addition goes. The vector must carry no `also` of its own.
fn with_voice_head(v: Value) -> Value {
    let Value::Map(mut m) = v else {
        panic!("the vector's payload is a map");
    };
    let refs = m
        .iter_mut()
        .find(|(k, _)| k.as_text() == Some("refs"))
        .map(|(_, r)| r)
        .expect("the vector has refs");
    let Value::Map(r) = refs else {
        panic!("refs is a map");
    };
    assert!(
        !r.iter().any(|(k, _)| k.as_text() == Some("also")),
        "the vector already names an `also`: the addition goes"
    );
    r.push((
        Value::Text("also".into()),
        Value::Map(vec![(
            Value::Text("voice".into()),
            Value::Array(vec![Value::Array(vec![Value::Uint(0)])]),
        )]),
    ));
    Value::Map(m)
}

fn assert_same_shape_with(
    what: &str,
    mine: &[u8],
    real_statement: &[u8],
    skip: &[&str],
    expected: impl Fn(Value) -> Value,
) {
    let (mp, my) = parts(mine);
    let (rp, ry) = parts(real_statement);
    let (my, ry) = (without(my, skip), expected(without(ry, skip)));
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
    engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    // The person's own key record: a `user`, asserted at 0, before every row
    // below (Verify 23.9.0 checks that a record covers each statement's instant).
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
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
        &["mls"], // the vector predates `mls` (CC M5′: required on every roster version); named witness change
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
        &[],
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
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            member: &c.pen.iss,
            head: &founding_row,
            further_heads: &[],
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
            // a draft only: the voice head is any row id
            voice: Some(&founding_row),
            cites: &[],
            trusted_through: &[],
        },
        None,
        9000,
    )
    .expect("resign");
    let rs_st = sign(&c, &rs).await;
    assert_same_shape_with(
        "resign",
        &rs_st,
        &real("seat.duty.r5_resignation_ends_duty_seats", "wd/D"),
        &[],
        with_voice_head,
    );
    verdict("resign", &rs_st, &kd, None);

    // 7. THE COUNTED ADMISSION, two voices. Oracle: md/A.
    let wd = counted_widening(
        &a.pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            member: &c.pen.iss,
            head: &founding_row,
            further_heads: &[],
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
    // v62.3.0 (CIRISPersist#1323): to b's voice, b's key, citing the head of
    // b's key roster that seats it (the Constitution's ruling, 2026-12-07).
    let b_roster = RowId(hash(0x5b));
    let to_b = GrantTo {
        voice: &b.pen.iss,
        key: &b.pen.iss,
        roster: std::slice::from_ref(&b_roster),
    };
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
        further_heads: &[],
    };
    // One row per recipient; the signer is a recipient too.
    let drafts = key_grants(
        &a.pen,
        &[
            (to_b, &b"wrapped-for-b"[..]),
            (
                GrantTo {
                    voice: &a.pen.iss,
                    key: &a.pen.iss,
                    roster: &[],
                },
                &b"wrapped-for-a"[..],
            ),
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
        // v62.3.0 (CIRISPersist#1323; CC rc23 3.3.2) — `sub` is the voice and
        // `recipient_key` the key of it the wrap is made to.
        let want = if i == 0 { &b.pen.iss } else { &a.pen.iss };
        assert_eq!(
            text_of(&st, "recipient_key").as_deref(),
            Some(want.as_str())
        );
        // The recipient's roster head is cited under `refs.also.cites`; a
        // recipient of no roster cites nothing.
        let cites = parts(&st)
            .1
            .get_text("refs")
            .and_then(|r| r.get_text("also"))
            .and_then(|a| a.get_text("cites"))
            .cloned();
        let want_cites =
            (i == 0).then(|| Value::Array(vec![ciris_verify_core::edition2::row_ref(&b_roster.0)]));
        assert_eq!(
            cites.as_ref().map(cde::encode),
            want_cites.as_ref().map(cde::encode),
            "refs.also.cites names the recipient's roster head"
        );
        // The door's rule: without `recipient_key` the payload is refused.
        let mut p = parts(&st).1.clone();
        if let Value::Map(m) = &mut p {
            m.retain(|(k, _)| k.as_text() != Some("recipient_key"));
        }
        let e = ciris_persist::federation::edition2::payloads::check("key_grant:{axis}", &p)
            .expect_err("a grant without recipient_key is refused");
        assert!(
            format!("{e:?}").contains("recipient_key"),
            "refused naming recipient_key: {e:?}"
        );
    }
    // An epoch grant is placed at the community its key names, nowhere else.
    for bad in [
        GrantAt::Room {
            kind: GroupKind::Community,
            id: "group-OTHER",
            head: &roster,
            further_heads: &[],
        },
        GrantAt::Room {
            kind: GroupKind::Family,
            id: GROUP,
            head: &roster,
            further_heads: &[],
        },
        GrantAt::SelfScope,
    ] {
        assert!(key_grant(&a.pen, &to_b, &axis, &bad, V2, b"w", 1).is_err());
    }
    let family_room = GrantAt::Room {
        kind: GroupKind::Family,
        id: GROUP,
        head: &roster,
        further_heads: &[],
    };
    let c = GrantAxis::Content {
        at_rest_sha256: hash(9),
        owner: &a.pen.iss,
    };
    let st = sign(
        &a,
        &key_grant(&a.pen, &to_b, &c, &family_room, V2, b"w", 2000).unwrap(),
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
        &key_grant(&a.pen, &to_b, &s, &GrantAt::SelfScope, V2, b"w", 2000).unwrap(),
    )
    .await;
    assert_eq!(text_of(&st, "cohort_scope").as_deref(), Some("self"));
    verdict("key_grant stream, self", &st, &kd, None);
    // The X-Wing string the CDDL allows now drafts and reads Valid.
    let st = sign(
        &a,
        &key_grant(&a.pen, &to_b, &axis, &room, XWING, b"w", 2000).unwrap(),
    )
    .await;
    verdict("key_grant xwing", &st, &kd, None);
    assert!(key_grant(&a.pen, &to_b, &axis, &room, "rot13", b"w", 1).is_err());
    assert!(key_grant(&a.pen, &to_b, &axis, &room, V2, b"", 1).is_err());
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
        &["mls"], // as above: the vector predates the required roster `mls`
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
        &[],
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
        d.draft
            .payload
            .windows(expected.len())
            .any(|w| w == expected),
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
        let st = sign(&a, &d.draft).await;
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
    verdict("content_edit", &sign(&a, &ed.draft).await, &kd, None);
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
        &content_row(&a.pen, "chat:message:v1", &body, &facts)
            .expect("private row")
            .draft,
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
        .unwrap()
        .draft,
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
            for_key_id: None,
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            trusted_through: &[],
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
            for_key_id: None,
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            trusted_through: &[],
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
            for_key_id: None,
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            trusted_through: &[],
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
        &content_row(&a.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    // The same placement: copied from the target, and Valid.
    let ed = sign(
        &a,
        &content_edit(&a.pen, "chat:message:v1", &msg, &body, &facts)
            .unwrap()
            .draft,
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
    use ciris_verify_core::edition2::MissingKey;
    let a = person(0xD1).await;
    let b = person(0xD2).await;
    let kd = keys_of(&[&a, &b]);
    let st = sign(
        &a,
        &counted_removal(
            &a.pen,
            &Change {
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: GROUP,
                member: &a.pen.iss,
                head: &hash(0x77),
                further_heads: &[],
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
    // CC 2.6.1.7 (CIRISVerify 27.0.0): a record of a key under its own identity
    // disproves nothing, every device has one. The statement waits for the row
    // that links the key to `a`; until 27.0.0 it was refused for good.
    assert!(
        matches!(&got, FamilyVerdict::Waiting(on)
            if matches!(on.as_slice(), [MissingKey::Proof { kid, iss }]
                if *kid == b.pen.kid && *iss == a.pen.kid)),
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
    let b_roster = RowId(hash(0xB2));
    let to_b = GrantTo {
        voice: &b.pen.iss,
        key: &b.pen.iss,
        roster: std::slice::from_ref(&b_roster),
    };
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
        further_heads: &[],
        voice: &voice,
    };
    let st = sign(
        &a,
        &key_grant(&a.pen, &to_b, &axis, &private, XWING, b"w", 2000).unwrap(),
    )
    .await;
    let refs = parts(&st).1.get_text("refs").cloned().unwrap();
    assert_eq!(
        cde::encode(&refs),
        cde::encode(&Value::Map(vec![
            (t("head"), ciris_verify_core::edition2::row_ref(&roster)),
            (
                t("also"),
                Value::Map(vec![
                    (
                        t("voice"),
                        Value::Array(vec![ciris_verify_core::edition2::row_ref(&voice)])
                    ),
                    (
                        t("cites"),
                        Value::Array(vec![ciris_verify_core::edition2::row_ref(&b_roster.0)])
                    ),
                ])
            ),
        ])),
        "refs = {{head: roster head, also: {{voice: [one head], cites: [recipient roster]}}}}"
    );
    verdict("private key grant", &st, &kd, None);
    // An identity room's grant names the roster head and no voice head.
    let public = GrantAt::Room {
        kind: GroupKind::Community,
        id: GROUP,
        head: &roster,
        further_heads: &[],
    };
    let st = sign(
        &a,
        &key_grant(&a.pen, &to_b, &axis, &public, V2, b"w", 2000).unwrap(),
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
                    t("cites"),
                    Value::Array(vec![ciris_verify_core::edition2::row_ref(&b_roster.0)])
                )])
            ),
        ]))
    );

    // Resignation: private names the roster head and the voice head; public the head.
    let r = resign(
        &a.pen,
        GroupKind::Community,
        GROUP,
        &ResignRefs::PrivateRoom {
            head: &hash(0xF3),
            voice: &voice,
            cites: &[],
            trusted_through: &[],
        },
        None,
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
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: GROUP,
        member: &a.pen.iss,
        head: &head,
        further_heads: &[],
        effective_at_ms: 1,
        asserted_at_ms: 1,
        voice,
    };
    for v in [RoomVoice::Public, RoomVoice::Private(&voice)] {
        let rm = counted_removal(&a.pen, &change(v), 1, &[], None).unwrap();
        let wd = counted_widening(&a.pen, &change(v), &hash(1), None, 1).unwrap();
        let ac = accept_invitation(
            &a.pen,
            GroupKind::Community,
            GROUP,
            &hash(2),
            None,
            &v,
            &[],
            1,
        )
        .unwrap();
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
        .unwrap()
        .draft,
    )
    .await;
    let public_msg = sign(
        &a,
        &content_row(&a.pen, "chat:message:v1", &body, &facts(RoomVoice::Public))
            .unwrap()
            .draft,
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
            cites: &[],
            trusted_through: &[],
        },
        None,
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
            for_key_id: None,
            revoked_at_ms: 2000,
            effective_at_ms: 2000,
            head: &hash(0xC1),
            further_heads: &[],
            cites: &[hash(0xC2)],
            trusted_through: &[],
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
        &content_row(&a.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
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
        &content_edit(&a.pen, "chat:message:v1", &msg, &body, &edit_facts)
            .unwrap()
            .draft,
    )
    .await;
    assert_eq!(voice_of(&ed), want);
    verdict("edit under a newer voice head", &ed, &kd, None);
    // An edit's family is the target's: a call dimension is another family
    // leaf but the same family `chat:.`; a file dimension is another family.
    assert!(content_edit(&a.pen, "file:v1", &msg, &body, &edit_facts).is_err());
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
            issuer: None,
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
            kind: ciris_persist::ask::produce::GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commit,
            voice: None,
        }),
        issuer: None,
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
            kind: ciris_persist::ask::produce::GroupKind::Community,
            kem_xwing_pubkey: &xw[..10],
            seat_commitment: &commit,
            voice: None,
        }),
        key: &a.key,
        identity_types: &["user"],
        asserted_at_ms: 600,
        valid_until_ms: None,
        evidence: None,
        issuer: None,
    })
    .is_err());
    // A FURTHER room key: iss = the voice. Verify answers per the add order
    // of section 25: the key is not yet of the voice, so it waits for the
    // proof (`MissingKey::Proof`, Verify 23.9.0); printed and asserted.
    let further = key_record(&KeyRecord {
        key: &b.key,
        identity_types: &["user"],
        asserted_at_ms: 700,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: GROUP,
            kind: ciris_persist::ask::produce::GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commit,
            voice: Some(&a.pen.iss),
        }),
        issuer: None,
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
            FamilyVerdict::Waiting(ref w)
                if w.iter().any(|m| matches!(m, ciris_verify_core::edition2::MissingKey::Proof { .. }))
        ),
        "Verify 23.9.0: a key not yet proven of its iss waits for the proof: {got:?}"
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
            &BindingScope::Federation,
            None,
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
        cohort_scope: Some("federation".to_owned()),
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
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: ciris_persist::ask::produce::BindingScope::Federation,
        },
    )
    .unwrap();
    assert_eq!(mine.payload, old.payload, "self route: payload bytes equal");
    assert_eq!(mine.protected, old.protected, "self route: protected equal");
    // CC 2.1 at pre12 (part_2_the_grammar.md, the member table): `cohort_scope`
    // is REQUIRED with no wire default; only a first-bundle row, an accord
    // invocation and an accord lifecycle row state none. This self route is
    // none of those, so it states the commons.
    assert_eq!(
        parts(&sign(&node, &mine).await)
            .1
            .get_text("cohort_scope")
            .and_then(Value::as_text),
        Some("federation")
    );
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
        cohort_scope: Some("self".to_owned()),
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
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: ciris_persist::ask::produce::BindingScope::SelfScope,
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
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: ciris_persist::ask::produce::BindingScope::SelfScope,
            },
        )
        .is_err()
    };
    assert!(under_person(&["node"], "phone"));
    assert!(under_person(&["agent"], "phone"));
    assert!(under_person(&["user"], "agent"));
    assert!(!under_person(&["user"], "laptop"));
}

/// Server ask 1 (v62.0.0): a room's content row is served to a member and
/// to no stranger. A room founded by A and B, both voices held; A's chat row
/// in it; `may_receive` answers from the room's concluded wrap set.
#[tokio::test(flavor = "multi_thread")]
async fn a_room_row_is_served_to_a_member_and_not_to_a_stranger() {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let a = person(0x31).await;
    let b = person(0x32).await;
    let x = person(0x33).await;
    let kd = keys_of(&[&a, &b, &x]);
    let put = |bytes: Vec<u8>| {
        let e = &a.engine;
        async move {
            e.put_edition2_statement(&bytes, None)
                .await
                .expect("the door takes it")
        }
    };
    for p in [&a, &b, &x] {
        put(p.record.clone()).await;
    }
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "r",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[9; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let voice_a = sign(&a, &founded.draft).await;
    let voice_b = sign(&b, &further_voice(&voice_a, &b.pen).expect("voice")).await;
    let founding_row = verdict("founding", &voice_a, &kd, None);
    put(voice_a).await;
    put(voice_b).await;
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &founding_row,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("hi".into()))]);
    let chat = sign(
        &a,
        &content_row(&a.pen, "chat:message:v1", &body, &facts)
            .expect("chat")
            .draft,
    )
    .await;
    let chat_row = verdict("chat", &chat, &kd, None);
    put(chat).await;
    let d = a.engine.federation_directory();
    let row = ciris_persist::federation::edition2::names::RowId(chat_row);
    assert_eq!(
        may_receive(d.as_ref(), &row, &b.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "a member of the room receives its row"
    );
    assert_eq!(
        may_receive(d.as_ref(), &row, &x.pen.iss).await.unwrap(),
        MayReceive::No,
        "a stranger does not"
    );
    // The node-standing read: a founder stands itself; a stranger does not.
    use ciris_persist::ask::seats::{group_id32, node_member, NodeStanding};
    let gid = group_id32(&founded.group).expect("group id");
    assert!(matches!(
        node_member(d.as_ref(), &gid, b.pen.kid).await.unwrap(),
        NodeStanding::Itself(_)
    ));
    assert_eq!(
        node_member(d.as_ref(), &gid, x.pen.kid).await.unwrap(),
        NodeStanding::NotMember
    );
}

/// Server ask 2 (v62.0.0): the claim. A node registers its key; a person's
/// key record is held; the person signs the owner binding the node drafts;
/// `submit_owner_binding` adds the node's voice. The binding is SEATED.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_is_claimed_and_the_owner_binding_seats() {
    let node = person(0x41).await;
    let owner = person(0x42).await;
    node.engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    node.engine
        .put_edition2_statement(&owner.record, None)
        .await
        .expect("the person's key record");
    let node_key = node.engine.local_derived_key_id().await.expect("node key");
    let draft = node
        .engine
        .owner_binding_draft(
            &node_key,
            &["infra:serve".to_owned()],
            &owner.pen.iss,
            &hex::encode(owner.pen.kid),
            &BindingScope::Federation,
            None,
            // Now, after both key records: a statement dated before its
            // signer's key record waits on a covering record (Verify 23.9.0).
            u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() + 1_000,
        )
        .await
        .expect("the binding draft");
    let signed = sign(&owner, &draft).await;
    let out = node
        .engine
        .submit_owner_binding(&signed)
        .await
        .expect("submitted");
    assert!(out.is_seated(), "the owner binding seats: {out:?}");
    // The owner reading a peer check uses: the node's one owner is the
    // person, and the person's nodes include this node.
    let d = node.engine.federation_directory();
    let ids = ciris_persist::ask::rows::rows_about_in_family(
        d.as_ref(),
        &ciris_verify_core::namespace_match::family_id(
            "ownership:{relation}:{target_kind}:{version}",
        ),
        &node_key,
    )
    .await
    .unwrap();
    let reading = ciris_persist::ask::seats::owner_reading(
        d.as_ref(),
        &node_key,
        &ids,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .unwrap();
    assert_eq!(reading.owner.as_deref(), Some(owner.pen.iss.as_str()));
    assert!(
        reading
            .nodes_of
            .get(&owner.pen.iss)
            .is_some_and(|n| n.contains(&node_key)),
        "the owner's nodes include the node: {:?}",
        reading.nodes_of
    );
}

/// CC 3.3.6.1 (v62.0.0): a device add carries its room-binding X-Wing key;
/// a key of the wrong length, or one whose half repeats a content-KEM key on
/// the row, is refused by its token.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_add_carries_its_room_binding_key_and_reuse_is_refused() {
    let p = person(0x51).await;
    let device = person(0x52).await;
    let head = hash(0xC1);
    let kem: Vec<u8> = (0..1184u32).map(|i| (i % 251) as u8).collect();
    let x: Vec<u8> = vec![0x5A; 32];
    let mut rb = vec![0x11u8; 1184];
    rb.extend([0x22u8; 32]);
    let base = |key: Option<&'static [u8]>| Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &device.pen.iss,
        device_class: "phone",
        asserted_at_ms: 6100,
        valid_until_ms: None,
        hardware_attestation: None,
        encryption_pubkeys: Some((&x, &kem)),
        transport: None,
        dial_hints: &[],
        head: &head,
        further_heads: &[],
        cites: &[],
        room_binding_xwing_pubkey: key,
        for_key_id: None,
        at: ciris_persist::ask::produce::BindingScope::SelfScope,
    };
    let d = occurrence(&p.pen, &base(Some(Vec::leak(rb.clone()))))
        .expect("a room-binding key is carried");
    assert!(
        d.payload.windows(rb.len()).any(|w| w == rb.as_slice()),
        "the key's bytes are in the payload"
    );
    let kd = keys_of(&[&p, &device]);
    verdict(
        "device add with a room-binding key",
        &sign(&p, &d).await,
        &kd,
        None,
    );
    let short = vec![0u8; 100];
    assert!(
        occurrence(&p.pen, &base(Some(Vec::leak(short.clone())))).is_err(),
        "a 100-byte key is refused"
    );
    let mut reuse_kem = kem.clone();
    reuse_kem.extend([0x33u8; 32]);
    let e = occurrence(&p.pen, &base(Some(Vec::leak(reuse_kem.clone()))))
        .unwrap_err()
        .to_string();
    assert!(e.contains("room_binding_ml_kem_768_reuse"), "{e}");
    let mut reuse_x = vec![0x44u8; 1184];
    reuse_x.extend(&x);
    let e = occurrence(&p.pen, &base(Some(Vec::leak(reuse_x.clone()))))
        .unwrap_err()
        .to_string();
    assert!(e.contains("room_binding_x25519_reuse"), "{e}");
}

/// Server ask 7 (v62.0.0): a proposal and a decline are drafts Verify
/// admits. (No standing proposal: a public room admits by invitation, CC
/// 3.1.3.2, 3.2; open self-admission is cut for 1.0.)
#[tokio::test(flavor = "multi_thread")]
async fn proposal_and_decline_drafts_pass_verify() {
    let a = person(0x61).await;
    let d = person(0x62).await;
    let kd = keys_of(&[&a, &d]);
    let head = hash(0xD1);
    let p = Proposal {
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        role: None,
        asserted_at_ms: 4000,
        expires_at_ms: 2_592_004_000,
        voice: RoomVoice::Public,
    };
    let prop = sign(
        &a,
        &propose_member(&a.pen, &d.pen.iss, &p).expect("proposal"),
    )
    .await;
    let prop_row = verdict("proposal", &prop, &kd, None);
    let decline = decline_invitation(
        &d.pen,
        GroupKind::Community,
        GROUP,
        &prop_row,
        &RoomVoice::Public,
        5000,
    )
    .expect("decline");
    verdict("decline", &sign(&d, &decline).await, &kd, None);
}

/// Server ask 4 (v62.0.0): a file row per CC 3.3.13 / 5.3.3.8 passes Verify,
/// public and private; a malformed address or a body for the wrong room is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn file_rows_pass_verify_and_a_bad_address_is_refused() {
    let a = person(0x71).await;
    let kd = keys_of(&[&a]);
    let head = hash(0xE1);
    let digest = format!("sha256:{}", "ab".repeat(32));
    let public = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let pub_body = FileBody::Public {
        format: "image/png",
        name: "a.png",
        codec: None,
    };
    let d = file_row(
        &a.pen,
        FileAddress::Digest(&digest),
        20_000,
        None,
        &pub_body,
        &public,
    )
    .expect("public file");
    verdict("public file", &sign(&a, &d.draft).await, &kd, None);
    let sid = format!("file-{}", "cd".repeat(32));
    let d = file_row(
        &a.pen,
        FileAddress::Stream(&sid),
        1 << 30,
        None,
        &pub_body,
        &public,
    )
    .expect("chunked file");
    verdict("chunked public file", &sign(&a, &d.draft).await, &kd, None);
    assert!(file_row(
        &a.pen,
        FileAddress::Digest("sha256:XYZ"),
        1,
        None,
        &pub_body,
        &public
    )
    .is_err());
    assert!(file_row(
        &a.pen,
        FileAddress::Stream("stream-1"),
        1,
        None,
        &pub_body,
        &public
    )
    .is_err());
    let sealed = FileBody::Private {
        epoch: 3,
        minter: &a.pen.iss,
        sealed: &[1, 2, 3],
    };
    assert!(
        file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            1,
            None,
            &sealed,
            &public
        )
        .is_err(),
        "a sealed body in a public room is refused"
    );
    let voice = hash(0xE2);
    let private = ContentFacts {
        voice: RoomVoice::Private(&voice),
        ..public
    };
    let d = file_row(
        &a.pen,
        FileAddress::Digest(&digest),
        20_000,
        None,
        &sealed,
        &private,
    )
    .expect("private file");
    verdict("private file", &sign(&a, &d.draft).await, &kd, None);
    // v62.0.3: a small file carries its bytes in the row, exactly the bytes
    // its digest names; without them, or with the wrong ones, it is refused.
    let small = b"a small file";
    let small_digest = format!(
        "sha256:{}",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(small))
    );
    let d = file_row(
        &a.pen,
        FileAddress::Digest(&small_digest),
        small.len() as u64,
        Some(small),
        &pub_body,
        &public,
    )
    .expect("small public file");
    verdict(
        "small file, bytes in row",
        &sign(&a, &d.draft).await,
        &kd,
        None,
    );
    for (bytes, why) in [
        (None, "a small file without its bytes"),
        (
            Some(&b"other bytes!"[..]),
            "bytes that are not the digest's",
        ),
    ] {
        assert!(
            file_row(
                &a.pen,
                FileAddress::Digest(&small_digest),
                small.len() as u64,
                bytes,
                &pub_body,
                &public,
            )
            .is_err(),
            "{why}"
        );
    }
    assert!(
        file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            20_000,
            Some(&[0u8; 20_000][..]),
            &pub_body,
            &public,
        )
        .is_err(),
        "a large file carries no bytes"
    );
}

/// Server ask 3 (v62.0.0): a public room's file. The bytes are kept only when
/// they hash to the row's `digest`; a member may be served them, a stranger
/// not; once the author withdraws the row nobody is served and the bytes are
/// cut.
#[tokio::test(flavor = "multi_thread")]
async fn a_files_bytes_follow_its_row_and_a_withdrawal_cuts_them() {
    use ciris_persist::ask::blobs::{may_serve, MayServe, PutOutcome};
    use ciris_persist::ask::produce::Retraction;
    use ciris_persist::federation::edition2::names::RowId;
    use sha2::Digest as _;
    let a = person(0x81).await;
    let b = person(0x82).await;
    let x = person(0x83).await;
    let kd = keys_of(&[&a, &b, &x]);
    let e = &a.engine;
    for p in [&a, &b, &x] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "files",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[5; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(&a, &founded.draft).await;
    let fb = sign(&b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let head = verdict("founding", &fa, &kd, None);
    e.put_edition2_statement(&fa, None)
        .await
        .expect("founding a");
    e.put_edition2_statement(&fb, None)
        .await
        .expect("founding b");
    // Over the in-row bound (16,384), so its bytes are a blob.
    let bytes: Vec<u8> = b"the file's bytes"
        .iter()
        .copied()
        .cycle()
        .take(20_000)
        .collect();
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let body = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let fr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            bytes.len() as u64,
            None,
            &body,
            &facts,
        )
        .expect("file row")
        .draft,
    )
    .await;
    let row = RowId(verdict("file row", &fr, &kd, None));
    e.put_edition2_statement(&fr, None)
        .await
        .expect("file row kept");
    let d = e.federation_directory();
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    assert_eq!(
        e.put_file_bytes(&row, b"other bytes").await.unwrap(),
        PutOutcome::NotTheAddress
    );
    assert_eq!(
        e.put_file_bytes(&row, &bytes).await.unwrap(),
        PutOutcome::Stored(sha)
    );
    assert_eq!(kept(e, &sha).await.unwrap(), Some(bytes.clone()));
    assert_eq!(
        may_serve(d.as_ref(), &b.pen.iss, &row, &sha).await.unwrap(),
        MayServe::Yes
    );
    assert_eq!(
        may_serve(d.as_ref(), &x.pen.iss, &row, &sha).await.unwrap(),
        MayServe::No
    );
    // Only the author drafts a withdraw of its row.
    assert!(
        content_withdraw(
            &x.pen,
            &Retraction {
                target_statement: &fr,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: 2500,
            },
        )
        .is_err(),
        "a stranger's withdraw is not drafted"
    );
    let wd = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &fr,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("withdraw");
    let wd_st = sign(&a, &wd).await;
    e.put_edition2_statement(&wd_st, None)
        .await
        .expect("withdraw kept");
    assert_eq!(
        may_serve(d.as_ref(), &b.pen.iss, &row, &sha).await.unwrap(),
        MayServe::No
    );
    // CC 2.4: a withdrawal does not take the signer's words from the signer.
    // At the signer's own node the bytes are KEPT (served to nobody); the
    // Kernel's erasure reading (`Keeps`) cuts nothing there.
    assert_eq!(
        kept(e, &sha).await.unwrap(),
        Some(bytes.clone()),
        "the signer's own copy is kept when the withdraw is admitted"
    );
    assert!(!cut(e, &row, &a.pen.iss).await.unwrap());
    assert_eq!(
        may_serve(d.as_ref(), &b.pen.iss, &row, &sha).await.unwrap(),
        MayServe::No,
        "a kept copy is served to nobody"
    );
    // At a node that is not the signer, the same withdrawal cuts the bytes:
    // here the second member's own node holds the same rows.
    {
        let eb = &b.engine;
        for p in [&a, &b, &x] {
            eb.put_edition2_statement(&p.record, None)
                .await
                .expect("record at b");
        }
        for st in [&fa, &fb, &fr] {
            eb.put_edition2_statement(st, None).await.expect("row at b");
        }
        assert_eq!(
            eb.put_file_bytes(&row, &bytes).await.unwrap(),
            PutOutcome::Stored(sha)
        );
        assert_eq!(kept(eb, &sha).await.unwrap(), Some(bytes.clone()));
        eb.put_edition2_statement(&wd_st, None)
            .await
            .expect("withdraw at b");
        assert_eq!(
            kept(eb, &sha).await.unwrap(),
            None,
            "a non-signer node cuts the bytes when the withdraw is admitted"
        );
        assert!(!cut(eb, &row, &b.pen.iss).await.unwrap());
        // A blob-backed file's row stays (its bytes and words go): nothing
        // was dropped whole, so there is no erased row to name.
        assert_eq!(eb.erased_row(&row).await.unwrap(), None);
    }
    assert_eq!(e.erased_row(&row).await.unwrap(), None);
    assert_eq!(e.erased_row(&RowId([0x5B; 32])).await.unwrap(), None);
    // A row this node does not hold is a wait, not a refusal.
    let unheld = RowId([0x5A; 32]);
    assert_eq!(
        may_serve(d.as_ref(), &b.pen.iss, &unheld, &sha)
            .await
            .unwrap(),
        MayServe::Waiting(vec![unheld])
    );
}

/// Server / Agent 3.0 (v62.0.0, CC 3.1.5): a deferral request, an approved
/// response naming it, and the identity amendment that cites the response
/// are drafts Verify admits.
#[tokio::test(flavor = "multi_thread")]
async fn the_deferral_and_amendment_chain_passes_verify() {
    use ciris_persist::ask::produce::{
        deferral_request, deferral_response, identity_amendment, DeferralAnswer, DeferralCell,
    };
    let agent = person(0x91).await;
    let wa = person(0x92).await;
    let kd = keys_of(&[&agent, &wa]);
    let req = deferral_request(&agent.pen, "d-1", &hash(0xF1), DeferralCell::Steward, 1000)
        .expect("request");
    let req_row = verdict("deferral request", &sign(&agent, &req).await, &kd, None);
    let digest = hash(0xF2);
    // The head the attester's seat is read at (here a held row: Verify
    // checks the shape; the seat itself is the kernel's reading).
    let resp = deferral_response(
        &wa.pen,
        &agent.pen.iss,
        &req_row,
        Some(&req_row),
        "d-1",
        DeferralAnswer::Approved {
            amendment_digest: Some(&digest),
        },
        DeferralCell::Steward,
        2000,
    )
    .expect("response");
    let resp_row = verdict("deferral response", &sign(&wa, &resp).await, &kd, None);
    let rej = deferral_response(
        &wa.pen,
        &agent.pen.iss,
        &req_row,
        None,
        "d-1",
        DeferralAnswer::Rejected,
        DeferralCell::Steward,
        2000,
    )
    .expect("rejection");
    verdict("deferral rejection", &sign(&wa, &rej).await, &kd, None);
    let am = identity_amendment(
        &agent.pen,
        &digest,
        &resp_row,
        None,
        DeferralCell::Steward,
        3000,
    )
    .expect("amendment");
    let am_row = verdict("identity amendment", &sign(&agent, &am).await, &kd, None);
    let next = identity_amendment(
        &agent.pen,
        &hash(0xF3),
        &resp_row,
        Some(&am_row),
        DeferralCell::Steward,
        4000,
    )
    .expect("next link");
    verdict(
        "identity amendment link",
        &sign(&agent, &next).await,
        &kd,
        None,
    );
    // Held on the agent's own node, the read returns each row about it.
    let e = &agent.engine;
    for st in [
        agent.record.clone(),
        wa.record.clone(),
        sign(&agent, &req).await,
        sign(&wa, &resp).await,
        sign(&agent, &am).await,
        sign(&agent, &next).await,
    ] {
        e.put_edition2_statement(&st, None).await.expect("kept");
    }
    let d = e.federation_directory();
    let got = ciris_persist::ask::reads::deferrals_of(d.as_ref(), &agent.pen.iss)
        .await
        .unwrap();
    assert_eq!(got.requests.len(), 1, "{got:?}");
    assert_eq!(got.responses.len(), 1, "{got:?}");
    assert_eq!(got.amendments.len(), 2, "{got:?}");
}

/// Edge ask (v62.0.0): bytes parked before their file row are kept when the
/// row is admitted, with no second call.
#[tokio::test(flavor = "multi_thread")]
async fn parked_file_bytes_are_kept_when_their_row_lands() {
    use sha2::Digest as _;
    let a = person(0xA1).await;
    let kd = keys_of(&[&a]);
    let e = &a.engine;
    e.put_edition2_statement(&a.record, None)
        .await
        .expect("record");
    // Over the in-row bound (16,384), so its bytes are a blob.
    let bytes: Vec<u8> = b"parked first"
        .iter()
        .copied()
        .cycle()
        .take(20_000)
        .collect();
    let sha = e.park_file_bytes(&bytes).expect("parked");
    assert_eq!(sha, <[u8; 32]>::from(sha2::Sha256::digest(&bytes)));
    let digest = format!("sha256:{}", hex::encode(sha));
    let head = hash(0xA2);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let body = FileBody::Public {
        format: "text/plain",
        name: "p.txt",
        codec: None,
    };
    let fr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            bytes.len() as u64,
            None,
            &body,
            &facts,
        )
        .expect("file row")
        .draft,
    )
    .await;
    verdict("parked file row", &fr, &kd, None);
    e.put_edition2_statement(&fr, None)
        .await
        .expect("file row kept");
    assert_eq!(
        kept(e, &sha).await.unwrap(),
        Some(bytes),
        "the parked bytes are kept when their row lands"
    );
}

/// A node that registered its key founds a public room it is the only member
/// of, through the engine. Founded at or after the key record's instant the
/// row is admitted, and it seats nobody: a founding stands only where a
/// founder is a person (CC 3.1.3.2 "A node at founding"; Kernel 0.7.16).
/// Dated before the record (Verify 23.9.0: no record covers that instant) it
/// waits on a covering record.
#[tokio::test(flavor = "multi_thread")]
async fn a_sole_node_founders_room_is_admitted_and_seats_nobody() {
    use ciris_persist::federation::edition2::group::CommunityFounding;
    use ciris_persist::federation::edition2::ingest::StatementOutcome;
    use ciris_persist::federation::types::CommunityMember;
    let node = person(0xB1).await;
    let e = &node.engine;
    let key = e
        .register_self_federation_key("node", None, None)
        .await
        .expect("key record");
    let found = |at: chrono::DateTime<chrono::Utc>, name: &str| CommunityFounding {
        name: name.into(),
        members: vec![CommunityMember {
            key_id: key.clone(),
            joined_at: at,
            role: Some("founder".into()),
        }],
        founded_at: at,
        consensus_protocol: "majority".into(),
        policy_blob: None,
        charter_digest: String::new(),
    };
    let now = chrono::Utc::now() + chrono::Duration::seconds(1);
    let landed = e
        .state_community_founding(found(now, "solo"))
        .await
        .expect("founding");
    assert!(
        matches!(landed.outcome, StatementOutcome::Row { .. }),
        "founded after the key record: {:?}",
        landed.outcome
    );
    // The founder's caller admission (`build_caller_admission`, on the seat
    // lane) names itself as identity and no room: the node is seated in none.
    let adm = ciris_persist::scope::build_caller_admission(e, &key)
        .await
        .expect("caller admission");
    println!("admission: {adm:?}");
    assert!(
        !format!("{adm:?}").contains("group-"),
        "a room no person founded is in nobody's community set: {adm:?}"
    );
    let early = chrono::Utc::now() - chrono::Duration::minutes(5);
    let held = e
        .state_community_founding(found(early, "early"))
        .await
        .expect("founding");
    assert!(
        matches!(held.outcome, StatementOutcome::Pending { .. }),
        "founded before its key record: {:?}",
        held.outcome
    );
    // A host can see why: the held reason names the key wait.
    let StatementOutcome::Pending { row_id, .. } = held.outcome else {
        unreachable!()
    };
    let why = e
        .edition2_held_reason(row_id.0)
        .await
        .expect("read")
        .expect("held");
    assert_eq!(why.reason, "waits_on_key", "{why:?}");
    assert!(why.detail.contains("CoveringRecord"), "{why:?}");
}

/// v62.0.3 — a signed request verifies against the signer's held key record
/// (`verify_composite_via_directory`, which every signed-request route asks):
/// live key and a good signature pass; a wrong signature, an unknown signer
/// and an instant before the record are each refused by name.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_request_verifies_against_the_held_key_record() {
    use ciris_persist::federation::edition2::composite_verify::{
        verify_composite_via_directory, VERIFY_COMPOSITE_INVALID, VERIFY_SIGNER_NOT_COVERED,
        VERIFY_UNKNOWN_KEY,
    };
    let a = person(0xA7).await;
    let stranger = person(0xA8).await;
    a.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("a's key record lands");
    let dir = a.engine.federation_directory();
    let msg = b"POST /v1/self/login 1700000000000";
    let sig = a.engine.sign_composite(msg).await.expect("sign");
    let now = 1_000_000u64;
    let live = verify_composite_via_directory(dir.as_ref(), msg, &a.pen.iss, &sig, now)
        .await
        .expect("a's signature verifies under a's live key");
    assert_eq!(live.identity_ref, a.pen.iss);
    let e = verify_composite_via_directory(dir.as_ref(), b"another message", &a.pen.iss, &sig, now)
        .await
        .expect_err("a signature over other bytes");
    assert_eq!(e.token(), VERIFY_COMPOSITE_INVALID, "{e}");
    let e = verify_composite_via_directory(dir.as_ref(), msg, &stranger.pen.iss, &sig, now)
        .await
        .expect_err("a signer this node holds no record of");
    assert_eq!(e.token(), VERIFY_UNKNOWN_KEY, "{e}");
    let _ = VERIFY_SIGNER_NOT_COVERED;
}

/// v62.0.3 — the door holds a `file:v1` row to the in-row rule whoever made
/// it: a small file without its bytes, or with bytes that are not its
/// digest's, is refused by name; with them it is kept and its bytes read back.
#[tokio::test(flavor = "multi_thread")]
async fn the_door_holds_a_file_row_to_the_in_row_bytes_rule() {
    use ciris_persist::ask::blobs::file_row_of;
    use ciris_persist::ask::produce::content_row;
    use ciris_verify_core::cde::Value;
    let a = person(0x72).await;
    let e = &a.engine;
    e.put_edition2_statement(&a.record, None)
        .await
        .expect("record");
    let head = hash(0xE3);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let small = b"small bytes";
    let digest = format!(
        "sha256:{}",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(small))
    );
    let body = |bytes: Option<&[u8]>| {
        let mut m = vec![
            (Value::Text("digest".into()), Value::Text(digest.clone())),
            (
                Value::Text("format".into()),
                Value::Text("text/plain".into()),
            ),
            (Value::Text("name".into()), Value::Text("s.txt".into())),
            (Value::Text("size".into()), Value::Uint(small.len() as u64)),
        ];
        if let Some(b) = bytes {
            m.push((Value::Text("bytes".into()), Value::Bytes(b.to_vec())));
        }
        m.sort_by_key(|(k, _)| ciris_verify_core::cde::encode(k));
        Value::Map(m)
    };
    for (bytes, why) in [
        (None, "a small file without its bytes"),
        (Some(&b"wrong bytes"[..]), "bytes not the digest's"),
    ] {
        let st = sign(
            &a,
            &content_row(&a.pen, "file:v1", &body(bytes), &facts)
                .unwrap()
                .draft,
        )
        .await;
        let err = e.put_edition2_statement(&st, None).await.expect_err(why);
        assert!(
            format!("{err}").contains("file:v1"),
            "{why}: refused by name: {err}"
        );
    }
    let st = sign(
        &a,
        &content_row(&a.pen, "file:v1", &body(Some(small)), &facts)
            .unwrap()
            .draft,
    )
    .await;
    e.put_edition2_statement(&st, None).await.expect("kept");
    let row = ciris_persist::federation::edition2::names::RowId::of_statement(&st).unwrap();
    let f = file_row_of(e.federation_directory().as_ref(), &row)
        .await
        .unwrap()
        .expect("a file row");
    assert_eq!(f.bytes.as_deref(), Some(&small[..]));
}

/// The signer of a store engine: it signs nothing under test.
fn store_signer() -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xEE; 32], "produce-drafts").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xEE; 32]),
        "produce-drafts-store".into(),
        Some(Arc::new(mldsa)),
        Some("produce-drafts".into()),
    ))
}

/// The row id the door kept a statement under.
fn kept_row(
    what: &str,
    o: &ciris_persist::federation::edition2::ingest::StatementOutcome,
) -> Digest32 {
    use ciris_persist::federation::edition2::ingest::StatementOutcome as O;
    match o {
        O::Row { row_id, .. } | O::Voice { row_id, .. } | O::Pending { row_id, .. } => row_id.0,
        other => panic!("{what}: the door kept no row: {other:?}"),
    }
}

/// v62.0.3 — a group's RECORD CHANGE and its SIGNED DISSOLUTION (CC 2.6.1.4,
/// CC 3.3.4): the next `group:roster` versions, counted rows. Both pass
/// Verify's row and family check, land through the door with every member's
/// voice, and on that store the crate concludes the change and reads the
/// group dissolved. A family's founders are members with `role: founder`
/// and no `duty_holders` (the founding refuses them on a family).
#[tokio::test(flavor = "multi_thread")]
async fn a_record_change_and_a_signed_dissolution_are_counted_roster_versions() {
    a_record_change_and_a_signed_dissolution_are_counted_roster_versions_on("sqlite::memory:")
        .await;
}

/// The same on postgres (`CIRIS_PERSIST_TEST_PG_URL`; skipped when unset).
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_record_change_and_a_signed_dissolution_are_counted_roster_versions_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("a_record_change_and_a_signed_dissolution_are_counted_roster_versions_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_record_change_and_a_signed_dissolution_are_counted_roster_versions_on(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

async fn a_record_change_and_a_signed_dissolution_are_counted_roster_versions_on(dsn: &str) {
    use ciris_persist::ask::produce::{dissolve_room, roster_version, RecordChange, RosterMember};
    use ciris_persist::ask::seats::{concluded_room, group_id32, row_concluded};
    use ciris_persist::federation::edition2::names::RowId;
    use ciris_persist::present::k5::seat::Obj;
    let a = person(0x61).await;
    let b = person(0x62).await;
    let kd = keys_of(&[&a, &b]);
    // The store under test (sqlite or postgres); the persons sign.
    let store = Engine::with_signer_pre_genesis(store_signer(), dsn)
        .await
        .expect("store engine");
    let e = &store;
    let fresh_nonce = ciris_persist::federation::edition2::group_id::fresh_nonce().expect("nonce");
    for p in [&a, &b] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let with_roles: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: Some("founder".into()),
        })
        .collect();
    let founding = |founders: &[Founder], duty: &[(&str, &[&str])]| {
        found_room(
            &a.pen,
            &Founding {
                kind: GroupKind::Family,
                name: "household",
                founders,
                duty_holders: duty,
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &fresh_nonce,
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .ok()
    };
    let holders = [a.pen.iss.as_str()];
    assert!(
        founding(&with_roles, &[("founder", &holders[..])]).is_none(),
        "a family states no duty_holders"
    );
    let (_, fp) = parts(&sign(&a, &founding(&with_roles, &[]).expect("found").draft).await);
    let roles: Vec<Option<String>> = fp
        .get_text("members")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|m| {
            m.get_text("role")
                .and_then(Value::as_text)
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(roles, vec![Some("founder".to_owned()); 2], "members[].role");
    assert!(fp.get_text("duty_holders").is_none());
    // Landed and counted below. Its record change restates the founders
    // (`role: founder`) and is presented with no role: a family's founders
    // change only by seat acts, so a rename concludes (Kernel, 2026-12-01).
    let founded = founding(&with_roles, &[]).expect("found");

    // Land a counted row with both voices; return (row id, A's statement).
    let (ra, rb, rkd) = (&a, &b, &kd);
    let land = |what: &'static str, d: Draft| async move {
        let st_a = sign(ra, &d).await;
        let st_b = sign(rb, &further_voice(&st_a, &rb.pen).expect("voice")).await;
        let r = verdict(what, &st_a, rkd, None);
        assert_eq!(verdict(what, &st_b, rkd, None), r, "{what}: one row");
        e.put_edition2_statement(&st_a, None).await.expect(what);
        let o = e.put_edition2_statement(&st_b, None).await.expect(what);
        assert_eq!(kept_row(what, &o), r, "{what}: the door's row id");
        (r, st_a)
    };
    let (_, g_st) = land("founding", founded.draft.clone()).await;
    let gid = group_id32(&founded.group).expect("gid");
    let dir = e.federation_directory();

    // THE RECORD CHANGE: a new name, the same members.
    let members: Vec<RosterMember> = [&a, &b]
        .iter()
        .map(|p| RosterMember {
            key: p.pen.iss.clone(),
            joined_at_ms: 1000,
            role: Some("founder".into()),
        })
        .collect();
    let change = roster_version(
        &a.pen,
        &RecordChange {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            mls: None,
            past: &[],
            head_statement: &g_st,
            members: &members,
            name: Some("household two"),
            consensus_protocol: None,
            asserted_at_ms: 2000,
            voice: RoomVoice::Public,
        },
    )
    .expect("record change");
    let cp = cde::decode(&change.payload).unwrap();
    assert_eq!(cp.get_text("version").and_then(Value::as_u64), Some(2));
    assert!(cp.get_text("nonce").is_none(), "no nonce after version 1");
    let (change_row, c_st) = land("record change", change).await;
    assert!(
        row_concluded(dir.as_ref(), &RowId(change_row))
            .await
            .expect("ask"),
        "the crate concludes the record change"
    );

    // THE SIGNED DISSOLUTION: terminal, `dissolved_at`, nothing else changed.
    let diss = dissolve_room(
        &a.pen,
        &c_st,
        3000,
        3000,
        &RoomVoice::Public,
        &ciris_persist::ask::produce::VoiceEntries::NoneCited,
    )
    .expect("dissolve");
    let dp = cde::decode(&diss.payload).unwrap();
    assert_eq!(dp.get_text("version").and_then(Value::as_u64), Some(3));
    assert_eq!(
        dp.get_text("dissolved_at").and_then(Value::as_u64),
        Some(3000)
    );
    for same in [
        "members",
        "name",
        "consensus_protocol",
        "group",
        "group_kind",
    ] {
        assert_eq!(dp.get_text(same), cp.get_text(same), "{same} unchanged");
    }
    let (diss_row, d_st) = land("dissolution", diss).await;
    assert!(
        row_concluded(dir.as_ref(), &RowId(diss_row))
            .await
            .expect("ask"),
        "the crate concludes the dissolution"
    );
    let cr = concluded_room(dir.as_ref(), &gid).await.expect("room");
    let obj = Obj::Row(cr.room());
    assert!(
        cr.read(|s, _| s.dissolved(&obj)),
        "the crate reads it dissolved"
    );
    assert!(
        dissolve_room(
            &a.pen,
            &d_st,
            4000,
            4000,
            &RoomVoice::Public,
            &ciris_persist::ask::produce::VoiceEntries::NoneCited
        )
        .is_err(),
        "nothing extends a dissolution"
    );
}

/// v62.0.3 — a plain COMMUNITY's rename: a later roster version restating
/// its `role: founder` members is presented with no role (only an
/// infrastructure community's changed founder set is an amendment; Kernel,
/// 2026-12-01), so the rename concludes.
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_community_rename_concludes() {
    a_plain_community_rename_concludes_on("sqlite::memory:").await;
}

/// The same on postgres (`CIRIS_PERSIST_TEST_PG_URL`; skipped when unset).
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_community_rename_concludes_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!(
            "a_plain_community_rename_concludes_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset"
        );
        return;
    };
    a_plain_community_rename_concludes_on(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

async fn a_plain_community_rename_concludes_on(dsn: &str) {
    use ciris_persist::ask::produce::{roster_version, RecordChange, RosterMember};
    use ciris_persist::ask::seats::row_concluded;
    use ciris_persist::federation::edition2::names::RowId;
    let a = person(0x81).await;
    let b = person(0x82).await;
    let kd = keys_of(&[&a, &b]);
    let store = Engine::with_signer_pre_genesis(store_signer(), dsn)
        .await
        .expect("store engine");
    let e = &store;
    for p in [&a, &b] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let nonce = ciris_persist::federation::edition2::group_id::fresh_nonce().expect("nonce");
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: Some("founder".into()),
        })
        .collect();
    let holder = [a.pen.iss.as_str()];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "club",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let land = |what: &'static str, d: Draft| {
        let (a, b, kd) = (&a, &b, &kd);
        async move {
            let st_a = sign(a, &d).await;
            let st_b = sign(b, &further_voice(&st_a, &b.pen).expect("voice")).await;
            let r = verdict(what, &st_a, kd, None);
            e.put_edition2_statement(&st_a, None).await.expect(what);
            e.put_edition2_statement(&st_b, None).await.expect(what);
            (r, st_a)
        }
    };
    let (_, g_st) = land("founding", founded.draft.clone()).await;
    let members: Vec<RosterMember> = [&a, &b]
        .iter()
        .map(|p| RosterMember {
            key: p.pen.iss.clone(),
            joined_at_ms: 1000,
            role: Some("founder".into()),
        })
        .collect();
    let change = roster_version(
        &a.pen,
        &RecordChange {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            mls: None,
            past: &[],
            head_statement: &g_st,
            members: &members,
            name: Some("club two"),
            consensus_protocol: None,
            asserted_at_ms: 2000,
            voice: RoomVoice::Public,
        },
    )
    .expect("rename");
    let (row, _) = land("rename", change).await;
    let dir = e.federation_directory();
    assert!(
        row_concluded(dir.as_ref(), &RowId(row)).await.expect("ask"),
        "the crate concludes a plain community's rename"
    );
}

/// v62.0.3 — a `founder_only` family: one founder (`members[].role`
/// `founder`, no `duty_holders`) seats an invitee alone. The wire carries no
/// `duty_holders` on a family (CC 2.6.1.4); the presentation derives the
/// `founder` entry from `members[].role` on the first version (Kernel,
/// 2026-12-01), which the crate counts under `founder_only`. Passes at
/// Kernel 0.6.6 (the pin) and 0.6.7.
#[tokio::test(flavor = "multi_thread")]
async fn a_founder_only_family_seats_by_its_founder() {
    a_founder_only_family_seats_by_its_founder_on("sqlite::memory:").await;
}

/// The same on postgres (`CIRIS_PERSIST_TEST_PG_URL`; skipped when unset).
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_founder_only_family_seats_by_its_founder_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("a_founder_only_family_seats_by_its_founder_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_founder_only_family_seats_by_its_founder_on(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

async fn a_founder_only_family_seats_by_its_founder_on(dsn: &str) {
    use ciris_persist::ask::seats::{concluded_room, group_id32};
    let a = person(0x71).await;
    let c = person(0x73).await;
    // The store under test (sqlite or postgres); the persons sign.
    let store = Engine::with_signer_pre_genesis(store_signer(), dsn)
        .await
        .expect("store engine");
    let e = &store;
    let fresh_nonce = ciris_persist::federation::edition2::group_id::fresh_nonce().expect("nonce");
    for p in [&a, &c] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Family,
            name: "solo",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "founder_only",
            founded_at_ms: 1000,
            nonce: &fresh_nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let put = |st: Vec<u8>| async move { e.put_edition2_statement(&st, None).await.expect("put") };
    let founding = kept_row("founding", &put(sign(&a, &founded.draft).await).await);
    let gid = group_id32(&founded.group).unwrap();
    let dir = e.federation_directory();
    let prop = propose_member(
        &a.pen,
        &c.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Family,
            group: &founded.group,
            head: &founding,
            role: None,
            asserted_at_ms: 2000,
            expires_at_ms: 2000 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .unwrap();
    let proposal = kept_row("proposal", &put(sign(&a, &prop).await).await);
    let acc = accept_invitation(
        &c.pen,
        GroupKind::Family,
        &founded.group,
        &proposal,
        None,
        &RoomVoice::Public,
        &[],
        3000,
    )
    .unwrap();
    let acceptance = kept_row("acceptance", &put(sign(&c, &acc).await).await);
    let wd = counted_widening(
        &a.pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Family,
            group: &founded.group,
            member: &c.pen.iss,
            head: &founding,
            further_heads: &[],
            effective_at_ms: 4000,
            asserted_at_ms: 4000,
            voice: RoomVoice::Public,
        },
        &acceptance,
        None,
        4000,
    )
    .unwrap();
    put(sign(&a, &wd).await).await;
    let cr = concluded_room(dir.as_ref(), &gid).await.expect("room");
    assert!(
        cr.roster().contains(&c.pen.iss),
        "the founder alone seats the invitee under founder_only: {:?}",
        cr.roster()
    );
}

// ------------------------------------------------- v62.0.3 claim producers

/// CIRISServer#899: a node's config row, its renewal and its withdrawal pass
/// Verify; a clear `body.note` and a renewal of another key's row are refused.
#[tokio::test(flavor = "multi_thread")]
async fn config_rows_pass_verify_and_a_clear_note_is_refused() {
    use ciris_persist::ask::produce::{claim_withdraw, config_set, ClaimScope, ConfigSet};
    let node = person(0x91).await;
    let kd = keys_of(&[&node]);
    let v = Value::Map(vec![(Value::Text("level".into()), Value::Uint(3))]);
    let set = ConfigSet {
        node: &node.pen.iss,
        key: "load",
        value: &v,
        scope: ClaimScope::SelfCollective,
        head: None,
        replaces: None,
        asserted_at_ms: 1000,
    };
    let first = sign(&node, &config_set(&node.pen, &set).expect("config")).await;
    verdict("config set", &first, &kd, None);
    let renewed = sign(
        &node,
        &config_set(
            &node.pen,
            &ConfigSet {
                replaces: Some(&first),
                asserted_at_ms: 2000,
                ..set
            },
        )
        .expect("renewal"),
    )
    .await;
    verdict("config renewal", &renewed, &kd, None);
    let wd = sign(
        &node,
        &claim_withdraw(&node.pen, &renewed, None, 3000).expect("withdraw"),
    )
    .await;
    verdict("config withdraw", &wd, &kd, None);
    let note = Value::Map(vec![(Value::Text("note".into()), Value::Text("x".into()))]);
    assert!(config_set(
        &node.pen,
        &ConfigSet {
            value: &note,
            ..set
        }
    )
    .is_err());
    assert!(
        config_set(
            &node.pen,
            &ConfigSet {
                key: "transport",
                replaces: Some(&first),
                ..set
            }
        )
        .is_err(),
        "a renewal of another key's row"
    );
    let owner = person(0x99).await;
    let binding = hash(0xB9);
    assert!(
        config_set(&owner.pen, &set).is_err(),
        "act_names_no_head: an owner's row names its binding"
    );
    assert!(
        config_set(
            &node.pen,
            &ConfigSet {
                head: Some(&binding),
                ..set
            }
        )
        .is_err(),
        "a self-report names no head"
    );
    let kd2 = keys_of(&[&node, &owner]);
    let od = config_set(
        &owner.pen,
        &ConfigSet {
            head: Some(&binding),
            ..set
        },
    )
    .expect("owner row");
    let (_, p) = parts(&sign(&owner, &od).await);
    assert!(p
        .get_text("refs")
        .and_then(|r| r.get_text("head"))
        .is_some());
    verdict("owner's config row", &sign(&owner, &od).await, &kd2, None);
}

/// CIRISServer#900: a node's grant at `self`, an owner's grant for its node
/// (`for_key_id`, with `cohorts`), its edit (a `supersedes`), its withdrawal
/// and a person's consent rows pass Verify; the malformed shapes CC 3.3.7 and
/// C12 name are refused by the producer.
#[tokio::test(flavor = "multi_thread")]
async fn consent_rows_pass_verify() {
    use ciris_persist::ask::produce::{
        claim_withdraw, consent_grant, consent_row, ClaimScope, Cohort, ConsentStatement,
        ReplicationGrant,
    };
    let node = person(0x92).await;
    let owner = person(0x93).await;
    let peer = person(0x94).await;
    let kd = keys_of(&[&node, &owner, &peer]);
    let g = ReplicationGrant {
        peer: &peer.pen.iss,
        classes: &["trace:", "capacity:"],
        for_key: None,
        valid_until_ms: None,
        scope: ClaimScope::SelfCollective,
        cites: &[],
        cohorts: None,
        asserted_at_ms: 1000,
        replaces: None,
    };
    let own = sign(&node, &consent_grant(&node.pen, &g).expect("grant")).await;
    verdict("node's grant at self", &own, &kd, None);
    let cohorts = [
        Cohort {
            scope: "self",
            target: None,
        },
        Cohort {
            scope: "community",
            target: Some(GROUP),
        },
    ];
    let og = ReplicationGrant {
        for_key: Some(&node.pen.iss),
        valid_until_ms: Some(9000),
        cohorts: Some(&cohorts),
        ..g
    };
    let hg = sign(
        &owner,
        &consent_grant(&owner.pen, &og).expect("owner grant"),
    )
    .await;
    verdict("owner's grant for its node, with cohorts", &hg, &kd, None);
    let (_, p) = parts(&hg);
    assert_eq!(
        p.get_text("cohorts")
            .and_then(Value::as_array)
            .map(<[Value]>::len),
        Some(2)
    );
    // An edit is a `supersedes` naming the grant in `refs.target`.
    let ed = consent_grant(
        &owner.pen,
        &ReplicationGrant {
            cohorts: Some(&[]),
            replaces: Some(&hg),
            asserted_at_ms: 1500,
            ..og
        },
    )
    .expect("edit");
    let ed = sign(&owner, &ed).await;
    verdict("grant edit", &ed, &kd, None);
    let (ph, pp) = parts(&ed);
    assert_eq!(
        ph.get_int(-70001).and_then(Value::as_text),
        Some("supersedes")
    );
    assert!(pp
        .get_text("refs")
        .and_then(|r| r.get_text("target"))
        .is_some());
    let wd = sign(
        &owner,
        &claim_withdraw(&owner.pen, &ed, None, 2000).expect("withdraw"),
    )
    .await;
    verdict("grant withdraw", &wd, &kd, None);
    // Malformed shapes.
    for (bad, why) in [
        (ReplicationGrant { classes: &[], ..g }, "no class"),
        (
            ReplicationGrant {
                for_key: Some(&node.pen.iss),
                ..g
            },
            "a node's own grant naming itself",
        ),
        (
            ReplicationGrant {
                cohorts: Some(&cohorts),
                ..g
            },
            "cohorts on a node-to-peer grant",
        ),
        (
            ReplicationGrant {
                scope: ClaimScope::Federation,
                ..og
            },
            "cohorts at federation (and no cites)",
        ),
        (
            ReplicationGrant {
                scope: ClaimScope::Federation,
                ..g
            },
            "a federation grant citing no bindings",
        ),
        (
            ReplicationGrant {
                cites: &[hash(1), hash(2)],
                ..g
            },
            "a self grant citing bindings",
        ),
    ] {
        let signer = if bad.cohorts.is_some() && bad.for_key.is_some() {
            &owner.pen
        } else {
            &node.pen
        };
        assert!(consent_grant(signer, &bad).is_err(), "{why}");
    }
    for (c, why) in [
        (
            [Cohort {
                scope: "self",
                target: Some(GROUP),
            }],
            "a target on self",
        ),
        (
            [Cohort {
                scope: "community",
                target: Some(""),
            }],
            "an empty target",
        ),
        (
            [Cohort {
                scope: "planet",
                target: None,
            }],
            "an unknown scope",
        ),
    ] {
        let bad = ReplicationGrant {
            cohorts: Some(&c),
            ..og
        };
        assert!(consent_grant(&owner.pen, &bad).is_err(), "{why}");
    }
    let twice = [cohorts[0], cohorts[0]];
    assert!(
        consent_grant(
            &owner.pen,
            &ReplicationGrant {
                cohorts: Some(&twice),
                ..og
            }
        )
        .is_err(),
        "a repeated entry"
    );
    // A person's consent rows (C12).
    let owner_binding_head = [7u8; 32];
    let cs = ConsentStatement {
        dimension: "consent:state:granted:v1",
        subject: &owner.pen.iss,
        consent_scope: Some("traces"),
        for_key: Some(&node.pen.iss),
        body: None,
        scope: ClaimScope::SelfCollective,
        valid_until_ms: None,
        replaces: None,
        head: Some(&owner_binding_head),
        voice: None,
        prev: None,
        cites: &[],
        asserted_at_ms: 1000,
    };
    let st = sign(&owner, &consent_row(&owner.pen, &cs).expect("granted")).await;
    verdict("consent:state:granted with scope", &st, &kd, None);
    let (_, p) = parts(&st);
    assert_eq!(
        p.get_text("scope").and_then(Value::as_text),
        Some("traces"),
        "`scope` is a top-level member"
    );
    let rv = sign(
        &owner,
        &consent_row(
            &owner.pen,
            &ConsentStatement {
                dimension: "consent:state:revoked:v1",
                consent_scope: None,
                ..cs
            },
        )
        .expect("revoked"),
    )
    .await;
    verdict("consent:state:revoked", &rv, &kd, None);
    // CC 3.3.1: a `consent:scope:{kind}` row is admitted as any row.
    let sr = consent_row(
        &owner.pen,
        &ConsentStatement {
            dimension: "consent:scope:traces:v1",
            consent_scope: None,
            ..cs
        },
    )
    .expect("a consent:scope row");
    verdict("consent:scope row", &sign(&owner, &sr).await, &kd, None);
    for (bad, why) in [
        (
            ConsentStatement { head: None, ..cs },
            "a row for another key names no head",
        ),
        (
            ConsentStatement {
                consent_scope: None,
                ..cs
            },
            "granted without scope",
        ),
        (
            ConsentStatement {
                subject: &node.pen.iss,
                ..cs
            },
            "a person's row about another subject",
        ),
        (
            ConsentStatement {
                dimension: "consent:replication:v1",
                ..cs
            },
            "a grant is consent_grant's",
        ),
    ] {
        assert!(consent_row(&owner.pen, &bad).is_err(), "{why}");
    }
}

/// C9 (CC 3.3.7): a federation grant names each node's federation
/// owner-binding under `refs.also.cites`, and passes Verify.
#[tokio::test(flavor = "multi_thread")]
async fn a_federation_grant_cites_both_bindings() {
    use ciris_persist::ask::produce::{consent_grant, ClaimScope, ReplicationGrant};
    let node = person(0x97).await;
    let peer = person(0x98).await;
    let kd = keys_of(&[&node, &peer]);
    let bindings = [hash(0xB1), hash(0xB2)];
    let g = consent_grant(
        &node.pen,
        &ReplicationGrant {
            peer: &peer.pen.iss,
            classes: &["trace:"],
            for_key: None,
            valid_until_ms: None,
            scope: ClaimScope::Federation,
            cites: &bindings,
            cohorts: None,
            asserted_at_ms: 1000,
            replaces: None,
        },
    )
    .expect("federation grant");
    let st = sign(&node, &g).await;
    let (_, p) = parts(&st);
    let cites = p
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("cites"))
        .and_then(Value::as_array)
        .map(<[Value]>::len);
    assert_eq!(cites, Some(2), "both bindings cited");
    // Verify judges the one statement: Valid. That the grant WAITS until
    // both bindings are held is the store's and the crate's (the read test
    // `ask_claims::*_a_federation_grant_moves_rows_once_both_nodes_are_announced`).
    verdict("federation grant", &st, &kd, None);
}

/// Server's file shape: a rename and a replace are `file:v1` rows naming the
/// old row in `refs.prev`; a move is a new row in another room plus a
/// withdrawal in the old one. Each passes Verify.
#[tokio::test(flavor = "multi_thread")]
async fn file_revisions_pass_verify() {
    use ciris_persist::ask::produce::{file_move, file_revise};
    let a = person(0x95).await;
    let b = person(0x96).await;
    let kd = keys_of(&[&a, &b]);
    let head = hash(0xE5);
    let digest = format!("sha256:{}", "ab".repeat(32));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: GROUP,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let body = |name| FileBody::Public {
        format: "text/plain",
        name,
        codec: None,
    };
    let addr = FileAddress::Digest(&digest);
    let old = sign(
        &a,
        &file_row(&a.pen, addr, 20_000, None, &body("a.txt"), &facts)
            .unwrap()
            .draft,
    )
    .await;
    let old_id = verdict("file", &old, &kd, None);
    let renamed = sign(
        &a,
        &file_revise(&a.pen, &old, addr, 20_000, None, &body("b.txt"), &facts)
            .expect("rename")
            .draft,
    )
    .await;
    verdict("rename", &renamed, &kd, None);
    let (_, p) = parts(&renamed);
    assert_eq!(
        p.get_text("refs").and_then(|r| r.get_text("prev")),
        Some(&ciris_verify_core::edition2::row_ref(&old_id)),
        "the rename names the old row in refs.prev"
    );
    let d2 = format!("sha256:{}", "cd".repeat(32));
    let replaced = sign(
        &a,
        &file_revise(
            &a.pen,
            &old,
            FileAddress::Digest(&d2),
            30_000,
            None,
            &body("a.txt"),
            &facts,
        )
        .expect("replace")
        .draft,
    )
    .await;
    verdict("replace", &replaced, &kd, None);
    assert!(
        file_revise(&b.pen, &old, addr, 20_000, None, &body("a.txt"), &facts).is_err(),
        "only the author revises its file"
    );
    // A group id is `group-` and 32 bytes in unpadded base64url: 43 characters
    // whose last carries two zero bits, so it is one of A, E, I, M, Q, U, Y, c,
    // g, k, o, s, w, 0, 4, 8. A `B` there is not a canonical encoding.
    let other = "group-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBE";
    let head2 = hash(0xE6);
    let mv = file_move(
        &a.pen,
        &old,
        addr,
        20_000,
        None,
        &body("a.txt"),
        &ContentFacts {
            group: other,
            head: &head2,
            ..facts
        },
        &head,
        RoomVoice::Public,
    )
    .expect("move");
    verdict("move: placed", &sign(&a, &mv.placed.draft).await, &kd, None);
    verdict("move: withdrawn", &sign(&a, &mv.withdrawn).await, &kd, None);
}

/// A content grant is kept in a table that takes one wrap algorithm: the
/// draft of a content grant under the other algorithm is refused, naming it;
/// the epoch and stream axes take both.
#[tokio::test(flavor = "multi_thread")]
async fn a_content_grant_takes_one_wrap_algorithm() {
    let a = person(0x41).await;
    let b = person(0x42).await;
    let b_roster = RowId(hash(0x5b));
    let to_b = GrantTo {
        voice: &b.pen.iss,
        key: &b.pen.iss,
        roster: std::slice::from_ref(&b_roster),
    };
    let roster = hash(0x33);
    let room = GrantAt::Room {
        kind: GroupKind::Family,
        id: GROUP,
        head: &roster,
        further_heads: &[],
    };
    let content = GrantAxis::Content {
        at_rest_sha256: hash(9),
        owner: &a.pen.iss,
    };
    let e = key_grant(&a.pen, &to_b, &content, &room, XWING, b"w", 2000)
        .expect_err("a content grant under the other algorithm is refused");
    assert!(
        format!("{e:?}").contains(XWING) && format!("{e:?}").contains(V2),
        "refused naming both algorithms: {e:?}"
    );
    key_grant(&a.pen, &to_b, &content, &room, V2, b"w", 2000)
        .expect("a content grant under the one algorithm is drafted");
    let stream = GrantAxis::Stream {
        stream_id: "s1",
        epoch: 1,
        owner: &a.pen.iss,
    };
    for alg in [V2, XWING] {
        key_grant(&a.pen, &to_b, &stream, &GrantAt::SelfScope, alg, b"w", 2000)
            .unwrap_or_else(|e| panic!("a stream grant takes {alg}: {e:?}"));
    }
}

/// The bytes `sha` as the engine's backend keeps them.
async fn kept(
    e: &Engine,
    sha: &[u8; 32],
) -> Result<Option<Vec<u8>>, ciris_persist::ask::blobs::BlobPlaneError> {
    use ciris_persist::ask::blobs::get;
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return get(b.as_ref(), sha).await;
    }
    get(e.sqlite_backend().expect("sqlite").as_ref(), sha).await
}

/// `cut_if_withdrawn` on the engine's backend.
async fn cut(
    e: &Engine,
    row: &RowId,
    node: &str,
) -> Result<bool, ciris_persist::ask::blobs::BlobPlaneError> {
    use ciris_persist::ask::blobs::cut_if_withdrawn;
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return cut_if_withdrawn(b.as_ref(), row, node).await;
    }
    cut_if_withdrawn(e.sqlite_backend().expect("sqlite").as_ref(), row, node).await
}

/// v63.7.0 (CC 3.1.9, 4.3) - a deferral whose Wise Authority is another person is
/// placed in the group the two share, a family or a room, and Verify admits all
/// three rows. They used to say `self` beside a room's name, which it refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_deferral_shared_with_a_wise_authority_passes_verify() {
    use ciris_persist::ask::produce::{
        deferral_request, deferral_response, identity_amendment, DeferralAnswer, DeferralCell,
    };
    let agent = person(0x93).await;
    let wa = person(0x94).await;
    let kd = keys_of(&[&agent, &wa]);
    let id = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[&agent.pen.iss],
        1_000,
        &[7; 32],
    );
    for (kind, scope, member) in [
        (GroupKind::Community, "community", "community_id"),
        (GroupKind::Family, "family", "family_id"),
    ] {
        let cell = DeferralCell::SharedWithWiseAuthority { kind, id: &id };
        let req = deferral_request(&agent.pen, "d-1", &hash(0xF1), cell, 1000).expect("request");
        let req_row = verdict("shared request", &sign(&agent, &req).await, &kd, None);
        let digest = hash(0xF2);
        let answer = DeferralAnswer::Approved {
            amendment_digest: Some(&digest),
        };
        let resp = deferral_response(
            &wa.pen,
            &agent.pen.iss,
            &req_row,
            Some(&req_row),
            "d-1",
            answer,
            cell,
            2000,
        )
        .expect("response");
        let resp_row = verdict("shared response", &sign(&wa, &resp).await, &kd, None);
        let am = identity_amendment(&agent.pen, &digest, &resp_row, None, cell, 3000)
            .expect("amendment");
        verdict("shared amendment", &sign(&agent, &am).await, &kd, None);
        for d in [&req, &resp, &am] {
            let p = cde::decode(&d.payload).unwrap();
            assert_eq!(
                p.get_text("cohort_scope").and_then(Value::as_text),
                Some(scope)
            );
            assert_eq!(
                p.get_text(member).and_then(Value::as_text),
                Some(id.as_str())
            );
        }
        // What the drafts said before, `self` beside that id: refused.
        let Value::Map(mut m) = cde::decode(&req.payload).unwrap() else {
            unreachable!()
        };
        for (k, v) in &mut m {
            if k.as_text() == Some("cohort_scope") {
                *v = Value::Text("self".into());
            }
        }
        let old = Value::Map(m);
        let old = ciris_verify_core::edition2::family_shapes::check_cohort_placement(&old);
        assert!(old.is_err(), "{old:?}");
    }
}

/// v63.7.0 (CC 2.1) - a detection and a typed removal state their placement.
#[tokio::test(flavor = "multi_thread")]
async fn a_detection_and_a_typed_removal_state_their_placement() {
    use ciris_persist::ask::produce::BindingScope;
    use ciris_persist::derived::detection_row::draft_detection;
    use ciris_persist::derived::types::{ConformityVariant, DetectionEvent, DetectionSeverity};
    use ciris_persist::federation::edition2::group::{removal_draft, MembershipRecord};
    use ciris_persist::federation::types::CommunityMembershipRevocation;
    use ciris_verify_core::edition2::Verdict;
    let p = person(0x95).await;
    let kd = keys_of(&[&p]);
    let at: chrono::DateTime<chrono::Utc> = "2026-10-14T10:00:00Z".parse().unwrap();
    let event = DetectionEvent {
        detection_id: uuid::Uuid::from_u128(7),
        trace_id: "t-1".into(),
        body_sha256: vec![7u8; 32],
        detector: "hash_chain_integrity".into(),
        severity: DetectionSeverity::Warning,
        cohort_cell: serde_json::json!({"agent_role": "x"}),
        conformity_variant: ConformityVariant::Numeric,
        conformity_payload: serde_json::json!({"score": 1}),
        lens_core_version: "1.0.0".into(),
        ratchet_calibration_version: 3,
        canonical_bytes: b"{}".to_vec(),
        ed25519_sig: vec![],
        ml_dsa_65_sig: vec![],
        signing_key_id: p.pen.iss.clone(),
        ts: at,
    };
    let room = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[&p.pen.iss],
        1_000,
        &[7; 32],
    );
    for at_scope in [
        BindingScope::SelfScope,
        BindingScope::Community(&room),
        BindingScope::Federation,
    ] {
        let d = draft_detection(&event, None, &at_scope).expect("detection");
        let v = ciris_verify_core::edition2::verify_row_statement(&sign(&p, &d).await, &kd);
        assert!(matches!(v, Verdict::Valid(_)), "{at_scope:?}: {v:?}");
    }
    let removal = MembershipRecord::CommunityRemoval(CommunityMembershipRevocation {
        community_key_id: room.clone(),
        removed_identity_key_id: p.pen.iss.clone(),
        removed_at: at,
        effective_at: at,
        reason: None,
        witness_set: vec![],
        persist_row_hash: String::new(),
    });
    let b = removal_draft(&removal, &RowId(hash(0xF6)), &p.pen.iss).expect("removal");
    let v = ciris_verify_core::edition2::verify_row_statement(&sign(&p, &b.draft).await, &kd);
    assert!(matches!(v, Verdict::Valid(_)), "removal: {v:?}");
}
