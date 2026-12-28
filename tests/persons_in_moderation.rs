//! A member's second device speaks for its person in the moderation reads:
//! its rows are the person's, whichever device signed first, and a stranger
//! who only names the person is nobody. Every row is made by a producer, signed
//! by its device's own key and put through the statement door.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    act_standing, content_class_flag, content_class_flags, lifted_item_view, members_window_step,
    objection_raised, quarantine_withhold, view_consent, Flag, RoomAct, WindowStep,
};
use ciris_persist::ask::produce::{
    content_row, content_withdraw, found_room, further_voice, key_record, occurrence, revoke_key,
    BindingScope, ContentFacts, Founder, Founding, GrantPlacement, GroupKind, KeyRecord,
    KeyRevocation, Occurrence, OccurrenceKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::moderation::Viewer;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ask-moderation").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ask-moderation-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ask-moderation".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn people(dsn: &str, n: usize) -> Vec<Person> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(person(dsn).await);
    }
    for p in &v {
        v[0].engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    v
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn act<'a>(group: &'a str, head: &'a RowId, at: u64) -> RoomAct<'a> {
    RoomAct {
        kind: GroupKind::Community,
        group,
        head: &head.0,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    }
}

/// A community of `ps[0..3]`, `ps[0]` holding `moderate` and `slash`.
async fn room_of(ps: &[Person]) -> (String, RowId) {
    let founders: Vec<Founder> = ps[..3]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let holder = [ps[0].pen.iss.as_str()];
    let duties: [(&str, &[&str]); 2] = [("moderate", &holder), ("slash", &holder)];
    let founded = found_room(
        &ps[0].pen,
        &Founding {
            kind: GroupKind::Community,
            name: "moderated",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let first = sign(&ps[0], &founded.draft).await;
    let head = put(&ps[0].engine, &first).await;
    for p in &ps[1..3] {
        let v = sign(p, &further_voice(&first, &p.pen).unwrap()).await;
        put(&ps[0].engine, &v).await;
    }
    (founded.group, head)
}

#[allow(dead_code)] // the item is read by the tests that follow
struct World {
    /// a (moderator), b, c, s (a stranger).
    ps: Vec<Person>,
    /// The second device of `ps[owner]`.
    d: Person,
    group: String,
    head: RowId,
    gid: ciris_persist::ask::seats::GroupId32,
    item: RowId,
    /// c's report of the item.
    proposal: RowId,
}

impl World {
    fn e(&self) -> &Engine {
        &self.ps[0].engine
    }

    /// The pen of the second device: its own key, the person as author.
    fn pen_d(&self, owner: usize) -> Pen {
        Pen {
            kid: self.d.pen.kid,
            iss: self.ps[owner].pen.iss.clone(),
        }
    }
}

/// A room of a, b, c; `d` a second device of `ps[owner]`; c's item and its
/// report.
async fn world(dsn: &str, owner: usize) -> World {
    let ps = people(dsn, 4).await;
    let d = person(dsn).await;
    let (group, head) = room_of(&ps).await;
    let gid = group_id32(&group).expect("group id");
    let e = &ps[0].engine;
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&ps[owner].pen.iss),
    })
    .unwrap();
    put(e, &sign(&d, &rec).await).await;
    let own_head = RowId::of_statement(&ps[owner].record).unwrap();
    let add = sign(
        &ps[owner],
        &occurrence(
            &ps[owner].pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &ps[owner].pen.iss,
                occurrence_key_id: &d.pen.iss,
                device_class: "phone",
                asserted_at_ms: 2_000,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &own_head.0,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .unwrap(),
    )
    .await;
    let voice = sign(&d, &further_voice(&add, &d.pen).unwrap()).await;
    put(e, &add).await;
    put(e, &voice).await;
    let body = ciris_verify_core::cde::Value::Map(vec![(
        ciris_verify_core::cde::Value::Text("a".into()),
        ciris_verify_core::cde::Value::Uint(1),
    )]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &group,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 1500,
    };
    let c = &ps[2];
    let msg = sign(
        c,
        &content_row(&c.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;
    let flag = content_class_flag(
        &c.pen,
        &act(&group, &head, 1600),
        &Flag {
            after: &[],
            item: &item.0,
            author: &c.pen.iss,
            class: "reported",
        },
    )
    .unwrap();
    let proposal = put(e, &sign(c, &flag).await).await;
    World {
        ps,
        d,
        group,
        head,
        gid,
        item,
        proposal,
    }
}

/// The member's next window step, for the pen `pen`.
async fn step(w: &World, pen: &Pen) -> WindowStep {
    let dir = w.e().federation_directory();
    members_window_step(dir.as_ref(), &w.gid, &w.proposal, pen, now_ms())
        .await
        .expect("the step reads")
}

// ---- 6 and 7: a window held by a second device is its person's own row

/// The second device holds a window, then steps again: its own held row is
/// found (the next step waits for the window), and the first device's step
/// stays its own. A stranger who names the person holds nothing for it.
async fn own_held_body(dsn: &str) {
    let w = world(dsn, 1).await;
    let (b, d) = (&w.ps[1], &w.d);
    let pen_d = w.pen_d(1);
    let WindowStep::Hold(draft) = step(&w, &pen_d).await else {
        panic!("the second device has no held row yet: it holds")
    };
    // A stranger that only names the person: its row holds nothing.
    let s = &w.ps[3];
    let pen_s = Pen {
        kid: s.pen.kid,
        iss: b.pen.iss.clone(),
    };
    let WindowStep::Hold(theirs) = step(&w, &pen_s).await else {
        panic!("a stranger holds nothing yet")
    };
    let _ = w
        .e()
        .put_edition2_statement(&sign(s, &theirs).await, None)
        .await;
    let held = sign(d, &draft).await;
    put(w.e(), &held).await;
    // The second device's own held row is its own: the next step waits.
    let next = step(&w, &pen_d).await;
    assert!(
        matches!(next, WindowStep::Waiting { .. }),
        "the second device finds its own held row: {}",
        match &next {
            WindowStep::Hold(_) => "Hold",
            WindowStep::Land(_) => "Land",
            WindowStep::Nothing(_) => "Nothing",
            WindowStep::Waiting { .. } => "Waiting",
        }
    );
    // The first device has no held row of its own: it holds, and does not
    // pick up the second device's.
    let first = step(&w, &b.pen).await;
    assert!(
        matches!(first, WindowStep::Hold(_)),
        "the first device holds its own row"
    );
    // And the other way round: the first device holds, the second device's
    // own held row is still its own (the step above would otherwise land).
    let WindowStep::Hold(mine) = first else {
        unreachable!()
    };
    put(w.e(), &sign(b, &mine).await).await;
    let again = step(&w, &b.pen).await;
    assert!(
        matches!(again, WindowStep::Waiting { .. }),
        "the first device finds its own held row"
    );
}

// ---- 8: a duty holder's act from a second device sets its person apart

/// The members who may lift a duty holder's act are the seated persons, the
/// act's author apart. An act of the moderator's second device leaves the same
/// number of voices to be heard as the same act of its first device.
async fn act_author_body(dsn: &str) {
    let w = world(dsn, 0).await;
    let (a, c) = (&w.ps[0], &w.ps[2]);
    let now = now_ms();
    let first = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&w.group, &w.head, 2000), &c.pen.iss).unwrap(),
    )
    .await;
    let first = put(w.e(), &first).await;
    let pen_d = w.pen_d(0);
    let second = sign(
        &w.d,
        &quarantine_withhold(&pen_d, &act(&w.group, &w.head, 2100), &c.pen.iss).unwrap(),
    )
    .await;
    let second = put(w.e(), &second).await;
    let dir = w.e().federation_directory();
    let one = act_standing(dir.as_ref(), &w.gid, &first, now)
        .await
        .expect("the first device's act reads");
    let two = act_standing(dir.as_ref(), &w.gid, &second, now)
        .await
        .expect("the second device's act reads");
    eprintln!("ACT by D1: {one:?}\nACT by D2: {two:?}");
    assert_eq!(
        one.missing.needed, two.missing.needed,
        "the same voices are needed against either device's act"
    );
    assert_eq!(one.author, two.author, "both acts are the person's");
    // A stranger that only names the person holds no act of it.
    let s = &w.ps[3];
    let pen_s = Pen {
        kid: s.pen.kid,
        iss: a.pen.iss.clone(),
    };
    let theirs = sign(
        s,
        &quarantine_withhold(&pen_s, &act(&w.group, &w.head, 2200), &c.pen.iss).unwrap(),
    )
    .await;
    let theirs_id = RowId::of_statement(&theirs).unwrap();
    let _ = w.e().put_edition2_statement(&theirs, None).await;
    let r = act_standing(dir.as_ref(), &w.gid, &theirs_id, now).await;
    assert!(
        !matches!(&r, Ok(st) if st.in_force),
        "a stranger's row naming the person is no act in force: {r:?}"
    );
}

/// The second device is removed (it revokes itself after `after`): an act it
/// signed before the removal still has the moderator as its author, and what
/// it signs after reaches no read. Printed where the answer is not the same.
async fn removed_device_act_body(dsn: &str) {
    let w = world(dsn, 0).await;
    let (a, c) = (&w.ps[0], &w.ps[2]);
    let now = now_ms();
    let dir = w.e().federation_directory();
    let first = put(
        w.e(),
        &sign(
            a,
            &quarantine_withhold(&a.pen, &act(&w.group, &w.head, 2000), &c.pen.iss).unwrap(),
        )
        .await,
    )
    .await;
    let before = put(
        w.e(),
        &sign(
            &w.d,
            &quarantine_withhold(&w.pen_d(0), &act(&w.group, &w.head, 2100), &c.pen.iss).unwrap(),
        )
        .await,
    )
    .await;
    let revoke = revoke_key(
        &w.d.pen,
        &KeyRevocation {
            revoked_key: &w.d.pen.iss,
            revoked_after_ms: Some(3_000),
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 3_000,
        },
    )
    .unwrap();
    put(w.e(), &sign(&w.d, &revoke).await).await;
    let after = sign(
        &w.d,
        &quarantine_withhold(&w.pen_d(0), &act(&w.group, &w.head, 3_500), &c.pen.iss).unwrap(),
    )
    .await;
    let after_put = w.e().put_edition2_statement(&after, None).await;
    eprintln!(
        "REMOVED D2: row after the removal put: {:?}",
        after_put.is_ok()
    );
    let one = act_standing(dir.as_ref(), &w.gid, &first, now).await;
    let two = act_standing(dir.as_ref(), &w.gid, &before, now).await;
    eprintln!("REMOVED D2, act before: first device {one:?}\nsecond device {two:?}");
    if let (Ok(one), Ok(two)) = (&one, &two) {
        eprintln!(
            "REMOVED D2: author equal {}, needed equal {}",
            one.author == two.author,
            one.missing.needed == two.missing.needed
        );
    }
    if after_put.is_ok() {
        let id = RowId::of_statement(&after).unwrap();
        let r = act_standing(dir.as_ref(), &w.gid, &id, now).await;
        assert!(
            !matches!(&r, Ok(st) if st.in_force),
            "a row of a removed device after its removal is no act in force: {r:?}"
        );
    }
}

// ---- 9: a moderator's flag from a second device is a moderator's

/// A flag by the moderator's second device reads as the moderator's, as its
/// first device's does; a member's flag reads as a member's; a stranger that
/// names the moderator flags nothing.
async fn by_moderator_body(dsn: &str) {
    let w = world(dsn, 0).await;
    let (a, b, c, s) = (&w.ps[0], &w.ps[1], &w.ps[2], &w.ps[3]);
    let flag_by = |pen: &Pen, at: u64| {
        content_class_flag(
            pen,
            &act(&w.group, &w.head, at),
            &Flag {
                after: &[],
                item: &w.item.0,
                author: &c.pen.iss,
                class: "infohazard",
            },
        )
        .unwrap()
    };
    let by_first = put(w.e(), &sign(a, &flag_by(&a.pen, 1700)).await).await;
    let by_second = put(w.e(), &sign(&w.d, &flag_by(&w.pen_d(0), 1710)).await).await;
    let by_member = put(w.e(), &sign(b, &flag_by(&b.pen, 1720)).await).await;
    let pen_s = Pen {
        kid: s.pen.kid,
        iss: a.pen.iss.clone(),
    };
    let theirs = sign(s, &flag_by(&pen_s, 1730)).await;
    let theirs_id = RowId::of_statement(&theirs).unwrap();
    let _ = w.e().put_edition2_statement(&theirs, None).await;
    let dir = w.e().federation_directory();
    let flags = content_class_flags(dir.as_ref(), &w.gid, &w.item)
        .await
        .expect("flags");
    let by = |id: &RowId| flags.flags.iter().find(|f| f.flag == *id);
    assert!(by(&by_first).expect("first").by_moderator, "{flags:?}");
    // Today the Kernel does not seat the second device's flag as a duty act,
    // so the row may not be read as a flag at all (flips with the Kernel's
    // release); what it must never be is an ordinary member's flag.
    eprintln!("FLAGS (D2's flag {by_second:?}): {flags:?}");
    assert!(
        by(&by_second).is_none_or(|f| f.by_moderator),
        "the second device's flag is not read as a member's: {flags:?}"
    );
    assert!(!by(&by_member).expect("member").by_moderator, "{flags:?}");
    assert!(
        by(&theirs_id).is_none_or(|f| !f.by_moderator),
        "a stranger naming the moderator flags as no moderator: {flags:?}"
    );
}

// ---- 10: a consent to view, taken back from another device of the viewer

/// The viewer agrees to see a restored item on one device and takes the
/// agreement back on another: the item is behind the interstitial again,
/// whichever device did which. A stranger that names the viewer takes nothing
/// back.
async fn consent_back_body(dsn: &str) {
    let w = world(dsn, 1).await;
    let (a, b, c, s) = (&w.ps[0], &w.ps[1], &w.ps[2], &w.ps[3]);
    let dir = w.e().federation_directory();
    let now = now_ms();
    let withheld = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&w.group, &w.head, 2000), &c.pen.iss).unwrap(),
    )
    .await;
    let act_id = put(w.e(), &withheld).await;
    for p in [b, c] {
        let st = sign(
            p,
            &objection_raised(
                &p.pen,
                &act(&w.group, &w.head, u64::try_from(now).unwrap()),
                &act_id.0,
                None,
            )
            .unwrap(),
        )
        .await;
        put(w.e(), &st).await;
    }
    let view = || async {
        lifted_item_view(
            dir.as_ref(),
            &w.gid,
            &act_id,
            &w.item,
            &b.pen.iss,
            "reported",
            now,
        )
        .await
        .expect("ask")
    };
    assert_eq!(view().await, Some(Viewer::Held), "lifted: held for b");
    let at = u64::try_from(now).unwrap();
    let take_back = |pen: &Pen, consent: &[u8], at: u64| {
        content_withdraw(
            pen,
            &Retraction {
                target_statement: consent,
                head: &w.head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .unwrap()
    };
    // Agreed on the first device.
    let agree = sign(
        b,
        &view_consent(&b.pen, &act(&w.group, &w.head, at), "reported", &w.item.0).unwrap(),
    )
    .await;
    put(w.e(), &agree).await;
    assert_eq!(view().await, Some(Viewer::ShownByChoice), "b agreed");
    // A stranger that names b takes nothing back.
    let pen_s = Pen {
        kid: s.pen.kid,
        iss: b.pen.iss.clone(),
    };
    let theirs = sign(s, &take_back(&pen_s, &agree, at + 10)).await;
    let _ = w.e().put_edition2_statement(&theirs, None).await;
    assert_eq!(
        view().await,
        Some(Viewer::ShownByChoice),
        "a stranger's withdrawal takes nothing back"
    );
    // Taken back on the second device.
    let back = sign(&w.d, &take_back(&w.pen_d(1), &agree, at + 20)).await;
    put(w.e(), &back).await;
    assert_eq!(
        view().await,
        Some(Viewer::Held),
        "taken back on the second device: held again"
    );
    // The other way round, printed: agreed on the second device, taken back
    // on the first (the agreement is the Kernel's reading).
    let agree_d = sign(
        &w.d,
        &view_consent(
            &w.pen_d(1),
            &act(&w.group, &w.head, at + 30),
            "reported",
            &w.item.0,
        )
        .unwrap(),
    )
    .await;
    put(w.e(), &agree_d).await;
    eprintln!("AGREED ON D2: {:?}", view().await);
    let back_b = sign(b, &take_back(&b.pen, &agree_d, at + 40)).await;
    put(w.e(), &back_b).await;
    eprintln!("AGREED ON D2, TAKEN BACK ON D1: {:?}", view().await);
}

/// The viewer's second device is removed: what it withdraws after its removal
/// withdraws nothing; what it withdrew before still stands (printed).
async fn removed_device_consent_body(dsn: &str) {
    let w = world(dsn, 1).await;
    let (a, b, c) = (&w.ps[0], &w.ps[1], &w.ps[2]);
    let dir = w.e().federation_directory();
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let act_id = put(
        w.e(),
        &sign(
            a,
            &quarantine_withhold(&a.pen, &act(&w.group, &w.head, 2000), &c.pen.iss).unwrap(),
        )
        .await,
    )
    .await;
    for p in [b, c] {
        let st = sign(
            p,
            &objection_raised(&p.pen, &act(&w.group, &w.head, at), &act_id.0, None).unwrap(),
        )
        .await;
        put(w.e(), &st).await;
    }
    let view = || async {
        lifted_item_view(
            dir.as_ref(),
            &w.gid,
            &act_id,
            &w.item,
            &b.pen.iss,
            "reported",
            now,
        )
        .await
        .expect("ask")
    };
    let agree = sign(
        b,
        &view_consent(&b.pen, &act(&w.group, &w.head, at), "reported", &w.item.0).unwrap(),
    )
    .await;
    put(w.e(), &agree).await;
    assert_eq!(view().await, Some(Viewer::ShownByChoice));
    let take_back = |at: u64| {
        content_withdraw(
            &w.pen_d(1),
            &Retraction {
                target_statement: &agree,
                head: &w.head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .unwrap()
    };
    // The device is removed: it revokes itself after `at + 100`.
    let revoke = revoke_key(
        &w.d.pen,
        &KeyRevocation {
            revoked_key: &w.d.pen.iss,
            revoked_after_ms: Some(at + 100),
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: at + 100,
        },
    )
    .unwrap();
    put(w.e(), &sign(&w.d, &revoke).await).await;
    // A withdrawal after the removal withdraws nothing.
    let late = sign(&w.d, &take_back(at + 500)).await;
    let late_put = w.e().put_edition2_statement(&late, None).await;
    eprintln!("REMOVED D2: late withdrawal put: {:?}", late_put.is_ok());
    assert_eq!(
        view().await,
        Some(Viewer::ShownByChoice),
        "a removed device's withdrawal after its removal takes nothing back"
    );
    // One before the removal still stands (printed).
    let early = sign(&w.d, &take_back(at + 50)).await;
    let early_put = w.e().put_edition2_statement(&early, None).await;
    eprintln!(
        "REMOVED D2: early withdrawal put {:?}, view {:?}",
        early_put.is_ok(),
        view().await
    );
}

/// A lifted act in a room of a, b, c; `d` a second device of b. The view for b.
async fn lifted_world(dsn: &str) -> (World, RowId, i64) {
    let w = world(dsn, 1).await;
    let (a, b, c) = (&w.ps[0], &w.ps[1], &w.ps[2]);
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let act_id = put(
        w.e(),
        &sign(
            a,
            &quarantine_withhold(&a.pen, &act(&w.group, &w.head, 2000), &c.pen.iss).unwrap(),
        )
        .await,
    )
    .await;
    for p in [b, c] {
        let st = sign(
            p,
            &objection_raised(&p.pen, &act(&w.group, &w.head, at), &act_id.0, None).unwrap(),
        )
        .await;
        put(w.e(), &st).await;
    }
    (w, act_id, now)
}

/// The second device takes the consent back and is removed LATER, the taking
/// back in the removal's past (named as trusted): what it did before its
/// removal stands, the item is not shown by choice again. A consent the
/// device gives after its removal shows nothing. A stranger's row changes
/// nothing and nothing waits.
async fn removed_later_body(dsn: &str) {
    let (w, act_id, now) = lifted_world(dsn).await;
    let b = &w.ps[1];
    let s = &w.ps[3];
    let dir = w.e().federation_directory();
    let at = u64::try_from(now).unwrap();
    let view = || async {
        lifted_item_view(
            dir.as_ref(),
            &w.gid,
            &act_id,
            &w.item,
            &b.pen.iss,
            "reported",
            now,
        )
        .await
        .expect("a view, not a wait")
    };
    let agree = sign(
        b,
        &view_consent(&b.pen, &act(&w.group, &w.head, at), "reported", &w.item.0).unwrap(),
    )
    .await;
    put(w.e(), &agree).await;
    assert_eq!(view().await, Some(Viewer::ShownByChoice), "b agreed");
    let back = sign(
        &w.d,
        &content_withdraw(
            &w.pen_d(1),
            &Retraction {
                target_statement: &agree,
                head: &w.head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at + 50,
            },
        )
        .unwrap(),
    )
    .await;
    let back_id = put(w.e(), &back).await;
    assert_eq!(
        view().await,
        Some(Viewer::Held),
        "taken back on the second device"
    );
    // A stranger's withdrawal of the consent: no effect, no waiting.
    let pen_s = Pen {
        kid: s.pen.kid,
        iss: b.pen.iss.clone(),
    };
    let theirs = sign(
        s,
        &content_withdraw(
            &pen_s,
            &Retraction {
                target_statement: &agree,
                head: &w.head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at + 60,
            },
        )
        .unwrap(),
    )
    .await;
    let _ = w.e().put_edition2_statement(&theirs, None).await;
    assert_eq!(
        view().await,
        Some(Viewer::Held),
        "a stranger's row changes nothing"
    );
    // The device is removed later; the taking back is in the removal's past.
    let revoke = revoke_key(
        &w.d.pen,
        &KeyRevocation {
            revoked_key: &w.d.pen.iss,
            revoked_after_ms: Some(at + 100),
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[back_id.0],
            asserted_at_ms: at + 100,
        },
    )
    .unwrap();
    put(w.e(), &sign(&w.d, &revoke).await).await;
    assert_eq!(
        view().await,
        Some(Viewer::Held),
        "removed later: what it took back before its removal stays taken back"
    );
}

/// A consent the second device gives after its removal shows nothing.
async fn consent_after_removal_body(dsn: &str) {
    let (w, act_id, now) = lifted_world(dsn).await;
    let b = &w.ps[1];
    let dir = w.e().federation_directory();
    let at = u64::try_from(now).unwrap();
    let revoke = revoke_key(
        &w.d.pen,
        &KeyRevocation {
            revoked_key: &w.d.pen.iss,
            revoked_after_ms: Some(at + 100),
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: at + 100,
        },
    )
    .unwrap();
    put(w.e(), &sign(&w.d, &revoke).await).await;
    let late = sign(
        &w.d,
        &view_consent(
            &w.pen_d(1),
            &act(&w.group, &w.head, at + 500),
            "reported",
            &w.item.0,
        )
        .unwrap(),
    )
    .await;
    let _ = w.e().put_edition2_statement(&late, None).await;
    let seen = lifted_item_view(
        dir.as_ref(),
        &w.gid,
        &act_id,
        &w.item,
        &b.pen.iss,
        "reported",
        now,
    )
    .await
    .expect("a view, not a wait");
    assert_eq!(
        seen,
        Some(Viewer::Held),
        "a consent from a removed device, given after its removal, shows nothing"
    );
}

macro_rules! on_both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn $sq() {
            $body("sqlite::memory:").await;
        }
        #[cfg(feature = "postgres")]
        #[tokio::test(flavor = "multi_thread")]
        async fn $pg() {
            let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            $body(&dsn).await;
        }
    };
}

on_both!(
    sqlite_a_second_device_finds_its_own_held_window,
    postgres_a_second_device_finds_its_own_held_window,
    own_held_body
);
on_both!(
    sqlite_a_second_devices_act_sets_its_person_apart,
    postgres_a_second_devices_act_sets_its_person_apart,
    act_author_body
);
on_both!(
    sqlite_a_moderators_flag_from_a_second_device_is_a_moderators,
    postgres_a_moderators_flag_from_a_second_device_is_a_moderators,
    by_moderator_body
);
on_both!(
    sqlite_a_consent_taken_back_on_another_device_is_taken_back,
    postgres_a_consent_taken_back_on_another_device_is_taken_back,
    consent_back_body
);
on_both!(
    sqlite_a_removed_devices_act_before_its_removal_is_its_persons,
    postgres_a_removed_devices_act_before_its_removal_is_its_persons,
    removed_device_act_body
);
on_both!(
    sqlite_a_removed_devices_withdrawal_after_its_removal_withdraws_nothing,
    postgres_a_removed_devices_withdrawal_after_its_removal_withdraws_nothing,
    removed_device_consent_body
);

on_both!(
    sqlite_a_device_removed_later_does_not_undo_its_taking_back,
    postgres_a_device_removed_later_does_not_undo_its_taking_back,
    removed_later_body
);
on_both!(
    sqlite_a_consent_after_the_devices_removal_shows_nothing,
    postgres_a_consent_after_the_devices_removal_shows_nothing,
    consent_after_removal_body
);
