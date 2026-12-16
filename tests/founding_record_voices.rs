//! v62.10.1 (CC 2.6.1.9, CC 3.1.3.2) — the voices of a room's founding
//! `group:roster` are those of the members it lists: a statement signed by a
//! listed key, or by a proven key of a listed person. The signer is the one
//! of least statement id among them and the cosigners are the rest. Every
//! other statement over the record is held and is no voice of it, so the
//! room's members and moderators read the same with and without it.
//!
//! Read through the room's own reads (`concluded_room`, `duty_holders`) over
//! rows landed by the statement door, for a public community, a family and a
//! private room. On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL`
//! is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::VoiceReading;
use ciris_persist::ask::in_force::duty_holders;
use ciris_persist::ask::produce::{
    accept_invitation, claim_withdraw, counted_widening, found_room, further_voice, key_record,
    occurrence, propose_member, resign, BindingScope, Change, Founder, Founding, GroupKind,
    KeyRecord, Occurrence, OccurrenceKind, Pen, Proposal, ResignRefs, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::rows::{decode_statement, load_row, Loaded};
use ciris_persist::ask::seats::{concluded_room, group_id32, roster_heads, AskError};
use ciris_persist::ask::voice_gate;
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, with_member, Draft};
use ciris_persist::federation::edition2::group_id::derive_group_id;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::PRow;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

/// When each room here is founded.
const FOUNDED: u64 = 5_000;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

/// A key holder: an engine of its own that only signs.
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person() -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "founding-voices").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("founding-voices-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("founding-voices".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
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

/// `pen`'s voice over `st`, signed by `p`.
async fn voice(p: &Person, pen: &Pen, st: &[u8]) -> Vec<u8> {
    sign(p, &further_voice(st, pen).expect("voice draft")).await
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

fn statement_id(st: &[u8]) -> [u8; 32] {
    decode_statement(st).expect("decodes").statement_id
}

/// Land one statement: the door keeps it, as new.
async fn land(e: &Engine, step: &str, st: &[u8]) -> RowId {
    match e.put_edition2_statement(st, None).await {
        Ok(
            StatementOutcome::KeyPlane { row_id, new: true }
            | StatementOutcome::Voice { row_id, new: true }
            | StatementOutcome::Row { row_id, new: true }
            | StatementOutcome::Pending { row_id, new: true },
        ) => {
            assert_eq!(row_id, row(st), "{step}: kept under its own row id");
            row_id
        }
        Ok(other) => panic!("{step}: not kept as a new statement: {other:?}"),
        Err(err) => panic!("{step}: the door refused it: {err}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Community,
    Family,
    Private,
}

impl Shape {
    fn kind(self) -> GroupKind {
        match self {
            Shape::Family => GroupKind::Family,
            Shape::Community | Shape::Private => GroupKind::Community,
        }
    }
}

/// Who signs the record beside its listed members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    Stranger,
    FormerMember,
    Invited,
}

/// The people of one leg, over one store.
struct World {
    store: Engine,
    a: Person,
    b: Person,
    other: Person,
}

async fn world(dsn: &str) -> World {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&fresh(), "founding-store").unwrap();
    let seed = fresh();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("founding-store-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("founding-store".into()),
    ));
    let store = Engine::with_signer_pre_genesis(signer, dsn)
        .await
        .expect("store engine");
    let (a, b, other) = (person().await, person().await, person().await);
    land(&store, "A's key record", &a.record).await;
    land(&store, "B's key record", &b.record).await;
    land(&store, "the other person's key record", &other.record).await;
    World { store, a, b, other }
}

/// A room key's record: `voice` absent for a voice's first room key.
async fn room_key(p: &Person, group: &str, behind: &str, of: Option<&str>, at: u64) -> Vec<u8> {
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, behind, &fresh())
            .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &p.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: of,
        }),
        issuer: None,
    })
    .expect("room key record");
    sign(p, &rec).await
}

/// A founded room, its founding statements signed and not yet landed.
struct Room<'p> {
    group: String,
    /// The founders, in the order of `voices`.
    founders: Vec<&'p Person>,
    voices: Vec<Vec<u8>>,
    /// A private room's founder key record (its voice head).
    head: Option<Vec<u8>>,
}

impl Room<'_> {
    fn id(&self) -> RowId {
        row(&self.voices[0])
    }
}

/// Found a room of `founders` (a private room has one: its first room key).
async fn found<'p>(shape: Shape, founders: &[&'p Person], behind: &str) -> Room<'p> {
    let nonce = fresh();
    let keys: Vec<&str> = founders.iter().map(|p| p.pen.iss.as_str()).collect();
    let head = if shape == Shape::Private {
        let group = derive_group_id("community", &keys, FOUNDED, &nonce);
        Some(room_key(founders[0], &group, behind, None, 900).await)
    } else {
        None
    };
    let head_row = head.as_deref().map(|h| row(h).0);
    let listed: Vec<Founder> = keys
        .iter()
        .map(|k| Founder {
            key: (*k).to_owned(),
            role: (shape != Shape::Community).then(|| "founder".to_owned()),
        })
        .collect();
    let duties: [(&str, &[&str]); 1] = [("moderate", &keys)];
    let cites: Vec<[u8; 32]> = head_row.into_iter().collect();
    let f = found_room(
        &founders[0].pen,
        &Founding {
            kind: shape.kind(),
            name: "room",
            founders: &listed,
            duty_holders: if shape == Shape::Family { &[] } else { &duties },
            consensus_protocol: "majority",
            founded_at_ms: FOUNDED,
            nonce: &nonce,
            membership: (shape == Shape::Private).then_some("private"),
            cites: &cites,
            voice: head_row.as_ref(),
        },
    )
    .expect("found_room");
    let mut voices = vec![sign(founders[0], &f.draft).await];
    for p in &founders[1..] {
        let v = voice(p, &p.pen, &voices[0]).await;
        voices.push(v);
    }
    Room {
        group: f.group,
        founders: founders.to_vec(),
        voices,
        head,
    }
}

/// A room whose further voice by `by` has (`least`) or has not the least
/// statement id of all: the record is drafted again until it does.
async fn found_with_voice<'p>(
    shape: Shape,
    founders: &[&'p Person],
    behind: &str,
    by: (&Person, &Pen),
    least: bool,
) -> (Room<'p>, Vec<u8>) {
    for _ in 0..200 {
        let r = found(shape, founders, behind).await;
        let v = voice(by.0, by.1, &r.voices[0]).await;
        let id = statement_id(&v);
        if r.voices.iter().all(|x| id < statement_id(x)) == least {
            return (r, v);
        }
    }
    panic!("no draft gave the further voice the statement id asked for");
}

async fn land_room(e: &Engine, r: &Room<'_>) {
    if let Some(h) = &r.head {
        land(e, "the founder's room key record", h).await;
    }
    for (i, v) in r.voices.iter().enumerate() {
        land(e, &format!("founder {i}'s voice on the record"), v).await;
    }
}

/// What the room reads: its members, and who holds `moderate`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reading {
    members: Result<BTreeSet<String>, String>,
    moderators: Result<BTreeSet<String>, String>,
}

async fn reading(e: &Engine, group: &str) -> Reading {
    let dir = e.federation_directory();
    let gid = group_id32(group).expect("group id");
    Reading {
        members: concluded_room(dir.as_ref(), &gid)
            .await
            .map(|c| c.roster().clone())
            .map_err(|e| format!("{e:?}")),
        moderators: duty_holders(dir.as_ref(), group)
            .await
            .map(|mut h| h.remove("moderate").unwrap_or_default())
            .map_err(|e| format!("{e:?}")),
    }
}

fn keys(ps: &[&Person]) -> BTreeSet<String> {
    ps.iter().map(|p| p.pen.iss.clone()).collect()
}

async fn presented(e: &Engine, id: &RowId) -> PRow {
    let dir = e.federation_directory();
    match load_row(dir.as_ref(), id).await.expect("loads") {
        Loaded::Row(p) => *p,
        other => panic!("the founding record is presented, not {other:?}"),
    }
}

/// The statement is held and is a proven voice of its issuer.
async fn assert_proven(e: &Engine, step: &str, st: &[u8]) {
    let dir = e.federation_directory();
    let all = voice_gate::why(dir.as_ref(), &row(st)).await.expect("why");
    let id = statement_id(st);
    let found = all.iter().find(|(s, _)| *s == id).map(|(_, r)| r);
    assert_eq!(
        found,
        Some(&VoiceReading::Proven),
        "{step}: the voice is held and proven"
    );
}

async fn newest_head(e: &Engine, group: &str) -> [u8; 32] {
    let dir = e.federation_directory();
    let h = roster_heads(dir.as_ref(), &group_id32(group).expect("group id"))
        .await
        .expect("roster heads")
        .heads;
    assert_eq!(h.len(), 1, "one roster head: {h:?}");
    h[0].0
}

/// `p` is invited by the first founder; joins where `joins`, and leaves.
async fn invite(e: &Engine, shape: Shape, r: &Room<'_>, p: &Person, joins: bool) {
    let a = r.founders[0];
    let kind = shape.kind();
    let record = r.id().0;
    let a_head = r.head.as_deref().map(|h| row(h).0);
    let p_head = match shape {
        Shape::Private => {
            let rec = room_key(p, &r.group, &p.pen.iss, None, 1_100).await;
            Some(land(e, "the invitee's room key record", &rec).await.0)
        }
        _ => None,
    };
    let a_voice = a_head
        .as_ref()
        .map_or(RoomVoice::Public, RoomVoice::Private);
    let p_voice = p_head
        .as_ref()
        .map_or(RoomVoice::Public, RoomVoice::Private);
    let prop = propose_member(
        &a.pen,
        &p.pen.iss,
        &Proposal {
            kind,
            group: &r.group,
            head: &record,
            role: None,
            asserted_at_ms: FOUNDED + 200,
            expires_at_ms: 9_000_000_000_000,
            voice: a_voice,
        },
    )
    .expect("proposal");
    let prop = land(e, "the invitation", &sign(a, &prop).await).await;
    if !joins {
        return;
    }
    let acc = accept_invitation(
        &p.pen,
        kind,
        &r.group,
        &prop.0,
        None,
        &p_voice,
        FOUNDED + 300,
    )
    .expect("acceptance");
    let acc = land(e, "the acceptance", &sign(p, &acc).await).await;
    let wid = counted_widening(
        &a.pen,
        &Change {
            kind,
            group: &r.group,
            member: &p.pen.iss,
            head: &record,
            effective_at_ms: FOUNDED + 400,
            asserted_at_ms: FOUNDED + 400,
            voice: a_voice,
        },
        &acc.0,
        None,
        FOUNDED + 400,
    )
    .expect("widening");
    let wid = sign(a, &wid).await;
    let head = land(e, "the widening, first voice", &wid).await;
    for f in &r.founders[1..] {
        land(e, "the widening, a voice", &voice(f, &f.pen, &wid).await).await;
    }
    let seated = reading(e, &r.group).await;
    assert!(
        seated
            .members
            .as_ref()
            .is_ok_and(|m| m.contains(&p.pen.iss)),
        "the invitee joined: {seated:?}"
    );
    let refs = match &p_head {
        Some(v) => ResignRefs::PrivateRoom {
            head: &head.0,
            voice: v,
            trusted_through: &[],
        },
        None => ResignRefs::PublicRoom {
            head: &head.0,
            trusted_through: &[],
        },
    };
    let out = resign(&p.pen, kind, &r.group, &refs, None, FOUNDED + 500).expect("resignation");
    land(e, "the resignation", &sign(p, &out).await).await;
}

/// The families an authored `withdraws` of the record is landed under here.
/// The record's own family is counted, so its door takes no authored one.
const WITHDRAWN_UNDER: [&str; 2] = ["self:delegates_to", "membership:{stage}"];

/// `pen`'s own withdrawal of the founding record, naming the room's newest
/// head, under `family`.
async fn withdrawal(e: &Engine, r: &Room<'_>, pen: &Pen, family: &str) -> Draft {
    let head = newest_head(e, &r.group).await;
    let d = claim_withdraw(pen, &r.voices[0], Some(&head), FOUNDED + 1_000).expect("draft");
    let p = cde::decode(&d.payload).expect("payload");
    draft_row(
        &pen.kid,
        &pen.iss,
        &r.group,
        "withdraws",
        &family_id(family),
        &p,
    )
    .expect("withdrawal draft")
}

/// `d` with a `scope` in its payload. The producers draft none, so the
/// payload is written here and signed as it stands.
fn scoped(d: &Draft, scope: &str) -> Draft {
    let p = cde::decode(&d.payload).expect("payload");
    let payload =
        cde::encode(&with_member(p, "scope", Value::Text(scope.to_owned())).expect("member"));
    Draft {
        protected: d.protected.clone(),
        sig_structure: ciris_verify_core::edition2::sig_structure(&d.protected, &payload),
        payload,
    }
}

/// The members and moderators of a room read the same whatever a key its
/// record does not list signs over the record.
async fn an_unlisted_voice(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    let mut failed: Vec<String> = Vec::new();
    for who in [Who::Stranger, Who::FormerMember, Who::Invited] {
        for least in [true, false] {
            for withdrawal_first in [false, true] {
                let label = format!(
                    "{shape:?} / {who:?} / least id {least} / withdrawal first {withdrawal_first}"
                );
                eprintln!("case: {label}");
                // A private room is keyed by room keys of its own.
                let own = (shape == Shape::Private).then_some((person().await, person().await));
                let (founders, other): (Vec<&Person>, &Person) = match &own {
                    Some((ra, _)) if who == Who::Stranger => (vec![ra], &w.other),
                    Some((ra, rb)) => (vec![ra], rb),
                    None => (vec![&w.a, &w.b], &w.other),
                };
                let (r, v) =
                    found_with_voice(shape, &founders, &w.a.pen.iss, (other, &other.pen), least)
                        .await;
                land_room(e, &r).await;
                if who != Who::Stranger {
                    invite(e, shape, &r, other, who == Who::FormerMember).await;
                }
                let before = reading(e, &r.group).await;
                let founding_keys = keys(&founders);
                assert_eq!(
                    before.members.as_ref().ok(),
                    Some(&founding_keys),
                    "{label}: the founders are the members: {before:?}"
                );
                if shape != Shape::Family {
                    assert_eq!(
                        before.moderators.as_ref().ok(),
                        Some(&founding_keys),
                        "{label}: the founders moderate: {before:?}"
                    );
                }

                let mut ends: Vec<(String, Vec<u8>)> = Vec::new();
                for f in WITHDRAWN_UNDER {
                    let d = withdrawal(e, &r, &other.pen, f).await;
                    ends.push((format!("the withdrawal under {f}"), sign(other, &d).await));
                    for sc in ["member", "moderate"] {
                        ends.push((
                            format!("the withdrawal under {f}, stating scope {sc}"),
                            sign(other, &scoped(&d, sc)).await,
                        ));
                    }
                }
                let further = ("the further voice".to_owned(), v.clone());
                let steps: Vec<(String, Vec<u8>)> = if withdrawal_first {
                    ends.into_iter().chain([further]).collect()
                } else {
                    std::iter::once(further).chain(ends).collect()
                };
                for (step, st) in &steps {
                    land(e, &format!("{label}: {step}"), st).await;
                    assert_proven(e, &format!("{label}: {step}"), st).await;
                    let now = reading(e, &r.group).await;
                    if now != before {
                        failed.push(format!(
                            "{label}: after {step}: was {before:?}, now {now:?}"
                        ));
                    }
                }

                let p = presented(e, &r.id()).await;
                let mut want: Vec<[u8; 32]> = r.voices.iter().map(|x| statement_id(x)).collect();
                want.sort_unstable();
                let got: Vec<[u8; 32]> = p.voices.iter().map(|x| x.statement_id).collect();
                if got != want || p.signer != p.voices[0].key {
                    failed.push(format!(
                        "{label}: the record's voices are its founders', the least id first"
                    ));
                }
                let now = reading(e, &r.group).await;
                if now != before {
                    failed.push(format!("{label}: at the end: was {before:?}, now {now:?}"));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A listed founder withdraws the record: that founder's own stay ends, and
/// nobody else's.
async fn a_listed_founder_withdraws(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    for f in WITHDRAWN_UNDER {
        let ra = person().await;
        let founders: Vec<&Person> = if shape == Shape::Private {
            vec![&ra]
        } else {
            vec![&w.a, &w.b]
        };
        let r = found(shape, &founders, &w.a.pen.iss).await;
        land_room(e, &r).await;
        let leaver = *founders.last().unwrap();
        let before = reading(e, &r.group).await;
        assert_eq!(
            before.members.as_ref().ok(),
            Some(&keys(&founders)),
            "{shape:?}: the founders are the members: {before:?}"
        );
        let d = withdrawal(e, &r, &leaver.pen, f).await;
        land(e, "the founder's withdrawal", &sign(leaver, &d).await).await;
        let stay = keys(&founders[..founders.len() - 1]);
        let now = reading(e, &r.group).await;
        assert_eq!(
            now.members.as_ref().ok(),
            Some(&stay),
            "{shape:?}: the founder who withdrew is no member, every other is: {now:?}"
        );
        if shape != Shape::Family {
            assert_eq!(
                now.moderators.as_ref().ok(),
                Some(&stay),
                "{shape:?}: the founder who withdrew moderates no more: {now:?}"
            );
        }
    }
}

/// `dev` is a further key of `p`: its record, and the occurrence both sign.
/// In a private room the key is a further room key of the room's voice.
async fn second_device(
    e: &Engine,
    p: &Person,
    dev: &Person,
    room: Option<(&str, &str)>,
    head: RowId,
) {
    let rec = match room {
        Some((group, behind)) => room_key(dev, group, behind, Some(&p.pen.iss), 1_000).await,
        None => {
            let d = key_record(&KeyRecord {
                key: &dev.key,
                identity_types: &["user"],
                asserted_at_ms: 1_000,
                valid_until_ms: None,
                evidence: None,
                room: None,
                issuer: Some(&p.pen.iss),
            })
            .expect("device record");
            sign(dev, &d).await
        }
    };
    let rec_row = land(e, "the second device's key record", &rec).await;
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: room.map_or(BindingScope::SelfScope, |(g, _)| BindingScope::Community(g)),
        },
    )
    .expect("occurrence draft");
    let by_p = sign(p, &occ).await;
    land(e, "the occurrence, the person's voice", &by_p).await;
    let by_d = voice(dev, &dev.pen, &by_p).await;
    land(e, "the occurrence, the device's voice", &by_d).await;
}

/// A listed founder's voice from a second device is a voice of the record.
async fn a_founder_signs_from_a_second_device(dsn: &str, shape: Shape) {
    for least in [true, false] {
        let w = world(dsn).await;
        let e = &w.store;
        let (ra, dev) = (person().await, person().await);
        let first = if shape == Shape::Private { &ra } else { &w.a };
        let founders: Vec<&Person> = if shape == Shape::Private {
            vec![first]
        } else {
            vec![first, &w.b]
        };
        // The device signs under the person's identity.
        let pen = Pen {
            kid: dev.pen.kid,
            iss: first.pen.iss.clone(),
        };
        let (r, v) = found_with_voice(shape, &founders, &w.a.pen.iss, (&dev, &pen), least).await;
        land_room(e, &r).await;
        let head = row(r.head.as_deref().unwrap_or(&first.record));
        let room = (shape == Shape::Private).then_some((r.group.as_str(), w.a.pen.iss.as_str()));
        second_device(e, first, &dev, room, head).await;
        let before = reading(e, &r.group).await;
        assert_eq!(
            before.members.as_ref().ok(),
            Some(&keys(&founders)),
            "{shape:?}: the founders are the members: {before:?}"
        );
        land(e, "the founder's voice from the second device", &v).await;
        assert_proven(e, "the second device's voice", &v).await;
        let p = presented(e, &r.id()).await;
        assert_eq!(
            p.voices.len(),
            r.voices.len() + 1,
            "{shape:?} / least id {least}: every founder's voice is presented"
        );
        let shown = p.voices.iter().find(|x| x.statement_id == statement_id(&v));
        assert_eq!(
            shown.map(|x| (x.key.as_str(), x.iss.as_str())),
            Some((dev.pen.iss.as_str(), first.pen.iss.as_str())),
            "{shape:?} / least id {least}: the device's voice, its person's"
        );
        assert_eq!(p.signer == dev.pen.iss, least, "the least id signs");
        assert_eq!(
            reading(e, &r.group).await,
            before,
            "{shape:?} / least id {least}: the room reads the same"
        );
    }
}

/// A record no listed member has voiced is no founding record yet: its room
/// is not read, every other room reads as before, and it founds its room
/// once a listed member's voice is held.
async fn a_record_no_member_voiced(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    let (ra, rx) = (person().await, person().await);
    let founders: Vec<&Person> = if shape == Shape::Private {
        vec![&ra]
    } else {
        vec![&w.a, &w.b]
    };
    let held = found(shape, &founders, &w.a.pen.iss).await;
    land_room(e, &held).await;
    let before = reading(e, &held.group).await;
    assert_eq!(
        before.members.as_ref().ok(),
        Some(&keys(&founders)),
        "{shape:?}: the held room reads: {before:?}"
    );

    let lone: Vec<&Person> = if shape == Shape::Private {
        vec![&rx]
    } else {
        vec![&w.a]
    };
    let r = found(shape, &lone, &w.b.pen.iss).await;
    if let Some(h) = &r.head {
        land(e, "the second room's key record", h).await;
    }
    let v = voice(&w.other, &w.other.pen, &r.voices[0]).await;
    land(e, "the other person's voice alone", &v).await;
    assert_proven(e, "the other person's voice alone", &v).await;
    assert_eq!(
        reading(e, &held.group).await,
        before,
        "{shape:?}: every other room reads as before"
    );
    let dir = e.federation_directory();
    let gid = group_id32(&r.group).expect("group id");
    let got = concluded_room(dir.as_ref(), &gid).await;
    assert!(
        matches!(got, Err(AskError::NoRoom)),
        "{shape:?}: no listed member has founded it: {:?}",
        got.map(|c| c.roster().clone())
    );
    land(e, "the listed founder's voice", &r.voices[0]).await;
    let now = reading(e, &r.group).await;
    assert_eq!(
        now.members.as_ref().ok(),
        Some(&keys(&lone)),
        "{shape:?}: its founder's voice founds it: {now:?}"
    );
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

macro_rules! both {
    ($($name:ident => $body:ident, $shape:expr;)+) => {
        mod sqlite {
            use super::*;
            $(#[test]
            fn $name() {
                big(|| async { $body("sqlite::memory:", $shape).await });
            })+
        }
        #[cfg(feature = "postgres")]
        mod postgres {
            use super::*;
            $(#[test]
            fn $name() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn, $shape).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            })+
        }
    };
}

both! {
    community_an_unlisted_voice => an_unlisted_voice, Shape::Community;
    family_an_unlisted_voice => an_unlisted_voice, Shape::Family;
    private_an_unlisted_voice => an_unlisted_voice, Shape::Private;
    community_a_listed_founder_withdraws => a_listed_founder_withdraws, Shape::Community;
    family_a_listed_founder_withdraws => a_listed_founder_withdraws, Shape::Family;
    private_a_listed_founder_withdraws => a_listed_founder_withdraws, Shape::Private;
    community_a_founder_signs_from_a_second_device => a_founder_signs_from_a_second_device, Shape::Community;
    family_a_founder_signs_from_a_second_device => a_founder_signs_from_a_second_device, Shape::Family;
    private_a_founder_signs_from_a_second_device => a_founder_signs_from_a_second_device, Shape::Private;
    community_a_record_no_member_voiced => a_record_no_member_voiced, Shape::Community;
    family_a_record_no_member_voiced => a_record_no_member_voiced, Shape::Family;
    private_a_record_no_member_voiced => a_record_no_member_voiced, Shape::Private;
}
