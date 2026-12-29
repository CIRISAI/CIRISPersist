//! v63.1.0 (CC 2.6.1.9, CC 3.1.3.2) — the voices of a room's founding
//! `group:roster` are those of the members it lists: a statement signed by a
//! listed key, or by a proven key of a listed person. The signer is the one
//! of least statement id among them and the cosigners are the rest. Every
//! other statement over the record is held and is no voice of it, so the
//! room's members and moderators read the same with and without it.
//!
//! Read through the room's own reads (`concluded_room`, `duty_holders`) over
//! rows landed by the statement door, for a private room, a public community
//! and a family. On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL`
//! is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::VoiceReading;
use ciris_persist::ask::in_force::duty_holders;
use ciris_persist::ask::produce::{
    accept_invitation, claim_withdraw, counted_removal, counted_widening, counted_withdraw,
    duty_conferral, found_room, further_voice, key_record, occurrence, propose_member, resign,
    BindingScope, Change, DutyConferral, Founder, Founding, GroupKind, KeyRecord, Occurrence,
    OccurrenceKind, Pen, Proposal, ResignRefs, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::rows::{decode_statement, load_row, Loaded};
use ciris_persist::ask::seats::{concluded_room, group_id32, roster_heads, AskError};
use ciris_persist::ask::voice_gate;
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_dimension, key_record_draft, with_member, Draft,
};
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
    Invited,
    /// Seated, and no founder.
    Member,
    FormerMember,
    /// A founder's second key, signing under its own reference.
    SecondKey,
    Stranger,
}

/// The people of one leg, over one store.
struct World {
    signer: Arc<LocalSigner>,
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
    let store = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("store engine");
    let (a, b, other) = (person().await, person().await, person().await);
    land(&store, "A's key record", &a.record).await;
    land(&store, "B's key record", &b.record).await;
    land(&store, "the other person's key record", &other.record).await;
    World {
        signer,
        store,
        a,
        b,
        other,
    }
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
    found_as(shape, founders, behind, shape != Shape::Family).await
}

/// [`found`], stating a `duty_holders` map (every founder moderates) or none.
async fn found_as<'p>(shape: Shape, founders: &[&'p Person], behind: &str, map: bool) -> Room<'p> {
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
            duty_holders: if map { &duties } else { &[] },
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
    found_with_voice_as(shape, founders, behind, by, least, shape != Shape::Family).await
}

async fn found_with_voice_as<'p>(
    shape: Shape,
    founders: &[&'p Person],
    behind: &str,
    by: (&Person, &Pen),
    least: bool,
    map: bool,
) -> (Room<'p>, Vec<u8>) {
    for _ in 0..200 {
        let r = found_as(shape, founders, behind, map).await;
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

/// How far an invitee goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stay {
    Invited,
    Joined,
    Left,
}

/// `p` is invited by the first founder at `at`, and joins and leaves as
/// `stay` says. The head of `p`'s room key roster, in a private room.
async fn invite(
    e: &Engine,
    shape: Shape,
    r: &Room<'_>,
    p: &Person,
    stay: Stay,
    at: u64,
    joined: &[&Person],
) -> Option<[u8; 32]> {
    let a = r.founders[0];
    let kind = shape.kind();
    let record = newest_head(e, &r.group).await;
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
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind,
            group: &r.group,
            head: &record,
            role: None,
            asserted_at_ms: at,
            expires_at_ms: at + 7 * 86_400_000,
            voice: a_voice,
        },
    )
    .expect("proposal");
    let prop = land(e, "the invitation", &sign(a, &prop).await).await;
    if stay == Stay::Invited {
        return p_head;
    }
    let acc = accept_invitation(&p.pen, kind, &r.group, &prop.0, None, &p_voice, at + 10)
        .expect("acceptance");
    let acc = land(e, "the acceptance", &sign(p, &acc).await).await;
    let change = Change {
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind,
        group: &r.group,
        member: &p.pen.iss,
        head: &record,
        further_heads: &[],
        effective_at_ms: at + 20,
        asserted_at_ms: at + 20,
        voice: a_voice,
    };
    let wid = counted_widening(&a.pen, &change, &acc.0, None, at + 20).expect("widening");
    let wid = sign(a, &wid).await;
    land(e, "the widening, first voice", &wid).await;
    // Every founder, and each member that joined before, has a voice on it.
    for f in r.founders[1..].iter().chain(joined) {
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
    if stay == Stay::Left {
        leave(e, shape, r, p, p_head.as_ref(), at + 30).await;
    }
    p_head
}

/// `p` resigns from the room, and is no member after.
async fn leave(
    e: &Engine,
    shape: Shape,
    r: &Room<'_>,
    p: &Person,
    voice_head: Option<&[u8; 32]>,
    at: u64,
) {
    let head = newest_head(e, &r.group).await;
    let own_voice = e
        .mls_signer_voice(&p.pen.iss)
        .await
        .expect("voice")
        .expect("a person's key has a voice head");
    let refs = match voice_head {
        Some(v) => ResignRefs::PrivateRoom {
            head: &head,
            voice: v,
            trusted_through: &[],
        },
        None => ResignRefs::PublicRoom {
            head: &head,
            voice: &own_voice.head,
            voice_cites: &own_voice.cites,
            trusted_through: &[],
        },
    };
    let out = resign(&p.pen, shape.kind(), &r.group, &refs, None, at).expect("resignation");
    land(e, "the resignation", &sign(p, &out).await).await;
    let now = reading(e, &r.group).await;
    assert!(
        now.members.as_ref().is_ok_and(|m| !m.contains(&p.pen.iss)),
        "{shape:?}: the member who resigned has left: {now:?}"
    );
}

/// The families an authored `withdraws` of the record is landed under here: a
/// resignation's, and a delegation's.
const WITHDRAWN_UNDER: [&str; 2] = ["membership:resignation:v1", "self:delegates_to:v1"];

/// `pen`'s own withdrawal of the founding record, naming the room's newest
/// head, under the family of `dimension`.
async fn withdrawal(e: &Engine, r: &Room<'_>, pen: &Pen, dimension: &str) -> Draft {
    let head = newest_head(e, &r.group).await;
    let d = claim_withdraw(pen, &r.voices[0], Some(&head), FOUNDED + 1_000).expect("draft");
    let p = cde::decode(&d.payload).expect("payload");
    let rec = decode_statement(&r.voices[0]).expect("decodes");
    let family = match dimension {
        "membership:resignation:v1" => family_of_dimension(dimension).expect("a family"),
        _ => family_id("self:delegates_to"),
    };
    draft_row(&pen.kid, &pen.iss, &rec.sub, "withdraws", &family, &p).expect("withdrawal draft")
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
    for who in [
        Who::Invited,
        Who::Member,
        Who::FormerMember,
        Who::SecondKey,
        Who::Stranger,
    ] {
        for least in [true, false] {
            for withdrawal_first in [false, true] {
                let label = format!(
                    "{shape:?} / {who:?} / least id {least} / withdrawal first {withdrawal_first}"
                );
                eprintln!("case: {label}");
                // A private room is keyed by room keys of its own, and a
                // founder with a second key is a person of the case's own.
                let (own, further) = (person().await, person().await);
                let private = shape == Shape::Private;
                let other = if who == Who::SecondKey || (private && who != Who::Stranger) {
                    &further
                } else {
                    &w.other
                };
                let founders: Vec<&Person> = if private {
                    vec![&own]
                } else if who == Who::SecondKey {
                    land(e, "the founder's key record", &own.record).await;
                    vec![&own, &w.b]
                } else {
                    vec![&w.a, &w.b]
                };
                let (r, v) =
                    found_with_voice(shape, &founders, &w.a.pen.iss, (other, &other.pen), least)
                        .await;
                land_room(e, &r).await;
                let stay = match who {
                    Who::Invited => Some(Stay::Invited),
                    Who::Member => Some(Stay::Joined),
                    Who::FormerMember => Some(Stay::Left),
                    Who::SecondKey | Who::Stranger => None,
                };
                if let Some(stay) = stay {
                    invite(e, shape, &r, other, stay, FOUNDED + 200, &[]).await;
                }
                if who == Who::SecondKey {
                    let head = row(r.head.as_deref().unwrap_or(&own.record));
                    let room = private.then_some((r.group.as_str(), w.a.pen.iss.as_str()));
                    second_device(e, &own, other, room, head).await;
                }
                let before = reading(e, &r.group).await;
                let founding_keys = keys(&founders);
                let mut seated = founding_keys.clone();
                if who == Who::Member {
                    seated.insert(other.pen.iss.clone());
                }
                assert_eq!(
                    before.members.as_ref().ok(),
                    Some(&seated),
                    "{label}: the members before: {before:?}"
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
                    if f != WITHDRAWN_UNDER[0] {
                        continue;
                    }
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

/// A listed founder's `withdraws` of the record under another family than the
/// record's is no withdrawal of it: the room reads as before. A founder leaves
/// by a resignation.
async fn a_listed_founders_withdrawal_of_another_family(dsn: &str, shape: Shape) {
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
        let by = *founders.last().unwrap();
        let before = reading(e, &r.group).await;
        assert_eq!(
            before.members.as_ref().ok(),
            Some(&keys(&founders)),
            "{shape:?}: the founders are the members: {before:?}"
        );
        let d = withdrawal(e, &r, &by.pen, f).await;
        land(e, "the founder's row", &sign(by, &d).await).await;
        assert_eq!(
            reading(e, &r.group).await,
            before,
            "{shape:?}: a withdrawal under {f} changes nothing"
        );
        let own_head = r.head.as_deref().map(|h| row(h).0);
        leave(e, shape, &r, by, own_head.as_ref(), FOUNDED + 4_000).await;
        let now = reading(e, &r.group).await;
        assert!(
            now.members.as_ref().is_ok_and(|m| !m.contains(&by.pen.iss)),
            "{shape:?}: the founder leaves by a resignation: {now:?}"
        );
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
        let d = withdrawal(e, &r, &pen, WITHDRAWN_UNDER[0]).await;
        let wd = sign(&dev, &d).await;
        land(e, "the second device's withdrawal", &wd).await;
        assert_proven(e, "the second device's withdrawal", &wd).await;
        assert_eq!(
            reading(e, &r.group).await,
            before,
            "{shape:?} / least id {least}: a withdrawal of another family changes nothing"
        );
    }
}

/// A withdrawal under the record's own family is taken, authored (that is how a holder
/// lays a duty down) or counted. The first states no duty and the second is a single
/// voice's: neither ends a seat, a founder's own or anybody's.
async fn a_withdrawal_under_the_records_own_family(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    let ra = person().await;
    let founders: Vec<&Person> = if shape == Shape::Private {
        vec![&ra]
    } else {
        vec![&w.a, &w.b]
    };
    let r = found(shape, &founders, &w.a.pen.iss).await;
    land_room(e, &r).await;
    let v = voice(&w.other, &w.other.pen, &r.voices[0]).await;
    land(e, "the further voice", &v).await;
    let before = reading(e, &r.group).await;
    assert_eq!(before.members.as_ref().ok(), Some(&keys(&founders)));
    let head = newest_head(e, &r.group).await;
    for by in [founders[0], &w.other] {
        let d = claim_withdraw(&by.pen, &r.voices[0], Some(&head), FOUNDED + 1_000).expect("draft");
        land(e, "the authored withdrawal", &sign(by, &d).await).await;
        assert_eq!(
            reading(e, &r.group).await,
            before,
            "{shape:?}: one that states no duty ends nothing"
        );
        let d = counted_withdraw(
            &by.pen,
            &r.voices[0],
            Some(&head),
            FOUNDED + 1_000,
            &ciris_persist::ask::produce::VoiceEntries::NoneCited,
        )
        .expect("draft");
        let st = sign(by, &d).await;
        // Both signers voice one payload: one row, a further voice the second time.
        land(e, "the counted withdrawal", &st).await;
        assert_proven(e, "the counted withdrawal", &st).await;
        assert_eq!(
            reading(e, &r.group).await,
            before,
            "{shape:?}: a counted withdrawal ends nobody's seat"
        );
    }
}

/// v63.5.0 (CC 4.5.13; the case is CIRISKernel's): one person founds a room and
/// three join. Those three sign a counted withdrawal of the founding record at
/// the newest roster head, meaning at most the founder's duty. It ends no seat.
/// A removal, which says what it is, does, by the same three voices.
async fn members_withdraw_a_lone_founders_record(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    let last = person().await;
    land(e, "the last member's key record", &last.record).await;
    let r = found(shape, &[&w.a], &w.a.pen.iss).await;
    land_room(e, &r).await;
    let joiners = [&w.b, &w.other, &last];
    for (i, p) in joiners.iter().enumerate() {
        let at = FOUNDED + 200 * (i as u64 + 1);
        invite(e, shape, &r, p, Stay::Joined, at, &joiners[..i]).await;
    }
    let before = reading(e, &r.group).await;
    assert_eq!(before.members.as_ref().map(BTreeSet::len), Ok(4));
    let head = newest_head(e, &r.group).await;
    let none = ciris_persist::ask::produce::VoiceEntries::NoneCited;
    let d = counted_withdraw(&w.b.pen, &r.voices[0], Some(&head), FOUNDED + 5_000, &none)
        .expect("draft");
    let st = sign(&w.b, &d).await;
    land(e, "the withdrawal", &st).await;
    for p in &joiners[1..] {
        land(e, "a further voice", &voice(p, &p.pen, &st).await).await;
    }
    assert_eq!(reading(e, &r.group).await, before, "it ends no seat");
    let change = Change {
        voice_entries: none,
        kind: shape.kind(),
        group: &r.group,
        member: &w.a.pen.iss,
        head: &head,
        further_heads: &[],
        effective_at_ms: FOUNDED + 6_000,
        asserted_at_ms: FOUNDED + 6_000,
        voice: RoomVoice::Public,
    };
    let d = counted_removal(&w.b.pen, &change, FOUNDED + 6_000, &[], None).expect("removal");
    let st = sign(&w.b, &d).await;
    land(e, "the removal", &st).await;
    for p in &joiners[1..] {
        land(e, "a further voice", &voice(p, &p.pen, &st).await).await;
    }
    assert_eq!(
        reading(e, &r.group).await.members.as_ref().ok(),
        Some(&keys(&joiners)),
        "a removal by the same three does"
    );
}

/// One founder and no `duty_holders` map: the founder moderates, whoever else
/// signed the record, in both arrival orders. Two listed founders who both
/// signed such a record are members, and neither moderates.
async fn a_lone_founder_moderates(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    for least in [true, false] {
        for voice_first in [false, true] {
            let label = format!("{shape:?} / least id {least} / voice first {voice_first}");
            let own = person().await;
            let lone = if shape == Shape::Private { &own } else { &w.a };
            let by = (&w.other, &w.other.pen);
            let (r, v) = found_with_voice_as(shape, &[lone], &w.b.pen.iss, by, least, false).await;
            if voice_first {
                land(e, "the further voice", &v).await;
                land_room(e, &r).await;
            } else {
                land_room(e, &r).await;
                let alone = reading(e, &r.group).await;
                assert_eq!(
                    alone.moderators.as_ref().ok(),
                    Some(&keys(&[lone])),
                    "{label}: the lone founder moderates: {alone:?}"
                );
                land(e, "the further voice", &v).await;
            }
            assert_proven(e, "the further voice", &v).await;
            let now = reading(e, &r.group).await;
            assert_eq!(
                (now.members.as_ref().ok(), now.moderators.as_ref().ok()),
                (Some(&keys(&[lone])), Some(&keys(&[lone]))),
                "{label}: the lone founder is the member and moderates: {now:?}"
            );
        }
    }
    if shape == Shape::Community {
        let r = found_as(shape, &[&w.a, &w.b], "", false).await;
        land_room(e, &r).await;
        let now = reading(e, &r.group).await;
        assert_eq!(
            (now.members.as_ref().ok(), now.moderators.as_ref().ok()),
            (Some(&keys(&[&w.a, &w.b])), Some(&BTreeSet::new())),
            "two founders and no map: {now:?}"
        );
    }
}

/// A member who is no founder confers no duty by its own act, whatever it
/// signed on the founding record.
async fn a_member_confers_no_duty(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    let (own, joined) = (person().await, person().await);
    let private = shape == Shape::Private;
    let founders: Vec<&Person> = if private {
        vec![&own]
    } else {
        vec![&w.a, &w.b]
    };
    let m = if private { &joined } else { &w.other };
    let (r, v) = found_with_voice(shape, &founders, &w.a.pen.iss, (m, &m.pen), true).await;
    land_room(e, &r).await;
    invite(e, shape, &r, m, Stay::Joined, FOUNDED + 200, &[]).await;
    land(e, "the member's voice on the record", &v).await;
    let before = reading(e, &r.group).await;
    let head = newest_head(e, &r.group).await;
    let d = duty_conferral(
        &m.pen,
        &DutyConferral {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            delegate: &m.pen.iss,
            duty: "moderate",
            valid_until_ms: None,
            room: &r.group,
            head: &head,
            asserted_at_ms: FOUNDED + 1_000,
        },
    )
    .expect("conferral");
    let p = with_member(
        cde::decode(&d.payload).expect("payload"),
        "author",
        Value::Text(m.pen.iss.clone()),
    )
    .expect("author");
    let d = draft_row(
        &m.pen.kid,
        &m.pen.iss,
        &m.pen.iss,
        "delegates_to",
        &family_id("self:delegates_to"),
        &p,
    )
    .expect("authored conferral");
    let st = sign(m, &d).await;
    land(e, "the member's own conferral", &st).await;
    assert_proven(e, "the member's own conferral", &st).await;
    let now = reading(e, &r.group).await;
    assert_eq!(
        (now.members.as_ref().ok(), now.moderators.as_ref().ok()),
        (before.members.as_ref().ok(), Some(&keys(&founders))),
        "{shape:?}: the founders moderate and nobody else: {now:?}"
    );
}

/// `by`'s own authored conferral of `moderate` over the room on `to`.
async fn own_conferral(e: &Engine, r: &Room<'_>, by: &Person, to: &Person) -> Vec<u8> {
    let head = newest_head(e, &r.group).await;
    let d = duty_conferral(
        &by.pen,
        &DutyConferral {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            delegate: &to.pen.iss,
            duty: "moderate",
            valid_until_ms: None,
            room: &r.group,
            head: &head,
            asserted_at_ms: FOUNDED + 1_000,
        },
    )
    .expect("conferral");
    let p = with_member(
        cde::decode(&d.payload).expect("payload"),
        "author",
        Value::Text(by.pen.iss.clone()),
    )
    .expect("author");
    let d = draft_row(
        &by.pen.kid,
        &by.pen.iss,
        &to.pen.iss,
        "delegates_to",
        &family_id("self:delegates_to"),
        &p,
    )
    .expect("authored conferral");
    sign(by, &d).await
}

/// A key the record does not list and no seat holds confers no duty, whatever
/// it signed on the founding record: neither on a member, the member's own
/// statement with it, nor on itself; with a `duty_holders` map and, in a room
/// of one founder, without one. The lone founder's conferral of the same form
/// on the same member does.
async fn an_outsider_confers_no_duty(dsn: &str, shape: Shape) {
    let mut failed: Vec<String> = Vec::new();
    for lone in [true, false] {
        if shape == Shape::Private && !lone {
            continue;
        }
        for map in [true, false] {
            if !lone && !map {
                continue;
            }
            for to_member in [true, false] {
                let label = format!(
                    "{shape:?} / lone founder {lone} / map {map} / to a member {to_member}"
                );
                let w = world(dsn).await;
                let e = &w.store;
                let (own, joined) = (person().await, person().await);
                let founders: Vec<&Person> = if shape == Shape::Private {
                    vec![&own]
                } else {
                    land(e, "the member's key record", &joined.record).await;
                    if lone {
                        vec![&w.a]
                    } else {
                        vec![&w.a, &w.b]
                    }
                };
                let x = &w.other;
                let (r, v) =
                    found_with_voice_as(shape, &founders, &w.b.pen.iss, (x, &x.pen), true, map)
                        .await;
                land_room(e, &r).await;
                invite(e, shape, &r, &joined, Stay::Joined, FOUNDED + 200, &[]).await;
                land(e, "the outsider's voice on the record", &v).await;
                let mut seated = keys(&founders);
                seated.insert(joined.pen.iss.clone());
                let mut steps = vec![("the voice", reading(e, &r.group).await)];
                let delegate = if to_member { &joined } else { x };
                let st = own_conferral(e, &r, x, delegate).await;
                land(e, "the outsider's conferral", &st).await;
                assert_proven(e, "the outsider's conferral", &st).await;
                steps.push(("the conferral", reading(e, &r.group).await));
                if to_member {
                    let by_member = voice(&joined, &joined.pen, &st).await;
                    land(e, "the member's voice on it", &by_member).await;
                    steps.push(("the member's voice on it", reading(e, &r.group).await));
                }
                for (step, now) in steps {
                    if (now.members.as_ref().ok(), now.moderators.as_ref().ok())
                        != (Some(&seated), Some(&keys(&founders)))
                    {
                        failed.push(format!(
                            "{label}: after {step}: the founders moderate and nobody else: {now:?}"
                        ));
                    }
                }
                if lone && to_member {
                    let st = own_conferral(e, &r, founders[0], &joined).await;
                    land(e, "the founder's conferral", &st).await;
                    let by_member = voice(&joined, &joined.pen, &st).await;
                    land(e, "the member's voice on it", &by_member).await;
                    let now = reading(e, &r.group).await;
                    if now.moderators.as_ref().ok() != Some(&seated) {
                        failed.push(format!(
                            "{label}: the lone founder's conferral seats the member: {now:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The room goes on after an unlisted key signed the record and withdrew it:
/// it removes a member by count, a member leaves, and a founder leaves.
async fn the_room_goes_on(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    let (own, c, d, x) = (
        person().await,
        person().await,
        person().await,
        person().await,
    );
    let private = shape == Shape::Private;
    let founders: Vec<&Person> = if private {
        vec![&own]
    } else {
        for p in [&c, &d, &x] {
            land(e, "a person's key record", &p.record).await;
        }
        vec![&w.a, &w.b]
    };
    let (r, v) = found_with_voice(shape, &founders, &w.a.pen.iss, (&x, &x.pen), true).await;
    land_room(e, &r).await;
    let c_head = invite(e, shape, &r, &c, Stay::Joined, FOUNDED + 100, &[]).await;
    invite(e, shape, &r, &d, Stay::Joined, FOUNDED + 200, &[&c]).await;
    invite(e, shape, &r, &x, Stay::Invited, FOUNDED + 300, &[]).await;
    let before = reading(e, &r.group).await;
    let everyone: Vec<&Person> = founders.iter().copied().chain([&c, &d]).collect();
    assert_eq!(before.members.as_ref().ok(), Some(&keys(&everyone)));
    land(e, "the further voice", &v).await;
    let wd = withdrawal(e, &r, &x.pen, WITHDRAWN_UNDER[0]).await;
    let wd = sign(&x, &wd).await;
    land(e, "the withdrawal", &wd).await;
    assert_proven(e, "the withdrawal", &wd).await;
    assert_eq!(reading(e, &r.group).await, before, "{shape:?}: unchanged");

    let head = newest_head(e, &r.group).await;
    let own_head = r.head.as_deref().map(|h| row(h).0);
    let rm = counted_removal(
        &founders[0].pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: shape.kind(),
            group: &r.group,
            member: &d.pen.iss,
            head: &head,
            further_heads: &[],
            effective_at_ms: FOUNDED + 2_000,
            asserted_at_ms: FOUNDED + 2_000,
            voice: own_head
                .as_ref()
                .map_or(RoomVoice::Public, RoomVoice::Private),
        },
        FOUNDED + 2_000,
        &[],
        None,
    )
    .expect("removal");
    let rm = sign(founders[0], &rm).await;
    land(e, "the removal, first voice", &rm).await;
    for p in founders[1..].iter().copied().chain([&c]) {
        land(e, "the removal, a voice", &voice(p, &p.pen, &rm).await).await;
    }
    let left: Vec<&Person> = founders.iter().copied().chain([&c]).collect();
    let now = reading(e, &r.group).await;
    assert_eq!(
        now.members.as_ref().ok(),
        Some(&keys(&left)),
        "{shape:?}: the room removed a member by count: {now:?}"
    );
    leave(e, shape, &r, &c, c_head.as_ref(), FOUNDED + 3_000).await;
    let now = reading(e, &r.group).await;
    assert_eq!(
        now.members.as_ref().ok(),
        Some(&keys(&founders)),
        "{shape:?}: the founders are left: {now:?}"
    );
    let last = *founders.last().unwrap();
    leave(e, shape, &r, last, own_head.as_ref(), FOUNDED + 4_000).await;
    let now = reading(e, &r.group).await;
    assert_eq!(
        now.members.as_ref().ok(),
        Some(&keys(&founders[..founders.len() - 1])),
        "{shape:?}: a founder left, and nobody else: {now:?}"
    );
}

/// A store that already holds an unlisted key's voice and its withdrawal reads
/// the room whole when it is opened again, with no step between.
async fn a_store_opened_again(dsn: &str, shape: Shape) {
    let dir = tempfile::tempdir().expect("tempdir");
    let dsn = if dsn == "sqlite::memory:" {
        format!("sqlite:///{}", dir.path().join("held.db").display())
    } else {
        dsn.to_owned()
    };
    let w = world(&dsn).await;
    let ra = person().await;
    let founders: Vec<&Person> = if shape == Shape::Private {
        vec![&ra]
    } else {
        vec![&w.a, &w.b]
    };
    let by = (&w.other, &w.other.pen);
    let (r, v) = found_with_voice(shape, &founders, &w.a.pen.iss, by, true).await;
    land_room(&w.store, &r).await;
    let d = withdrawal(&w.store, &r, &w.other.pen, WITHDRAWN_UNDER[0]).await;
    let wd = sign(&w.other, &d).await;
    land(&w.store, "the further voice", &v).await;
    land(&w.store, "the withdrawal", &wd).await;
    let again = Engine::with_signer_pre_genesis(w.signer.clone(), &dsn)
        .await
        .expect("the store opens again");
    assert_proven(&again, "the further voice, held", &v).await;
    assert_proven(&again, "the withdrawal, held", &wd).await;
    let now = reading(&again, &r.group).await;
    assert_eq!(
        now.members.as_ref().ok(),
        Some(&keys(&founders)),
        "{shape:?}: the room reads whole: {now:?}"
    );
    if shape != Shape::Family {
        assert_eq!(now.moderators.as_ref().ok(), Some(&keys(&founders)));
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
    // A row over the held room that names this record as its head changes
    // nothing there, and makes nothing wait.
    let d = claim_withdraw(
        &w.other.pen,
        &held.voices[0],
        Some(&r.id().0),
        FOUNDED + 1_000,
    )
    .expect("draft");
    let d = draft_row(
        &w.other.pen.kid,
        &w.other.pen.iss,
        &decode_statement(&held.voices[0]).expect("decodes").sub,
        "withdraws",
        &family_of_dimension(WITHDRAWN_UNDER[0]).expect("a family"),
        &cde::decode(&d.payload).expect("payload"),
    )
    .expect("row");
    land(e, "a row naming the record", &sign(&w.other, &d).await).await;
    assert_eq!(
        reading(e, &held.group).await,
        before,
        "{shape:?}: the held room reads as before beside a row naming the record"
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

/// A founding record states no author (it is counted): the door refuses one
/// that does, by its author or by another founder, and the room is none.
async fn a_founding_record_states_no_author(dsn: &str, shape: Shape) {
    let w = world(dsn).await;
    let e = &w.store;
    let r = found(shape, &[&w.a, &w.b], "").await;
    let rec = decode_statement(&r.voices[0]).expect("decodes");
    let p = with_member(
        rec.payload.clone(),
        "author",
        Value::Text(w.a.pen.iss.clone()),
    )
    .expect("author");
    for by in [&w.b, &w.a] {
        let d = draft_row(
            &by.pen.kid,
            &by.pen.iss,
            &rec.sub,
            &rec.row_type,
            &rec.family,
            &p,
        )
        .expect("draft");
        let got = e.put_edition2_statement(&sign(by, &d).await, None).await;
        assert!(
            got.as_ref()
                .is_err_and(|x| x.to_string().contains("author_column")),
            "{shape:?}: refused: {got:?}"
        );
    }
    let dir = e.federation_directory();
    let gid = group_id32(&r.group).expect("group id");
    let got = concluded_room(dir.as_ref(), &gid).await;
    assert!(
        matches!(got, Err(AskError::NoRoom)),
        "{shape:?}: nothing founds the room: {:?}",
        got.map(|c| c.roster().clone())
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
    private_an_unlisted_voice => an_unlisted_voice, Shape::Private;
    private_a_listed_founders_withdrawal_of_another_family => a_listed_founders_withdrawal_of_another_family, Shape::Private;
    private_a_founder_signs_from_a_second_device => a_founder_signs_from_a_second_device, Shape::Private;
    private_a_record_no_member_voiced => a_record_no_member_voiced, Shape::Private;
    private_a_withdrawal_under_the_records_own_family => a_withdrawal_under_the_records_own_family, Shape::Private;
    private_a_lone_founder_moderates => a_lone_founder_moderates, Shape::Private;
    private_a_member_confers_no_duty => a_member_confers_no_duty, Shape::Private;
    private_an_outsider_confers_no_duty => an_outsider_confers_no_duty, Shape::Private;
    private_the_room_goes_on => the_room_goes_on, Shape::Private;
    private_a_store_opened_again => a_store_opened_again, Shape::Private;
    community_an_unlisted_voice => an_unlisted_voice, Shape::Community;
    community_a_listed_founders_withdrawal_of_another_family => a_listed_founders_withdrawal_of_another_family, Shape::Community;
    community_a_founder_signs_from_a_second_device => a_founder_signs_from_a_second_device, Shape::Community;
    community_a_founding_record_states_no_author => a_founding_record_states_no_author, Shape::Community;
    family_a_founding_record_states_no_author => a_founding_record_states_no_author, Shape::Family;
    community_a_record_no_member_voiced => a_record_no_member_voiced, Shape::Community;
    community_a_withdrawal_under_the_records_own_family => a_withdrawal_under_the_records_own_family, Shape::Community;
    community_members_withdraw_a_lone_founders_record => members_withdraw_a_lone_founders_record, Shape::Community;
    community_a_lone_founder_moderates => a_lone_founder_moderates, Shape::Community;
    community_a_member_confers_no_duty => a_member_confers_no_duty, Shape::Community;
    community_an_outsider_confers_no_duty => an_outsider_confers_no_duty, Shape::Community;
    community_the_room_goes_on => the_room_goes_on, Shape::Community;
    community_a_store_opened_again => a_store_opened_again, Shape::Community;
    family_an_unlisted_voice => an_unlisted_voice, Shape::Family;
    family_a_listed_founders_withdrawal_of_another_family => a_listed_founders_withdrawal_of_another_family, Shape::Family;
    family_a_founder_signs_from_a_second_device => a_founder_signs_from_a_second_device, Shape::Family;
    family_a_record_no_member_voiced => a_record_no_member_voiced, Shape::Family;
    family_a_withdrawal_under_the_records_own_family => a_withdrawal_under_the_records_own_family, Shape::Family;
    family_the_room_goes_on => the_room_goes_on, Shape::Family;
    family_a_store_opened_again => a_store_opened_again, Shape::Family;
}
