//! Shared world for the unheld-past reading tests (`ask::seats`): every row is
//! made by a producer, signed by a person's own key and put through the
//! statement door. Where no producer exists, the row is drafted from a
//! producer's draft with `redraft` (its payload members edited, signed by the
//! same helper) and the test says so.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are fresh
//! random keys each run.
#![allow(dead_code)]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{window_held, window_landing, Landing, VoteState, WindowAt};
use ciris_persist::ask::produce::{
    found_room, further_voice, key_record, occurrence, BindingScope, Change, Founder, Founding,
    GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::seats::{concluded_room, group_id32, group_text, person_keys, AskError};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

pub const T0: u64 = 1_700_000_000_000;
pub const DAY_MS: u64 = 86_400_000;
pub const NOBODY: [u8; 32] = [0xA1; 32];

pub fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub struct Person {
    pub engine: Engine,
    pub pen: Pen,
    pub record: Vec<u8>,
    pub key: ciris_crypto::composite::CompositePublicKey,
}

pub async fn person(dsn: &str) -> Person {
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

pub async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// Put `st` and require the door to keep it; `step` names the step in the
/// failure message.
pub async fn put(e: &Engine, st: &[u8], step: &str) -> RowId {
    if let Err(err) = e.put_edition2_statement(st, None).await {
        panic!("{step}: the door refused the row: {err:?}");
    }
    RowId::of_statement(st).expect("row id")
}

/// The door's own answer to `st`.
pub async fn door(
    e: &Engine,
    st: &[u8],
) -> Result<
    ciris_persist::federation::edition2::ingest::StatementOutcome,
    ciris_persist::federation::Error,
> {
    e.put_edition2_statement(st, None).await
}

/// Every held statement of the row `st` states reads `Proven`: the signer's
/// own `key:record` (or the row) is proven, so a later drop is not for that
/// reason.
pub async fn assert_proven(e: &Engine, st: &[u8], step: &str) {
    let id = RowId::of_statement(st).expect("row id");
    let readings = e
        .voice_readings(&id.0)
        .await
        .unwrap_or_else(|err| panic!("{step}: voice readings: {err:?}"));
    assert!(!readings.is_empty(), "{step}: the row is not held");
    for (_, r) in &readings {
        assert!(
            matches!(r, ciris_persist::ask::admit::VoiceReading::Proven),
            "{step}: the row does not read proven: {r:?}"
        );
    }
}

/// The first records `p` signs of its own key as the key of two fresh rooms. Anybody can make
/// them: which of the two founds a list of the key, no reading outside those rooms can say.
pub async fn records_for_two_rooms(p: &Person) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for nonce in [[21u8; 32], [22; 32]] {
        let room = group_text(&fresh());
        let kid = &p.pen.kid;
        let commitment =
            ciris_verify_core::edition2::room::seat_commitment(&room, kid, &p.pen.iss, &nonce)
                .expect("commitment");
        let d = key_record(&KeyRecord {
            key: &p.key,
            identity_types: &["user"],
            asserted_at_ms: 900,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: &room,
                kind: GroupKind::Community,
                kem_xwing_pubkey: &[0x42; 1216],
                seat_commitment: &commitment,
                voice: None,
            }),
            issuer: None,
        });
        out.push(sign(p, &d.expect("a room key's record")).await);
    }
    out
}

// ----------------------------------------------------------- redrafting

fn is_text(v: &Value, s: &str) -> bool {
    matches!(v, Value::Text(t) if t == s)
}

/// `d`'s payload members, edited by `edit`, drafted again for `pen`. Used
/// where no producer states the shape; the row is signed by the same helper.
pub fn redraft(
    pen: &Pen,
    d: &Draft,
    sub: &str,
    row_type: &str,
    family: &str,
    edit: impl FnOnce(&mut Vec<(Value, Value)>),
) -> Draft {
    let Value::Map(mut m) = cde::decode(&d.payload).expect("payload decodes") else {
        panic!("payload is a map");
    };
    edit(&mut m);
    draft_row(&pen.kid, &pen.iss, sub, row_type, family, &sorted_map(m)).expect("redraft")
}

/// As [`redraft`], with the drafter's refusal returned as its text.
pub fn try_redraft(
    pen: &Pen,
    d: &Draft,
    sub: &str,
    row_type: &str,
    family: &str,
    edit: impl FnOnce(&mut Vec<(Value, Value)>),
) -> Result<Draft, String> {
    let Value::Map(mut m) = cde::decode(&d.payload).expect("payload decodes") else {
        panic!("payload is a map");
    };
    edit(&mut m);
    draft_row(&pen.kid, &pen.iss, sub, row_type, family, &sorted_map(m))
        .map_err(|e| format!("{e:?}"))
}

/// A row of a family that names a head cannot be drafted without it: the
/// drafter refuses, so no such row reaches a store through a producer or the
/// door.
pub fn assert_head_required(r: Result<Draft, String>, what: &str) {
    match r {
        Err(e) => assert!(e.contains("refs.head is required"), "{what}: {e}"),
        Ok(_) => panic!("{what}: a row with no head was drafted"),
    }
}

pub fn set_member(m: &mut Vec<(Value, Value)>, name: &str, v: Value) {
    m.retain(|(k, _)| !is_text(k, name));
    m.push((Value::Text(name.to_owned()), v));
}

/// Remove `refs.<role>`; drop `refs` where nothing is left.
pub fn without_ref(m: &mut Vec<(Value, Value)>, role: &str) {
    for (k, v) in m.iter_mut() {
        if is_text(k, "refs") {
            if let Value::Map(r) = v {
                r.retain(|(rk, _)| !is_text(rk, role));
            }
        }
    }
    m.retain(|(k, v)| !(is_text(k, "refs") && matches!(v, Value::Map(r) if r.is_empty())));
}

/// Add `refs.<role> = value`.
pub fn with_ref(m: &mut Vec<(Value, Value)>, role: &str, value: Value) {
    for (k, v) in m.iter_mut() {
        if is_text(k, "refs") {
            if let Value::Map(r) = v {
                r.retain(|(rk, _)| !is_text(rk, role));
                r.push((Value::Text(role.to_owned()), value));
                return;
            }
        }
    }
    m.push((
        Value::Text("refs".into()),
        sorted_map(vec![(Value::Text(role.to_owned()), value)]),
    ));
}

pub fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

// ------------------------------------------------------------ the worlds

pub struct RosterWorld {
    pub prop_st: Vec<u8>,
    pub a: Person,
    pub b: Person,
    pub d2: Person,
    pub prop: RowId,
    /// D1's `key:record` (issued by P) and P's add of D1.
    pub b_record: Vec<u8>,
    pub d1_add: RowId,
    pub d2_record: Vec<u8>,
}

fn issued<'a>(p: &'a Person, dev: &'a Person) -> KeyRecord<'a> {
    KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    }
}

/// `p`'s occurrence of `dev` at the self roster, headed at `head`.
pub fn add_at<'a>(p: &'a Person, head: &'a RowId, dev: &'a Person, at: u64) -> Occurrence<'a> {
    Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &dev.pen.iss,
        device_class: "phone",
        asserted_at_ms: at,
        valid_until_ms: None,
        hardware_attestation: None,
        encryption_pubkeys: None,
        transport: None,
        dial_hints: &[],
        head: &head.0,
        further_heads: &[],
        cites: &[],
        room_binding_xwing_pubkey: None,
        for_key_id: None,
        at: BindingScope::SelfScope,
    }
}

/// P (`a`) with D1 (`b`) seated and a proposal to add D2 (`d2`) held.
pub async fn roster_world(dsn: &str) -> RosterWorld {
    let a = person(dsn).await;
    put(&a.engine, &a.record, "P's key record").await;
    let (b, d2) = (person(dsn).await, person(dsn).await);
    let now = u64::try_from(now_ms()).unwrap();
    let head = RowId::of_statement(&a.record).unwrap();
    let rec1 = sign(&b, &key_record(&issued(&a, &b)).unwrap()).await;
    put(&a.engine, &rec1, "D1's key record").await;
    let d1_add_st = sign(
        &a,
        &occurrence(&a.pen, &add_at(&a, &head, &b, 2_000)).unwrap(),
    )
    .await;
    let d1_voice = sign(&b, &further_voice(&d1_add_st, &b.pen).unwrap()).await;
    let d1_add = put(&a.engine, &d1_add_st, "P's add of D1").await;
    put(&a.engine, &d1_voice, "D1's voice on its add").await;
    let rec2 = sign(&d2, &key_record(&issued(&a, &d2)).unwrap()).await;
    put(&a.engine, &rec2, "D2's key record").await;
    let prop_st = sign(
        &a,
        &occurrence(&a.pen, &add_at(&a, &d1_add, &d2, now)).unwrap(),
    )
    .await;
    let d2_voice = sign(&d2, &further_voice(&prop_st, &d2.pen).unwrap()).await;
    let prop = put(&a.engine, &prop_st, "P's add of D2").await;
    put(&a.engine, &d2_voice, "D2's voice on its add").await;
    RosterWorld {
        prop_st,
        a,
        b,
        d2,
        prop,
        b_record: rec1,
        d1_add,
        d2_record: rec2,
    }
}

impl RosterWorld {
    /// A vote draft on `proposal`, signed by `who` (drafted, not yet held).
    pub async fn vote(&self, who: &Person, state: VoteState, proposal: &RowId) -> Vec<u8> {
        use ciris_persist::ask::moderation::roster_vote;
        let dir = self.a.engine.federation_directory();
        let at = u64::try_from(now_ms()).unwrap() + 1_000;
        let d = roster_vote(
            dir.as_ref(),
            &who.pen,
            state,
            &self.a.pen.iss,
            &proposal.0,
            &self.a.pen.iss,
            None,
            at,
        )
        .await
        .expect("vote draft");
        sign(who, &d).await
    }
}

/// P with D1 (the roster world), a public room of three, and a key X with its
/// own record and no seat in either.
pub struct World {
    pub p: RosterWorld,
    pub ra: Person,
    pub rb: Person,
    pub rc: Person,
    pub x: Person,
    pub group: String,
    pub head: RowId,
    pub founding: Draft,
    pub founding_st: Vec<u8>,
}

pub async fn world(dsn: &str) -> World {
    world_with(dsn, true).await
}

/// `x_first`: X's own `key:record` is held before X's rows (otherwise the
/// test puts it after the row).
pub async fn world_with(dsn: &str, x_first: bool) -> World {
    let p = roster_world(dsn).await;
    let (ra, rb, rc, x) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    for (q, step) in [
        (&ra, "member a's key record"),
        (&rb, "member b's key record"),
        (&rc, "member c's key record"),
    ] {
        put(&p.a.engine, &q.record, step).await;
    }
    if x_first {
        put(&p.a.engine, &x.record, "X's own key record").await;
        assert_proven(&p.a.engine, &x.record, "X's own key record").await;
    }
    let founders = [&ra, &rb, &rc].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let holder = [ra.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
    let founded = found_room(
        &ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "stood-behind",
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
    let fa = sign(&ra, &founded.draft).await;
    let fb = sign(&rb, &further_voice(&fa, &rb.pen).unwrap()).await;
    let fc = sign(&rc, &further_voice(&fa, &rc.pen).unwrap()).await;
    let head = put(&p.a.engine, &fa, "the room's founding").await;
    put(&p.a.engine, &fb, "b's founding voice").await;
    put(&p.a.engine, &fc, "c's founding voice").await;
    World {
        p,
        ra,
        rb,
        rc,
        x,
        group: founded.group,
        head,
        founding: founded.draft,
        founding_st: fa,
    }
}

impl World {
    pub fn engine(&self) -> &Engine {
        &self.p.a.engine
    }
    pub async fn room(&self) -> Result<BTreeSet<String>, AskError> {
        let dir = self.p.a.engine.federation_directory();
        let gid = group_id32(&self.group).expect("group id");
        Ok(concluded_room(dir.as_ref(), &gid).await?.roster().clone())
    }
    pub async fn keys(&self) -> Result<BTreeSet<String>, AskError> {
        let dir = self.p.a.engine.federation_directory();
        person_keys(dir.as_ref(), &self.p.a.pen.iss).await
    }
    pub fn act(&self, at: u64) -> ciris_persist::ask::moderation::RoomAct<'_> {
        ciris_persist::ask::moderation::RoomAct {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }
    pub async fn put(&self, st: &[u8], step: &str) -> RowId {
        put(&self.p.a.engine, st, step).await
    }
    /// Both readings, as they stand.
    pub async fn both(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        (
            self.room().await.expect("the room reads"),
            self.keys().await.expect("the person reads"),
        )
    }
    /// `by` and `others` take `joiner` in, over `heads`; the widening.
    pub async fn invites(
        &self,
        by: &Person,
        others: &[&Person],
        joiner: &Person,
        heads: &[RowId],
        at: u64,
    ) -> RowId {
        self.invites_by_a_key(by, others, joiner, &[], heads, at)
            .await
    }
    /// The same for a joiner who accepts by a key other than their first; `entries` are its
    /// places on their list.
    pub async fn invites_by_a_key(
        &self,
        by: &Person,
        others: &[&Person],
        joiner: &Person,
        entries: &[[u8; 32]],
        heads: &[RowId],
        at: u64,
    ) -> RowId {
        use ciris_persist::ask::produce::{
            accept_invitation, counted_widening, propose_member, Proposal, VoiceEntries,
        };
        let (kind, voice) = (GroupKind::Community, RoomVoice::Public);
        let voice_entries = match entries {
            [] => VoiceEntries::NoneCited,
            places => VoiceEntries::Cite(places),
        };
        let proposal = Proposal {
            kind,
            group: &self.group,
            head: &heads[0].0,
            role: None,
            asserted_at_ms: at,
            expires_at_ms: at + DAY_MS,
            voice,
            voice_entries,
        };
        let d = propose_member(&by.pen, &joiner.pen.iss, &proposal).expect("a proposal");
        let proposal = self.put(&sign(by, &d).await, "a proposal").await;
        let (group, to) = (&self.group, &proposal.0);
        let d = accept_invitation(&joiner.pen, kind, group, to, None, &voice, &[], at + 10);
        let accepted = sign(joiner, &d.expect("an acceptance")).await;
        let accepted = self.put(&accepted, "an acceptance").await;
        let further: Vec<[u8; 32]> = heads[1..].iter().map(|h| h.0).collect();
        let change = Change {
            voice_entries,
            kind,
            group,
            member: &joiner.pen.iss,
            head: &heads[0].0,
            further_heads: &further,
            effective_at_ms: at + 20,
            asserted_at_ms: at + 20,
            voice,
        };
        let d = counted_widening(&by.pen, &change, &accepted.0, None, at + 20);
        let st = sign(by, &d.expect("a widening")).await;
        let row = self.put(&st, "a widening").await;
        for o in others {
            let more = sign(o, &further_voice(&st, &o.pen).expect("voice")).await;
            self.put(&more, "another voice of it").await;
        }
        row
    }
    /// A removal of `member` counted over the room's head, voiced by `ra` and `rc`.
    pub async fn removal_of(&self, member: &Person, at: u64) -> (Vec<u8>, Vec<u8>) {
        use ciris_persist::ask::produce::counted_removal;
        let change = Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &self.group,
            member: &member.pen.iss,
            head: &self.head.0,
            further_heads: &[],
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: RoomVoice::Public,
        };
        let rm = sign(
            &self.ra,
            &counted_removal(&self.ra.pen, &change, at, &[], None).unwrap(),
        )
        .await;
        let rm_c = sign(&self.rc, &further_voice(&rm, &self.rc.pen).unwrap()).await;
        (rm, rm_c)
    }
}

/// A `window:held` row naming `target`.
pub fn held_naming(w: &World, who: &Person, target: &[u8; 32]) -> Draft {
    use ciris_persist::federation::edition2::emit::family_of_dimension;
    use ciris_verify_core::edition2::row_ref;
    let dimension = "window:held:v1";
    let members = vec![
        (t("author"), t(&who.pen.iss)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(T0)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(&w.group)),
        (t("refs"), sorted_map(vec![(t("target"), row_ref(target))])),
    ];
    draft_row(
        &who.pen.kid,
        &who.pen.iss,
        &who.pen.iss,
        "scores",
        &family_of_dimension(dimension).expect("family"),
        &sorted_map(members),
    )
    .expect("draft")
}

pub fn at_self() -> WindowAt<'static> {
    WindowAt {
        cohort_scope: "self",
        group: None,
    }
}

/// X's `window:held` and its landing a day and an hour later over `opener`.
pub async fn held_and_landed(who: &Person, opener: &RowId, at: u64) -> (Vec<u8>, Vec<u8>) {
    let held = sign(
        who,
        &window_held(&who.pen, &at_self(), &opener.0, at).unwrap(),
    )
    .await;
    let held_id = RowId::of_statement(&held).unwrap();
    let landed = sign(
        who,
        &window_landing(
            &who.pen,
            &at_self(),
            Landing::Landed,
            &opener.0,
            &held_id.0,
            &[],
            at + DAY_MS + 3_600_000,
        )
        .unwrap(),
    )
    .await;
    (held, landed)
}

/// Run `$body(dsn)` on a 256 MiB thread with 64 MiB tokio worker stacks.
/// The default 2 MiB test thread overflows in debug builds where ML-DSA
/// frames are large (macOS frames are larger still: CI v63.2.0 tag run).
macro_rules! on_a_big_stack {
    ($body:ident, $dsn:expr) => {{
        let dsn: String = $dsn;
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(move || {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_stack_size(64 << 20)
                    .build()
                    .expect("runtime")
                    .block_on($body(&dsn));
            })
            .expect("thread")
            .join()
            .expect("the test body");
    }};
}

#[allow(unused_macros)]
macro_rules! both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[test]
        fn $sq() {
            on_a_big_stack!($body, "sqlite::memory:".to_string());
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $pg() {
            let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            on_a_big_stack!($body, dsn);
        }
    };
    ($sq:ident, $pg:ident, $body:ident, ignore = $why:literal) => {
        #[ignore = $why]
        #[test]
        fn $sq() {
            on_a_big_stack!($body, "sqlite::memory:".to_string());
        }

        #[cfg(feature = "postgres")]
        #[ignore = $why]
        #[test]
        fn $pg() {
            let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            on_a_big_stack!($body, dsn);
        }
    };
}

/// [`both!`], on a Postgres database of its own, for a scene that copies all that its store holds, or
/// moves the clock. The file has `mod fresh_pg`.
#[allow(unused_macros)]
macro_rules! both_alone {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[test]
        fn $sq() {
            on_a_big_stack!($body, "sqlite::memory:".to_string());
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $pg() {
            async fn alone(_: &str) {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    return eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                };
                $body(&dsn).await;
                fresh_pg::drop_pg(&base, &name).await;
            }
            on_a_big_stack!(alone, String::new());
        }
    };
}

// ------------------------------------------------- shapes with no producer

/// Set `refs.also.cites` to `ids`.
pub fn with_also_cites(m: &mut Vec<(Value, Value)>, ids: &[[u8; 32]]) {
    use ciris_verify_core::edition2::row_ref;
    let mut cites: Vec<Value> = ids.iter().map(row_ref).collect();
    cites.sort_by_key(cde::encode);
    let cites = Value::Array(cites);
    if !m.iter().any(|(k, _)| is_text(k, "refs")) {
        m.push((t("refs"), Value::Map(vec![])));
    }
    for (k, v) in m.iter_mut() {
        if !is_text(k, "refs") {
            continue;
        }
        let Value::Map(refs) = v else { continue };
        if !refs.iter().any(|(rk, _)| is_text(rk, "also")) {
            refs.push((t("also"), Value::Map(vec![])));
        }
        for (rk, rv) in refs.iter_mut() {
            if is_text(rk, "also") {
                if let Value::Map(also) = rv {
                    also.retain(|(ak, _)| !is_text(ak, "cites"));
                    also.push((t("cites"), cites.clone()));
                }
            }
        }
    }
}

/// `who`'s duty conferral of the room with TWO scope tokens (a row the crate
/// cannot present as one seat): the conferral producer's draft with its
/// `scope` set widened, signed by `who`.
pub async fn two_scope_delegation(w: &World, who: &Person) -> Vec<u8> {
    use ciris_persist::ask::produce::{duty_conferral, DutyConferral};
    let d = duty_conferral(
        &who.pen,
        &DutyConferral {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            delegate: &who.pen.iss,
            duty: "moderate",
            valid_until_ms: None,
            room: &w.group,
            head: &w.head.0,
            asserted_at_ms: T0,
        },
    )
    .expect("the conferral drafts");
    let d = redraft(
        &who.pen,
        &d,
        &who.pen.iss,
        "delegates_to",
        ciris_persist::federation::edition2::emit::DELEGATES_TO_FAMILY,
        |m| set_member(m, "scope", Value::Array(vec![t("moderate"), t("review")])),
    );
    sign(who, &d).await
}

/// An `act:ack` row of `who` over `acts` at the room (no producer states a
/// receipt over several acts): the members of a single-act receipt, the acts
/// under `refs.also.ack`.
pub async fn ack_over(w: &World, who: &Person, acts: &[[u8; 32]]) -> Vec<u8> {
    ack_as(w, who, who, acts, T0).await
}

/// The same by the key of `who` in the name of `whom`, at `at`.
pub async fn ack_as(w: &World, who: &Person, whom: &Person, acts: &[[u8; 32]], at: u64) -> Vec<u8> {
    use ciris_persist::federation::edition2::emit::family_of_dimension;
    use ciris_verify_core::edition2::row_ref;
    let dimension = "act:ack:v1";
    let mut set: Vec<Value> = acts.iter().map(row_ref).collect();
    set.sort_by_key(cde::encode);
    let members = vec![
        (t("author"), t(&whom.pen.iss)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(&w.group)),
        (
            t("refs"),
            sorted_map(vec![(
                t("also"),
                sorted_map(vec![(t("ack"), Value::Array(set))]),
            )]),
        ),
    ];
    let d = draft_row(
        &who.pen.kid,
        &whom.pen.iss,
        &whom.pen.iss,
        "scores",
        &family_of_dimension(dimension).expect("family"),
        &sorted_map(members),
    )
    .expect("the receipt drafts");
    sign(who, &d).await
}
