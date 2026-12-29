//! A counted room row names the places of the voices' room keys
//! (`refs.also.cites`), so a second device's vote counts: a private room of
//! four where three must agree and a second device's vote is the third.
//! Every row is made by a producer, signed by a person's own key and put
//! through the statement door; every answer is the crate's.
//!
//! Postgres runs on a database of its own when `CIRIS_PERSIST_TEST_PG_URL` is
//! set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, content_row, counted_removal, counted_widening, counted_withdraw,
    dissolve_room, duty_conferral, evict_device, found_room, further_voice, key_record, occurrence,
    propose_member, resign, roster_version, BindingScope, Change, ContentFacts, DutyConferral,
    Eviction, Founder, Founding, GrantPlacement, GroupKind, KeyRecord, Occurrence, OccurrenceKind,
    Pen, Proposal, RecordChange, ResignRefs, RoomKeyFacts, RoomVoice, RosterMember, VoiceEntries,
};
use ciris_persist::ask::seats::{
    concluded_room, counted_cites, group_id32, pending_of, restart_pending, roster_heads, AskError,
    RestartError,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::collections::BTreeSet;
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "counted-entries").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("counted-entries-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("counted-entries".into()),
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

async fn put(e: &Engine, st: &[u8], step: &str) -> RowId {
    if let Err(err) = e.put_edition2_statement(st, None).await {
        panic!("{step}: the door refused the row: {err:?}");
    }
    RowId::of_statement(st).expect("row id")
}

/// `p`'s room key record for `group`, a voice of the person `person`; a
/// further key of an existing voice names that voice in `voice`.
async fn room_key(
    p: &Person,
    group: &str,
    person: &str,
    nonce: u8,
    at: u64,
    voice: Option<&str>,
) -> (Vec<u8>, RowId) {
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, person, &[nonce; 32])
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
            voice,
        }),
        issuer: None,
    })
    .expect("room key record");
    let st = sign(p, &rec).await;
    let id = RowId::of_statement(&st).unwrap();
    (st, id)
}

/// The occurrence adding `dev` to B's key list: over the list's newest place
/// `head`, citing the key's record `rec`; signed by B, by every key already on
/// B's list in `others` (as the voice B: their own key, `iss` = B) and by `dev`
/// itself (the key being added). Returns the statements and the row's id.
async fn add_key(
    b: &Person,
    others: &[&Person],
    dev: &Person,
    group: &str,
    head: &RowId,
    rec: &RowId,
    at: u64,
) -> (Vec<Vec<u8>>, RowId) {
    let occ = occurrence(
        &b.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &b.pen.iss,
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
            cites: &[rec.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(group),
        },
    )
    .expect("occurrence draft");
    let by_voice = sign(b, &occ).await;
    let id = RowId::of_statement(&by_voice).unwrap();
    let mut out = vec![by_voice.clone()];
    for o in others {
        let as_voice = Pen {
            kid: o.pen.kid,
            iss: b.pen.iss.clone(),
        };
        out.push(sign(o, &further_voice(&by_voice, &as_voice).expect("voice")).await);
    }
    out.push(sign(dev, &further_voice(&by_voice, &dev.pen).expect("voice")).await);
    (out, id)
}

/// A private room of five voices A, B, C, D, E (each admitted in turn); B has
/// `devices` further room keys (B2, B3). Removing D takes three of the four
/// voices left, so a second device's vote is the one that decides.
struct Room {
    a: Person,
    b: Person,
    c: Person,
    d: Person,
    e: Person,
    b2: Person,
    b3: Person,
    group: String,
    head_a: RowId,
    /// The roster's newest row (E's widening).
    tip: RowId,
    /// Everything but B2's rows, in the order that makes the room.
    base: Vec<Vec<u8>>,
    /// B's further keys' rows: each key's record and the statements of the
    /// occurrence adding it, in order.
    second_device: Vec<Vec<u8>>,
    /// The places of B's key list after its first key: each further key's
    /// record and the occurrence adding it (ids), in order.
    b_entries: Vec<RowId>,
    /// B's own key record (the first place of its list).
    head_b: RowId,
    /// The person B's room keys are seated for.
    pb_iss: String,
    /// The person of A's room key.
    pa: Person,
}

async fn room(dsn: &str, devices: usize) -> Room {
    let (a, b, c, d, e, b2, b3) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    let (pa, pb, pc, pd, pe) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[a.pen.iss.as_str()],
        1000,
        &nonce,
    );
    let mut base: Vec<Vec<u8>> = [&pa, &pb, &pc, &pd, &pe]
        .iter()
        .map(|p| p.record.clone())
        .collect();
    let (rec_a, head_a) = room_key(&a, &group, &pa.pen.iss, 5, 900, None).await;
    let (rec_b, head_b) = room_key(&b, &group, &pb.pen.iss, 6, 1100, None).await;
    let (rec_c, head_c) = room_key(&c, &group, &pc.pen.iss, 7, 1100, None).await;
    let (rec_d, head_d) = room_key(&d, &group, &pd.pen.iss, 8, 1100, None).await;
    let (rec_e, head_e) = room_key(&e, &group, &pe.pen.iss, 11, 1100, None).await;
    base.extend([rec_a, rec_b, rec_c, rec_d, rec_e]);
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[head_a.0],
            voice: Some(&head_a.0),
        },
    )
    .expect("private found_room");
    let fst = sign(&a, &f.draft).await;
    let mut prev = RowId::of_statement(&fst).unwrap();
    base.push(fst);
    // B, C, D and E join in turn; each widening is voiced by the members the
    // roster at its head needs (a majority).
    let joins: [(&Person, &RowId, Vec<&Person>); 4] = [
        (&b, &head_b, vec![]),
        (&c, &head_c, vec![&b]),
        (&d, &head_d, vec![&b]),
        (&e, &head_e, vec![&b, &c]),
    ];
    for (i, (x, head_x, voters)) in joins.into_iter().enumerate() {
        let at = 1_200 + 100 * u64::try_from(i).unwrap();
        let prop = propose_member(
            &a.pen,
            &x.pen.iss,
            &Proposal {
                voice_entries: VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &group,
                head: &prev.0,
                role: None,
                asserted_at_ms: at,
                expires_at_ms: 9_000_000,
                voice: RoomVoice::Private(&head_a.0),
            },
        )
        .expect("proposal");
        let prop_st = sign(&a, &prop).await;
        let prop_row = RowId::of_statement(&prop_st).unwrap();
        let acc = accept_invitation(
            &x.pen,
            GroupKind::Community,
            &group,
            &prop_row.0,
            None,
            &RoomVoice::Private(&head_x.0),
            at + 10,
        )
        .expect("acceptance");
        let acc_st = sign(x, &acc).await;
        let acc_row = RowId::of_statement(&acc_st).unwrap();
        let wid = counted_widening(
            &a.pen,
            &Change {
                voice_entries: VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &group,
                member: &x.pen.iss,
                head: &prev.0,
                further_heads: &[],
                effective_at_ms: at + 20,
                asserted_at_ms: at + 20,
                voice: RoomVoice::Private(&head_a.0),
            },
            &acc_row.0,
            None,
            at + 20,
        )
        .expect("widening");
        let wid_st = sign(&a, &wid).await;
        let wid_row = RowId::of_statement(&wid_st).unwrap();
        let mut more = Vec::new();
        for v in voters {
            more.push(sign(v, &further_voice(&wid_st, &v.pen).expect("voice")).await);
        }
        base.extend([prop_st, acc_st, wid_st]);
        base.extend(more);
        prev = wid_row;
    }
    let mut second_device = Vec::new();
    let mut b_entries: Vec<RowId> = Vec::new();
    let mut prev_entry = head_b;
    let mut listed: Vec<&Person> = Vec::new();
    for (i, dev) in [&b2, &b3].into_iter().take(devices).enumerate() {
        let n = u8::try_from(i).unwrap();
        let at = 2_000 + 200 * u64::from(n);
        let (rec, rec_row) = room_key(dev, &group, &pb.pen.iss, 9 + n, at, Some(&b.pen.iss)).await;
        let (statements, occ_row) =
            add_key(&b, &listed, dev, &group, &prev_entry, &rec_row, at + 100).await;
        second_device.push(rec);
        second_device.extend(statements);
        b_entries.extend([rec_row, occ_row]);
        prev_entry = occ_row;
        listed.push(dev);
    }
    Room {
        a,
        b,
        c,
        d,
        e,
        b2,
        b3,
        group,
        head_a,
        tip: prev,
        base,
        second_device,
        b_entries,
        head_b,
        pb_iss: pb.pen.iss.clone(),
        pa,
    }
}

impl Room {
    fn expected_after_removal(&self) -> BTreeSet<String> {
        [&self.a, &self.b, &self.c, &self.e]
            .iter()
            .map(|p| p.pen.iss.clone())
            .collect()
    }

    /// The removal of D over the roster's tip, voiced by A, C and a third
    /// voice (`third`: B's second key, or B itself), naming `entries`.
    async fn removal(&self, entries: VoiceEntries<'_>, third: &Person) -> (Vec<u8>, Vec<Vec<u8>>) {
        let change = Change {
            voice_entries: entries,
            kind: GroupKind::Community,
            group: &self.group,
            member: &self.d.pen.iss,
            head: &self.tip.0,
            further_heads: &[],
            effective_at_ms: 5_000,
            asserted_at_ms: 5_000,
            voice: RoomVoice::Private(&self.head_a.0),
        };
        let rm = sign(
            &self.a,
            &counted_removal(&self.a.pen, &change, 5_000, &[], None).expect("removal"),
        )
        .await;
        let mut voices = Vec::new();
        for v in [&self.c, third] {
            voices.push(sign(v, &further_voice(&rm, &v.pen).expect("voice")).await);
        }
        (rm, voices)
    }

    /// The entries a drafter names over the roster's heads, whatever they are.
    async fn cites_any(&self, store: &Engine) -> Vec<[u8; 32]> {
        let dir = store.federation_directory();
        let gid = group_id32(&self.group).unwrap();
        let heads = roster_heads(dir.as_ref(), &gid)
            .await
            .expect("step: the roster heads read");
        counted_cites(dir.as_ref(), &gid, &heads.heads)
            .await
            .expect("step: the entries read")
            .cites
            .into_iter()
            .map(|r| r.0)
            .collect()
    }

    /// The entries a drafter names, from a store that holds the room.
    async fn cites(&self, store: &Engine) -> Vec<[u8; 32]> {
        let dir = store.federation_directory();
        let gid = group_id32(&self.group).unwrap();
        let heads = roster_heads(dir.as_ref(), &gid)
            .await
            .expect("step: the roster heads read");
        assert_eq!(heads.heads, vec![self.tip], "the roster has one tip");
        counted_cites(dir.as_ref(), &gid, &heads.heads)
            .await
            .expect("step: the entries read")
            .cites
            .into_iter()
            .map(|r| r.0)
            .collect()
    }
}

async fn put_all(e: &Engine, rows: &[Vec<u8>], step: &str) {
    for st in rows {
        put(e, st, step).await;
    }
}

async fn roster_of(e: &Engine, group: &str) -> Result<BTreeSet<String>, AskError> {
    let dir = e.federation_directory();
    let gid = group_id32(group).expect("group id");
    Ok(concluded_room(dir.as_ref(), &gid).await?.roster().clone())
}

fn permutations() -> Vec<[usize; 3]> {
    vec![
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ]
}

/// A reader fed the room, then the three groups of rows in `order`: B2's
/// rows, the removal's first statement, the two further voices.
async fn arrive(w: &Room, dsn: &str, groups: &[Vec<Vec<u8>>; 3], order: [usize; 3]) -> Engine {
    let reader = person(dsn).await.engine;
    put_all(&reader, &w.base, "the room's rows reach the reader").await;
    for i in order {
        put_all(&reader, &groups[i], "the removal's rows reach the reader").await;
    }
    reader
}

async fn named_in_every_order(dsn: &str) {
    for order in permutations() {
        let w = room(dsn, 1).await;
        let store = &w.a.engine;
        put_all(store, &w.base, "step 1: the room").await;
        put_all(store, &w.second_device, "step 2: B's second key").await;
        assert_eq!(
            keys_of_b(&w, store).await.len(),
            2,
            "set-up: B has two keys"
        );
        assert_eq!(
            roster_of(store, &w.group)
                .await
                .expect("step 3: the room reads")
                .len(),
            5,
            "the room has five voices"
        );
        let cites = w.cites(store).await;
        let (rm, voices) = w.removal(VoiceEntries::Cite(&cites), &w.b2).await;
        let groups = [w.second_device.clone(), vec![rm], voices];
        let reader = arrive(&w, dsn, &groups, order).await;
        assert_eq!(
            roster_of(&reader, &w.group)
                .await
                .unwrap_or_else(|e| panic!("order {order:?}: the room reads: {e:?}")),
            w.expected_after_removal(),
            "order {order:?}: a removal that names its voices' key list entries lands over a second device's vote"
        );
    }
}

/// CC is still deciding this case: the answer is printed, not asserted.
async fn not_named_prints(dsn: &str) {
    let w = room(dsn, 1).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's second key").await;
    let (rm, voices) = w.removal(VoiceEntries::NoneCited, &w.b2).await;
    put(store, &rm, "step 3: the removal").await;
    put_all(store, &voices, "step 4: the further voices").await;
    println!(
        "test unnamed answer, one added key: D removed = {:?} ok",
        roster_of(store, &w.group)
            .await
            .map(|r| !r.contains(&w.d.pen.iss))
    );
}

/// Everyone has one device: the removal reads as it does when it names none.
async fn one_device_reads_as_before(dsn: &str) {
    for named in [false, true] {
        let w = room(dsn, 0).await;
        let store = &w.a.engine;
        put_all(store, &w.base, "step 1: the room").await;
        let cites = w.cites(store).await;
        println!("one device, entries named: {} row(s)", cites.len());
        let entries = if named {
            VoiceEntries::Cite(&cites)
        } else {
            VoiceEntries::NoneCited
        };
        let (rm, voices) = w.removal(entries, &w.b).await;
        put(store, &rm, "step 2: the removal").await;
        put_all(store, &voices, "step 3: the further voices").await;
        let got = roster_of(store, &w.group)
            .await
            .unwrap_or_else(|e| panic!("named {named}: the room reads: {e:?}"));
        assert_eq!(
            got,
            w.expected_after_removal(),
            "named {named}: a removal over one-device voices lands"
        );
    }
}

/// A room that lists persons directly has no entries to name.
async fn public_room_names_none(dsn: &str) {
    let p = person(dsn).await;
    put(&p.engine, &p.record, "step 1: the founder's record").await;
    let founders = [Founder {
        key: p.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let f = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "open",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let st = sign(&p, &f.draft).await;
    let head = put(&p.engine, &st, "step 2: the founding").await;
    let dir = p.engine.federation_directory();
    let gid = group_id32(&f.group).unwrap();
    let got = counted_cites(dir.as_ref(), &gid, &[head])
        .await
        .expect("step 3: the entries read");
    assert!(
        got.cites.is_empty() && got.left_out.is_empty(),
        "a room that lists persons directly names no key list entry: {got:?}"
    );
}

/// The keys of B's voice the room reads.
async fn keys_of_b(w: &Room, store: &Engine) -> BTreeSet<String> {
    let dir = store.federation_directory();
    let gid = group_id32(&w.group).unwrap();
    let cr = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("room reads");
    cr.keys_of().get(&w.b.pen.iss).cloned().unwrap_or_default()
}

/// A voice's key signs as the voice: its own key, `iss` the voice's.
fn as_b(w: &Room, p: &Person) -> Pen {
    Pen {
        kid: p.pen.kid,
        iss: w.b.pen.iss.clone(),
    }
}

/// B's key B2 is removed from B's key list by B and B3 (a counted row at the
/// room over the list's newest place); returns the removal's id.
async fn evict_b2(w: &Room, store: &Engine, at: u64) -> RowId {
    let tips: Vec<[u8; 32]> = store
        .trusted_through_of(&w.b2.pen.iss)
        .await
        .expect("step: B2's rows held good")
        .iter()
        .map(|r| r.0)
        .collect();
    let mut cites: Vec<[u8; 32]> = vec![w.head_b.0];
    cites.extend(w.b_entries.iter().map(|r| r.0));
    let ignored = [0u8; 32];
    let ev = evict_device(
        &as_b(w, &w.b),
        &Eviction {
            placement: GrantPlacement::PrivateRoom(GroupKind::Community, &w.group, &ignored),
            identity_key_id: &w.b.pen.iss,
            occurrence_key_id: &w.b2.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &w.b_entries.last().expect("B has further keys").0,
            further_heads: &[],
            cites: &cites,
            trusted_through: &tips,
            asserted_at_ms: at,
        },
    )
    .expect("eviction draft");
    let st = sign(&w.b, &ev).await;
    let id = put(store, &st, "the removal of B2 (B's statement)").await;
    let more = sign(&w.b3, &further_voice(&st, &as_b(w, &w.b3)).expect("voice")).await;
    put(store, &more, "the removal of B2 (B3's statement)").await;
    let keys = keys_of_b(w, store).await;
    assert!(
        !keys.contains(&w.b2.pen.iss) && keys.len() == 2,
        "set-up: after the removal B's list is B and B3: {keys:?}"
    );
    id
}

/// A removal of one key of a voice's key list is a request held against
/// that key (`Engine::removal_asked_of`, `Engine::may_sign_by_itself`): the
/// list read is the voice's own, by its first room key, and the asker is a
/// key of that list. A key the request does not name is asked nothing.
async fn a_removal_of_a_voices_key_is_a_request_held_against_it(dsn: &str) {
    use ciris_persist::ask::seats::removal_requests_against;
    let w = room(dsn, 2).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's further keys").await;
    let dir = store.federation_directory();
    let none = removal_requests_against(dir.as_ref(), &w.b2.pen.iss)
        .await
        .expect("read before");
    assert!(
        none.asked.is_empty() && none.waiting.is_empty(),
        "nothing is asked before the removal: {none:?}"
    );
    let ev = evict_b2(&w, store, 3_000).await;
    let asks = removal_requests_against(dir.as_ref(), &w.b2.pen.iss)
        .await
        .expect("read after");
    assert_eq!(
        asks.asked.iter().map(|a| a.request).collect::<Vec<_>>(),
        vec![ev],
        "the removal of B2 is a request held against B2: {asks:?}"
    );
    let by = &asks.asked[0].asked_by;
    assert!(
        *by == w.b.pen.iss || *by == w.b3.pen.iss,
        "asked by a key of the voice's list, never the key removed: {by}"
    );
    assert!(asks.asked[0].landed, "B and B3 are the majority: it landed");
    for (who, key) in [("B", &w.b.pen.iss), ("B3", &w.b3.pen.iss)] {
        let other = removal_requests_against(dir.as_ref(), key)
            .await
            .expect("read the others");
        assert!(other.asked.is_empty(), "{who} is asked nothing: {other:?}");
    }
}

/// A key removed and a NEW key added after it: the new key's place is named
/// and its vote counts. Whether the removed key itself may come back is
/// printed, not asserted: not yet decided.
async fn a_new_key_after_a_removal_counts_when_named(dsn: &str) {
    let w = room(dsn, 2).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's further keys").await;
    assert_eq!(
        keys_of_b(&w, store).await.len(),
        3,
        "set-up: B has three keys"
    );
    let ev = evict_b2(&w, store, 3_000).await;
    let b4 = person(dsn).await;
    let (rec4, rec4_row) = room_key(&b4, &w.group, &w.pb_iss, 20, 3_900, Some(&w.b.pen.iss)).await;
    put(store, &rec4, "step 3: B4's key record").await;
    let (back, add_row) = add_key(&w.b, &[&w.b3], &b4, &w.group, &ev, &rec4_row, 4_000).await;
    put_all(store, &back, "step 4: B4 added").await;
    let keys = keys_of_b(&w, store).await;
    assert!(
        keys.contains(&b4.pen.iss) && keys.len() == 3,
        "set-up: B4 is on B's list after the removal: {keys:?}"
    );
    let cites = w.cites_any(store).await;
    assert!(
        cites.contains(&add_row.0),
        "the place that adds B4 is named: {cites:?}"
    );
    let (rm, voices) = w.removal(VoiceEntries::Cite(&cites), &b4).await;
    put(store, &rm, "step 5: the removal").await;
    put_all(store, &voices, "step 6: the further voices").await;
    assert_eq!(
        roster_of(store, &w.group).await.expect("step 7: reads"),
        w.expected_after_removal(),
        "B4's vote counts once its place is named"
    );
    // Not named: printed, not asserted.
    let other = room(dsn, 2).await;
    let o = &other.a.engine;
    put_all(o, &other.base, "control 1").await;
    put_all(o, &other.second_device, "control 2").await;
    let ev = evict_b2(&other, o, 3_000).await;
    let b5 = person(dsn).await;
    let (rec5, rec5_row) = room_key(
        &b5,
        &other.group,
        &other.pb_iss,
        21,
        3_900,
        Some(&other.b.pen.iss),
    )
    .await;
    put(o, &rec5, "control 3").await;
    let (add, _) = add_key(
        &other.b,
        &[&other.b3],
        &b5,
        &other.group,
        &ev,
        &rec5_row,
        4_000,
    )
    .await;
    put_all(o, &add, "control 4").await;
    let (rm, voices) = other.removal(VoiceEntries::NoneCited, &b5).await;
    put(o, &rm, "control 5").await;
    put_all(o, &voices, "control 6").await;
    println!(
        "test unnamed answer, key added after a removal: D removed = {:?} ok",
        roster_of(o, &other.group)
            .await
            .map(|r| !r.contains(&other.d.pen.iss))
    );
    // The removed key back (not yet decided): printed only.
    let back_w = room(dsn, 2).await;
    let r = &back_w.a.engine;
    put_all(r, &back_w.base, "back 1").await;
    put_all(r, &back_w.second_device, "back 2").await;
    let ev = evict_b2(&back_w, r, 3_000).await;
    let (again, _) = add_key(
        &back_w.b,
        &[&back_w.b3],
        &back_w.b2,
        &back_w.group,
        &ev,
        &back_w.b_entries[0],
        4_000,
    )
    .await;
    put_all(r, &again, "back 3").await;
    println!(
        "test removed key back on its old record (not yet decided): on the list again = {} ok",
        keys_of_b(&back_w, r).await.contains(&back_w.b2.pen.iss)
    );
}

/// The restart: B2 voted on the open change, B2 is removed, the change is
/// drafted again naming the removal; B2's old signature does not help.
async fn restart_after_a_removed_key(dsn: &str) {
    let w = room(dsn, 2).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's further keys").await;
    assert_eq!(
        keys_of_b(&w, store).await.len(),
        3,
        "set-up: B has three keys"
    );
    let cites = w.cites_any(store).await;
    let (old, old_voices) = w.removal(VoiceEntries::Cite(&cites), &w.b2).await;
    // Only A and B2 sign the open change: two of the three it needs.
    let old_id = put(store, &old, "step 3: the open change").await;
    put(store, &old_voices[1], "step 4: B2 signs the open change").await;
    let dir = store.federation_directory();
    let gid = group_id32(&w.group).unwrap();
    let pending = pending_of(dir.as_ref(), &gid).await.expect("step 5");
    assert_eq!(
        pending.iter().map(|p| p.row).collect::<Vec<_>>(),
        vec![old_id],
        "the open change is pending"
    );
    let early = restart_pending(
        dir.as_ref(),
        &gid,
        &old_id,
        &w.a.pen,
        RoomVoice::Private(&w.head_a.0),
        5_500,
    )
    .await;
    assert!(
        matches!(early, Err(RestartError::NoRemovedKey)),
        "with no key removed there is nothing to restart over: {early:?}"
    );
    let not_pending = restart_pending(
        dir.as_ref(),
        &gid,
        &RowId([0x55; 32]),
        &w.a.pen,
        RoomVoice::Private(&w.head_a.0),
        5_500,
    )
    .await;
    assert!(
        matches!(not_pending, Err(RestartError::NotPending(_))),
        "a row that is not pending is refused: {not_pending:?}"
    );
    let ev = evict_b2(&w, store, 5_000).await;
    let draft = restart_pending(
        dir.as_ref(),
        &gid,
        &old_id,
        &w.a.pen,
        RoomVoice::Private(&w.head_a.0),
        6_000,
    )
    .await
    .expect("step 6: the restart drafts");
    assert!(
        names_all(&draft.payload, &[ev.0]),
        "the restarted row names the removal the old row lacks"
    );
    let new = sign(&w.a, &draft).await;
    let new_id = put(store, &new, "step 7: the restarted change").await;
    assert_ne!(new_id, old_id, "the restart is a new row");
    let pending = pending_of(dir.as_ref(), &gid).await.expect("step 8");
    assert_eq!(
        pending.iter().map(|p| p.row).collect::<Vec<_>>(),
        vec![new_id],
        "the list of pending changes shows the new row only"
    );
    // B2's old signature is not carried; a new one from B2 does not count.
    let by_b2 = sign(&w.b2, &further_voice(&new, &w.b2.pen).expect("voice")).await;
    put(store, &by_b2, "step 9: B2 signs the new row").await;
    let by_c = sign(&w.c, &further_voice(&new, &w.c.pen).expect("voice")).await;
    put(store, &by_c, "step 10: C signs the new row").await;
    assert!(
        roster_of(store, &w.group)
            .await
            .expect("step 11")
            .contains(&w.d.pen.iss),
        "A, C and the removed key's signature are two valid voices: not enough"
    );
    let by_b3 = sign(&w.b3, &further_voice(&new, &w.b3.pen).expect("voice")).await;
    put(store, &by_b3, "step 12: B3 signs the new row").await;
    assert_eq!(
        roster_of(store, &w.group).await.expect("step 13"),
        w.expected_after_removal(),
        "three valid voices land the change"
    );
}

/// Proposing the same change again with no key removed hides nothing.
async fn a_repeat_with_no_removal_hides_nothing(dsn: &str) {
    let w = room(dsn, 0).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    let mut ids = Vec::new();
    for at in [5_000u64, 5_001] {
        let change = Change {
            voice_entries: VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &w.group,
            member: &w.d.pen.iss,
            head: &w.tip.0,
            further_heads: &[],
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: RoomVoice::Private(&w.head_a.0),
        };
        let st = sign(
            &w.a,
            &counted_removal(&w.a.pen, &change, at, &[], None).expect("removal"),
        )
        .await;
        ids.push(put(store, &st, "step 2: a removal of D").await);
    }
    let dir = store.federation_directory();
    let gid = group_id32(&w.group).unwrap();
    let got: BTreeSet<RowId> = pending_of(dir.as_ref(), &gid)
        .await
        .expect("step 3")
        .iter()
        .map(|p| p.row)
        .collect();
    assert_eq!(got, ids.into_iter().collect(), "both stay pending");
}

/// An eviction in the room by a live key whose past is not held: the read
/// waits for it and names it.
async fn waits_for_an_insiders_unheld_row(dsn: &str) {
    let w = room(dsn, 1).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's second key").await;
    let unheld = [0x77u8; 32];
    // B2 signs as its person B: a key on B's list speaks only as B
    // (Kernel 0.7.4, a seated key under its own name is no voice).
    let b2_as_b = as_b(&w, &w.b2);
    let ev = evict_device(
        &b2_as_b,
        &Eviction {
            placement: GrantPlacement::Group(GroupKind::Community, &w.group),
            identity_key_id: &w.b.pen.iss,
            occurrence_key_id: &w.b3.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 3_000,
            effective_at_ms: 3_000,
            head: &unheld,
            further_heads: &[],
            cites: &[unheld],
            trusted_through: &[],
            asserted_at_ms: 3_000,
        },
    )
    .expect("eviction draft");
    let st = sign(&w.b2, &ev).await;
    put(store, &st, "step 3: B2's row over a past nobody holds").await;
    let dir = store.federation_directory();
    let gid = group_id32(&w.group).unwrap();
    match roster_heads(dir.as_ref(), &gid).await {
        Err(AskError::Waiting { lacks, .. }) => {
            assert_eq!(lacks, vec![RowId(unheld)], "the read names what it lacks");
        }
        other => panic!("a live key's row with an unheld past is waited for: {other:?}"),
    }
}

/// Whether every id of `ids` stands in `payload` (a row names it).
fn names_all(payload: &[u8], ids: &[[u8; 32]]) -> bool {
    ids.iter()
        .all(|id| payload.windows(32).any(|w| w == id.as_slice()))
}

/// Every producer that takes `VoiceEntries` writes the entries into the row
/// it finishes (under `refs.also.cites`), and writes none for `NoneCited`.
async fn producers_write_the_entries(dsn: &str) {
    let p = person(dsn).await;
    let ids = [[0x31u8; 32], [0x32u8; 32]];
    let entries = VoiceEntries::Cite(&ids);
    let head = [0x41u8; 32];
    let voice = [0x42u8; 32];
    let acceptance = [0x43u8; 32];
    let rv = RoomVoice::Private(&voice);
    let mut checked: Vec<(&str, Vec<u8>, Vec<u8>)> = Vec::new();
    // A founding row to head a roster change and a duty.
    let founders = [Founder {
        key: p.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let f = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: Some("private"),
            cites: &[voice],
            voice: Some(&voice),
        },
    )
    .expect("found_room");
    let founding = sign(&p, &f.draft).await;
    fn mk<'a>(
        e: VoiceEntries<'a>,
        group: &'a str,
        head: &'a [u8; 32],
        rv: RoomVoice<'a>,
    ) -> Change<'a> {
        Change {
            voice_entries: e,
            kind: GroupKind::Community,
            group,
            member: "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            head,
            further_heads: &[],
            effective_at_ms: 2_000,
            asserted_at_ms: 2_000,
            voice: rv,
        }
    }
    let change = |e| mk(e, &f.group, &head, rv);
    for (what, e) in [("cited", entries), ("none", VoiceEntries::NoneCited)] {
        let mut drafts: Vec<(&str, Vec<u8>)> = Vec::new();
        drafts.push((
            "counted_widening",
            counted_widening(&p.pen, &change(e), &acceptance, None, 2_000)
                .expect("widening")
                .payload,
        ));
        drafts.push((
            "counted_removal",
            counted_removal(&p.pen, &change(e), 2_000, &[], None)
                .expect("removal")
                .payload,
        ));
        drafts.push((
            "propose_member",
            propose_member(
                &p.pen,
                "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &Proposal {
                    voice_entries: e,
                    kind: GroupKind::Community,
                    group: &f.group,
                    head: &head,
                    role: None,
                    asserted_at_ms: 2_000,
                    expires_at_ms: 9_000_000,
                    voice: rv,
                },
            )
            .expect("proposal")
            .payload,
        ));
        let members = [RosterMember {
            key: p.pen.iss.clone(),
            joined_at_ms: 1000,
            role: Some("founder".into()),
        }];
        drafts.push((
            "roster_version",
            roster_version(
                &p.pen,
                &RecordChange {
                    voice_entries: e,
                    mls: None,
                    past: &[],
                    head_statement: &founding,
                    members: &members,
                    name: Some("chat two"),
                    consensus_protocol: None,
                    asserted_at_ms: 2_000,
                    voice: rv,
                },
            )
            .expect("record change")
            .payload,
        ));
        drafts.push((
            "dissolve_room",
            dissolve_room(&p.pen, &founding, 2_000, 2_000, &rv, &e)
                .expect("dissolution")
                .payload,
        ));
        let conf = duty_conferral(
            &p.pen,
            &DutyConferral {
                delegate: &p.pen.iss,
                duty: "moderate",
                valid_until_ms: None,
                room: &f.group,
                head: &head,
                asserted_at_ms: 2_000,
                voice_entries: e,
            },
        )
        .expect("conferral");
        let conf_st = sign(&p, &conf).await;
        drafts.push(("duty_conferral", conf.payload));
        drafts.push((
            "counted_withdraw",
            counted_withdraw(&p.pen, &conf_st, Some(&head), 2_100, &e)
                .expect("withdrawal")
                .payload,
        ));
        for (name, payload) in drafts {
            checked.push((what, name.as_bytes().to_vec(), payload));
        }
    }
    for (what, name, payload) in checked {
        let name = String::from_utf8(name).unwrap();
        let has = names_all(&payload, &ids);
        match what {
            "cited" => assert!(has, "{name} names every entry it was given"),
            _ => assert!(!has, "{name} names none when it cites none"),
        }
    }
}

/// A widening over a room where a member votes from a second device, made by
/// the real producer with the entries `counted_cites` answers: the second
/// device's vote decides and the new member is in.
async fn widening_names_entries_and_the_second_device_decides(dsn: &str) {
    let w = room(dsn, 1).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's second key").await;
    let f = person(dsn).await;
    let pf = person(dsn).await;
    put(store, &pf.record, "step 3: F's person record").await;
    let (rec_f, head_f) = room_key(&f, &w.group, &pf.pen.iss, 30, 3_000, None).await;
    put(store, &rec_f, "step 4: F's room key").await;
    let cites = w.cites(store).await;
    let prop = propose_member(
        &w.a.pen,
        &f.pen.iss,
        &Proposal {
            voice_entries: VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.tip.0,
            role: None,
            asserted_at_ms: 3_100,
            expires_at_ms: 9_000_000,
            voice: RoomVoice::Private(&w.head_a.0),
        },
    )
    .expect("proposal");
    let prop_st = sign(&w.a, &prop).await;
    put(store, &prop_st, "step 5: the proposal").await;
    let prop_row = RowId::of_statement(&prop_st).unwrap();
    let acc = accept_invitation(
        &f.pen,
        GroupKind::Community,
        &w.group,
        &prop_row.0,
        None,
        &RoomVoice::Private(&head_f.0),
        3_110,
    )
    .expect("acceptance");
    let acc_st = sign(&f, &acc).await;
    put(store, &acc_st, "step 6: the acceptance").await;
    let acc_row = RowId::of_statement(&acc_st).unwrap();
    let wid = counted_widening(
        &w.a.pen,
        &Change {
            voice_entries: VoiceEntries::Cite(&cites),
            kind: GroupKind::Community,
            group: &w.group,
            member: &f.pen.iss,
            head: &w.tip.0,
            further_heads: &[],
            effective_at_ms: 3_120,
            asserted_at_ms: 3_120,
            voice: RoomVoice::Private(&w.head_a.0),
        },
        &acc_row.0,
        None,
        3_120,
    )
    .expect("widening");
    assert!(
        names_all(&wid.payload, &cites),
        "the widening names every entry counted_cites answered"
    );
    let wid_st = sign(&w.a, &wid).await;
    put(store, &wid_st, "step 7: the widening (A)").await;
    for v in [&w.c, &w.b2] {
        let st = sign(v, &further_voice(&wid_st, &v.pen).expect("voice")).await;
        put(store, &st, "step 8: a further voice").await;
    }
    let roster = roster_of(store, &w.group).await.expect("step 9: reads");
    assert!(
        roster.contains(&f.pen.iss),
        "A, C and B's second device are three of five: the new member is in"
    );
}

/// A member invited into `group` over `head`, as far as the counted
/// widening: A proposes, the joiner accepts, and A drafts the widening naming
/// `entries`. The proposal and the acceptance are put; the widening's draft
/// is returned for the caller to sign and put.
#[allow(clippy::too_many_arguments)]
async fn invited(
    store: &Engine,
    a: &Person,
    joiner: &Person,
    group: &str,
    head: &RowId,
    voices: (RoomVoice<'_>, RoomVoice<'_>),
    entries: VoiceEntries<'_>,
    at: u64,
) -> Draft {
    let (voice_a, voice_joiner) = voices;
    let prop = propose_member(
        &a.pen,
        &joiner.pen.iss,
        &Proposal {
            voice_entries: VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group,
            head: &head.0,
            role: None,
            asserted_at_ms: at,
            expires_at_ms: 9_000_000,
            voice: voice_a,
        },
    )
    .expect("proposal");
    let prop_row = put(store, &sign(a, &prop).await, "the proposal").await;
    let acc = accept_invitation(
        &joiner.pen,
        GroupKind::Community,
        group,
        &prop_row.0,
        None,
        &voice_joiner,
        at + 10,
    )
    .expect("acceptance");
    let acc_row = put(store, &sign(joiner, &acc).await, "the acceptance").await;
    counted_widening(
        &a.pen,
        &Change {
            voice_entries: entries,
            kind: GroupKind::Community,
            group,
            member: &joiner.pen.iss,
            head: &head.0,
            further_heads: &[],
            effective_at_ms: at + 20,
            asserted_at_ms: at + 20,
            voice: voice_a,
        },
        &acc_row.0,
        None,
        at + 20,
    )
    .expect("widening")
}

fn ids(rows: &[RowId]) -> Vec<[u8; 32]> {
    rows.iter().map(|r| r.0).collect()
}

/// CC 3.3.4: "A counted widening, removal or roster version names in
/// `refs.also.cites` every resignation its signers hold. From that row on,
/// the resigner is out of the members that are counted."
///
/// A community of two that lists its persons directly, A and B. Before
/// anyone leaves, `counted_cites` answers nothing. B resigns: the roster is A
/// alone, and `counted_cites` over the room's head answers the resignation.
/// A invites D and D accepts.
///
/// - `named: false`: A's widening names no resignation, so it is counted
///   over A and B. One voice of two does not conclude it: D is not seated
///   and the widening is listed as pending.
/// - `named: true`: the widening names what `counted_cites` answered, so it
///   is counted over A alone. A's voice concludes it and D is seated. Over
///   the new head `counted_cites` answers nothing: that head has the
///   resignation in its past, so it is named once.
async fn pair_of_persons(dsn: &str, named: bool) {
    let (a, b, d) = (person(dsn).await, person(dsn).await, person(dsn).await);
    let stranger = person(dsn).await;
    let store = &a.engine;
    for p in [&a, &b, &d, &stranger] {
        put(store, &p.record, "step 1: the records").await;
    }
    let founders = [
        Founder {
            key: a.pen.iss.clone(),
            role: Some("founder".into()),
        },
        Founder {
            key: b.pen.iss.clone(),
            role: None,
        },
    ];
    let holder = [a.pen.iss.as_str()];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "pair",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(&a, &f.draft).await;
    let fb = sign(&b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let head = put(store, &fa, "step 2: the founding").await;
    put(store, &fb, "step 2: the founding, B's voice").await;
    let group = f.group.clone();
    let gid = group_id32(&group).unwrap();
    let dir = store.federation_directory();
    let both: BTreeSet<String> = [a.pen.iss.clone(), b.pen.iss.clone()].into();
    assert_eq!(roster_of(store, &group).await.expect("roster"), both);
    let got = counted_cites(dir.as_ref(), &gid, &[head])
        .await
        .expect("step 3: read");
    assert!(
        got.cites.is_empty() && got.left_out.is_empty(),
        "nobody has resigned: {got:?}"
    );

    // A resignation signed by someone who has no seat in the room ends no
    // stay. It is held, and no counted row names it, here or below.
    let voice = store
        .mls_signer_voice(&stranger.pen.iss)
        .await
        .expect("voice read")
        .expect("a person's key has a voice head");
    let stray = resign(
        &stranger.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &head.0,
            voice: &voice.head,
            voice_cites: &voice.cites,
            trusted_through: &[],
        },
        None,
        1_900,
    )
    .expect("a stranger's resignation");
    let stray = put(
        store,
        &sign(&stranger, &stray).await,
        "step 3: a stranger's resignation",
    )
    .await;
    assert_eq!(roster_of(store, &group).await.expect("roster"), both);
    let got = counted_cites(dir.as_ref(), &gid, &[head])
        .await
        .expect("step 3: read");
    assert!(
        got.cites.is_empty() && got.left_out.is_empty(),
        "a resignation that ends no stay is not named: {got:?}"
    );

    // B resigns.
    let voice = store
        .mls_signer_voice(&b.pen.iss)
        .await
        .expect("voice read")
        .expect("a person's key has a voice head");
    let leave = resign(
        &b.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &head.0,
            voice: &voice.head,
            voice_cites: &voice.cites,
            trusted_through: &[],
        },
        None,
        2_000,
    )
    .expect("resignation");
    let left = put(store, &sign(&b, &leave).await, "step 4: the resignation").await;
    let alone: BTreeSet<String> = [a.pen.iss.clone()].into();
    assert_eq!(
        roster_of(store, &group).await.expect("roster"),
        alone,
        "B has left the roster"
    );
    let got = counted_cites(dir.as_ref(), &gid, &[head])
        .await
        .expect("step 5: read");
    assert_eq!(
        got.cites,
        vec![left],
        "the next counted row names B's resignation, and not the stranger's ({stray:?})"
    );
    assert!(got.left_out.is_empty(), "{got:?}");

    let cited = ids(&got.cites);
    let entries = if named {
        VoiceEntries::Cite(&cited)
    } else {
        VoiceEntries::NoneCited
    };
    let public = (RoomVoice::Public, RoomVoice::Public);
    let wid = invited(store, &a, &d, &group, &head, public, entries, 2_100).await;
    assert_eq!(
        names_all(&wid.payload, &cited),
        named,
        "the widening names the resignation exactly where it was given it"
    );
    let wid_row = put(store, &sign(&a, &wid).await, "step 6: the widening").await;
    let roster = roster_of(store, &group).await.expect("roster");
    let pending: Vec<RowId> = pending_of(dir.as_ref(), &gid)
        .await
        .expect("pending")
        .into_iter()
        .map(|p| p.row)
        .collect();
    if !named {
        assert_eq!(
            roster, alone,
            "counted over A and B, one voice of two seats nobody"
        );
        assert_eq!(pending, vec![wid_row], "and the widening is pending");
        return;
    }
    let seated: BTreeSet<String> = [a.pen.iss.clone(), d.pen.iss.clone()].into();
    assert_eq!(
        roster, seated,
        "counted over A alone, A's voice seats the new member"
    );
    assert!(pending.is_empty(), "nothing is pending: {pending:?}");
    let heads = roster_heads(dir.as_ref(), &gid).await.expect("heads").heads;
    assert_eq!(heads, vec![wid_row], "the widening is the room's head");
    let got = counted_cites(dir.as_ref(), &gid, &heads)
        .await
        .expect("step 7: read");
    assert!(
        got.cites.is_empty() && got.left_out.is_empty(),
        "the head has the resignation in its past: {got:?}"
    );
}

/// v63.4.0 (CC 4.5.13): the moderator's withhold in a PRIVATE room, where the
/// members are room keys. A holds `moderate`; its flag hides B's message. The
/// reader asked about is the ROOM KEY: B's own consent, signed by its room
/// key, opens the item for that key at once. Asked with the person B is, the
/// item stays hidden: no row of the room says who a room key belongs to.
async fn a_private_rooms_reader_is_its_room_key(dsn: &str) {
    use ciris_persist::ask::moderation::{
        content_class_flag, items_view, view_consent, Flag, PageItem, RoomAct,
    };
    use ciris_persist::ask::produce::{content_row, ContentFacts};
    use ciris_verify_core::cde::Value;
    let (a, b) = (person(dsn).await, person(dsn).await);
    let (pa, pb) = (person(dsn).await, person(dsn).await);
    let store = &a.engine;
    for p in [&pa, &pb] {
        put(store, &p.record, "the persons' records").await;
    }
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[a.pen.iss.as_str()],
        1000,
        &nonce,
    );
    let (rec_a, head_a) = room_key(&a, &group, &pa.pen.iss, 5, 900, None).await;
    let (rec_b, head_b) = room_key(&b, &group, &pb.pen.iss, 6, 1100, None).await;
    put(store, &rec_a, "A's room key").await;
    put(store, &rec_b, "B's room key").await;
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[head_a.0],
            voice: Some(&head_a.0),
        },
    )
    .expect("private found_room");
    let founding = put(store, &sign(&a, &f.draft).await, "the founding").await;
    let gid = group_id32(&group).unwrap();
    let dir = store.federation_directory();
    let (voice_a, voice_b) = (RoomVoice::Private(&head_a.0), RoomVoice::Private(&head_b.0));
    let wid = invited(
        store,
        &a,
        &b,
        &group,
        &founding,
        (voice_a, voice_b),
        VoiceEntries::NoneCited,
        1_200,
    )
    .await;
    let head = put(store, &sign(&a, &wid).await, "B joins").await;
    let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]);
    let msg = content_row(
        &b.pen,
        "chat:message:v1",
        &body,
        &ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: voice_b,
            asserted_at_ms: 1_500,
        },
    )
    .expect("message")
    .draft;
    let item = put(store, &sign(&b, &msg).await, "B's message").await;
    let act = |voice, at| RoomAct {
        kind: GroupKind::Community,
        group: &group,
        head: &head.0,
        voice,
        asserted_at_ms: at,
    };
    let now = chrono::Utc::now().timestamp_millis();
    let see = |who: String| {
        let dir = dir.clone();
        async move {
            items_view(dir.as_ref(), &gid, &[item], &who, now)
                .await
                .expect("the page")
                .remove(0)
                .1
        }
    };
    assert_eq!(see(b.pen.iss.clone()).await, PageItem::Shown);
    let flag = content_class_flag(
        &a.pen,
        &act(voice_a, 1_600),
        &Flag {
            after: &[],
            item: &item.0,
            author: &b.pen.iss,
            class: "infohazard",
        },
    )
    .expect("flag");
    let flag = put(store, &sign(&a, &flag).await, "A's flag").await;
    let hidden = see(b.pen.iss.clone()).await;
    assert!(
        matches!(&hidden, PageItem::Held { flags, .. } if flags.len() == 1 && flags[0].id == flag),
        "hidden from B's room key, and not undecided: {hidden:?}"
    );
    let consent = view_consent(&b.pen, &act(voice_b, 1_700), "infohazard", &item.0).expect("draft");
    put(store, &sign(&b, &consent).await, "B's own consent").await;
    assert_eq!(
        see(b.pen.iss.clone()).await,
        PageItem::ShownByChoice {
            classes: vec!["infohazard".into()]
        }
    );
    assert_eq!(see(a.pen.iss.clone()).await, hidden, "B's choice is B's");
    assert_eq!(see(pb.pen.iss.clone()).await, hidden, "the person's key");
}

/// CC 3.3.4, the old-shape re-admission: a member resigned, and was brought
/// back by a widening that did not name the resignation (what a producer
/// drafted before `counted_cites` named resignations).
///
/// A community of A, B and C that lists its persons directly. C resigns; A
/// and B, two voices of three, widen C back naming no resignation. The next
/// counted row, D's widening, names the resignation, and C is not on the
/// roster from it on: no row says C's seat came after the resignation. A
/// fresh re-admission, over the head that has the resignation in its past,
/// seats C again, and a later `counted_cites` names nothing.
async fn an_old_shape_re_admission_is_counted_out_and_a_fresh_one_stands(dsn: &str) {
    let (a, b) = (person(dsn).await, person(dsn).await);
    let (c, d) = (person(dsn).await, person(dsn).await);
    let store = &a.engine;
    for p in [&a, &b, &c, &d] {
        put(store, &p.record, "the records").await;
    }
    let founders: Vec<Founder> = [&a, &b, &c]
        .iter()
        .enumerate()
        .map(|(i, p)| Founder {
            key: p.pen.iss.clone(),
            role: (i == 0).then(|| "founder".into()),
        })
        .collect();
    let holder = [a.pen.iss.as_str()];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "three",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(&a, &f.draft).await;
    let head = put(store, &fa, "the founding").await;
    for p in [&b, &c] {
        let v = sign(p, &further_voice(&fa, &p.pen).expect("voice")).await;
        put(store, &v, "the founding, a further voice").await;
    }
    let group = f.group.clone();
    let gid = group_id32(&group).unwrap();
    let dir = store.federation_directory();
    let keys =
        |ps: &[&Person]| -> BTreeSet<String> { ps.iter().map(|p| p.pen.iss.clone()).collect() };
    let public = || (RoomVoice::Public, RoomVoice::Public);
    assert_eq!(
        roster_of(store, &group).await.expect("roster"),
        keys(&[&a, &b, &c])
    );

    let voice = store
        .mls_signer_voice(&c.pen.iss)
        .await
        .expect("voice read")
        .expect("a person's key has a voice head");
    let leave = resign(
        &c.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &head.0,
            voice: &voice.head,
            voice_cites: &voice.cites,
            trusted_through: &[],
        },
        None,
        2_000,
    )
    .expect("resignation");
    let left = put(store, &sign(&c, &leave).await, "the resignation").await;
    assert_eq!(
        roster_of(store, &group).await.expect("roster"),
        keys(&[&a, &b])
    );

    // The old shape: C is widened back and the resignation is not named.
    let old = invited(
        store,
        &a,
        &c,
        &group,
        &head,
        public(),
        VoiceEntries::NoneCited,
        2_100,
    )
    .await;
    let old_st = sign(&a, &old).await;
    let old_row = put(store, &old_st, "the old-shape widening").await;
    let v = sign(&b, &further_voice(&old_st, &b.pen).expect("voice")).await;
    put(store, &v, "the old-shape widening, B's voice").await;
    let heads = roster_heads(dir.as_ref(), &gid).await.expect("heads").heads;
    assert_eq!(heads, vec![old_row], "two voices of three seat it");
    let got = counted_cites(dir.as_ref(), &gid, &heads)
        .await
        .expect("read");
    assert_eq!(
        got.cites,
        vec![left],
        "the head does not have it in its past"
    );

    // The next counted row names it: C is counted out.
    let cited = ids(&got.cites);
    let wid = invited(
        store,
        &a,
        &d,
        &group,
        &old_row,
        public(),
        VoiceEntries::Cite(&cited),
        2_200,
    )
    .await;
    let wid_st = sign(&a, &wid).await;
    let wid_row = put(store, &wid_st, "D's widening").await;
    let v = sign(&b, &further_voice(&wid_st, &b.pen).expect("voice")).await;
    put(store, &v, "D's widening, B's voice").await;
    assert_eq!(
        roster_of(store, &group).await.expect("roster"),
        keys(&[&a, &b, &d]),
        "from the row that names the resignation on, C is out"
    );

    // The remedy: a fresh proposal, acceptance and widening over that head.
    let again = invited(
        store,
        &a,
        &c,
        &group,
        &wid_row,
        public(),
        VoiceEntries::NoneCited,
        2_300,
    )
    .await;
    let again_st = sign(&a, &again).await;
    let again_row = put(store, &again_st, "the fresh re-admission").await;
    let v = sign(&b, &further_voice(&again_st, &b.pen).expect("voice")).await;
    put(store, &v, "the fresh re-admission, B's voice").await;
    assert_eq!(
        roster_of(store, &group).await.expect("roster"),
        keys(&[&a, &b, &c, &d]),
        "a re-admission with the resignation in its past stands"
    );
    let got = counted_cites(dir.as_ref(), &gid, &[again_row])
        .await
        .expect("read");
    assert!(got.cites.is_empty() && got.left_out.is_empty(), "{got:?}");
}

async fn a_resignation_not_named_leaves_the_resigner_counted(dsn: &str) {
    pair_of_persons(dsn, false).await;
}

async fn a_resignation_is_named_by_the_next_counted_row(dsn: &str) {
    pair_of_persons(dsn, true).await;
}

/// The same in a PRIVATE room of two, where each member is a voice with a
/// room key (CIRISServer's `one_side_of_a_pair_leaves_and_is_invited_back`):
/// B resigns and is invited back under a new room key.
///
/// `counted_cites` answers the resignation beside the voices' key list
/// entries. A's widening that names it is counted over A alone and seats B's
/// new key; one that does not is counted over A and B's old key and seats
/// nobody.
async fn private_pair(dsn: &str, named: bool) {
    let (a, b, b_again) = (person(dsn).await, person(dsn).await, person(dsn).await);
    let (pa, pb) = (person(dsn).await, person(dsn).await);
    let store = &a.engine;
    for p in [&pa, &pb] {
        put(store, &p.record, "step 1: the persons' records").await;
    }
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[a.pen.iss.as_str()],
        1000,
        &nonce,
    );
    let (rec_a, head_a) = room_key(&a, &group, &pa.pen.iss, 5, 900, None).await;
    let (rec_b, head_b) = room_key(&b, &group, &pb.pen.iss, 6, 1100, None).await;
    put(store, &rec_a, "step 2: A's room key").await;
    put(store, &rec_b, "step 2: B's room key").await;
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[head_a.0],
            voice: Some(&head_a.0),
        },
    )
    .expect("private found_room");
    let founding = put(store, &sign(&a, &f.draft).await, "step 3: the founding").await;
    let gid = group_id32(&group).unwrap();
    let dir = store.federation_directory();
    let voice_a = RoomVoice::Private(&head_a.0);
    let first = invited(
        store,
        &a,
        &b,
        &group,
        &founding,
        (voice_a, RoomVoice::Private(&head_b.0)),
        VoiceEntries::NoneCited,
        1_200,
    )
    .await;
    let head = put(store, &sign(&a, &first).await, "step 4: B joins").await;
    let both: BTreeSet<String> = [a.pen.iss.clone(), b.pen.iss.clone()].into();
    assert_eq!(roster_of(store, &group).await.expect("roster"), both);
    let before = counted_cites(dir.as_ref(), &gid, &[head])
        .await
        .expect("step 5: read");
    assert!(before.left_out.is_empty(), "{before:?}");

    // What B says before leaving: two messages, the second naming the first,
    // and one that names none.
    let say = |by: &Person, voice: RowId, at_head: RowId, prev: Option<RowId>, at: u64| {
        let t = |s: &str| ciris_verify_core::cde::Value::Text(s.to_owned());
        let body = ciris_verify_core::cde::Value::Map(vec![
            (t("epoch"), ciris_verify_core::cde::Value::Uint(1)),
            (t("minter"), t(&by.pen.iss)),
            (
                t("sealed"),
                ciris_verify_core::cde::Value::Bytes(vec![7; 40]),
            ),
        ]);
        content_row(
            &by.pen,
            "chat:message:v1",
            &body,
            &ContentFacts {
                kind: GroupKind::Community,
                group: &group,
                head: &at_head.0,
                prev: prev.as_ref().map(|p| &p.0),
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Private(&voice.0),
                asserted_at_ms: at,
            },
        )
        .expect("a message")
        .draft
    };
    let m1 = put(
        store,
        &sign(&b, &say(&b, head_b, head, None, 1_800)).await,
        "m1",
    )
    .await;
    let m2 = put(
        store,
        &sign(&b, &say(&b, head_b, head, Some(m1), 1_810)).await,
        "m2",
    )
    .await;
    let loose = put(
        store,
        &sign(&b, &say(&b, head_b, head, None, 1_820)).await,
        "loose",
    )
    .await;
    put(
        store,
        &sign(&a, &say(&a, head_a, head, None, 1_830)).await,
        "A's",
    )
    .await;

    // B resigns, signed by its room key.
    let leave = resign(
        &b.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PrivateRoom {
            head: &head.0,
            voice: &head_b.0,
            trusted_through: &[m2.0],
        },
        None,
        2_000,
    )
    .expect("resignation");
    let left = put(store, &sign(&b, &leave).await, "step 6: the resignation").await;
    let alone: BTreeSet<String> = [a.pen.iss.clone()].into();
    assert_eq!(
        roster_of(store, &group).await.expect("roster"),
        alone,
        "B has left the roster"
    );
    let got = counted_cites(dir.as_ref(), &gid, &[head])
        .await
        .expect("step 7: read");
    assert!(
        got.cites.contains(&left),
        "the next counted row names the resignation: {got:?}"
    );
    let mut with_it = before.cites.clone();
    with_it.push(left);
    with_it.sort();
    assert_eq!(
        got.cites, with_it,
        "beside the key list entries it named before"
    );

    // B's old key writes on after leaving.
    let late = put(
        store,
        &sign(&b, &say(&b, head_b, head, Some(m2), 1_840)).await,
        "late",
    )
    .await;
    // CIRISPersist#1381: what the resignation holds good stays, the rest is out.
    let mut gone = vec![(loose, Some(false)), (late, Some(true))];
    gone.sort_unstable();
    let out = || async {
        let all = store.rooms_content_out().await.expect("the reading");
        let r = all.get(&group).cloned().unwrap_or_default();
        assert!(r.undecided.is_empty(), "{r:?}");
        let mut v = Vec::new();
        for o in r.out {
            assert_eq!(o.why.as_str(), "not_held_good", "{o:?}");
            v.push((o.row, o.came_after_end));
        }
        v
    };
    assert_eq!(out().await, gone, "while B is away");

    // B is invited back under a new room key.
    let (rec_again, head_again) = room_key(&b_again, &group, &pb.pen.iss, 7, 2_050, None).await;
    put(store, &rec_again, "step 8: B's new room key").await;
    let cited = ids(&got.cites);
    let entries = if named {
        VoiceEntries::Cite(&cited)
    } else {
        VoiceEntries::NoneCited
    };
    let wid = invited(
        store,
        &a,
        &b_again,
        &group,
        &head,
        (voice_a, RoomVoice::Private(&head_again.0)),
        entries,
        2_100,
    )
    .await;
    let wid_row = put(store, &sign(&a, &wid).await, "step 9: the widening").await;
    let roster = roster_of(store, &group).await.expect("roster");
    if !named {
        assert_eq!(
            roster, alone,
            "counted over A and B's old key, one voice of two seats nobody"
        );
        return;
    }
    let seated: BTreeSet<String> = [a.pen.iss.clone(), b_again.pen.iss.clone()].into();
    assert_eq!(
        roster, seated,
        "counted over A alone, A's voice seats B's new key"
    );
    let heads = roster_heads(dir.as_ref(), &gid).await.expect("heads").heads;
    assert_eq!(heads, vec![wid_row], "the widening is the room's head");
    // A new stay: its rows are in, and it brings nothing of the old one back.
    let back = say(&b_again, head_again, wid_row, None, 2_200);
    put(store, &sign(&b_again, &back).await, "B is back").await;
    put(
        store,
        &sign(&a, &say(&a, head_a, wid_row, None, 2_210)).await,
        "A's",
    )
    .await;
    assert_eq!(out().await, gone, "after B came back");
    let got = counted_cites(dir.as_ref(), &gid, &heads)
        .await
        .expect("step 10: read");
    assert!(
        !got.cites.contains(&left),
        "the head has the resignation in its past: {got:?}"
    );
}

async fn a_private_pair_without_the_resignation_named(dsn: &str) {
    private_pair(dsn, false).await;
}

async fn one_side_of_a_private_pair_leaves_and_is_invited_back(dsn: &str) {
    private_pair(dsn, true).await;
}

/// What the door of `e` says to `d`, signed by `by`.
async fn offered(e: &Engine, d: &Draft, by: &Person) -> Result<(), String> {
    let st = sign(by, d).await;
    e.put_edition2_statement(&st, None)
        .await
        .map(|_| ())
        .map_err(|err| format!("{err:?}"))
}

/// CC 3.4 in private rooms: the node is A's person's, and refuses B's person.
/// Whose a room key is stands on no row; the host says it. Two rooms are held:
/// one both are in, and one the node's person is not in.
async fn a_refused_person_in_private_rooms(dsn: &str) {
    use ciris_persist::ask::moderation::{refuse_peer, RefusedPeer};
    use ciris_persist::ask::refusal_facts::{RefusalFacts, RoomKeyOf};
    let (both, other) = (room(dsn, 0).await, room(dsn, 0).await);
    let node = &both.pa;
    let e = &node.engine;
    put_all(e, &both.base, "the room both are in").await;
    put_all(e, &other.base, "the other room").await;
    let refusal = refuse_peer(
        &node.pen,
        &RefusedPeer {
            node: &node.pen.iss,
            peer: &both.pb_iss,
            head: None,
            asserted_at_ms: 3_000,
        },
    )
    .expect("a refusal");
    put(e, &sign(node, &refusal).await, "the refusal").await;

    let say = |by: &Person, w: &Room, at: u64| {
        let t = |s: &str| ciris_verify_core::cde::Value::Text(s.to_owned());
        let body = ciris_verify_core::cde::Value::Map(vec![
            (t("epoch"), ciris_verify_core::cde::Value::Uint(1)),
            (t("minter"), t(&by.pen.iss)),
            (
                t("sealed"),
                ciris_verify_core::cde::Value::Bytes(vec![7; 40]),
            ),
        ]);
        let voice = [(&w.a, w.head_a), (&w.b, w.head_b)]
            .iter()
            .find(|(p, _)| p.pen.iss == by.pen.iss)
            .map_or(w.head_a, |(_, h)| *h);
        content_row(
            &by.pen,
            "chat:message:v1",
            &body,
            &ContentFacts {
                kind: GroupKind::Community,
                group: &w.group,
                head: &w.tip.0,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Private(&voice.0),
                asserted_at_ms: at,
            },
        )
        .expect("a message")
        .draft
    };
    let mut wrong: Vec<String> = Vec::new();
    let mut check = |got: Result<(), String>, want: &str, what: &str| {
        let got = match got {
            Ok(()) => "taken",
            Err(m) if m.contains("refused_peer") => "not taken",
            Err(m) if m.contains("AttesterKeyUnknown") => "waits",
            Err(m) => panic!("{what}: {m}"),
        };
        if got != want {
            wrong.push(format!("{what}: {got}, not {want}"));
        }
    };
    let whole = |keys: &[(&Person, RoomKeyOf)]| RefusalFacts {
        room_keys: Some(
            keys.iter()
                .map(|(p, of)| (p.pen.iss.clone(), of.clone()))
                .collect(),
        ),
        voices: [(both.group.clone(), [both.a.pen.iss.clone()].into())].into(),
    };
    let peer = || RoomKeyOf::Person(both.pb_iss.clone());

    // Nothing said: whose a room key is cannot be told.
    check(
        offered(e, &say(&other.b, &other, 4010), &other.b).await,
        "waits",
        "nothing said by the host",
    );
    // The peer's keys known, in both rooms.
    e.set_refusal_facts(whole(&[(&both.b, peer()), (&other.b, peer())]))
        .expect("said");
    check(
        offered(e, &say(&both.b, &both, 4020), &both.b).await,
        "taken",
        "the peer in the room both are in",
    );
    check(
        offered(e, &say(&both.c, &both, 4030), &both.c).await,
        "taken",
        "another member there",
    );
    check(
        offered(e, &say(&other.b, &other, 4040), &other.b).await,
        "not taken",
        "the peer in the other room",
    );
    check(
        offered(e, &say(&other.c, &other, 4050), &other.c).await,
        "taken",
        "another member of the other room",
    );
    // A claim refuses as a binding does; one the host cannot read waits.
    e.add_room_key(&other.d.pen.iss, RoomKeyOf::Claimed(both.pb_iss.clone()))
        .expect("said");
    e.add_room_key(&other.e.pen.iss, RoomKeyOf::Unread)
        .expect("said");
    check(
        offered(e, &say(&other.d, &other, 4060), &other.d).await,
        "not taken",
        "a key that claims to be the peer's",
    );
    check(
        offered(e, &say(&other.e, &other, 4070), &other.e).await,
        "waits",
        "a binding the host cannot read",
    );
    // A claim about a friend's key changes nothing.
    e.add_room_key(&other.c.pen.iss, RoomKeyOf::Person("somebody else".into()))
        .expect("said");
    e.add_room_key(&other.c.pen.iss, RoomKeyOf::Claimed(both.pb_iss.clone()))
        .expect("said");
    check(
        offered(e, &say(&other.c, &other, 4080), &other.c).await,
        "taken",
        "a friend somebody claims is the peer",
    );
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[cfg(feature = "sqlite")]
#[ignore = "the door does not ask the Kernel's gather yet"]
#[test]
fn a_refused_person_in_private_rooms_sqlite() {
    big(|| a_refused_person_in_private_rooms("sqlite::memory:"));
}

/// A row of a member voice's key list whose own past is not held is left out
/// of the answer and reported, not read and not lost.
async fn left_out_is_reported(dsn: &str) {
    let w = room(dsn, 1).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's second key").await;
    let unheld = RowId([0x66u8; 32]);
    let (rec3, rec3_row) =
        room_key(&w.b3, &w.group, &w.pb_iss, 31, 3_000, Some(&w.b.pen.iss)).await;
    put(store, &rec3, "step 3: B3's key record").await;
    let (add, add_row) = add_key(&w.b, &[&w.b2], &w.b3, &w.group, &unheld, &rec3_row, 3_100).await;
    put(store, &add[0], "step 4: the add over a past nobody holds").await;
    let dir = store.federation_directory();
    let gid = group_id32(&w.group).unwrap();
    let heads = roster_heads(dir.as_ref(), &gid).await;
    let cites = match &heads {
        Ok(h) => counted_cites(dir.as_ref(), &gid, &h.heads).await,
        Err(_) => Err(AskError::Waiting {
            lacks: Vec::new(),
            not_presentable: Vec::new(),
        }),
    };
    println!("test left_out: heads {heads:?}; cites {cites:?}; the add is {add_row:?} ok");
    let got = cites.expect("step 5: the entries read");
    assert!(
        got.left_out.contains(&add_row),
        "the add over an unheld past is reported: {got:?}"
    );
}

/// The rows of a key's return, for the kernel: printed, not asserted.
fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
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
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(
    a_removal_naming_the_voices_key_list_entries_lands_over_a_second_devices_vote_in_every_arrival_order,
    named_in_every_order
);
both!(
    a_removal_naming_no_entries_over_a_second_devices_vote_prints_its_answer,
    not_named_prints
);
both!(
    a_room_where_everyone_has_one_device_reads_as_before,
    one_device_reads_as_before
);
both!(
    a_room_that_lists_persons_directly_names_no_key_list_entry,
    public_room_names_none
);
both!(
    a_removal_of_one_key_of_a_voices_list_is_a_request_held_against_that_key,
    a_removal_of_a_voices_key_is_a_request_held_against_it
);
both!(
    a_new_key_added_after_a_removal_counts_when_its_place_is_named,
    a_new_key_after_a_removal_counts_when_named
);
both!(
    a_restart_after_a_room_key_is_removed_does_not_count_its_old_signature,
    restart_after_a_removed_key
);
both!(
    the_same_change_proposed_again_with_no_key_removed_hides_nothing,
    a_repeat_with_no_removal_hides_nothing
);
both!(
    a_live_keys_row_with_an_unheld_past_is_waited_for_and_named,
    waits_for_an_insiders_unheld_row
);
both!(
    every_producer_writes_the_entries_it_is_given_into_the_row,
    producers_write_the_entries
);
both!(
    a_widening_names_the_entries_and_a_second_devices_vote_decides,
    widening_names_entries_and_the_second_device_decides
);
both!(
    a_key_list_row_with_an_unheld_past_is_left_out_and_reported,
    left_out_is_reported
);
both!(
    resignation_not_named_resigner_counted,
    a_resignation_not_named_leaves_the_resigner_counted
);
both!(
    resignation_named_by_next_counted_row,
    a_resignation_is_named_by_the_next_counted_row
);
both!(
    private_pair_resignation_not_named,
    a_private_pair_without_the_resignation_named
);
both!(
    private_pair_leaves_and_is_invited_back,
    one_side_of_a_private_pair_leaves_and_is_invited_back
);
both!(
    old_shape_re_admission,
    an_old_shape_re_admission_is_counted_out_and_a_fresh_one_stands
);
both!(
    private_room_page_reader,
    a_private_rooms_reader_is_its_room_key
);
