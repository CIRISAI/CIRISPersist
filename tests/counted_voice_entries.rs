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
    accept_invitation, counted_removal, counted_widening, found_room, further_voice, key_record,
    occurrence, propose_member, BindingScope, Change, Founder, Founding, GroupKind, KeyRecord,
    Occurrence, OccurrenceKind, Pen, Proposal, RoomKeyFacts, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::{
    concluded_room, counted_cites, group_id32, roster_heads, AskError,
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

/// A private room of four voices A, B, C, D (each admitted in turn); where
/// `second` is set, B has a second room key B2.
struct Room {
    a: Person,
    b: Person,
    c: Person,
    d: Person,
    b2: Person,
    group: String,
    head_a: RowId,
    /// The roster's newest row (D's widening).
    tip: RowId,
    /// Everything but B2's rows, in the order that makes the room.
    base: Vec<Vec<u8>>,
    /// B2's key record and its two statements of the occurrence adding it.
    second_device: Vec<Vec<u8>>,
}

async fn room(dsn: &str, second: bool) -> Room {
    let (a, b, c, d, b2) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    let (pa, pb, pc, pd) = (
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
    let mut base: Vec<Vec<u8>> = [&pa, &pb, &pc, &pd]
        .iter()
        .map(|p| p.record.clone())
        .collect();
    let (rec_a, head_a) = room_key(&a, &group, &pa.pen.iss, 5, 900, None).await;
    let (rec_b, head_b) = room_key(&b, &group, &pb.pen.iss, 6, 1100, None).await;
    let (rec_c, head_c) = room_key(&c, &group, &pc.pen.iss, 7, 1100, None).await;
    let (rec_d, head_d) = room_key(&d, &group, &pd.pen.iss, 8, 1100, None).await;
    base.extend([rec_a, rec_b, rec_c, rec_d]);
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("founding", &holders)];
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
    // B, C and D join in turn; each widening is voiced by the members the
    // roster at its head needs (a majority).
    let joins: [(&Person, &RowId, Vec<&Person>); 3] = [
        (&b, &head_b, vec![]),
        (&c, &head_c, vec![&b]),
        (&d, &head_d, vec![&b]),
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
    if second {
        let (rec2, rec2_row) = room_key(&b2, &group, &pb.pen.iss, 9, 2_000, Some(&b.pen.iss)).await;
        let occ = occurrence(
            &b.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &b.pen.iss,
                occurrence_key_id: &b2.pen.iss,
                device_class: "phone",
                asserted_at_ms: 2_100,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head_b.0,
                further_heads: &[],
                cites: &[rec2_row.0],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::Community(&group),
            },
        )
        .expect("occurrence draft");
        let by_voice = sign(&b, &occ).await;
        let by_new = sign(&b2, &further_voice(&by_voice, &b2.pen).expect("voice")).await;
        second_device = vec![rec2, by_voice, by_new];
    }
    Room {
        a,
        b,
        c,
        d,
        b2,
        group,
        head_a,
        tip: prev,
        base,
        second_device,
    }
}

impl Room {
    fn expected_after_removal(&self) -> BTreeSet<String> {
        [&self.a, &self.b, &self.c]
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
        let w = room(dsn, true).await;
        let store = &w.a.engine;
        put_all(store, &w.base, "step 1: the room").await;
        put_all(store, &w.second_device, "step 2: B's second key").await;
        assert_eq!(
            roster_of(store, &w.group)
                .await
                .expect("step 3: the room reads")
                .len(),
            4,
            "the room has four voices"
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
    let w = room(dsn, true).await;
    let store = &w.a.engine;
    put_all(store, &w.base, "step 1: the room").await;
    put_all(store, &w.second_device, "step 2: B's second key").await;
    let (rm, voices) = w.removal(VoiceEntries::NoneCited, &w.b2).await;
    put(store, &rm, "step 3: the removal").await;
    put_all(store, &voices, "step 4: the further voices").await;
    println!(
        "NOT NAMED: roster after the removal = {:?}",
        roster_of(store, &w.group).await
    );
}

/// Everyone has one device: the removal reads as it does when it names none.
async fn one_device_reads_as_before(dsn: &str) {
    for named in [false, true] {
        let w = room(dsn, false).await;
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
