//! v63.6.0 (CIRISServer#1121) -- **what one row of a private room costs as the
//! room grows**. A room of up to eight people, each with a room key and a node
//! bound in the room, joins on one store. For every size: the time a statement
//! takes at the door, and how many full conclusions (the Kernel's seven steps)
//! it asks for. Every member mints after every join, and a host then asks, for
//! every mint, whom it has not reached. On sqlite and postgres.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::counters;
use ciris_persist::ask::key_grants::{grantable, grantable_all, unreached, GrantSigner};
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, key_grant, key_record,
    owner_binding, propose_member, BindingScope, Change, Founder, Founding, GrantAt, GrantAxis,
    GroupKind, KeyRecord, Pen, Proposal, RoomKeyFacts, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::{
    concluded_room, group_id32, node_member, wrap_set_to, NodeStanding,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::Instant;

const DAY: u64 = 86_400_000;
const NONE: VoiceEntries<'static> = VoiceEntries::NoneCited;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// A member: a room key, and the store of the device that holds it.
struct Member {
    store: Engine,
    pen: Pen,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn member(dsn: &str) -> Member {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "room-growth").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("room-growth-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("room-growth".into()),
    ));
    let store = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("store");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    Member {
        store,
        pen: Pen { kid, iss },
        key,
    }
}

async fn sign(m: &Member, d: &Draft) -> Vec<u8> {
    m.store.sign_draft(d).await.expect("sign")
}

/// The room key's record: the first row of its voice in the room.
async fn room_record(m: &Member, group: &str, at: u64) -> Vec<u8> {
    let person = ciris_verify_core::edition2::identity_ref(&fresh());
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &m.pen.kid, &person, &fresh())
            .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let d = key_record(&KeyRecord {
        key: &m.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    sign(m, &d).await
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

/// Puts `rows` and says what one of them cost: milliseconds, full conclusions,
/// conclusions answered from a kept one.
async fn put(store: &Engine, what: &str, rows: &[Vec<u8>]) -> (f64, f64, f64) {
    let (c0, t0) = (counters::counters(), Instant::now());
    for st in rows {
        let out = store.put_edition2_statement(st, None).await;
        out.unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    let (c1, n) = (counters::counters(), rows.len() as f64);
    (
        t0.elapsed().as_secs_f64() * 1000.0 / n,
        (c1.sets_concluded - c0.sets_concluded) as f64 / n,
        (c1.sets_concluded_shared - c0.sets_concluded_shared) as f64 / n,
    )
}

async fn grows(dsn: &str) {
    let people = std::env::var("ROOM_GROWTH_PEOPLE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6usize);
    let mut ms = vec![member(dsn).await];
    for _ in 1..people {
        ms.push(member("sqlite::memory:").await);
    }
    let mut nodes = Vec::new();
    for _ in 0..people {
        nodes.push(member("sqlite::memory:").await);
    }
    let a = &ms[0];
    let t0 = now_ms() - 4 * DAY;
    let nonce = fresh();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[a.pen.iss.as_str()],
        t0,
        &nonce,
    );
    let gid = group_id32(&group).expect("group id");
    let mut heads = Vec::new();
    let mut head = RowId([0; 32]);
    for i in 0..people {
        let (m, at) = (&ms[i], t0 + 10_000 * i as u64);
        // The newcomer's room key, its node, and the node's binding in the room.
        let rec = room_record(m, &group, at - 100).await;
        heads.push(row(&rec));
        let nd = key_record_draft(&nodes[i].key, &["node"], at - 100, None, None).expect("node");
        let mut rows = vec![rec, sign(&nodes[i], &nd).await];
        if i == 0 {
            let holders: [&str; 1] = [a.pen.iss.as_str()];
            let founded = found_room(
                &a.pen,
                &Founding {
                    kind: GroupKind::Community,
                    name: "growth",
                    founders: &[Founder {
                        key: a.pen.iss.clone(),
                        role: None,
                    }],
                    duty_holders: &[("moderate", &holders)],
                    consensus_protocol: "majority",
                    founded_at_ms: t0,
                    nonce: &nonce,
                    membership: Some("private"),
                    cites: &[heads[0].0],
                    voice: Some(&heads[0].0),
                },
            )
            .expect("found");
            let st = sign(a, &founded.draft).await;
            head = row(&st);
            rows.push(st);
        } else {
            let prop = propose_member(
                &a.pen,
                &m.pen.iss,
                &Proposal {
                    kind: GroupKind::Community,
                    group: &group,
                    head: &head.0,
                    role: None,
                    asserted_at_ms: at,
                    expires_at_ms: at + 7 * DAY,
                    voice: RoomVoice::Private(&heads[0].0),
                    voice_entries: NONE,
                },
            )
            .expect("proposal");
            let prop = sign(a, &prop).await;
            let acc = accept_invitation(
                &m.pen,
                GroupKind::Community,
                &group,
                &row(&prop).0,
                None,
                &RoomVoice::Private(&heads[i].0),
                &[],
                at + 10,
            )
            .expect("acceptance");
            let acc = sign(m, &acc).await;
            let wid = counted_widening(
                &a.pen,
                &Change {
                    kind: GroupKind::Community,
                    group: &group,
                    member: &m.pen.iss,
                    head: &head.0,
                    further_heads: &[],
                    effective_at_ms: at + 20,
                    asserted_at_ms: at + 20,
                    voice: RoomVoice::Private(&heads[0].0),
                    voice_entries: NONE,
                },
                &row(&acc).0,
                None,
                at + 20,
            )
            .expect("widening");
            let wid = sign(a, &wid).await;
            head = row(&wid);
            rows.extend([prop, acc, wid.clone()]);
            // Every member before them signs too.
            for other in &ms[1..i] {
                rows.push(sign(other, &further_voice(&wid, &other.pen).expect("voice")).await);
            }
        }
        let d = owner_binding(
            &m.pen,
            &nodes[i].pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::Community(&group),
            at + 30,
        )
        .expect("binding");
        let half = sign(m, &d).await;
        let other = further_voice(&half, &nodes[i].pen).expect("voice");
        rows.extend([half, sign(&nodes[i], &other).await]);
        let (each, full, kept) = put(&a.store, &format!("person {}", i + 1), &rows).await;

        let dir = a.store.federation_directory();
        let (c0, t) = (counters::counters(), Instant::now());
        for n in &nodes[..=i] {
            let k = ciris_verify_core::edition2::identity_ref_thumbprint(&n.pen.iss).expect("key");
            let s = node_member(dir.as_ref(), &gid, k).await.expect("read");
            assert!(matches!(s, NodeStanding::Through { .. }), "{s:?}");
        }
        let (c1, asks) = (counters::counters(), (i + 1) as f64);
        let presented = concluded_room(dir.as_ref(), &gid).await.expect("room");
        println!(
            "{} people, {} rows in the room's set: a statement {each:.0} ms, {full:.1} full, \
             {kept:.1} kept; where a node stands {:.0} ms, {:.1} full, {:.1} kept",
            i + 1,
            presented.presented().rows().len(),
            t.elapsed().as_secs_f64() * 1000.0 / asks,
            (c1.sets_concluded - c0.sets_concluded) as f64 / asks,
            (c1.sets_concluded_shared - c0.sets_concluded_shared) as f64 / asks,
        );

        // Every member mints for the room as it is now: one grant per key.
        let wrap = wrap_set_to(dir.as_ref(), &gid).await.expect("wrap set");
        assert_eq!(wrap.len(), i + 1);
        // A mint made a moment ago, no grant of it written: it goes to everybody.
        let me = GrantSigner {
            voice: &a.pen.iss,
            key: &a.pen.iss,
        };
        let new = [(a.pen.iss.clone(), i as u64)];
        let first = grantable_all(dir.as_ref(), &group, &new, me).await;
        let first = first.expect("the new mint");
        assert_eq!(first.mints.len(), 1, "{first:?}");
        assert!(!first.mint_next, "a new mint, also of somebody alone");
        assert_eq!(first.mints[0].to.len(), i + 1, "{first:?}");
        for r in &first.mints[0].to {
            assert_eq!((r.head, r.cite.len()), (Some(head), 0));
            assert!(r.kem_xwing_pubkey.as_ref().is_some_and(|k| k.len() == 1216));
        }
        let mut grants = Vec::new();
        for (j, m) in ms[..=i].iter().enumerate() {
            for w in &wrap {
                let d = key_grant(
                    &m.pen,
                    &w.grant_to(),
                    &GrantAxis::Epoch {
                        community: &group,
                        minter: &m.pen.iss,
                        epoch: i as u64,
                    },
                    &GrantAt::PrivateRoom {
                        kind: GroupKind::Community,
                        id: &group,
                        head: &head.0,
                        further_heads: &[],
                        voice: &heads[j].0,
                    },
                    "x25519_mlkem768_aes256_gcm_hkdf_sha256",
                    format!("wrap {i} {j}").as_bytes(),
                    at + 40,
                )
                .expect("grant");
                grants.push(sign(m, &d).await);
            }
        }
        let (each, full, kept) = put(&a.store, "grants", &grants).await;
        println!(
            "    {} grants: one {each:.0} ms, {full:.1} full, {kept:.1} kept",
            grants.len()
        );
        // The one call, before the mints are asked one by one.
        let held: Vec<(String, u64)> = (0..=i)
            .flat_map(|j| (j..=i).map(move |e| (j, e as u64)))
            .map(|(j, e)| (ms[j].pen.iss.clone(), e))
            .collect();
        for pass in ["first", "again"] {
            let (c0, t) = (counters::counters(), Instant::now());
            let all = grantable_all(dir.as_ref(), &group, &held, me).await;
            let all = all.expect("the one call");
            assert!(
                all.signer_seated && all.mints.is_empty() && !all.mint_next,
                "{all:?}"
            );
            let c1 = counters::counters();
            println!(
                "    {pass} one call over {} mints: {:.0} ms, {} full",
                held.len(),
                t.elapsed().as_secs_f64() * 1000.0,
                c1.sets_concluded - c0.sets_concluded,
            );
        }
        if i > 0 {
            let old = grantable(dir.as_ref(), &group, &a.pen.iss, i as u64 - 1).await;
            assert!(old.expect("read").unreached.is_empty(), "a closed mint");
        }
        for pass in ["first", "again"] {
            let (c0, t, mut mints) = (counters::counters(), Instant::now(), 0);
            for (j, m) in ms[..=i].iter().enumerate() {
                for epoch in j..=i {
                    let left = unreached(dir.as_ref(), &group, &m.pen.iss, epoch as u64);
                    let left = left.await.expect("unreached");
                    // Those who joined after the mint, and nobody else.
                    assert_eq!(left.len(), i - epoch, "minter {j}, epoch {epoch}");
                    mints += 1;
                }
            }
            let c1 = counters::counters();
            println!(
                "    {pass} pass over {mints} mints: {:.0} ms, {} full, {} kept",
                t.elapsed().as_secs_f64() * 1000.0,
                c1.sets_concluded - c0.sets_concluded,
                c1.sets_concluded_shared - c0.sets_concluded_shared,
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_room_grows() {
    grows("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_room_grows() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    grows(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
