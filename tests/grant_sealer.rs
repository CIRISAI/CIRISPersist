//! A key grant concludes only where its SIGNER is its sealer (CC 3.1.3, the
//! `key_grant` row: "sealer-only"; CC 4.4.3.16: "Only the minter grants its
//! own epochs"). Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
//!
//! - content at `self`: a stranger's well-formed grant naming the owner
//!   concludes nothing and takes no slot; the owner's wrap is the one served,
//!   even where a wrap reached the slot first;
//! - a grant signed by a device revoked AFTER the grant still concludes
//!   (judged at the row, CC 2.7.7);
//! - epoch, in a public room and in a private one: the minter's grant
//!   concludes; a member's row claiming the minter's name does not, and
//!   reaches nobody; the holder's forward (one switch,
//!   `key_grants::HOLDER_MAY_FORWARD`) is witnessed under both settings.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

#[path = "common/grant_all.rs"]
mod grant_all;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::key_grants::RoomGrants;
use ciris_persist::ask::key_grants::{
    concluded_grants_to, concluded_grants_to_waiting, grant_reading, reading_with, unreached,
    ConcludedBy, GrantReading, HOLDER_MAY_FORWARD,
};
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, forward_grant, found_room, further_voice, key_grant,
    key_grant_signed, key_record, occurrence, propose_member, revoke_key, BindingScope, Change,
    Founder, Founding, GrantAt, GrantAxis, GrantPlacement, GrantTo, GroupKind, KeyRecord,
    KeyRevocation, Occurrence, OccurrenceKind, Pen, Proposal, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::{devices_of, group_id32, person_of_key, roster_heads, wrap_set_to};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::collections::BTreeSet;
use std::sync::Arc;

const ALG: &str = "x25519_mlkem768_aes256_gcm_hkdf_sha256";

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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "grant-sealer").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("grant-sealer-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("grant-sealer".into()),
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

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// Record that `writer`'s own row (its key record) sealed the blob at `sha`:
/// the sealer of a content grant is the blob's writer.
async fn seal(e: &Engine, writer: &Person, sha: &[u8; 32]) {
    let row = RowId::of_statement(&writer.record).expect("row id");
    let mut h = sha2::Sha256::new();
    h.update(sha);
    h.update(row.hex().as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    e.federation_directory()
        .put_disclosure_seal(&digest, sha, &row.hex(), "self-wrap", "self")
        .await
        .expect("seal");
}

/// The wrap a store holds for `(sha, key)`, as the table has it.
async fn slot(e: &Engine, sha: &[u8; 32], key: &str) -> Option<(String, String)> {
    use ciris_persist::federation::BlobStorage;
    if let Some(b) = e.sqlite_backend() {
        return b.get_at_rest_grant(sha, key).await.expect("slot");
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return b.get_at_rest_grant(sha, key).await.expect("slot");
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return b.get_at_rest_grant(sha, key).await.expect("slot");
        }
    }
    panic!("no backend");
}

/// Put a wrap straight into the table, as a pre-fix node's projection did.
async fn occupy(e: &Engine, sha: &[u8; 32], key: &str, wrap: &str) {
    use ciris_persist::federation::BlobStorage;
    if let Some(b) = e.sqlite_backend() {
        return b
            .put_at_rest_grant(sha, key, ALG, wrap, "self")
            .await
            .expect("occupy");
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return b
            .put_at_rest_grant(sha, key, ALG, wrap, "self")
            .await
            .expect("occupy");
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return b
                .put_at_rest_grant(sha, key, ALG, wrap, "self")
                .await
                .expect("occupy");
        }
    }
    panic!("no backend");
}

/// `dev` added to `p` at `self`, both voices held on `store`. The add's row
/// id and the device's record row id.
async fn add_device(store: &Engine, p: &Person, dev: &Person) -> (RowId, RowId) {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    store
        .put_edition2_statement(&dev_record, None)
        .await
        .expect("device record");
    let head = RowId::of_statement(&p.record).unwrap();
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
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    for st in [&by_p, &by_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("add held");
    }
    (
        RowId::of_statement(&by_p).unwrap(),
        RowId::of_statement(&dev_record).unwrap(),
    )
}

/// A content grant at `self`, the draft signed by `by` under `pen`.
async fn content_grant(
    by: &Person,
    pen: &Pen,
    to: &GrantTo<'_>,
    owner: &str,
    sha: [u8; 32],
    wrap: &[u8],
    at: u64,
) -> Vec<u8> {
    let d = key_grant(
        pen,
        to,
        &GrantAxis::Content {
            at_rest_sha256: sha,
            owner,
        },
        &GrantAt::SelfScope,
        ALG,
        wrap,
        at,
    )
    .expect("grant draft");
    by.engine.sign_draft(&d).await.expect("signs")
}

async fn read(e: &Engine, id: &RowId, forward: bool) -> GrantReading {
    let dir = e.federation_directory();
    let Loaded::Row(p) = load_row(dir.as_ref(), id).await.expect("load") else {
        panic!("the row is held");
    };
    norm(
        reading_with(dir.as_ref(), &p, forward)
            .await
            .expect("reading"),
    )
}

/// The reading with the arm that concluded it set aside: most witnesses ask
/// WHETHER a row concludes; [`arms`] asks by which arm.
fn norm(r: GrantReading) -> GrantReading {
    match r {
        GrantReading::Concludes { voice, key, .. } => GrantReading::Concludes {
            voice,
            key,
            by: ConcludedBy::Sealer,
        },
        o => o,
    }
}

async fn gr<D: ciris_persist::federation::FederationDirectory + ?Sized>(
    dir: &D,
    id: &RowId,
) -> Result<GrantReading, ciris_persist::ask::seats::AskError> {
    grant_reading(dir, id).await.map(norm)
}

// ------------------------------------------------------------------ content

async fn content_self(dsn: &str) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let s = person(dsn).await;
    let store = &p.engine;
    put(store, &p.record).await;
    put(store, &s.record).await;
    add_device(store, &p, &dev).await;
    let dir = store.federation_directory();
    let devices = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    let roster = devices
        .iter()
        .find(|d| d.key == dev.pen.iss)
        .expect("the added device is live")
        .roster_heads
        .clone();
    let to = GrantTo {
        voice: &p.pen.iss,
        key: &dev.pen.iss,
        roster: &roster,
    };
    let want = GrantReading::Concludes {
        voice: p.pen.iss.clone(),
        key: dev.pen.iss.clone(),
        by: ConcludedBy::Sealer,
    };

    // (1) The stranger's well-formed grant, naming the owner, BEFORE the
    // owner's: held, concluding nothing, and it takes no slot.
    let sha = [9u8; 32];
    seal(store, &p, &sha).await;
    let junk = content_grant(&s, &s.pen, &to, &p.pen.iss, sha, b"junk wrap", 3_000).await;
    let junk_id = put(store, &junk).await;
    assert_eq!(
        gr(dir.as_ref(), &junk_id).await.expect("reading"),
        GrantReading::NotSealer,
        "a stranger is not the content's sealer"
    );
    assert!(GrantReading::NotSealer.void_token().is_some());
    assert_eq!(
        slot(store, &sha, &dev.pen.iss).await,
        None,
        "the stranger's row alone projects nothing"
    );
    let own = content_grant(&p, &p.pen, &to, &p.pen.iss, sha, b"owner wrap", 3_001).await;
    let own_id = put(store, &own).await;
    assert_eq!(gr(dir.as_ref(), &own_id).await.expect("reading"), want);
    assert_eq!(
        slot(store, &sha, &dev.pen.iss).await,
        Some((ALG.into(), "owner wrap".into())),
        "the recipient is served the owner's wrap"
    );

    // (1b) A wrap that reached the slot BEFORE the sealer's (a node that
    // projected it on 62.7.0) does not block the sealer's.
    let sha2 = [10u8; 32];
    seal(store, &p, &sha2).await;
    occupy(store, &sha2, &dev.pen.iss, "pre-existing junk").await;
    let own2 = content_grant(&p, &p.pen, &to, &p.pen.iss, sha2, b"owner wrap 2", 3_002).await;
    put(store, &own2).await;
    assert_eq!(
        slot(store, &sha2, &dev.pen.iss).await,
        Some((ALG.into(), "owner wrap 2".into())),
        "the sealer's wrap replaces what reached the slot first"
    );

    // (2) A row under the owner's `iss` signed by a key that is not the
    // owner's: refused at the door, or held concluding nothing.
    seal(store, &p, &[11u8; 32]).await;
    let spoof = Pen {
        kid: s.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let st = content_grant(&s, &spoof, &to, &p.pen.iss, [11u8; 32], b"spoof", 3_003).await;
    match store.put_edition2_statement(&st, None).await {
        Err(e) => println!("the spoofed `iss` is refused at the door: {e}"),
        Ok(_) => {
            let id = RowId::of_statement(&st).unwrap();
            assert_eq!(
                gr(dir.as_ref(), &id).await.expect("reading"),
                // The held key records disprove the kid under that `iss`
                // (`kid_not_of_iss`): the forged row is not presented, so
                // there is no grant to read. (Before: `NotSealer`.)
                GrantReading::NotAGrant,
                "another key under the owner's `iss`"
            );
            assert_eq!(slot(store, &[11u8; 32], &dev.pen.iss).await, None);
        }
    }
}

/// The sealer is the blob's WRITER, read off the row that sealed it
/// (CC 4.4.3.16), never off the grant's own `owner` claim.
async fn content_owner_binding(dsn: &str) {
    let p = person(dsn).await;
    let s = person(dsn).await;
    let x = person(dsn).await;
    let store = &p.engine;
    for q in [&p, &s, &x] {
        put(store, &q.record).await;
    }
    let dir = store.federation_directory();
    let mut rosters = std::collections::BTreeMap::new();
    for q in [&p, &s, &x] {
        let heads = devices_of(
            dir.as_ref(),
            &q.pen.iss,
            false,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        .expect("devices")
        .iter()
        .find(|d| d.key == q.pen.iss)
        .expect("the genesis key is live")
        .roster_heads
        .clone();
        rosters.insert(q.pen.iss.clone(), heads);
    }
    fn own<'a>(
        q: &'a Person,
        rosters: &'a std::collections::BTreeMap<String, Vec<RowId>>,
    ) -> GrantTo<'a> {
        GrantTo {
            voice: &q.pen.iss,
            key: &q.pen.iss,
            roster: &rosters[&q.pen.iss],
        }
    }

    // (1) Someone else's blob: p wrote it; s grants it to s's own key naming
    // itself as owner. s is a seated voice of its own self scope, but not the
    // blob's writer.
    let sha = [30u8; 32];
    seal(store, &p, &sha).await;
    let st = content_grant(
        &s,
        &s.pen,
        &own(&s, &rosters),
        &s.pen.iss,
        sha,
        b"s takes it",
        3_000,
    )
    .await;
    let id = put(store, &st).await;
    assert_eq!(
        gr(dir.as_ref(), &id).await.expect("reading"),
        GrantReading::NotSealer,
        "owner = the signer, for a blob someone else wrote"
    );
    assert_eq!(slot(store, &sha, &s.pen.iss).await, None, "nothing taken");
    // p's own grant of its own blob concludes.
    let st = content_grant(
        &p,
        &p.pen,
        &own(&p, &rosters),
        &p.pen.iss,
        sha,
        b"p's own",
        3_001,
    )
    .await;
    let id = put(store, &st).await;
    assert_eq!(
        gr(dir.as_ref(), &id).await.expect("reading"),
        GrantReading::Concludes {
            voice: p.pen.iss.clone(),
            key: p.pen.iss.clone(),
            by: ConcludedBy::Sealer,
        }
    );

    // (2) A grant that arrives BEFORE its blob's sealing row waits on the
    // content, projects nothing, and concludes once the row lands.
    let sha = [31u8; 32];
    let st = content_grant(
        &p,
        &p.pen,
        &own(&p, &rosters),
        &p.pen.iss,
        sha,
        b"early",
        3_002,
    )
    .await;
    let id = put(store, &st).await;
    assert_eq!(
        gr(dir.as_ref(), &id).await.expect("reading"),
        GrantReading::AwaitsContent { address: sha },
        "no sealing row held: the reading waits on the content"
    );
    assert_eq!(slot(store, &sha, &p.pen.iss).await, None);
    seal(store, &p, &sha).await;
    assert_eq!(
        gr(dir.as_ref(), &id).await.expect("reading"),
        GrantReading::Concludes {
            voice: p.pen.iss.clone(),
            key: p.pen.iss.clone(),
            by: ConcludedBy::Sealer,
        },
        "the sealing row landed"
    );
    // The recipient's fetch finds it concluding and the slot is filled: a
    // device is not left out until some walk.
    assert_eq!(
        sealed(store, &p.pen.iss, &sha, &p.pen.iss).await,
        Some((ALG.into(), "early".into())),
        "the first touch after the seal projects the grant"
    );

    // (3) Two sealing rows for one address, different authors: a signer who
    // authored one concludes; a third party does not.
    let sha = [32u8; 32];
    seal(store, &p, &sha).await;
    seal(store, &s, &sha).await;
    for (who, want) in [(&p, true), (&s, true), (&x, false)] {
        let st = content_grant(
            who,
            &who.pen,
            &own(who, &rosters),
            &who.pen.iss,
            sha,
            b"two",
            3_003,
        )
        .await;
        let id = put(store, &st).await;
        let r = gr(dir.as_ref(), &id).await.expect("reading");
        assert_eq!(matches!(r, GrantReading::Concludes { .. }), want, "{r:?}");
    }
}

/// A FAMILY's blob: member B's grant of member A's blob to member C's key
/// concludes nothing, takes no slot, and does not displace A's grant; A's own
/// (and A's added device's) concludes.
async fn content_family(dsn: &str) {
    let (a, b, c, adev) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    let store = &a.engine;
    for p in [&a, &b, &c] {
        put(store, &p.record).await;
    }
    let founders = [&a, &b, &c].map(|p| Founder {
        key: p.pen.iss.clone(),
        role: Some("founder".into()),
    });
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Family,
            name: "kin",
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
    .expect("found");
    let fa = a.engine.sign_draft(&founded.draft).await.expect("sign");
    put(store, &fa).await;
    for p in [&b, &c] {
        let st = p
            .engine
            .sign_draft(&further_voice(&fa, &p.pen).unwrap())
            .await
            .expect("sign");
        put(store, &st).await;
    }
    add_device(store, &a, &adev).await;
    let dir = store.federation_directory();
    let gid = group_id32(&founded.group).expect("gid");
    let to_c = wrap_set_to(dir.as_ref(), &gid)
        .await
        .expect("wrap set")
        .into_iter()
        .find(|e| e.key == c.pen.iss)
        .expect("C's key is in the wrap set");
    let head = roster_heads(dir.as_ref(), &gid)
        .await
        .expect("heads")
        .heads
        .first()
        .copied()
        .expect("a head");
    let draft = |by: &Person, roster: Vec<RowId>, sha: [u8; 32], wrap: &'static [u8]| {
        key_grant_signed(
            &by.pen,
            &roster,
            &to_c.grant_to(),
            &GrantAxis::Content {
                at_rest_sha256: sha,
                owner: &a.pen.iss,
            },
            &GrantAt::Room {
                kind: GroupKind::Family,
                id: &founded.group,
                head: &head.0,
                further_heads: &[],
            },
            ALG,
            wrap,
            3_000,
        )
        .expect("draft")
    };
    let sha = [40u8; 32];
    seal(store, &a, &sha).await;
    // B (seated in the family, not the blob's writer) grants A's blob to C's key.
    let by_b = b
        .engine
        .sign_draft(&draft(&b, Vec::new(), sha, b"B's wrap"))
        .await
        .expect("signs");
    let by_b_id = put(store, &by_b).await;
    assert_eq!(
        gr(dir.as_ref(), &by_b_id).await.expect("reading"),
        GrantReading::NotSealer,
        "a seated member is not the blob's writer"
    );
    assert_eq!(slot(store, &sha, &c.pen.iss).await, None, "no slot taken");
    // A's own grant concludes and takes the slot.
    let by_a = a
        .engine
        .sign_draft(&draft(&a, Vec::new(), sha, b"A's wrap"))
        .await
        .expect("signs");
    let by_a_id = put(store, &by_a).await;
    let want = GrantReading::Concludes {
        voice: c.pen.iss.clone(),
        key: c.pen.iss.clone(),
        by: ConcludedBy::Sealer,
    };
    assert_eq!(gr(dir.as_ref(), &by_a_id).await.expect("reading"), want);
    assert_eq!(
        slot(store, &sha, &c.pen.iss).await,
        Some((ALG.into(), "A's wrap".into()))
    );
    // B's later grant does not displace A's.
    let again = b
        .engine
        .sign_draft(&draft(&b, Vec::new(), sha, b"B's second wrap"))
        .await
        .expect("signs");
    put(store, &again).await;
    assert_eq!(
        slot(store, &sha, &c.pen.iss).await,
        Some((ALG.into(), "A's wrap".into())),
        "B's row displaced nothing"
    );
    // A's added device, citing its own voice's roster, grants another blob.
    let a_roster = devices_of(
        dir.as_ref(),
        &a.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices")
    .into_iter()
    .find(|d| d.key == adev.pen.iss)
    .expect("live")
    .roster_heads;
    let sha2 = [41u8; 32];
    seal(store, &a, &sha2).await;
    let by_dev = adev
        .engine
        .sign_draft(&draft(&adev, a_roster.clone(), sha2, b"A's device wrap"))
        .await
        .expect("signs");
    let by_dev_id = put(store, &by_dev).await;
    assert_eq!(
        gr(dir.as_ref(), &by_dev_id).await.expect("reading"),
        want,
        "the writer's added device speaks for the writer"
    );
    assert_eq!(
        slot(store, &sha2, &c.pen.iss).await,
        Some((ALG.into(), "A's device wrap".into()))
    );
    // The writer re-issues the grant from its own key: it replaces the one its
    // added device wrote, the writer being one person.
    let reissue = a
        .engine
        .sign_draft(&draft(&a, Vec::new(), sha2, b"A re-issues"))
        .await
        .expect("signs");
    put(store, &reissue).await;
    assert_eq!(
        slot(store, &sha2, &c.pen.iss).await,
        Some((ALG.into(), "A re-issues".into())),
        "the writer's own key replaces its added device's grant"
    );
    // And the other way round: the added device re-issues what the writer's
    // key wrote.
    let from_dev = adev
        .engine
        .sign_draft(&draft(&adev, a_roster, sha2, b"A's device re-issues"))
        .await
        .expect("signs");
    put(store, &from_dev).await;
    assert_eq!(
        slot(store, &sha2, &c.pen.iss).await,
        Some((ALG.into(), "A's device re-issues".into())),
        "the added device replaces the writer's grant"
    );

    // TWO WRITERS of one address: B (an insider who holds the envelope)
    // authors its own row over the same digest. B's grant concludes (B is a
    // writer now) but its wrap never displaces the slot A's grant took.
    let sha3 = [42u8; 32];
    seal(store, &a, &sha3).await;
    let by_a3 = a
        .engine
        .sign_draft(&draft(&a, Vec::new(), sha3, b"A's good wrap"))
        .await
        .expect("signs");
    put(store, &by_a3).await;
    seal(store, &b, &sha3).await;
    let junk = key_grant_signed(
        &b.pen,
        &[],
        &to_c.grant_to(),
        &GrantAxis::Content {
            at_rest_sha256: sha3,
            owner: &b.pen.iss,
        },
        &GrantAt::Room {
            kind: GroupKind::Family,
            id: &founded.group,
            head: &head.0,
            further_heads: &[],
        },
        ALG,
        b"B's junk wrap",
        3_000,
    )
    .expect("draft");
    let junk = b.engine.sign_draft(&junk).await.expect("signs");
    let junk_id = put(store, &junk).await;
    assert!(
        matches!(
            grant_reading(dir.as_ref(), &junk_id)
                .await
                .expect("reading"),
            GrantReading::Concludes { .. }
        ),
        "the second writer's grant concludes"
    );
    assert_eq!(
        slot(store, &sha3, &c.pen.iss).await,
        Some((ALG.into(), "A's good wrap".into())),
        "C's slot still opens: the second writer's wrap displaced nothing"
    );
}

/// A grant signed by a device that is revoked AFTER the grant still
/// concludes: the key is judged at the row.
async fn device_signed_then_revoked_at(dsn: &str, revoked_after_ms: Option<u64>) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let store = &p.engine;
    put(store, &p.record).await;
    add_device(store, &p, &dev).await;
    let dir = store.federation_directory();
    let devices = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    let roster = devices
        .iter()
        .find(|d| d.key == dev.pen.iss)
        .expect("live")
        .roster_heads
        .clone();
    let to = GrantTo {
        voice: &p.pen.iss,
        key: &p.pen.iss,
        roster: &roster,
    };
    seal(store, &p, &[12u8; 32]).await;
    let st = content_grant(
        &dev,
        &dev.pen,
        &to,
        &p.pen.iss,
        [12u8; 32],
        b"by the device",
        3_000,
    )
    .await;
    let id = put(store, &st).await;
    let want = GrantReading::Concludes {
        voice: p.pen.iss.clone(),
        key: p.pen.iss.clone(),
        by: ConcludedBy::Sealer,
    };
    assert_eq!(
        gr(dir.as_ref(), &id).await.expect("reading"),
        want,
        "a device of the owner speaks for the owner"
    );

    // An honest revocation names the last rows its key signed: a row is
    // before the end where the end has it in its past, whatever it is dated.
    let named = [id.0];
    // The device revokes ITSELF afterwards (the door ends a key's liveness on
    // a revocation the key signs itself).
    let rev = revoke_key(
        &dev.pen,
        &KeyRevocation {
            revoked_key: &dev.pen.iss,
            revoked_after_ms,
            placement: GrantPlacement::Federation,
            cites: if revoked_after_ms.is_some() {
                &named
            } else {
                &[]
            },
            trusted_through: &[],
            asserted_at_ms: 9_000,
        },
    )
    .expect("revocation draft");
    let rs = dev.engine.sign_draft(&rev).await.expect("device signs");
    put(store, &rs).await;
    let after = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    assert!(
        after.iter().all(|d| d.key != dev.pen.iss),
        "PRECONDITION: the eviction concluded, the device is no longer live: {after:?}"
    );
    assert_eq!(
        gr(dir.as_ref(), &id).await.expect("reading"),
        if revoked_after_ms.is_some() {
            want
        } else {
            GrantReading::NotSealer
        },
        "a revocation that states a bound and names the grant keeps it; one \
         with no bound voids every row the key signed (CC 2.4.1.1)"
    );
}

async fn device_signed_then_revoked(dsn: &str) {
    device_signed_then_revoked_at(dsn, None).await;
}

async fn device_signed_then_revoked_with_a_bound(dsn: &str) {
    device_signed_then_revoked_at(dsn, Some(5_000)).await;
}

/// A roster eviction is not the key's own end (CC 2.4.1.1, CC 3.3.2): the
/// person removes a device from their list, and the grant it signed while it
/// was listed stands. The removal does not name the grant, as an ordinary one
/// does not: the two are concurrent.
async fn device_signed_then_removed(dsn: &str) {
    use ciris_persist::ask::produce::{evict_device, Eviction};
    let p = person(dsn).await;
    let (dev, other) = (person(dsn).await, person(dsn).await);
    let store = &p.engine;
    put(store, &p.record).await;
    let (added, record) = add_device(store, &p, &dev).await;
    let (other_added, _) = add_device(store, &p, &other).await;
    let dir = store.federation_directory();
    let live = || async {
        devices_of(
            store.federation_directory().as_ref(),
            &p.pen.iss,
            false,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        .expect("devices")
    };
    let roster = live()
        .await
        .iter()
        .find(|d| d.key == dev.pen.iss)
        .expect("live")
        .roster_heads
        .clone();
    let to = GrantTo {
        voice: &p.pen.iss,
        key: &p.pen.iss,
        roster: &roster,
    };
    let sha = [13u8; 32];
    seal(store, &p, &sha).await;
    let st = content_grant(&dev, &dev.pen, &to, &p.pen.iss, sha, b"listed", 3_000).await;
    let id = put(store, &st).await;
    let mut heads = [added.0, other_added.0];
    heads.sort_unstable();
    let ev = evict_device(
        &p.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 4_000,
            effective_at_ms: 4_000,
            head: &heads[0],
            further_heads: &heads[1..],
            cites: &[record.0, added.0],
            trusted_through: &[],
            asserted_at_ms: 4_000,
        },
    )
    .expect("eviction");
    let by_p = p.engine.sign_draft(&ev).await.expect("the person signs");
    put(store, &by_p).await;
    let as_p = Pen {
        kid: other.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let more = further_voice(&by_p, &as_p).expect("voice");
    put(store, &other.engine.sign_draft(&more).await.expect("signs")).await;
    let after = live().await;
    assert!(
        after.iter().all(|d| d.key != dev.pen.iss),
        "PRECONDITION: the device is off the list: {after:?}"
    );
    assert_eq!(
        grant_reading(dir.as_ref(), &id).await.expect("reading"),
        GrantReading::Concludes {
            voice: p.pen.iss.clone(),
            key: p.pen.iss.clone(),
            by: ConcludedBy::Sealer,
        },
        "what a listed device granted stands after it is removed"
    );
}

/// v63.4.0 (CC 2.4.1.1, CC 3.3.2): a device that revoked itself, with no
/// `revoked_after`, signs a grant that names its roster heads from before the
/// end. The key is live at those heads and its signature does not count: the
/// grant is held and concludes nothing.
async fn stale_past(dsn: &str) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let store = &p.engine;
    put(store, &p.record).await;
    add_device(store, &p, &dev).await;
    let dir = store.federation_directory();
    let before = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices")
    .into_iter()
    .find(|d| d.key == dev.pen.iss)
    .expect("live")
    .roster_heads;
    let rev = revoke_key(
        &dev.pen,
        &KeyRevocation {
            revoked_key: &dev.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 9_000,
        },
    )
    .expect("revocation draft");
    put(store, &dev.engine.sign_draft(&rev).await.expect("signs")).await;
    let after = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    assert!(after.iter().all(|d| d.key != dev.pen.iss), "evicted");
    let sha = [50u8; 32];
    seal(store, &p, &sha).await;
    let to = GrantTo {
        voice: &p.pen.iss,
        key: &p.pen.iss,
        roster: &before,
    };
    let st = content_grant(
        &dev,
        &dev.pen,
        &to,
        &p.pen.iss,
        sha,
        b"after eviction",
        10_000,
    )
    .await;
    let id = put(store, &st).await;
    assert_eq!(
        grant_reading(dir.as_ref(), &id).await.expect("reading"),
        GrantReading::NotSealer,
        "an evicted device's later grant is not the owner's"
    );
}

/// `sealed_slot` over the engine's backend: the wrap a slot serves.
async fn sealed(e: &Engine, voice: &str, sha: &[u8; 32], key: &str) -> Option<(String, String)> {
    use ciris_persist::ask::content_grants::sealed_slot;
    if let Some(b) = e.sqlite_backend() {
        return sealed_slot(b.as_ref(), voice, sha, key)
            .await
            .expect("sealed");
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return sealed_slot(b.as_ref(), voice, sha, key)
            .await
            .expect("sealed");
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return sealed_slot(b.as_ref(), voice, sha, key)
                .await
                .expect("sealed");
        }
    }
    panic!("no backend");
}

/// The slot with its `grant_row`.
async fn slot_row(
    e: &Engine,
    sha: &[u8; 32],
    key: &str,
) -> Option<(String, String, Option<String>)> {
    use ciris_persist::federation::BlobStorage;
    if let Some(b) = e.sqlite_backend() {
        return b.get_at_rest_grant_row(sha, key).await.expect("slot");
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return b.get_at_rest_grant_row(sha, key).await.expect("slot");
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return b.get_at_rest_grant_row(sha, key).await.expect("slot");
        }
    }
    panic!("no backend");
}

/// Write a slot with no `grant_row`, over whatever it held: a node upgraded
/// from before the column has every slot so.
async fn unprovenanced(e: &Engine, sha: &[u8; 32], key: &str, wrap: &str) {
    use ciris_persist::federation::BlobStorage;
    if let Some(b) = e.sqlite_backend() {
        return b
            .replace_at_rest_grant(sha, key, ALG, wrap, "self", None)
            .await
            .expect("seed");
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return b
            .replace_at_rest_grant(sha, key, ALG, wrap, "self", None)
            .await
            .expect("seed");
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return b
                .replace_at_rest_grant(sha, key, ALG, wrap, "self", None)
                .await
                .expect("seed");
        }
    }
    panic!("no backend");
}

/// The viewer read ([`read_for_viewer`]) over the engine's backend.
async fn viewer_read(
    e: &Engine,
    sha: &[u8; 32],
    key: &str,
) -> Result<Vec<u8>, ciris_persist::federation::BlobError> {
    use ciris_persist::federation::at_rest_cascade::orchestrate::read_for_viewer;
    if let Some(b) = e.sqlite_backend() {
        return read_for_viewer(b.as_ref(), sha, key).await;
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return read_for_viewer(b.as_ref(), sha, key).await;
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return read_for_viewer(b.as_ref(), sha, key).await;
        }
    }
    panic!("no backend");
}

/// A slot's provenance: a junk wrap on the owner's own node is not filled and
/// the owner's row takes the slot; a legitimate slot written before the
/// column is confirmed once, stamped, and writes no row.
async fn slot_provenance(dsn: &str) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let store = &p.engine;
    put(store, &p.record).await;
    add_device(store, &p, &dev).await;
    let dir = store.federation_directory();
    let roster = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices")
    .iter()
    .find(|d| d.key == dev.pen.iss)
    .expect("live")
    .roster_heads
    .clone();
    let to = GrantTo {
        voice: &p.pen.iss,
        key: &dev.pen.iss,
        roster: &roster,
    };
    let (voice, key) = (p.pen.iss.as_str(), dev.pen.iss.as_str());

    // (a) a pre-column junk wrap in the owner's own slot: no concluding row
    // stands behind it, so the slot is not filled (the walk would replace it,
    // a read would serve nothing).
    let sha = [20u8; 32];
    seal(store, &p, &sha).await;
    occupy(store, &sha, key, "pre-fix junk").await;
    assert_eq!(sealed(store, voice, &sha, key).await, None);
    let st = content_grant(&p, &p.pen, &to, voice, sha, b"owner wrap", 3_000).await;
    let id = put(store, &st).await;
    assert_eq!(
        sealed(store, voice, &sha, key).await,
        Some((ALG.into(), "owner wrap".into())),
        "the owner's row took the slot and the recipient is served its wrap"
    );
    assert_eq!(
        slot_row(store, &sha, key).await.and_then(|r| r.2),
        Some(id.hex()),
        "a slot written from a row names it"
    );

    // (b) a legitimate pre-column slot whose sealer row is held: stamped on
    // the first touch, filled, and no row is written.
    let sha2 = [21u8; 32];
    seal(store, &p, &sha2).await;
    let st2 = content_grant(&p, &p.pen, &to, voice, sha2, b"owner wrap two", 3_001).await;
    let id2 = put(store, &st2).await;
    unprovenanced(store, &sha2, key, "owner wrap two").await;
    assert_eq!(slot_row(store, &sha2, key).await.and_then(|r| r.2), None);
    let family =
        ciris_persist::federation::edition2::emit::family_of_dimension("key_grant:content:v1")
            .expect("family");
    let held_before = ciris_persist::ask::rows::rows_about_in_family(dir.as_ref(), &family, voice)
        .await
        .expect("rows")
        .len();
    assert_eq!(
        sealed(store, voice, &sha2, key).await,
        Some((ALG.into(), "owner wrap two".into())),
        "a legitimate slot is filled"
    );
    assert_eq!(
        slot_row(store, &sha2, key).await.and_then(|r| r.2),
        Some(id2.hex()),
        "stamped on first touch"
    );
    let held_after = ciris_persist::ask::rows::rows_about_in_family(dir.as_ref(), &family, voice)
        .await
        .expect("rows")
        .len();
    assert_eq!(held_before, held_after, "no grant row is written");

    // (d) the viewer read does not serve a slot no concluding row stands
    // behind: `NotGranted` for the junk, and past the gate (`NotHeld`, the
    // bytes are not here) once the owner's row has taken the slot.
    let sha3 = [22u8; 32];
    seal(store, &p, &sha3).await;
    occupy(store, &sha3, key, "pre-fix junk").await;
    assert!(
        matches!(
            viewer_read(store, &sha3, key).await,
            Err(ciris_persist::federation::BlobError::NotGranted { .. })
        ),
        "a junk slot authorizes no read"
    );
    let st3 = content_grant(&p, &p.pen, &to, voice, sha3, b"owner wrap three", 3_002).await;
    put(store, &st3).await;
    assert!(
        matches!(
            viewer_read(store, &sha3, key).await,
            Err(ciris_persist::federation::BlobError::NotHeld { .. })
        ),
        "the owner's slot passes the gate"
    );
}

// -------------------------------------------------------------------- epoch

/// What the epoch scenario runs over: one store, one room, the minter A, the
/// member B (who has a second key), and one other seated key.
struct Env<'a> {
    store: &'a Engine,
    group: String,
    minter: &'a Person,
    minter_voice: Option<RowId>,
    b: &'a Person,
    b_voice: Option<RowId>,
    /// Another voice's key (a public room's member C; a private room's A).
    other: String,
    /// B's second key.
    b_second: String,
    /// A key outside the room.
    stranger: &'a Person,
}

impl Env<'_> {
    /// A grant of `(group, minter, epoch)` to `key`, signed by `by`. With
    /// `entitling`, a holder's forward that cites the grant it stands on.
    async fn row(
        &self,
        by: &Person,
        voice: &Option<RowId>,
        key: &str,
        epoch: u64,
        entitling: Option<&RowId>,
        tag: &str,
    ) -> RowId {
        let st = self
            .row_with(by, voice, key, epoch, entitling, tag, None)
            .await;
        put(self.store, &st).await
    }

    /// As [`Env::row`]; with `community`, the draft's `community` member is
    /// REPLACED by hand (the producer refuses a mismatch) and re-signed.
    #[allow(clippy::too_many_arguments)]
    async fn row_with(
        &self,
        by: &Person,
        voice: &Option<RowId>,
        key: &str,
        epoch: u64,
        entitling: Option<&RowId>,
        tag: &str,
        community: Option<&str>,
    ) -> Vec<u8> {
        let dir = self.store.federation_directory();
        let gid = group_id32(&self.group).expect("gid");
        let wt = wrap_set_to(dir.as_ref(), &gid).await.expect("wrap set");
        let e = wt
            .iter()
            .find(|e| e.key == key)
            .unwrap_or_else(|| panic!("{key} is in the wrap set"));
        let heads = roster_heads(dir.as_ref(), &gid).await.expect("heads").heads;
        let head = heads.first().expect("a roster head");
        let placement = match voice {
            None => GrantAt::Room {
                kind: GroupKind::Community,
                id: &self.group,
                head: &head.0,
                further_heads: &[],
            },
            Some(v) => GrantAt::PrivateRoom {
                kind: GroupKind::Community,
                id: &self.group,
                head: &head.0,
                further_heads: &[],
                voice: &v.0,
            },
        };
        // The signer's own voice roster heads, cited so a key added after the
        // room was founded is seated in the row's past.
        let signer_roster = match person_of_key(
            dir.as_ref(),
            &by.pen.iss,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        .expect("person")
        {
            Some(person) => devices_of(
                dir.as_ref(),
                &person,
                false,
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await
            .expect("devices")
            .into_iter()
            .find(|d| d.key == by.pen.iss)
            .map(|d| d.roster_heads)
            .unwrap_or_default(),
            None => Vec::new(),
        };
        let wrap = format!("wrap {epoch} to {key} by {} {tag}", by.pen.iss);
        let axis = GrantAxis::Epoch {
            community: &self.group,
            minter: &self.minter.pen.iss,
            epoch,
        };
        let d = match entitling {
            None => key_grant_signed(
                &by.pen,
                &signer_roster,
                &e.grant_to(),
                &axis,
                &placement,
                ALG,
                wrap.as_bytes(),
                3_100 + epoch,
            ),
            Some(en) => forward_grant(
                &by.pen,
                &signer_roster,
                &e.grant_to(),
                en,
                &axis,
                &placement,
                ALG,
                wrap.as_bytes(),
                3_100 + epoch,
            ),
        }
        .expect("grant draft");
        let d = match community {
            None => d,
            Some(c) => {
                let v = ciris_verify_core::cde::decode(&d.payload).expect("payload");
                let v = ciris_persist::federation::edition2::emit::with_member(
                    v,
                    "community",
                    ciris_verify_core::cde::Value::Text(c.to_owned()),
                )
                .expect("member");
                let family = ciris_persist::federation::edition2::emit::family_of_dimension(
                    "key_grant:epoch:v1",
                )
                .expect("family");
                ciris_persist::federation::edition2::emit::draft_row(
                    &by.pen.kid,
                    &by.pen.iss,
                    &e.voice,
                    "scores",
                    &family,
                    &v,
                )
                .expect("forged draft")
            }
        };
        by.engine.sign_draft(&d).await.expect("signs")
    }

    async fn unreached(&self, epoch: u64) -> BTreeSet<String> {
        let dir = self.store.federation_directory();
        unreached(dir.as_ref(), &self.group, &self.minter.pen.iss, epoch)
            .await
            .expect("unreached")
            .into_iter()
            .map(|t| t.key)
            .collect()
    }

    /// The rows `concluded_grants_to` returns for `voice`.
    async fn concluded_to(&self, voice: &str) -> Vec<(RowId, String)> {
        let dir = self.store.federation_directory();
        concluded_grants_to(dir.as_ref(), &voice.to_owned())
            .await
            .expect("concluded grants")
    }

    /// The one call over every epoch of the scenario, for the minter's device
    /// and for B's: as `grantable` says mint by mint.
    async fn one_call(&self, when: &str) -> [RoomGrants; 2] {
        let dir = self.store.federation_directory();
        let minter = &self.minter.pen.iss;
        let held: Vec<(String, u64)> = (0..=6).map(|e| (minter.clone(), e)).collect();
        let ask = |who: &'static str, v: String| {
            let (dir, held, group) = (dir.clone(), held.clone(), self.group.clone());
            let when = format!("{when}, {who}");
            async move { grant_all::as_one_by_one(dir.as_ref(), &group, &held, &v, &v, &when).await }
        };
        [
            ask("the minter", minter.clone()).await,
            ask("B", self.b.pen.iss.clone()).await,
        ]
    }

    /// The row reads `NotSealer` under both settings of the forward.
    async fn nothing(&self, id: &RowId, what: &str) {
        for fwd in [false, true] {
            assert_eq!(
                read(self.store, id, fwd).await,
                GrantReading::NotSealer,
                "{what} (holder may forward: {fwd})"
            );
        }
    }
}

async fn epoch_scenario(env: &Env<'_>) {
    let (a, b) = (env.minter, env.b);
    let a_voice = &env.minter_voice;
    let b_voice = &env.b_voice;
    let concludes = |voice: &Person, key: &str| GrantReading::Concludes {
        voice: voice.pen.iss.clone(),
        key: key.to_owned(),
        by: ConcludedBy::Sealer,
    };
    let b_key = b.pen.iss.clone();

    // A STRANGER, outside the room, claims the minter's mint to a seated
    // member's key; so does a member (B) to another voice's key, and to its
    // own key while holding nothing. Nothing concludes, and nobody is reached.
    let stranger = env
        .row(env.stranger, b_voice, &b_key, 1, None, "stranger")
        .await;
    env.nothing(&stranger, "a stranger outside the room").await;
    let cross = env.row(b, b_voice, &env.other, 1, None, "").await;
    env.nothing(&cross, "a member's row to another voice's key")
        .await;
    let own_none = env.row(b, b_voice, &b_key, 1, None, "").await;
    env.nothing(&own_none, "B holds no grant of the mint").await;
    let un = env.unreached(1).await;
    assert!(
        un.contains(&env.other) && un.contains(&b_key),
        "junk reaches nobody: {un:?}"
    );
    assert!(
        env.concluded_to(&b_key).await.is_empty(),
        "concluded_grants_to returns none of the junk"
    );
    env.one_call("junk only").await;

    // The minter's grants conclude, are returned, and reach.
    let to_b = env.row(a, a_voice, &b_key, 1, None, "").await;
    assert_eq!(read(env.store, &to_b, false).await, concludes(b, &b_key));
    assert_eq!(read(env.store, &to_b, true).await, concludes(b, &b_key));
    let [_, of_b] = env.one_call("B is granted epoch 1").await;
    if let Some(m) = of_b.mints.iter().find(|m| m.epoch == 1) {
        assert_eq!(m.entitling, Some(to_b), "what B's forward cites");
        assert!(m.to.iter().any(|t| t.to.key == env.b_second));
    }
    assert_eq!(
        env.concluded_to(&b_key).await,
        vec![(to_b, b_key.clone())],
        "concluded_grants_to returns the minter's grant, and only it"
    );
    let to_other = env.row(a, a_voice, &env.other, 1, None, "").await;
    assert!(
        matches!(
            read(env.store, &to_other, false).await,
            GrantReading::Concludes { .. }
        ),
        "the minter's grant to the other key concludes"
    );
    let reached = env.unreached(1).await;
    assert!(
        !reached.contains(&b_key) && !reached.contains(&env.other),
        "the minter's grants reach: {reached:?}"
    );
    env.one_call("both are granted epoch 1").await;

    // The holder's forward. Without a cite of the entitling grant it
    // concludes nothing under either setting, though the node holds it.
    let uncited = env.row(b, b_voice, &env.b_second, 1, None, "uncited").await;
    env.nothing(&uncited, "a forward that cites nothing").await;
    // Citing a grant of ANOTHER mint (epoch 0), or a grant to ANOTHER voice,
    // entitles nothing.
    let to_b_epoch0 = env.row(a, a_voice, &b_key, 0, None, "").await;
    let wrong_mint = env
        .row(
            b,
            b_voice,
            &env.b_second,
            1,
            Some(&to_b_epoch0),
            "wrong mint",
        )
        .await;
    env.nothing(&wrong_mint, "a forward citing another mint's grant")
        .await;
    let wrong_voice = env
        .row(b, b_voice, &env.b_second, 1, Some(&to_other), "wrong voice")
        .await;
    env.nothing(&wrong_voice, "a forward citing a grant to another voice")
        .await;
    // Citing the minter's grant to the author's voice: one switch decides.
    let fwd = env
        .row(b, b_voice, &env.b_second, 1, Some(&to_b), "cited")
        .await;
    assert_eq!(
        read(env.store, &fwd, false).await,
        GrantReading::NotSealer,
        "with the forward off, a member's row is nothing"
    );
    assert_eq!(
        read(env.store, &fwd, true).await,
        concludes(b, &env.b_second),
        "with the forward on, a holder wraps to its own other key"
    );
    assert_eq!(
        env.unreached(1).await.contains(&env.b_second),
        !HOLDER_MAY_FORWARD,
        "the reach follows the shipped switch"
    );
    env.one_call("B forwarded epoch 1").await;
    // A forward to another voice's key is nothing even when it cites the
    // holder's own entitling grant.
    let wrong_key = env
        .row(b, b_voice, &env.other, 1, Some(&to_b), "to another voice")
        .await;
    env.nothing(&wrong_key, "a holder's row to another voice's key")
        .await;
    // Two hops: a forward that cites the first forward stands on the minter's
    // grant through it. One that cites an UNENTITLED forward stands on nothing.
    let hop2 = env.row(b, b_voice, &b_key, 1, Some(&fwd), "hop two").await;
    assert_eq!(read(env.store, &hop2, false).await, GrantReading::NotSealer);
    assert_eq!(read(env.store, &hop2, true).await, concludes(b, &b_key));
    let hop2_bad = env
        .row(b, b_voice, &b_key, 1, Some(&uncited), "hop two, unentitled")
        .await;
    env.nothing(&hop2_bad, "a forward citing an unentitled forward")
        .await;

    // An earlier epoch: B holds epoch 1, not epoch 0 through a non-minter.
    let early_own = env.row(b, b_voice, &env.b_second, 0, None, "").await;
    env.nothing(&early_own, "an earlier epoch B holds no grant of")
        .await;
    let early_other = env.row(b, b_voice, &env.other, 0, None, "").await;
    env.nothing(&early_other, "an earlier epoch to another voice's key")
        .await;
    assert!(
        env.unreached(0).await.contains(&env.other),
        "the earlier epoch reaches nobody through a non-minter"
    );
    env.one_call("an earlier epoch").await;
    arms(env).await;
    env.one_call("epochs 3 and 4").await;
    edges(env).await;
    env.one_call("a long chain").await;
}

/// A mint row of the wrong room, and the chain bound.
async fn edges(env: &Env<'_>) {
    let (a, b) = (env.minter, env.b);
    let (a_voice, b_voice) = (&env.minter_voice, &env.b_voice);
    let b_key = b.pen.iss.clone();
    // Item 4: `community` is not the room the row is placed at: the mint
    // identity, the reach index and the holder arm read `community`, the room
    // read comes from the placement. The door refuses the row (CC 2.1;
    // CIRISVerify 27.4.0; before, it was held and concluded nothing).
    let other_room = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &["urn:another-founder"],
        1000,
        &[7u8; 32],
    );
    let wrong = env
        .row_with(a, a_voice, &b_key, 5, None, "", Some(&other_room))
        .await;
    let refused = match env.store.put_edition2_statement(&wrong, None).await {
        Ok(r) => panic!("a `community` that is not the placement id is kept: {r:?}"),
        Err(e) => e.to_string(),
    };
    assert!(refused.contains("community_id"), "{refused}");
    // The forward chain: every hop of cites that reaches the minter's row
    // concludes. v63.4.0: the Kernel follows it with no depth bound (the 9th
    // hop waited before).
    let root = env.row(a, a_voice, &b_key, 6, None, "").await;
    let keys = [env.b_second.clone(), b_key.clone()];
    let mut prev = root;
    let mut chain = Vec::new();
    for i in 0..9 {
        let id = env
            .row(
                b,
                b_voice,
                &keys[i % 2],
                6,
                Some(&prev),
                &format!("hop {i}"),
            )
            .await;
        chain.push(id);
        prev = id;
    }
    let dir = env.store.federation_directory();
    let judge = |id: RowId| {
        let dir = dir.clone();
        async move {
            let Loaded::Row(p) = load_row(dir.as_ref(), &id).await.expect("load") else {
                panic!("held");
            };
            reading_with(dir.as_ref(), &p, true).await
        }
    };
    assert!(
        matches!(judge(chain[7]).await, Ok(GrantReading::Concludes { .. })),
        "8 hops conclude"
    );
    match judge(chain[8]).await {
        Ok(GrantReading::Concludes {
            by: ConcludedBy::Holder { entitling },
            ..
        }) => assert_eq!(entitling, root, "the 9th hop reaches the minter's row"),
        other => panic!("the 9th hop: {other:?}"),
    }
}

/// A key reached by BOTH the minter's grant and a holder's forward: the list
/// names the minter's row first, the kinds are right, and the order does not
/// depend on which row arrived first.
async fn arms(env: &Env<'_>) {
    let (a, b) = (env.minter, env.b);
    let (a_voice, b_voice) = (&env.minter_voice, &env.b_voice);
    let b_key = b.pen.iss.clone();
    let dir = env.store.federation_directory();
    // Epoch 3: the forward arrives BEFORE the minter's own grant to the key.
    let to_b3 = env.row(a, a_voice, &b_key, 3, None, "").await;
    let fwd3 = env
        .row(b, b_voice, &env.b_second, 3, Some(&to_b3), "fwd first")
        .await;
    let sealer3 = env.row(a, a_voice, &env.b_second, 3, None, "").await;
    // Epoch 4: the minter's grant arrives BEFORE the forward.
    let to_b4 = env.row(a, a_voice, &b_key, 4, None, "").await;
    let sealer4 = env.row(a, a_voice, &env.b_second, 4, None, "").await;
    let fwd4 = env
        .row(b, b_voice, &env.b_second, 4, Some(&to_b4), "fwd second")
        .await;
    let held = concluded_grants_to_waiting(dir.as_ref(), &b_key, true)
        .await
        .expect("held")
        .held;
    let pos = |id: &RowId| {
        held.iter()
            .position(|(r, _, _)| r == id)
            .unwrap_or_else(|| panic!("{id:?} concludes: {held:?}"))
    };
    for (fwd, sealer, entitling) in [(&fwd3, &sealer3, &to_b3), (&fwd4, &sealer4, &to_b4)] {
        assert_eq!(held[pos(sealer)].2, ConcludedBy::Sealer);
        assert_eq!(
            held[pos(fwd)].2,
            ConcludedBy::Holder {
                entitling: *entitling
            },
            "the forward names the sealer's row at the root of its chain"
        );
        assert!(pos(sealer) < pos(fwd), "the minter's row comes first");
    }
    let first_holder = held
        .iter()
        .position(|(_, _, by)| !matches!(by, ConcludedBy::Sealer))
        .expect("a holder row");
    assert!(
        held[first_holder..]
            .iter()
            .all(|(_, _, by)| !matches!(by, ConcludedBy::Sealer)),
        "every sealer-concluded row precedes any holder-concluded row"
    );
    let plain = concluded_grants_to(dir.as_ref(), &b_key)
        .await
        .expect("plain");
    assert_eq!(
        plain.iter().map(|(r, _)| *r).collect::<Vec<_>>(),
        held.iter().map(|(r, _, _)| *r).collect::<Vec<_>>(),
        "concluded_grants_to keeps the order"
    );
}

/// A public (identity) community of A, B and C; B has a second device.
async fn epoch_public(dsn: &str) {
    let (a, b, c, dev) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    let stranger = person(dsn).await;
    let store = &a.engine;
    put(store, &stranger.record).await;
    for p in [&a, &b, &c] {
        put(store, &p.record).await;
    }
    let founders = [&a, &b, &c].map(|p| Founder {
        key: p.pen.iss.clone(),
        role: None,
    });
    let holder = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "epochs",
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
    let fa = a.engine.sign_draft(&founded.draft).await.expect("sign");
    put(store, &fa).await;
    for p in [&b, &c] {
        let st = p
            .engine
            .sign_draft(&further_voice(&fa, &p.pen).unwrap())
            .await
            .expect("sign");
        put(store, &st).await;
    }
    add_device(store, &b, &dev).await;
    let env = Env {
        store,
        group: founded.group,
        minter: &a,
        minter_voice: None,
        b: &b,
        b_voice: None,
        other: c.pen.iss.clone(),
        b_second: dev.pen.iss.clone(),
        stranger: &stranger,
    };
    epoch_scenario(&env).await;

    // B3: the minter's SECOND device signs its grant (a key added to the
    // minter's self roster after the room was founded). An honest grant from a
    // non-genesis key concludes.
    let adev = person(dsn).await;
    add_device(store, &a, &adev).await;
    let by_second = env
        .row(
            &adev,
            &None,
            &b.pen.iss,
            2,
            None,
            "by the minter's second device",
        )
        .await;
    assert_eq!(
        read(store, &by_second, false).await,
        GrantReading::Concludes {
            voice: b.pen.iss.clone(),
            key: b.pen.iss.clone(),
            by: ConcludedBy::Sealer,
        },
        "the minter's added device signs the minter's grant"
    );
    // The holder's forward signed by B's added device, standing on that grant.
    let fwd = env
        .row(
            &dev,
            &None,
            &dev.pen.iss,
            2,
            Some(&by_second),
            "forward by B's device",
        )
        .await;
    assert_eq!(read(store, &fwd, false).await, GrantReading::NotSealer);
    assert_eq!(
        read(store, &fwd, true).await,
        GrantReading::Concludes {
            voice: b.pen.iss.clone(),
            key: dev.pen.iss.clone(),
            by: ConcludedBy::Sealer,
        },
        "a forward signed by the holder's added device"
    );
}

/// A room key record for `p` in `group`, its seat committed to `person`.
async fn room_key(
    group: &str,
    p: &Person,
    person: &str,
    n: u8,
    at: u64,
    voice: Option<&str>,
) -> Vec<u8> {
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, person, &[n; 32])
            .expect("commitment");
    let xw = vec![0x40u8 + n; 1216];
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
    p.engine.sign_draft(&rec).await.expect("sign")
}

/// A private pair room: founder room key RA (a voice of person PA), invitee
/// room key RB; RB has a second room key RB2.
async fn epoch_private(dsn: &str) {
    let ra = person(dsn).await;
    let rb = person(dsn).await;
    let rb2 = person(dsn).await;
    let pa = person(dsn).await;
    let pb = person(dsn).await;
    let stranger = person(dsn).await;
    let store = &ra.engine;
    put(store, &stranger.record).await;
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        1000,
        &nonce,
    );
    let rec_a = room_key(&group, &ra, &pa.pen.iss, 5, 900, None).await;
    let head_a = RowId::of_statement(&rec_a).unwrap();
    let rec_b = room_key(&group, &rb, &pb.pen.iss, 6, 1100, None).await;
    let head_b = RowId::of_statement(&rec_b).unwrap();
    let founders = [Founder {
        key: ra.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [ra.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &ra.pen,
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
    let fst = ra.engine.sign_draft(&f.draft).await.expect("sign");
    let founding = RowId::of_statement(&fst).unwrap();
    let prop = propose_member(
        &ra.pen,
        &rb.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 1_200,
            expires_at_ms: 9_000_000,
            voice: RoomVoice::Private(&head_a.0),
        },
    )
    .expect("proposal");
    let prop_st = ra.engine.sign_draft(&prop).await.expect("sign");
    let prop_row = RowId::of_statement(&prop_st).unwrap();
    let acc = accept_invitation(
        &rb.pen,
        GroupKind::Community,
        &group,
        &prop_row.0,
        None,
        &RoomVoice::Private(&head_b.0),
        &[],
        1_300,
    )
    .expect("acceptance");
    let acc_st = rb.engine.sign_draft(&acc).await.expect("sign");
    let acc_row = RowId::of_statement(&acc_st).unwrap();
    let wid = counted_widening(
        &ra.pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            member: &rb.pen.iss,
            head: &founding.0,
            further_heads: &[],
            effective_at_ms: 1_400,
            asserted_at_ms: 1_400,
            voice: RoomVoice::Private(&head_a.0),
        },
        &acc_row.0,
        None,
        1_400,
    )
    .expect("widening");
    let wid_st = ra.engine.sign_draft(&wid).await.expect("sign");
    // RB2: a further room key of RB's voice.
    let rec2 = room_key(
        &group,
        &rb2,
        &pb.pen.iss,
        7,
        2_000,
        Some(rb.pen.iss.as_str()),
    )
    .await;
    let rec2_row = RowId::of_statement(&rec2).unwrap();
    let occ = occurrence(
        &rb.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &rb.pen.iss,
            occurrence_key_id: &rb2.pen.iss,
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
    let by_voice = rb.engine.sign_draft(&occ).await.expect("the voice signs");
    let by_new = rb2
        .engine
        .sign_draft(&further_voice(&by_voice, &rb2.pen).expect("voice"))
        .await
        .expect("the new key signs");
    for st in [
        &pa.record, &pb.record, &rec_a, &rec_b, &fst, &prop_st, &acc_st, &wid_st, &rec2, &by_voice,
        &by_new,
    ] {
        put(store, st).await;
    }
    let env = Env {
        store,
        group,
        minter: &ra,
        minter_voice: Some(head_a),
        b: &rb,
        b_voice: Some(head_b),
        other: ra.pen.iss.clone(),
        b_second: rb2.pen.iss.clone(),
        stranger: &stranger,
    };
    epoch_scenario(&env).await;

    // B3, private: the MINTER's voice has a SECOND room key (ra2), and ra2
    // signs the minter's grant, citing its own voice's roster head.
    let ra2 = person(dsn).await;
    let rec3 = room_key(
        &env.group,
        &ra2,
        &pa.pen.iss,
        8,
        2_500,
        Some(ra.pen.iss.as_str()),
    )
    .await;
    let rec3_row = RowId::of_statement(&rec3).unwrap();
    let occ_a = occurrence(
        &ra.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &ra.pen.iss,
            occurrence_key_id: &ra2.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_600,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head_a.0,
            further_heads: &[],
            cites: &[rec3_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&env.group),
        },
    )
    .expect("occurrence draft");
    let by_ra = ra.engine.sign_draft(&occ_a).await.expect("the voice signs");
    let by_ra2 = ra2
        .engine
        .sign_draft(&further_voice(&by_ra, &ra2.pen).expect("voice"))
        .await
        .expect("the new key signs");
    for st in [&rec3, &by_ra, &by_ra2] {
        put(store, st).await;
    }
    let occ_row = RowId::of_statement(&by_ra).unwrap();
    let dir = store.federation_directory();
    let gid = group_id32(&env.group).expect("gid");
    let to_b = wrap_set_to(dir.as_ref(), &gid)
        .await
        .expect("wrap set")
        .into_iter()
        .find(|e| e.key == rb.pen.iss)
        .expect("B's key is in the wrap set");
    let room_head = roster_heads(dir.as_ref(), &gid)
        .await
        .expect("heads")
        .heads
        .first()
        .copied()
        .expect("a head");
    let mk = |roster: &[RowId]| {
        key_grant_signed(
            &ra2.pen,
            roster,
            &to_b.grant_to(),
            &GrantAxis::Epoch {
                community: &env.group,
                minter: &ra.pen.iss,
                epoch: 9,
            },
            &GrantAt::PrivateRoom {
                kind: GroupKind::Community,
                id: &env.group,
                head: &room_head.0,
                further_heads: &[],
                voice: &head_a.0,
            },
            ALG,
            b"by the minter's second room key",
            3_900,
        )
        .expect("draft")
    };
    // Citing nothing of its own voice: the key's seating is not in the row's
    // past, the grant concludes nothing (the failure B3 named).
    let bare = put(
        store,
        &ra2.engine.sign_draft(&mk(&[])).await.expect("signs"),
    )
    .await;
    assert_eq!(
        read(store, &bare, false).await,
        GrantReading::NotSealer,
        "a second room key citing nothing of its own voice"
    );
    let cited = put(
        store,
        &ra2.engine.sign_draft(&mk(&[occ_row])).await.expect("signs"),
    )
    .await;
    assert_eq!(
        read(store, &cited, false).await,
        GrantReading::Concludes {
            voice: rb.pen.iss.clone(),
            key: rb.pen.iss.clone(),
            by: ConcludedBy::Sealer,
        },
        "a second room key of the minter's voice, citing its voice's roster"
    );
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $f("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $f(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

/// ML-DSA-65 overflows a 2 MB test thread; run on a big one.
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

both!(content_at_self_by_a_stranger, content_self);
both!(
    a_revocation_with_no_bound_voids_what_the_device_signed,
    device_signed_then_revoked
);
both!(
    a_revocation_with_a_bound_keeps_what_was_signed_before_it,
    device_signed_then_revoked_with_a_bound
);
both!(a_grant_signed_after_the_keys_own_end, stale_past);
both!(a_slots_provenance, slot_provenance);
both!(content_in_a_family, content_family);
both!(content_owner_is_the_blobs_writer, content_owner_binding);
both!(epoch_in_a_public_room, epoch_public);
both!(epoch_in_a_private_room, epoch_private);
both!(
    a_removed_devices_earlier_grant_stands,
    device_signed_then_removed
);
