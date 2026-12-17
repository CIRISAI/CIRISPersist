//! v62.0.3 — witnesses of the self/family content-grant cascade
//! (`key_grant:content:v1`, [`crate::ask::content_grants`]) on sqlite and on
//! postgres (`CIRIS_PERSIST_TEST_PG_URL`).
//!
//! Self: a person's `self` row with a blind note is sealed at rest; before
//! the person's second device is added nobody but the holder can have it;
//! when the device add is admitted the holder re-grants on its own, the
//! device is served the envelope and its own wrap (never plaintext), and the
//! device's node opens it to its digest. A stranger gets nothing. Once the
//! device is evicted it is served nothing, and a later row grants it
//! nothing.
//!
//! Family: a family row's note reaches a member seated after it was written;
//! a stranger gets nothing; once the member is removed a later row grants it
//! nothing and the earlier one is no longer served to it.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;

use crate::ask::disclosures::{held_disclosures, Fetched};
use crate::ask::produce::{
    accept_invitation, content_row, counted_removal, counted_widening, evict_device, found_room,
    further_voice, occurrence, propose_member, Change, ContentFacts, Eviction, Founder, Founding,
    GrantPlacement, GroupKind, Occurrence, OccurrenceKind, Pen, Proposal, RoomVoice,
};
use crate::federation::edition2::emit::{
    draft_row, family_of_dimension, key_record_draft, sorted_map, Draft,
};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::produce::{composite_public_key, signer_identity};
use crate::federation::erasable::{self, seal_draft, DisclosureSet};
use crate::federation::{BlobStorage, FederationDirectory};
use crate::signing::LocalSigner;
use crate::Engine;

struct Person {
    signer: Arc<LocalSigner>,
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn signer_of(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "content-grants").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("content-grants-{seed}"),
        Some(Arc::new(mldsa)),
        Some("content-grants".into()),
    ))
}

async fn person(seed: u8) -> Person {
    let signer = signer_of(seed);
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        signer,
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

async fn put(node: &Engine, st: &[u8]) {
    node.put_edition2_statement(st, None)
        .await
        .expect("the door takes it");
}

/// A device's content-KEM keys: those of the engine that IS the device.
async fn kem_of(device_node: &Engine) -> (Vec<u8>, Vec<u8>) {
    let id = device_node
        .sqlite_backend()
        .expect("sqlite")
        .load_or_init_content_kem_identity()
        .await
        .expect("kem");
    (
        B64.decode(id.x25519_pubkey_b64).unwrap(),
        B64.decode(id.ml_kem_768_pubkey_b64).unwrap(),
    )
}

/// `person` adds `device` (two voices), the device's KEM keys stated.
async fn add_device(node: &Engine, person: &Person, device: &Person, at: u64) -> Vec<Vec<u8>> {
    add_device_at(node, person, device, at, None).await
}

/// As [`add_device`], over roster head `head` (else the node's current one).
/// Returns `[record, person's voice, device's voice]`.
async fn add_device_at(
    node: &Engine,
    person: &Person,
    device: &Person,
    at: u64,
    head: Option<RowId>,
) -> Vec<Vec<u8>> {
    let dir = node.federation_directory();
    let (head, further) = match head {
        Some(h) => (h, Vec::new()),
        None => crate::federation::edition2::occurrence::current_roster_heads(
            dir.as_ref(),
            &person.pen.iss,
        )
        .await
        .unwrap()
        .expect("a roster head"),
    };
    let further: Vec<[u8; 32]> = further.iter().map(|r| r.0).collect();
    let (x, kem) = kem_of(&device.engine).await;
    let d = occurrence(
        &person.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &person.pen.iss,
            occurrence_key_id: &device.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: Some((&x, &kem)),
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &further,
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: crate::ask::produce::BindingScope::SelfScope,
        },
    )
    .expect("device add");
    let pst = sign(person, &d).await;
    let dst = sign(device, &further_voice(&pst, &device.pen).expect("voice")).await;
    let rec = device_record(person, device, at).await;
    // The device's record speaks as the person: filed once the add is held.
    for st in [&pst, &dst, &rec] {
        put(node, st).await;
    }
    vec![rec, pst, dst]
}

/// `device`'s `key:record` as a key of `person` (authored by the person,
/// signed by the device), as the Kernel's persons cases mint an occurrence
/// key's record.
async fn device_record(person: &Person, device: &Person, at: u64) -> Vec<u8> {
    use crate::federation::edition2::emit::{key_record_end, key_record_payload};
    let key = composite_public_key(&device.signer).await.expect("key");
    let payload = key_record_payload(
        &key,
        &["user"],
        &person.pen.iss,
        at,
        key_record_end(&["user"], at, None),
        None,
    )
    .expect("record payload");
    let d = draft_row(
        &device.pen.kid,
        &person.pen.iss,
        &device.pen.iss,
        "scores",
        "key:record",
        &payload,
    )
    .expect("record draft");
    sign(device, &d).await
}

async fn live_devices(node: &Engine, person: &str) -> Vec<String> {
    crate::ask::seats::devices_of(
        node.federation_directory().as_ref(),
        &person.to_owned(),
        false,
    )
    .await
    .expect("devices")
    .into_iter()
    .map(|d| d.key)
    .collect()
}

/// A `self` row by `p` with a blind note, as `p` signs it: (bare, presented,
/// row, set).
async fn self_note(p: &Person, note: &str, at: u64) -> (Vec<u8>, Vec<u8>, RowId, DisclosureSet) {
    let dim = "chat:message:v1";
    let payload = sorted_map(vec![
        (t("dimension"), t(dim)),
        (t("author"), t(&p.pen.iss)),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t(note))])),
    ]);
    let clear = draft_row(
        &p.pen.kid,
        &p.pen.iss,
        &p.pen.iss,
        "scores",
        &family_of_dimension(dim).expect("family"),
        &payload,
    )
    .expect("draft");
    blind(p, &clear).await
}

/// A hand-built `chat` payload whose body carries only a note, minted blind
/// as its family requires (CC 2.6.1.10: `chat:*` blinds `body.note`).
async fn blind(p: &Person, clear: &Draft) -> (Vec<u8>, Vec<u8>, RowId, DisclosureSet) {
    let b = seal_draft(clear, &["body.note"]).expect("sealed");
    blind_of(p, b).await
}

/// A producer's blind draft as `p` signs it and the set is presented.
async fn blind_of(p: &Person, b: erasable::BlindDraft) -> (Vec<u8>, Vec<u8>, RowId, DisclosureSet) {
    let bare = sign(p, &b.draft).await;
    let st = erasable::with_disclosures(&bare, &b.disclosures.disclosures).expect("present");
    let row = RowId::of_statement(&st).expect("row");
    (bare, st, row, b.disclosures)
}

async fn address_of<D: FederationDirectory + ?Sized>(dir: &D, set: &DisclosureSet) -> [u8; 32] {
    dir.disclosure_seal_of(&set.digests()[0])
        .await
        .unwrap()
        .expect("sealed")
}

/// The seal address of every disclosure in `set`, in order.
async fn addresses_of<D: FederationDirectory + ?Sized>(
    dir: &D,
    set: &DisclosureSet,
) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for d in set.digests() {
        out.push(dir.disclosure_seal_of(&d).await.unwrap().expect("sealed"));
    }
    out
}

/// The self body, on `node` (P's holding node over the backend under test).
async fn self_body(node: &Engine, p: &Person, d: &Person, e: &Person, x: &Person) {
    for q in [p, x] {
        put(node, &q.record).await;
        put(&d.engine, &q.record).await;
    }
    let dir = node.federation_directory();
    let note = "a note only my devices read";
    let (bare1, st1, row1, set1) = self_note(p, note, 2000).await;
    put(node, &st1).await;
    let addr1 = address_of(dir.as_ref(), &set1).await;
    // Before the device is added: nobody is served it.
    for who in [&d.pen.iss, &x.pen.iss] {
        assert_eq!(
            node.fetch_disclosures(who, &row1).await.expect("fetch"),
            Fetched::NotHeld,
            "no live grant, nothing leaves"
        );
    }

    // The device add, admitted: the holder re-grants on its own.
    let adds = add_device(node, p, d, 3000).await;
    assert!(
        live_devices(node, &p.pen.iss).await.contains(&d.pen.iss),
        "the Kernel reads the device as live"
    );
    let backend_grant = match node.sqlite_backend() {
        Some(b) => b.get_at_rest_grant(&addr1, &d.pen.iss).await.unwrap(),
        #[cfg(feature = "postgres")]
        None => node
            .postgres_backend()
            .expect("pg")
            .get_at_rest_grant(&addr1, &d.pen.iss)
            .await
            .unwrap(),
        #[cfg(not(feature = "postgres"))]
        None => unreachable!("a sqlite-only build has a sqlite backend"),
    };
    assert!(
        backend_grant.is_some(),
        "the device holds a grant on the envelope"
    );
    // A re-run adds nothing.
    let again = node.regrant_content(None).await.expect("regrant");
    assert!(again.granted.is_empty(), "{again:?}");

    let Fetched::Sealed(items) = node
        .fetch_disclosures(&d.pen.iss, &row1)
        .await
        .expect("fetch")
    else {
        panic!("the device is served the sealed disclosure");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].digest, set1.digests()[0]);
    assert!(
        !items[0]
            .envelope
            .windows(note.len())
            .any(|w| w == note.as_bytes()),
        "served sealed, never plaintext"
    );
    assert_eq!(
        node.fetch_disclosures(&x.pen.iss, &row1)
            .await
            .expect("fetch"),
        Fetched::NotHeld,
        "a stranger gets nothing"
    );

    // The device's own node keeps it and opens it to its digest.
    for st in &adds {
        put(&d.engine, st).await;
    }
    put(&d.engine, &bare1).await;
    let kept = d
        .engine
        .put_sealed_disclosures(&p.pen.iss, &row1, &items)
        .await
        .expect("kept");
    assert!(
        matches!(kept, crate::ask::content_grants::KeepSealed::Kept { ref stored, .. } if stored.len() == 1),
        "{kept:?}"
    );
    let (_, payload1) = crate::federation::edition2::liveness::statement_parts(&bare1).unwrap();
    let dd = d.engine.sqlite_backend().expect("sqlite");
    assert_eq!(
        held_disclosures(dd.as_ref(), &payload1).await.unwrap(),
        set1,
        "the seal opens to its digest on the second device"
    );

    // A third device E, then D is evicted by the count of the others (P and
    // E, as the Kernel's persons cases evict): D is served nothing, and a
    // later row grants it nothing.
    let d_add = RowId::of_statement(&adds[1]).expect("add row");
    let e_adds = add_device_at(node, p, e, 3500, Some(d_add)).await;
    // The roster is P and D now: D's voice too (the Kernel's persons case
    // `a3` is voiced by every key of the roster and the new one); D speaks
    // as P.
    let d_as_p = Pen {
        kid: d.pen.kid,
        iss: p.pen.iss.clone(),
    };
    put(
        node,
        &sign(d, &further_voice(&e_adds[1], &d_as_p).expect("voice")).await,
    )
    .await;
    assert!(
        live_devices(node, &p.pen.iss).await.contains(&e.pen.iss),
        "the Kernel reads E as live"
    );
    let e_add = RowId::of_statement(&e_adds[1]).expect("add row");
    let e_rec = RowId::of_statement(&e_adds[0]).expect("record row");
    let ev = evict_device(
        &p.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 4000,
            effective_at_ms: 4000,
            head: &e_add.0,
            further_heads: &[],
            cites: &[RowId::of_statement(&p.record).expect("record").0, e_rec.0],
            trusted_through: &[],
            asserted_at_ms: 4000,
        },
    )
    .expect("eviction");
    let ev_p = sign(p, &ev).await;
    let ev_e = sign(e, &further_voice(&ev_p, &e.pen).expect("voice")).await;
    put(node, &ev_p).await;
    put(node, &ev_e).await;
    assert!(
        !live_devices(node, &p.pen.iss).await.contains(&d.pen.iss),
        "the Kernel reads the device as evicted"
    );
    assert_eq!(
        node.fetch_disclosures(&d.pen.iss, &row1)
            .await
            .expect("fetch"),
        Fetched::NotHeld,
        "an evicted device is served nothing"
    );
    let (_, st2, row2, set2) = self_note(p, "after the eviction", 5000).await;
    put(node, &st2).await;
    let addr2 = address_of(dir.as_ref(), &set2).await;
    let g2 = match node.sqlite_backend() {
        Some(b) => b.get_at_rest_grant(&addr2, &d.pen.iss).await.unwrap(),
        #[cfg(feature = "postgres")]
        None => node
            .postgres_backend()
            .expect("pg")
            .get_at_rest_grant(&addr2, &d.pen.iss)
            .await
            .unwrap(),
        #[cfg(not(feature = "postgres"))]
        None => unreachable!("a sqlite-only build has a sqlite backend"),
    };
    assert!(g2.is_none(), "nothing new is granted to an evicted device");
    assert_eq!(
        node.fetch_disclosures(&d.pen.iss, &row2)
            .await
            .expect("fetch"),
        Fetched::NotHeld
    );
}

/// The family body, on `node` (A's holding node over the backend under test).
#[allow(clippy::too_many_arguments)]
async fn family_body(
    node: &Engine,
    a: &Person,
    b: &Person,
    bd: &Person,
    c: &Person,
    cd: &Person,
    x: &Person,
    words: bool,
) {
    for q in [a, b, c, x] {
        put(node, &q.record).await;
    }
    let dir = node.federation_directory();
    add_device(node, b, bd, 1500).await;
    add_device(node, c, cd, 1600).await;
    let founders: Vec<Founder> = [a, b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Family,
            name: "home",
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
    .expect("found");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).expect("voice")).await;
    put(node, &fa).await;
    put(node, &fb).await;
    let founding = RowId::of_statement(&fa).unwrap();
    let group = founded.group.clone();

    // `words`: the row carries `text` beside `note`, as a real chat row does;
    // the family blinds both (CC 2.6.1.10), so it holds two disclosures.
    let note_row = |head: [u8; 32], at: u64, note: &'static str| {
        let group = group.clone();
        async move {
            let facts = ContentFacts {
                kind: GroupKind::Family,
                group: &group,
                head: &head,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            };
            let mut members = vec![(t("note"), t(note))];
            if words {
                members.push((t("text"), t("hello, family")));
            }
            let body = Value::Map(members);
            // The producer mints the family's blind members itself.
            let minted = content_row(&a.pen, "chat:message:v1", &body, &facts).expect("row");
            blind_of(a, minted).await
        }
    };
    let (_, st1, row1, set1) = note_row(founding.0, 2000, "a family note").await;
    assert_eq!(set1.disclosures.len(), if words { 2 } else { 1 });
    put(node, &st1).await;
    let addrs1 = addresses_of(dir.as_ref(), &set1).await;
    let grant = |addr: [u8; 32], who: String| async move {
        match node.sqlite_backend() {
            Some(b) => b.get_at_rest_grant(&addr, &who).await.unwrap(),
            #[cfg(feature = "postgres")]
            None => node
                .postgres_backend()
                .expect("pg")
                .get_at_rest_grant(&addr, &who)
                .await
                .unwrap(),
            #[cfg(not(feature = "postgres"))]
            None => unreachable!("a sqlite-only build has a sqlite backend"),
        }
    };
    for a1 in &addrs1 {
        assert!(
            grant(*a1, bd.pen.iss.clone()).await.is_some(),
            "a member's device is granted every disclosure"
        );
        assert!(
            grant(*a1, cd.pen.iss.clone()).await.is_none(),
            "not yet a member"
        );
    }
    assert_eq!(
        node.fetch_disclosures(&cd.pen.iss, &row1)
            .await
            .expect("fetch"),
        Fetched::NotHeld
    );

    // C is seated: proposed by A (B's voice too), C accepts.
    let prop = propose_member(
        &a.pen,
        &c.pen.iss,
        &Proposal {
            voice_entries: crate::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Family,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 3000,
            expires_at_ms: 2_592_003_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    let pa = sign(a, &prop).await;
    put(node, &pa).await;
    let prop_row = RowId::of_statement(&pa).unwrap();
    let acc = accept_invitation(
        &c.pen,
        GroupKind::Family,
        &group,
        &prop_row.0,
        None,
        &RoomVoice::Public,
        3100,
    )
    .expect("accept");
    let acc_st = sign(c, &acc).await;
    put(node, &acc_st).await;
    let acc_row = RowId::of_statement(&acc_st).unwrap();
    // The counted widening seats C (the Kernel's persons case `az`).
    let wid = counted_widening(
        &a.pen,
        &Change {
            voice_entries: crate::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Family,
            group: &group,
            member: &c.pen.iss,
            head: &founding.0,
            effective_at_ms: 3200,
            asserted_at_ms: 3200,
            voice: RoomVoice::Public,
        },
        &acc_row.0,
        None,
        3200,
    )
    .expect("widening");
    let wa = sign(a, &wid).await;
    let wb = sign(b, &further_voice(&wa, &b.pen).expect("voice")).await;
    put(node, &wa).await;
    put(node, &wb).await;
    let gid = crate::ask::seats::group_id32(&group).unwrap();
    let roster = crate::ask::seats::concluded_room(dir.as_ref(), &gid)
        .await
        .expect("room");
    assert!(roster.roster().contains(&c.pen.iss), "the Kernel seats C");
    for a1 in &addrs1 {
        assert!(
            grant(*a1, cd.pen.iss.clone()).await.is_some(),
            "a newly seated member's device is granted every earlier disclosure"
        );
    }
    let Fetched::Sealed(items) = node
        .fetch_disclosures(&cd.pen.iss, &row1)
        .await
        .expect("fetch")
    else {
        panic!("the new member's device is served it sealed");
    };
    let mut served: Vec<_> = items.iter().map(|i| i.digest).collect();
    let mut held = set1.digests();
    served.sort();
    held.sort();
    assert_eq!(served, held, "every disclosure of the row is served");
    // The member's own second device is served the same set.
    let Fetched::Sealed(bitems) = node
        .fetch_disclosures(&bd.pen.iss, &row1)
        .await
        .expect("fetch")
    else {
        panic!("a member's device is served it sealed");
    };
    let mut bserved: Vec<_> = bitems.iter().map(|i| i.digest).collect();
    bserved.sort();
    assert_eq!(bserved, held);
    assert_eq!(
        node.fetch_disclosures(&x.pen.iss, &row1)
            .await
            .expect("fetch"),
        Fetched::NotHeld,
        "a stranger gets nothing"
    );

    // C is removed: nothing new, and the earlier note is no longer served.
    let head = crate::ask::seats::roster_heads(dir.as_ref(), &gid)
        .await
        .expect("heads")
        .heads[0];
    let rm = counted_removal(
        &a.pen,
        &Change {
            voice_entries: crate::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Family,
            group: &group,
            member: &c.pen.iss,
            head: &head.0,
            effective_at_ms: 4000,
            asserted_at_ms: 4000,
            voice: RoomVoice::Public,
        },
        4000,
        &[],
        None,
    )
    .expect("removal");
    let ra = sign(a, &rm).await;
    let rb = sign(b, &further_voice(&ra, &b.pen).expect("voice")).await;
    put(node, &ra).await;
    put(node, &rb).await;
    let roster = crate::ask::seats::concluded_room(dir.as_ref(), &gid)
        .await
        .expect("room");
    assert!(
        !roster.roster().contains(&c.pen.iss),
        "the Kernel removes C"
    );
    assert_eq!(
        node.fetch_disclosures(&cd.pen.iss, &row1)
            .await
            .expect("fetch"),
        Fetched::NotHeld,
        "a removed member is served nothing"
    );
    let head = crate::ask::seats::roster_heads(dir.as_ref(), &gid)
        .await
        .expect("heads")
        .heads[0];
    let (_, st2, _, set2) = note_row(head.0, 5000, "after the removal").await;
    put(node, &st2).await;
    let addr2 = address_of(dir.as_ref(), &set2).await;
    assert!(
        grant(addr2, cd.pen.iss.clone()).await.is_none(),
        "nothing new to a removed member"
    );
    assert!(
        grant(addr2, bd.pen.iss.clone()).await.is_some(),
        "a member still is granted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cascade_sqlite_a_self_note_reaches_the_second_device() {
    let (p, d, e, x) = (
        person(0xA1).await,
        person(0xA2).await,
        person(0xA7).await,
        person(0xA3).await,
    );
    self_body(&p.engine, &p, &d, &e, &x).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn cascade_postgres_a_self_note_reaches_the_second_device() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (p, d, e, x) = (
        person(0xA4).await,
        person(0xA5).await,
        person(0xA8).await,
        person(0xA6).await,
    );
    let node = Engine::with_signer_pre_genesis(p.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    self_body(&node, &p, &d, &e, &x).await;
}

/// Content is shared first; the second device's add arrives INCOMPLETE (it is
/// headed at a roster row not held yet), so the device is not served; when the
/// missing row arrives the holder re-grants on its own and the device reads it.
async fn late_add_body(node: &Engine, p: &Person, d: &Person, e: &Person, x: &Person) {
    put(node, &p.record).await;
    put(&x.engine, &p.record).await;
    let (_bare, st1, row1, set1) = self_note(p, "a note shared before the add", 2000).await;
    put(node, &st1).await;
    // E's add exists on a scratch store only: D's add is headed at it.
    let adds_e = add_device_at(&x.engine, p, e, 2500, None).await;
    let e_add = RowId::of_statement(&adds_e[1]).expect("row id");
    add_device_at(node, p, d, 3000, Some(e_add)).await;
    assert!(
        !live_devices(node, &p.pen.iss).await.contains(&d.pen.iss),
        "the add whose past is incomplete does not seat the device yet"
    );
    assert_eq!(
        node.fetch_disclosures(&d.pen.iss, &row1)
            .await
            .expect("fetch"),
        Fetched::NotHeld,
        "no grant yet, nothing leaves"
    );
    // The missing row arrives: the holder re-grants without anyone asking.
    for st in &adds_e {
        put(node, st).await;
    }
    assert!(
        live_devices(node, &p.pen.iss).await.contains(&d.pen.iss),
        "the device is seated once its add is complete"
    );
    let Fetched::Sealed(items) = node
        .fetch_disclosures(&d.pen.iss, &row1)
        .await
        .expect("fetch")
    else {
        panic!("the second device is served the sealed disclosure");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].digest, set1.digests()[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn cascade_sqlite_a_device_whose_add_completes_later_reads_what_was_shared_first() {
    let (p, d, e, x) = (
        person(0xB1).await,
        person(0xB2).await,
        person(0xB7).await,
        person(0xB3).await,
    );
    late_add_body(&p.engine, &p, &d, &e, &x).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn cascade_postgres_a_device_whose_add_completes_later_reads_what_was_shared_first() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (p, d, e, x) = (
        person(0xB4).await,
        person(0xB5).await,
        person(0xB8).await,
        person(0xB6).await,
    );
    let node = Engine::with_signer_pre_genesis(p.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    late_add_body(&node, &p, &d, &e, &x).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cascade_sqlite_a_family_note_reaches_a_newly_seated_member() {
    let a = person(0xB1).await;
    let (b, bd, c, cd, x) = (
        person(0xB2).await,
        person(0xB3).await,
        person(0xB4).await,
        person(0xB5).await,
        person(0xB6).await,
    );
    family_body(&a.engine, &a, &b, &bd, &c, &cd, &x, false).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn cascade_postgres_a_family_note_reaches_a_newly_seated_member() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let a = person(0xB7).await;
    let (b, bd, c, cd, x) = (
        person(0xB8).await,
        person(0xB9).await,
        person(0xBA).await,
        person(0xBB).await,
        person(0xBC).await,
    );
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    family_body(&node, &a, &b, &bd, &c, &cd, &x, false).await;
}

/// A real chat row blinds `text` and `note` together (CC 2.6.1.10): its two
/// disclosures each reach a member's second device and a newly seated
/// member's device.
#[tokio::test(flavor = "multi_thread")]
async fn cascade_sqlite_a_row_with_text_and_note_carries_both_disclosures() {
    let a = person(0xC1).await;
    let (b, bd, c, cd, x) = (
        person(0xC2).await,
        person(0xC3).await,
        person(0xC4).await,
        person(0xC5).await,
        person(0xC6).await,
    );
    family_body(&a.engine, &a, &b, &bd, &c, &cd, &x, true).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn cascade_postgres_a_row_with_text_and_note_carries_both_disclosures() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let a = person(0xC7).await;
    let (b, bd, c, cd, x) = (
        person(0xC8).await,
        person(0xC9).await,
        person(0xCA).await,
        person(0xCB).await,
        person(0xCC).await,
    );
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    family_body(&node, &a, &b, &bd, &c, &cd, &x, true).await;
}
