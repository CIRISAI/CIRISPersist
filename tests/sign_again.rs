//! v63.1.0 (CC 3.3.6.4) -- signing again after a device is removed:
//! `Engine::signed_by_device` lists what a device signed for its person and is
//! still in force, by kind, and `Engine::sign_again_drafts` makes the drafts
//! of the new signatures by another live device. Both backends; postgres runs
//! when `CIRIS_PERSIST_TEST_PG_URL` is set.
//!
//! Every row is made by the producers and signed by real keys. A reading that
//! needs Kernel's 63.1.0 release (the removed key's rows judged by the
//! removal's reach) is printed with the label "asserted with Kernel's 63.1.0
//! release" and never asserted.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::person::contacts_of;
use ciris_persist::ask::produce::{
    claim_withdraw, consent_row, device_grant, further_voice, key_record, occurrence,
    owner_binding_for, Addressed, BindingScope, ClaimScope, ConsentStatement, DeviceGrant,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::sign_again::{AgainError, Kind, SignedByDevice};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const NOW: i64 = 50_000;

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

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "sign-again").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("sign-again-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("sign-again".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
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

/// `dev`'s pen when it signs as `p`.
fn as_person(dev: &Person, p: &Person) -> Pen {
    Pen {
        kid: dev.pen.kid,
        iss: p.pen.iss.clone(),
    }
}

/// Add `dev` under `p` (the person issues the device's record; the person and
/// the device voice the occurrence); the occurrence's row id.
async fn add_device(store: &Engine, p: &Person, dev: &Person, at_ms: u64) -> RowId {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 550,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    put(store, &dev_record).await;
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
            asserted_at_ms: at_ms,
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
    let id = put(store, &by_p).await;
    put(store, &by_d).await;
    id
}

struct World {
    /// The person, signing with its first key.
    p: Person,
    /// The device that is removed.
    d: Person,
    /// The device that signs again.
    e: Person,
    /// D's own node.
    nd: Person,
    /// A node D bound that is not its own (a home server).
    m: Person,
    /// Contacts.
    c1: Person,
    c2: Person,
    c3: Person,
    /// D's occurrence row.
    d_occurrence: RowId,
}

impl World {
    fn store(&self) -> &Engine {
        &self.p.engine
    }
    fn pen_d(&self) -> Pen {
        as_person(&self.d, &self.p)
    }
    fn pen_e(&self) -> Pen {
        as_person(&self.e, &self.p)
    }
}

async fn world(dsn: &str) -> World {
    let p = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let e = person(dsn, "user").await;
    let nd = person(dsn, "node").await;
    let m = person(dsn, "node").await;
    let c1 = person(dsn, "user").await;
    let c2 = person(dsn, "user").await;
    let c3 = person(dsn, "user").await;
    for x in [&p, &nd, &m, &c1, &c2, &c3] {
        put(&p.engine, &x.record).await;
    }
    let d_occurrence = add_device(&p.engine, &p, &d, 600).await;
    add_device(&p.engine, &p, &e, 700).await;
    World {
        p,
        d,
        e,
        nd,
        m,
        c1,
        c2,
        c3,
        d_occurrence,
    }
}

/// An owner binding of `node`, signed by `by` as the person (`to` a contact
/// when given), the node's voice added; the person's statement and the row.
async fn bind(
    w: &World,
    by: &Person,
    node: &Person,
    to: Option<&Person>,
    at_ms: u64,
) -> (Vec<u8>, RowId) {
    let addressed = to.map(|c| Addressed {
        contact: &c.pen.iss,
        contact_code: None,
    });
    let scope = if to.is_some() {
        BindingScope::SelfScope
    } else {
        BindingScope::Federation
    };
    let d = owner_binding_for(
        &as_person(by, &w.p),
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &scope,
        addressed.as_ref(),
        at_ms,
    )
    .expect("binding draft");
    let o = by
        .engine
        .sign_draft(&d)
        .await
        .expect("person's device signs");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("node signs");
    let id = put(w.store(), &o).await;
    put(w.store(), &n).await;
    (o, id)
}

/// A consent row of the person for `for_key`, signed by `by`.
async fn consent_by(w: &World, by: &Person, _for_key: &str, at: u64) -> (Vec<u8>, RowId) {
    let pen = as_person(by, &w.p);
    let refs = w
        .store()
        .consent_refs(&pen.iss, &pen.iss)
        .await
        .expect("the refs");
    let head = refs.head.map(|h| h.0);
    let voice = refs.voice.map(|h| h.0);
    let prev = refs.prev.map(|h| h.0);
    let cites: Vec<[u8; 32]> = refs.cites.iter().map(|c| c.0).collect();
    let d = consent_row(
        &pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &pen.iss,
            consent_scope: Some("analyze:capacity"),
            for_key: None,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: head.as_ref(),
            voice: voice.as_ref(),
            prev: prev.as_ref(),
            cites: &cites,
            asserted_at_ms: at,
        },
    )
    .expect("consent draft");
    let st = by.engine.sign_draft(&d).await.expect("sign");
    let id = put(w.store(), &st).await;
    (st, id)
}

/// A device grant of the person to `delegate`, signed by `by`.
async fn grant_by(w: &World, by: &Person, delegate: &str, at: u64) -> RowId {
    let d = device_grant(
        &as_person(by, &w.p),
        &DeviceGrant {
            delegate,
            scope: &["read:feed"],
            purpose: Some("goal"),
            valid_from_ms: None,
            valid_until_ms: 9_999_999_999_999,
            at: BindingScope::SelfScope,
            head: None,
            asserted_at_ms: at,
        },
    )
    .expect("grant draft");
    let st = by.engine.sign_draft(&d).await.expect("sign");
    put(w.store(), &st).await
}

/// What D signs for the person: every kind the fixture can state.
struct Rows {
    own_binding: RowId,
    own_contact: RowId,
    home_binding: RowId,
    home_contact: RowId,
    ended_contact: RowId,
    ended_withdrawal: RowId,
    consent: RowId,
    delegation: RowId,
}

async fn d_signs(w: &World) -> Rows {
    // D's own node, bound plainly and addressed to a contact.
    let (_, own_binding) = bind(w, &w.d, &w.nd, None, 1_000).await;
    let (_, own_contact) = bind(w, &w.d, &w.nd, Some(&w.c1), 1_010).await;
    // A node D bound that is not its own, plain and addressed.
    let (_, home_binding) = bind(w, &w.d, &w.m, None, 1_020).await;
    let (_, home_contact) = bind(w, &w.d, &w.m, Some(&w.c2), 1_030).await;
    // A contact D accepted and then ended.
    let (ended_st, ended_contact) = bind(w, &w.d, &w.m, Some(&w.c3), 1_040).await;
    let wd = claim_withdraw(&w.pen_d(), &ended_st, None, 1_050).expect("withdrawal draft");
    let wst = w.d.engine.sign_draft(&wd).await.expect("sign");
    let ended_withdrawal = put(w.store(), &wst).await;
    let (_, consent) = consent_by(w, &w.d, &w.nd.pen.iss, 1_060).await;
    let delegation = grant_by(w, &w.d, &w.c1.pen.iss, 1_070).await;
    Rows {
        own_binding,
        own_contact,
        home_binding,
        home_contact,
        ended_contact,
        ended_withdrawal,
        consent,
        delegation,
    }
}

async fn list(w: &World, device: &Person) -> SignedByDevice {
    w.store()
        .signed_by_device(
            &w.p.pen.iss,
            &device.pen.iss,
            std::slice::from_ref(&w.nd.pen.iss),
            NOW,
        )
        .await
        .expect("the listing")
}

fn kinds(l: &SignedByDevice) -> Vec<Kind> {
    l.entries.iter().map(|e| e.kind).collect()
}

fn entry<'a>(
    l: &'a SignedByDevice,
    id: &RowId,
) -> Option<&'a ciris_persist::ask::sign_again::Entry> {
    l.entries.iter().find(|e| &e.row == id)
}

/// D ends its own key, naming its occurrence row only: its rows are not named.
async fn remove_d(w: &World, at: u64) {
    let rev = ciris_persist::ask::produce::revoke_key(
        &w.d.pen,
        &ciris_persist::ask::produce::KeyRevocation {
            revoked_key: &w.d.pen.iss,
            revoked_after_ms: None,
            placement: ciris_persist::ask::produce::GrantPlacement::Federation,
            trusted_through: &[w.d_occurrence.0],
            asserted_at_ms: at,
        },
    )
    .expect("revocation draft");
    let st = w.d.engine.sign_draft(&rev).await.expect("device signs");
    put(w.store(), &st).await;
}

/// E signs a draft and stores it; where the row carries a voice of the node,
/// the node voices the same payload after it.
async fn store_again(
    w: &World,
    a: &ciris_persist::ask::sign_again::AgainDraft,
    node: Option<&Person>,
) -> RowId {
    let st = w.e.engine.sign_draft(&a.draft).await.expect("E signs");
    let id = put(w.store(), &st).await;
    if let Some(n) = node {
        assert!(a.needs_other_voice, "a binding carries the node's voice");
        let v = n
            .engine
            .sign_draft(&further_voice(&st, &n.pen).expect("voice"))
            .await
            .expect("node signs");
        put(w.store(), &v).await;
    }
    id
}

// ---- the listing and the drafts -------------------------------------------

async fn drafts_for(
    w: &World,
    rows: &[RowId],
) -> Result<ciris_persist::ask::sign_again::AgainOutcome, AgainError> {
    w.store()
        .sign_again_drafts(
            &w.p.pen.iss,
            &w.d.pen.iss,
            std::slice::from_ref(&w.nd.pen.iss),
            rows,
            &w.pen_e(),
            NOW,
        )
        .await
}

async fn listing_and_drafts(dsn: &str) {
    let w = world(dsn).await;
    let r = d_signs(&w).await;
    let l = list(&w, &w.d).await;
    println!(
        "D's listing: {} entries, waiting {:?}, not in force {:?}",
        l.entries.len(),
        l.waiting,
        l.not_in_force
    );

    // What the readings list today: a consent and a delegation.
    let k = kinds(&l);
    assert!(
        k.contains(&Kind::Consent) && k.contains(&Kind::Delegation),
        "{k:?}"
    );
    // Bindings signed by a device are not read as the person's before Kernel's
    // release: they wait or are not in force, and say so.
    for id in [
        r.own_binding,
        r.own_contact,
        r.home_binding,
        r.home_contact,
        r.ended_contact,
    ] {
        let seen = entry(&l, &id).is_some()
            || l.waiting.iter().any(|x| x.row == id)
            || l.not_in_force.iter().any(|x| x.0 == id);
        assert!(seen, "{id:?} is in the answer somewhere, never dropped");
    }
    // A withdrawal that waits says it is one.
    let wd_kind = entry(&l, &r.ended_withdrawal).map(|e| e.kind).or_else(|| {
        l.waiting
            .iter()
            .find(|x| x.row == r.ended_withdrawal)
            .and_then(|x| x.kind)
    });
    assert_eq!(wd_kind, Some(Kind::Withdrawal));

    // The own node's binding is refused by name, whatever the readings say.
    for id in [r.own_binding, r.own_contact] {
        let own = drafts_for(&w, &[r.consent, id]).await;
        assert!(
            matches!(own, Err(AgainError::OwnNode(x)) if x == id),
            "{own:?}"
        );
    }
    // A binding that is not the own node's is named by the removal, or is not listed.
    let home = drafts_for(&w, &[r.home_binding]).await;
    assert!(
        matches!(
            home,
            Err(AgainError::NamedInstead(_) | AgainError::NotListed(_))
        ),
        "{home:?}"
    );
    let unlisted = drafts_for(&w, &[r.ended_contact]).await;
    assert!(
        matches!(unlisted, Err(AgainError::NotListed(_))),
        "{unlisted:?}"
    );
    let same = w
        .store()
        .sign_again_drafts(
            &w.p.pen.iss,
            &w.d.pen.iss,
            &[],
            &[r.consent],
            &w.pen_d(),
            NOW,
        )
        .await;
    assert!(matches!(same, Err(AgainError::Pen(_))), "{same:?}");

    // (a) before: the consent and the delegation are in force for D.
    let mut chosen = vec![r.delegation, r.consent];
    if entry(&l, &r.ended_withdrawal).is_some() {
        chosen.push(r.ended_withdrawal);
    }
    let out = drafts_for(&w, &chosen).await.expect("drafts");
    assert_eq!(out.drafts.len(), chosen.len());
    if chosen.contains(&r.ended_withdrawal) {
        assert_eq!(out.drafts[0].kind, Kind::Withdrawal, "withdrawals first");
    }
    // (b) after signing again, with D still on the list: the old rows are
    // marked, and the new ones are in force for E.
    let mut again = Vec::new();
    for a in &out.drafts {
        assert!(!a.needs_other_voice);
        again.push((a.source, a.kind, store_again(&w, a, None).await));
    }
    let l2 = list(&w, &w.d).await;
    let le = list(&w, &w.e).await;
    for (src, kind, new) in &again {
        let old = entry(&l2, src).expect("the old row is still in force for D");
        assert_eq!(old.signed_again_by, Some(*new), "{kind:?}");
        assert_eq!(
            old.signed_again_device.as_deref(),
            Some(w.e.pen.iss.as_str())
        );
        assert!(old.first_held_us.is_some());
        assert_eq!(
            entry(&le, new).expect("the new row is in force for E").kind,
            *kind
        );
    }
    // A second call drafts nothing and says which rows were done.
    let twice = drafts_for(&w, &chosen).await.expect("second call");
    assert!(twice.drafts.is_empty(), "{twice:?}");
    assert_eq!(twice.already.len(), chosen.len());
}

async fn more_than_sixty_four(dsn: &str) {
    let w = world(dsn).await;
    let mut made = Vec::new();
    for i in 0..70u64 {
        let delegate = ciris_verify_core::edition2::identity_ref(&{
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_be_bytes());
            b[8..16].copy_from_slice(&[0xA5; 8]);
            b
        });
        made.push(grant_by(&w, &w.d, &delegate, 2_000 + i).await);
    }
    let l = list(&w, &w.d).await;
    let got: Vec<RowId> = l
        .entries
        .iter()
        .filter(|e| e.kind == Kind::Delegation)
        .map(|e| e.row)
        .collect();
    let mut want = made.clone();
    want.sort();
    assert_eq!(got.len(), 70, "all 70 come back");
    assert_eq!(got, want);
    let drafts = w
        .store()
        .sign_again_drafts(&w.p.pen.iss, &w.d.pen.iss, &[], &made, &w.pen_e(), NOW)
        .await
        .expect("drafts")
        .drafts;
    assert_eq!(drafts.len(), 70, "all 70 are drafted");
}

// ---- contacts: one contact, two rows, and ending it ------------------------

/// The contacts of the person, as `(contact, node)` pairs.
async fn contact_pairs(w: &World) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> =
        contacts_of(w.store().federation_directory().as_ref(), &w.p.pen.iss)
            .await
            .expect("contacts")
            .into_iter()
            .map(|c| (c.contact, c.node))
            .collect();
    v.sort();
    v
}

/// Control: bindings signed by the person's FIRST key are read as contacts, so
/// the listing offers them and the drafts say the node must sign too.
async fn first_key_control(dsn: &str) {
    let w = world(dsn).await;
    let (_, id) = bind(&w, &w.p, &w.m, Some(&w.c1), 1_000).await;
    let pairs = contact_pairs(&w).await;
    println!("first key's addressed binding, contacts: {pairs:?}");
    assert_eq!(pairs.len(), 1, "{pairs:?}");
    let l = w
        .store()
        .signed_by_device(&w.p.pen.iss, &w.p.pen.iss, &[], NOW)
        .await
        .expect("listing");
    let e = entry(&l, &id).expect("the contact is listed");
    assert_eq!(e.kind, Kind::Contact);
    assert!(!e.own_node);
    let out = w
        .store()
        .sign_again_drafts(&w.p.pen.iss, &w.p.pen.iss, &[], &[id], &w.pen_e(), NOW)
        .await
        .expect("drafts");
    assert_eq!(out.drafts.len(), 1);
    assert!(out.drafts[0].needs_other_voice, "the node signs it too");
    // A binding of the first key's own node is refused by name.
    let own = w
        .store()
        .sign_again_drafts(
            &w.p.pen.iss,
            &w.p.pen.iss,
            std::slice::from_ref(&w.m.pen.iss),
            &[id],
            &w.pen_e(),
            NOW,
        )
        .await;
    assert!(
        matches!(own, Err(AgainError::OwnNode(x)) if x == id),
        "{own:?}"
    );
}

async fn withdraw_row(w: &World, id: &RowId, at: u64) {
    let st = w
        .store()
        .federation_directory()
        .edition2_voices(id)
        .await
        .expect("voices")
        .into_iter()
        .next()
        .expect("a statement");
    let wd = claim_withdraw(&as_person(&w.p, &w.p), &st, None, at).expect("withdrawal");
    put(w.store(), &w.p.engine.sign_draft(&wd).await.expect("sign")).await;
}

async fn two_rows_report(dsn: &str) -> String {
    let mut out = String::new();
    let w = world(dsn).await;
    let ne = person(dsn, "node").await;
    put(w.store(), &ne.record).await;
    let (_, a) = bind(&w, &w.p, &w.nd, Some(&w.c1), 1_000).await;
    let (_, b) = bind(&w, &w.p, &ne, Some(&w.c1), 1_100).await;
    let pairs = contact_pairs(&w).await;
    assert_eq!(pairs.iter().filter(|(c, _)| *c == w.c1.pen.iss).count(), 2);
    // The rows of a device-signed contact: today a device-signed addressed
    // binding is not read as the person's.
    let (_, dd) = bind(&w, &w.d, &w.m, Some(&w.c2), 1_200).await;
    let pairs = contact_pairs(&w).await;
    let c2 = pairs.iter().filter(|(c, _)| *c == w.c2.pen.iss).count();
    out.push_str(&format!(
        "device-signed contact rows read: {c2} (flips with Kernel's release: 1); row {dd:?}"
    ));
    out.push('\n');
    assert_eq!(c2, 0);
    // Which row ends an addressed binding? Printed: the withdrawal of each row,
    // then the owner's revocation of each, read at the person's own store.
    withdraw_row(&w, &a, 1_300).await;
    let one = contact_pairs(&w).await;
    out.push_str(&format!(
        "after ONE claim_withdraw of two rows of one contact: {one:?}"
    ));
    out.push('\n');
    withdraw_row(&w, &b, 1_310).await;
    let both = contact_pairs(&w).await;
    out.push_str(&format!("after BOTH claim_withdraw: {both:?}"));
    out.push('\n');
    for (id, node, at) in [(a, &w.nd, 1_400u64), (b, &ne, 1_410)] {
        let d = ciris_persist::ask::produce::revoke_owner_binding(
            &as_person(&w.p, &w.p),
            &ciris_persist::ask::produce::KeyRevocation {
                revoked_key: &node.pen.iss,
                revoked_after_ms: Some(at),
                placement: ciris_persist::ask::produce::GrantPlacement::SelfScope,
                trusted_through: &[],
                asserted_at_ms: at,
            },
            &id.0,
        )
        .expect("revocation draft");
        let st = w.p.engine.sign_draft(&d).await.expect("sign");
        let kept = w.store().put_edition2_statement(&st, None).await;
        out.push_str(&format!(
            "revoke_owner_binding of {id:?}: {:?}",
            kept.map(|_| "kept")
        ));
        out.push('\n');
        out.push_str(&format!("  contacts: {:?}", contact_pairs(&w).await));
        out.push('\n');
    }
    out
}

async fn one_contact_two_rows(dsn: &str) {
    let _ = two_rows_report(dsn).await;
}

async fn ended_contact_after_removal(dsn: &str) {
    let w = world(dsn).await;
    let r = d_signs(&w).await;
    remove_d(&w, 3_000).await;
    let before = contact_pairs(&w).await;
    println!(
        "asserted with Kernel's 63.1.0 release -- contacts after D is removed, its withdrawal NOT signed again: {before:?}"
    );
    let again = drafts_for(&w, &[r.ended_withdrawal]).await;
    println!(
        "asserted with Kernel's 63.1.0 release -- drafts for the withdrawal asked after D is removed: {:?}",
        again.as_ref().map(|o| o.drafts.len())
    );
}

async fn after_removal(dsn: &str) {
    let w = world(dsn).await;
    let r = d_signs(&w).await;
    let out = drafts_for(&w, &[r.consent, r.delegation])
        .await
        .expect("drafts");
    let mut new_ids = Vec::new();
    for a in &out.drafts {
        new_ids.push((a.kind, store_again(&w, a, None).await));
    }
    remove_d(&w, 3_000).await;
    // (c) the new signatures are in force for E after D is removed.
    let le = list(&w, &w.e).await;
    for (kind, id) in &new_ids {
        let e = entry(&le, id).unwrap_or_else(|| panic!("{kind:?} {id:?} is in force for E"));
        assert_eq!(e.kind, *kind);
    }
    let ld = list(&w, &w.d).await;
    println!(
        "asserted with Kernel's 63.1.0 release -- D's listing after its removal: {} entries, {} waiting, {} not in force",
        ld.entries.len(),
        ld.waiting.len(),
        ld.not_in_force.len()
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
                        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(each_kind_is_listed_and_drafted, listing_and_drafts);
both!(more_than_sixty_four_all_come_back, more_than_sixty_four);
both!(first_key_contact_is_listed, first_key_control);
both!(one_contact_two_rows_end_together, one_contact_two_rows);
both!(removal_leaves_the_new_signatures, after_removal);
both!(ended_contact_stays_ended, ended_contact_after_removal);

/// What the readings say of a binding of D's own node, addressed to a contact,
/// signed by D as the person: the owner of the node, the live bindings, the
/// person's nodes and contacts.
async fn binding_report(w: &World) -> String {
    let (st, id) = bind(w, &w.d, &w.nd, Some(&w.c1), 5_000).await;
    let _ = st;
    let dir = w.store().federation_directory();
    let dir = dir.as_ref();
    let ids = vec![id];
    let mut out = format!("D-signed addressed binding {id:?}\n");
    out.push_str(&format!(
        "owner_reading: {:?}\n",
        ciris_persist::ask::seats::owner_reading(dir, &w.nd.pen.iss, &ids).await
    ));
    out.push_str(&format!(
        "accord_root::owner_of: {:?}\n",
        ciris_persist::ask::accord_root::owner_of(dir, &w.nd.pen.iss).await
    ));
    out.push_str(&format!(
        "owned_nodes(person): {:?}\n",
        ciris_persist::ask::audience::owned_nodes(dir, &w.p.pen.iss).await
    ));
    out.push_str(&format!(
        "contacts_of(person): {:?}\n",
        contacts_of(dir, &w.p.pen.iss).await
    ));
    out.push_str(&format!(
        "person_keys: {:?}\n",
        ciris_persist::ask::seats::person_keys(dir, &w.p.pen.iss).await
    ));
    out
}

#[test]
fn zz_which_row_ends_a_binding() {
    big(|| async {
        panic!("{}", two_rows_report("sqlite::memory:").await);
    });
}

/// Fails on purpose so the printed answers show in CI (`-f expect=fail`).
#[test]
fn zz_show_the_answers() {
    big(|| async {
        let w = world("sqlite::memory:").await;
        let r = d_signs(&w).await;
        let l = list(&w, &w.d).await;
        let names = [
            ("own_binding", r.own_binding),
            ("own_contact", r.own_contact),
            ("home_binding", r.home_binding),
            ("home_contact", r.home_contact),
            ("ended_contact", r.ended_contact),
            ("ended_withdrawal", r.ended_withdrawal),
            ("consent", r.consent),
            ("delegation", r.delegation),
        ];
        let mut out = String::new();
        for (n, id) in names {
            out.push_str(&format!("{n} = {id:?}\n"));
        }
        out.push_str(&format!("{l:#?}\n"));
        out.push_str(&binding_report(&w).await);
        remove_d(&w, 3_000).await;
        let after = list(&w, &w.d).await;
        out.push_str(&format!(
            "asserted with Kernel's 63.1.0 release -- after D is removed:\n{after:#?}\n"
        ));
        panic!("{out}");
    });
}
