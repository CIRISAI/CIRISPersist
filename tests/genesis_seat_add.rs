//! v63.1.0 -- **a later bundle adds serve seats.** Server's ceremony depends on
//! it: a first bundle seats two nodes; a version 2 bundle, two of three holders
//! signing, adds two more, each with its own record, its own binding and at
//! least one tcp dial hint, and every row it names stated at its own
//! placement (`cohort_scope` `federation`, CC 2.1).
//!
//! Every statement is built by the offline `ceremony::` builders over the
//! fixture ceremony's parties and imported through the node's door
//! (`Engine::put_genesis_bundle`): the first bundle under the holders'
//! thumbprints, the second under none (the lineage roots it).
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(all(feature = "test-anchor", feature = "sqlite"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_crypto::composite::CompositeSigningKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ceremony::{
    self as c, Anchor, BindTransport, BundleTerms, CustodyEvidence, Hint,
};
use ciris_persist::federation::edition2::fixture_genesis::{
    ceremony_v2, mock_attestation_root_der, recovery_key, seat_dial_hints, test_key, CeremonySpec,
    DAY_MS, FAMILY_KEY_ID, LATER_STEP_MS, YEAR_MS,
};
use ciris_persist::federation::edition2::fixture_genesis_custody::HOLDER_CHAINS_HEX;
use ciris_persist::federation::edition2::genesis::{
    add_test_attestation_root, bundle_seats_in_force, genesis_in_force,
};
use ciris_persist::federation::edition2::liveness::Seat;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::recovery::recovery_commitment;
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn sign(k: &CompositeSigningKey, d: &c::Draft) -> Vec<u8> {
    d.assemble(k.sign(&d.sig_structure).expect("a fixed-seed key signs"))
}

fn id_of(st: &[u8]) -> Digest32 {
    RowId::of_statement(st).expect("a row statement").0
}

fn holder_chain(seed: u8) -> Vec<Vec<u8>> {
    HOLDER_CHAINS_HEX
        .iter()
        .find(|(n, _)| *n == seed)
        .map(|(_, chain)| chain.iter().map(|h| hex::decode(h).expect("hex")).collect())
        .expect("a custody chain for the holder seed")
}

/// The transport a fixture binding states, as the seat would supply it.
fn transport_of(binding: &[u8]) -> BindTransport {
    let Value::Tag(_, inner) = cde::decode(binding).expect("a statement") else {
        panic!("a COSE_Sign1 tag");
    };
    let parts = inner.as_array().expect("four parts");
    let p = cde::decode(parts[2].as_bytes().expect("payload")).expect("payload decodes");
    let td = p.get_text("transport_destination").expect("a destination");
    let bytes = |v: &Value, m: &str| v.get_text(m).and_then(Value::as_bytes).expect(m).to_vec();
    BindTransport {
        reticulum_x25519_pubkey: bytes(td, "reticulum_x25519_pubkey"),
        reticulum_ed25519_pubkey: bytes(td, "reticulum_ed25519_pubkey"),
        app_name: td
            .get_text("app_name")
            .and_then(Value::as_text)
            .expect("app_name")
            .to_owned(),
        aspects: td
            .get_text("aspects")
            .and_then(Value::as_array)
            .expect("aspects")
            .iter()
            .map(|a| a.as_text().expect("text").to_owned())
            .collect(),
        transit_xwing_pubkey: Some(bytes(&p, "transit_xwing_pubkey")),
        onion_hop_xwing_pubkey: Some(bytes(&p, "onion_hop_xwing_pubkey")),
    }
}

/// One seat, built offline: its signed record and binding.
struct Seat3 {
    key: CompositeSigningKey,
    identity: String,
    record: Vec<u8>,
    binding: Vec<u8>,
    hints: Vec<Hint>,
}

impl Seat3 {
    fn cites(&self) -> [Digest32; 2] {
        [id_of(&self.record), id_of(&self.binding)]
    }
}

struct Ceremony {
    t0: u64,
    holders: Vec<(CompositeSigningKey, Vec<u8>)>,
    /// The first bundle's seats.
    seats: Vec<Seat3>,
    terms1: BundleTerms,
    voices1: Vec<Vec<u8>>,
    /// The transports a seat of seeds 13 and 14 states.
    new_transport: Vec<(u8, BindTransport)>,
}

fn built() -> Ceremony {
    add_test_attestation_root(mock_attestation_root_der());
    let spec = CeremonySpec::standard();
    let fx = ceremony_v2(&spec);
    let t0 = spec.t0_ms;
    let holders: Vec<(CompositeSigningKey, Vec<u8>)> = spec
        .holders
        .iter()
        .map(|s| {
            let k = test_key(*s);
            let ev = CustodyEvidence::yubikey_5_fips(holder_chain(*s));
            let d = c::holder_key_record_draft(k.public_key(), t0, &ev).expect("holder record");
            let st = sign(&k, &d);
            (k, st)
        })
        .collect();
    let seats: Vec<Seat3> = spec
        .serve_nodes
        .iter()
        .zip(&fx.seats)
        .map(|(s, fs)| {
            let key = test_key(*s);
            let d = c::seat_key_record_draft(key.public_key(), t0, None).expect("seat record");
            let rid = c::row_id_of(&d).expect("row id");
            let record = sign(&key, &d);
            let hints = seat_dial_hints(*s);
            let b = c::seat_binding_draft(
                key.public_key(),
                &rid,
                t0,
                transport_of(&fs.binding.statement),
                hints.clone(),
            )
            .expect("seat binding");
            Seat3 {
                identity: c::identity_ref_of(key.public_key()),
                binding: sign(&key, &b),
                key,
                record,
                hints,
            }
        })
        .collect();
    let terms1 = BundleTerms {
        version: 1,
        prev: None,
        further_prev: Vec::new(),
        asserted_at_ms: t0 + DAY_MS / 2,
        family_key_id: FAMILY_KEY_ID.to_owned(),
        holders: holders
            .iter()
            .map(|(k, _)| c::identity_ref_of(k.public_key()))
            .collect(),
        serve_nodes: seats.iter().map(|s| s.identity.clone()).collect(),
        cites: holders
            .iter()
            .map(|(_, r)| id_of(r))
            .chain(seats.iter().flat_map(Seat3::cites))
            .collect(),
        recovery_commitments: spec
            .holders
            .iter()
            .map(|s| {
                (
                    c::identity_ref_of(test_key(*s).public_key()),
                    recovery_commitment(&[recovery_key(*s).public_key().clone()]),
                )
            })
            .collect(),
        scope: vec!["infra:attest".to_owned(), "infra:serve".to_owned()],
        halt_fuse_secs: Some(86_400),
        suites: None,
    };
    let voices1 = holders
        .iter()
        .map(|(k, _)| sign(k, &c::bundle_voice_draft(k.public_key(), &terms1)))
        .collect();
    // The fixture's later bundle seats 13 and 14: its bindings state the
    // transports a seat brings.
    let later = ciris_persist::federation::edition2::fixture_genesis::later_v2(
        &fx,
        &spec.holders,
        &[11, 12, 13, 14],
        &[1, 2],
    );
    let new_transport = later
        .seats
        .iter()
        .filter(|s| s.seed >= 13)
        .map(|s| (s.seed, transport_of(&s.binding.statement)))
        .collect();
    Ceremony {
        t0,
        holders,
        seats,
        terms1,
        voices1,
        new_transport,
    }
}

fn new_hints(seed: u8) -> Vec<Hint> {
    vec![
        Hint::Tcp {
            host: format!("seat-{seed}.later.test"),
            port: 4343,
        },
        Hint::Tcp {
            host: format!("seat-{seed}-b.later.test"),
            port: 4344,
        },
    ]
}

/// A seat a later bundle adds, built by the `later_seat_*` drafts.
fn later_seat(cer: &Ceremony, seed: u8) -> Seat3 {
    let key = test_key(seed);
    let until = Some(cer.t0 + YEAR_MS);
    let d = c::later_seat_key_record_draft(key.public_key(), cer.t0, until).expect("record");
    let rid = c::row_id_of(&d).expect("row id");
    let hints = new_hints(seed);
    let t = cer
        .new_transport
        .iter()
        .find(|(s, _)| *s == seed)
        .expect("transport");
    let b = c::later_seat_binding_draft(key.public_key(), &rid, cer.t0, t.1.clone(), hints.clone())
        .expect("binding");
    Seat3 {
        identity: c::identity_ref_of(key.public_key()),
        record: sign(&key, &d),
        binding: sign(&key, &b),
        key,
        hints,
    }
}

/// The same seat, by the hand-built path: `key_record_draft` (which states
/// federation) and `seat_binding_terms` with the placement set, through
/// `occurrence::bind_draft`.
fn hand_built_seat(cer: &Ceremony, seed: u8) -> Seat3 {
    let key = test_key(seed);
    let until = Some(cer.t0 + YEAR_MS);
    let d = c::key_record_draft(key.public_key(), &["node"], cer.t0, until, None).expect("record");
    let rid = c::row_id_of(&d).expect("row id");
    let hints = new_hints(seed);
    let t = cer
        .new_transport
        .iter()
        .find(|(s, _)| *s == seed)
        .expect("transport");
    let mut terms =
        c::seat_binding_terms(key.public_key(), &rid, cer.t0, t.1.clone(), hints.clone());
    terms.cohort_scope = Some("federation".to_owned());
    let b = ciris_persist::federation::edition2::occurrence::bind_draft(
        &terms,
        &terms.occurrence_key_id,
    )
    .expect("binding");
    Seat3 {
        identity: c::identity_ref_of(key.public_key()),
        record: sign(&key, &d),
        binding: sign(&key, &b),
        key,
        hints,
    }
}

/// A seat built from the FIRST bundle's drafts (no `cohort_scope`).
fn first_form_seat(cer: &Ceremony, seed: u8) -> Seat3 {
    let key = test_key(seed);
    let d =
        c::seat_key_record_draft(key.public_key(), cer.t0, Some(cer.t0 + YEAR_MS)).expect("record");
    let rid = c::row_id_of(&d).expect("row id");
    let hints = new_hints(seed);
    let t = cer
        .new_transport
        .iter()
        .find(|(s, _)| *s == seed)
        .expect("transport");
    let b = c::seat_binding_draft(key.public_key(), &rid, cer.t0, t.1.clone(), hints.clone())
        .expect("binding");
    Seat3 {
        identity: c::identity_ref_of(key.public_key()),
        record: sign(&key, &d),
        binding: sign(&key, &b),
        key,
        hints,
    }
}

/// The version 2 bundle: `prev` the first bundle, everything else as the
/// first, serve_nodes old plus `added`, cites every row named.
fn terms2(cer: &Ceremony, added: &[&Seat3], cite_added: usize) -> BundleTerms {
    let mut t = cer.terms1.clone();
    t.version = 2;
    t.prev = Some(c::bundle_object_id(&cer.terms1));
    t.asserted_at_ms = cer.terms1.asserted_at_ms + LATER_STEP_MS;
    t.serve_nodes
        .extend(added.iter().map(|s| s.identity.clone()));
    for s in added.iter().take(cite_added) {
        t.cites.extend(s.cites());
    }
    t
}

fn voices2(cer: &Ceremony, t: &BundleTerms, who: &[usize]) -> Vec<Vec<u8>> {
    who.iter()
        .map(|i| {
            let (k, _) = &cer.holders[*i];
            sign(k, &c::bundle_voice_draft(k.public_key(), t))
        })
        .collect()
}

fn first_statements(cer: &Ceremony) -> Vec<Vec<u8>> {
    cer.holders
        .iter()
        .map(|(_, r)| r.clone())
        .chain(cer.seats.iter().map(|s| s.record.clone()))
        .chain(cer.seats.iter().map(|s| s.binding.clone()))
        .chain(cer.voices1.iter().cloned())
        .collect()
}

fn rows_of(seats: &[&Seat3]) -> Vec<Vec<u8>> {
    seats
        .iter()
        .map(|s| s.record.clone())
        .chain(seats.iter().map(|s| s.binding.clone()))
        .collect()
}

async fn node(dsn: &str) -> Engine {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let seed = [0xD7u8; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "seat-add").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "seat-add".into(),
        Some(Arc::new(mldsa)),
        Some("seat-add".into()),
    ));
    Engine::with_signer_pre_genesis(signer, dsn)
        .await
        .expect("engine")
}

fn anchor(cer: &Ceremony) -> Anchor {
    let keys: Vec<&c::CompositePublicKey> =
        cer.holders.iter().map(|(k, _)| k.public_key()).collect();
    c::thumbprint_anchor(&keys)
}

/// A node holding the first bundle.
async fn with_first(dsn: &str, cer: &Ceremony) -> Engine {
    let e = node(dsn).await;
    let a = e
        .put_genesis_bundle(&first_statements(cer), Some(&anchor(cer)))
        .await
        .expect("the first bundle imports");
    assert_eq!(
        a.placed.len(),
        1,
        "the first bundle is placed: {:?}",
        a.not_placed
    );
    e
}

async fn seated(e: &Engine, s: &Seat3) -> Seat {
    let dir = e.federation_directory();
    let seats = bundle_seats_in_force(dir.as_ref()).await.expect("seats");
    seats.seat(&s.identity, &c::kid_of(s.key.public_key()))
}

async fn all_seated(e: &Engine, cer: &Ceremony, new: &[&Seat3]) {
    for s in cer.seats.iter().chain(new.iter().copied()) {
        assert_eq!(seated(e, s).await, Seat::Seated, "seated: {}", s.identity);
    }
    // The placements carry every seat's dial hints, the new seats' included.
    let dir = e.federation_directory();
    let g = genesis_in_force(dir.as_ref()).await.expect("in force");
    assert_eq!(g.seats().len(), cer.seats.len() + new.len());
    for s in cer.seats.iter().chain(new.iter().copied()) {
        let placed = g.seat(&s.identity).expect("placed");
        assert_eq!(
            format!("{:?}", placed.dial_hints),
            format!("{:?}", s.hints),
            "dial hints of {}",
            s.identity
        );
    }
}

/// Two of three holders sign a version 2 that adds two seats.
async fn adds_two_seats(dsn: &str) {
    let cer = built();
    let e = with_first(dsn, &cer).await;
    let (n13, n14) = (later_seat(&cer, 13), later_seat(&cer, 14));
    let t2 = terms2(&cer, &[&n13, &n14], 2);
    let mut st = rows_of(&[&n13, &n14]);
    st.extend(voices2(&cer, &t2, &[0, 1]));
    let a = e
        .put_genesis_bundle(&st, None)
        .await
        .expect("the second bundle");
    assert_eq!(a.placed.len(), 1, "version 2 is placed: {:?}", a.not_placed);
    assert_eq!(
        a.placed[0].object_id,
        c::bundle_object_id(&t2),
        "the placed bundle is version 2"
    );
    all_seated(&e, &cer, &[&n13, &n14]).await;
    // v62.10.1: the read is for the node's reader. This node acknowledged
    // neither bundle and its anchor names neither (the ceremony's genesis is
    // not the baked one), so with two bundles held it is refused, not guessed:
    // `genesis_bundle_not_anchored`, where it was "no reader supplied". A node
    // whose anchor or acknowledgement names a bundle lists that bundle's seats
    // (`tests/genesis_seat_add_reader.rs`).
    let dir = e.federation_directory();
    let listed =
        ciris_persist::federation::admission::canonical_servers_by_seats(dir.as_ref()).await;
    let msg = format!("{listed:?}");
    assert!(
        msg.contains("genesis_bundle_not_anchored"),
        "panicked-detail canonical_servers_by_seats after v2: {msg}"
    );
}

/// One holder voice holds the bundle; a second completes it.
async fn one_voice_holds_two_complete(dsn: &str) {
    let cer = built();
    let e = with_first(dsn, &cer).await;
    let (n13, n14) = (later_seat(&cer, 13), later_seat(&cer, 14));
    let t2 = terms2(&cer, &[&n13, &n14], 2);
    let mut st = rows_of(&[&n13, &n14]);
    st.extend(voices2(&cer, &t2, &[0]));
    let a = e
        .put_genesis_bundle(&st, None)
        .await
        .expect("held, not refused");
    assert!(
        a.placed.is_empty(),
        "one voice places nothing: {:?}",
        a.placed.len()
    );
    assert_eq!(seated(&e, &n13).await, Seat::NotSeated, "not in force");
    assert_eq!(
        seated(&e, &cer.seats[0]).await,
        Seat::Seated,
        "the first bundle stands"
    );
    let mut st = rows_of(&[&n13, &n14]);
    st.extend(voices2(&cer, &t2, &[1]));
    let a = e
        .put_genesis_bundle(&st, None)
        .await
        .expect("the second voice");
    assert_eq!(
        a.placed.len(),
        1,
        "the second voice completes it: {:?}",
        a.not_placed
    );
    all_seated(&e, &cer, &[&n13, &n14]).await;
}

/// `prev` names a row that is not the head of the lineage.
async fn prev_not_the_head(dsn: &str) {
    let cer = built();
    let e = with_first(dsn, &cer).await;
    let (n13, n14) = (later_seat(&cer, 13), later_seat(&cer, 14));
    let mut t2 = terms2(&cer, &[&n13, &n14], 2);
    t2.prev = Some([0xEE; 32]);
    let mut st = rows_of(&[&n13, &n14]);
    st.extend(voices2(&cer, &t2, &[0, 1]));
    let a = e.put_genesis_bundle(&st, None).await;
    let tokens: Vec<_> = match &a {
        Ok(a) => a.not_placed.iter().map(|n| (n.token, n.waiting)).collect(),
        Err(err) => vec![(err.kind(), false)],
    };
    assert_eq!(
        tokens,
        vec![("federation_attester_key_unknown", false)],
        "prev naming a non-head waits on its predecessor (the door's retryable error)"
    );
    assert_eq!(seated(&e, &n13).await, Seat::NotSeated);
}

/// A refused bundle as `(token, waiting, detail)`. The door refuses an
/// unplaced bundle whole (CC 2.6.1.11, nothing of it stored) by its token: a
/// `MalformedRow` carries the token as its reason and the detail ahead of
/// ": bundle" in its text; any other error is its kind.
fn refusal(
    err: &ciris_persist::federation::Error,
    waiting: bool,
) -> (&'static str, bool, Option<String>) {
    match err {
        ciris_persist::federation::Error::MalformedRow {
            reason, message, ..
        } => {
            let detail = message
                .split_once(": bundle ")
                .map(|(d, _)| d)
                .filter(|d| d != reason)
                .map(str::to_owned);
            (reason, waiting, detail)
        }
        other => (other.kind(), waiting, None),
    }
}

/// A seat named in `serve_nodes` whose record the bundle does not cite.
async fn seat_named_but_not_cited(dsn: &str) {
    let cer = built();
    let e = with_first(dsn, &cer).await;
    let (n13, n14) = (later_seat(&cer, 13), later_seat(&cer, 14));
    // Seat 14 is named and its rows offered; only seat 13's are cited.
    let t2 = terms2(&cer, &[&n13, &n14], 1);
    let mut st = rows_of(&[&n13, &n14]);
    st.extend(voices2(&cer, &t2, &[0, 1]));
    let a = e.put_genesis_bundle(&st, None).await;
    let tokens: Vec<_> = match &a {
        Ok(a) => a
            .not_placed
            .iter()
            .map(|n| (n.token, n.waiting, n.detail.clone()))
            .collect(),
        Err(err) => vec![refusal(err, false)],
    };
    assert_eq!(
        tokens,
        vec![("genesis_bundle_row_unplaced", false, None)],
        "a named seat whose rows are not cited is held, not waiting"
    );
    assert!(!tokens.is_empty(), "the bundle is not placed: {a:?}");
    assert_eq!(seated(&e, &n13).await, Seat::NotSeated);
    assert_eq!(seated(&e, &n14).await, Seat::NotSeated);
}

/// The new seat's rows are not offered at all.
async fn seat_record_not_offered(dsn: &str) {
    let cer = built();
    let e = with_first(dsn, &cer).await;
    let (n13, n14) = (later_seat(&cer, 13), later_seat(&cer, 14));
    let t2 = terms2(&cer, &[&n13, &n14], 2);
    let mut st = rows_of(&[&n13]);
    st.extend(voices2(&cer, &t2, &[0, 1]));
    let a = e.put_genesis_bundle(&st, None).await;
    let tokens: Vec<_> = match &a {
        Ok(a) => a
            .not_placed
            .iter()
            .map(|n| (n.token, n.waiting, n.detail.clone()))
            .collect(),
        Err(err) => vec![refusal(err, true)],
    };
    assert_eq!(
        tokens,
        vec![("federation_attester_key_unknown", true, None)],
        "a cited seat row that is not offered waits (the door's retryable error)"
    );
    assert!(!tokens.is_empty(), "the bundle is not placed: {a:?}");
    assert_eq!(seated(&e, &n14).await, Seat::NotSeated);
}

/// The new seats built from the first bundle's drafts state no placement.
async fn first_form_seats_in_a_later_bundle(dsn: &str) {
    let cer = built();
    let e = with_first(dsn, &cer).await;
    let (n13, n14) = (first_form_seat(&cer, 13), first_form_seat(&cer, 14));
    let t2 = terms2(&cer, &[&n13, &n14], 2);
    let mut st = rows_of(&[&n13, &n14]);
    st.extend(voices2(&cer, &t2, &[0, 1]));
    let a = e.put_genesis_bundle(&st, None).await;
    let tokens: Vec<_> = match &a {
        Ok(a) => a
            .not_placed
            .iter()
            .map(|n| (n.token, n.waiting, n.detail.clone()))
            .collect(),
        Err(err) => vec![refusal(err, false)],
    };
    assert_eq!(
        tokens,
        vec![(
            "genesis_bundle_row_invalid",
            false,
            Some("row_invalid".to_owned())
        )],
        "a later bundle's seat rows that state no placement are held invalid"
    );
    assert!(!tokens.is_empty(), "unplaced seats are not in force: {a:?}");
    assert_eq!(seated(&e, &n13).await, Seat::NotSeated);
}

/// The `later_seat_*` drafts and the hand-built path are byte-equal.
async fn later_drafts_equal_the_hand_built_path(_dsn: &str) {
    let cer = built();
    for seed in [13u8, 14] {
        let a = later_seat(&cer, seed);
        let b = hand_built_seat(&cer, seed);
        assert_eq!(a.record, b.record, "seat {seed}: the record");
        assert_eq!(a.binding, b.binding, "seat {seed}: the binding");
        let f = first_form_seat(&cer, seed);
        assert_ne!(
            a.record, f.record,
            "the first bundle's record states no placement"
        );
        assert_ne!(a.binding, f.binding, "nor does its binding");
    }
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

both!(two_of_three_adds_two_seats, adds_two_seats);
both!(
    one_voice_holds_then_two_complete,
    one_voice_holds_two_complete
);
both!(prev_names_a_non_head, prev_not_the_head);
both!(seat_named_not_cited, seat_named_but_not_cited);
both!(seat_record_not_offered_at_all, seat_record_not_offered);
both!(
    first_form_seats_unplaced,
    first_form_seats_in_a_later_bundle
);
both!(
    later_drafts_byte_equal,
    later_drafts_equal_the_hand_built_path
);
