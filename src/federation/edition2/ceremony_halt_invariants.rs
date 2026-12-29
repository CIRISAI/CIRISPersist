//! **I2284, I2289, I2305, I2306** (restored from the v62 delete lane's
//! `ceremony_invariants`; CEREMONY step 3 before step 4) and **I2483**, the
//! sealed halt through the store door.
//!
//! - I2284 (pure): [`c::check_halt`] reads each holder's sealed halt Valid
//!   under the bundle's placement (Verify's `verify_invocation_row` under the
//!   bundle's holders, then the door); a seat's "halt" waits; a holder's key
//!   under another `iss` is refused.
//! - I2289 / I2305 / I2306 (pure): [`c::check_offer_with_halts`] passes with
//!   exactly one sealed halt per listed holder; a missing or doubled halt
//!   refuses naming the holder; a halt for another bundle refuses.
//! - I2483 (sqlite + postgres): a sealed halt offered before the genesis
//!   waits; after the genesis is held, it latches through
//!   `halt::put_accord_row`.
//!
//! Not restored: I2287/I2288/I2307 (the offline set through the real
//! doors and the final gate), whose reading is `ask::*`'s now.

use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::recovery::recovery_commitment;
use ciris_verify_core::edition2::Digest32;

use super::emit::key_record_end;
use super::fixture_genesis::{
    ceremony_v2, mock_attestation_root_der, recovery_key, seat_dial_hints, test_key, CeremonySpec,
    TestCeremonyV2, DAY_MS, FAMILY_KEY_ID, YEAR_MS,
};
use super::fixture_genesis_custody::HOLDER_CHAINS_HEX;
use super::genesis::add_test_attestation_root;
use super::liveness::statement_parts;
use crate::ceremony::{self as c, Anchor, BindTransport, BundleTerms, CustodyEvidence, Draft};
use crate::federation::{malformed_row, Error};

/// A fixed instant (deterministic bytes): 2026-09-21T13:46:40Z.
const T0: u64 = 1_790_000_000_000;

fn reason(e: &Error) -> String {
    match e {
        Error::MalformedRow { reason, .. } => (*reason).to_owned(),
        other => other.kind().to_owned(),
    }
}

/// The hardware stand-in: one composite signature over the draft.
fn sign(k: &CompositeSigningKey, d: &Draft) -> Vec<u8> {
    d.assemble(k.sign(&d.sig_structure).expect("a fixed-seed key signs"))
}

fn holder_chain(seed: u8) -> Vec<Vec<u8>> {
    HOLDER_CHAINS_HEX
        .iter()
        .find(|(n, _)| *n == seed)
        .map(|(_, chain)| {
            chain
                .iter()
                .map(|h| hex::decode(h).expect("a chain is hex"))
                .collect()
        })
        .expect("a custody chain for the holder seed")
}

/// The transport a fixture binding states (its Reticulum keys, app, aspects
/// and X-Wing keys), as the ceremony's seat would supply it.
fn transport_of(binding: &[u8]) -> BindTransport {
    let (_, p) = statement_parts(binding).expect("a binding statement");
    let td = p.get_text("transport_destination").expect("a destination");
    let bytes = |v: &Value, m: &str| -> Vec<u8> {
        v.get_text(m)
            .and_then(Value::as_bytes)
            .unwrap_or_else(|| panic!("{m} is bytes"))
            .to_vec()
    };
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
            .map(|a| a.as_text().expect("an aspect is text").to_owned())
            .collect(),
        transit_xwing_pubkey: Some(bytes(&p, "transit_xwing_pubkey")),
        onion_hop_xwing_pubkey: Some(bytes(&p, "onion_hop_xwing_pubkey")),
    }
}

/// One seat, built offline.
struct Seat {
    key: CompositeSigningKey,
    record: Vec<u8>,
    record_id: Digest32,
    binding: Vec<u8>,
    transport: BindTransport,
    dial_hints: Vec<c::Hint>,
}

/// The ceremony, built offline by the production builders over the
/// fixture's parties (seeds, instants, transports).
struct Offline {
    holders: Vec<(CompositeSigningKey, Vec<u8>)>,
    seats: Vec<Seat>,
    terms: BundleTerms,
    voices: Vec<Vec<u8>>,
    halts: Vec<Vec<u8>>,
}

impl Offline {
    fn statements(&self) -> Vec<Vec<u8>> {
        self.holders
            .iter()
            .map(|(_, r)| r.clone())
            .chain(self.seats.iter().map(|s| s.record.clone()))
            .chain(self.seats.iter().map(|s| s.binding.clone()))
            .chain(self.voices.iter().cloned())
            .collect()
    }

    fn anchor(&self) -> Anchor {
        let keys: Vec<&c::CompositePublicKey> =
            self.holders.iter().map(|(k, _)| k.public_key()).collect();
        c::thumbprint_anchor(&keys)
    }
}

fn offline(fx: &TestCeremonyV2) -> Offline {
    offline_with(fx, &seat_dial_hints)
}

/// [`offline`] with each seat's dial hints from `hints` (by seat seed).
fn offline_with(fx: &TestCeremonyV2, hints: &dyn Fn(u8) -> Vec<c::Hint>) -> Offline {
    let t0 = fx.spec.t0_ms;
    // Step 1: each holder's record.
    let holders: Vec<(CompositeSigningKey, Vec<u8>)> = fx
        .spec
        .holders
        .iter()
        .map(|s| {
            let k = test_key(*s);
            let ev = CustodyEvidence::yubikey_5_fips(holder_chain(*s));
            let d = c::holder_key_record_draft(k.public_key(), t0, &ev).expect("a holder record");
            let st = sign(&k, &d);
            (k, st)
        })
        .collect();
    // Step 2: each seat's record and binding.
    let seats: Vec<Seat> = fx
        .spec
        .serve_nodes
        .iter()
        .zip(&fx.seats)
        .map(|(s, fs)| {
            let key = test_key(*s);
            let d = c::seat_key_record_draft(key.public_key(), t0, None).expect("a seat record");
            let record_id = c::row_id_of(&d).expect("a record draft has a row id");
            let record = sign(&key, &d);
            let transport = transport_of(&fs.binding.statement);
            let dial_hints = hints(*s);
            let b = c::seat_binding_draft(
                key.public_key(),
                &record_id,
                t0,
                transport.clone(),
                dial_hints.clone(),
            )
            .expect("a seat binding");
            let binding = sign(&key, &b);
            Seat {
                key,
                record,
                record_id,
                binding,
                transport,
                dial_hints,
            }
        })
        .collect();
    // Step 4: the bundle and its voices.
    let id = |st: &[u8]| {
        super::names::RowId::of_statement(st)
            .expect("a row statement")
            .0
    };
    let terms = BundleTerms {
        version: 1,
        prev: None,
        further_prev: Vec::new(),
        asserted_at_ms: t0 + DAY_MS / 2,
        family_key_id: FAMILY_KEY_ID.to_owned(),
        holders: holders
            .iter()
            .map(|(k, _)| c::identity_ref_of(k.public_key()))
            .collect(),
        serve_nodes: seats
            .iter()
            .map(|s| c::identity_ref_of(s.key.public_key()))
            .collect(),
        cites: holders
            .iter()
            .map(|(_, r)| id(r))
            .chain(seats.iter().map(|s| s.record_id))
            .chain(seats.iter().map(|s| id(&s.binding)))
            .collect(),
        recovery_commitments: fx
            .spec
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
    let voices = holders
        .iter()
        .map(|(k, _)| sign(k, &c::bundle_voice_draft(k.public_key(), &terms)))
        .collect();
    // Step 3: each holder's sealed halt, signed after its record.
    let halts = holders
        .iter()
        .enumerate()
        .map(|(i, (k, _))| {
            let n = u8::try_from(i).expect("few holders");
            let d = c::halt_draft(
                k.public_key(),
                FAMILY_KEY_ID,
                &format!("ce-fix1-halt-{i}"),
                [0x40 + n; 32],
                t0 + 1_000,
                t0 + 30 * DAY_MS,
            )
            .expect("a halt");
            sign(k, &d)
        })
        .collect();
    Offline {
        holders,
        seats,
        terms,
        voices,
        halts,
    }
}

fn fixed() -> (TestCeremonyV2, Offline) {
    let fx = ceremony_v2(&CeremonySpec::at(T0));
    let off = offline(&fx);
    (fx, off)
}

/// The instant the pure checks run at: after every statement of [`fixed`].
const CHECK_AT: u64 = T0 + 2 * DAY_MS;

// **I2280** — the production builders reproduce the test ceremony byte for
// byte.

/// **I2284** — the pre-signed halt reads Valid under the bundle it will
/// meet, and only from a holder.
#[test]
fn i2284_the_sealed_halt_reads_valid_under_the_bundle() {
    add_test_attestation_root(mock_attestation_root_der());
    let (_, off) = fixed();
    let placed =
        c::check_genesis_offer(&off.statements(), &off.anchor(), CHECK_AT).expect("the genesis");
    let p = &placed[0];
    for (i, h) in off.halts.iter().enumerate() {
        let inv = c::check_halt(h, p).expect("I2284: the holder's halt is Valid");
        assert_eq!(inv.kind(), c::InvokeKind::Constitutional);
        assert_eq!(inv.author(), off.terms.holders[i], "I2284: its holder");
        assert_eq!(inv.invocation_id(), format!("ce-fix1-halt-{i}"));
    }
    // A seat's key is no holder's: the halt waits on it (never refused).
    let seat = &off.seats[0].key;
    let d = c::halt_draft(
        seat.public_key(),
        FAMILY_KEY_ID,
        "ce-seat",
        [7; 32],
        T0,
        T0 + DAY_MS,
    )
    .unwrap();
    let e = c::check_halt(&sign(seat, &d), p).expect_err("I2284: a seat is no holder");
    assert_eq!(
        e.kind(),
        "federation_attester_key_unknown",
        "I2284: it waits on the key: {e:?}"
    );
    // Holder 0's key under holder 1's iss.
    let (k0, _) = &off.holders[0];
    let d = c::invocation_draft(
        k0.public_key(),
        &c::InvocationTerms {
            kind: c::InvokeKind::Constitutional,
            holder: off.terms.holders[1].clone(),
            accord_root: FAMILY_KEY_ID.to_owned(),
            invocation_id: "ce-swap".to_owned(),
            nonce: [9; 32],
            asserted_at_ms: T0,
            valid_until_ms: T0 + DAY_MS,
            payload_digest: None,
        },
    )
    .unwrap();
    let e = c::check_halt(&sign(k0, &d), p).expect_err("I2284: another holder's iss");
    assert_eq!(reason(&e), malformed_row::ISS_NOT_HOLDER, "I2284: {e:?}");
    // A window covering no instant: refused, by the producer or the reading.
    if let Ok(d) = c::halt_draft(k0.public_key(), FAMILY_KEY_ID, "ce-empty", [11; 32], T0, T0) {
        assert!(
            c::check_halt(&sign(k0, &d), p).is_err(),
            "I2284: valid_until not after asserted_at is refused"
        );
    }
}

fn with_halts(off: &Offline, halts: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut st = off.statements();
    st.extend(halts.iter().cloned());
    st
}

/// **I2289** — every listed holder's sealed halt present: the whole
/// ceremony passes.
#[test]
fn i2289_every_holders_halt_present_passes() {
    add_test_attestation_root(mock_attestation_root_der());
    let (_, off) = fixed();
    let (p, cov) =
        c::check_offer_with_halts(&with_halts(&off, &off.halts), &off.anchor(), CHECK_AT)
            .expect("I2289: every holder's halt is present");
    assert_eq!(p.object_id, c::bundle_object_id(&off.terms));
    assert!(cov.is_complete(), "I2289: {:?}", cov.faults);
    assert_eq!(cov.holders.len(), off.holders.len());
    for h in &cov.holders {
        assert_eq!(h.halts.len(), 1, "I2289: exactly one halt for {}", h.holder);
    }
    // The bundle check alone keeps its meaning: no halt is required there.
    c::check_genesis_offer(&off.statements(), &off.anchor(), CHECK_AT)
        .expect("I2289: check_genesis_offer requires no halt");
}

/// **I2305** — a missing, a doubled, or a non-halt invocation refuses,
/// naming the holder.
#[test]
fn i2305_a_missing_or_doubled_halt_refuses_naming_the_holder() {
    add_test_attestation_root(mock_attestation_root_der());
    let (_, off) = fixed();
    let anchor = off.anchor();
    let missing = c::identity_ref_of(off.holders[1].0.public_key());

    // Holder 1's halt missing.
    let halts = vec![off.halts[0].clone(), off.halts[2].clone()];
    let e = c::check_offer_with_halts(&with_halts(&off, &halts), &anchor, CHECK_AT)
        .expect_err("I2305: a holder's halt missing");
    let msg = e.to_string();
    assert!(
        msg.contains(&format!("{}: holder {missing}", c::CEREMONY_HALT_MISSING)),
        "I2305: the refusal names the missing holder: {msg}"
    );
    for (i, (k, _)) in off.holders.iter().enumerate() {
        if i != 1 {
            assert!(
                !msg.contains(&format!(
                    "holder {} has no",
                    c::identity_ref_of(k.public_key())
                )),
                "I2305: only the missing holder is named missing: {msg}"
            );
        }
    }

    // Holder 0 seals two halts.
    let (k0, _) = &off.holders[0];
    let second = sign(
        k0,
        &c::halt_draft(
            k0.public_key(),
            FAMILY_KEY_ID,
            "ce-fix2-second",
            [0x77; 32],
            T0 + 2_000,
            T0 + 30 * DAY_MS,
        )
        .unwrap(),
    );
    let mut doubled = off.halts.clone();
    doubled.push(second);
    let e = c::check_offer_with_halts(&with_halts(&off, &doubled), &anchor, CHECK_AT)
        .expect_err("I2305: two halts for one holder");
    assert!(
        e.to_string().starts_with(c::CEREMONY_HALT_DUPLICATE)
            || e.to_string().contains(c::CEREMONY_HALT_DUPLICATE),
        "I2305: {e}"
    );

    // A drill in place of holder 2's halt.
    let (k2, _) = &off.holders[2];
    let drill = sign(
        k2,
        &c::invocation_draft(
            k2.public_key(),
            &c::InvocationTerms {
                kind: c::InvokeKind::Drill,
                holder: c::identity_ref_of(k2.public_key()),
                accord_root: FAMILY_KEY_ID.to_owned(),
                invocation_id: "ce-fix2-drill".to_owned(),
                nonce: [0x78; 32],
                asserted_at_ms: T0 + 3_000,
                valid_until_ms: T0 + 30 * DAY_MS,
                payload_digest: None,
            },
        )
        .unwrap(),
    );
    let halts = vec![off.halts[0].clone(), off.halts[1].clone(), drill];
    let p = &c::check_genesis_offer(&off.statements(), &anchor, CHECK_AT).unwrap()[0];
    let cov = c::halt_coverage(p, &halts);
    let tokens: Vec<&str> = cov.faults.iter().map(c::HaltFault::token).collect();
    assert!(
        tokens.contains(&c::CEREMONY_HALT_INVALID) && tokens.contains(&c::CEREMONY_HALT_MISSING),
        "I2305: a drill is no halt, and its holder stays missing: {:?}",
        cov.faults
    );
}

/// **I2306** — a halt signed for a different bundle refuses.
#[test]
fn i2306_a_halt_for_another_bundle_refuses() {
    add_test_attestation_root(mock_attestation_root_der());
    let (_, off) = fixed();
    let other = offline(&ceremony_v2(&CeremonySpec {
        holders: vec![4, 5, 6],
        ..CeremonySpec::at(T0)
    }));
    let mut halts = off.halts.clone();
    halts.push(other.halts[0].clone());
    let e = c::check_offer_with_halts(&with_halts(&off, &halts), &off.anchor(), CHECK_AT)
        .expect_err("I2306: another bundle's halt");
    assert!(
        e.to_string().contains(c::CEREMONY_HALT_NOT_A_HOLDER),
        "I2306: {e}"
    );
    // Only the other bundle's halts: every listed holder missing too.
    let e = c::check_offer_with_halts(&with_halts(&off, &other.halts), &off.anchor(), CHECK_AT)
        .expect_err("I2306: only another bundle's halts");
    let msg = e.to_string();
    assert!(msg.contains(c::CEREMONY_HALT_NOT_A_HOLDER), "I2306: {msg}");
    for (k, _) in &off.holders {
        assert!(
            msg.contains(&format!(
                "{}: holder {}",
                c::CEREMONY_HALT_MISSING,
                c::identity_ref_of(k.public_key())
            )),
            "I2306: every listed holder is missing: {msg}"
        );
    }
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
async fn body_sealed_halt_latches(d: &dyn crate::federation::FederationDirectory) {
    use super::fixture_genesis::install_ceremony_v2;
    use super::halt::{put_accord_row, AccordRowOutcome};
    let fx = ceremony_v2(&CeremonySpec::at(T0));
    let off = offline(&fx);
    let early = put_accord_row(d, &off.halts[0])
        .await
        .expect_err("I2483: a sealed halt before the genesis waits");
    assert!(
        matches!(early, Error::AttesterKeyUnknown { .. }),
        "I2483: {early:?}"
    );
    assert!(d.get_active_halt(FAMILY_KEY_ID).await.unwrap().is_none());
    install_ceremony_v2(d, &fx).await.unwrap();
    let out = put_accord_row(d, &off.halts[0])
        .await
        .expect("I2483: admitted");
    match out {
        AccordRowOutcome::Invocation(o) => {
            assert!(o.new && o.latched && !o.held, "I2483: {o:?}");
        }
        other => panic!("I2483: {other:?}"),
    }
    assert!(
        d.get_active_halt(FAMILY_KEY_ID).await.unwrap().is_some(),
        "I2483: the published halt latches"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn i2483_sealed_halt_latches_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    Box::pin(body_sealed_halt_latches(&b)).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn i2483_sealed_halt_latches_postgres() {
    use crate::store::Backend as _;
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        return;
    };
    let b = crate::store::postgres::PostgresBackend::connect(&dsn)
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    Box::pin(body_sealed_halt_latches(&b)).await;
}
