//! LTS v61.4.5 (CIRISPersist#1181) — the onion hop pair and relay opt-out
//! envelope reads. Envelope-level witnesses over the public parse functions.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ciris_persist::federation::self_at_login::{
    check_onion_hop_pair, onion_hop_pair_from_envelope, onion_relay_opt_out_from_envelope,
    OnionHopOtherKeys, OnionHopPair, TransitKexOtherKeys,
};
use ciris_persist::federation::Error;
use serde_json::{json, Value};

fn b(bytes: Vec<u8>) -> String {
    B64.encode(bytes)
}
fn hop(x: Vec<u8>, m: Vec<u8>) -> Value {
    json!({"x25519_base64": b(x), "ml_kem_768_base64": b(m)})
}
fn reason(r: Result<impl std::fmt::Debug, Error>) -> &'static str {
    match r.expect_err("must refuse") {
        Error::MalformedRow { plane, reason, .. } => {
            assert_eq!(plane, "transport_destination");
            reason
        }
        other => panic!("not MalformedRow: {other:?}"),
    }
}

#[test]
fn absent_is_none() {
    assert!(onion_hop_pair_from_envelope(&json!({})).unwrap().is_none());
}

#[test]
fn well_formed_pair_reads() {
    let e = json!({"onion_hop_pubkeys": hop(vec![7; 32], vec![9; 1184])});
    let p = onion_hop_pair_from_envelope(&e).unwrap().unwrap();
    assert_eq!(p.x25519, [7u8; 32]);
    assert_eq!(p.ml_kem_768[..], vec![9u8; 1184][..]);
}

#[test]
fn half_pair_and_empty_object() {
    for m in [
        json!({"x25519_base64": b(vec![7; 32])}),
        json!({"ml_kem_768_base64": b(vec![9; 1184])}),
        json!({}),
    ] {
        assert_eq!(
            reason(onion_hop_pair_from_envelope(
                &json!({"onion_hop_pubkeys": m})
            )),
            "transit_kex_half_pair"
        );
    }
}

#[test]
fn wrong_length_each_half() {
    for (x, m) in [(31, 1184), (33, 1184), (32, 1183), (32, 1185)] {
        let e = json!({"onion_hop_pubkeys": hop(vec![7; x], vec![9; m])});
        assert_eq!(
            reason(onion_hop_pair_from_envelope(&e)),
            "transit_kex_wrong_length"
        );
    }
}

#[test]
fn not_base64_not_string_not_object() {
    let bad = json!({"x25519_base64": "!!!not base64", "ml_kem_768_base64": b(vec![9; 1184])});
    let num = json!({"x25519_base64": 5, "ml_kem_768_base64": b(vec![9; 1184])});
    for m in [bad, num, json!("x"), json!(null)] {
        assert_eq!(
            reason(onion_hop_pair_from_envelope(
                &json!({"onion_hop_pubkeys": m})
            )),
            "envelope_member_invalid"
        );
    }
}

#[test]
fn from_envelope_is_shape_only() {
    // Equal to the transit halves: the parse does not judge reuse.
    let e = json!({
        "transit_kex_pubkeys": hop(vec![7; 32], vec![9; 1184]),
        "onion_hop_pubkeys": hop(vec![7; 32], vec![9; 1184]),
    });
    assert!(onion_hop_pair_from_envelope(&e).unwrap().is_some());
}

fn pair(x: u8, m: u8) -> OnionHopPair {
    let e = json!({"onion_hop_pubkeys": hop(vec![x; 32], vec![m; 1184])});
    onion_hop_pair_from_envelope(&e).unwrap().unwrap()
}

#[test]
fn check_transit_half_reuse() {
    let o = OnionHopOtherKeys {
        transit_x25519: Some([7; 32]),
        transit_ml_kem_768: Some(vec![2; 1184]),
        ..Default::default()
    };
    assert_eq!(
        reason(check_onion_hop_pair(&pair(7, 9), &o)),
        "onion_hop_x25519_reuse"
    );
    let o = OnionHopOtherKeys {
        transit_x25519: Some([1; 32]),
        transit_ml_kem_768: Some(vec![9; 1184]),
        ..Default::default()
    };
    assert_eq!(
        reason(check_onion_hop_pair(&pair(7, 9), &o)),
        "onion_hop_ml_kem_768_reuse"
    );
    let o = OnionHopOtherKeys {
        transit_x25519: Some([1; 32]),
        transit_ml_kem_768: Some(vec![2; 1184]),
        ..Default::default()
    };
    check_onion_hop_pair(&pair(7, 9), &o).unwrap();
    check_onion_hop_pair(&pair(7, 9), &OnionHopOtherKeys::default()).unwrap();
}

#[test]
fn check_other_key_reuse_uses_the_hop_token_of_the_colliding_half() {
    // (group, key that equals the hop x25519 half, or the ML-KEM half)
    let x = vec![7u8; 32];
    let m = vec![9u8; 1184];
    for group in 0..4 {
        for (k, want) in [
            (x.clone(), "onion_hop_x25519_reuse"),
            (m.clone(), "onion_hop_ml_kem_768_reuse"),
        ] {
            let mut o = OnionHopOtherKeys::default();
            let t: &mut TransitKexOtherKeys = &mut o.other;
            match group {
                0 => t.federation_signing.push(k),
                1 => t.transport_identity.push(k),
                2 => t.encryption.push(k),
                _ => t.bound_identity_signing.push(k),
            }
            assert_eq!(reason(check_onion_hop_pair(&pair(7, 9), &o)), want);
        }
    }
    // A key of another length never matches.
    let mut o = OnionHopOtherKeys::default();
    o.other.encryption.push(vec![7u8; 31]);
    check_onion_hop_pair(&pair(7, 9), &o).unwrap();
}

#[test]
fn opt_out() {
    assert!(onion_relay_opt_out_from_envelope(&json!({"onion_relay": {"opt_out": true}})).unwrap());
    for bad in [
        json!({"opt_out": false}),
        json!({"opt_out": true, "x": 1}),
        json!({}),
        json!({"opt_out": "true"}),
        json!(true),
        json!("opt_out"),
        json!(null),
    ] {
        assert_eq!(
            reason(onion_relay_opt_out_from_envelope(
                &json!({"onion_relay": bad})
            )),
            "envelope_member_invalid"
        );
    }
    assert!(!onion_relay_opt_out_from_envelope(&json!({})).unwrap());
}
