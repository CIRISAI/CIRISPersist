//! v8.2.0 (CEG 1.0-RC11 §19.1 / CIRISPersist#228 items 1–2 / #229 item 1)
//! — the WholenessWitness corpus + verify-before-persist gate + WW→§10.1.6
//! quorum-merge subordination + anti-rollback, proven on BOTH durable
//! backends (Postgres + SQLite) plus the memory backend for the
//! verdict-routing assertions.
//!
//! persist is the §19 store + the WW-2 leaf-walk owner + the
//! divergence→merge router. The substrate verifiers themselves (Merkle,
//! the PQC bound-hybrid gate, the equivocation classifier) are frozen +
//! cross-impl-proven in `ciris_verify_core::substrate` (CIRISVerify
//! v5.9.0); persist CALLS them and never re-rolls the crypto.
//!
//! Project rule (NO pg/sqlite asymmetry): the V085 schema + the admit
//! gate + the corpus/prune contract are identical on both backends; only
//! the SQL dialect differs. The stateful corpus assertions run against
//! each durable backend; the pure verdict-routing + anti-rollback +
//! quorum-merge-subordination assertions run once.

#![cfg(all(feature = "postgres", feature = "sqlite"))]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

use ciris_persist::federation::FederationDirectory;
use ciris_persist::store::Backend;
use ciris_persist::verify::sig19::Sig19;
use ciris_persist::witness::{
    accept_if_monotonic, build_local_witness, classify, WitnessLeaf, WitnessReconcileAction,
    WitnessWire, QUORUM_MERGE_SUBJECT_KINDS,
};
use ciris_verify_core::substrate::WholenessWitness;

/// Producer identity: a CC 2.6.1.7 composite (ML-DSA-65 + Ed25519) with its
/// two b64 pubkeys. v62.0.0: §19 objects are composites only.
struct Producer {
    key: ciris_crypto::composite::CompositeSigningKey,
    ed_pub_b64: String,
}

impl Producer {
    fn new(seed: u8) -> Self {
        let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(
            &[seed ^ 0x55; 32],
            &[seed; 32],
        );
        let ed_pub_b64 =
            BASE64.encode(&key.public_key().as_bytes()[ciris_crypto::composite::MLDSA65_PK_LEN..]);
        Self { key, ed_pub_b64 }
    }

    async fn mldsa_pub_b64(&self) -> String {
        BASE64.encode(&self.key.public_key().as_bytes()[..ciris_crypto::composite::MLDSA65_PK_LEN])
    }

    /// The composite over a witness's §19.1 canonical preimage.
    async fn sign(&self, witness: &WholenessWitness) -> Sig19 {
        Sig19(self.key.sign(&witness.canonical_preimage()).unwrap())
    }
}

/// Stateful corpus assertions (a)–(c), (f) against a migrated backend.
/// `suffix` keeps PG peer_ids self-isolating across concurrent runs.
async fn run_corpus_assertions<B: FederationDirectory + Sync>(backend: &B, suffix: &str) {
    let producer = Producer::new(0x11);
    let pqc_pub = producer.mldsa_pub_b64().await;
    let now = chrono::Utc::now();

    // ── (a) a valid hybrid-signed witness → admitted + stored. ──
    let peer = format!("peer-valid-{suffix}");
    let leaves = vec![
        WitnessLeaf {
            claim_namespace: "scores:medical".into(),
            cohort_scope: "community".into(),
            anonymous_tier: false,
            leaf_bytes: b"leaf-1".to_vec(),
        },
        WitnessLeaf {
            claim_namespace: "scores:safety".into(),
            cohort_scope: "family".into(),
            anonymous_tier: false,
            leaf_bytes: b"leaf-2".to_vec(),
        },
    ];
    let witness = build_local_witness(&peer, 1, 1000, &leaves);
    let ed_sig = producer.sign(&witness).await;
    backend
        .put_wholeness_witness(
            &witness,
            &ed_sig,
            "witness-mldsa",
            &producer.ed_pub_b64,
            Some(&pqc_pub),
            None,
        )
        .await
        .expect("(a) valid hybrid witness MUST be admitted");
    let stored = backend
        .list_wholeness_witnesses_for_peer(&peer)
        .await
        .expect("(a) list");
    assert_eq!(stored.len(), 1, "(a) one witness stored");
    assert_eq!(stored[0].peer_id, peer);
    assert_eq!(stored[0].leaf_count, 2);
    // No anonymous/self in the namespaces (WW-2).
    assert!(stored[0]
        .claim_namespaces
        .iter()
        .all(|n| !n.contains("self") && !n.contains("anonymous")));

    // ── (b) no ML-DSA-65 pubkey pinned → REJECTED, ZERO rows (the §19.0
    //    hard cut); and the earlier bound-hybrid pair is refused at the wire
    //    by name (v62.0.0, CC rc20: a v62 node reads only composites). ──
    assert_eq!(
        Sig19::from_wire_fields("AAAA", "AAAA", ""),
        Err(ciris_persist::verify::sig19::Sig19Error::EarlierForm)
    );
    let peer_classical = format!("peer-classical-{suffix}");
    let w2 = build_local_witness(&peer_classical, 1, 1000, &leaves);
    let ed_sig2 = producer.sign(&w2).await;
    let err = backend
        .put_wholeness_witness(
            &w2,
            &ed_sig2,
            "witness-mldsa",
            &producer.ed_pub_b64,
            None, // no PQC key → §19.0 hard cut
            None,
        )
        .await
        .expect_err("(b) classical-only MUST be rejected (§19.0 hard cut)");
    assert_eq!(
        err.kind(),
        "witness_admit_hybrid_required",
        "(b) the hard-cut token"
    );
    assert!(
        backend
            .list_wholeness_witnesses_for_peer(&peer_classical)
            .await
            .unwrap()
            .is_empty(),
        "(b) rejected classical-only witness wrote ZERO rows (verify-before-mutation)"
    );

    // ── (c) WW-2: a build over a leaf set containing anonymous-tier +
    //        cohort_scope:self rows → those leaves filtered out BEFORE the
    //        root, claim_namespaces excludes anonymous/self. ──
    let peer_ww2 = format!("peer-ww2-{suffix}");
    let mixed = vec![
        WitnessLeaf {
            claim_namespace: "scores:medical".into(),
            cohort_scope: "community".into(),
            anonymous_tier: false,
            leaf_bytes: b"keep".to_vec(),
        },
        WitnessLeaf {
            claim_namespace: "notes:private".into(),
            cohort_scope: "self".into(), // deniable → dropped
            anonymous_tier: false,
            leaf_bytes: b"drop-self".to_vec(),
        },
        WitnessLeaf {
            claim_namespace: "blob:x".into(),
            cohort_scope: "community".into(),
            anonymous_tier: true, // anonymous → dropped
            leaf_bytes: b"drop-anon".to_vec(),
        },
    ];
    let w_ww2 = build_local_witness(&peer_ww2, 1, 1000, &mixed);
    // Root is over exactly the one survivor.
    let expected_root =
        ciris_verify_core::substrate::compute_merkle_root(&[b"keep".to_vec()]).unwrap();
    assert_eq!(
        w_ww2.merkle_root, expected_root,
        "(c) root over survivors only"
    );
    assert_eq!(w_ww2.leaf_count, 1, "(c) self+anon leaves filtered out");
    assert_eq!(
        w_ww2.claim_namespaces,
        vec!["scores:medical".to_string()],
        "(c) namespaces exclude self/anonymous"
    );
    // And it admits + stores (the disclosed-leaves recompute path).
    let ed3 = producer.sign(&w_ww2).await;
    backend
        .put_wholeness_witness(
            &w_ww2,
            &ed3,
            "witness-mldsa",
            &producer.ed_pub_b64,
            Some(&pqc_pub),
            Some(&[b"keep".to_vec()]), // disclosed leaves → root recompute checked
        )
        .await
        .expect("(c) WW-2-filtered witness admits with leaf disclosure");

    // ── (f) anti-rollback: a stale per-peer epoch is rejected. ──
    let peer_ar = format!("peer-ar-{suffix}");
    // Accept epoch 5.
    let w5 = build_local_witness(&peer_ar, 5, 5000, &leaves);
    let e5 = producer.sign(&w5).await;
    backend
        .put_wholeness_witness(
            &w5,
            &e5,
            "witness-mldsa",
            &producer.ed_pub_b64,
            Some(&pqc_pub),
            None,
        )
        .await
        .expect("(f) accept epoch 5");
    let last = backend
        .last_witness_epoch_for_peer(&peer_ar)
        .await
        .expect("(f) last epoch");
    assert_eq!(last, Some(5));
    // A replayed epoch 5 and a stale epoch 4 are both rejected by the
    // guard (the eclipse defense lives in persist; the corpus would store
    // the row idempotently, but the caller must NOT act on it as newer).
    assert!(!accept_if_monotonic(last, 5), "(f) replay rejected");
    assert!(!accept_if_monotonic(last, 4), "(f) rollback rejected");
    assert!(accept_if_monotonic(last, 6), "(f) advance accepted");

    let _ = now;
}

/// v16 (CIRISPersist#431) — the pure PyO3 builder halves: the WW-scheme
/// root over leaves (incl. the `WW-v1-empty` sentinel) and the
/// `WitnessWire` JSON shape round-tripping to the verify-core witness.
#[test]
fn root_hex_builder_and_wire_shape() {
    use ciris_persist::witness::{decode_root_hex, encode_root_hex};
    use sha2::{Digest as _, Sha256};

    // Empty leaf set → the §19.1 empty sentinel root.
    let empty = ciris_verify_core::substrate::compute_merkle_root(&[]).unwrap();
    let sentinel: [u8; 32] = Sha256::digest(b"WW-v1-empty").into();
    assert_eq!(empty, sentinel, "empty array → the WW-v1-empty sentinel");

    // Non-empty parity with the verify-core scheme + hex round-trip.
    let leaves = vec![b"l1".to_vec(), b"l2".to_vec()];
    let root = ciris_verify_core::substrate::compute_merkle_root(&leaves).unwrap();
    let hex = encode_root_hex(&root);
    assert_eq!(hex.len(), 64);
    assert_eq!(decode_root_hex(&hex).unwrap(), root);

    // WitnessWire (the put_wholeness_witness_json input) decodes to the
    // exact verify-core shape; witness_version defaults to V1.
    let wire: WitnessWire = serde_json::from_str(&format!(
        r#"{{"peer_id":"p","epoch_id":3,"claim_namespaces":["scores:medical"],
            "merkle_root_hex":"{hex}","leaf_count":2,"observed_at_unix_ms":9}}"#
    ))
    .unwrap();
    let w = wire.to_verify_witness().unwrap();
    assert_eq!(w.peer_id, "p");
    assert_eq!(w.epoch_id, 3);
    assert_eq!(w.merkle_root, root);
    assert_eq!(w.witness_version, 1, "witness_version defaults to V1");
    // A malformed root refuses (never a silent zero-root).
    let bad = WitnessWire {
        merkle_root_hex: "zz".into(),
        ..wire
    };
    assert!(bad.to_verify_witness().is_err());
}

/// (e) compare_witnesses Divergent on `revocation` → triggers the V058
/// quorum-merge; the plane's merge decides — NOT a
/// fragment-pick — and a previously-revoked record is NOT resurrected.
///
/// This proves the SUBORDINATION: the witness yields ONLY a
/// `TriggerQuorumMerge` directive (no winner, no root); the actual
/// resolution runs through the plane's own merge (v60.0.0: for a licence, the
/// licensure status fold, where `revoked` absorbs).
#[tokio::test]
async fn divergent_triggers_quorum_merge_revoked_not_resurrected() {
    // Two divergent witnesses across distinct peers (different roots).
    let wa = WholenessWitness {
        peer_id: "peer-a".into(),
        epoch_id: 1,
        claim_namespaces: vec!["revocation".into()],
        merkle_root: ciris_verify_core::substrate::compute_merkle_root(&[b"state-a".to_vec()])
            .unwrap(),
        leaf_count: 1,
        observed_at_unix_ms: 1,
        witness_version: 1,
    };
    let wb = WholenessWitness {
        peer_id: "peer-b".into(),
        epoch_id: 1,
        claim_namespaces: vec!["revocation".into()],
        merkle_root: ciris_verify_core::substrate::compute_merkle_root(&[b"state-b".to_vec()])
            .unwrap(),
        leaf_count: 1,
        observed_at_unix_ms: 1,
        witness_version: 1,
    };

    // The witness verdict is a TRIGGER ONLY — it carries no winner.
    let action = classify(&[wa, wb]);
    assert_eq!(
        action,
        WitnessReconcileAction::TriggerQuorumMerge,
        "(e) Divergent → TriggerQuorumMerge (the witness does NOT decide)"
    );
    // The trigger names the rollback-sensitive subject_kinds.
    assert!(QUORUM_MERGE_SUBJECT_KINDS.contains(&"revocation"));

    // v60.0.0 (CIRISPersist#1036) — a licence (the former `partner_record`)
    // rides a `licensure:*` row, and its merge is the licensure status fold:
    // a live `revoked` ABSORBS, so a stale `issued` fragment can never
    // resurrect it (witnessed on rows in
    // `federation::licensure::tests::revoked_absorbs_whatever_the_order_814`).
    // The directive names that plane; the witness root never enters it.
    assert!(QUORUM_MERGE_SUBJECT_KINDS.contains(&"licensure"));
}

#[tokio::test]
async fn sqlite_witness_corpus() {
    let backend = ciris_persist::store::SqliteBackend::open_in_memory()
        .await
        .expect("open sqlite");
    backend
        .run_migrations()
        .await
        .expect("sqlite migrations (incl. V085)");
    run_corpus_assertions(&backend, "sqlite").await;
}

#[tokio::test]
async fn postgres_witness_corpus() {
    let Some(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok() else {
        eprintln!("postgres_witness_corpus skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let backend = ciris_persist::store::PostgresBackend::connect(&dsn)
        .await
        .expect("connect postgres");
    backend
        .run_migrations()
        .await
        .expect("pg migrations (incl. V085)");
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    run_corpus_assertions(&backend, &suffix).await;
}

/// (g) retention_decision: Withdrawn content → EvictEligible → hard_delete
/// drops all symbols (revocation overrides rarity); N6: an unverified
/// holding claim does not count toward rarity. Pure verdict + the engine
/// wiring direction. The full hard-delete-drops-all path is already proven
/// by the fountain_content.rs (i) assertion on both backends; here we
/// prove the verify-core verdict ROUTING that drives it.
#[tokio::test]
async fn retention_decision_revoked_routes_to_hard_delete_and_n6_gate() {
    use ciris_persist::federation::hard_case::ConsentState;
    use ciris_persist::fountain::{
        holding_claim_counts, resolve_retention_action, RetentionAction,
    };

    // N5: a revoked content is HardDelete even when "rare" — revocation
    // overrides rarity. The HardDelete action is exactly what routes the
    // engine to evict_fountain_content_hard_delete (drops all symbols).
    assert_eq!(
        resolve_retention_action(ConsentState::Revoked, true),
        RetentionAction::HardDelete,
        "(g) revoked+rare → HardDelete (revocation overrides rarity)"
    );
    assert!(resolve_retention_action(ConsentState::Revoked, false).is_hard_delete());
    // Granted+rare stays retain-rare (no eviction here).
    assert_eq!(
        resolve_retention_action(ConsentState::Granted, true),
        RetentionAction::RetainRare
    );
    // Unknown (expired/unspecified) never earns rare-retention.
    assert_eq!(
        resolve_retention_action(ConsentState::Expired, true),
        RetentionAction::RetainNonRare
    );

    // N6: an unverified holding claim MUST NOT count toward rarity.
    assert!(
        !holding_claim_counts(false),
        "(g/N6) unverified claim ignored"
    );
    assert!(holding_claim_counts(true), "(g/N6) proven claim counts");
}
