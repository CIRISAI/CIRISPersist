//! Lane ROOT: the root lane and standing views over hand-built values
//! (`src/present/root.rs`, `src/present/standing.rs`; WIRE_MAP 6.2, 6.3, 7.4,
//! 7.8 to 7.11). No database.

use ciris_persist::federation::edition2::genesis::{bundle_object_id, bundle_payload, BundleTerms};
use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::federation::edition2::store::HeldObject;
use ciris_persist::present::root::{
    charter_word, commitment_key, cosign_rows, grant_of, is_commitment_key, lineage_id,
    revocation_of, root_of, BundleCtx, BundlePresentError, BundleVoice, HolderRevocations,
    NamedBundle, PBundle, PGrant, RevocationCtx, RootCtx, RootPresentError, LINEAGE_DOMAIN,
};
use ciris_persist::present::standing::{self, split_acks, StandingCtx};
use ciris_persist::present::{k5, PRow, PVoice};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{hash_digest_value, identity_ref, row_ref};
use k5::conferral::{ConferralRow as C, Kind as CK};
use k5::root::{RootBundle as B, RootGrant as G};
use k5::seat::Obj;
use k5::standing::{Kind as SK, StandingRow as S};
use k5::trust_rows::TrustRow as T;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

// ------------------------------------------------------------ builders

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn rid(n: u8) -> RowId {
    RowId([n; 32])
}

fn key(n: u8) -> String {
    identity_ref(&[n; 32])
}

fn terms(version: u64, prev: Option<u8>, holders: &[u8], scope: &[&str]) -> BundleTerms {
    BundleTerms {
        version,
        prev: prev.map(|n| [n; 32]),
        asserted_at_ms: 7_999,
        family_key_id: "accord-fam".to_owned(),
        holders: holders.iter().map(|n| key(*n)).collect(),
        serve_nodes: vec![key(100)],
        cites: vec![[9u8; 32]],
        recovery_commitments: holders.iter().map(|n| (key(*n), [*n; 32])).collect(),
        scope: scope.iter().map(|s| (*s).to_owned()).collect(),
        halt_fuse_secs: None,
        suites: None,
    }
}

fn voice(n: u8) -> BundleVoice {
    BundleVoice {
        kid: [n; 32],
        iss: key(n),
        iat: 7,
        statement_id: [n; 32],
    }
}

fn bundle_with(tm: &BundleTerms, signers: &[u8], ctx: &BundleCtx) -> (PBundle, RowId) {
    let payload = bundle_payload(tm);
    let id = RowId(bundle_object_id(&payload));
    let vs: Vec<BundleVoice> = signers.iter().map(|n| voice(*n)).collect();
    (
        PBundle::from_parts(id, &payload, &vs, ctx).expect("reads"),
        id,
    )
}

fn bundle(tm: &BundleTerms, signers: &[u8]) -> (PBundle, RowId) {
    bundle_with(tm, signers, &BundleCtx::default())
}

const SCOPE: &[&str] = &["infra:attest", "infra:serve"];

/// A row with a payload of `extra` members (plus `dimension` where given).
fn row(
    family: &str,
    row_type: &str,
    dim: Option<&str>,
    sub: &str,
    author: Option<&str>,
    extra: Vec<(&str, Value)>,
    refs: &[(&str, u8)],
) -> PRow {
    let mut m: Vec<(Value, Value)> = extra.into_iter().map(|(k, v)| (t(k), v)).collect();
    if let Some(d) = dim {
        m.push((t("dimension"), t(d)));
    }
    let refs: Vec<Name> = refs
        .iter()
        .map(|(r, n)| Name {
            role: (*r).to_owned(),
            row: rid(*n),
        })
        .collect();
    PRow {
        id: rid(200),
        signer: key(1),
        names: refs.iter().map(|n| n.row).collect(),
        refs,
        row_type: row_type.to_owned(),
        family: family.to_owned(),
        sub: sub.to_owned(),
        author: author.map(str::to_owned),
        asserted_at_ms: 1_000,
        payload: Some(Value::Map(m)),
        voices: vec![PVoice {
            statement_id: [1u8; 32],
            key: key(1),
            iss: key(1),
            iat: Some(1),
            first_held_us: None,
        }],
        seat: Default::default(),
        win: Default::default(),
        key: Default::default(),
        content: Default::default(),
        aud: Default::default(),
        standing: Default::default(),
        mls: Default::default(),
        grant: None,
    }
}

fn derived(mut r: PRow, ctx: &StandingCtx) -> PRow {
    standing::derive(&mut r, ctx);
    r
}

/// A resolved room and an issuance split naming the given voices.
fn rctx_issuing(voices: &[u8]) -> RootCtx {
    RootCtx {
        room: Some(rid(70)),
        room_token: None,
        issuance: Some(voices.iter().map(|n| [*n; 32]).collect()),
    }
}

fn rctx() -> RootCtx {
    rctx_issuing(&[1, 2, 3])
}

/// The one-duty grant of `grant_row(&[duty], voices)`.
fn one_grant(duty: &str, voices: &[u8]) -> PGrant {
    grant_of(&grant_row(&[duty], voices), &rctx(), &NONE).expect("presentable")
}

const NONE: HolderRevocations = HolderRevocations::NoneHeld;

fn grant_row(scope: &[&str], voices: &[u8]) -> PRow {
    let mut r = row(
        "trust:.job:.version",
        "delegates_to",
        Some("trust:confers:v1"),
        &key(50),
        None,
        vec![("scope", Value::Array(scope.iter().map(|s| t(s)).collect()))],
        &[("head", 31), ("further_heads", 32)],
    );
    r.voices = voices
        .iter()
        .map(|n| PVoice {
            statement_id: [*n; 32],
            key: key(*n),
            iss: key(*n),
            iat: Some(1),
            first_held_us: None,
        })
        .collect();
    r.signer = key(voices[0]);
    r
}

// ------------------------------------------------------------ bundles

#[test]
fn lineage_id_is_the_domain_zero_byte_family_text() {
    let mut h = Sha256::new();
    h.update(LINEAGE_DOMAIN.as_bytes());
    h.update([0u8]);
    h.update(b"accord-fam");
    let want: [u8; 32] = h.finalize().into();
    assert_eq!(lineage_id("accord-fam"), RowId(want));
    assert_ne!(lineage_id("accord-fam"), lineage_id("accord-fam2"));
    assert_eq!(LINEAGE_DOMAIN, "persist-present/lineage");
}

#[test]
fn a_first_bundle_reads_its_members() {
    let tm = terms(1, None, &[1, 2, 3], SCOPE);
    let (b, id) = bundle(&tm, &[1, 2, 3]);
    assert_eq!(B::id(&b), &id);
    assert_eq!(B::family(&b), &lineage_id("accord-fam"));
    assert_eq!(B::version(&b), 1);
    assert!(B::prev(&b).is_empty());
    assert_eq!(B::holders(&b).len(), 3);
    assert!(B::holders(&b).contains(&key(2)));
    assert_eq!(B::seats(&b), &[key(100)]);
    assert_eq!(B::duties(&b).len(), 2);
    assert!(B::duties(&b).contains(&"infra:attest".to_owned()));
    // 7999 ms is second 7
    assert_eq!(B::iat(&b), 7);
}

/// v63.3.0 (Kernel 0.8.0; CC 2.6.1.13): the charter's `suites` member is
/// presented as the Kernel reads it, the signature and digest suites as COSE
/// ids (negative ones included) and the key exchange suites as names; a
/// charter without it presents none. The Kernel's reader in force then takes
/// a bundle's own suites, and the default set where it names none.
#[test]
fn the_charters_suites_are_presented() {
    use ciris_persist::federation::edition2::genesis::CharterSuites;
    let (none, _) = bundle(&terms(1, None, &[1, 2, 3], SCOPE), &[1, 2, 3]);
    assert_eq!(B::suites(&none), None);
    let mut tm = terms(1, None, &[1, 2, 3], SCOPE);
    tm.suites = Some(
        CharterSuites::new(
            vec![-70100, -70101],
            vec!["xwing_hpke_aes256_gcm_hkdf_sha256".to_owned()],
            vec![-16],
        )
        .expect("suites"),
    );
    let (b, _) = bundle(&tm, &[1, 2, 3]);
    let got = B::suites(&b).expect("the member is presented");
    assert_eq!(got.signature, BTreeSet::from([-70100, -70101]));
    assert_eq!(
        got.key_exchange,
        BTreeSet::from(["xwing_hpke_aes256_gcm_hkdf_sha256".to_owned()])
    );
    assert_eq!(got.digest, BTreeSet::from([-16]));
    assert_ne!(got, &k5::suites::Suites::default_set());
}

#[test]
fn prev_is_refs_prev_then_further_prev() {
    let tm = terms(2, Some(40), &[1, 2, 3], SCOPE);
    let mut payload = bundle_payload(&tm);
    if let Value::Map(m) = &mut payload {
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("refs") {
                if let Value::Map(r) = v {
                    r.push((t("further_prev"), Value::Array(vec![row_ref(&[41u8; 32])])));
                }
            }
        }
    }
    let b = PBundle::from_parts(rid(1), &payload, &[voice(1)], &BundleCtx::default()).unwrap();
    assert_eq!(B::prev(&b), &[rid(40), rid(41)]);
}

#[test]
fn sub_delegation_is_every_duty_where_the_charter_scope_holds_the_token() {
    let with = terms(1, None, &[1, 2, 3], &["infra:attest", "sub_delegation"]);
    let (b, _) = bundle(&with, &[1]);
    assert_eq!(B::sub_delegation(&b), &["infra:attest".to_owned()]);
    let (b, _) = bundle(&terms(1, None, &[1], SCOPE), &[1]);
    assert!(B::sub_delegation(&b).is_empty());
}

#[test]
fn the_charter_leaves_out_the_commitments_it_states_apart() {
    // a holder added: the commitments change, the charter must not
    let (a, _) = bundle(&terms(1, None, &[1, 2, 3], SCOPE), &[1]);
    let (b, _) = bundle(&terms(2, Some(1), &[1, 2, 3, 4], SCOPE), &[1]);
    assert_eq!(B::charter(&a), B::charter(&b));
    assert_ne!(B::recovery(&a), B::recovery(&b));
    // a different scope is a different charter
    let (c, _) = bundle(&terms(1, None, &[1, 2, 3], &["infra:attest"]), &[1]);
    assert_ne!(B::charter(&a), B::charter(&c));
    // and the Word is the hex of an encoding with no commitments in it
    let Some(Value::Map(m)) = bundle_payload(&terms(1, None, &[1], SCOPE))
        .get_text("charter")
        .cloned()
    else {
        panic!("charter")
    };
    assert!(m
        .iter()
        .any(|(k, _)| k.as_text() == Some("recovery_commitments")));
    assert_eq!(&charter_word(&Value::Map(m)), B::charter(&a));
}

#[test]
fn recovery_pairs_a_holder_with_the_commitment_digest_not_a_key() {
    let (b, _) = bundle(&terms(1, None, &[1, 2], SCOPE), &[1]);
    let want = vec![
        (key(1), commitment_key(&[1u8; 32])),
        (key(2), commitment_key(&[2u8; 32])),
    ];
    let mut got = B::recovery(&b).to_vec();
    got.sort();
    let mut want = want;
    want.sort();
    assert_eq!(got, want);
    assert!(got[0]
        .1
        .starts_with("~persist-present/recovery-commitment:"));
    assert!(is_commitment_key(&got[0].1) && !is_commitment_key(&key(1)));
}

#[test]
fn statements_are_the_kid_as_identity_reference_and_its_iat() {
    let (b, _) = bundle(&terms(1, None, &[1, 2], SCOPE), &[2, 1]);
    // ordered by statement id
    assert_eq!(B::statements(&b), &[(key(1), 7), (key(2), 7)]);
}

fn recovery_setup(
    holders_order: &[u8],
    ctx_new: Option<String>,
    with_pred: bool,
) -> Result<(PBundle, PBundle), BundlePresentError> {
    // the predecessor, its holders in the given WIRE order
    let ptm = terms(1, None, holders_order, SCOPE);
    let mut pp = bundle_payload(&ptm);
    set_array_order(&mut pp, "holders", holders_order);
    let pid = RowId(bundle_object_id(&pp));
    let pred = PBundle::from_parts(pid, &pp, &[voice(1)], &BundleCtx::default()).unwrap();
    // the recovery bundle: holder 2 recovers under recovery key 77
    let mut rtm = terms(2, None, holders_order, SCOPE);
    rtm.prev = Some(pid.0);
    let rp = bundle_payload(&rtm);
    let mut ctx = BundleCtx::default();
    ctx.commitment_of_kid.insert([77u8; 32], [2u8; 32]);
    ctx.recovery_new_key = ctx_new;
    if with_pred {
        ctx.predecessor = Some(Box::new(pred.clone()));
    }
    let mut v = voice(77);
    v.iss = key(2);
    let rec = PBundle::from_parts(rid(9), &rp, &[v], &ctx)?;
    Ok((pred, rec))
}

/// Re-order a payload array member to the given kid order (a wire array).
fn set_array_order(p: &mut Value, member: &str, order: &[u8]) {
    if let Value::Map(m) = p {
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some(member) {
                *v = Value::Array(order.iter().map(|n| t(&key(*n))).collect());
            }
        }
    }
}

#[test]
fn a_recovery_bundle_takes_its_holders_from_the_predecessor_in_its_order() {
    // 0.5.0 order rule 3 (remove at the 0.5.1 pin)
    let new = key(88);
    let (pred, rec) = recovery_setup(&[3, 1, 2], Some(new.clone()), true).unwrap();
    assert_eq!(B::holders(&pred), &[key(3), key(1), key(2)]);
    // the new key sits where holder 2 was, NOT re-sorted
    assert_eq!(B::holders(&rec), &[key(3), key(1), new.clone()]);
    assert_eq!(B::seats(&rec), B::seats(&pred));
    let (h, n) = B::recovers(&rec).expect("a recovery");
    assert_eq!((h, n), (&key(2), &new));
    // the recovery pair follows the holder to its new key, still sorted
    assert!(B::recovery(&rec).iter().any(|(k, _)| *k == new));
    assert!(!B::recovery(&rec).iter().any(|(k, _)| *k == key(2)));
    assert!(B::recovery(&rec).windows(2).all(|w| w[0].0 <= w[1].0));
    // the recovery statement is under its commitment spelling
    assert_eq!(B::statements(&rec), &[(commitment_key(&[2u8; 32]), 7)]);
}

#[test]
fn a_recovery_bundle_without_its_predecessor_or_new_key_is_not_presentable() {
    assert_eq!(
        recovery_setup(&[1, 2, 3], Some(key(88)), false).unwrap_err(),
        BundlePresentError::RecoveryNeedsPredecessor
    );
    assert_eq!(
        recovery_setup(&[1, 2, 3], None, true).unwrap_err(),
        BundlePresentError::RecoveryNeedsNewKey
    );
}

#[test]
fn only_a_lone_recovery_key_voice_with_a_foreign_iss_recovers() {
    let tm = terms(2, Some(1), &[1, 2], SCOPE);
    let payload = bundle_payload(&tm);
    // an ordinary voice: iss is the kid's own identity
    let b = PBundle::from_parts(rid(1), &payload, &[voice(1)], &BundleCtx::default()).unwrap();
    assert!(B::recovers(&b).is_none());
    // a voice under a different key that is no recovery key is an ordinary voice
    let mut v = voice(77);
    v.iss = key(2);
    let b = PBundle::from_parts(rid(1), &payload, &[v], &BundleCtx::default()).unwrap();
    assert!(B::recovers(&b).is_none());
}

#[test]
fn a_settler_names_its_siblings_and_the_one_that_stands() {
    // PROVISIONAL (WIRE_MAP N8/N9): refs.target stands, refs.also.cites names
    let tm = terms(3, Some(40), &[1, 2, 3], SCOPE);
    let mut payload = bundle_payload(&tm);
    if let Value::Map(m) = &mut payload {
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("refs") {
                if let Value::Map(r) = v {
                    r.push((t("target"), row_ref(&[50u8; 32])));
                    for (rk, rv) in r.iter_mut() {
                        if rk.as_text() == Some("also") {
                            *rv = Value::Map(vec![(
                                t("cites"),
                                Value::Array(vec![row_ref(&[51u8; 32]), row_ref(&[52u8; 32])]),
                            )]);
                        }
                    }
                }
            }
        }
    }
    let b = PBundle::from_parts(rid(1), &payload, &[voice(1)], &BundleCtx::default()).unwrap();
    assert_eq!(B::settles(&b), Some(&rid(50)));
    assert_eq!(B::names(&b), &[rid(51), rid(52)]);
    // an ordinary bundle's cites are key records, not siblings
    let (o, _) = bundle(&terms(1, None, &[1], SCOPE), &[1]);
    assert!(B::names(&o).is_empty());
    assert!(B::settles(&o).is_none());
}

#[test]
fn from_object_refuses_no_voice_a_foreign_typ_and_voices_of_two_objects() {
    assert_eq!(
        PBundle::from_object(&[], &BundleCtx::default()).unwrap_err(),
        BundlePresentError::NoVoice
    );
    let ho = |obj: u8, typ: &str| HeldObject {
        object_id: rid(obj),
        statement_id: [obj; 32],
        typ: typ.to_owned(),
        kid: [obj; 32],
        iss: key(obj),
        bytes: vec![],
    };
    assert_eq!(
        PBundle::from_object(&[ho(1, "ceg-revocation-snapshot/2")], &BundleCtx::default())
            .unwrap_err(),
        BundlePresentError::NotABundle
    );
    assert_eq!(
        PBundle::from_object(
            &[ho(1, "ceg-genesis-bundle/2"), ho(2, "ceg-genesis-bundle/2")],
            &BundleCtx::default()
        )
        .unwrap_err(),
        BundlePresentError::MixedObjects
    );
}

#[test]
fn an_absent_member_makes_a_bundle_not_presentable() {
    let tm = terms(1, None, &[1], SCOPE);
    let strip = |name: &str| {
        let mut p = bundle_payload(&tm);
        if let Value::Map(m) = &mut p {
            m.retain(|(k, _)| k.as_text() != Some(name));
        }
        p
    };
    for member in [
        "charter",
        "holders",
        "serve_nodes",
        "version",
        "family_key_id",
    ] {
        assert!(
            matches!(
                PBundle::from_parts(rid(1), &strip(member), &[voice(1)], &BundleCtx::default()),
                Err(BundlePresentError::Malformed(_))
            ),
            "{member}"
        );
    }
    // no voice at all
    assert_eq!(
        PBundle::from_parts(rid(1), &bundle_payload(&tm), &[], &BundleCtx::default()).unwrap_err(),
        BundlePresentError::NoVoice
    );
    // a holder that is no identity reference
    let mut p = bundle_payload(&tm);
    if let Value::Map(m) = &mut p {
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("holders") {
                *v = Value::Array(vec![t("ceg-recovery-commitment:sha-256:00")]);
            }
        }
    }
    assert!(matches!(
        PBundle::from_parts(rid(1), &p, &[voice(1)], &BundleCtx::default()),
        Err(BundlePresentError::NotAnIdentityRef(_))
    ));
}

#[test]
fn a_root_grant_reads_its_lane_members() {
    let r = one_grant("infra:serve", &[1, 2]);
    assert!(G::is_grant(&r));
    assert!(!G::halts(&r));
    assert!(G::attached_head(&r).is_none());
    assert!(G::cosigns(&r).is_none());
    assert_eq!(G::bundles(&r), &[rid(31), rid(32)]);
    assert_eq!(G::to(&r), &key(50));
    assert_eq!(G::signers(&r), &[key(1), key(2)]);
    assert_eq!(G::duty(&r), "infra:serve");
    assert_eq!(*G::scope(&r), rid(70));
    assert_eq!(*k5::Row::id(&r), rid(200));
}

#[test]
fn only_the_confers_dimension_under_the_trust_family_is_a_grant() {
    let mut other = grant_row(&["x"], &[1]);
    other.family = "trust:.job".to_owned();
    assert_eq!(
        grant_of(&other, &rctx(), &NONE).unwrap_err(),
        RootPresentError::NotAGrant
    );
    let mut wrong = grant_row(&["x"], &[1]);
    wrong.row_type = "scores".to_owned();
    assert_eq!(
        grant_of(&wrong, &rctx(), &NONE).unwrap_err(),
        RootPresentError::NotAGrant
    );
}

fn edge_row() -> PRow {
    row(
        "trust:.job:.version",
        "delegates_to",
        Some("trust:accepts:v1"),
        &key(3),
        Some(&key(3)),
        vec![("attached_head_digest", hash_digest_value(&[60u8; 32]))],
        &[("prev", 5)],
    )
}

#[test]
fn an_acceptance_edge_names_its_bundle_once_outside_refs() {
    let r = edge_row();
    let e = PGrant::edge(&r).unwrap();
    // the input row is untouched; the copy names the bundle once
    assert!(!r.names.contains(&rid(60)));
    assert!(!G::is_grant(&e));
    assert_eq!(G::attached_head(&e), Some(&rid(60)));
    assert_eq!(
        k5::Row::names(&e).iter().filter(|n| **n == rid(60)).count(),
        1
    );
    // a row with no attached digest is no edge
    let mut bad = edge_row();
    bad.payload = Some(Value::Map(vec![(t("dimension"), t("trust:accepts:v1"))]));
    assert_eq!(PGrant::edge(&bad).unwrap_err(), RootPresentError::NotAnEdge);
    assert_eq!(
        PGrant::edge(&grant_row(&["x"], &[1])).unwrap_err(),
        RootPresentError::NotAnEdge
    );
}

#[test]
fn a_halt_is_the_constitutional_invoke_family() {
    let r = row(
        "accord:invoke:constitutional:.halt_id",
        "scores",
        Some("accord:invoke:constitutional:h1:v1"),
        "x",
        Some(&key(1)),
        vec![],
        &[("head", 31)],
    );
    let h = PGrant::halt(&r).unwrap();
    assert!(G::halts(&h));
    assert!(!G::is_grant(&h));
    assert_eq!(G::bundles(&h), &[rid(31)]);
    assert_eq!(
        PGrant::halt(&grant_row(&["x"], &[1])).unwrap_err(),
        RootPresentError::NotAHalt
    );
}

#[test]
fn a_grant_with_one_duty_is_one_crate_grant_and_several_are_held() {
    let ctx = RootCtx {
        room_token: Some("room:r".to_owned()),
        ..rctx()
    };
    // one duty token beside the room token: one PGrant
    let r = grant_row(&["infra:attest", "room:r"], &[1]);
    let g = grant_of(&r, &ctx, &NONE).unwrap();
    assert_eq!(G::duty(&g), "infra:attest");
    assert_eq!(*G::scope(&g), rid(70));
    // two duty tokens: held in 0.5.0, never one id per token
    let r = grant_row(&["infra:attest", "room:r", "infra:serve"], &[1]);
    assert_eq!(
        grant_of(&r, &ctx, &NONE).unwrap_err(),
        RootPresentError::MultiDuty
    );
}

#[test]
fn neither_sub_delegation_nor_a_group_token_is_a_duty() {
    // no room_token supplied: a `group-` token is still no duty
    let g = grant_of(
        &grant_row(&["infra:serve", "sub_delegation", "group-abcdefgh"], &[1]),
        &rctx(),
        &NONE,
    )
    .unwrap();
    assert_eq!(G::duty(&g), "infra:serve");
    // a grant of only those tokens has no duty: not presentable, never an empty Word
    assert_eq!(
        grant_of(
            &grant_row(&["sub_delegation", "group-abcdefgh"], &[1]),
            &rctx(),
            &NONE
        )
        .unwrap_err(),
        RootPresentError::NoDuty
    );
}

#[test]
fn a_grant_with_no_resolved_room_is_not_presentable() {
    let r = grant_row(&["infra:serve"], &[1]);
    assert_eq!(
        grant_of(&r, &RootCtx::default(), &NONE).unwrap_err(),
        RootPresentError::RoomUnresolved
    );
    let ctx = RootCtx {
        room_token: Some("room:r".to_owned()),
        ..rctx()
    };
    assert_eq!(
        grant_of(&grant_row(&["room:r"], &[1]), &ctx, &NONE).unwrap_err(),
        RootPresentError::NoDuty
    );
}

#[test]
fn a_later_voice_is_its_own_lane_row() {
    // the caller names the issuance voices; 3 is later
    let row = grant_row(&["infra:serve"], &[3, 1, 2]);
    let g = grant_of(&row, &rctx_issuing(&[1, 2]), &NONE).unwrap();
    assert_eq!(G::signers(&g), &[key(1), key(2)]);
    let cs = cosign_rows(&g);
    assert_eq!(cs.len(), 1);
    let c = &cs[0];
    assert_eq!(*k5::Row::id(c), RowId([3; 32]));
    assert_eq!(*k5::Row::signer(c), key(3));
    assert_eq!(G::cosigns(c), Some(&rid(200)));
    assert!(!G::is_grant(c));
    // names are empty: the crate does not read them
    assert!(k5::Row::names(c).is_empty() && G::bundles(c).is_empty());
}

#[test]
fn every_statement_issuance_gives_no_cosign_rows() {
    let row = grant_row(&["infra:serve"], &[1, 2, 3]);
    let g = grant_of(&row, &rctx_issuing(&[1, 2, 3]), &NONE).unwrap();
    assert_eq!(G::signers(&g), &[key(1), key(2), key(3)]);
    assert!(cosign_rows(&g).is_empty());
}

#[test]
fn a_grant_without_the_voice_split_is_not_presentable() {
    let row = grant_row(&["infra:serve"], &[1, 2]);
    let mut ctx = rctx();
    ctx.issuance = None;
    assert_eq!(
        grant_of(&row, &ctx, &NONE).unwrap_err(),
        RootPresentError::VoiceSplitUnknown
    );
    // a split that names no held statement is no split
    assert_eq!(
        grant_of(&row, &rctx_issuing(&[9]), &NONE).unwrap_err(),
        RootPresentError::VoiceSplitUnknown
    );
}

fn revocation(key_n: u8, bound: Option<RowId>) -> k5::root::Revocation<RowId, String> {
    k5::root::Revocation::own(key(key_n), bound)
}

#[test]
fn no_grant_voice_by_a_key_whose_own_revocation_is_held() {
    let held = HolderRevocations::Presented(vec![revocation(2, Some(rid(40)))]);
    // three issuance voices, one by the revoked key: two signers
    let row = grant_row(&["infra:serve"], &[1, 2, 3]);
    let g = grant_of(&row, &rctx_issuing(&[1, 2, 3]), &held).unwrap();
    assert_eq!(G::signers(&g), &[key(1), key(3)]);
    // a later voice by the revoked key: no cosign row (a bound does not change that)
    let g = grant_of(&row, &rctx_issuing(&[1]), &held).unwrap();
    let cs = cosign_rows(&g);
    assert_eq!(cs.len(), 1);
    assert_eq!(*k5::Row::signer(&cs[0]), key(3));
    // every issuance voice revoked: still presented, the crate finds it short
    let g = grant_of(
        &grant_row(&["infra:serve"], &[2]),
        &rctx_issuing(&[2]),
        &held,
    )
    .unwrap();
    assert!(G::signers(&g).is_empty());
    assert!(G::is_grant(&g));
}

#[test]
fn the_root_helper_takes_the_presented_revocations_or_the_statement_of_none() {
    let (b0, _) = bundle(&terms(1, None, &[1], SCOPE), &[1]);
    let bundles = vec![b0];
    let grants: Vec<PGrant> = Vec::new();
    let _ = root_of(&bundles, &grants, &NONE);
    let held = HolderRevocations::Presented(vec![revocation(1, None)]);
    let _ = root_of(&bundles, &grants, &held);
    assert_eq!(held.revoked_keys(), [key(1)].into_iter().collect());
    assert!(NONE.revoked_keys().is_empty());
}

// ------------------------------------------------------------ revocations

fn rev_row(sub: &str, signer: &str, revoked_after: Option<u64>, named: &[u8]) -> PRow {
    let mut extra = vec![];
    if let Some(ra) = revoked_after {
        extra.push(("revoked_after", Value::Uint(ra)));
    }
    let refs: Vec<(&str, u8)> = named.iter().map(|n| ("trusted_through", *n)).collect();
    let mut r = row("key:revocation", "scores", None, sub, None, extra, &refs);
    r.signer = signer.to_owned();
    r.voices = vec![voice_by(signer, 1)];
    r
}

fn voice_by(k: &str, n: u8) -> PVoice {
    PVoice {
        statement_id: [n; 32],
        key: k.to_owned(),
        iss: k.to_owned(),
        iat: Some(1),
        first_held_us: None,
    }
}

fn rctx_rev(named: &[(u8, i64)], newest: Option<u8>) -> RevocationCtx {
    RevocationCtx {
        is_holder_key: true,
        named_bundles: named
            .iter()
            .map(|(n, at)| NamedBundle {
                id: rid(*n),
                asserted_at_ms: *at,
            })
            .collect(),
        newest_in_one_line: newest.map(rid),
    }
}

#[test]
fn an_own_revocation_naming_one_bundle_bounds_there() {
    let r = rev_row(&key(4), &key(4), None, &[41]);
    let o = revocation_of(&r, &rctx_rev(&[(41, 5_000)], None))
        .unwrap()
        .unwrap();
    assert_eq!(o.revocation.key, key(4));
    assert_eq!(o.revocation.bound, Some(rid(41)));
    assert!(!o.not_in_one_line);
    // a name that is no held bundle of the lineage is no bound
    let o = revocation_of(&r, &rctx_rev(&[], None)).unwrap().unwrap();
    assert_eq!(o.revocation.bound, None);
}

#[test]
fn an_own_revocation_naming_none_revokes_all() {
    let r = rev_row(&key(4), &key(4), None, &[]);
    let o = revocation_of(&r, &rctx_rev(&[(41, 5_000)], None))
        .unwrap()
        .unwrap();
    assert_eq!(o.revocation.bound, None);
    assert!(!o.not_in_one_line);
    // revoked_after and no bundle named: no bound
    let r = rev_row(&key(4), &key(4), Some(1), &[]);
    assert_eq!(
        revocation_of(&r, &rctx_rev(&[], None))
            .unwrap()
            .unwrap()
            .revocation
            .bound,
        None
    );
}

#[test]
fn a_revoked_after_at_or_before_the_bundle_drops_that_name() {
    let c = rctx_rev(&[(41, 5_000)], None);
    for ra in [4_000u64, 5_000] {
        let r = rev_row(&key(4), &key(4), Some(ra), &[41]);
        assert_eq!(
            revocation_of(&r, &c).unwrap().unwrap().revocation.bound,
            None,
            "{ra}"
        );
    }
    // after the bundle's asserted_at the name stands
    let r = rev_row(&key(4), &key(4), Some(5_001), &[41]);
    assert_eq!(
        revocation_of(&r, &c).unwrap().unwrap().revocation.bound,
        Some(rid(41))
    );
}

#[test]
fn two_named_in_one_line_bound_at_the_newest() {
    let r = rev_row(&key(4), &key(4), None, &[41, 42]);
    let o = revocation_of(&r, &rctx_rev(&[(41, 5_000), (42, 6_000)], Some(42)))
        .unwrap()
        .unwrap();
    assert_eq!(o.revocation.bound, Some(rid(42)));
    assert!(!o.not_in_one_line);
    // the stricter rule drops the newer one: one is left
    let r = rev_row(&key(4), &key(4), Some(5_500), &[41, 42]);
    let o = revocation_of(&r, &rctx_rev(&[(41, 5_000), (42, 6_000)], Some(42)))
        .unwrap()
        .unwrap();
    assert_eq!(o.revocation.bound, Some(rid(41)));
}

#[test]
fn two_named_not_in_one_line_have_no_bound_and_raise_the_flag() {
    let r = rev_row(&key(4), &key(4), None, &[41, 42]);
    let o = revocation_of(&r, &rctx_rev(&[(41, 5_000), (42, 6_000)], None))
        .unwrap()
        .unwrap();
    assert_eq!(o.revocation.bound, None);
    assert!(o.not_in_one_line);
}

#[test]
fn only_a_holder_keys_revocation_row_is_presented() {
    let c = rctx_rev(&[(41, 5_000)], None);
    // not a holder key
    let mut not_holder = c.clone();
    not_holder.is_holder_key = false;
    assert!(
        revocation_of(&rev_row(&key(4), &key(4), None, &[41]), &not_holder)
            .unwrap()
            .is_none()
    );
    // not a key:revocation row
    let mut other = rev_row(&key(4), &key(4), None, &[41]);
    other.family = "key:record".to_owned();
    assert!(revocation_of(&other, &c).unwrap().is_none());
}

#[test]
fn a_revocation_another_key_signed_is_presented_with_its_signer_and_revokes_nothing() {
    // an owner's or a roster's revocation of a holder key: presented, `by`
    // the key that signed (Kernel 0.6.13), and the key is not revoked
    let c = rctx_rev(&[(41, 5_000)], None);
    let o = revocation_of(&rev_row(&key(4), &key(5), None, &[41]), &c)
        .unwrap()
        .unwrap();
    assert_eq!(o.revocation.key, key(4));
    assert_eq!(o.revocation.by, key(5));
    assert_eq!(o.revocation.bound, Some(rid(41)));
    assert!(o.further.is_empty());
    let held = HolderRevocations::Presented(vec![o.revocation]);
    assert!(held.revoked_keys().is_empty());
    // the key's own: `by` is the key, and it is revoked
    let o = revocation_of(&rev_row(&key(4), &key(4), None, &[41]), &c)
        .unwrap()
        .unwrap();
    assert_eq!(o.revocation.by, key(4));
    let held = HolderRevocations::Presented(vec![o.revocation]);
    assert_eq!(held.revoked_keys(), [key(4)].into_iter().collect());
}

#[test]
fn a_revocation_row_several_keys_voice_is_presented_once_per_voice() {
    // one `key:revocation` row of key 4, voiced by key 5 and by key 4 itself:
    // one Revocation per voice, each `by` its own voice's key, same bound
    let c = rctx_rev(&[(41, 5_000)], None);
    let mut r = rev_row(&key(4), &key(5), None, &[41]);
    r.voices = vec![voice_by(&key(5), 1), voice_by(&key(4), 2)];
    let o = revocation_of(&r, &c).unwrap().unwrap();
    let mut all = vec![o.revocation];
    all.extend(o.further);
    assert_eq!(
        all.iter()
            .map(|x| (x.key.clone(), x.by.clone(), x.bound))
            .collect::<Vec<_>>(),
        vec![
            (key(4), key(5), Some(rid(41))),
            (key(4), key(4), Some(rid(41))),
        ]
    );
    // the key's own voice is among them: the key is revoked
    assert_eq!(
        HolderRevocations::Presented(all).revoked_keys(),
        [key(4)].into_iter().collect()
    );
    // voiced only by other keys: two voices, no own, nothing revoked
    r.voices = vec![voice_by(&key(5), 1), voice_by(&key(6), 2)];
    let o = revocation_of(&r, &c).unwrap().unwrap();
    let mut all = vec![o.revocation];
    all.extend(o.further);
    assert_eq!(all.len(), 2);
    assert!(HolderRevocations::Presented(all).revoked_keys().is_empty());
}

// ------------------------------------------------------------ conferral and standing

#[test]
fn a_receipt_is_one_crate_row_per_act() {
    let r = derived(
        row(
            "act:ack",
            "scores",
            Some("act:ack:v1"),
            "x",
            Some(&key(1)),
            vec![],
            &[("also:ack", 11), ("also:ack", 12), ("also:ack", 13)],
        ),
        &StandingCtx::default(),
    );
    assert_eq!(C::kind(&r), CK::Receipt);
    assert_eq!(S::kind(&r), SK::Receipt);
    let rows = split_acks(&r);
    assert_eq!(rows.len(), 3);
    let ofs: Vec<RowId> = rows.iter().map(|x| *C::of(x).unwrap()).collect();
    assert_eq!(ofs, vec![rid(11), rid(12), rid(13)]);
    assert!(rows.iter().all(|x| S::on(x) == C::of(x)));
    assert!(rows.iter().all(|x| *k5::Row::id(x) == rid(200)));
}

#[test]
fn an_act_under_a_root_grant_names_its_bundle_and_its_acceptance() {
    let r = derived(
        row(
            "self:delegates_to",
            "scores",
            Some("x:v1"),
            "x",
            Some(&key(1)),
            vec![],
            &[("head", 31), ("also:stands_on", 33), ("also:under", 34)],
        ),
        &StandingCtx {
            exercises_standing: true,
            ..Default::default()
        },
    );
    assert_eq!(S::kind(&r), SK::Act);
    assert_eq!(C::kind(&r), CK::Act);
    assert_eq!(S::head(&r), Some(&rid(31)));
    assert_eq!(S::on(&r), Some(&rid(33)));
    assert_eq!(S::via(&r), Some(&rid(34)));
    // without the caller's word that a standing is exercised, a row naming a head is no conferral act
    let r2 = derived(
        row(
            "x",
            "scores",
            Some("x:v1"),
            "x",
            None,
            vec![],
            &[("head", 31)],
        ),
        &StandingCtx::default(),
    );
    assert_eq!(C::kind(&r2), CK::Other);
}

#[test]
fn an_owner_binding_names_its_node_and_owner_and_a_rebinding_names_the_one_it_ends() {
    let key_n = key(5);
    let b = derived(
        row(
            "ownership:.relation:.target_kind:.version",
            "scores",
            Some("ownership:owns:node:v1"),
            &key_n,
            Some(&key(6)),
            vec![],
            &[],
        ),
        &StandingCtx::default(),
    );
    assert_eq!(S::kind(&b), SK::Binding);
    assert_eq!(C::kind(&b), CK::Head);
    assert_eq!(S::node(&b), Some(&key_n));
    assert_eq!(S::owner(&b), Some(&key(6)));
    assert!(S::on(&b).is_none());
    let re = derived(
        row(
            "ownership:.relation:.target_kind:.version",
            "scores",
            Some("ownership:owns:node:v1"),
            &key_n,
            Some(&key(7)),
            vec![],
            &[("target", 35)],
        ),
        &StandingCtx::default(),
    );
    assert_eq!(S::on(&re), Some(&rid(35)));
}

#[test]
fn an_acceptance_cites_what_it_cites_and_stands_on_the_binding_the_caller_names() {
    let ctx = StandingCtx {
        acceptance_replies_to_grant: true,
        owner_binding: Some(rid(36)),
        ..Default::default()
    };
    let r = derived(
        row(
            "membership:.stage",
            "scores",
            Some("membership:acceptance:v1"),
            "x",
            Some(&key(2)),
            vec![],
            &[("answers", 5), ("also:cites", 36), ("also:cites", 37)],
        ),
        &ctx,
    );
    assert_eq!(S::kind(&r), SK::Acceptance);
    assert_eq!(S::cites(&r), Some(&[rid(36), rid(37)][..]));
    assert_eq!(S::on(&r), Some(&rid(36)));
    // the same row, not a reply to a grant, is nothing to standing
    let o = derived(
        row(
            "membership:.stage",
            "scores",
            Some("membership:acceptance:v1"),
            "x",
            Some(&key(2)),
            vec![],
            &[("also:cites", 36)],
        ),
        &StandingCtx::default(),
    );
    assert_eq!(S::kind(&o), SK::Other);
    assert!(S::on(&o).is_none());
}

#[test]
fn a_removal_is_an_end_a_removal_or_a_receipter_end_by_whose_it_is() {
    let mk = |who: u8| {
        row(
            "membership:.stage",
            "scores",
            Some("membership:removal:v1"),
            &key(who),
            None,
            vec![],
            &[("head", 31)],
        )
    };
    let ctx = StandingCtx {
        holder: Some(key(9)),
        receipter: Some(key(8)),
        ..Default::default()
    };
    // another member: a Removal, whose `sub` IS the key removed (not a ctx input)
    let r = derived(mk(5), &ctx);
    assert_eq!(C::kind(&r), CK::Removal);
    assert_eq!(S::kind(&r), SK::Removal);
    assert_eq!(C::target(&r), Some(&key(5)));
    assert_eq!(S::target(&r), Some(&key(5)));
    // the holder's: the standing's End
    let holder = derived(mk(9), &ctx);
    assert_eq!(C::kind(&holder), CK::End);
    // the receipter's seat end
    let rec = derived(mk(8), &ctx);
    assert_eq!(C::kind(&rec), CK::ReceipterEnd);
    // a `sub` that is no key is no standing Removal
    let odd = derived(mk(5), &StandingCtx::default());
    assert_eq!(S::kind(&odd), SK::Removal);
    let mut nokey = mk(5);
    nokey.sub = "group-x".to_owned();
    assert_eq!(S::kind(&derived(nokey, &ctx)), SK::Other);
}

#[test]
fn a_resignation_is_an_end_only_for_the_holder() {
    let res = |who: u8| {
        row(
            "membership:.stage",
            "scores",
            Some("membership:resignation:v1"),
            &key(who),
            Some(&key(who)),
            vec![],
            &[("head", 31)],
        )
    };
    let ctx = StandingCtx {
        holder: Some(key(9)),
        receipter: Some(key(8)),
        ..Default::default()
    };
    let mine = derived(res(9), &ctx);
    assert_eq!(C::kind(&mine), CK::End);
    assert!(C::target(&mine).is_none());
    assert_eq!(C::kind(&derived(res(8), &ctx)), CK::ReceipterEnd);
    // anyone else's resignation concerns another standing
    assert_eq!(C::kind(&derived(res(5), &ctx)), CK::Other);
    assert_eq!(
        C::kind(&derived(res(9), &StandingCtx::default())),
        CK::Other
    );
}

#[test]
fn a_withdraws_is_an_end_or_a_grant_end_by_what_it_targets() {
    let mk = |author: Option<&str>| {
        row(
            "trust:.job:.version",
            "withdraws",
            None,
            &key(50),
            author,
            vec![],
            &[("target", 40), ("head", 31)],
        )
    };
    let standing_end = derived(
        mk(None),
        &StandingCtx {
            withdraws_target_is_standing: true,
            ..Default::default()
        },
    );
    assert_eq!(C::kind(&standing_end), CK::End);
    let grant_end = derived(
        mk(None),
        &StandingCtx {
            withdraws_target_is_grant: true,
            ..Default::default()
        },
    );
    assert_eq!(S::kind(&grant_end), SK::GrantEnd);
    assert_eq!(S::head(&grant_end), Some(&rid(31)));
    // an authored withdraws is not the counted end of a grant
    let authored = derived(
        mk(Some(&key(1))),
        &StandingCtx {
            withdraws_target_is_grant: true,
            ..Default::default()
        },
    );
    assert_eq!(S::kind(&authored), SK::Other);
    assert_eq!(
        C::kind(&derived(mk(None), &StandingCtx::default())),
        CK::Other
    );
}

#[test]
fn accept_again_and_a_roster_version_are_conferral_heads() {
    let a = derived(
        row(
            "membership:.stage",
            "scores",
            Some("membership:acceptance:v1"),
            "x",
            Some(&key(2)),
            vec![],
            &[],
        ),
        &StandingCtx {
            accepts_again: true,
            ..Default::default()
        },
    );
    assert_eq!(C::kind(&a), CK::Accept);
    let roster = derived(
        row("group:roster", "scores", None, "group-x", None, vec![], &[]),
        &StandingCtx::default(),
    );
    assert_eq!(C::kind(&roster), CK::Head);
    assert_eq!(S::kind(&roster), SK::Other);
}

#[test]
fn a_genesis_bundle_is_a_standing_bundle_by_its_object_id() {
    let (b, id) = bundle(&terms(1, None, &[1, 2], SCOPE), &[2, 1]);
    assert_eq!(S::kind(&b), SK::Bundle);
    assert_eq!(<PBundle as S>::id(&b), &id);
    assert!(<PBundle as S>::head(&b).is_none() && S::on(&b).is_none());
    // the signer is the voice of least statement id
    assert_eq!(<PBundle as S>::signer(&b), &key(1));
    assert_eq!(<PBundle as C>::kind(&b), CK::Head);
}

#[test]
fn sub_delegation_and_lifts_are_read_off_the_edge() {
    let r = derived(
        row(
            "trust:.job:.version",
            "delegates_to",
            Some("trust:confers:v1"),
            &key(2),
            None,
            vec![
                (
                    "scope",
                    Value::Array(vec![t("infra:serve"), t("sub_delegation")]),
                ),
                ("lifts", Value::Bool(true)),
            ],
            &[],
        ),
        &StandingCtx::default(),
    );
    assert!(C::sub_delegation(&r) && S::sub_delegation(&r));
    assert!(C::lifts(&r) && S::lifts(&r));
    let n = derived(
        row(
            "trust:.job:.version",
            "delegates_to",
            Some("trust:confers:v1"),
            &key(2),
            None,
            vec![("scope", Value::Array(vec![t("infra:serve")]))],
            &[],
        ),
        &StandingCtx::default(),
    );
    assert!(!C::sub_delegation(&n) && !C::lifts(&n));
}

// ------------------------------------------------------------ trust rows

#[test]
fn an_acceptance_edge_reads_as_a_trust_row() {
    let mut ctx = StandingCtx::default();
    ctx.groups.insert("group-abc".to_owned(), rid(80));
    let e = derived(
        row(
            "trust:.job:.version",
            "delegates_to",
            Some("trust:accepts:v1"),
            &key(4),
            Some(&key(3)),
            vec![
                ("trust_classes", Value::Array(vec![t("admission")])),
                ("trust_depth", Value::Uint(3)),
                ("on_behalf_of", t("group-abc")),
                ("attached_head_digest", hash_digest_value(&[60u8; 32])),
            ],
            &[],
        ),
        &ctx,
    );
    assert!(T::is_delegates_to(&e));
    assert_eq!(T::bears(&e), Some(&"trust:accepts:v1".to_owned()));
    assert_eq!(T::accepts_dst(&e), Some(Obj::Key(key(4))));
    assert_eq!(T::on_behalf(&e), Some(Obj::Row(rid(80))));
    assert_eq!(T::trust_classes(&e), Some(&["admission".to_owned()][..]));
    assert_eq!(T::trust_depth(&e), Some(3));
    // a destination that is a group the caller did not resolve is absent, not guessed
    let g = derived(
        row(
            "trust:.job:.version",
            "delegates_to",
            Some("trust:accepts:v1"),
            "group-zzz",
            None,
            vec![],
            &[],
        ),
        &ctx,
    );
    assert_eq!(T::accepts_dst(&g), None);
    let absent = derived(
        row(
            "trust:.job:.version",
            "delegates_to",
            Some("trust:accepts:v1"),
            &key(4),
            None,
            vec![],
            &[],
        ),
        &ctx,
    );
    assert!(T::trust_classes(&absent).is_none() && T::trust_depth(&absent).is_none());
}

#[test]
fn a_licence_reads_its_authority_segment_and_class() {
    let thumb = key(8);
    let bare = thumb
        .strip_prefix("urn:ietf:params:oauth:ckt:sha-256:")
        .unwrap();
    let dim = format!("licensure:{bare}:v1");
    let l = derived(
        row(
            "licensure:.authority_id",
            "scores",
            Some(&dim),
            &key(4),
            Some(&key(8)),
            vec![("class", t("admission"))],
            &[],
        ),
        &StandingCtx::default(),
    );
    assert_eq!(T::licence_authority(&l), Some(Obj::Key(thumb)));
    assert_eq!(T::licence_class(&l), Some(&"admission".to_owned()));
    let mut ctx = StandingCtx::default();
    ctx.groups.insert("group-q".to_owned(), rid(81));
    let lg = derived(
        row(
            "licensure:.authority_id",
            "scores",
            Some("licensure:group-q:v1"),
            &key(4),
            None,
            vec![],
            &[],
        ),
        &ctx,
    );
    assert_eq!(T::licence_authority(&lg), Some(Obj::Row(rid(81))));
    assert!(!T::is_delegates_to(&lg));
}

// ------------------------------------------------------------ the crate, end to end

/// WIRE_MAP-shaped mirror of the first case of the crate's `fixtures/root.json`
/// ("count: a linear lineage"): b0 holders h1..h3 all sign; b1 adds h4, signed
/// by h1, h2, h4; b2 removes h3, signed by h1, h2, h4; the reader anchored at b0
/// acknowledged b2. Answer: holders {h1, h2, h4}, seats {n1}.
#[test]
fn a_linear_lineage_resolves_through_the_crate() {
    let (b0, id0) = bundle(&terms(1, None, &[1, 2, 3], SCOPE), &[1, 2, 3]);
    // prev names the real object ids
    let mut t1 = terms(2, None, &[1, 2, 3, 4], SCOPE);
    t1.prev = Some(id0.0);
    let (b1, id1) = bundle(&t1, &[1, 2, 4]);
    let mut t2 = terms(3, None, &[1, 2, 4], SCOPE);
    t2.prev = Some(id1.0);
    let (b2, id2) = bundle(&t2, &[1, 2, 4]);
    let bundles = vec![b0, b1, b2];
    let grants: Vec<PGrant> = Vec::new();
    let root = root_of(&bundles, &grants, &HolderRevocations::NoneHeld);
    for id in [id0, id1, id2] {
        assert!(root.counted(&id).is_ok(), "{id:?}: {:?}", root.counted(&id));
    }
    let rd = k5::root::Reader {
        anchor: Some(id0),
        thumbs: None,
        acks: vec![id2],
        after: None,
    };
    let (holders, seats) = root.in_force(&rd).expect("anchored");
    let want_h: BTreeSet<String> = [1u8, 2, 4].iter().map(|n| key(*n)).collect();
    let want_s: BTreeSet<String> = [key(100)].into_iter().collect();
    assert_eq!(holders, want_h);
    assert_eq!(seats, want_s);
}

#[test]
fn a_commitment_string_never_equals_an_identity_reference() {
    for n in [0u8, 1, 77, 255] {
        let c = commitment_key(&[n; 32]);
        assert!(is_commitment_key(&c));
        assert!(!c.starts_with("urn:"));
        for m in [0u8, 1, 77, 255] {
            assert_ne!(c, key(m));
        }
    }
}

#[test]
fn a_commitment_key_sorts_above_every_identity_reference() {
    // so a real holder key is always the owner-class representative
    let c = commitment_key(&[0u8; 32]);
    assert!(is_commitment_key(&c));
    assert!(!is_commitment_key(&key(1)));
    for n in [0u8, 1, 77, 254, 255] {
        let r = key(n);
        assert!(c > r, "{c} > {r}");
    }
    assert!(commitment_key(&[255u8; 32]) > key(255));
}

/// 0.5.0 order rule 1 (remove at the 0.5.1 pin): `recovery()` sorted by holder.
#[test]
fn recovery_is_sorted_by_holder_key() {
    let tm = terms(1, None, &[1, 2, 3], SCOPE);
    let mut p = bundle_payload(&tm);
    // reverse the wire order of the recovery map
    if let Value::Map(m) = &mut p {
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("charter") {
                if let Value::Map(c) = v {
                    for (ck, cv) in c.iter_mut() {
                        if ck.as_text() == Some("recovery_commitments") {
                            if let Value::Map(rm) = cv {
                                rm.reverse();
                            }
                        }
                    }
                }
            }
        }
    }
    let b = PBundle::from_parts(rid(1), &p, &[voice(1)], &BundleCtx::default()).unwrap();
    let ks: Vec<&String> = B::recovery(&b).iter().map(|(k, _)| k).collect();
    assert!(ks.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(ks.len(), 3);
}

/// 0.5.0 order rule 2 (remove at the 0.5.1 pin): holders and seats in wire
/// array order; never sorted, never a set.
#[test]
fn holders_and_seats_keep_the_wire_array_order() {
    let tm = terms(1, None, &[1, 2, 3], SCOPE);
    let mut p = bundle_payload(&tm);
    set_array_order(&mut p, "holders", &[3, 1, 2]);
    set_array_order(&mut p, "serve_nodes", &[102, 100, 101]);
    let b = PBundle::from_parts(rid(1), &p, &[voice(1)], &BundleCtx::default()).unwrap();
    assert_eq!(B::holders(&b), &[key(3), key(1), key(2)]);
    assert_eq!(B::seats(&b), &[key(102), key(100), key(101)]);
}

/// 0.5.0 order rule 4: `prev` then `further_prev`, in the wire order.
#[test]
fn prev_keeps_the_wire_order_across_both_members() {
    let tm = terms(2, Some(45), &[1], SCOPE);
    let mut payload = bundle_payload(&tm);
    if let Value::Map(m) = &mut payload {
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("refs") {
                if let Value::Map(r) = v {
                    r.push((
                        t("further_prev"),
                        Value::Array(vec![row_ref(&[47u8; 32]), row_ref(&[46u8; 32])]),
                    ));
                }
            }
        }
    }
    let b = PBundle::from_parts(rid(1), &payload, &[voice(1)], &BundleCtx::default()).unwrap();
    assert_eq!(B::prev(&b), &[rid(45), rid(47), rid(46)]);
}

#[test]
fn a_second_recovery_names_the_key_the_predecessor_seats() {
    // first recovery: holder 2's identity key -> k1; second: k1 -> k2
    let k1 = key(88);
    let k2 = key(89);
    let (_, first) = recovery_setup(&[3, 1, 2], Some(k1.clone()), true).unwrap();
    assert_eq!(B::recovers(&first), Some((&key(2), &k1)));
    // the second recovery bundle: same holder (iss = identity key 2), prev = the first
    let mut tm = terms(3, None, &[3, 1, 2], SCOPE);
    tm.prev = Some([9u8; 32]); // `first` is presented under rid(9)
    let payload = bundle_payload(&tm);
    let mut ctx = BundleCtx::default();
    ctx.commitment_of_kid.insert([78u8; 32], [2u8; 32]);
    ctx.recovery_new_key = Some(k2.clone());
    ctx.predecessor = Some(Box::new(first.clone()));
    let mut v = voice(78);
    v.iss = key(2);
    let second = PBundle::from_parts(rid(10), &payload, &[v], &ctx).unwrap();
    // recovers(): (the key the predecessor seats the holder at, the new key)
    assert_eq!(B::recovers(&second), Some((&k1, &k2)));
    // holders in the predecessor's order with k2 in k1's slot
    assert_eq!(B::holders(&second), &[key(3), key(1), k2.clone()]);
    // recovery() is keyed by the seated key, never by the identity `iss`
    let ks: Vec<&String> = B::recovery(&second).iter().map(|(k, _)| k).collect();
    assert!(ks.contains(&&k2) && !ks.contains(&&key(2)) && !ks.contains(&&k1));
    assert!(ks.contains(&&key(3)) && ks.contains(&&key(1)));
}
