//! The key directory of a statement holds what Verify's reading of that
//! statement asks of it: the records of the signer and its issuer, the
//! rotation chain between them, and the occurrences that bind the signer to
//! the issuer. A row that only names a key, or that offers a key without the
//! key's own proof, adds no key to the directory and spends none of its bound.
//!
//! Each case: the statement is Kept and reads proven (a) with the other row
//! absent, (b) with it present, and (c) after the store is opened again (the
//! proven memo starts empty). On sqlite, and on postgres when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
#[cfg(feature = "postgres")]
mod fresh_pg;

use ciris_persist::ask::admit::{
    admit, ids_of, voice_reading, Admitted, ConcludedOccurrences, NothingConcluded, VoiceReading,
};
use ciris_persist::federation::edition2::fixture_occurrence::{
    occurrence_bind_voices, BindOptions,
};
use ciris_persist::federation::edition2::fixture_switch::{
    key_record_with, kid, signing_key, KeyRecordOptions,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{decode, Value as V};
use ciris_verify_core::edition2::sign_row_statement;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const NOW_MS: u64 = 1_000_000;

async fn engine(dsn: &str) -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x63; 32]),
        "key-walk-needed".into(),
        None,
        None,
    ));
    Engine::with_signer_pre_genesis(signer, dsn)
        .await
        .expect("construct engine")
}

/// The same payload and header as `template`, signed by `seed`'s key under
/// the template's own `iss`.
fn voice(template: &[u8], seed: &str) -> Vec<u8> {
    let V::Tag(18, inner) = decode(template).expect("cbor") else {
        panic!("not cose")
    };
    let parts = inner.as_array().expect("parts");
    let protected = decode(parts[0].as_bytes().expect("p")).expect("protected");
    let payload = decode(parts[2].as_bytes().expect("pl")).expect("payload");
    let text = |v: Option<&V>| v.and_then(V::as_text).expect("text").to_owned();
    let claims = protected.get_int(15).expect("claims");
    sign_row_statement(
        &signing_key(seed),
        &text(claims.get_int(1)),
        &text(claims.get_int(2)),
        &text(protected.get_int(-70001)),
        &text(protected.get_int(-70002)),
        &payload,
        vec![],
    )
    .expect("sign")
}

fn rec(seed: &str, signer: Option<&str>, prev: Option<[u8; 32]>, at: u64) -> Vec<u8> {
    key_record_with(
        seed,
        &["user"],
        &KeyRecordOptions {
            asserted_at_ms: Some(at),
            signer: signer.map(str::to_owned),
            prev,
            ..Default::default()
        },
    )
}

fn row_of(st: &[u8]) -> [u8; 32] {
    ids_of(st).expect("ids").1 .0
}

fn many_keys(n: usize, tag: &str) -> V {
    V::Array(
        (0..n)
            .map(|i| V::Text(kid(&format!("{tag}-filler-{i}"))))
            .collect(),
    )
}

#[derive(Default)]
struct Concluded(BTreeSet<RowId>);

#[async_trait::async_trait]
impl ConcludedOccurrences for Concluded {
    async fn is_concluded(&self, row: &RowId) -> bool {
        self.0.contains(row)
    }
}

async fn put(d: &dyn ciris_persist::federation::FederationDirectory, st: &[u8]) {
    let a = admit(d, st, None, &NothingConcluded, NOW_MS)
        .await
        .expect("a held or kept row, never a refusal");
    assert!(
        matches!(a, Admitted::Kept { .. } | Admitted::Held { .. }),
        "{a:?}"
    );
}

/// A stranger's row (its own key record is held first): held or kept at the
/// door, and PROVEN before any read.
async fn put_stranger(d: &dyn ciris_persist::federation::FederationDirectory, st: &[u8]) {
    put(d, st).await;
    let r = voice_reading(d, st).await.expect("reading");
    assert_eq!(r, VoiceReading::Proven, "the stranger's row is proven");
}

/// The statement is Kept at the door and reads proven.
async fn assert_proven(
    d: &dyn ciris_persist::federation::FederationDirectory,
    st: &[u8],
    concluded: &dyn ConcludedOccurrences,
    what: &str,
) {
    let a = admit(d, st, None, concluded, NOW_MS).await.expect("admit");
    assert!(matches!(a, Admitted::Kept { .. }), "{what}: {a:?}");
    let r = voice_reading(d, st).await.expect("reading");
    assert_eq!(r, VoiceReading::Proven, "{what}");
}

/// P's record, the rotation P -> K (voices of P and K), and a statement by K
/// speaking as P.
struct Rotated {
    all: Vec<Vec<u8>>,
    record_k: Vec<u8>,
    statement: Vec<u8>,
}

fn rotated(tag: &str) -> Rotated {
    let (p, k) = (format!("{tag}-p"), format!("{tag}-k"));
    let rp = rec(&p, None, None, 0);
    let rk_p = rec(&k, Some(&p), Some(row_of(&rp)), 10);
    let rk_k = voice(&rk_p, &k);
    let statement = voice(&rec(&format!("{tag}-x"), Some(&p), None, 20), &k);
    Rotated {
        all: vec![rp, rk_p.clone(), rk_k],
        record_k: rk_p,
        statement,
    }
}

/// One identity:occurrence by the stranger `z` about the key `bound`, the
/// stranger's own voice only.
fn occurrence_by(z: &str, bound: &str, extra: Vec<(&'static str, V)>) -> Vec<u8> {
    let opts = BindOptions {
        asserted_at_ms: 5,
        extra,
        // A roster row this node does not hold: the row is held.
        head: Some(RowId([0x77; 32])),
        ..BindOptions::default()
    };
    occurrence_bind_voices(z, z, bound, "phone", &opts)
        .into_iter()
        .last()
        .expect("a voice")
}

/// Open the store again over the same dsn and read the same answers.
async fn reopened(dsn: &str, st: &[u8], concluded: &dyn ConcludedOccurrences, what: &str) {
    let e = engine(dsn).await;
    let dirc = e.federation_directory();
    assert_proven(dirc.as_ref(), st, concluded, what).await;
}

// The walk asks only about the statement's own kid, issuer and subject, and
// a key's former standing in any room is no row of those keys' records, so
// no row's standing can change what the walk reads.
async fn run(dsn: &str) {
    // 1. A rotated key: another key's occurrence about it lists 65 references.
    {
        let r = rotated("kw1");
        let e = engine(dsn).await;
        let dirc = e.federation_directory();
        let d = dirc.as_ref();
        for st in &r.all {
            put(d, st).await;
        }
        assert_proven(d, &r.statement, &NothingConcluded, "control").await;
        put(d, &rec("kw1-z", None, None, 0)).await;
        let noise = occurrence_by("kw1-z", "kw1-k", vec![("members", many_keys(65, "kw1"))]);
        put_stranger(d, &noise).await;
        let noise2 = occurrence_by("kw1-z", "kw1-p", vec![("members", many_keys(80, "kw1b"))]);
        put_stranger(d, &noise2).await;
        assert_proven(d, &r.statement, &NothingConcluded, "65 references").await;
        drop(e);
        reopened(
            dsn,
            &r.statement,
            &NothingConcluded,
            "65 references, reopened",
        )
        .await;
    }
    // 2. 70 other keys each hold one occurrence naming it.
    {
        let r = rotated("kw2");
        let e = engine(dsn).await;
        let dirc = e.federation_directory();
        let d = dirc.as_ref();
        for st in &r.all {
            put(d, st).await;
        }
        for i in 0..70 {
            put(d, &rec(&format!("kw2-z{i}"), None, None, 0)).await;
            put_stranger(d, &occurrence_by(&format!("kw2-z{i}"), "kw2-k", vec![])).await;
        }
        assert_proven(d, &r.statement, &NothingConcluded, "70 occurrences").await;
        drop(e);
        reopened(
            dsn,
            &r.statement,
            &NothingConcluded,
            "70 occurrences, reopened",
        )
        .await;
    }
    // 3. Other keys' records target its record.
    {
        let r = rotated("kw3");
        let e = engine(dsn).await;
        let dirc = e.federation_directory();
        let d = dirc.as_ref();
        for st in &r.all {
            put(d, st).await;
        }
        let target = row_of(&r.record_k);
        for i in 0..70 {
            put(d, &rec(&format!("kw3-z{i}"), None, Some(target), 12)).await;
        }
        assert_proven(d, &r.statement, &NothingConcluded, "70 records naming it").await;
        drop(e);
        reopened(dsn, &r.statement, &NothingConcluded, "70 records, reopened").await;
    }
    // 4. A device of P, bound by an occurrence both voiced; and a room key
    //    that signs as itself.
    {
        let (p, dev) = ("kw4-p", "kw4-d");
        let e = engine(dsn).await;
        let dirc = e.federation_directory();
        let d = dirc.as_ref();
        let rp = rec(p, None, None, 0);
        let rd = rec(dev, None, None, 0);
        put(d, &rp).await;
        put(d, &rd).await;
        let opts = BindOptions {
            asserted_at_ms: 5,
            head: Some(RowId(row_of(&rp))),
            ..BindOptions::default()
        };
        let voices = occurrence_bind_voices(p, p, dev, "phone", &opts);
        for v in &voices {
            put(d, v).await;
        }
        let concluded = Concluded(BTreeSet::from([RowId(row_of(&voices[0]))]));
        let statement = voice(&rec("kw4-x", Some(p), None, 20), dev);
        assert_proven(d, &statement, &concluded, "device, control").await;
        for i in 0..70 {
            put(d, &rec(&format!("kw4-z{i}"), None, None, 0)).await;
            put_stranger(d, &occurrence_by(&format!("kw4-z{i}"), dev, vec![])).await;
        }
        put(d, &rec("kw4-zz", None, None, 0)).await;
        put_stranger(
            d,
            &occurrence_by("kw4-zz", dev, vec![("members", many_keys(70, "kw4"))]),
        )
        .await;
        assert_proven(d, &statement, &concluded, "device, with noise").await;
        let room = rec("kw4-room", None, None, 0);
        put(d, &room).await;
        let by_room = rec("kw4-room-x", Some("kw4-room"), None, 30);
        assert_proven(d, &by_room, &NothingConcluded, "room key").await;
        drop(e);
        reopened(dsn, &statement, &concluded, "device, reopened").await;
        reopened(dsn, &by_room, &NothingConcluded, "room key, reopened").await;
    }
}

/// Four steps from the identity's own key; a person's removal whose subject
/// has seventy rotation records; and many unverified claims that name the
/// needed identity.
async fn run_more(dsn: &str) {
    let e = engine(dsn).await;
    let dirc = e.federation_directory();
    let d = dirc.as_ref();

    // A chain: g adds d1; d1 and d2 sign d2's add; d2 and d3 sign d3's add;
    // d3 and d4 sign d4's add. The statement is d4's, in three arrival orders.
    for (tag, order) in [
        ("kw5a", [0usize, 1, 2, 3]),
        ("kw5b", [3, 2, 1, 0]),
        ("kw5c", [2, 0, 3, 1]),
    ] {
        let g = format!("{tag}-g");
        let devs: Vec<String> = (1..=4).map(|i| format!("{tag}-d{i}")).collect();
        let rg = rec(&g, None, None, 0);
        put(d, &rg).await;
        for dv in &devs {
            put(d, &rec(dv, None, None, 0)).await;
        }
        let opts = BindOptions {
            asserted_at_ms: 5,
            head: Some(RowId(row_of(&rg))),
            ..BindOptions::default()
        };
        let mut rows: Vec<Vec<Vec<u8>>> = Vec::new();
        for (i, dv) in devs.iter().enumerate() {
            // The author of every bind is the identity; for a later device the
            // identity's voice is the previous device's signature over it.
            let mut voices = occurrence_bind_voices(&g, &g, dv, "phone", &opts);
            if i > 0 {
                let last = voices.pop().expect("a voice");
                voices.push(voice(&last, &devs[i - 1]));
            }
            rows.push(voices);
        }
        let mut conc = BTreeSet::new();
        for r in &rows {
            conc.insert(RowId(row_of(&r[0])));
        }
        for i in order {
            for v in &rows[i] {
                put(d, v).await;
            }
        }
        let concluded = Concluded(conc);
        let statement = voice(&rec(&format!("{tag}-x"), Some(&g), None, 20), &devs[3]);
        assert_proven(d, &statement, &concluded, tag).await;
    }

    // A removal of a person with seventy rotation records: a statement whose
    // subject is that key, voiced by another. The subject's chain is no part
    // of the walk.
    {
        let a = "kw6-a";
        let ra = rec(a, None, None, 0);
        put(d, &ra).await;
        let x0 = "kw6-x0".to_owned();
        let mut prev = rec(&x0, None, None, 0);
        put(d, &prev).await;
        let mut last = x0.clone();
        for i in 1..=70u64 {
            let xi = format!("kw6-x{i}");
            let r = rec(&xi, Some(&x0), Some(row_of(&prev)), i * 10);
            put(d, &r).await;
            put(d, &voice(&r, &xi)).await;
            put(d, &voice(&r, &last)).await;
            prev = r;
            last = xi;
        }
        let opts = BindOptions {
            asserted_at_ms: 5,
            head: Some(RowId(row_of(&ra))),
            ..BindOptions::default()
        };
        let voices = occurrence_bind_voices(a, a, &last, "phone", &opts);
        let by_a = voices.last().expect("a voice").clone();
        put(d, &by_a).await;
        assert_eq!(
            voice_reading(d, &by_a).await.expect("reading"),
            VoiceReading::Proven,
            "a subject with seventy rotation records does not cut the reading off"
        );
    }

    // More than the bound of unverified claims that state the needed identity
    // and the needed device: none of them is signed by a key of the walk.
    {
        let (p, dev) = ("kw7-p", "kw7-d");
        let rp = rec(p, None, None, 0);
        put(d, &rp).await;
        put(d, &rec(dev, None, None, 0)).await;
        let opts = BindOptions {
            asserted_at_ms: 5,
            head: Some(RowId(row_of(&rp))),
            ..BindOptions::default()
        };
        let voices = occurrence_bind_voices(p, p, dev, "phone", &opts);
        for v in &voices {
            put(d, v).await;
        }
        let concluded = Concluded(BTreeSet::from([RowId(row_of(&voices[0]))]));
        let statement = voice(&rec("kw7-x", Some(p), None, 20), dev);
        assert_proven(d, &statement, &concluded, "device, control").await;
        for i in 0..1030 {
            let z = format!("kw7-z{i}");
            put(d, &rec(&z, None, None, 0)).await;
            let claim = occurrence_bind_voices(&z, p, dev, "phone", &opts)
                .into_iter()
                .last()
                .expect("a voice");
            put_stranger(d, &claim).await;
        }
        assert_proven(d, &statement, &concluded, "device, with claims").await;
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_directory_holds_what_the_reading_asks_and_no_more() {
    let home = tempfile::tempdir().expect("tempdir");
    let dsn = format!("sqlite:///{}", home.path().join("walk.db").display());
    run(&dsn).await;
    run_more(&dsn).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_directory_holds_what_the_reading_asks_and_no_more() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn).await;
    run_more(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
