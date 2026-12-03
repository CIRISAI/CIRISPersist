//! The 2026-11-21 genesis of the humanity accord (version 1), replayed through
//! what the new mesh runs: CIRISVerify 23.8.0, ciris-kernel 0.5.0 and persist's
//! v62 candidate. The package is the REAL public record of the ceremony
//! (`tests/vectors/genesis/humanity-accord-v1/`); no byte of it is altered,
//! re-signed or regenerated here. Every test prints what it found
//! (`--nocapture`); an assertion states what was OBSERVED, so a change in
//! Verify, the kernel or the door shows up as a red test.
//!
//! T3 is the verdict on the seed (Verify's reader alone). T4 is the verdict on
//! persist's door. T5 is the kernel's reading through persist's presentation.

#![cfg(feature = "sqlite")]

use ciris_crypto::composite::CompositePublicKey;
use ciris_persist::federation::edition2::door::check_valid_until_after_asserted_at;
use ciris_persist::federation::edition2::emit::family_of_statement;
use ciris_persist::federation::edition2::genesis::{
    attestation_roots, read_lineage, Anchor, GenesisVerdict, LineageInput,
};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::edition2::store::HeldObject;
use ciris_persist::present::k5;
use ciris_persist::present::k5::root::RootBundle;
use ciris_persist::present::root::{
    root_of, BundleCtx, HolderRevocations, PBundle, SUB_DELEGATION,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::keys::check_key_record;
use ciris_verify_core::edition2::{
    identity_ref, object_id, statement_id, verify_row_statement, Digest32, KeyDirectory, KeyLookup,
    MissingKey, Verdict,
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";

fn pkg() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/genesis/humanity-accord-v1/package")
}

fn read(name: &str) -> Vec<u8> {
    let p = pkg().join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

const HOLDER_RECORDS: [&str; 3] = [
    "holder-record-0.cose",
    "holder-record-1.cose",
    "holder-record-2.cose",
];
const SEAT_RECORD: &str = "seat-record-0.cose";
const SEAT_BINDING: &str = "seat-binding-0.cose";
const VOICES: [&str; 3] = ["voice-0.cose", "voice-1.cose", "voice-2.cose"];

fn oid() -> Digest32 {
    let v = hex::decode(BUNDLE_OID).expect("hex");
    v.try_into().expect("32 bytes")
}

/// One decoded COSE_Sign1 statement.
struct Stmt {
    bytes: Vec<u8>,
    protected_raw: Vec<u8>,
    payload_raw: Vec<u8>,
    protected: Value,
    payload: Value,
}

fn decode(bytes: &[u8]) -> Stmt {
    let Value::Tag(18, inner) = cde::decode(bytes).expect("cbor") else {
        panic!("not a tag-18 COSE_Sign1");
    };
    let parts = inner.as_array().expect("array");
    assert_eq!(parts.len(), 4);
    let protected_raw = parts[0].as_bytes().expect("protected").to_vec();
    let payload_raw = parts[2].as_bytes().expect("payload").to_vec();
    Stmt {
        bytes: bytes.to_vec(),
        protected: cde::decode(&protected_raw).expect("protected cbor"),
        payload: cde::decode(&payload_raw).expect("payload cbor"),
        protected_raw,
        payload_raw,
    }
}

impl Stmt {
    fn typ(&self) -> Option<String> {
        self.protected
            .get_int(16)
            .and_then(Value::as_text)
            .map(str::to_owned)
    }
    fn kid(&self) -> Digest32 {
        self.protected
            .get_int(4)
            .and_then(Value::as_bytes)
            .expect("kid")
            .try_into()
            .expect("kid 32 bytes")
    }
    fn cwt(&self, n: i64) -> Option<&Value> {
        self.protected.get_int(15)?.get_int(n)
    }
    fn iss(&self) -> String {
        self.cwt(1)
            .and_then(Value::as_text)
            .unwrap_or("?")
            .to_owned()
    }
    fn sub(&self) -> String {
        self.cwt(2)
            .and_then(Value::as_text)
            .unwrap_or("?")
            .to_owned()
    }
    fn iat(&self) -> Option<u64> {
        self.cwt(6).and_then(Value::as_u64)
    }
    fn asserted_at(&self) -> Option<u64> {
        self.payload.get_text("asserted_at").and_then(Value::as_u64)
    }
    fn author(&self) -> Option<String> {
        self.payload
            .get_text("author")
            .and_then(Value::as_text)
            .map(str::to_owned)
    }
    fn statement_id(&self) -> Digest32 {
        statement_id(&self.protected_raw, &self.payload_raw)
    }
    fn member_names(&self) -> Vec<String> {
        self.payload
            .as_map()
            .map(|m| {
                m.iter()
                    .filter_map(|(k, _)| k.as_text().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn hexs(d: &[u8]) -> String {
    hex::encode(d)
}

// ------------------------------------------------------------------ T1

#[test]
fn package_is_intact() {
    let sums = String::from_utf8(read("SHA256SUMS")).expect("utf8");
    let mut n = 0;
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (want, name) = line.split_once("  ").expect("two spaces");
        let got = hexs(&Sha256::digest(read(name)));
        println!(
            "T1 {name}: listed {want} computed {got} {}",
            if got == want { "OK" } else { "MISMATCH" }
        );
        assert_eq!(got, want, "{name}");
        n += 1;
    }
    println!("T1 files checked: {n}");
    assert_eq!(n, 14);
}

// ------------------------------------------------------------------ T2

#[test]
fn statements_decode_and_ids() {
    let mut all: Vec<(String, Stmt)> = Vec::new();
    for f in HOLDER_RECORDS
        .iter()
        .chain([&SEAT_RECORD, &SEAT_BINDING])
        .chain(VOICES.iter())
    {
        all.push(((*f).to_owned(), decode(&read(f))));
    }
    let mut holder_keys = BTreeSet::new();
    let mut object_ids = BTreeSet::new();
    for (name, s) in &all {
        let typ = s.typ();
        let fam = family_of_statement(&s.bytes);
        let kid = s.kid();
        println!("T2 {name}");
        println!("   typ            {typ:?}");
        println!("   family / row   {fam:?}   (header -70002 / -70001, persist's reading)");
        println!(
            "   raw headers    -70001={:?} -70002={:?}",
            s.protected.get_int(-70001).and_then(Value::as_text),
            s.protected.get_int(-70002).and_then(Value::as_text)
        );
        println!("   sub            {}", s.sub());
        println!("   iss            {}", s.iss());
        println!("   kid            {} = {}", hexs(&kid), identity_ref(&kid));
        println!("   iat            {:?}", s.iat());
        println!("   asserted_at    {:?}", s.asserted_at());
        println!("   statement id   {}", hexs(&s.statement_id()));
        println!("   payload keys   {:?}", s.member_names());
        if typ.as_deref() == Some("ceg-genesis-bundle/2") {
            let o = object_id(
                "ceg-genesis-bundle/2",
                s.author().as_deref(),
                &s.payload_raw,
            );
            println!("   object id      {}", hexs(&o));
            object_ids.insert(o);
        } else {
            let rid = RowId::of_statement(&s.bytes).expect("row id");
            println!("   row id         {}", hexs(&rid.0));
        }
    }
    // The three voices: one object, the recorded object id.
    assert_eq!(object_ids.len(), 1, "the three voices are ONE object");
    assert_eq!(hexs(object_ids.iter().next().unwrap()), BUNDLE_OID);
    // Holder records.
    for (name, s) in all.iter().take(3) {
        let fam = family_of_statement(&s.bytes).expect("family");
        assert_eq!(fam.0, "key:record", "{name}: {fam:?}");
        holder_keys.insert(s.sub());
    }
    assert_eq!(holder_keys.len(), 3, "three different keys");
    // Seat record.
    let seat = &all[3].1;
    assert_eq!(
        family_of_statement(&seat.bytes).expect("family").0,
        "key:record"
    );
    // What the seat binding is.
    let b = &all[4].1;
    let fam = family_of_statement(&b.bytes).expect("family");
    println!(
        "T2 seat-binding-0.cose IS: typ {:?}, family {:?}, row type {:?}, dimension {:?}, device_class {:?}",
        b.typ(),
        fam.0,
        fam.1,
        b.payload.get_text("dimension").and_then(Value::as_text),
        b.payload.get_text("device_class").and_then(Value::as_text),
    );
    assert_eq!(fam.0, "identity:occurrence");
    // The voices' payloads are byte-identical (ONE payload).
    assert!(
        all[5].1.payload_raw == all[6].1.payload_raw
            && all[6].1.payload_raw == all[7].1.payload_raw
    );
    // The bundle's holders in payload order, and its cites (which rows it names).
    let p = &all[5].1.payload;
    let holders: Vec<&str> = p
        .get_text("holders")
        .and_then(Value::as_array)
        .expect("holders")
        .iter()
        .filter_map(Value::as_text)
        .collect();
    println!("T2 bundle holders (payload order): {holders:?}");
    println!(
        "T2 bundle serve_nodes: {:?}  version {:?}  asserted_at {:?}  family_key_id {:?}  refs members {:?}",
        p.get_text("serve_nodes"),
        p.get_text("version").and_then(Value::as_u64),
        p.get_text("asserted_at").and_then(Value::as_u64),
        p.get_text("family_key_id").and_then(Value::as_text),
        p.get_text("refs").and_then(Value::as_map).map(|m| m.iter().filter_map(|(k, _)| k.as_text().map(str::to_owned)).collect::<Vec<_>>()),
    );
    // Each named row is one of the package's rows.
    let mut have: BTreeSet<Digest32> = BTreeSet::new();
    for (_, s) in all.iter().take(5) {
        have.insert(RowId::of_statement(&s.bytes).expect("row id").0);
    }
    let cites: Vec<Digest32> = p
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("cites"))
        .and_then(Value::as_array)
        .expect("cites")
        .iter()
        .filter_map(|r| {
            let a = r.as_array()?;
            let h = a.get(1)?.as_array()?;
            <Digest32>::try_from(h.get(1)?.as_bytes()?).ok()
        })
        .collect();
    println!(
        "T2 bundle cites {} rows; the package's five rows: {}",
        cites.len(),
        have.iter().map(|d| hexs(d)).collect::<Vec<_>>().join(",")
    );
    assert_eq!(cites.iter().copied().collect::<BTreeSet<_>>(), have);
}

// ------------------------------------------------------------------ T3

fn row_map() -> BTreeMap<Digest32, Vec<u8>> {
    let mut rows = BTreeMap::new();
    for f in HOLDER_RECORDS.iter().chain([&SEAT_RECORD, &SEAT_BINDING]) {
        let b = read(f);
        let id = RowId::of_statement(&b).expect("row id").0;
        rows.insert(id, b);
    }
    rows
}

fn voices() -> Vec<Vec<u8>> {
    VOICES.iter().map(|f| read(f)).collect()
}

fn describe(v: &GenesisVerdict) -> String {
    match v {
        GenesisVerdict::Valid(p) => format!(
            "Valid: object {} version {} asserted_at {} family_key_id {:?} counted {:?} holders [{}] seats [{}] charter.scope {:?} halt_fuse_secs {:?}",
            hexs(&p.object_id),
            p.version,
            p.asserted_at,
            p.family_key_id,
            p.counted,
            p.holders
                .iter()
                .map(|h| format!("{} hw={} pq={:?} record={}", h.identity_ref, h.hardware_class, h.pq_custody, hexs(&h.record)))
                .collect::<Vec<_>>()
                .join("; "),
            p.seats
                .iter()
                .map(|s| format!("{} valid_until={} record={}", s.identity_ref, s.valid_until, hexs(&s.record)))
                .collect::<Vec<_>>()
                .join("; "),
            p.charter.scope,
            p.charter.halt_fuse_secs,
        ),
        GenesisVerdict::Invalid(m) => format!("Invalid: token reason {:?} detail {m:?}", m.reason()),
        GenesisVerdict::Waiting(w) => format!("Waiting: {w:?}"),
        GenesisVerdict::Nothing(i) => format!("Nothing (held, not counted): {i:?}"),
    }
}

fn verdict_label(v: &Verdict) -> String {
    match v {
        Verdict::Valid(r) => format!(
            "Valid (row id {} family {} row type {} sub {} asserted_at {})",
            hexs(&r.row_id),
            r.family,
            r.row_type,
            r.sub,
            r.asserted_at
        ),
        Verdict::Invalid(i) => format!("Invalid({i:?})"),
        Verdict::Waiting { missing } => format!("Waiting on {missing:?}"),
    }
}

/// The five key-record keys, by kid, from the records' own payloads.
fn record_keys() -> BTreeMap<Digest32, CompositePublicKey> {
    let mut m = BTreeMap::new();
    for f in HOLDER_RECORDS.iter().chain([&SEAT_RECORD]) {
        let s = decode(&read(f));
        let r = check_key_record(&s.payload).unwrap_or_else(|e| panic!("{f}: {e:?}"));
        m.insert(r.kid, r.key);
    }
    m
}

#[test]
fn verify_reads_the_bundle_valid() {
    // Per-record facts: the key-record rule, valid_until after asserted_at.
    for f in HOLDER_RECORDS.iter().chain([&SEAT_RECORD]) {
        let s = decode(&read(f));
        match check_key_record(&s.payload) {
            Ok(r) => println!(
                "T3 {f}: check_key_record Ok kid {} identity_type {:?} asserted_at {} valid_until {:?} hardware_class {:?} pq_custody {:?} chain certs {}",
                hexs(&r.kid), r.identity_type, r.asserted_at, r.valid_until, r.hardware_class, r.pq_custody, r.chain.len()
            ),
            Err(e) => println!("T3 {f}: check_key_record Err {e:?}"),
        }
        println!(
            "T3 {f}: persist's valid_until-after-asserted_at check: {:?}",
            check_valid_until_after_asserted_at(&s.payload).map_err(|e| e.to_string())
        );
    }

    // Per-row verdicts: Verify's row reader, each row against the keys the
    // package's own key records hold (the reader's own directory shape).
    let keys = record_keys();
    for f in HOLDER_RECORDS.iter().chain([&SEAT_RECORD, &SEAT_BINDING]) {
        let v = verify_row_statement(&read(f), &keys);
        println!("T3 row verdict {f}: {}", verdict_label(&v));
    }

    // The bundle: Verify's reader through persist's lineage reader, anchored
    // at the bundle's own object id, the production custody roots.
    let rows = row_map();
    let vs = voices();
    let anchor = Anchor::ObjectId(oid());
    let roots = attestation_roots();
    let reading = read_lineage(&LineageInput {
        held: &[],
        offered: &vs,
        rows: &rows,
        anchor: Some(&anchor),
        attestation_roots: &roots,
    });
    println!(
        "T3 lineage objects {} unreadable {:?}",
        reading.objects.len(),
        reading.unreadable
    );
    for o in &reading.objects {
        println!(
            "T3 object {} prev {:?} named {} rows",
            hexs(&o.reading.object_id),
            o.prev,
            o.named.len()
        );
        println!("T3 BUNDLE VERDICT: {}", describe(&o.reading.verdict));
        println!("T3 refused statements: {:?}", o.reading.refused);
        println!("T3 voices kept: {}", o.kept.len());
    }
    assert_eq!(reading.objects.len(), 1);
    let o = &reading.objects[0];
    assert_eq!(hexs(&o.reading.object_id), BUNDLE_OID);
    // OBSERVED: set below after the run.
    assert!(
        matches!(o.reading.verdict, GenesisVerdict::Valid(_)),
        "OBSERVED: {}",
        describe(&o.reading.verdict)
    );
}

// ------------------------------------------------------------------ T4

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "seed-genesis-replay".into(),
        None,
        None,
    ))
}

/// The PRE-GENESIS constructor: it does not import the baked genesis at open
/// (`Engine::with_signer` does, and that baked genesis IS this package, so
/// every put would be a no-op re-put on it).
async fn engine() -> Engine {
    Engine::with_signer_pre_genesis(signer(), "sqlite::memory:")
        .await
        .expect("construct engine")
}

fn outcome_label(o: &Result<StatementOutcome, ciris_persist::federation::Error>) -> String {
    match o {
        Ok(StatementOutcome::Pending { .. }) => {
            "HELD pending (counted row short of its protocol)".into()
        }
        Ok(other) => format!("KEPT {other:?}"),
        Err(e) => format!("REFUSED kind={} message={e}", e.kind()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn persist_admits_the_seed() {
    let engine = engine().await;
    let dir = engine.federation_directory();
    let before = engine.genesis_in_force().await.expect("in force");
    println!(
        "T4 before any put: held={} valid={}",
        before.held,
        before.valid.len()
    );
    assert_eq!(before.held, 0, "a pre-genesis engine holds no bundle");
    let mut observed: Vec<(String, String)> = Vec::new();

    let put = |name: &'static str| {
        let b = read(name);
        (name, b)
    };
    let mut readback = Vec::new();

    for f in HOLDER_RECORDS.iter().chain([&SEAT_RECORD]) {
        let (name, b) = put(f);
        let r = engine.put_edition2_statement(&b, None).await;
        let label = outcome_label(&r);
        println!("T4 put_edition2_statement {name}: {label}");
        observed.push((name.to_owned(), label));
        if r.is_ok() {
            readback.push((name, b));
        }
    }

    // The bundle voices, anchored at their own object id.
    let vs = voices();
    let anchor = Anchor::ObjectId(oid());
    let res = engine.put_genesis_bundle(&vs, Some(&anchor)).await;
    let bundle_label = match &res {
        Ok(a) => format!(
            "placed {} not_placed {:?} unreadable {:?} in_force: held={} valid={} head={:?}",
            a.placed.len(),
            a.not_placed
                .iter()
                .map(|n| format!(
                    "{} waiting={} detail={:?} refused={:?}",
                    n.token, n.waiting, n.detail, n.refused
                ))
                .collect::<Vec<_>>(),
            a.unreadable,
            a.in_force.held,
            a.in_force.valid.len(),
            a.in_force.head.as_ref().map(|h| hexs(&h.object_id)),
        ),
        Err(e) => format!("REFUSED kind={} message={e}", e.kind()),
    };
    println!("T4 put_genesis_bundle (3 voices, anchor = bundle object id): {bundle_label}");
    observed.push(("bundle".into(), bundle_label));

    // The seat binding (identity:occurrence) through the statement door.
    let (bname, bb) = put(SEAT_BINDING);
    let r = engine.put_edition2_statement(&bb, None).await;
    let label = outcome_label(&r);
    println!("T4 put_edition2_statement {bname}: {label}");
    observed.push((bname.to_owned(), label));
    if r.is_ok() {
        readback.push((bname, bb.clone()));
    }

    // If the bundle was short of the binding, offer it again now.
    let placed_first = res.as_ref().map(|a| !a.placed.is_empty()).unwrap_or(false);
    if !placed_first {
        let res2 = engine.put_genesis_bundle(&vs, Some(&anchor)).await;
        let l2 = match &res2 {
            Ok(a) => format!(
                "placed {} not_placed {:?} unreadable {:?}",
                a.placed.len(),
                a.not_placed
                    .iter()
                    .map(|n| format!(
                        "{} waiting={} detail={:?} refused={:?}",
                        n.token, n.waiting, n.detail, n.refused
                    ))
                    .collect::<Vec<_>>(),
                a.unreadable
            ),
            Err(e) => format!("REFUSED kind={} message={e}", e.kind()),
        };
        println!("T4 put_genesis_bundle AGAIN after the binding: {l2}");
        observed.push(("bundle-again".into(), l2));
    }

    // CC 2.6.1.11 at pre12: a row held waiting for its bundle is re-asked
    // when the bundle is held: the door's one re-read (`ask::admit::recheck`,
    // "Held is derived by this re-verification, not stored") now reads each
    // key record and the seat binding Kept, with no second path.
    for (name, bytes) in &readback {
        let sid = statement_id_of(bytes).expect("statement id");
        let re = ciris_persist::ask::admit::recheck(
            dir.as_ref(),
            &sid,
            &ciris_persist::ask::admit::NothingConcluded,
            u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
        )
        .await;
        println!("T4 recheck {name} after the bundle: {re:?}");
        assert!(
            matches!(re, Ok(ciris_persist::ask::admit::Admitted::Kept { .. })),
            "{name}: {re:?}"
        );
    }

    // Read back, byte-identical.
    for (name, bytes) in &readback {
        let sid = statement_id_of(bytes).expect("statement id");
        let got = dir.edition2_statement(&sid).await;
        let same = matches!(&got, Ok(Some(b)) if b == bytes);
        println!(
            "T4 read back {name}: byte-identical = {same} ({:?})",
            got.as_ref()
                .map(|o| o.as_ref().map(Vec::len))
                .map_err(|e| e.to_string())
        );
    }
    for f in VOICES {
        let b = read(f);
        let s = decode(&b);
        let got = dir.edition2_statement(&s.statement_id()).await;
        let same = matches!(&got, Ok(Some(x)) if *x == b);
        println!("T4 read back voice {f}: byte-identical = {same}");
    }
    match engine.genesis_in_force().await {
        Ok(g) => println!(
            "T4 genesis_in_force: held={} valid={} head={:?} forks={} holders={:?} seats={:?}",
            g.held,
            g.valid.len(),
            g.head.as_ref().map(|h| hexs(&h.object_id)),
            g.forks.len(),
            g.holders()
                .iter()
                .map(|h| h.identity_ref.clone())
                .collect::<Vec<_>>(),
            g.seats()
                .iter()
                .map(|s| s.identity_ref.clone())
                .collect::<Vec<_>>(),
        ),
        Err(e) => println!("T4 genesis_in_force Err {e}"),
    }
    println!("T4 SUMMARY (observed): {observed:#?}");
    // OBSERVED (pinned): the four key records are held pending; the bundle offered
    // BEFORE the seat binding is held is refused with the retryable
    // `federation_attester_key_unknown` naming the binding row (an ordering
    // gap, the door's ordering, not a fault of the seed); the binding is kept
    // as a row; the bundle offered again is placed.
    // CC 2.6.1.11 at pre12: a key record the first bundle of a lineage names
    // states no `cohort_scope`, so until a bundle Valid under the anchor that
    // names it is held, it WAITS (Verify: `MissingKey::Placement`): the door
    // keeps it pending, no longer as a key-plane row.
    assert!(observed[..4]
        .iter()
        .all(|(_, l)| l.starts_with("HELD pending")));
    assert!(
        observed[4].1.contains("federation_attester_key_unknown"),
        "{}",
        observed[4].1
    );
    assert!(observed[4]
        .1
        .contains("4c247146dc05b1cc38f6f20f8096c2a045209a64e4307eff1587bc04fa368cdb"));
    assert!(
        observed[5].1.starts_with("HELD pending"),
        "{}",
        observed[5].1
    );
    assert_eq!(observed[6].0, "bundle-again");
    assert!(
        observed[6].1.starts_with("placed 1 not_placed []"),
        "{}",
        observed[6].1
    );
}

// ------------------------------------------------------------------ T5

fn held_voices() -> Vec<HeldObject> {
    VOICES
        .iter()
        .map(|f| {
            let b = read(f);
            let s = decode(&b);
            HeldObject {
                object_id: RowId(oid()),
                statement_id: s.statement_id(),
                typ: s.typ().expect("typ"),
                kid: s.kid(),
                iss: s.iss(),
                bytes: b,
            }
        })
        .collect()
}

#[test]
fn kernel_reads_the_seed() {
    let v0 = decode(&read(VOICES[0]));
    let wire_holders: Vec<String> = v0
        .payload
        .get_text("holders")
        .and_then(Value::as_array)
        .expect("holders")
        .iter()
        .filter_map(|v| v.as_text().map(str::to_owned))
        .collect();
    let wire_seats: Vec<String> = v0
        .payload
        .get_text("serve_nodes")
        .and_then(Value::as_array)
        .expect("serve_nodes")
        .iter()
        .filter_map(|v| v.as_text().map(str::to_owned))
        .collect();
    println!("T5 payload holders (wire order) {wire_holders:?}");
    println!("T5 payload serve_nodes (wire order) {wire_seats:?}");

    let b = match PBundle::from_object(&held_voices(), &BundleCtx::default()) {
        Ok(b) => b,
        Err(e) => {
            println!("T5 PBundle::from_object REFUSED: {e:?} / {e}");
            panic!("PBundle::from_object refused the genesis bundle: {e:?}");
        }
    };
    println!(
        "T5 PBundle: id {} version {} prev {} holders {:?} seats {:?}",
        hexs(&b.id().0),
        b.version(),
        b.prev().len(),
        b.holders(),
        b.seats()
    );
    println!("T5 duties (charter.scope tokens): {:?}", b.duties());
    println!(
        "T5 sub_delegation among duties: {} (SUB_DELEGATION token present in charter.scope: {}); per-duty sub_delegation list: {:?}",
        b.duties().iter().any(|d| d == SUB_DELEGATION),
        b.duties().iter().any(|d| d == SUB_DELEGATION),
        b.sub_delegation()
    );
    println!("T5 recovery commitments: {}", b.recovery().len());
    println!("T5 statements (key, iat): {:?}", b.statements());

    let bundles = vec![b];
    let grants: Vec<ciris_persist::present::root::PGrant> = Vec::new();
    let held = HolderRevocations::NoneHeld;
    let root = root_of(&bundles, &grants, &held);
    let id = RowId(oid());
    println!("T5 root.counted: {:?}", root.counted(&id));
    let rd = k5::root::Reader {
        anchor: Some(id),
        thumbs: None,
        acks: Vec::new(),
        after: None,
    };
    let heads = root.heads(&rd);
    println!(
        "T5 heads: {:?}",
        heads
            .as_ref()
            .map(|h| h.iter().map(|r| hexs(&r.0)).collect::<Vec<_>>())
    );
    let inforce = root.in_force(&rd);
    println!("T5 in_force: {inforce:?}");

    assert_eq!(
        bundles[0].holders(),
        wire_holders.as_slice(),
        "wire array order"
    );
    assert_eq!(bundles[0].seats(), wire_seats.as_slice());
    assert_eq!(root.counted(&id), Ok(()));
    assert_eq!(heads, Some(vec![id]));
    let (holders, seats) = inforce.expect("anchored at the bundle");
    assert_eq!(
        holders,
        wire_holders.iter().cloned().collect::<BTreeSet<_>>()
    );
    assert_eq!(seats, wire_seats.iter().cloned().collect::<BTreeSet<_>>());
    assert_eq!(holders.len(), 3);
    assert_eq!(seats.len(), 1);
    assert_eq!(bundles[0].recovery().len(), 3);
}

// ------------------------------------------------------------------ T6

#[test]
fn the_three_halts() {
    let trace: serde_json::Value = serde_json::from_slice(&read("trace.json")).expect("trace.json");
    let v0 = decode(&read(VOICES[0]));
    let holders: Vec<String> = v0
        .payload
        .get_text("holders")
        .and_then(Value::as_array)
        .expect("holders")
        .iter()
        .filter_map(|v| v.as_text().map(str::to_owned))
        .collect();
    let mut found = 0;
    for s in trace["statements"].as_array().expect("statements") {
        let kind = s["kind"].as_str().unwrap_or("");
        if !kind.starts_with("accord:invoke") {
            continue;
        }
        found += 1;
        let p = &s["protected"];
        let kid_hex = p["kid"]["hex"].as_str().expect("kid hex");
        let kid: Digest32 = hex::decode(kid_hex).expect("hex").try_into().expect("32");
        let kid_ref = identity_ref(&kid);
        let iss = p["cwt_claims"]["iss"].as_str().unwrap_or("?");
        println!("T6 halt {} ({})", s["file"], kind);
        println!(
            "   header -70002 (persist's family) {}  -70001 (row type) {}",
            p["-70002"], p["-70001"]
        );
        println!(
            "   sub {}  iss {iss}  kid {kid_hex} = {kid_ref}",
            p["cwt_claims"]["sub"]
        );
        println!(
            "   payload keys {:?}",
            s["payload"]
                .as_object()
                .map(|o| o.keys().collect::<Vec<_>>())
        );
        println!(
            "   refs: {}",
            s["payload"]
                .get("refs")
                .map_or("ABSENT (names no bundle, no row)".to_owned(), |r| r
                    .to_string())
        );
        println!(
            "   asserted_at {}  valid_until {}  accord_root {}  invocation_id {}",
            s["payload"]["asserted_at"],
            s["payload"]["valid_until"],
            s["payload"]["accord_root"],
            s["payload"]["invocation_id"]
        );
        println!("   sha256 {}  cose_hex {}", s["sha256"], s["cose_hex"]);
        let seated = holders.contains(&kid_ref);
        println!(
            "   signing key is a holder the bundle seats: {seated}; iss == kid ref: {}",
            iss == kid_ref
        );
        assert!(
            seated,
            "{}: signing key {kid_ref} is not a seated holder",
            s["file"]
        );
        assert_eq!(iss, kid_ref);
        assert_eq!(s["payload"]["author"].as_str(), Some(iss));
    }
    assert_eq!(found, 3, "three halts in trace.json");
}

/// The genesis this build bakes IS the package: the same eight statements,
/// byte for byte, and a default engine opens already holding it.
#[tokio::test(flavor = "multi_thread")]
async fn the_baked_genesis_is_the_package() {
    use ciris_persist::federation::edition2::genesis::{
        baked_statements, BAKED_BUNDLES, BAKED_GENESIS_STATEMENTS,
    };
    let (_, blob) = BAKED_BUNDLES[0];
    let stmts = baked_statements(blob).expect("baked array");
    println!("T4b baked statements: {}", stmts.len());
    assert_eq!(stmts.len(), BAKED_GENESIS_STATEMENTS.len());
    for (b, (file, _)) in stmts.iter().zip(BAKED_GENESIS_STATEMENTS.iter()) {
        let same = *b == read(file);
        println!("T4b baked == package {file}: {same}");
        assert!(same, "{file}");
    }
    let e = Engine::with_signer(signer(), "sqlite::memory:")
        .await
        .expect("engine");
    let g = e.genesis_in_force().await.expect("in force");
    println!(
        "T4b default engine at open: held={} valid={} head={:?}",
        g.held,
        g.valid.len(),
        g.head.as_ref().map(|h| hexs(&h.object_id))
    );
    assert_eq!((g.held, g.valid.len()), (1, 1));
    assert_eq!(hexs(&g.head.expect("head").object_id), BUNDLE_OID);
}

// ------------------------------------------------------------------ lead's extra checks

fn show(v: &Value) -> String {
    match v {
        Value::Bytes(b) => format!("bstr({}) {}", b.len(), hexs(&b[..b.len().min(8)])),
        Value::Text(t) => format!("{t:?}"),
        Value::Array(a) => format!("[{}]", a.iter().map(show).collect::<Vec<_>>().join(", ")),
        Value::Map(m) => format!(
            "{{{}}}",
            m.iter()
                .map(|(k, v)| format!("{}: {}", show(k), show(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => format!("{other:?}"),
    }
}

#[test]
fn cites_binding_and_voice_keys() {
    // Voices: key presentation and the iat unit.
    let p0 = decode(&read(VOICES[0]));
    let holders: Vec<String> = p0
        .payload
        .get_text("holders")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|v| v.as_text().map(str::to_owned))
        .collect();
    let b_iat = p0
        .payload
        .get_text("asserted_at")
        .and_then(Value::as_u64)
        .unwrap()
        / 1000;
    println!("T2x bundle iat = floor(asserted_at/1000) = {b_iat}");
    for f in VOICES {
        let s = decode(&read(f));
        let kr = identity_ref(&s.kid());
        println!(
            "T2x {f}: identity_ref(kid) {kr} in holders {}; iss {} in holders {}; kid_ref==iss {}; cwt iat {:?} == bundle iat {}",
            holders.contains(&kr),
            s.iss(),
            holders.contains(&s.iss()),
            kr == s.iss(),
            s.iat(),
            s.iat() == Some(b_iat)
        );
        assert!(holders.contains(&kr) && kr == s.iss() && s.iat() == Some(b_iat));
    }
    // refs in full and which file holds each cited row.
    println!(
        "T2x bundle refs: {}",
        show(p0.payload.get_text("refs").unwrap())
    );
    let mut by_row: BTreeMap<Digest32, &str> = BTreeMap::new();
    for f in HOLDER_RECORDS.iter().chain([&SEAT_RECORD, &SEAT_BINDING]) {
        by_row.insert(RowId::of_statement(&read(f)).unwrap().0, f);
    }
    let cites = p0
        .payload
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("cites"))
        .and_then(Value::as_array)
        .unwrap();
    for c in cites {
        let id: Digest32 = c.as_array().unwrap()[1].as_array().unwrap()[1]
            .as_bytes()
            .unwrap()
            .try_into()
            .unwrap();
        println!(
            "T2x cites {} -> {}",
            hexs(&id),
            by_row
                .get(&id)
                .copied()
                .unwrap_or("NO FILE IN THE PACKAGE HAS THIS ROW ID")
        );
        assert!(by_row.contains_key(&id));
    }
    // The binding.
    let b = decode(&read(SEAT_BINDING));
    let fam = family_of_statement(&b.bytes).unwrap();
    println!(
        "T2x binding: typ {:?} family {} row type {} dimension {:?} sub {} author {:?} iss {} kid_ref {}",
        b.typ(), fam.0, fam.1,
        b.payload.get_text("dimension"),
        b.sub(), b.author(), b.iss(), identity_ref(&b.kid())
    );
    let bid = RowId::of_statement(&b.bytes).unwrap().0;
    let mut n = 0;
    let mut sids = BTreeSet::new();
    for f in std::fs::read_dir(pkg()).unwrap() {
        let path = f.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("cose") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        if let Some(r) = RowId::of_statement(&bytes) {
            if r.0 == bid {
                n += 1;
                sids.insert(statement_id_of(&bytes));
                println!("T2x   statement over the binding's row in {path:?}");
            }
        }
    }
    let trace: serde_json::Value = serde_json::from_slice(&read("trace.json")).unwrap();
    let in_trace = trace["statements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["kind"] == "identity:occurrence")
        .count();
    println!("T2x statements over the binding row: package .cose files {n}; trace.json identity:occurrence entries {in_trace}");
    println!("T2x binding payload members:");
    for (k, v) in b.payload.as_map().unwrap() {
        println!(
            "     {} => {}",
            k.as_text().unwrap_or("?"),
            if k.as_text().is_some_and(|t| t.contains("pubkey")) {
                match v {
                    Value::Bytes(x) => format!("bstr {} bytes", x.len()),
                    o => show(o),
                }
            } else {
                show(v)
            }
        );
    }
    println!(
        "T2x binding refs: {}",
        show(b.payload.get_text("refs").unwrap())
    );
    println!(
        "T2x binding occurrence_key_id == sub: {}",
        b.payload
            .get_text("occurrence_key_id")
            .and_then(Value::as_text)
            == Some(b.sub().as_str())
    );
    // Verify's verdict on the binding alone, with the key records held.
    let keys = record_keys();
    println!(
        "T2x Verify 23.8.0 on the binding alone: {}",
        verdict_label(&verify_row_statement(&read(SEAT_BINDING), &keys))
    );
    // Same, with a directory holding ONLY the seat key.
    let seat = check_key_record(&decode(&read(SEAT_RECORD)).payload).unwrap();
    let mut only = BTreeMap::new();
    only.insert(seat.kid, seat.key);
    println!(
        "T2x Verify on the binding, seat key only: {}",
        verdict_label(&verify_row_statement(&read(SEAT_BINDING), &only))
    );
    // CC 2.6.1.11 at pre12: the seat binding states no `cohort_scope` (the
    // first bundle names it), so under a directory that holds no bundle it
    // WAITS on a placement ...
    assert!(
        matches!(
            verify_row_statement(&read(SEAT_BINDING), &keys),
            Verdict::Waiting { ref missing } if missing.iter().any(|x| matches!(x, MissingKey::Placement(_)))
        ),
        "{}",
        verdict_label(&verify_row_statement(&read(SEAT_BINDING), &keys))
    );
    // ... and reads Valid once the directory says a Valid bundle names it.
    struct Placed(BTreeMap<Digest32, CompositePublicKey>);
    impl KeyDirectory for Placed {
        fn lookup(&self, kid: &Digest32, at: u64) -> KeyLookup {
            self.0.lookup(kid, at)
        }
        fn placed_by_genesis(&self, _row_id: &Digest32) -> bool {
            true
        }
    }
    assert!(matches!(
        verify_row_statement(&read(SEAT_BINDING), &Placed(keys)),
        Verdict::Valid(_)
    ));
}
