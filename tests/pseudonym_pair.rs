//! v63.2.0 (CC 5.4.6 item 9, CC 3.1.4) -- the onion exit's publication pair
//! through the replicated door (`Engine::apply_replicated_statement`, the
//! unknown presenter): a `key:record:v1` of `identity_type` `["pseudonym"]`
//! that the key signs itself, then a federation-scope row that key signs.
//!
//! (a) the record is admitted, then the row, and the row reads as a stranger's:
//! the pseudonym speaks for itself and for no person; (b) the key plane gives
//! the key no standing as an owner; (c) in the reverse order the row waits on the key
//! and is admitted when the record arrives. Both backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::party::{bound_identity, Party};
use ciris_persist::ask::produce::{
    consent_row, further_voice, owner_binding, BindingScope, ClaimScope, ConsentStatement, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::{ReplicatedStatementOutcome, StatementOutcome};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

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
}

/// A key of identity type `ty`.
async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "pseudonym-pair").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("pseudonym-pair-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("pseudonym-pair".into()),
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
    }
}

/// The row the pseudonym publishes: a federation-scope row of its own series.
async fn pseudonym_row(p: &Person) -> Vec<u8> {
    let d = consent_row(
        &p.pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &p.pen.iss,
            consent_scope: Some("analyze:capacity"),
            for_key: None,
            body: None,
            scope: ClaimScope::Federation,
            valid_until_ms: None,
            replaces: None,
            head: None,
            voice: None,
            prev: None,
            cites: &[],
            asserted_at_ms: 5_000,
        },
    )
    .expect("the row");
    p.engine.sign_draft(&d).await.expect("sign")
}

async fn replicate(
    store: &Engine,
    st: &[u8],
) -> Result<ReplicatedStatementOutcome, ciris_persist::federation::Error> {
    let id = RowId::of_statement(st).expect("row id");
    store.apply_replicated_statement(st, &id.0).await
}

fn admitted(o: &Result<ReplicatedStatementOutcome, ciris_persist::federation::Error>) -> bool {
    matches!(o, Ok(ReplicatedStatementOutcome::Admitted(_)))
}

/// (a) record, then row, through the replicated door; the row reads as a
/// stranger's.
async fn the_pair_is_admitted_and_reads_as_a_strangers(dsn: &str) {
    let store = person(dsn, "node").await;
    let ps = person(dsn, "pseudonym").await;
    let row = pseudonym_row(&ps).await;
    let rec = replicate(&store.engine, &ps.record).await;
    assert!(
        admitted(&rec),
        "the pseudonym's record is admitted: {rec:?}"
    );
    let out = replicate(&store.engine, &row).await;
    assert!(admitted(&out), "the row is admitted: {out:?}");
    let id = RowId::of_statement(&row).unwrap();
    let dir0 = store.engine.federation_directory();
    assert!(
        matches!(
            dir0.voice_status(&id).await.expect("status"),
            VoiceOutcome::Seated { .. }
        ),
        "the row is seated"
    );
    // a stranger's: it speaks for itself and is bound under no person
    let party = store
        .engine
        .party_at(&ps.pen.iss, &id)
        .await
        .expect("party_at");
    assert_eq!(party, Party::Person(ps.pen.iss.clone()));
    let dir = store.engine.federation_directory();
    assert_eq!(
        bound_identity(dir.as_ref(), &ps.pen.iss)
            .await
            .expect("bound"),
        None,
        "bound under no identity"
    );
}

/// (c) the row first waits on the key; the record admits it.
async fn the_row_waits_for_the_record(dsn: &str) {
    let store = person(dsn, "node").await;
    let ps = person(dsn, "pseudonym").await;
    let row = pseudonym_row(&ps).await;
    let id = RowId::of_statement(&row).unwrap();
    let first = replicate(&store.engine, &row).await;
    assert!(
        matches!(
            first,
            Ok(ReplicatedStatementOutcome::Admitted(
                StatementOutcome::Pending { .. }
            ))
        ),
        "the row is held on the key: {first:?}"
    );
    let dir = store.engine.federation_directory();
    assert!(
        matches!(
            dir.voice_status(&id).await.expect("status"),
            VoiceOutcome::Waiting { .. }
        ),
        "waiting before the record"
    );
    let rec = replicate(&store.engine, &ps.record).await;
    assert!(admitted(&rec), "the record is admitted: {rec:?}");
    assert!(
        matches!(
            dir.voice_status(&id).await.expect("status"),
            VoiceOutcome::Seated { .. }
        ),
        "seated once the record has arrived"
    );
}

/// (b) a node bound to a pseudonym has no owner; one bound to a `user` key
/// does (the control).
async fn the_key_plane_gives_the_pseudonym_no_standing(dsn: &str) {
    let store = person(dsn, "node").await;
    let w = person(dsn, "user").await;
    let ps = person(dsn, "pseudonym").await;
    for p in [&w, &ps] {
        store
            .engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let dir = store.engine.federation_directory();
    // owner: a node bound to the pseudonym has no owner; one bound to a user has
    for (owner, want) in [(&ps, false), (&w, true)] {
        let node = person(dsn, "node").await;
        store
            .engine
            .put_edition2_statement(&node.record, None)
            .await
            .expect("node record");
        let bd = owner_binding(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::Federation,
            700,
        )
        .expect("binding");
        let o = owner.engine.sign_draft(&bd).await.expect("owner signs");
        let n = node
            .engine
            .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
            .await
            .expect("node signs");
        store.engine.put_edition2_statement(&o, None).await.ok();
        store.engine.put_edition2_statement(&n, None).await.ok();
        let got = owner_of(dir.as_ref(), &node.pen.iss).await.expect("owner");
        assert_eq!(
            got.owner.is_some(),
            want,
            "owner of a node bound to a {}",
            if want { "user" } else { "pseudonym" }
        );
    }
}

fn diag() {
    std::panic::set_hook(Box::new(|i| {
        let m = i
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| i.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        eprintln!("panicked DIAG {}", m.replace('\n', " | "));
    }));
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                diag();
                $f("sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $f(&dsn).await;
                fresh_pg::drop_pg(&base, &name).await;
            }
        }
    };
}

both!(pair_admitted, the_pair_is_admitted_and_reads_as_a_strangers);
both!(row_waits, the_row_waits_for_the_record);
both!(no_standing, the_key_plane_gives_the_pseudonym_no_standing);
