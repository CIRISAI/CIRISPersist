//! v63.2.0 (CC 3.3.6.2 *The opt-out marker*, CC 5.4.6) -- a bind can opt the
//! node out of relaying. `BindTransport::onion_relay_opt_out` writes exactly
//! `"onion_relay": {"opt_out": true}`, and the producer refuses the marker
//! together with an `onion_hop_xwing_pubkey` on the same row (the marker and
//! the withdrawn hop key go together). The produced, admitted row is read as
//! opted out by the route read (`ask::route`) and the relay facts
//! (`ask::relay`). Both backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::ask::reads::RouteAnswer;
use ciris_persist::ask::relay::node_facts;
use ciris_persist::ask::route_read::route_of_node;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::occurrence::{
    current_roster_heads, publish_bind, BindTerms, BindTransport,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).expect("clock")
}

struct World {
    eng: Engine,
    signer: Arc<LocalSigner>,
    iref: String,
}

async fn world(dsn: &str) -> World {
    let seed = [0x4fu8; 32];
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "onion-opt-out").expect("ml-dsa seed");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "onion-opt-out".into(),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some("onion-opt-out".into()),
    ));
    let eng = Engine::with_signer(signer.clone(), dsn)
        .await
        .expect("engine");
    let iref = signer.federation_id().await;
    eng.register_self_federation_key("node", None, None)
        .await
        .expect("node record");
    World { eng, signer, iref }
}

fn xw(m: u32, a: u32) -> Vec<u8> {
    (0..1216u32).map(|i| (i * m + a) as u8).collect()
}

/// The bind terms of the node's route row; `hop` its hop key, `opt_out` the marker.
async fn terms(w: &World, hop: bool, opt_out: bool) -> BindTerms {
    let d = w.eng.federation_directory();
    let (head, _) = current_roster_heads(d.as_ref(), &w.iref)
        .await
        .expect("heads")
        .expect("a roster head");
    BindTerms {
        author: w.iref.clone(),
        identity_key_id: w.iref.clone(),
        occurrence_key_id: w.iref.clone(),
        device_class: "server".into(),
        asserted_at_ms: now_ms(),
        transport: Some(BindTransport {
            reticulum_x25519_pubkey: vec![0x31; 32],
            reticulum_ed25519_pubkey: vec![0x32; 32],
            app_name: "ciris.federation".into(),
            aspects: vec!["serve".into()],
            transit_xwing_pubkey: Some(xw(7, 1)),
            onion_hop_xwing_pubkey: hop.then(|| xw(11, 3)),
            onion_relay_opt_out: opt_out,
        }),
        head: Some(head),
        cohort_scope: Some("federation".into()),
        ..Default::default()
    }
}

async fn publish(w: &World, t: &BindTerms) -> Result<RowId, String> {
    let d = w.eng.federation_directory();
    let out = publish_bind(d.as_ref(), Some(&w.signer), None, t)
        .await
        .map_err(|e| e.to_string())?;
    assert!(out.landed, "the bind landed: {out:?}");
    Ok(RowId(hex::decode(&out.row_id).unwrap().try_into().unwrap()))
}

async fn route(w: &World) -> (RowId, bool, bool) {
    let d = w.eng.federation_directory();
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    match route_of_node(d.as_ref(), &w.iref, at, None)
        .await
        .expect("route")
    {
        RouteAnswer::InForce(row, r) => (row, r.onion_relay_opt_out, r.onion_relay_malformed),
        other => panic!("expected InForce, got {other:?}"),
    }
}

async fn opted_out_fact(w: &World) -> bool {
    let d = w.eng.federation_directory();
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let (facts, _) = node_facts(d.as_ref(), &w.iref, &BTreeSet::new(), at, None)
        .await
        .expect("facts");
    facts.opted_out
}

/// An opt-out bind with the hop key withdrawn is produced, admitted, and read
/// as opted out by both reads.
async fn an_opt_out_bind_reads_as_opted_out(dsn: &str) {
    let w = world(dsn).await;
    let t = terms(&w, false, true).await;
    let id = publish(&w, &t).await.expect("published");
    let (row, opt_out, malformed) = route(&w).await;
    assert_eq!(row, id);
    assert!(
        opt_out && !malformed,
        "the route read: opted out, well formed"
    );
    assert!(opted_out_fact(&w).await, "the relay facts: opted out");
}

/// Without the marker the same bind (hop key and all) is not opted out.
async fn a_bind_without_the_marker_offers_relay(dsn: &str) {
    let w = world(dsn).await;
    let t = terms(&w, true, false).await;
    publish(&w, &t).await.expect("published");
    let (_, opt_out, _) = route(&w).await;
    assert!(!opt_out);
    assert!(!opted_out_fact(&w).await);
}

/// The marker with a hop key on the same row is refused by the producer, and
/// nothing lands.
async fn the_marker_with_a_hop_key_is_refused(dsn: &str) {
    let w = world(dsn).await;
    let t = terms(&w, true, true).await;
    let err = publish(&w, &t).await.expect_err("refused");
    assert!(err.contains("onion_hop_xwing_pubkey"), "{err}");
    let d = w.eng.federation_directory();
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    assert!(
        !matches!(
            route_of_node(d.as_ref(), &w.iref, at, None).await,
            Ok(RouteAnswer::InForce(..))
        ),
        "no route landed"
    );
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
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

both!(opt_out_reads, an_opt_out_bind_reads_as_opted_out);
both!(no_marker, a_bind_without_the_marker_offers_relay);
both!(marker_with_hop_key, the_marker_with_a_hop_key_is_refused);
