//! A person has three devices, and two of them each ask for the third to go: two
//! requests side by side, each waiting its day (`device_removal_next` follows
//! only what the asking device signed itself). The other's YES to one of them
//! takes the device off at once and for good, whichever request it is and also
//! where both say yes; both askers are told so, and the list takes the next
//! change. CC 3.3.6.4: a majority of the list needs no day.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{
    device_removal_next, devices_of, next_list_change, removal_requests_against, Reader,
    RemovalStep,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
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

/// One key with an engine of its own (used to sign only) and its record.
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person_at(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "table").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("table-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("table".into()),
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

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row")
}

/// The person (its first key is a device too) and two further devices, one store
/// that holds their rows.
struct World {
    p: Person,
    d2: Person,
    d3: Person,
    store: Engine,
}

impl World {
    async fn put(&self, by: &Person, d: &Draft) -> RowId {
        let st = by.engine.sign_draft(d).await.expect("sign");
        self.store
            .put_edition2_statement(&st, None)
            .await
            .unwrap_or_else(|e| panic!("the door keeps it: {e:?}"));
        row(&st)
    }

    fn record_of(&self, dev: &Person) -> Draft {
        key_record(&KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&self.p.pen.iss),
        })
        .expect("record")
    }

    /// `by` signs as the person that `dev` joins the list; `dev` accepts, and
    /// `also` says yes where one is not more than half of the list.
    async fn add(&self, by: &Person, dev: &Person, also: Option<&Person>, at: u64) {
        let rec = self.put(dev, &self.record_of(dev)).await;
        let dir = self.store.federation_directory();
        let c = next_list_change(dir.as_ref(), &self.p.pen.iss, &by.pen.iss, &[])
            .await
            .expect("what the change names");
        let mut cites = c.cites;
        cites.push(rec.0);
        let d = occurrence(
            &Pen {
                kid: by.pen.kid,
                iss: self.p.pen.iss.clone(),
            },
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &self.p.pen.iss,
                occurrence_key_id: &dev.pen.iss,
                device_class: "phone",
                asserted_at_ms: at,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &c.head,
                further_heads: &c.further_heads,
                cites: &cites,
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect("add");
        let st = by.engine.sign_draft(&d).await.expect("sign");
        self.store
            .put_edition2_statement(&st, None)
            .await
            .expect("the add");
        self.put(dev, &further_voice(&st, &dev.pen).expect("voice"))
            .await;
        if let Some(yes) = also {
            assert!(!self.listed(dev).await, "one voice is not enough");
            self.yes(yes, &row(&st), &by.pen.iss, at + 1).await;
        }
    }

    /// `by` says yes to the request `to`, which `asked_by` made.
    async fn yes(&self, by: &Person, to: &RowId, asked_by: &str, at: u64) {
        let dir = self.store.federation_directory();
        let d = roster_vote(
            dir.as_ref(),
            &by.pen,
            VoteState::Assent,
            &self.p.pen.iss,
            &to.0,
            asked_by,
            None,
            at,
        )
        .await
        .expect("a yes");
        self.put(by, &d).await;
    }

    async fn next(&self, by: &Person, at: u64) -> RemovalStep {
        self.next_against(by, &self.d2, at).await
    }

    async fn next_against(&self, by: &Person, target: &Person, at: u64) -> RemovalStep {
        let dir = self.store.federation_directory();
        device_removal_next(
            dir.as_ref(),
            &self.p.pen.iss,
            &target.pen.iss,
            &by.pen,
            &[],
            at as i64,
        )
        .await
        .expect("the next step")
    }

    async fn listed(&self, dev: &Person) -> bool {
        let dir = self.store.federation_directory();
        devices_of(dir.as_ref(), &self.p.pen.iss, false, Reader::Everyone)
            .await
            .expect("the list")
            .iter()
            .any(|d| d.key == dev.pen.iss)
    }
}

/// Which request gets the other device's yes.
#[derive(Clone, Copy, Debug)]
enum Yes {
    First,
    Second,
    Both,
}

async fn two_requests(dsn: &str) {
    for case in [Yes::First, Yes::Second, Yes::Both] {
        let w = World {
            p: person_at("sqlite::memory:", "user").await,
            d2: person_at("sqlite::memory:", "user").await,
            d3: person_at("sqlite::memory:", "user").await,
            store: person_at(dsn, "node").await.engine,
        };
        w.store
            .put_edition2_statement(&w.p.record, None)
            .await
            .expect("the person's record");
        w.add(&w.p, &w.d2, None, 2_000).await;
        w.add(&w.p, &w.d3, Some(&w.d2), 3_000).await;
        assert!(w.listed(&w.d2).await && w.listed(&w.d3).await, "{case:?}");

        // Each of the two asks by itself: neither follows the other's request.
        let mut asked = Vec::new();
        for (by, at) in [(&w.p, 6_000), (&w.d3, 6_001)] {
            let RemovalStep::Ask(d) = w.next(by, at).await else {
                panic!("{case:?}: a device follows its own request alone")
            };
            asked.push(w.put(by, &d).await);
        }
        for (by, at) in [(&w.p, 6_100), (&w.d3, 6_101)] {
            let RemovalStep::Wait { draft, .. } = w.next(by, at).await else {
                panic!("{case:?}: then the day")
            };
            w.put(by, &draft).await;
        }
        for by in [&w.p, &w.d3] {
            assert!(matches!(
                w.next(by, 6_200).await,
                RemovalStep::Waiting { .. }
            ));
        }
        assert!(
            w.listed(&w.d2).await,
            "{case:?}: one voice each, so it stays"
        );

        // What a host shows the other device: the open requests, and who asked.
        let dir = w.store.federation_directory();
        let open = removal_requests_against(dir.as_ref(), &w.d2.pen.iss)
            .await
            .expect("requests");
        let seen: Vec<_> = open.asked.iter().map(|a| (a.request, a.landed)).collect();
        assert_eq!(seen, vec![(asked[0], false), (asked[1], false)], "{case:?}");
        let by_whom: Vec<_> = open.asked.iter().map(|a| a.asked_by.clone()).collect();
        assert_eq!(by_whom, vec![w.p.pen.iss.clone(), w.d3.pen.iss.clone()]);

        if matches!(case, Yes::First | Yes::Both) {
            w.yes(&w.d3, &asked[0], &by_whom[0], 6_300).await;
        }
        if matches!(case, Yes::Second | Yes::Both) {
            w.yes(&w.p, &asked[1], &by_whom[1], 6_301).await;
        }
        assert!(!w.listed(&w.d2).await, "{case:?}: two of three take it off");
        for by in [&w.p, &w.d3] {
            let step = w.next(by, 6_400).await;
            assert!(
                matches!(step, RemovalStep::Removed { is_final: true }),
                "{case:?}: {step:?}"
            );
        }
        // Nothing the device signs brings it back, and the list goes on.
        let d4 = person_at("sqlite::memory:", "user").await;
        let c = next_list_change(dir.as_ref(), &w.p.pen.iss, &w.d3.pen.iss, &[])
            .await
            .expect("what the next change names");
        let landed = if matches!(case, Yes::Both) { 2 } else { 1 };
        assert_eq!(c.further_heads.len() + 1, landed, "{case:?}: {c:?}");
        w.add(&w.d3, &d4, Some(&w.p), 7_000).await;
        assert!(
            w.listed(&d4).await,
            "{case:?}: the list takes the next change"
        );
        assert!(!w.listed(&w.d2).await, "{case:?}: and the device stays off");
    }
}

#[test]
fn a_yes_lands_one_of_two_removal_requests_sqlite() {
    big(|| async { two_requests("sqlite::memory:").await });
}

#[cfg(feature = "postgres")]
#[test]
fn a_yes_lands_one_of_two_removal_requests_postgres() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        two_requests(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    });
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
