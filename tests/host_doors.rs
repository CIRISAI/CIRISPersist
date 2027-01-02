//! **The doors a host takes in place of asking for a backend by name** (`engine::host_doors`), each run on every backend
//! that is built: SQLite, Postgres (when `CIRIS_PERSIST_TEST_PG_URL` is set) and the new store (feature `ceg`).
//!
//! What a certificate service and a token service do is written once, over the trait, and each backend is asked through the
//! Engine's door. A store that is closed and opened again must still hold what was written.
#![cfg(feature = "sqlite")]

#[cfg(feature = "ceg-under-test")]
#[path = "common/door_cuts.rs"]
#[allow(unused_imports)]
mod door_cuts;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/file_scene.rs"]
mod file_scene;
#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use chrono::{DateTime, Utc};
use ciris_persist::Engine;
use erase_scene::person;

/// A store to run a scene on: where it is, and what it is.
struct Place {
    kind: &'static str,
    dsn: String,
    dir: tempfile::TempDir,
    #[allow(dead_code)]
    pg: Option<(String, String)>,
}

impl Place {
    #[cfg(not(feature = "ceg-under-test"))]
    fn sqlite() -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        let dsn = format!("sqlite:///{}", dir.path().join("node.db").display());
        Self {
            kind: "sqlite",
            dsn,
            dir,
            pg: None,
        }
    }

    #[cfg(feature = "ceg")]
    fn new_store() -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        let dsn = format!("ceg://{}", dir.path().join("node").display());
        Self {
            kind: "ceg",
            dsn,
            dir,
            pg: None,
        }
    }

    #[cfg(all(feature = "postgres", not(feature = "ceg-under-test")))]
    async fn postgres() -> Option<Self> {
        let (dsn, base, name) = fresh_pg::fresh_pg().await?;
        let dir = tempfile::tempdir().expect("a folder");
        Some(Self {
            kind: "postgres",
            dsn,
            dir,
            pg: Some((base, name)),
        })
    }

    /// The engine of this store. The same key each time, so a second open is the same node.
    async fn open(&self) -> Engine {
        person(7, &self.dsn).await.engine
    }

    fn is_new_store(&self) -> bool {
        self.kind == "ceg"
    }

    async fn done(self) {
        #[cfg(feature = "postgres")]
        if let Some((base, name)) = &self.pg {
            fresh_pg::drop_pg(base, name).await;
        }
        drop(self.dir);
    }
}

fn at(us: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(us).expect("an instant")
}

#[cfg(feature = "cirislens_wa_cert")]
mod certificates {
    use super::*;
    use ciris_persist::wa_cert::{TokenType, WaCert, WaCertService as _, WaRole};
    use serde_json::json;
    fn cert(id: &str, kid: &str) -> WaCert {
        WaCert {
            wa_id: id.into(),
            name: format!("WA {id}"),
            role: WaRole::Authority,
            pubkey: "pk-base64".into(),
            jwt_kid: kid.into(),
            password_hash: None,
            api_key_hash: None,
            oauth_provider: None,
            oauth_external_id: None,
            oauth_links: None,
            veilid_id: None,
            auto_minted: false,
            parent_wa_id: None,
            parent_signature: None,
            scopes: json!(["sign"]),
            custom_permissions: None,
            adapter_id: None,
            adapter_name: None,
            adapter_metadata: None,
            token_type: TokenType::Standard,
            created: at(1_700_000_000_123_456),
            last_login: None,
            active: true,
        }
    }

    fn kind_of(e: Result<impl std::fmt::Debug, ciris_persist::wa_cert::Error>) -> &'static str {
        e.expect_err("a refusal").kind()
    }

    pub(super) async fn a_certificate_comes_back_whole(p: &Place) {
        let svc = p.open().await.certificates();
        let mut full = cert("wa-full", "kid-full");
        full.role = WaRole::Root;
        full.password_hash = Some("argon2:x".into());
        full.api_key_hash = Some("api-hash".into());
        full.oauth_provider = Some("google".into());
        full.oauth_external_id = Some("ext-1".into());
        full.oauth_links = Some(json!({"profile": "https://example/u"}));
        full.veilid_id = Some("veilid-1".into());
        full.auto_minted = true;
        full.parent_signature = Some("sig".into());
        full.scopes = json!(["sign", "approve"]);
        full.custom_permissions = Some(json!({"can_revoke": true}));
        full.adapter_id = Some("adapter-1".into());
        full.adapter_name = Some("discord".into());
        full.adapter_metadata = Some(json!({"guild": "g1"}));
        full.token_type = TokenType::ApiKey;
        full.last_login = Some(at(1_700_000_500_000_001));
        full.active = false;
        svc.upsert_wa_cert(full.clone()).await.expect("kept");
        assert_eq!(
            svc.get_wa_cert("wa-full").await.expect("read"),
            Some(full.clone())
        );
        assert_eq!(
            svc.get_by_kid("kid-full").await.expect("read"),
            Some(full.clone())
        );
        assert_eq!(
            svc.get_by_oauth("google", "ext-1").await.expect("read"),
            Some(full)
        );
        assert_eq!(svc.get_wa_cert("wa-none").await.expect("read"), None);
        assert_eq!(svc.get_by_kid("kid-none").await.expect("read"), None);
        assert_eq!(
            svc.get_by_oauth("google", "ext-2").await.expect("read"),
            None
        );
        assert_eq!(
            svc.get_by_oauth("github", "ext-1").await.expect("read"),
            None
        );
    }

    pub(super) async fn an_upsert_keeps_when_it_was_made(p: &Place) {
        let svc = p.open().await.certificates();
        svc.upsert_wa_cert(cert("wa-1", "kid-1"))
            .await
            .expect("kept");
        let mut again = cert("wa-1", "kid-1b");
        again.created = at(9_000_000_000_000_000);
        again.name = "new name".into();
        again.role = WaRole::Observer;
        again.active = false;
        again.last_login = Some(at(5));
        svc.upsert_wa_cert(again.clone()).await.expect("kept again");
        let got = svc.get_wa_cert("wa-1").await.expect("read").expect("there");
        assert_eq!(
            got.created,
            at(1_700_000_000_123_456),
            "when it was made stays"
        );
        again.created = got.created;
        assert_eq!(got, again, "all else is the new word");
        // the kid it had is free now, and the new one is its
        assert_eq!(svc.get_by_kid("kid-1").await.expect("read"), None);
        assert_eq!(svc.get_by_kid("kid-1b").await.expect("read"), Some(got));
        // the same word again changes nothing
        svc.upsert_wa_cert(again.clone())
            .await
            .expect("kept a third time");
        assert_eq!(svc.get_wa_cert("wa-1").await.expect("read"), Some(again));
    }

    pub(super) async fn a_kid_belongs_to_one_certificate(p: &Place) {
        let svc = p.open().await.certificates();
        svc.upsert_wa_cert(cert("wa-a", "kid-shared"))
            .await
            .expect("kept");
        let refused = svc.upsert_wa_cert(cert("wa-b", "kid-shared")).await;
        assert_eq!(kind_of(refused), "wa_cert_conflict");
        assert_eq!(
            svc.get_wa_cert("wa-b").await.expect("read"),
            None,
            "nothing of it was kept"
        );
        // the holder may write its own kid again
        svc.upsert_wa_cert(cert("wa-a", "kid-shared"))
            .await
            .expect("its own");
        // a kid that is let go is free
        svc.upsert_wa_cert(cert("wa-a", "kid-other"))
            .await
            .expect("another kid");
        svc.upsert_wa_cert(cert("wa-b", "kid-shared"))
            .await
            .expect("free now");
        let holder = svc
            .get_by_kid("kid-shared")
            .await
            .expect("read")
            .expect("held");
        assert_eq!(holder.wa_id, "wa-b");
    }

    pub(super) async fn the_parent_has_to_be_there(p: &Place) {
        let svc = p.open().await.certificates();
        let mut child = cert("wa-child", "kid-child");
        child.parent_wa_id = Some("wa-missing".into());
        assert_eq!(
            kind_of(svc.upsert_wa_cert(child.clone()).await),
            "wa_cert_conflict"
        );
        assert_eq!(svc.get_wa_cert("wa-child").await.expect("read"), None);
        svc.upsert_wa_cert(cert("wa-missing", "kid-parent"))
            .await
            .expect("the parent");
        svc.upsert_wa_cert(child).await.expect("now it has one");
        let mut own = cert("wa-self", "kid-self");
        own.parent_wa_id = Some("wa-self".into());
        svc.upsert_wa_cert(own)
            .await
            .expect("a certificate may be its own parent");
        // a kid that is taken is met before the parent that is missing
        let mut both = cert("wa-both", "kid-self");
        both.parent_wa_id = Some("wa-nowhere".into());
        assert_eq!(kind_of(svc.upsert_wa_cert(both).await), "wa_cert_conflict");
    }

    pub(super) async fn an_empty_word_is_refused(p: &Place) {
        let svc = p.open().await.certificates();
        let blank = |f: fn(&mut WaCert)| {
            let mut c = cert("wa-x", "kid-x");
            f(&mut c);
            c
        };
        for c in [
            blank(|c| c.wa_id.clear()),
            blank(|c| c.name.clear()),
            blank(|c| c.pubkey.clear()),
            blank(|c| c.jwt_kid.clear()),
        ] {
            assert_eq!(
                kind_of(svc.upsert_wa_cert(c).await),
                "wa_cert_invalid_argument"
            );
        }
        assert_eq!(
            kind_of(svc.get_wa_cert("").await),
            "wa_cert_invalid_argument"
        );
        assert_eq!(
            kind_of(svc.get_by_kid("").await),
            "wa_cert_invalid_argument"
        );
        assert_eq!(
            kind_of(svc.get_by_oauth("", "x").await),
            "wa_cert_invalid_argument"
        );
        assert_eq!(
            kind_of(svc.get_by_oauth("x", "").await),
            "wa_cert_invalid_argument"
        );
        assert_eq!(
            kind_of(svc.set_active("", true).await),
            "wa_cert_invalid_argument"
        );
        let login = svc.update_last_login("", at(1)).await;
        assert_eq!(kind_of(login), "wa_cert_invalid_argument");
        for limit in [-1, 0, 10_001] {
            let listed = svc.list_by_role(WaRole::Authority, limit).await;
            assert_eq!(kind_of(listed), "wa_cert_invalid_argument", "limit {limit}");
        }
        assert!(svc.list_by_role(WaRole::Authority, 1).await.is_ok());
        assert!(svc.list_by_role(WaRole::Authority, 10_000).await.is_ok());
    }

    pub(super) async fn a_role_is_listed_newest_first(p: &Place) {
        let svc = p.open().await.certificates();
        let put = |id: &str, role: WaRole, us: i64, active: bool| {
            let mut c = cert(id, &format!("kid-{id}"));
            (c.role, c.created, c.active) = (role, at(us), active);
            c
        };
        let all = [
            put("wa-a", WaRole::Authority, 1_000, true),
            put("wa-b", WaRole::Authority, 3_000, true),
            put("wa-c", WaRole::Authority, 3_000, true),
            put("wa-d", WaRole::Authority, 2_000, true),
            put("wa-e", WaRole::Authority, 9_000, false),
            put("wa-f", WaRole::Observer, 5_000, true),
            put("wa-g", WaRole::Root, 6_000, true),
        ];
        for c in all {
            svc.upsert_wa_cert(c).await.expect("kept");
        }
        let ids = |v: Vec<WaCert>| v.into_iter().map(|c| c.wa_id).collect::<Vec<_>>();
        let listed = ids(svc.list_by_role(WaRole::Authority, 10).await.expect("list"));
        // the newest first; of two made at one time the greater id; one that is not active is not listed
        assert_eq!(listed, ["wa-c", "wa-b", "wa-d", "wa-a"]);
        let two = ids(svc.list_by_role(WaRole::Authority, 2).await.expect("list"));
        assert_eq!(two, ["wa-c", "wa-b"]);
        assert_eq!(
            ids(svc.list_by_role(WaRole::Observer, 10).await.expect("list")),
            ["wa-f"]
        );
        assert_eq!(
            ids(svc.list_by_role(WaRole::Root, 10).await.expect("list")),
            ["wa-g"]
        );
        assert!(svc.set_active("wa-c", false).await.expect("set"));
        let now = ids(svc.list_by_role(WaRole::Authority, 10).await.expect("list"));
        assert_eq!(now, ["wa-b", "wa-d", "wa-a"]);
    }

    pub(super) async fn activity_and_login_say_whether_a_row_was_there(p: &Place) {
        let svc = p.open().await.certificates();
        assert!(!svc.set_active("wa-none", false).await.expect("set"));
        assert!(!svc.update_last_login("wa-none", at(1)).await.expect("set"));
        svc.upsert_wa_cert(cert("wa-1", "kid-1"))
            .await
            .expect("kept");
        assert!(svc.set_active("wa-1", false).await.expect("set"));
        assert!(
            svc.set_active("wa-1", false).await.expect("set again"),
            "the same value still finds the row"
        );
        assert!(
            !svc.get_wa_cert("wa-1")
                .await
                .expect("read")
                .expect("there")
                .active
        );
        assert!(svc
            .update_last_login("wa-1", at(5_000_000_000_000_001))
            .await
            .expect("set"));
        let got = svc.get_wa_cert("wa-1").await.expect("read").expect("there");
        assert_eq!(got.last_login, Some(at(5_000_000_000_000_001)));
        assert!(!got.active, "a login does not touch it");
        assert_eq!(got.name, "WA wa-1");
    }

    pub(super) async fn certificates_are_there_after_a_reopen(p: &Place) {
        {
            let e = p.open().await;
            let svc = e.certificates();
            svc.upsert_wa_cert(cert("wa-1", "kid-1"))
                .await
                .expect("kept");
            let mut two = cert("wa-2", "kid-2");
            two.oauth_provider = Some("google".into());
            two.oauth_external_id = Some("ext".into());
            svc.upsert_wa_cert(two).await.expect("kept");
            assert!(svc.set_active("wa-1", false).await.expect("set"));
            assert!(svc.update_last_login("wa-2", at(77)).await.expect("set"));
        }
        let svc = p.open().await.certificates();
        let one = svc.get_wa_cert("wa-1").await.expect("read").expect("there");
        assert!(!one.active);
        let two = svc
            .get_by_oauth("google", "ext")
            .await
            .expect("read")
            .expect("there");
        assert_eq!((two.wa_id.as_str(), two.last_login), ("wa-2", Some(at(77))));
        assert_eq!(svc.get_by_kid("kid-2").await.expect("read"), Some(two));
        // the kid is still taken
        let refused = svc.upsert_wa_cert(cert("wa-3", "kid-1")).await;
        assert_eq!(kind_of(refused), "wa_cert_conflict");
    }

    /// Eight writers at once, one kid: one gets it.
    pub(super) async fn two_writers_do_not_both_take_a_kid(p: &Place) {
        let e = p.open().await;
        let mut tasks = vec![];
        for n in 0..8 {
            let svc = e.certificates();
            tasks.push(tokio::spawn(async move {
                svc.upsert_wa_cert(cert(&format!("wa-{n}"), "kid-race"))
                    .await
            }));
        }
        let (mut won, mut refused) = (vec![], 0);
        for (n, task) in tasks.into_iter().enumerate() {
            match task.await.expect("joined") {
                Ok(()) => won.push(n),
                Err(e) => {
                    assert_eq!(e.kind(), "wa_cert_conflict");
                    refused += 1;
                }
            }
        }
        assert_eq!((won.len(), refused), (1, 7));
        let held = e
            .certificates()
            .get_by_kid("kid-race")
            .await
            .expect("read")
            .expect("held");
        assert_eq!(held.wa_id, format!("wa-{}", won[0]));
        for n in (0..8).filter(|n| *n != won[0]) {
            let loser = e
                .certificates()
                .get_wa_cert(&format!("wa-{n}"))
                .await
                .expect("read");
            assert_eq!(loser, None, "a refused one is not kept");
        }
    }

    /// Where two certificates carry one OAuth pair, the one that came first is found. Postgres says nothing of the order.
    pub(super) async fn the_first_of_two_with_one_oauth_pair_is_found(p: &Place) {
        let svc = p.open().await.certificates();
        for id in ["wa-z", "wa-a", "wa-m"] {
            let mut c = cert(id, &format!("kid-{id}"));
            (c.oauth_provider, c.oauth_external_id) = (Some("google".into()), Some("same".into()));
            svc.upsert_wa_cert(c).await.expect("kept");
        }
        let first = svc
            .get_by_oauth("google", "same")
            .await
            .expect("read")
            .expect("found");
        assert_eq!(first.wa_id, "wa-z");
        // a later write of the first does not move it
        svc.set_active("wa-z", false).await.expect("set");
        let again = svc
            .get_by_oauth("google", "same")
            .await
            .expect("read")
            .expect("found");
        assert_eq!(again.wa_id, "wa-z");
    }
}

#[cfg(feature = "cirislens_service_token_revocation")]
mod tokens {
    use super::*;
    use ciris_persist::service_token_revocation::{
        RevokedServiceToken, ServiceTokenRevocationService as _,
    };

    fn revoked(hash: &str, by: &str, us: i64) -> RevokedServiceToken {
        RevokedServiceToken {
            token_hash: hash.into(),
            revoked_at: at(us),
            revoked_by: by.into(),
            reason: format!("reason of {by}"),
        }
    }

    fn token_kind(
        e: Result<impl std::fmt::Debug, ciris_persist::service_token_revocation::Error>,
    ) -> &'static str {
        e.expect_err("a refusal").kind()
    }

    pub(super) async fn a_revoked_token_is_found_and_the_first_record_stays(p: &Place) {
        let svc = p.open().await.service_token_revocations();
        assert_eq!(svc.list_revocations().await.expect("list"), vec![]);
        assert_eq!(svc.check_revocation("hash-1").await.expect("read"), None);
        let first = revoked("hash-1", "ops", 1_700_000_000_000_001);
        svc.record_revocation(first.clone()).await.expect("kept");
        svc.record_revocation(revoked("hash-1", "someone else", 1_800_000_000_000_000))
            .await
            .expect("the same token again is no error");
        assert_eq!(
            svc.check_revocation("hash-1").await.expect("read"),
            Some(first.clone())
        );
        let second = revoked("hash-2", "ops", 3);
        svc.record_revocation(second.clone()).await.expect("kept");
        let mut listed = svc.list_revocations().await.expect("list");
        listed.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
        assert_eq!(listed, vec![first, second]);
        assert_eq!(svc.check_revocation("hash-3").await.expect("read"), None);
    }

    pub(super) async fn a_revocation_with_a_word_missing_is_refused(p: &Place) {
        let svc = p.open().await.service_token_revocations();
        let mut blank = vec![];
        for n in 0..3 {
            let mut r = revoked("hash-1", "ops", 1);
            match n {
                0 => r.token_hash.clear(),
                1 => r.revoked_by.clear(),
                _ => r.reason.clear(),
            }
            blank.push(r);
        }
        for r in blank {
            assert_eq!(
                token_kind(svc.record_revocation(r).await),
                "service_token_revocation_invalid_argument"
            );
        }
        assert_eq!(
            token_kind(svc.check_revocation("").await),
            "service_token_revocation_invalid_argument"
        );
        assert_eq!(svc.list_revocations().await.expect("list"), vec![]);
    }

    pub(super) async fn revoked_tokens_are_there_after_a_reopen(p: &Place) {
        let first = revoked("hash-1", "ops", 1_700_000_000_000_001);
        {
            let svc = p.open().await.service_token_revocations();
            svc.record_revocation(first.clone()).await.expect("kept");
        }
        let svc = p.open().await.service_token_revocations();
        assert_eq!(
            svc.check_revocation("hash-1").await.expect("read"),
            Some(first.clone())
        );
        svc.record_revocation(revoked("hash-1", "other", 9))
            .await
            .expect("again");
        assert_eq!(svc.list_revocations().await.expect("list"), vec![first]);
    }
}

#[cfg(feature = "cirisgraph")]
mod graph_door {
    use super::*;
    use ciris_persist::graph::{
        EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService as _,
    };
    use serde_json::json;
    fn node(id: &str, version: i32, words: &str) -> GraphNode {
        GraphNode {
            node_id: id.into(),
            scope: GraphScope::Local,
            node_type: "user".into(),
            attributes: json!({"note": words}),
            version,
            updated_by: "test".into(),
            updated_at: at(1_700_000_000_000_000),
            created_at: at(1_700_000_000_000_000),
            signature: None,
            signing_key_id: None,
            signature_verified: false,
        }
    }

    pub(super) async fn the_graph_door_reads_and_writes(p: &Place) {
        let g = p.open().await.graph();
        assert_eq!(
            g.get_node("n1", GraphScope::Local).await.expect("read"),
            None
        );
        g.upsert_node(node("n1", 1, "one"), 0, false)
            .await
            .expect("kept");
        let got = g
            .get_node("n1", GraphScope::Local)
            .await
            .expect("read")
            .expect("there");
        assert_eq!((got.version, got.attributes), (1, json!({"note": "one"})));
        g.upsert_node(node("n1", 2, "two"), 1, false)
            .await
            .expect("kept again");
        let got = g
            .get_node("n1", GraphScope::Local)
            .await
            .expect("read")
            .expect("there");
        assert_eq!((got.version, got.attributes), (2, json!({"note": "two"})));
        // a write that expected another version is refused
        let stale = g.upsert_node(node("n1", 3, "three"), 1, false).await;
        assert_eq!(stale.expect_err("stale").kind(), "cirisgraph_conflict");
        let edge = GraphEdge {
            edge_id: "00000000-0000-0000-0000-0000000000e1".into(),
            source_node_id: "n1".into(),
            target_node_id: "n2".into(),
            scope: GraphScope::Local,
            relationship: "knows".into(),
            weight: None,
            attributes: json!({}),
            created_at: at(1_700_000_000_000_000),
        };
        g.upsert_edge(edge, false).await.expect("an edge");
        let out = g.get_edges_for_node("n1", GraphScope::Local, EdgeDirection::Outgoing, None);
        assert_eq!(out.await.expect("read").len(), 1);
        let inc = g.get_edges_for_node("n1", GraphScope::Local, EdgeDirection::Incoming, None);
        assert_eq!(inc.await.expect("read").len(), 0);
    }
}

#[cfg(feature = "cirisaudit")]
mod audit_door {
    use super::*;
    use ciris_persist::audit::{AuditFilter, AuditService as _};
    pub(super) async fn the_audit_door_asks_the_backend(p: &Place) {
        let e = p.open().await;
        let filter = AuditFilter {
            tenant_id: "tenant".into(),
            action_type: None,
            actor_id: None,
            subject_kind: None,
            subject_id: None,
            recorded_after: None,
            recorded_before: None,
        };
        let listed = e.audit_service().list_entries(filter, None, 10).await;
        if p.is_new_store() {
            let said = listed
                .expect_err("not written on the new store")
                .to_string();
            assert!(said.contains("not yet"), "{said}");
        } else {
            assert!(listed.expect("an empty page").items.is_empty());
            // a tenant with no entry yet starts at 1, after zeros
            let next = e
                .audit_service()
                .next_chain_position("tenant")
                .await
                .expect("a position");
            assert_eq!(next.next_sequence_number, 1);
            assert_eq!(next.prev_hash, [0u8; 32]);
        }
    }
}

mod plain {
    use super::*;
    use ciris_persist::federation::BlobStorage as _;
    use ciris_persist::maintenance::{MaintenanceService as _, RetentionPolicy};
    use ciris_persist::read::TraceFilter;
    use ciris_persist::scope::CallerScope;
    use ciris_persist::BackendDispatch;
    use erase_scene::typed_person;
    use file_scene::file;
    use sha2::Digest as _;
    pub(super) async fn the_maintenance_door_runs_the_upkeep(p: &Place) {
        let e = p.open().await;
        let m = e.maintenance();
        m.maintain().await.expect("the upkeep runs");
        let listed = m.list_retention().await;
        if p.is_new_store() {
            let said = listed
                .expect_err("not written on the new store")
                .to_string();
            assert!(said.contains("not yet"), "{said}");
        } else {
            assert!(listed.expect("a list").is_empty());
            let policy = || RetentionPolicy {
                min_keep_secs: 3600,
                time_column: "ts".into(),
                pressure_trigger_bytes: Some(2_000_000),
                pressure_target_bytes: Some(1_000_000),
                interval_secs: 60,
            };
            m.set_retention("kept_rows".into(), policy())
                .await
                .expect("set");
            let held = m.get_retention("kept_rows").await.expect("get");
            assert_eq!(held.expect("there").min_keep_secs, 3600);
            let all = m.list_retention().await.expect("a list");
            assert_eq!(all.len(), 1);
            assert_eq!(all[0].table_name, "kept_rows");
            assert_eq!(all[0].policy.interval_secs, 60);
        }
    }

    pub(super) async fn the_trace_doors_read_an_empty_store(p: &Place) {
        let e = p.open().await;
        let scope = || CallerScope::Unauthenticated;
        let count = e.count_traces(TraceFilter::default(), scope()).await;
        let page = e
            .list_trace_summaries(TraceFilter::default(), None, 10, scope())
            .await;
        let one = e.get_trace_summary("no-such-trace", scope()).await;
        if p.is_new_store() {
            // the three reads are not written on the new store: the door says so, as the trait does
            for said in [
                count.expect_err("not yet").to_string(),
                page.expect_err("not yet").to_string(),
                one.expect_err("not yet").to_string(),
            ] {
                assert!(said.contains("not yet"), "{said}");
            }
        } else {
            assert_eq!(count.expect("count"), 0);
            let page = page.expect("a page");
            assert!(page.items.is_empty() && page.next_cursor.is_none());
            assert!(one.expect("read").is_none());
        }
        let pages = [
            e.trace_events_page(0, 10, None).await,
            e.trace_events_page(0, 10, Some("agent")).await,
        ];
        for page in pages {
            if p.is_new_store() {
                // the new store keeps no trace rows at all: the door says so
                let said = page.expect_err("no trace rows").to_string();
                assert!(said.contains("keeps no trace rows"), "{said}");
            } else {
                assert!(page.expect("a page").is_empty());
            }
        }
    }

    fn trace_row(
        trace: &str,
        agent: &str,
        scope: &str,
        target: Option<&str>,
        minute: i64,
    ) -> ciris_persist::store::types::TraceEventRow {
        use ciris_persist::schema::{ReasoningEventType, TraceLevel};
        use ciris_persist::store::VerificationSource;
        ciris_persist::store::types::TraceEventRow {
            trace_id: trace.to_owned(),
            thought_id: format!("th-{trace}"),
            task_id: None,
            step_point: None,
            event_type: ReasoningEventType::ActionResult,
            attempt_index: 0,
            ts: "2026-04-30T00:00:00Z".parse::<DateTime<Utc>>().unwrap()
                + chrono::Duration::minutes(minute),
            agent_name: None,
            agent_id_hash: agent.to_owned(),
            cognitive_state: None,
            trace_level: TraceLevel::Generic,
            payload: serde_json::Map::new(),
            cost_llm_calls: None,
            cost_tokens: None,
            cost_usd: None,
            signature: "c2ln".to_owned(),
            signing_key_id: "k1".to_owned(),
            signature_verified: true,
            verification_source: VerificationSource::Persist,
            schema_version: "2.7.0".to_owned(),
            pii_scrubbed: false,
            agent_role: None,
            agent_template: None,
            deployment_domain: None,
            deployment_type: None,
            deployment_region: None,
            deployment_trust_mode: None,
            original_content_hash: None,
            scrub_key_id: None,
            scrub_timestamp: None,
            admitted_at: None,
            scrub_ner_ran: None,
            scrub_applied_trace_level: None,
            scrub_model_digest: None,
            cohort_scope: scope.to_owned(),
            cohort_target_id: target.map(str::to_owned),
            signature_ml_dsa_65: None,
            pubkey_ml_dsa_65: None,
            pqc_key_id: None,
        }
    }

    /// Ten traces of two agents and two scopes, and the reads that must keep what they are asked: the scope, the filter,
    /// the cursor and the limit. A store that keeps no trace rows takes none at the put, and the test ends there.
    pub(super) async fn the_trace_reads_keep_scope_filter_cursor_and_limit(p: &Place) {
        use ciris_persist::store::Backend as _;
        let e = p.open().await;
        let mut rows = vec![];
        for n in 1..=5 {
            rows.push(trace_row(
                &format!("a-{n}"),
                "agent-a",
                "federation",
                None,
                n,
            ));
        }
        for n in 1..=3 {
            rows.push(trace_row(
                &format!("b-{n}"),
                "agent-b",
                "federation",
                None,
                10 + n,
            ));
        }
        for n in 1..=2 {
            rows.push(trace_row(
                &format!("s-{n}"),
                "agent-a",
                "self",
                Some("owner-key"),
                20 + n,
            ));
        }
        let put = match e.backend() {
            BackendDispatch::Sqlite(b) => b.insert_trace_events_batch(&rows).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => b.insert_trace_events_batch(&rows).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.insert_trace_events_batch(&rows).await,
        };
        if p.is_new_store() {
            // the new store keeps no trace rows yet: a put takes none. When it does, this test is the one to widen.
            assert_eq!(put.expect("a put").inserted, 0);
            return;
        }
        assert_eq!(put.expect("put").inserted, 10);

        let key = "owner-key".to_owned();
        let owner = CallerScope::Authenticated {
            admission: ciris_persist::scope::build_caller_admission(&e, &key)
                .await
                .expect("admission"),
        };
        let by_agent = |a: &str| TraceFilter {
            agent_id_hash: Some(a.to_owned()),
            ..TraceFilter::default()
        };
        let count = |f: TraceFilter, s: CallerScope| {
            let e = &e;
            async move { e.count_traces(f, s).await.expect("count") }
        };
        // the scope: a stranger sees the commons only, the owner sees its own as well
        assert_eq!(
            count(TraceFilter::default(), CallerScope::Unauthenticated).await,
            8
        );
        assert_eq!(count(TraceFilter::default(), owner.clone()).await, 10);
        // the filter
        assert_eq!(
            count(by_agent("agent-a"), CallerScope::Unauthenticated).await,
            5
        );
        assert_eq!(
            count(by_agent("agent-b"), CallerScope::Unauthenticated).await,
            3
        );
        assert_eq!(count(by_agent("agent-a"), owner.clone()).await, 7);
        // one trace, by its id, through the scope
        let one = |id: &'static str, s: CallerScope| {
            let e = &e;
            async move { e.get_trace_summary(id, s).await.expect("read") }
        };
        assert!(one("s-1", CallerScope::Unauthenticated).await.is_none());
        assert!(one("s-1", owner.clone()).await.is_some());
        assert!(one("a-1", CallerScope::Unauthenticated).await.is_some());
        // the pages: newest first, the limit kept, the cursor taken on
        let mut seen = vec![];
        let (mut cursor, mut sizes) = (None, vec![]);
        // a store that ignores the cursor never ends: the walk is cut at six pages
        for _ in 0..6 {
            let page = e
                .list_trace_summaries(
                    TraceFilter::default(),
                    cursor,
                    3,
                    CallerScope::Unauthenticated,
                )
                .await
                .expect("a page");
            sizes.push(page.items.len());
            seen.extend(page.items.iter().map(|i| i.trace_id.clone()));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert!(cursor.is_none(), "the last page has no cursor");
        assert_eq!(sizes, vec![3, 3, 2]);
        assert_eq!(
            seen,
            ["b-3", "b-2", "b-1", "a-5", "a-4", "a-3", "a-2", "a-1"]
        );
        let all = e
            .list_trace_summaries(by_agent("agent-a"), None, 100, owner.clone())
            .await
            .expect("a page");
        let ids: Vec<&str> = all.items.iter().map(|i| i.trace_id.as_str()).collect();
        assert_eq!(ids, ["s-2", "s-1", "a-5", "a-4", "a-3", "a-2", "a-1"]);
        // the events: in the order they came, the limit and the agent kept, and the scope is not asked
        let mut after = 0;
        let mut sizes = vec![];
        loop {
            let page = e.trace_events_page(after, 4, None).await.expect("a page");
            let Some(last) = page.last() else { break };
            assert!(page.iter().all(|(id, _)| *id > after));
            after = last.0;
            sizes.push(page.len());
        }
        assert_eq!(sizes, vec![4, 4, 2]);
        let b = e
            .trace_events_page(0, 100, Some("agent-b"))
            .await
            .expect("a page");
        assert_eq!(b.len(), 3);
        assert!(b.iter().all(|(_, r)| r.agent_id_hash == "agent-b"));
    }

    pub(super) async fn the_content_keys_are_made_once_and_stay(p: &Place) {
        let first = p
            .open()
            .await
            .content_encryption_pubkeys()
            .await
            .expect("made");
        // a 32-byte key and a 1184-byte key, as base64
        assert_eq!(
            (first.x25519_base64.len(), first.ml_kem_768_base64.len()),
            (44, 1580)
        );
        let e = p.open().await;
        assert_eq!(
            e.content_encryption_pubkeys().await.expect("read"),
            first,
            "the keys of a reopened node"
        );
        assert_eq!(e.content_encryption_pubkeys().await.expect("read"), first);
    }

    pub(super) async fn the_node_key_is_told_to_the_backend(p: &Place) {
        let e = p.open().await;
        e.set_node_key_id("node-key-one");
        assert_eq!(
            e.federation_directory().node_key_id().as_deref(),
            Some("node-key-one")
        );
        e.set_node_key_id("node-key-two");
        assert_eq!(
            e.federation_directory().node_key_id().as_deref(),
            Some("node-key-two")
        );
    }

    /// The count of uses of a blob, where the backend keeps one.
    pub(super) async fn uses_of(p: &Place, sha: &[u8; 32]) -> Option<i64> {
        match p.kind {
            "sqlite" => {
                let path = p.dir.path().join("node.db");
                let conn = rusqlite::Connection::open(path).expect("the file");
                let ask = "SELECT access_count FROM federation_blobs WHERE sha256 = ?1";
                Some(
                    conn.query_row(ask, [sha.to_vec()], |r| r.get(0))
                        .expect("a row"),
                )
            }
            #[cfg(feature = "postgres")]
            "postgres" => {
                let (mut client, conn) = tokio_postgres::connect(&p.dsn, tokio_postgres::NoTls)
                    .await
                    .expect("connect");
                tokio::spawn(conn);
                let _ = &mut client;
                let ask =
                    "SELECT access_count::int8 FROM cirislens.federation_blobs WHERE sha256 = $1";
                let row = client
                    .query_one(ask, &[&sha.to_vec()])
                    .await
                    .expect("a row");
                Some(row.get(0))
            }
            // the new store keeps no count of uses
            _ => None,
        }
    }

    pub(super) async fn cohort_of(e: &Engine, sha: &[u8; 32]) -> Option<String> {
        match e.backend() {
            BackendDispatch::Sqlite(b) => b.blob_cohort_scope(sha).await.expect("read"),
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => b.blob_cohort_scope(sha).await.expect("read"),
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.blob_cohort_scope(sha).await.expect("read"),
        }
    }

    pub(super) async fn a_look_at_bytes_marks_none_as_used(p: &Place) {
        let a = person(7, &p.dsn).await;
        let bytes: Vec<u8> = (0..20_000u32).map(|n| (n % 251) as u8).collect();
        let f = file(&a, &bytes, false).await;
        for st in &f.known {
            a.engine
                .put_edition2_statement(st, None)
                .await
                .expect("held");
        }
        a.engine.put_file_bytes(&f.id, &bytes).await.expect("bytes");
        let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let before = uses_of(p, &sha).await;
        let held = a
            .engine
            .has_blobs(&[sha, [0; 32], sha])
            .await
            .expect("look");
        assert_eq!(held, [true, false, true]);
        assert_eq!(uses_of(p, &sha).await, before, "a look marks none as used");
        // the same look of the store's `has_blob` does mark it, where a count is kept
        let marked = match a.engine.backend() {
            BackendDispatch::Sqlite(b) => b.has_blob(&sha).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => b.has_blob(&sha).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.has_blob(&sha).await,
        };
        assert!(marked.expect("read"));
        if let Some(n) = before {
            assert_eq!(uses_of(p, &sha).await, Some(n + 1), "this one is a use");
        }
        // and the cohort of a blob is asked without a mark too
        assert!(cohort_of(&a.engine, &sha).await.is_some());
        assert_eq!(cohort_of(&a.engine, &[0; 32]).await, None);
        assert_eq!(uses_of(p, &sha).await, before.map(|n| n + 1));
    }

    pub(super) async fn keys_are_listed_by_their_identity_type(p: &Place) {
        let e = p.open().await;
        let mut users = vec![];
        for seed in [31u8, 32, 33, 35, 36, 37] {
            let who = typed_person(seed, "sqlite::memory:", "user").await;
            e.put_edition2_statement(&who.record, None)
                .await
                .expect("held");
            users.push(who.pen.iss.clone());
        }
        let agent = typed_person(34, "sqlite::memory:", "agent").await;
        e.put_edition2_statement(&agent.record, None)
            .await
            .expect("held");
        let dir = e.federation_directory();
        let listed = dir.list_keys_by_identity_type("user").await.expect("list");
        let ids: Vec<&str> = listed.iter().map(|k| k.key_id.as_str()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        // SQLite and the new store order the bytes of the ids; Postgres orders them by the collation of its database
        if p.kind != "postgres" {
            assert_eq!(ids, sorted, "in the order of the key ids");
        }
        assert_eq!(ids.len(), 6);
        assert!(listed.iter().all(|k| k.identity_type == "user"));
        let agents = dir.list_keys_by_identity_type("agent").await.expect("list");
        assert_eq!(agents.len(), 1);
        assert!(dir
            .list_keys_by_identity_type("nobody")
            .await
            .expect("list")
            .is_empty());
    }
}

/// Each scene of a group, once on each backend that is built. `$group` is the module that has the scenes.
macro_rules! scenes {
    ($group:ident: $($name:ident,)*) => {
        #[cfg(not(feature = "ceg-under-test"))]
        mod on_sqlite {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                let p = super::super::Place::sqlite();
                super::super::$group::$name(&p).await;
                p.done().await;
            })*
        }
        #[cfg(feature = "ceg")]
        mod on_the_new_store {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                let p = super::super::Place::new_store();
                super::super::$group::$name(&p).await;
                p.done().await;
            })*
        }
        #[cfg(all(feature = "postgres", not(feature = "ceg-under-test")))]
        mod on_postgres {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                let Some(p) = super::super::Place::postgres().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                super::super::$group::$name(&p).await;
                p.done().await;
            })*
        }
    };
}

#[cfg(feature = "cirislens_wa_cert")]
mod certificates_on {
    scenes! { certificates:
        a_certificate_comes_back_whole,
        an_upsert_keeps_when_it_was_made,
        a_kid_belongs_to_one_certificate,
        the_parent_has_to_be_there,
        an_empty_word_is_refused,
        a_role_is_listed_newest_first,
        activity_and_login_say_whether_a_row_was_there,
        certificates_are_there_after_a_reopen,
        two_writers_do_not_both_take_a_kid,
    }
}

#[cfg(feature = "cirislens_service_token_revocation")]
mod tokens_on {
    scenes! { tokens:
        a_revoked_token_is_found_and_the_first_record_stays,
        a_revocation_with_a_word_missing_is_refused,
        revoked_tokens_are_there_after_a_reopen,
    }
}

#[cfg(feature = "cirisgraph")]
mod graph_on {
    scenes! { graph_door: the_graph_door_reads_and_writes, }
}

#[cfg(feature = "cirisaudit")]
mod audit_on {
    scenes! { audit_door: the_audit_door_asks_the_backend, }
}

mod plain_on {
    scenes! { plain:
        the_maintenance_door_runs_the_upkeep,
        the_trace_doors_read_an_empty_store,
        the_trace_reads_keep_scope_filter_cursor_and_limit,
        the_content_keys_are_made_once_and_stay,
        the_node_key_is_told_to_the_backend,
        a_look_at_bytes_marks_none_as_used,
        keys_are_listed_by_their_identity_type,
    }
}

// Where two certificates carry one OAuth pair, the order is SQLite's and the new store's (Postgres says nothing of it):
// not in the lists above.
#[cfg(all(feature = "cirislens_wa_cert", not(feature = "ceg-under-test")))]
#[tokio::test(flavor = "multi_thread")]
async fn first_oauth_pair_on_sqlite() {
    let p = Place::sqlite();
    certificates::the_first_of_two_with_one_oauth_pair_is_found(&p).await;
    p.done().await;
}

#[cfg(all(feature = "cirislens_wa_cert", feature = "ceg"))]
#[tokio::test(flavor = "multi_thread")]
async fn first_oauth_pair_on_the_new_store() {
    let p = Place::new_store();
    certificates::the_first_of_two_with_one_oauth_pair_is_found(&p).await;
    p.done().await;
}
