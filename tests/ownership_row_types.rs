//! The ownership family takes the row types of its verbs (`delegates_to`,
//! `supersedes`, `withdraws`) at the door, and no other; one test per row type.
//! A `supersedes` (replace) is still refused by Verify's owner-binding shape
//! rule (`malformed:refs`). A
//! refused row leaves the next row to be kept, and a row of another type
//! already stored is read as it was. Runs on sqlite; postgres when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    claim_withdraw, device_grant, owner_binding, BindingScope, DeviceGrant, Pen,
};
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_statement, key_record_draft, Draft,
};
use ciris_persist::federation::edition2::emit::{refs_target, with_member};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str) -> Person {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ownership-types").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ownership-types-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ownership-types".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

struct Scene {
    owner: Person,
    node: Person,
    store: Engine,
    draft: Draft,
    binding: Vec<u8>,
    family: String,
}

async fn scene(dsn: &str) -> Scene {
    let owner = person(dsn).await;
    let node = person(dsn).await;
    let store = node.engine.clone();
    for p in [&owner, &node] {
        store
            .put_edition2_statement(&p.record, None)
            .await
            .expect("a key record");
    }
    let draft = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let binding = owner.engine.sign_draft(&draft).await.expect("sign");
    let (family, _) = family_of_statement(&binding).expect("family");
    Scene {
        owner,
        node,
        store,
        draft,
        binding,
        family,
    }
}

const REFUSAL: &str = "in the ownership family";

/// A row of `row_type` over the binding's own payload, signed by the owner.
async fn other(s: &Scene, row_type: &str, with_target: bool) -> Vec<u8> {
    let payload = ciris_verify_core::cde::decode(&s.draft.payload).expect("payload");
    let payload = if with_target {
        let id = RowId::of_statement(&s.binding).expect("row id");
        with_member(payload, "refs", refs_target(&id.0)).expect("refs.target")
    } else {
        payload
    };
    let d = draft_row(
        &s.owner.pen.kid,
        &s.owner.pen.iss,
        &s.node.pen.iss,
        row_type,
        &s.family,
        &payload,
    )
    .expect("draft");
    s.owner.engine.sign_draft(&d).await.expect("sign")
}

/// The row is refused for its type, and the next row is still kept.
async fn refused(s: &Scene, st: &[u8], what: &str) {
    let err = s
        .store
        .put_edition2_statement(st, None)
        .await
        .expect_err(what);
    assert!(format!("{err:?}").contains(REFUSAL), "{what}: {err:?}");
    s.store
        .put_edition2_statement(&s.binding, None)
        .await
        .expect("the next row is kept");
}

async fn delegates_to_a_binding(dsn: &str) {
    let s = scene(dsn).await;
    s.store
        .put_edition2_statement(&s.binding, None)
        .await
        .expect("a binding is kept");
}

async fn delegates_to_a_device_grant(dsn: &str) {
    let s = scene(dsn).await;
    let d = device_grant(
        &s.owner.pen,
        &DeviceGrant {
            delegate: &s.node.pen.iss,
            scope: &["message_io"],
            purpose: Some("a device"),
            valid_from_ms: None,
            valid_until_ms: 4_000_000_000_000,
            at: BindingScope::SelfScope,
            head: None,
            asserted_at_ms: 600,
        },
    )
    .expect("grant");
    let st = s.owner.engine.sign_draft(&d).await.expect("sign");
    s.store
        .put_edition2_statement(&st, None)
        .await
        .expect("a device grant is kept");
}

async fn withdraws(dsn: &str) {
    let s = scene(dsn).await;
    s.store
        .put_edition2_statement(&s.binding, None)
        .await
        .expect("binding");
    let d = claim_withdraw(&s.owner.pen, &s.binding, None, 900).expect("draft");
    let st = s.owner.engine.sign_draft(&d).await.expect("sign");
    s.store
        .put_edition2_statement(&st, None)
        .await
        .expect("a withdrawal is kept");
}

async fn scores(dsn: &str) {
    let s = scene(dsn).await;
    refused(&s, &other(&s, "scores", false).await, "scores").await;
}

/// `replace` is a verb of the family model, but Verify's shape rule for an
/// owner binding (`check_owner_binding`) refuses any `refs` on an ownership row
/// that is no `on_behalf_of` row, and `refs.target` there, so a `supersedes`
/// naming the binding it replaces is refused today as `malformed:refs`. It is
/// Verify's shape rule, not ours, and no producer of ours writes such a row.
/// The same holds for a `delegates_to` that carries `refs.target`.
async fn supersedes_is_refused_by_the_shape_rule(dsn: &str) {
    let s = scene(dsn).await;
    s.store
        .put_edition2_statement(&s.binding, None)
        .await
        .expect("binding");
    for row_type in ["supersedes", "delegates_to"] {
        let st = other(&s, row_type, true).await;
        let err = s
            .store
            .put_edition2_statement(&st, None)
            .await
            .expect_err(row_type);
        assert!(
            format!("{err:?}").contains("malformed:refs"),
            "{row_type} with refs.target: {err:?}"
        );
    }
    s.store
        .put_edition2_statement(&s.binding, None)
        .await
        .expect("the next row is kept");
}

/// Persist holds no bulk statement door: a host feeds rows one by one through
/// the replicated door. A refusal there is that row's alone: the rows before
/// and after it are kept.
async fn a_refused_row_between_two_kept(dsn: &str) {
    let s = scene(dsn).await;
    let feed = ciris_persist::federation::edition2::accord_rescan::FeedPosition {
        plane: "statements".into(),
        peer: "a-peer".into(),
        position: "1".into(),
    };
    let first = s.binding.clone();
    let middle = other(&s, "scores", false).await;
    let d = claim_withdraw(&s.owner.pen, &s.binding, None, 900).expect("draft");
    let last = s.owner.engine.sign_draft(&d).await.expect("sign");
    let mut kept = 0;
    let mut refused = 0;
    for st in [&first, &middle, &last] {
        let id = RowId::of_statement(st).expect("row id");
        match s
            .store
            .apply_replicated_statement_at_feed(st, &id.0, &feed)
            .await
        {
            Ok(_) => kept += 1,
            Err(_) => refused += 1,
        }
    }
    assert_eq!((kept, refused), (2, 1), "only the middle row is refused");
}

/// The row types follow the family model's verbs, not a list of their own.
async fn the_types_are_the_verbs(_dsn: &str) {
    let fam = ciris_verify_core::namespace_match::family_id(
        "ownership:{relation}:{target_kind}:{version}",
    );
    let got = ciris_persist::federation::namespace::family_table::row_types_allowed(&fam)
        .expect("the table carries the family");
    assert_eq!(got, ["delegates_to", "supersedes", "withdraws"]);
}

async fn recants(dsn: &str) {
    let s = scene(dsn).await;
    s.store
        .put_edition2_statement(&s.binding, None)
        .await
        .expect("binding");
    let d = claim_withdraw(&s.owner.pen, &s.binding, None, 900).expect("draft");
    let payload = ciris_verify_core::cde::decode(&d.payload).expect("payload");
    let r = draft_row(
        &s.owner.pen.kid,
        &s.owner.pen.iss,
        &s.node.pen.iss,
        "recants",
        &s.family,
        &payload,
    )
    .expect("draft");
    let st = s.owner.engine.sign_draft(&r).await.expect("sign");
    refused(&s, &st, "recants").await;
}

/// A row of another type stored before the rule is read as it was: a
/// `scores` in the ownership family is read as a binding is.
async fn a_stored_scores_row_is_read(dsn: &str) {
    let s = scene(dsn).await;
    let st = other(&s, "scores", false).await;
    let dir = s.store.federation_directory();
    let concluded = ciris_persist::ask::concluded::SeatsConcluded::new(dir.as_dyn_directory());
    ciris_persist::ask::admit::admit(dir.as_ref(), &st, None, &concluded, 1_000_000)
        .await
        .expect("stored as an earlier version stored it");
    // A `scores` in the ownership family is read as an owner binding
    // (`present::row::is_owner_binding`): with the owner's statement alone it
    // reads exactly as the owner's own binding does before the node signs.
    s.store
        .put_edition2_statement(&s.binding, None)
        .await
        .expect("binding");
    let kind = |l: ciris_persist::ask::rows::Loaded| match l {
        ciris_persist::ask::rows::Loaded::Row(_) => "row".to_owned(),
        ciris_persist::ask::rows::Loaded::NotPresentable { error, .. } => format!("{error:?}"),
        other => format!("{other:?}"),
    };
    let id = RowId::of_statement(&st).expect("row id");
    let scores = kind(
        ciris_persist::ask::rows::load_row(dir.as_ref(), &id)
            .await
            .expect("read"),
    );
    let binding = kind(
        ciris_persist::ask::rows::load_row(
            dir.as_ref(),
            &RowId::of_statement(&s.binding).expect("row id"),
        )
        .await
        .expect("read"),
    );
    assert_eq!(scores, binding, "a stored scores row reads as a binding");
}

macro_rules! both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn $sq() {
            $body("sqlite::memory:").await;
        }

        #[cfg(feature = "postgres")]
        #[tokio::test(flavor = "multi_thread")]
        async fn $pg() {
            let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            $body(&dsn).await;
            fresh_pg::drop_pg(&base, &name).await;
        }
    };
}

both!(
    sqlite_delegates_to_a_binding_is_kept,
    postgres_delegates_to_a_binding_is_kept,
    delegates_to_a_binding
);
both!(
    sqlite_delegates_to_a_device_grant_is_kept,
    postgres_delegates_to_a_device_grant_is_kept,
    delegates_to_a_device_grant
);
both!(
    sqlite_withdraws_is_kept,
    postgres_withdraws_is_kept,
    withdraws
);
both!(sqlite_scores_is_refused, postgres_scores_is_refused, scores);
both!(
    sqlite_supersedes_is_refused_by_the_shape_rule,
    postgres_supersedes_is_refused_by_the_shape_rule,
    supersedes_is_refused_by_the_shape_rule
);
both!(
    sqlite_a_refused_row_between_two_kept,
    postgres_a_refused_row_between_two_kept,
    a_refused_row_between_two_kept
);
both!(
    sqlite_the_row_types_are_the_verbs,
    postgres_the_row_types_are_the_verbs,
    the_types_are_the_verbs
);
both!(
    sqlite_recants_is_refused,
    postgres_recants_is_refused,
    recants
);
both!(
    sqlite_a_stored_scores_row_is_read,
    postgres_a_stored_scores_row_is_read,
    a_stored_scores_row_is_read
);
