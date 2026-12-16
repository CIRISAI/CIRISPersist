//! A person's and a node's readings stand on what their own rosters and
//! bindings say (`ask::seats`): every row is made by a producer, signed by a
//! person's own key and put through the statement door; every answer is the
//! crate's. Where no producer states a shape (a row without its head, an
//! answer under another `iss`), the row is drafted from a producer's draft
//! with its members edited and signed with the same helper.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::audience::owned_nodes;
use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::produce::{
    evict_device, further_voice, occurrence, owner_binding_for, Addressed, BindingScope, Eviction,
    GrantPlacement, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::person_keys;
use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::row_ref;
use std::collections::BTreeSet;
use uw::*;

fn keys(ps: &[&Person]) -> BTreeSet<String> {
    ps.iter().map(|p| p.pen.iss.clone()).collect()
}

async fn read(w: &RosterWorld) -> BTreeSet<String> {
    let dir = w.a.engine.federation_directory();
    person_keys(dir.as_ref(), &w.a.pen.iss)
        .await
        .expect("the person reads")
}

// ----------------------------------------------------------------- y

async fn owner_readings(e: &ciris_persist::Engine, owner: &str, node: &str) -> (String, String) {
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let owned = owned_nodes(dir, &owner.to_owned()).await;
    let of = owner_of(dir, node).await;
    assert!(owned.is_ok(), "the owner's nodes read: {owned:?}");
    assert!(of.is_ok(), "the node's owner reads: {of:?}");
    (format!("{owned:?}"), format!("{of:?}"))
}

async fn owner_contact_record_body(dsn: &str) {
    let o = person(dsn).await;
    let n = person(dsn).await;
    let c = person(dsn).await;
    let x = person(dsn).await;
    let store = n.engine.clone();
    for (p, step) in [
        (&o, "step 1: the owner's record"),
        (&n, "step 2: the node's record"),
        (&c, "step 3: the contact's record"),
        (&x, "step 4: X's own record"),
    ] {
        put(&store, &p.record, step).await;
    }
    assert_proven(&store, &x.record, "X's own record").await;
    let d = owner_binding_for(
        &o.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact: &c.pen.iss,
            contact_code: None,
        }),
        500,
    )
    .expect("step 5: the addressed binding drafts");
    let own = sign(&o, &d).await;
    let node = sign(&n, &further_voice(&own, &n.pen).unwrap()).await;
    put(&store, &own, "step 6: the owner's binding").await;
    put(&store, &node, "step 7: the node's voice").await;
    let before = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    let contact_record = RowId::of_statement(&c.record).unwrap();
    let held = sign(
        &x,
        &ciris_persist::ask::moderation::window_held(&x.pen, &at_self(), &contact_record.0, T0)
            .unwrap(),
    )
    .await;
    put(
        &store,
        &held,
        "step 8: X's window over the contact's record",
    )
    .await;
    assert_eq!(
        owner_readings(&store, &o.pen.iss, &n.pen.iss).await,
        before,
        "a window row over a contact's record is no part of the node's owner reading"
    );
}

// ---------------------------------------------------------------- gg

/// An `objection:raised` row answering `ev`, signed by `signer` under `pen`
/// (no producer states a vote under another `iss`).
async fn answer_under(w: &RosterWorld, signer: &Person, pen: &Pen, ev: &RowId, at: u64) -> Vec<u8> {
    let dim = "objection:raised:v1";
    let members = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(dim)),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("cohort"), t("self")),
        (t("cohort_key_id"), t(&w.a.pen.iss)),
        (t("refs"), sorted_map(vec![(t("answers"), row_ref(&ev.0))])),
    ];
    let d = draft_row(
        &pen.kid,
        &pen.iss,
        &pen.iss,
        "scores",
        &family_of_dimension(dim).expect("family"),
        &sorted_map(members),
    )
    .expect("the answer drafts");
    sign(signer, &d).await
}

/// P with D1 and D2 seated (D1's assent), and P's eviction of D2 held.
async fn eviction_world(dsn: &str) -> (RosterWorld, RowId) {
    let w = roster_world(dsn).await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let yes_id = put(&w.a.engine, &yes, "step 1: D1 seats D2").await;
    assert_eq!(read(&w).await, keys(&[&w.a, &w.b, &w.d2]), "D2 is seated");
    let at = u64::try_from(now_ms()).unwrap() + 5_000;
    let evict = sign(
        &w.a,
        &evict_device(
            &w.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.a.pen.iss,
                occurrence_key_id: &w.d2.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &w.prop.0,
                further_heads: &[],
                cites: &[RowId::of_statement(&w.a.record).unwrap().0, yes_id.0],
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    let ev = put(&w.a.engine, &evict, "step 2: P's eviction of D2").await;
    (w, ev)
}

async fn land(w: &RosterWorld, ev: &RowId) {
    let assent = w.vote(&w.b, VoteState::Assent, ev).await;
    put(
        &w.a.engine,
        &assent,
        "step 3: D1's assent lands the eviction",
    )
    .await;
    assert_eq!(
        read(w).await,
        keys(&[&w.a, &w.b]),
        "the eviction has landed"
    );
}

fn person_form(w: &RosterWorld) -> Pen {
    Pen {
        kid: w.d2.pen.kid,
        iss: w.a.pen.iss.clone(),
    }
}

/// The removed key answers the eviction of itself, signed as the person.
async fn removed_key_answers_person_form_body(dsn: &str) {
    let (w, ev) = eviction_world(dsn).await;
    assert_proven(&w.a.engine, &w.d2_record, "D2's own record").await;
    land(&w, &ev).await;
    let at = u64::try_from(now_ms()).unwrap() + 10_000;
    let st = answer_under(&w, &w.d2, &person_form(&w), &ev, at).await;
    let out = door(&w.a.engine, &st).await;
    assert!(
        out.is_ok(),
        "step 4: the door keeps the removed key's answer: {out:?}"
    );
    assert!(
        person_keys(w.a.engine.federation_directory().as_ref(), &w.a.pen.iss)
            .await
            .is_ok(),
        "the person reads with the removed key's answer held"
    );
}

/// The same answer under the key's own `iss`.
async fn removed_key_answers_key_form_body(dsn: &str) {
    let (w, ev) = eviction_world(dsn).await;
    land(&w, &ev).await;
    let at = u64::try_from(now_ms()).unwrap() + 10_000;
    let st = answer_under(&w, &w.d2, &w.d2.pen, &ev, at).await;
    let out = door(&w.a.engine, &st).await;
    assert!(
        out.is_ok(),
        "step 4: the door keeps the removed key's answer: {out:?}"
    );
    assert!(
        person_keys(w.a.engine.federation_directory().as_ref(), &w.a.pen.iss)
            .await
            .is_ok(),
        "the person reads with the removed key's answer held"
    );
}

/// BELIEVED, not verified: the late answer undoes the removal (Kernel).
async fn removed_key_answer_undoes_body(dsn: &str) {
    let (w, ev) = eviction_world(dsn).await;
    land(&w, &ev).await;
    let at = u64::try_from(now_ms()).unwrap() + 10_000;
    let st = answer_under(&w, &w.d2, &person_form(&w), &ev, at).await;
    put(&w.a.engine, &st, "step 4: the removed key's answer").await;
    assert_eq!(
        read(&w).await,
        keys(&[&w.a, &w.b, &w.d2]),
        "the removed key's answer to the proposal that removed it undoes the removal"
    );
}

/// The answer before the landing, as the person.
async fn removed_key_answers_before_landing_body(dsn: &str) {
    let (w, ev) = eviction_world(dsn).await;
    let at = u64::try_from(now_ms()).unwrap() + 10_000;
    let st = answer_under(&w, &w.d2, &person_form(&w), &ev, at).await;
    let out = door(&w.a.engine, &st).await;
    assert!(
        out.is_ok(),
        "step 3: the door keeps the answer before the landing: {out:?}"
    );
    let assent = w.vote(&w.b, VoteState::Assent, &ev).await;
    put(&w.a.engine, &assent, "step 4: D1's assent").await;
    assert!(
        person_keys(w.a.engine.federation_directory().as_ref(), &w.a.pen.iss)
            .await
            .is_ok(),
        "the person reads with the answer held"
    );
}

// ------------------------------------------------------------ dd, ee

async fn headless_rows_of_a_seated_key_body(dsn: &str) {
    let w = world(dsn).await;
    assert_proven(w.engine(), &w.rb.record, "the seated key's own record").await;
    assert_proven(w.engine(), &w.x.record, "the named key's own record").await;
    let before = w.both().await;
    let rb_record = RowId::of_statement(&w.rb.record).unwrap();
    // The seated key's occurrence of X, then the same row with no head.
    let add = occurrence(&w.rb.pen, &add_at(&w.rb, &rb_record, &w.x, 2_000)).unwrap();
    let headless = redraft(
        &w.rb.pen,
        &add,
        &w.x.pen.iss,
        "scores",
        ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        |m| without_ref(m, "head"),
    );
    let st = sign(&w.rb, &headless).await;
    w.put(&st, "step 1: the seated key's occurrence with no head")
        .await;
    assert_eq!(
        w.both().await,
        before,
        "an occurrence with no head concludes nothing and stops no reading"
    );
    let ev = evict_device(
        &w.rb.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.rb.pen.iss,
            occurrence_key_id: &w.x.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 3_000,
            effective_at_ms: 3_000,
            head: &rb_record.0,
            further_heads: &[],
            cites: &[rb_record.0],
            trusted_through: &[],
            asserted_at_ms: 3_000,
        },
    )
    .unwrap();
    let headless = redraft(
        &w.rb.pen,
        &ev,
        &w.x.pen.iss,
        "scores",
        &ciris_verify_core::namespace_match::family_id("identity:occurrence_revocation"),
        |m| without_ref(m, "head"),
    );
    let st = sign(&w.rb, &headless).await;
    w.put(&st, "step 2: the seated key's revocation with no head")
        .await;
    assert_eq!(
        w.both().await,
        before,
        "an occurrence revocation with no head concludes nothing and stops no reading"
    );
}

async fn first_device_without_head_body(dsn: &str) {
    // A person's first device is its own key: the self pair, one statement.
    let q = person(dsn).await;
    put(&q.engine, &q.record, "step 1: the person's record").await;
    assert_proven(&q.engine, &q.record, "the person's record").await;
    let dir = q.engine.federation_directory();
    let before = person_keys(dir.as_ref(), &q.pen.iss)
        .await
        .expect("step 2: the person reads");
    assert!(before.contains(&q.pen.iss));
    let head = RowId::of_statement(&q.record).unwrap();
    let mut o = add_at(&q, &head, &q, 2_000);
    o.kind = OccurrenceKind::SelfRoute;
    let d = occurrence(&q.pen, &o).expect("step 3: the pair drafts");
    let headless = redraft(
        &q.pen,
        &d,
        &q.pen.iss,
        "scores",
        ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        |m| without_ref(m, "head"),
    );
    let st = sign(&q, &headless).await;
    put(&q.engine, &st, "step 4: the first device with no head").await;
    assert_eq!(
        person_keys(dir.as_ref(), &q.pen.iss)
            .await
            .expect("the person reads with the first device held"),
        before,
        "a person's first device with no head reads as before"
    );
}

both!(
    sqlite_a_window_over_a_contacts_record_is_no_part_of_the_nodes_owner_reading,
    postgres_a_window_over_a_contacts_record_is_no_part_of_the_nodes_owner_reading,
    owner_contact_record_body
);
both!(
    sqlite_the_removed_keys_answer_signed_as_the_person_is_kept,
    postgres_the_removed_keys_answer_signed_as_the_person_is_kept,
    removed_key_answers_person_form_body
);
both!(
    sqlite_the_removed_keys_answer_signed_under_its_own_iss_is_kept,
    postgres_the_removed_keys_answer_signed_under_its_own_iss_is_kept,
    removed_key_answers_key_form_body
);
both!(
    sqlite_the_removed_keys_answer_to_its_own_removal_undoes_it,
    postgres_the_removed_keys_answer_to_its_own_removal_undoes_it,
    removed_key_answer_undoes_body
);
both!(
    sqlite_the_removed_keys_answer_before_the_landing_is_kept,
    postgres_the_removed_keys_answer_before_the_landing_is_kept,
    removed_key_answers_before_landing_body
);
both!(
    sqlite_an_occurrence_and_a_revocation_with_no_head_stop_no_reading,
    postgres_an_occurrence_and_a_revocation_with_no_head_stop_no_reading,
    headless_rows_of_a_seated_key_body
);
both!(
    sqlite_a_persons_first_device_with_no_head_reads_as_before,
    postgres_a_persons_first_device_with_no_head_reads_as_before,
    first_device_without_head_body
);
