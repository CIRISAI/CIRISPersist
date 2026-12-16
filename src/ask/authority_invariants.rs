//! Which keys [`super::authority::speaks_for`] answers for a row whose own
//! past names no list: the answer is read from the lists held beside it. Both
//! backends; postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#[macro_use]
#[path = "../../tests/common/unread_world.rs"]
mod uw;

use super::authority::{speaks_for, Speaks};
use crate::ask::produce::{claim_withdraw, device_grant, BindingScope, DeviceGrant, Pen};
use crate::ask::rows::decode_statement;
use crate::federation::edition2::names::RowId;
use crate::present::PRow;
use uw::{person, put, roster_world, sign, Person, RosterWorld};

/// Copy the key records and the first add of `from` into `to`.
async fn carry_list(from: &RosterWorld, to: &RosterWorld) {
    let dir = from.a.engine.federation_directory();
    let record = |st: &[u8]| RowId::of_statement(st).expect("row id");
    for id in [
        record(&from.a.record),
        record(&from.b_record),
        from.d1_add,
        record(&from.d2_record),
        from.prop,
    ] {
        for st in dir.edition2_voices(&id).await.expect("voices") {
            put(&to.a.engine, &st, "a carried row").await;
        }
    }
}

/// What is answered for a withdrawal by `who`, signing as `w`'s person, that
/// names its target and nothing else; and the withdrawal's row id.
async fn ask(w: &RosterWorld, target: &[u8], who: &Person) -> (Speaks, RowId) {
    let pen = Pen {
        kid: who.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    let d = claim_withdraw(&pen, target, None, 5_000).expect("withdraw draft");
    let st = sign(who, &d).await;
    let row = PRow::from_voices(&[decode_statement(&st).expect("decodes")], &[None])
        .expect("the row is presented");
    let v = row.voices[0].clone();
    let dir = w.a.engine.federation_directory();
    let got = speaks_for(dir.as_ref(), &row, &v.key, &v.iss, &[])
        .await
        .expect("read");
    (got, row.id)
}

async fn the_lists_held_beside_the_row(dsn: &str) {
    let w = roster_world(dsn).await;
    let x = roster_world("sqlite::memory:").await;
    carry_list(&x, &w).await;
    let z = person("sqlite::memory:").await;
    put(&w.a.engine, &z.record, "Z's record").await;
    let head = RowId::of_statement(&w.a.record).expect("row id");
    let d = device_grant(
        &w.a.pen,
        &DeviceGrant {
            delegate: &z.pen.iss,
            scope: &["message_io"],
            purpose: Some("the lists held beside the row"),
            valid_from_ms: None,
            valid_until_ms: 4_000_000_000_000,
            at: BindingScope::SelfScope,
            head: Some(&head.0),
            asserted_at_ms: 4_000,
        },
    )
    .expect("grant draft");
    let target = sign(&w.a, &d).await;
    put(&w.a.engine, &target, "A's grant").await;

    let (got, _) = ask(&w, &target, &w.a).await;
    assert_eq!(got, Speaks::Yes, "the person's own first key");
    // With the next kernel release this one is `Yes`.
    let (got, row) = ask(&w, &target, &w.b).await;
    assert_eq!(
        got,
        Speaks::NotYet { waits_on: row },
        "in this person's list"
    );
    let (got, _) = ask(&w, &target, &x.b).await;
    assert_eq!(got, Speaks::No, "in another person's list only");
    let (got, row) = ask(&w, &target, &z).await;
    assert_eq!(got, Speaks::NotYet { waits_on: row }, "in no list");
}

both!(
    sqlite_the_lists_held_beside_the_row_answer,
    postgres_the_lists_held_beside_the_row_answer,
    the_lists_held_beside_the_row
);
