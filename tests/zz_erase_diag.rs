//! A diagnostic that fails on purpose (probe it with `-f expect=fail`) so its
//! report shows in the log: how a withdrawal that waited on a person's record
//! reads before and after the record arrives.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::rows::{self, Loaded};
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

fn name_of<E: std::fmt::Debug>(l: &Result<Loaded, E>) -> String {
    match l {
        Ok(Loaded::Row(r)) => format!("Row({})", r.row_type),
        Ok(Loaded::Absent) => "Absent".into(),
        Ok(Loaded::NotPresentable { error, .. }) => format!("NotPresentable({error:?})"),
        Ok(Loaded::Unproven { .. }) => "Unproven".into(),
        Ok(_) => "another variant".into(),
        Err(e) => format!("error {e:?}"),
    }
}

async fn stage(
    label: &str,
    (a, d, x): (&Person, &Person, &Person),
    chat: &RowId,
    out: &mut Vec<String>,
) {
    let dir = x.engine.federation_directory();
    let ids = rows::select(dir.as_ref(), &RowSelector::Targeting).await;
    out.push(format!("[{label}] Targeting lists {ids:?}"));
    for id in ids.unwrap_or_default() {
        let l = rows::load_row(dir.as_ref(), &id).await;
        out.push(format!(
            "[{label}]   {} loads as {}",
            hex::encode(id.0),
            name_of(&l)
        ));
    }
    let t = rows::load_row(dir.as_ref(), chat).await;
    out.push(format!("[{label}] the target loads as {}", name_of(&t)));
    if let Ok(Loaded::Row(p)) = t {
        let w = withdrawn_held(dir.as_ref(), &p).await;
        let w = match &w {
            Ok(Ok(Some(_))) => "withdrawn".to_string(),
            Ok(Ok(None)) => "not withdrawn".to_string(),
            Ok(Err(wait)) => format!("waiting for {:?}", wait.0),
            Err(e) => format!("error {e:?}"),
        };
        out.push(format!("[{label}] withdrawn_held says {w}"));
    }
    let b = x.engine.sqlite_backend().expect("sqlite");
    let node = x.engine.local_derived_key_id().await.unwrap_or_default();
    let cut = ciris_persist::ask::disclosures::cut_if_withdrawn(
        b.as_ref(),
        chat,
        &node,
        chrono::Utc::now(),
    )
    .await;
    out.push(format!("[{label}] cut_if_withdrawn says {cut:?}"));
    for (n, p) in [("a", a), ("d", d), ("x", x)] {
        let pk = ciris_persist::ask::seats::person_of_key(dir.as_ref(), &p.pen.iss).await;
        let rec = rows::load_row(dir.as_ref(), &RowId::of_statement(&p.record).unwrap()).await;
        out.push(format!(
            "[{label}]   {n} = {}: person_of_key {pk:?}; its own record loads as {}",
            p.pen.iss,
            name_of(&rec)
        ));
    }
    out.push(format!(
        "[{label}] withdrawal_sweep read {:?}",
        x.engine.withdrawal_sweep().await
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zz_show_the_waiting_withdrawal() {
    let m = "sqlite::memory:";
    let a = person(0xE1, m).await;
    let d = person(0xE2, m).await;
    let x = person(0xE3, m).await;
    let a_record = RowId::of_statement(&a.record).unwrap().0;
    add_device_at(&x.engine, &a, &d, 600, true, Some(a_record)).await;
    let (fa, chat, head, _) = chat_in_room(&d, &d, "DIAG-MARK", 7).await;
    let w = withdraw_chat(&d, &chat, &head).await;
    let mut out = Vec::new();
    for (st, step) in [(&fa, "founding"), (&chat, "row"), (&w, "withdrawal")] {
        out.push(format!(
            "put {step}: {:?}",
            x.engine.put_edition2_statement(st, None).await.map(|_| ())
        ));
    }
    let chat_id = RowId::of_statement(&chat).unwrap();
    stage("before the record", (&a, &d, &x), &chat_id, &mut out).await;
    out.push(format!(
        "put the person's record: {:?}",
        x.engine
            .put_edition2_statement(&a.record, None)
            .await
            .map(|_| ())
    ));
    stage("after the record", (&a, &d, &x), &chat_id, &mut out).await;
    panic!("DIAG REPORT\n{}", out.join("\n"));
}
