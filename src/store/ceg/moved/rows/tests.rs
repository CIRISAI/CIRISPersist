use super::super::both::{
    an_old_store, columns_without_a_fact, facts_of, moved, set, takes_a_default_for,
};
use super::*;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory as _;
use crate::store::moving::facts::Given;
use crate::store::sqlite::SqliteBackend;

/// Lines of the three tables in a store that is there. What they name need not be held.
pub(in crate::store::ceg) fn fill(old: &SqliteBackend) {
    set(old, "PRAGMA foreign_keys = OFF", &[]);
    let row = |n: u8| vec![n; 32].into();
    for (sql, values) in [
        (
            "INSERT INTO local_blob_received VALUES (?1, ?2)",
            [row(1), row(8)],
        ),
        (
            "INSERT INTO local_blob_received VALUES (?1, ?2)",
            [row(1), row(7)],
        ),
        (
            "INSERT INTO local_blob_received VALUES (?1, ?2)",
            [row(2), row(7)],
        ),
        (
            "INSERT INTO local_voice_proofs VALUES (?1, ?2)",
            [row(4), "the rules".to_owned().into()],
        ),
        (
            "INSERT INTO local_voice_proofs VALUES (?1, ?2)",
            [row(5), "older rules".to_owned().into()],
        ),
    ] {
        assert_eq!(set(old, sql, &values), 1);
    }
    set(
        old,
        "INSERT INTO local_root_edges_carried VALUES (?1)",
        &[row(6)],
    );
}

/// What the three tables say is said by the new store, and nothing of what they do not say.
#[tokio::test]
async fn the_moved_facts_answer_as_sqlite() {
    let (old, given) = (an_old_store().await, Given::default());
    fill(&old);
    assert_eq!(facts_of(&old, TABLES, &given).len(), 3 + 2 + 1);
    let new = moved(&old, TABLES, &given).await;
    for n in 0..9 {
        let (was, is) = (
            old.blob_received_under(&[n; 32]).await.unwrap(),
            new.blob_received_under(&[n; 32]).await.unwrap(),
        );
        assert_eq!(was, is, "{n}");
    }
    let all: Vec<RowId> = (0..9).map(|n| RowId([n; 32])).collect();
    assert_eq!(
        old.root_edges_carried(&all).await.unwrap(),
        new.root_edges_carried(&all).await.unwrap()
    );
    for rules in ["the rules", "older rules", "others"] {
        let (was, is) = (old.voice_proofs(rules).await, new.voice_proofs(rules).await);
        assert_eq!(was.unwrap(), is.unwrap(), "{rules}");
    }
    for table in [
        "local_blob_received",
        "local_root_edges_carried",
        "local_voice_proofs",
    ] {
        assert!(
            columns_without_a_fact(&old, table, TABLES, &given).is_empty(),
            "{table}"
        );
        assert!(
            takes_a_default_for(&old, table, TABLES, &given).is_empty(),
            "{table}"
        );
    }
}
