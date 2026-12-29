//! What a store looks like that lost the records of a purge, on SQLite and on the CEG store: they are taken away below
//! every door (CIRISPersist#1389, `design/ceg-store/step2/ERASE.md`, "What a lost tombstone undoes").
use ciris_persist::{BackendDispatch, Engine};

/// The tombstones of this notice are gone, and its header too if `header`. The rows' statements stay as they are.
pub async fn lose_a_purge(node: &Engine, notice: &str, header: bool) {
    let dir = node.federation_directory();
    // a person's word about their own copy is a header without tombstones
    let held = dir.purge_execution(notice).await.expect("read").is_some();
    assert!(held, "there is something to lose");
    match node.backend() {
        BackendDispatch::Sqlite(b) => {
            let conn = b.conn_handle();
            let sql = conn.lock();
            sql.execute(
                "DELETE FROM purge_tombstones WHERE notice_id = ?1",
                [notice],
            )
            .expect("delete");
            if header {
                sql.execute(
                    "DELETE FROM purge_executions WHERE notice_id = ?1",
                    [notice],
                )
                .expect("delete");
            }
        }
        #[cfg(feature = "ceg-under-test")]
        BackendDispatch::Ceg(b) => b.lose_a_purge(notice, header).await.expect("lost"),
        #[allow(unreachable_patterns)]
        _ => panic!("no such store here"),
    }
    let after = dir.purge_tombstones_of(notice).await.expect("tombstones");
    let held = dir.purge_execution(notice).await.expect("read").is_some();
    assert_eq!((after.len(), held), (0, !header));
}

/// What the CEG store says of this notice among the purges to look at: the trouble, the remedy and the basis. SQLite has
/// no such read, and there this is `None`.
#[allow(dead_code)] // not every test that has this file asks
#[cfg_attr(not(feature = "ceg-under-test"), allow(unused_variables))]
pub async fn trouble_of(node: &Engine, notice: &str) -> Option<String> {
    match node.backend() {
        #[cfg(feature = "ceg-under-test")]
        BackendDispatch::Ceg(b) => {
            let all = b.purges_to_look_at().await.expect("read");
            let mut of_it = all.iter().filter(|p| hex::encode(p.notice) == notice);
            let said = of_it.next().map(|p| {
                let basis = p.legal_basis.as_deref().unwrap_or("?");
                format!("{:?}, {:?}, {basis}", p.trouble, p.remedy)
            });
            assert!(of_it.next().is_none(), "one line for each notice");
            Some(said.unwrap_or_else(|| "none".to_owned()))
        }
        _ => None,
    }
}

/// [`trouble_of`] has to say this, on the store that has it.
#[allow(dead_code)]
pub async fn trouble_is(node: &Engine, notice: &str, what: &str) {
    if let Some(said) = trouble_of(node, notice).await {
        assert_eq!(said, what);
    }
}
