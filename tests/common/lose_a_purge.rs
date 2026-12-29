//! What a store looks like that lost the records of a purge, on SQLite and on the CEG store: they are taken away below
//! every door (CIRISPersist#1389, `design/ceg-store/step2/ERASE.md`, "What a lost tombstone undoes").
use ciris_persist::{BackendDispatch, Engine};

/// The tombstones of this notice are gone, and its header too if `header`. The rows' statements stay as they are.
pub async fn lose_a_purge(node: &Engine, notice: &str, header: bool) {
    let dir = node.federation_directory();
    let before = dir.purge_tombstones_of(notice).await.expect("tombstones");
    assert!(!before.is_empty(), "there is something to lose");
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
