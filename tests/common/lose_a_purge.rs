//! What a store looks like that lost the records of a purge, on SQLite and on the CEG store: they are taken away below
//! every door (CIRISPersist#1389, `design/ceg-store/step2/ERASE.md`, "What a lost tombstone undoes").
use ciris_persist::{BackendDispatch, Engine};

/// The tombstones of this notice are gone, and its header too if `header`. The rows' statements stay as they are.
#[allow(dead_code)]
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

/// One byte of this notice's header goes bad in the CEG store's files, so that it cannot be read any more. `false`: another
/// store, where nothing is done.
#[allow(dead_code)]
#[cfg_attr(not(feature = "ceg-under-test"), allow(unused_variables))]
pub async fn damage_the_header(node: &Engine, notice: &str) -> bool {
    match node.backend() {
        #[cfg(feature = "ceg-under-test")]
        BackendDispatch::Ceg(b) => {
            // so a header begins, and no tombstone does
            let text = format!("\"notice_id\":\"{notice}\",\"selection_digest\"");
            let mut hurt = 0;
            for entry in std::fs::read_dir(b.for_tests().folder()).expect("the store") {
                let path = entry.expect("entry").path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if !name.starts_with("own-0") {
                    continue;
                }
                let mut bytes = std::fs::read(&path).expect("read");
                let all = bytes.windows(text.len()).enumerate();
                let all: Vec<usize> = all
                    .filter(|(_, w)| *w == text.as_bytes())
                    .map(|(at, _)| at)
                    .collect();
                let file = std::fs::OpenOptions::new().write(true).open(&path);
                let file = file.expect("open");
                for at in &all {
                    bytes[at + 20] ^= 1;
                    let byte = &bytes[at + 20..at + 21];
                    std::os::unix::fs::FileExt::write_all_at(&file, byte, *at as u64 + 20)
                        .expect("write");
                }
                hurt += all.len();
            }
            assert!(hurt > 0, "there is a header");
            true
        }
        _ => false,
    }
}
