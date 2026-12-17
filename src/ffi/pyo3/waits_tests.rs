//! CIRISPersist#1319 -- a reading that waits for a row reaches Python as
//! `ciris_persist.Waiting` (retryable), never as a `RuntimeError`.

use super::federation_err_to_py;
use pyo3::prelude::*;

#[test]
fn a_reading_that_waits_raises_waiting() {
    Python::initialize();
    let waits = [
        crate::ask::wait_error::federation_error(
            crate::ask::seats::AskError::Waiting {
                lacks: vec![crate::federation::edition2::names::RowId([3; 32])],
                not_presentable: Vec::new(),
            },
            "ask:age_signer",
            "age_self_declared",
        ),
        crate::federation::Error::PurgeRefused {
            token: crate::federation::steward_purge::token::CONTENT_UNBOUND,
            body: serde_json::json!({"retryable": true}),
        },
        crate::federation::Error::PurgeRefused {
            token: crate::federation::steward_purge::token::COUNT_WAITING,
            body: serde_json::json!({"retryable": true}),
        },
    ];
    for e in waits {
        let kind = e.kind();
        let err = federation_err_to_py(e);
        Python::attach(|py| {
            assert!(err.is_instance_of::<super::Waiting>(py), "{kind}: {err}");
            let v = err.value(py);
            assert_eq!(
                v.getattr("kind").unwrap().extract::<String>().unwrap(),
                kind
            );
            assert!(v.getattr("retryable").unwrap().extract::<bool>().unwrap());
        });
    }
    // A failed read is no wait.
    let backend = crate::ask::wait_error::federation_error(
        crate::ask::seats::AskError::NoRoom,
        "ask:age_signer",
        "age_self_declared",
    );
    let err = federation_err_to_py(backend);
    Python::attach(|py| assert!(!err.is_instance_of::<super::Waiting>(py)));
}
