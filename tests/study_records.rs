//! v63.3.0 — every vendored real study record (`tests/vectors/study`) is one
//! the vendored `ciris/study/0` schema and the record's own rules take.

use ciris_persist::schema::study::{check_record, StudyType};

#[test]
fn every_vendored_study_record_is_taken() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/study");
    let mut n = 0;
    let mut kinds = std::collections::BTreeSet::new();
    for e in std::fs::read_dir(&dir).expect("the vectors") {
        let p = e.expect("entry").path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let b = std::fs::read(&p).expect("read");
        let r = check_record(&b).unwrap_or_else(|e| panic!("{}: {e:?}", p.display()));
        kinds.insert(format!("{:?}", r.kind));
        n += 1;
    }
    assert_eq!(n, 20, "the vendored records");
    for k in [
        StudyType::Statement,
        StudyType::Comparison,
        StudyType::Link,
        StudyType::Use,
    ] {
        assert!(
            kinds.contains(&format!("{k:?}")),
            "no {k:?} among {kinds:?}"
        );
    }
}
