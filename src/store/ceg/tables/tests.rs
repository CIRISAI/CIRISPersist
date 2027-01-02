//! The common layer by itself, over a kind of record that no service has.
use super::*;
use crate::store::ceg::CegBackend;

const ROWS: Space = 900;
const LISTS: Space = 901;

/// Notes: each in the list of its owner, the newest first.
const NOTES: Table = Table {
    name: "notes",
    rows: ROWS,
    lists: LISTS,
    keyed_by: KeyedBy::Texts(&["id"]),
    places: |row| match row.text_opt("owner") {
        Ok(Some(owner)) => vec![[
            &[1][..],
            &named(&[owner.as_bytes()]),
            &down(row.int_opt("at").ok().flatten().unwrap_or(0)),
        ]
        .concat()],
        _ => vec![],
    },
};
/// Lines, each with the number that the store gives it.
const LINES: Table = Table {
    name: "lines",
    rows: 902,
    lists: 903,
    keyed_by: KeyedBy::Number("n"),
    places: |_| vec![],
};

fn note(id: &str, owner: Option<&str>, at: i64) -> Row {
    let mut row = Row::default();
    row.set("id", id).set("owner", owner).set("at", at);
    row
}

fn of(owner: &str) -> Vec<u8> {
    [&[1][..], &named(&[owner.as_bytes()])].concat()
}

fn ids(store: &CegStore, owner: &str) -> Vec<String> {
    let mut ids = vec![];
    let list = of(owner);
    let all = NOTES.each_in(store, &list, &list, &mut |row| {
        ids.push(row.text("id").unwrap().to_owned());
        Ok(true)
    });
    all.unwrap();
    ids
}

fn write(store: &CegStore, rows: &[Row]) {
    let mut batch = Batch::default();
    for row in rows {
        NOTES.put(store, &mut batch, row).unwrap();
    }
    batch.write(store).unwrap();
}

/// Run this on the store of a backend in memory.
async fn on_a_store(work: impl FnOnce(&CegStore) + Send + 'static) {
    let backend = CegBackend::open_in_memory().await.unwrap();
    let done = backend.store("a test", move |store| {
        work(store);
        Ok::<_, super::super::Failed<crate::store::Error>>(())
    });
    done.await.unwrap();
}

#[tokio::test]
async fn a_record_stands_in_its_lists_and_leaves_them() {
    on_a_store(|store| {
        write(
            store,
            &[
                note("a", Some("x"), 5),
                note("b", Some("x"), 9),
                note("c", Some("y"), 7),
                note("d", None, 1),
            ],
        );
        assert_eq!(
            (ids(store, "x"), ids(store, "y")),
            (vec!["b".into(), "a".into()], vec!["c".into()])
        );
        assert_eq!(
            (
                NOTES.count(store).unwrap(),
                NOTES.count_in(store, &of("x")).unwrap()
            ),
            (4, 2)
        );
        // it goes to another list and to another place in it, and nothing of the old one stays
        write(store, &[note("a", Some("y"), 8)]);
        assert_eq!(
            (ids(store, "x"), ids(store, "y")),
            (vec!["b".into()], vec!["a".into(), "c".into()])
        );
        let mut batch = Batch::default();
        assert!(NOTES.delete(store, &mut batch, &NOTES.at(&["a"])).unwrap());
        assert!(!NOTES
            .delete(store, &mut batch, &NOTES.at(&["nobody"]))
            .unwrap());
        batch.write(store).unwrap();
        assert_eq!(ids(store, "y"), ["c"]);
        assert_eq!(NOTES.get(store, &NOTES.at(&["a"])).unwrap(), None);
        assert_eq!(under(store, LISTS, &[]).unwrap().len(), 2);
    })
    .await;
}

/// More than one page of facts, from a place in the middle on, and no further than `each` says.
#[tokio::test]
async fn a_long_list_is_read_in_its_order_and_from_any_place() {
    on_a_store(|store| {
        let many: Vec<_> = (0..700)
            .map(|i| note(&format!("n{i:03}"), Some("x"), i))
            .collect();
        many.chunks(100).for_each(|some| write(store, some));
        write(store, &[note("other", Some("y"), 3)]);
        let all = ids(store, "x");
        let sorted: Vec<_> = (0..700).rev().map(|i| format!("n{i:03}")).collect();
        assert_eq!(all, sorted);
        let (list, mut some) = (of("x"), vec![]);
        let from = [&list[..], &down(300)].concat();
        let read = NOTES.each_in(store, &list, &from, &mut |row| {
            some.push(row.int("at").unwrap());
            Ok(some.len() < 3)
        });
        read.unwrap();
        assert_eq!(some, [300, 299, 298]);
        assert_eq!(
            NOTES
                .first_in(store, &list)
                .unwrap()
                .unwrap()
                .int("at")
                .unwrap(),
            699
        );
    })
    .await;
}

/// Records of one moment come together, so that whoever needs the order of their texts can sort them.
#[tokio::test]
async fn records_of_one_moment_come_as_a_group() {
    on_a_store(|store| {
        let rows: Vec<_> = [("a", 1), ("b", 2), ("c", 2), ("d", 2), ("e", 3)]
            .map(|(id, at)| note(id, Some("x"), at))
            .into();
        write(store, &rows);
        let (list, mut groups) = (of("x"), vec![]);
        let read = NOTES.each_group_in(store, &list, &list, &mut |group| {
            let mut ids: Vec<_> = group
                .iter()
                .map(|r| r.text("id").unwrap().to_owned())
                .collect();
            ids.sort();
            groups.push(ids.concat());
            Ok(groups.len() < 2)
        });
        read.unwrap();
        assert_eq!(groups, ["e", "bcd"]);
    })
    .await;
}

#[tokio::test]
async fn the_next_number_is_behind_the_highest() {
    on_a_store(|store| {
        assert_eq!(LINES.next_number(store).unwrap(), 1);
        for n in [1, 2, 7, 300_000_000_000] {
            let (mut batch, mut row) = (Batch::default(), Row::default());
            row.set("n", n);
            LINES.put(store, &mut batch, &row).unwrap();
            batch.write(store).unwrap();
            assert_eq!(LINES.next_number(store).unwrap(), n + 1);
        }
        let mut batch = Batch::default();
        assert!(LINES
            .delete(store, &mut batch, &LINES.at_number(300_000_000_000))
            .unwrap());
        batch.write(store).unwrap();
        assert_eq!(LINES.next_number(store).unwrap(), 8);
        // in the order of their numbers
        let mut all = vec![];
        let read = LINES.each(store, &LINES.at_number(2), &mut |row| {
            all.push(row.int("n").unwrap());
            Ok(true)
        });
        read.unwrap();
        assert_eq!(all, [2, 7]);
    })
    .await;
}

/// What the facts of a record are in an empty store is what `put` writes there.
#[tokio::test]
async fn the_facts_of_a_record_are_those_that_are_written() {
    on_a_store(|store| {
        let row = note("a", Some("x"), 5);
        write(store, std::slice::from_ref(&row));
        for (space, key, value) in NOTES.facts_of(&row).unwrap() {
            assert_eq!(
                store.fact(space, &key).unwrap().as_deref(),
                Some(&value[..])
            );
        }
        assert_eq!(
            under(store, ROWS, &[]).unwrap().len() + under(store, LISTS, &[]).unwrap().len(),
            2
        );
    })
    .await;
}

#[test]
fn a_column_that_is_something_else_is_an_error_that_names_it() {
    let mut row = note("a", None, 5);
    row.set("x", 1.5)
        .set("b", vec![1_u8, 2])
        .set("flag", true)
        .set("when", "2027-01-01T00:00:00Z")
        .set("json", "{\"k\":1}");
    assert_eq!(
        (
            row.text("id").unwrap(),
            row.text_opt("owner").unwrap(),
            row.int("at").unwrap()
        ),
        ("a", None, 5)
    );
    assert!(row.flag("flag").unwrap() && (row.real("x").unwrap() - 1.5).abs() < f64::EPSILON);
    assert_eq!(
        (
            row.bytes("b").unwrap(),
            row.time("when").unwrap().timestamp()
        ),
        (&[1, 2][..], 1_798_761_600)
    );
    assert_eq!(
        row.json_opt("json").unwrap(),
        Some(serde_json::json!({"k": 1}))
    );
    for said in [
        row.text("at").unwrap_err().0,
        row.int("id").unwrap_err().0,
        row.text("owner").unwrap_err().0,
        row.time("id").unwrap_err().0,
    ] {
        assert!(
            ["at", "id", "owner"].iter().any(|c| said.contains(c)) && !said.contains("2027"),
            "{said}"
        );
    }
    // NULL is no cell, and NaN is NULL, as on SQLite
    row.set("x", f64::NAN).set("id", None::<String>);
    assert_eq!((row.cell("x"), row.cell("id")), (None, None));
}

type Done<T> = Result<T, super::super::Failed<crate::store::Error>>;

/// The list of 600 notes, as a read has it.
fn all(store: &CegStore, each: &dyn Fn(usize)) -> Done<Vec<(i64, String)>> {
    let (list, mut all) = (of("x"), vec![]);
    NOTES.each_in(store, &list, &list, &mut |row| {
        all.push((row.int("at").unwrap(), row.text("id").unwrap().to_owned()));
        each(all.len());
        Ok(true)
    })?;
    Ok(all)
}

/// All of them once, the newest first.
fn is_whole(all: &[(i64, String)]) -> bool {
    let ids: std::collections::BTreeSet<_> = all.iter().map(|(_, id)| id).collect();
    ids.len() == 600 && all.len() == 600 && all.windows(2).all(|two| two[0].0 > two[1].0)
}

async fn with_600() -> CegBackend {
    let backend = CegBackend::open_in_memory().await.unwrap();
    let begun = backend.store("a test", |store| {
        let notes: Vec<_> = (0..600)
            .map(|n| note(&n.to_string(), Some("x"), n))
            .collect();
        write(store, &notes);
        Done::Ok(())
    });
    begun.await.unwrap();
    backend
}

/// While a list is read its last record moves to its first place. The read by itself lacks it; a listing is done once more.
#[tokio::test]
async fn a_listing_lacks_no_record_that_moves_meanwhile() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    for listing in [false, true] {
        let backend = with_600().await;
        let passes = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = passes.clone();
        let work = move |store: &CegStore| {
            let pass = seen.fetch_add(1, SeqCst);
            all(store, &|n| {
                if (pass, n) == (0, 10) {
                    write(store, &[note("0", Some("x"), 1_000)]);
                }
            })
        };
        let all = match listing {
            false => backend.store("a test", work).await,
            true => backend.listing("a test", work).await,
        };
        let all = all.unwrap();
        assert_eq!(
            (is_whole(&all), all.len()),
            (listing, 599 + usize::from(listing))
        );
        assert_eq!(passes.load(SeqCst), 1 + usize::from(listing));
    }
}

/// The same with a writer that never stops: a change can be under way when the read begins.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_beside_a_writer_is_whole() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let backend = std::sync::Arc::new(with_600().await);
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let writer = tokio::spawn({
        let (backend, stop) = (backend.clone(), stop.clone());
        async move {
            let mut at = 1_000;
            while !stop.load(SeqCst) {
                let moved = backend.statements("a test", move |s| {
                    let _alone = s.lock();
                    write(s.store, &[note(&(at % 600).to_string(), Some("x"), at)]);
                    Done::Ok(())
                });
                moved.await.unwrap();
                at += 1;
            }
            at - 1_000
        }
    });
    for _ in 0..150 {
        let all = backend.listing("a test", |store| all(store, &|_| ())).await;
        assert!(is_whole(&all.unwrap()));
    }
    stop.store(true, SeqCst);
    assert!(writer.await.unwrap() > 20, "nobody wrote beside the lists");
}

/// A record that cannot be read is the error of a list, also where it is asked whether there is one. A list that serves the rest says so, and each answer is counted.
#[tokio::test]
async fn a_list_passes_over_nothing_unless_it_says_so() {
    on_a_store(|store| {
        write(store, &[note("a", Some("x"), 1), note("b", Some("x"), 2)]);
        let mut batch = Batch::default();
        batch.put(ROWS, NOTES.at(&["b"]), b"no record".to_vec());
        batch.write(store).unwrap();
        let list = of("x");
        let invalid =
            |said: Kept<()>| assert!(matches!(said, Err(StoreError::Invalid(_))), "{said:?}");
        invalid(NOTES.each_in(store, &list, &list, &mut |_| Ok(true)));
        invalid(NOTES.each_group_in(store, &list, &list, &mut |_| Ok(true)));
        invalid(NOTES.each(store, &[], &mut |_| Ok(true)));
        invalid(NOTES.first_in(store, &list).map(drop));
        assert!(!store.absence().is_damaged(ROWS, &NOTES.at(&["b"])));
        let (mut one, mut groups) = (vec![], vec![]);
        let serving = NOTES.serving("list_by_role");
        let each = serving.each_in(store, &list, &list, &mut |row| {
            one.push(row.text("id").unwrap().to_owned());
            Ok(true)
        });
        each.unwrap();
        let each = serving.each_group_in(store, &list, &list, &mut |group| {
            groups.push(group.len());
            Ok(true)
        });
        each.unwrap();
        assert_eq!((one, groups), (vec!["a".to_owned()], vec![1]));
        assert!(store.absence().is_damaged(ROWS, &NOTES.at(&["b"])));
        assert_eq!(store.absence().given("list_by_role"), 2);
    })
    .await;
}

/// Facts that are gone leave no place without a record and no record without its place, and a record that cannot be read keeps its places.
#[tokio::test]
async fn lists_are_put_right_after_a_loss() {
    on_a_store(|store| {
        let notes = ["a", "b", "c", "d"].map(|id| note(id, Some("x"), 1));
        write(store, &notes);
        assert_eq!(put_right(store, &[&NOTES]).unwrap(), 0, "nothing was lost");
        let place = |id: &str, at: i64| [&of("x")[..], &down(at), &NOTES.at(&[id])].concat();
        let mut batch = Batch::default();
        // the record of a, the place of b, the record of c that cannot be read, and for d a place that it had before
        batch.delete(ROWS, NOTES.at(&["a"]));
        batch.delete(LISTS, place("b", 1));
        batch.put(ROWS, NOTES.at(&["c"]), b"no record".to_vec());
        batch.put(LISTS, place("d", 9), vec![]);
        // and the table's own number, which is no place
        batch.put(LISTS, vec![4], b"a number".to_vec());
        batch.write(store).unwrap();
        assert_eq!(put_right(store, &[&NOTES]).unwrap(), 3);
        let mut left = store.facts(LISTS, &[], 100).unwrap();
        left.sort();
        let mut wanted = vec![vec![4], place("b", 1), place("c", 1), place("d", 1)];
        wanted.sort();
        assert_eq!(left, wanted);
        assert_eq!(put_right(store, &[&NOTES]).unwrap(), 0);
    })
    .await;
}

/// After a loss a node starts also where the disk gives an error for a record, or takes no write. Nothing of that record goes, and the next start does the rest.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_bad_disk_keeps_no_store_from_being_put_right_later() {
    let folder = tempfile::tempdir().unwrap();
    let at = folder.path().to_owned();
    let backend = CegBackend::open(&at).await.unwrap();
    let done = backend.store("a test", move |store| {
        write(store, &["a", "b"].map(|id| note(id, Some("x"), 1)));
        let place = |id: &str| [&of("x")[..], &down(1), &NOTES.at(&[id])].concat();
        let left = || store.facts(LISTS, &[], 100).unwrap();
        let both = left();
        let mut batch = Batch::default();
        batch.delete(LISTS, place("b"));
        batch.write(store).unwrap();
        // the disk takes nothing
        store.is_full(true);
        assert_eq!(put_right(store, &[&NOTES]).unwrap(), 0);
        assert_eq!(left(), [place("a")]);
        store.is_full(false);
        // it does not give a, the first that is read: b comes back, and the place of a stays
        crate::store::ceg::watched::cannot_read(&at, ROWS, 1);
        assert_eq!(put_right(store, &[&NOTES]).unwrap(), 1);
        assert_eq!(left(), both);
        assert_eq!(
            crate::store::ceg::watched::cannot_read(&at, ROWS, 0),
            0,
            "the error was met"
        );
        assert_eq!(put_right(store, &[&NOTES]).unwrap(), 0);
        Ok::<_, super::super::Failed<crate::store::Error>>(())
    });
    done.await.unwrap();
}
