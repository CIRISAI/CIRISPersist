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
