//! How long the store takes on this machine's disk. Not a test: nothing is asked of the numbers.
//! `ROWS=100000 cargo test --release --test store_measure -- --ignored --nocapture`
#![cfg(all(feature = "redb", any(unix, windows)))]
mod store_common;
use ceg_store::{
    sim::Rng,
    store::{Settings, Store},
    types::Put,
};
use std::time::Instant;
use store_common::*;

#[test]
#[ignore = "a measurement"]
fn how_long_it_takes() {
    let rows = env("ROWS", 100_000);
    let folder = std::env::temp_dir().join(format!("ceg-store-measure-{}", std::process::id()));
    let open = || Store::open_folder(&folder, ByBytes(1), Settings::default()).unwrap();
    let mut rng = Rng(1);
    let bytes = |rng: &mut Rng, n: u64| {
        let more = text(rng, 4400);
        statement(&[n as u8, rng.below(256) as u8], &[n as u8 % 50, 60], 1 + n as u8 % 20, n as u8, &more)
    };
    let (s, _) = open();
    let t = Instant::now();
    let mut n = 0;
    while n < rows {
        let all: Vec<_> = (n..rows.min(n + 64)).map(|n| (n, bytes(&mut rng, n))).collect();
        let puts: Vec<_> =
            all.iter().map(|(n, b)| Put { statement: id(1 << 40 | n), row: id(*n), first_held: 1, bytes: b }).collect();
        s.put(&puts).unwrap();
        n += 64;
    }
    println!("{rows} rows in batches of 64: {:?}", t.elapsed());
    let t = Instant::now();
    for n in rows..rows + 500 {
        let b = bytes(&mut rng, n);
        s.put(&[Put { statement: id(1 << 40 | n), row: id(n), first_held: 1, bytes: &b }]).unwrap();
    }
    println!("a row alone: {:?}", t.elapsed() / 500);
    let t = Instant::now();
    (0..1000).for_each(|_| assert_eq!(s.row(&id(rng.below(rows))).unwrap().len(), 1));
    println!("a row by id, with its text: {:?}", t.elapsed() / 1000);
    s.close().unwrap();
    let t = Instant::now();
    let (s, opening) = open();
    println!("opened after a close: {:?}", t.elapsed());
    assert!(!opening.index_made_again);
    drop(s);
    std::fs::remove_file(folder.join("index")).unwrap();
    let t = Instant::now();
    let (s, opening) = open();
    println!("opened with the index made again: {:?}", t.elapsed());
    assert!(opening.index_made_again);
    drop(s);
    std::fs::remove_dir_all(&folder).unwrap();
}
