//! The end of the last commit that the index has is damaged, and behind it lies what was never confirmed. Whether the index fits is
//! answered as it will be once that is cut off. Else an open that is stopped behind the cut takes along what the next one goes by.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Harm,
    sim::{Disk, SimFiles},
    store::{Opening, Text},
    types::Put,
};
use std::sync::Arc;
use store_common::*;

const LOG: &str = "log-00000001";
/// So long is the record of the end of a commit.
const END: usize = 56;

fn told(o: &Opening) -> (Vec<(Harm, String, u64, u64)>, u64, bool, usize) {
    let damage = o.damage.iter().map(|d| (d.kind, d.file.clone(), d.at, d.len)).collect();
    (damage, o.cut, o.statements_lost, o.counts.statements)
}

#[test]
fn an_index_fits_before_the_cut_as_after_it() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let bytes = statement(&[1], &[2], 1, 1, &[7; 300]);
    for n in 0..4 {
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
    }
    s.flush().unwrap();
    let whole = files.disk();
    drop(s);
    let end = whole.0[LOG].len();
    let mut stopped = 0;
    // the end record alone, and with it the last bytes of the statement before
    for (hurt, is_read) in [(END, true), (END + 40, false)] {
        let mut disk = whole.clone();
        let f = Arc::make_mut(disk.0.get_mut(LOG).unwrap());
        f[end - hurt..].iter_mut().for_each(|b| *b ^= 0x5A);
        f.extend([0x33; 104]);
        let last = |s: &Sim| matches!(s.statement(&id(3)).unwrap().unwrap().text, Text::Whole(_));
        let look = |disk: &Disk| {
            let files = SimFiles::from_disk(disk.clone(), true);
            let (s, opening) = open(&files).unwrap();
            assert!(!opening.index_made_again, "{opening:?}");
            assert_eq!(last(&s), is_read);
            // no open tells of what lies before the place that its index has: this does
            let checked = s.check().unwrap();
            let is_it = |d: &ceg_store::log::Damage| {
                d.file == LOG && d.at as usize >= end - 700 && (d.at + d.len) as usize <= end
            };
            assert!(checked.damage.iter().any(is_it), "{:?}", checked.damage);
            drop(s);
            (told(&opening), files)
        };
        let (at_once, files) = look(&disk);
        assert_eq!(at_once, (vec![], 104, false, 0));
        // an index that asked for a sound end here would be made again at each of these
        for _ in 0..3 {
            assert_eq!(look(&files.disk()).0, at_once, "told until the host goes on");
        }
        let all = {
            let files = SimFiles::from_disk(disk.clone(), true);
            drop(open(&files).unwrap());
            files.record()
        };
        for after in 0..=all.len() {
            assert_eq!(look(&all.killed(after).disk()).0, at_once, "killed after {after} of {}", all.len());
            stopped += 1;
        }
    }
    println!("{stopped} opens stopped");
    assert!(stopped > 20, "{stopped}");
}
