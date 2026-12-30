//! What the harness got for the proof, tried on a store of a few lines: right, it passes; with a mistake in it,
//! the new sequences find what the older ones do not.
use ceg_store::{
    files::{File, Files},
    sim::{
        harness::{
            deaths_then_an_opening, faults, faults_then_an_opening, power_cuts, power_cuts_in, Change, Found, Ledger,
            Plan, Seen, Subject,
        },
        Rng, SimFiles,
    },
    Error, Result,
};
use std::collections::BTreeMap;

const VALUE: usize = 1500;
const RECORD: usize = VALUE + 8;

/// Records of one length in one file: name u32, crc u32, value. What does not match its checksum is the end.
struct Records {
    files: SimFiles,
    whole: Vec<Vec<u8>>,
}

/// `resync`: what is found at open is written once more and synced before it is believed.
struct Small {
    resync: bool,
}

fn record(name: u32, value: &[u8]) -> Vec<u8> {
    [&name.to_le_bytes()[..], &crc32fast::hash(value).to_le_bytes(), value].concat()
}

impl Small {
    fn put(&self, s: &mut Records, name: u32, value: &[u8]) -> Result<()> {
        let f = s.files.open("a", true)?.unwrap();
        f.write_at(&record(name, value), (s.whole.len() * RECORD) as u64)?;
        f.sync()?;
        s.whole.push(record(name, value));
        Ok(())
    }
}

impl Subject for Small {
    type Store = Records;

    fn open(&self, files: &SimFiles) -> Result<Records> {
        let f = files.open("a", true)?.unwrap();
        let mut whole: Vec<Vec<u8>> = vec![];
        loop {
            let mut r = vec![0; RECORD];
            let n = f.read_at(&mut r, (whole.len() * RECORD) as u64)?;
            if n < RECORD || r != record(u32::from_le_bytes(r[..4].try_into().unwrap()), &r[8..]) {
                break;
            }
            whole.push(r);
        }
        if let (Some(last), true) = (whole.last(), self.resync) {
            f.write_at(last, ((whole.len() - 1) * RECORD) as u64)?;
        }
        f.truncate((whole.len() * RECORD) as u64)?;
        f.sync()?;
        Ok(Records { files: files.clone(), whole })
    }

    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut s = self.open(files)?;
        let mut rng = Rng(5);
        for name in 1..=12u32 {
            let value: Vec<u8> = (0..VALUE).map(|_| rng.next() as u8).collect();
            let from = files.operations();
            ledger.begin(vec![Change::Put(name.to_le_bytes().to_vec(), value.clone())]);
            self.put(&mut s, name, &value)?;
            ledger.confirm();
            ledger.part(if name % 3 == 0 { "third" } else { "other" }, from..files.operations());
        }
        Ok(())
    }

    fn look(&self, mut s: Records, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        let found: BTreeMap<_, _> = s.whole.iter().map(|r| (r[..4].to_vec(), Found::Value(r[8..].to_vec()))).collect();
        let index_right = found.len() == s.whole.len();
        self.put(&mut s, 99, &[9; VALUE])?;
        let takes_a_new_row = self.open(files)?.whole.last() == Some(&record(99, &[9; VALUE]));
        Ok(Seen { found, index_right, takes_a_new_row })
    }
}

/// A failed sync, an open, a power cut, an open; and the same with a process that is killed.
#[test]
fn what_an_opening_has_shown_is_lost_and_only_the_new_sequences_see_it() {
    let (right, wrong) = (Small { resync: true }, Small { resync: false });
    for r in [
        power_cuts(&right, Plan::disks(1000)).unwrap(),
        faults(&right, 10).unwrap(),
        faults_then_an_opening(&right, 30).unwrap(),
        deaths_then_an_opening(&right, 30).unwrap(),
    ] {
        println!("right: {r}");
        // This small store is killed and then cut with both doing something on 63 of 899 disks: under the one in ten that `clean` asks.
        assert!(r.first.is_empty() && r.damaged > 50 && r.disks > 300, "{r}");
    }
    // the older ones say nothing about the mistake
    assert!(power_cuts(&wrong, Plan::disks(1000)).unwrap().clean());
    assert!(faults(&wrong, 10).unwrap().clean());
    let r = faults_then_an_opening(&wrong, 30).unwrap();
    println!("after a fault: {r}");
    assert!(r.confirmed_lost > 10 && r.first[0].contains("Sync at operation"), "{r}");
}

/// Only the operations of the part are cut, and all the disks are for them.
#[test]
fn a_part_of_the_work_is_cut_by_itself() {
    let all = power_cuts(&Small { resync: true }, Plan::disks(100)).unwrap();
    let cut = |part| power_cuts_in(&Small { resync: true }, Plan::disks(400), part, &SimFiles::new);
    let (third, other) = (cut("third").unwrap(), cut("other").unwrap());
    println!("{third}\n{other}");
    // a write and a sync for each
    assert_eq!((third.operations, other.operations), (8, 16));
    assert!(all.operations > 24);
    assert!(third.clean() && third.disks >= 400);
    assert!(third.different > 20 && third.different <= third.disks);
    assert!(matches!(cut("no such part"), Err(Error::Invalid(_))));
}

/// However few disks are asked for, every operation gets some that lost a part of what they may, and the opening is cut.
/// Two for each were not enough: a workload grew, and a test that asked for 2,000 looked at no such disk any more.
#[test]
fn few_disks_are_not_only_the_two_plain_ones() {
    let r = power_cuts(&Small { resync: true }, Plan::disks(1)).unwrap();
    println!("{r}");
    assert!(r.disks - r.second_cuts >= 4 * r.operations && r.second_cuts > 0, "{r}");
}
