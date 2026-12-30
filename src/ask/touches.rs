//! **What a reading asked the store for, and which changes touch that** (#1389).
//!
//! A kept seat reading ([`crate::ask::seats::KeptSets`]) says the same as one made now as long
//! as every question it put to the store has the same answer. [`Reads`] holds those questions,
//! [`Change`] what a set of changed rows says of itself, and [`Change::touches`] compares the
//! two. Until now every row of a family the seat law reads ended every reading: one room
//! founded, and each other room and each person was read anew.
//!
//! The questions, and the changed row that can change the answer to each:
//!
//! | asked for | a changed row that |
//! |---|---|
//! | a row by its id, held or not | is that row |
//! | the key rows of a key | is a key or device row with it as `sub`, identity or occurrence key |
//! | the key records that target a row | is a key record that does |
//! | the records of a room, by its group id | states that group id |
//! | the conferrals, records and objections of a group | names it in its payload |
//! | the rows of a family about a key | is of both |
//! | the rows of a family | is of it |
//! | the rows of a family at an address, or by an author | is of the family and is stored there, or states that author |
//! | the rows that name a row | names it |
//! | what a key signed | is signed by it |
//! | the rows about a key, of any family | has it as `sub` |
//! | the rows of some families over some rows | see below |
//!
//! **Over.** A held row `m` is over a row `s` where names lead from `m` to `s`, each through a
//! held row. A changed row `c` makes a new such way only by lying on it: `m` is `c` or over it,
//! and `s` is behind `c` or is it. So the answer can change only where a row of an asked family
//! is over the change and an asked row is behind the change. It does not matter whether `c`
//! came before `m` or after.
//!
//! What a change cannot be told of ends every reading (`None` of
//! [`crate::ask::rows::change_of`]). Nothing here decides anything about a row.

use crate::federation::edition2::names::RowId;
use std::collections::{BTreeMap, BTreeSet};

/// v63.9.0 — **what a reading asked the store for** ([`crate::ask::rows::noting`]), as far as
/// it says how long the reading may be kept. Every function of [`crate::ask::rows`] that reads
/// rows notes what it was asked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reads {
    /// The rows asked for by id, held or not.
    pub(crate) ids: BTreeSet<RowId>,
    /// The keys whose key and device rows were asked for.
    pub(crate) keys: BTreeSet<String>,
    /// The rows whose targeting key records were asked for.
    pub(crate) records_of: BTreeSet<RowId>,
    /// The group ids whose membership records were asked for.
    pub(crate) rooms: BTreeSet<[u8; 32]>,
    /// The groups, as a payload names them, whose conferrals, records and objections were
    /// asked for.
    pub(crate) groups: BTreeSet<String>,
    /// Each family and `sub` whose rows were asked for.
    pub(crate) about: BTreeSet<(String, String)>,
    /// The families all of whose rows were asked for.
    pub(crate) families: BTreeSet<String>,
    /// For some families, the rows over which theirs were asked for.
    pub(crate) over: BTreeMap<Vec<String>, BTreeSet<RowId>>,
    /// Each family and address whose rows were asked for.
    pub(crate) addresses: BTreeSet<(String, String)>,
    /// Each family and author whose rows were asked for.
    pub(crate) authored: BTreeSet<(String, String)>,
    /// The rows of which those that name them were asked for.
    pub(crate) named: BTreeSet<RowId>,
    /// The keys of which every row they signed was asked for.
    pub(crate) signers: BTreeSet<String>,
    /// Each `sub` whose rows were asked for, of any family.
    pub(crate) subs: BTreeSet<String>,
    /// Something was asked that none of the above says: good for one state of the store.
    pub(crate) wide: bool,
    /// Something was read that can change while no row does: whether a statement is proven
    /// (a genesis bundle counts from a word beside it), or whether a row was erased.
    pub(crate) unsettled: bool,
    /// A fact beside the rows was read, that changes with no row: a blob, a tombstone, a
    /// stream's list. No change tells of it, so what read one is not kept.
    pub(crate) facts: bool,
}

impl Reads {
    /// And what another read.
    pub(crate) fn add(&mut self, other: &Reads) {
        self.ids.extend(&other.ids);
        self.keys.extend(other.keys.iter().cloned());
        self.records_of.extend(&other.records_of);
        self.rooms.extend(&other.rooms);
        self.groups.extend(other.groups.iter().cloned());
        self.about.extend(other.about.iter().cloned());
        self.families.extend(other.families.iter().cloned());
        for (families, seeds) in &other.over {
            self.over_in(families, seeds.iter().copied());
        }
        self.addresses.extend(other.addresses.iter().cloned());
        self.authored.extend(other.authored.iter().cloned());
        self.named.extend(&other.named);
        self.signers.extend(other.signers.iter().cloned());
        self.subs.extend(other.subs.iter().cloned());
        self.wide |= other.wide;
        self.unsettled |= other.unsettled;
        self.facts |= other.facts;
    }

    /// The rows of `families` over `seeds` were asked for.
    pub(crate) fn over_in(&mut self, families: &[String], seeds: impl IntoIterator<Item = RowId>) {
        match self.over.get_mut(families) {
            Some(s) => s.extend(seeds),
            None => {
                self.over
                    .insert(families.to_vec(), seeds.into_iter().collect());
            }
        }
    }

    /// How many things it holds: what keeping it weighs.
    pub(crate) fn len(&self) -> usize {
        self.ids.len()
            + self.keys.len()
            + self.records_of.len()
            + self.rooms.len()
            + self.groups.len()
            + self.about.len()
            + self.families.len()
            + self.addresses.len()
            + self.authored.len()
            + self.named.len()
            + self.signers.len()
            + self.subs.len()
            + self.over.values().map(BTreeSet::len).sum::<usize>()
    }
}

/// What some changed rows say of themselves, all held ([`crate::ask::rows::change_of`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Change {
    /// The changed rows.
    pub(crate) ids: BTreeSet<RowId>,
    /// Of the key and device rows, the `sub`, the identity key and the occurrence key.
    pub(crate) keys: BTreeSet<String>,
    /// What the key records target.
    pub(crate) targets: BTreeSet<RowId>,
    /// The group ids the membership records state.
    pub(crate) rooms: BTreeSet<[u8; 32]>,
    /// The groups the conferrals, membership records and objections name.
    pub(crate) groups: BTreeSet<String>,
    /// Each one's family and `sub`.
    pub(crate) about: BTreeSet<(String, String)>,
    /// The family and the address of each that is stored under one.
    pub(crate) addresses: BTreeSet<(String, String)>,
    /// Each one's family and author.
    pub(crate) authored: BTreeSet<(String, String)>,
    /// What they name.
    pub(crate) names: BTreeSet<RowId>,
    /// Who signed them.
    pub(crate) signers: BTreeSet<String>,
    /// The families of the seat law of which a row is over one of these, or is one of them.
    pub(crate) over: BTreeSet<String>,
    /// These rows and every row behind them, by any name. Read only where `over` is not empty.
    pub(crate) behind: BTreeSet<RowId>,
}

/// Whether two sets have one in common.
fn meet<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> bool {
    let (few, many) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    few.iter().any(|x| many.contains(x))
}

impl Change {
    /// Whether the answer to anything `reads` asked for may be another after this change. A
    /// reading that asked more than [`Reads`] can say is not judged here (`wide`).
    pub(crate) fn touches(&self, reads: &Reads) -> bool {
        meet(&self.ids, &reads.ids)
            || meet(&self.keys, &reads.keys)
            || meet(&self.targets, &reads.records_of)
            || meet(&self.rooms, &reads.rooms)
            || meet(&self.groups, &reads.groups)
            || meet(&self.about, &reads.about)
            || self
                .about
                .iter()
                .any(|(family, _)| reads.families.contains(family))
            || meet(&self.addresses, &reads.addresses)
            || meet(&self.authored, &reads.authored)
            || meet(&self.names, &reads.named)
            || meet(&self.signers, &reads.signers)
            || self.about.iter().any(|(_, sub)| reads.subs.contains(sub))
            || reads.over.iter().any(|(families, seeds)| {
                families.iter().any(|f| self.over.contains(f)) && meet(&self.behind, seeds)
            })
    }

    /// How many things it holds.
    pub(crate) fn len(&self) -> usize {
        self.ids.len()
            + self.keys.len()
            + self.targets.len()
            + self.rooms.len()
            + self.over.len()
            + self.groups.len()
            + self.about.len()
            + self.addresses.len()
            + self.authored.len()
            + self.names.len()
            + self.signers.len()
            + self.behind.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> RowId {
        RowId([n; 32])
    }

    /// Each question is answered by its own part of a change, and by no other.
    #[test]
    fn a_change_touches_the_question_it_can_answer() {
        let s = |t: &str| t.to_owned();
        let change = Change {
            ids: BTreeSet::from([id(1)]),
            keys: BTreeSet::from([s("k")]),
            targets: BTreeSet::from([id(2)]),
            rooms: BTreeSet::from([[3; 32]]),
            groups: BTreeSet::from([s("g")]),
            about: BTreeSet::from([(s("f"), s("u"))]),
            over: BTreeSet::from([s("w")]),
            behind: BTreeSet::from([id(1), id(4)]),
            addresses: BTreeSet::from([(s("f"), s("at"))]),
            authored: BTreeSet::from([(s("f"), s("a"))]),
            names: BTreeSet::from([id(5)]),
            signers: BTreeSet::from([s("me")]),
        };
        let none = Reads::default;
        let over = |families: &[&str], seed: u8| {
            let mut r = none();
            let families: Vec<String> = families.iter().map(|f| s(f)).collect();
            r.over_in(&families, [id(seed)]);
            r
        };
        let touched = [
            Reads {
                ids: BTreeSet::from([id(1)]),
                ..none()
            },
            Reads {
                keys: BTreeSet::from([s("k")]),
                ..none()
            },
            Reads {
                records_of: BTreeSet::from([id(2)]),
                ..none()
            },
            Reads {
                rooms: BTreeSet::from([[3; 32]]),
                ..none()
            },
            Reads {
                groups: BTreeSet::from([s("g")]),
                ..none()
            },
            Reads {
                about: BTreeSet::from([(s("f"), s("u"))]),
                ..none()
            },
            Reads {
                families: BTreeSet::from([s("f")]),
                ..none()
            },
            over(&["v", "w"], 4),
            Reads {
                addresses: BTreeSet::from([(s("f"), s("at"))]),
                ..none()
            },
            Reads {
                authored: BTreeSet::from([(s("f"), s("a"))]),
                ..none()
            },
            Reads {
                named: BTreeSet::from([id(5)]),
                ..none()
            },
            Reads {
                signers: BTreeSet::from([s("me")]),
                ..none()
            },
            Reads {
                subs: BTreeSet::from([s("u")]),
                ..none()
            },
        ];
        for r in &touched {
            assert!(change.touches(r), "{r:?}");
        }
        let spared = [
            none(),
            Reads {
                ids: BTreeSet::from([id(2), id(4)]),
                ..none()
            },
            Reads {
                keys: BTreeSet::from([s("u"), s("g")]),
                ..none()
            },
            Reads {
                records_of: BTreeSet::from([id(1)]),
                ..none()
            },
            Reads {
                groups: BTreeSet::from([s("k")]),
                ..none()
            },
            Reads {
                about: BTreeSet::from([(s("f"), s("k"))]),
                ..none()
            },
            Reads {
                families: BTreeSet::from([s("w")]),
                ..none()
            },
            over(&["v"], 4),
            over(&["w"], 2),
            Reads {
                addresses: BTreeSet::from([(s("f"), s("else")), (s("g"), s("at"))]),
                ..none()
            },
            Reads {
                authored: BTreeSet::from([(s("f"), s("u"))]),
                ..none()
            },
            Reads {
                named: BTreeSet::from([id(1)]),
                ..none()
            },
            Reads {
                signers: BTreeSet::from([s("u")]),
                ..none()
            },
            Reads {
                subs: BTreeSet::from([s("k")]),
                ..none()
            },
        ];
        for r in &spared {
            assert!(!change.touches(r), "{r:?}");
        }
    }

    /// What two readings asked is what each asked.
    #[test]
    fn the_questions_of_two_readings_are_added() {
        let f = vec!["f".to_owned()];
        let mut a = Reads::default();
        a.over_in(&f, [id(1)]);
        let mut b = Reads {
            wide: true,
            ids: BTreeSet::from([id(3)]),
            ..Reads::default()
        };
        b.over_in(&f, [id(2)]);
        b.over_in(&[], [id(1)]);
        a.add(&b);
        assert_eq!(a.over.get(&f), Some(&BTreeSet::from([id(1), id(2)])));
        assert!(a.wide && !a.unsettled && a.ids.contains(&id(3)));
        assert_eq!(a.len(), 4);
    }
}
