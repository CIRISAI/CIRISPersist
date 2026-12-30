//! **A look at every open: does the index have what the rule reads from the statements?** The index is made by [`CegRule`] when a statement
//! comes, and kept. If a later release reads some statement otherwise and nobody noticed (`rule/tests.rs` stands before that), a
//! statement is held and not found, and nobody is told. So some statements are taken out of the log at each open, others each time, the
//! rule reads them, and they are looked for under each of their keys. If one is not there, the index is made again and the host hears of it.
//!
//! - **The sample comes from the files of the log** ([`sample`]), which has no store in its hands: the index does not say what is looked at.
//!   The newest [`NEWEST`], for they stand at the top of the long lists, and [`FROM_ANYWHERE`] places by chance.
//! - It decides only what it can see. A list is read down to [`DEEP`] entries. A statement that is not among them, where the list goes on,
//!   says nothing. So an old message is looked for under its rare keys and not under its family.
//! - A text that the store does not hold is passed over: it was erased, or a cut left it behind the log's end.
//! - An entry too many is not seen. It does no harm, for each read looks at the statement itself.
use std::collections::HashMap;

use ceg_store::files::{File, Files};
use ceg_store::types::{Held, Id, Key, Rule};
use ceg_store::Result;

use super::files::HostFiles;
use super::rule::CegRule;
use super::CegStore;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::receipts::statement_id_of;

/// So many of the newest.
const NEWEST: usize = 8;
/// So many places of the log by chance. Each costs a third of a millisecond with 1,000,000 statements, and an open is not to wait 5 ms for all of
/// this (measured, `ROWS.md`, section 22).
const FROM_ANYWHERE: usize = 4;
/// So far down a list.
const DEEP: usize = 8;
/// So much is read at a place: a message has some 4 KB, and one that is longer than this is not looked at.
const AT_ONCE: usize = 16 * 1024;

/// What the news calls it ([`super::News::mended`]).
pub(super) const MENDED: &str = "the index, which lacked entries of held statements";

/// What the look found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Seen {
    /// The statements of the sample that were looked for, without those that are not held any more.
    pub(super) statements: usize,
    /// The places of the index where one was looked for and it could be said whether it is there.
    pub(super) places: usize,
    /// One that lacks an entry, and how many there are.
    pub(super) lacks: Option<(Id, usize)>,
}

/// Which places, from a number that is another at each open.
struct Chance(u64);

impl Chance {
    fn to(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ z >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ z >> 31) % n.max(1)
    }
}

/// How long the item is that begins here, if all of it is here. CBOR of fixed lengths.
fn length_of(b: &[u8]) -> Option<usize> {
    let (mut at, mut left) = (0usize, 1u64);
    while left > 0 {
        left -= 1;
        let first = *b.get(at)?;
        let more = match first & 0x1f {
            0..=23 => 0,
            n @ 24..=27 => 1 << (n - 24),
            _ => return None,
        };
        let mut n = u64::from(first & 0x1f);
        if more > 0 {
            let bytes = b.get(at + 1..at + 1 + more)?;
            n = bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b));
        }
        at += 1 + more;
        // no more items than bytes, so nothing here can grow beyond them
        let inside = match first >> 5 {
            2 | 3 => {
                at = at.checked_add(usize::try_from(n).ok()?)?;
                0
            }
            4 => n,
            5 => n.checked_mul(2)?,
            6 => 1,
            _ => 0,
        };
        left = left.checked_add(inside)?;
        if at > b.len() || left > b.len() as u64 {
            return None;
        }
    }
    Some(at)
}

/// A statement and its id.
type Found = (Id, Vec<u8>);

/// The statements that are whole in these bytes, in their order, read one by one. A statement is in the log byte for byte as it came: tag
/// 18, four parts, and the first is a string of bytes.
fn statements_in(b: &[u8]) -> impl Iterator<Item = Found> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at + 3 <= b.len() {
            let begins = b[at] == 0xd2 && b[at + 1] == 0x84 && b[at + 2] >> 5 == 2;
            let len = begins.then(|| length_of(&b[at..])).flatten();
            // bytes of something else can look like it
            let found = len.and_then(|len| {
                let text = &b[at..at + len];
                Some((statement_id_of(text)?, text.to_vec()))
            });
            at += found.as_ref().map_or(1, |(_, text)| text.len());
            if found.is_some() {
                return found;
            }
        }
        None
    })
}

/// The names of the files of the log of statements, in their order.
fn segments(files: &HostFiles) -> Result<Vec<String>> {
    let mut names = files.names("")?.unwrap_or_default();
    names.retain(|n| {
        // `-b` is one that was written anew without what was erased
        let number = n
            .strip_prefix("log-")
            .map(|n| n.strip_suffix("-b").unwrap_or(n));
        number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    names.sort();
    Ok(names)
}

/// Some statements out of the log, by its files alone. `chance`: another number gives other ones.
pub(super) fn sample(files: &HostFiles, chance: u64) -> Result<Vec<Found>> {
    let segments = segments(files)?;
    let mut found: Vec<Found> = vec![];
    let mut window = vec![0; AT_ONCE];
    // the newest, from the end backwards. Windows overlap by nothing, so one that lies across two is not seen
    'newest: for name in segments.iter().rev() {
        let Some(file) = files.open(name, false)? else {
            continue;
        };
        let mut end = file.size()?;
        // an end that was written ahead has nothing in it
        for _ in 0..2 * NEWEST {
            let from = end.saturating_sub(AT_ONCE as u64);
            let n = file.read_at(&mut window[..(end - from) as usize], from)?;
            let here: Vec<Found> = statements_in(&window[..n]).collect();
            found.extend(here.into_iter().rev());
            if found.len() >= NEWEST {
                break 'newest;
            }
            end = from;
            if end == 0 {
                break;
            }
        }
    }
    found.truncate(NEWEST);
    let mut chance = Chance(chance);
    // a segment, and a place in it: they are of one size but for the last, so only those that are looked at are opened
    for _ in 0..FROM_ANYWHERE {
        let Some(name) = segments.get(chance.to(segments.len() as u64) as usize) else {
            break;
        };
        if let Some(file) = files.open(name, false)? {
            let at = chance.to(file.size()?);
            let n = file.read_at(&mut window, at)?;
            found.extend(statements_in(&window[..n]).next());
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// Whether the statement is in this list; `None`: the list goes on below what was read of it.
fn is_in(list: &[Held], statement: &Id) -> Option<bool> {
    let there = list.iter().any(|h| h.statement == *statement);
    (there || list.len() < DEEP).then_some(there)
}

/// Some statements of the log, looked for in the index of this store. `None`: there is nothing to say, or the look came upon an error. An
/// index that breaks here is met by the store as at any other question.
pub(super) fn at_open(files: &HostFiles, store: &CegStore) -> Option<Seen> {
    let chance = match files {
        HostFiles::System { .. } => uuid::Uuid::new_v4().as_u64_pair().0,
        // a test that cuts the power has to do the same again
        #[cfg(any(test, feature = "ceg-under-test"))]
        HostFiles::Sim(_) => 0,
    };
    let seen = sample(files, chance).and_then(|sample| look(store, &sample));
    seen.map_err(
        |e| tracing::warn!(error = %e, "ceg: the look at the index did not come to its end"),
    )
    .ok()
}

/// The id before this one.
fn before(id: &Id) -> Id {
    let mut before = *id;
    for byte in before.iter_mut().rev() {
        let (less, borrows) = byte.overflowing_sub(1);
        *byte = less;
        if !borrows {
            break;
        }
    }
    before
}

/// Are these statements in the index where the rule puts them?
pub(super) fn look(store: &CegStore, sample: &[Found]) -> Result<Seen> {
    let mut seen = Seen::default();
    let mut lists: HashMap<Key, Vec<Held>> = HashMap::new();
    let rule = CegRule::default();
    for (id, text) in sample {
        let reading = rule.read(text);
        let mut places = vec![];
        for key in &reading.keys {
            if !lists.contains_key(key) {
                lists.insert(*key, store.under(key, DEEP)?);
            }
            places.push(is_in(&lists[key], id));
        }
        for named in &reading.names {
            places.push(is_in(&store.namers(named, DEEP)?, id));
        }
        if let Some(row) = RowId::of_statement(text).filter(|_| !reading.by_row.is_empty()) {
            for key in &reading.by_row {
                let first = store.rows_under(&[*key], Some(&before(&row.0)), 1)?;
                places.push(Some(first.first() == Some(&row.0)));
            }
        }
        let decided: Vec<bool> = places.into_iter().flatten().collect();
        // whether it is held at all is asked last, and only where that matters: it costs as much as all of the above
        let lacks = decided.contains(&false);
        if lacks && !store.held(id)?.is_some_and(|h| !h.erased) {
            continue;
        }
        seen.statements += 1;
        seen.places += decided.len();
        if lacks {
            let (_, n) = seen.lacks.get_or_insert((*id, 0));
            *n += 1;
        }
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ask::rows::decode_statement;
    use crate::store::ceg::rule::tests::blind_for;
    use crate::store::ceg::rule::Keys;
    use crate::store::ceg::{CegBackend, Failed};
    use ceg_store::files::Durability;
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::edition2::{row_ref, sign_row_statement};
    use std::path::Path;

    /// Row `n` of these; its signer's mark is in each.
    fn row(mark: &[u8; 32], n: u64) -> Vec<u8> {
        let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
        let me = "urn:ietf:params:oauth:ckt:sha-256:me";
        let t = |s: &str| Value::Text(s.to_owned());
        let refs =
            [("prev", 7), ("target", n as u8)].map(|(role, id)| (t(role), row_ref(&[id; 32])));
        let payload = vec![
            (t("asserted_at"), Value::Uint(n)),
            (t("author"), t(&format!("{me}{}", n % 3))),
            (t("mark"), Value::Bytes(mark.to_vec())),
            (t("refs"), Value::Map(refs.into())),
        ];
        sign_row_statement(
            &key,
            me,
            me,
            "scores",
            "chat:.",
            &Value::Map(payload),
            vec![],
        )
        .unwrap()
    }

    async fn open(folder: &Path) -> CegBackend {
        CegBackend::open(folder).await.unwrap()
    }

    async fn put(ceg: &CegBackend, mark: &[u8; 32], rows: std::ops::Range<u64>) {
        for n in rows {
            let one = decode_statement(&row(mark, n)).unwrap();
            assert!(ceg.put_edition2_statement(&one).await.unwrap());
        }
    }

    fn files(folder: &Path) -> HostFiles {
        HostFiles::new(folder, Durability::Synced).unwrap()
    }

    fn mended(ceg: &CegBackend) -> Vec<&'static str> {
        ceg.news().mended.iter().map(|m| m.what).collect()
    }

    /// An index of a release that did not know a kind of key, for each kind that these rows have. The next open finds it, makes the index
    /// again, says so, and the one after that has nothing to do.
    #[tokio::test]
    async fn an_index_that_lacks_a_key_is_made_again() {
        for kind in [2, 3, 6, 7, 17, 25] {
            let mark = [0xC0 | kind; 32];
            let folder = tempfile::tempdir().unwrap();
            blind_for(mark, Some(kind));
            let ceg = open(folder.path()).await;
            put(&ceg, &mark, 0..5).await;
            drop(ceg);
            blind_for(mark, None);
            let one = decode_statement(&row(&mark, 3)).unwrap();
            let target = Keys::target(&[3; 32]);
            let ceg = open(folder.path()).await;
            assert_eq!(mended(&ceg), ["the index", MENDED], "kind {kind}");
            let under = ceg.open.store.under(&target, 9).unwrap();
            assert_eq!(
                under.iter().map(|h| h.row).collect::<Vec<_>>(),
                [one.row_id.0]
            );
            drop(ceg);
            assert_eq!(
                mended(&open(folder.path()).await),
                Vec::<&str>::new(),
                "kind {kind}"
            );
        }
    }

    /// An index in order is left alone, and every place of the rows was decided.
    #[tokio::test]
    async fn an_index_in_order_is_left_alone() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xB1; 32]);
        let ceg = open(folder.path()).await;
        assert_eq!(
            at_open(&files(folder.path()), &ceg.open.store),
            Some(Seen::default())
        );
        put(&ceg, &mark, 0..200).await;
        // one is erased, and it is no fault that it is in no list
        let gone = decode_statement(&row(&mark, 199)).unwrap().row_id;
        let erased = ceg.statements("test", move |s| {
            Ok::<_, Failed<crate::store::Error>>(s.erase(&mut s.lock(), &gone)?)
        });
        assert_eq!(erased.await.unwrap(), 1);
        let seen = at_open(&files(folder.path()), &ceg.open.store).unwrap();
        assert!(
            seen.statements >= NEWEST && seen.lacks.is_none(),
            "{seen:?}"
        );
        assert!(seen.places >= 4 * seen.statements, "{seen:?}");
        // a text that a cut left in the log and nobody holds
        let left = row(&mark, 900);
        let left = [(statement_id_of(&left).unwrap(), left)];
        assert_eq!(look(&ceg.open.store, &left).unwrap(), Seen::default());
        drop(ceg);
        assert_eq!(mended(&open(folder.path()).await), Vec::<&str>::new());
    }

    /// The sample is of the files alone: there is no store here. It has the newest each time, and others with another number.
    #[tokio::test]
    async fn the_sample_is_of_the_log_and_another_each_time() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xB2; 32]);
        let ceg = open(folder.path()).await;
        put(&ceg, &mark, 0..400).await;
        drop(ceg);
        std::fs::remove_file(folder.path().join("index")).unwrap();
        let all: Vec<Vec<u8>> = (0..400).map(|n| row(&mark, n)).collect();
        let which = |chance| -> std::collections::BTreeSet<usize> {
            let sample = sample(&files(folder.path()), chance).unwrap();
            let place = |s: &Vec<u8>| all.iter().position(|a| a == s).expect("one of them, whole");
            sample.iter().map(|(_, text)| place(text)).collect()
        };
        let (one, other) = (which(1), which(2));
        assert_eq!(one, which(1));
        assert!(one.contains(&399) && other.contains(&399));
        let old =
            |s: &std::collections::BTreeSet<usize>| s.range(..300).copied().collect::<Vec<_>>();
        assert!(
            !old(&one).is_empty() && old(&one) != old(&other),
            "{one:?} {other:?}"
        );
        let many: std::collections::BTreeSet<_> = (0..300).flat_map(which).collect();
        assert!(many.len() > 350, "{} of 400", many.len());
    }

    #[test]
    fn a_statement_is_found_where_it_begins_and_where_it_ends() {
        let one = row(&[0xB3; 32], 1);
        assert_eq!(length_of(&one), Some(one.len()));
        for cut in 0..one.len() {
            assert_eq!(length_of(&one[..cut]), None, "{cut}");
        }
        let two = row(&[0xB3; 32], 2);
        let log = [
            &[0xd2, 0x84, 0x58, 0xff][..],
            &one,
            &[0; 40],
            &two,
            &one[..900],
        ]
        .concat();
        let found: Vec<Vec<u8>> = statements_in(&log).map(|(_, text)| text).collect();
        assert_eq!(found, [one, two]);
        // lengths that no file has
        for b in [
            &[0x9b, 255, 255, 255, 255, 255, 255, 255, 255][..],
            &[0x5b, 255, 255, 255, 255, 255, 255, 255, 255],
            &[0xbb, 128, 0, 0, 0, 0, 0, 0, 1],
            &[0x9f, 1, 0xff],
        ] {
            assert_eq!(length_of(b), None);
        }
    }
}
