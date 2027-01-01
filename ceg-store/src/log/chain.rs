//! A chain of numbered segments, written at its end. There are two: the statements', and that of this
//! device's own facts.
use super::{
    record::{self, Body, Bytes, Head, Mark, Seal, What, ALIGN, END, FIXED, MARK_AT},
    reserve::with_room,
    scan::{self, Hole, Item, Scanner},
    shared::{find, name, Ends, Segment, Shared},
};
use crate::{
    files::{Durability, File, Files},
    log::{Aside, Damage, Harm, Which},
    types::{At, Number, Position},
    Error, Result,
};
use std::sync::Arc;

/// Where the first record of a segment begins.
pub(crate) const HEADER: u32 = 1024;
const COPY: usize = 512;
const HEADER_LEN: usize = 48;
/// The last byte is the format's number: see "A newer program" in the log's own words.
const HEADER_MAGIC: [u8; 8] = *b"cegstor1";
const FIRST_MAGIC: [u8; 8] = *b"cegfirst";
/// The same, and the files of a lost log are before that, which stay.
const ASIDE_MAGIC: [u8; 8] = *b"cegaside";
const NEWEST_MAGIC: [u8; 8] = *b"cegnewst";
/// In the place of `previous_end`: this segment is the first one of a log that was begun anew behind a lost one.
const BEGUN_ANEW: u32 = u32::MAX;
/// No commit is larger, and no segment much larger than two of these: an offset always fits 32 bits.
pub(super) const MAX_COMMIT: u32 = 1 << 30;
/// A missing segment is stepped over if one of so many after it is there.
pub(super) const GAP: u32 = 8;

/// What the two chains differ in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Statements,
    Own,
}

impl Kind {
    fn which(self) -> Which {
        match self {
            Kind::Statements => Which::Statements,
            Kind::Own => Which::Facts,
        }
    }
}

/// What there is of a chain, before anything is written.
pub(super) struct Place {
    kind: Kind,
    pub first: u32,
    /// The newest one, by what is there or by what is noted. Less than `first`: nothing says that there was one.
    pub last: u32,
    /// How long that one is.
    size: u32,
    /// Whether any segment is there.
    pub is_there: bool,
    /// Which one is the newest, by the note.
    pub newest: Option<u32>,
    /// Both copies of the note say so.
    both: bool,
    /// `None`: no segment has a sound header.
    pub salt: Option<u64>,
    /// Which segments are the first ones was not known and has to be written again.
    mend: bool,
    /// The lowest number that may still be there of those before `first`.
    lowest: u32,
    /// What is there of those: the files of a log that was lost, each with its length.
    pub aside: Vec<Aside>,
    /// This log was begun anew behind one that was lost, and nobody has said yet that this is judged.
    pub anew: bool,
    /// What is noted of how far logs of this kind were confirmed.
    sure: Vec<Sure>,
    /// Something was written to one of the two logs. Before that both have their word of how far they are confirmed.
    pub used: bool,
}

impl Place {
    /// The place where a chain is, of which the index has seen `hint`. `new`: nothing else says that there was one.
    pub fn find<F: Files>(files: &F, kind: Kind, hint: u32, copy: Option<(u32, u32)>, new: bool) -> Result<Place> {
        let (newest, both) = read_newest(files, kind)?;
        let First { first, lowest, mend, aside, anew } =
            read_first(files, kind, hint, newest, new && !is_said(files, newest))?;
        let there = |n: u32| Ok::<_, Error>(find(files, kind, n, copy)?.is_some());
        let mut last = if hint >= first && there(hint)? { hint } else { first - 1 };
        let sure = read_sure(files, kind)?;
        last = last.max(newest.unwrap_or(0));
        let mut p = Place {
            kind,
            first,
            last,
            size: 0,
            is_there: false,
            newest,
            both,
            salt: None,
            mend,
            lowest,
            aside,
            anew,
            sure,
            used: false,
        };
        loop {
            'up: loop {
                for n in p.last.saturating_add(1)..=p.last.saturating_add(GAP) {
                    if there(n)? {
                        p.last = n;
                        continue 'up;
                    }
                }
                break;
            }
            for n in (first..=p.last).rev() {
                let Some(s) = find(files, kind, n, copy)? else { continue };
                p.is_there = true;
                if n == p.last {
                    p.size = s.size;
                }
                p.salt = s.header.map(|h| h.salt);
                if p.salt.is_some() {
                    break;
                }
            }
            // something was confirmed in a segment behind all of these: that is lost, or it lies behind many that are
            let said = p.sure.iter().filter(|s| p.salt.is_none_or(|salt| salt == s.1)).map(|s| s.2.segment).max();
            if said.is_none_or(|n| n <= p.last) {
                return Ok(p);
            }
            (p.last, p.size) = (said.unwrap_or(0), 0);
        }
    }

    /// Whether anything was ever written behind the first header of all.
    pub fn has_some(&self) -> bool {
        self.last > 1 || self.size > HEADER
    }

    /// Whether a commit of such a log was ever noted to be confirmed.
    pub fn is_sure(&self) -> bool {
        self.sure.iter().any(|s| s.2 > Position { segment: 1, offset: HEADER })
    }

    /// Nothing of it can be read. `new`: there was nothing, and it is begun at its beginning. Else it is begun behind all that
    /// was there, also if no file is left: so its first segment and the note say for ever that there was one before.
    pub fn begin_behind(&mut self, new: bool) {
        self.last = if new { self.first - 1 } else { self.last.max(self.first) };
    }

    /// Without a sound header the salt is not known, and no checksum can be tested. Both chains are begun with one
    /// salt, turned in one of them, so the other one may still say it, and so do the words of how far this one is confirmed. A sound
    /// record proves that it is right.
    ///
    /// The other one does not help if one of the two was begun anew later, for that one has a salt of its own. Nothing
    /// helps if there is no sound record.
    pub fn salt_from<F: Files>(&mut self, files: &F, other: Option<u64>, copy: Option<(u32, u32)>) -> Result<()> {
        if self.salt.is_some() {
            return Ok(());
        }
        let mut salts: Vec<u64> = other.map(|s| s.rotate_left(32)).into_iter().collect();
        // The newest word says it, and a second place too: one alone may be of a log that was lost before this one was begun.
        let newest = self.sure.iter().max_by_key(|s| s.2).map(|s| s.1);
        let places =
            |salt: &u64| (0..SURE_PLACES).filter(|i| self.sure.iter().any(|s| (s.0, s.1) == (*i, *salt))).count();
        salts.extend(newest.filter(|salt| places(salt) > 1));
        for n in (self.first..=self.last).rev() {
            let Some(s) = find(files, self.kind, n, copy)? else { continue };
            for salt in &salts {
                let mut scan = Scanner::new(&s.file, Seal { salt: *salt, segment: n }, HEADER, s.size);
                while let Some(i) = scan.next()? {
                    if matches!(i, Item::Record(..)) {
                        self.salt = Some(*salt);
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// The notes of this chain that say nothing any more. An open writes them again.
    pub fn lost_notes(&self, covers: Position) -> Vec<Damage> {
        // a log that was just begun anew and has nothing in it: they are not written yet
        let is_begun = self.anew && self.last == self.first && self.size <= HEADER;
        let newest_is_lost = self.newest.is_none() && self.has_some() && !is_begun && self.salt.is_some();
        let first = self.mend.then(|| first_note(self.kind));
        let notes = first.into_iter().chain(newest_is_lost.then(|| newest(self.kind)));
        let notes = notes.map(|name| Damage::of(Harm::Note, name.into(), 0, 0));
        // nothing says then whether the last segment has lost its end, but an index that covers just all of it
        let is_all = covers == Position { segment: self.last, offset: self.size };
        let no_word =
            self.used && !is_begun && !is_all && self.salt.is_some_and(|salt| self.sure.iter().all(|s| s.1 != salt));
        let len = (SURE_PLACES * COPY) as u64;
        notes.chain(no_word.then(|| Damage::of(Harm::Note, SURE.into(), sure_at(self.kind, 0), len))).collect()
    }

    /// What to say of a chain of which nothing can be read.
    pub fn lost(&self) -> Damage {
        let last = if self.salt.is_some() { self.first - 1 } else { self.last };
        Damage::of(Harm::BegunAnew, name(self.kind, last.max(1), 0), 0, 0)
    }
}

/// What a segment says about itself, twice, in two sectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Header {
    pub kind: Kind,
    pub segment: u32,
    /// How often it was tidied. Odd generations have a name of their own.
    pub generation: u32,
    /// Where the segment before it ended when this one was begun. 0: that is not known, or there is none. Or
    /// [`BEGUN_ANEW`].
    pub previous_end: u32,
    pub salt: u64,
    /// The next statement's number when it was begun.
    pub next: Number,
    /// Where it ends, if it was tidied: it does not grow after that. 0: it does not say.
    pub end: u32,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut h = HEADER_MAGIC.to_vec();
        for n in [self.kind as u32, self.segment, self.generation, self.previous_end] {
            h.extend(n.to_le_bytes());
        }
        h.extend(self.salt.to_le_bytes());
        h.extend(self.next.to_le_bytes());
        h.extend(self.end.to_le_bytes());
        h.extend(crc32fast::hash(&h).to_le_bytes());
        debug_assert_eq!(h.len(), HEADER_LEN);
        let mut out = h.clone();
        out.resize(COPY, 0);
        out.extend(h);
        out.resize(HEADER as usize, 0);
        out
    }

    /// `Error::Newer`: it is sound, and its format has a higher number. The rest of it is not read then.
    fn decode(b: &[u8]) -> Result<Option<Header>> {
        let (Some(body), Some(crc)) = (b.get(..HEADER_LEN - 4), b.get(HEADER_LEN - 4..HEADER_LEN)) else {
            return Ok(None);
        };
        let magic = body.get(..HEADER_MAGIC.len()).unwrap_or_default();
        if crc != crc32fast::hash(body).to_le_bytes() {
            return Ok(None);
        }
        if magic == HEADER_MAGIC {
            return Ok(Header::fields(body));
        }
        // the same name with a higher number, as the numbers are one digit
        let newer = magic.starts_with(b"cegstor") && magic > &HEADER_MAGIC[..];
        if newer {
            Err(Error::Newer)
        } else {
            Ok(None)
        }
    }

    fn fields(body: &[u8]) -> Option<Header> {
        let mut r = Bytes(body.get(HEADER_MAGIC.len()..)?);
        let kind = match r.u32()? {
            0 => Kind::Statements,
            1 => Kind::Own,
            _ => return None,
        };
        let (segment, generation, previous_end) = (r.u32()?, r.u32()?, r.u32()?);
        let (salt, next, end) = (r.u64()?, r.u64()?, r.u32()?);
        Some(Header { kind, segment, generation, previous_end, salt, next, end })
    }

    pub fn read<F: File>(file: &F) -> Result<Option<Header>> {
        for _ in 0..2 {
            let mut b = vec![0; HEADER as usize];
            let n = file.read_at(&mut b, 0)?;
            b.truncate(n);
            for at in [0, COPY] {
                let found = Header::decode(b.get(at..).unwrap_or_default())?;
                if found.is_some() {
                    return Ok(found);
                }
            }
        }
        Ok(None)
    }
}

/// A record to be written.
pub(super) struct New<'a> {
    pub what: What,
    pub body: &'a [u8],
    /// Room to keep this much should the body be overwritten.
    pub reserve: usize,
}

/// What a record at a place turned out to be.
pub(super) enum Found {
    /// The one that was looked for.
    It(Head),
    /// A sound record, but another one, or a place that never was one.
    Other,
    /// Nothing any more: the file is lost, or its end.
    Gone,
    /// It was written over already. Whether that is safe nobody can say: the sync behind it may have failed.
    Blank,
    /// Nothing sound.
    Unsound,
}

/// The records of a commit, in order.
pub(super) type Records = Vec<(Head, Body)>;

/// How a chain was found.
pub(super) struct Opened {
    /// Where the index may go on: false if there is no such place.
    pub covers_ok: bool,
    /// What is gone, as far as the index or the other files say.
    pub lost: Vec<Damage>,
    /// Bytes after the last whole commit, now cut off.
    pub cut: u64,
    /// What was cut off may have been the confirmed record of an erasure, with one place damaged. Then it is there still, and so for
    /// the next: [`Opened::rest`].
    pub cut_erasure: bool,
    /// The same for the word that a segment was tidied.
    pub cut_tidying: bool,
    /// Where it lies, until it is said once more: only then it is cut off, by [`Chain::cut_rest`]. An open that is killed
    /// before that leaves it to the next one.
    pub rest: Option<Position>,
    /// The last commit, unless the index has it: what it asks for beside itself may not be done. If it cannot be read, the last erasure.
    pub last: Records,
    /// The files of a lost log that are left, each with its length.
    pub aside: Vec<Aside>,
}

pub(super) struct Chain<F: Files> {
    /// What the readers have too.
    pub shared: Arc<Shared<F>>,
    pub size: u32,
    pub first: u32,
    /// Where the files begin that are set aside, if there are any.
    lowest: Option<u32>,
    pub last: u32,
    pub len: u32,
    pub next: Number,
    /// The file that says how far it is confirmed. `None`: there was no room to make it.
    sure: Option<F::File>,
    /// The place that is written now, and how many words were written since a sync.
    turn: usize,
    waiting: u32,
    /// How many words could not be written since the last one that was.
    pub missed: u32,
    /// All its places say this.
    everywhere: Option<Position>,
    /// See [`Chain::append`].
    pub intact: bool,
    /// What was found behind the end stays there until an open has said it again: see [`Opened::rest`].
    pub has_rest: bool,
    /// What is confirmed does not end with a whole commit, as far as the open could read it. So it may not have done what the last one asks
    /// for. Whoever reads that one later and tells an index of it has to do it before: see [`Log::walk`](super::Log::walk).
    pub unread: bool,
}

/// All that only reads is there for the readers too.
impl<F: Files> std::ops::Deref for Chain<F> {
    type Target = Shared<F>;
    fn deref(&self) -> &Shared<F> {
        &self.shared
    }
}

/// How long a commit of these records is, if it is not too long.
pub(super) fn commit_len(new: &[New]) -> Result<u64> {
    let len = new.iter().map(|n| record::length(&n.what, n.body.len(), n.reserve) as u64).sum::<u64>() + END as u64;
    if len > MAX_COMMIT.into() {
        return Err(Error::Invalid("a commit of more than 1 GiB"));
    }
    Ok(len)
}

/// Open a file, making it if it is not there.
pub(super) fn make<F: Files>(files: &F, name: &str) -> Result<F::File> {
    files.open(name, true)?.ok_or(Error::Invalid("a file layer that makes no file"))
}

/// Sync. No room for that is no [`Error::Full`], which says that a change was refused and nothing is left of it: what a sync that failed
/// has left on the disk is not known.
fn sync<F: File>(file: &F) -> Result<()> {
    file.sync().map_err(|e| match e {
        Error::Full => Error::Io(std::io::ErrorKind::StorageFull.into()),
        e => e,
    })
}

/// Cut a file to nothing, safely, and delete it. The deletion itself may not outlive a power cut; an
/// empty file that comes back says nothing.
pub(super) fn remove<F: Files>(files: &F, name: &str) -> Result<()> {
    if let Some(f) = files.open(name, false)? {
        f.truncate(0)?;
        f.sync()?;
        drop(f);
        files.delete(name)?;
    }
    Ok(())
}

impl<F: Files> Chain<F> {
    pub fn end(&self) -> Position {
        Position { segment: self.last, offset: self.len }
    }

    /// Open a chain, of which the index covers what is before `covers`, and cut off what was never
    /// confirmed. `copy` is what a tidying was writing.
    ///
    /// Where nothing can be read of it, it is begun anew with this `salt`, behind the files that are there.
    pub fn open(
        files: Arc<F>,
        place: &Place,
        size: u32,
        salt: u64,
        covers: Position,
        copy: Option<(u32, u32)>,
        say: &mut dyn FnMut(&[Damage]) -> Result<()>,
    ) -> Result<(Self, Opened)> {
        let Place { kind, first, last, .. } = *place;
        // the notes that are lost are written again: this one here, and that of the newest segment below
        let mut lost = place.lost_notes(covers);
        // these were told already
        let notes = lost.len();
        if place.mend {
            with_room(&*files, &mut || write_first(&*files, kind, place.anew, place.lowest, first))?;
        }
        let covers_nothing = covers == Position::default();
        // Behind a lost log the salt is another one, also if the same is given again: else what is in its files could be
        // taken for this one's, with the numbers of the log that was lost.
        let new_salt = salt ^ u64::from(last).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut aside = place.aside.clone();
        let lowest = place.anew.then_some(place.lowest);
        let shared = Shared::new(files, kind, place.salt.unwrap_or(new_salt), Ends { first, last, len: HEADER }, copy);
        let sure = make(&*shared.files, SURE).ok();
        let shared = Arc::new(shared);
        let mut c = Chain {
            shared,
            size,
            first,
            lowest,
            last,
            len: HEADER,
            next: 1,
            sure,
            turn: 0,
            waiting: 0,
            missed: 0,
            everywhere: None,
            intact: false,
            has_rest: false,
            unread: false,
        };
        let sure = place.sure.iter().filter(|s| s.1 == c.salt).max_by_key(|s| s.2);
        // the one that says the most is written over last
        c.turn = sure.map_or(0, |s| (s.0 + 1) % SURE_PLACES);
        let noted = sure.map(|s| s.2);
        if place.salt.is_none() {
            let n = last.checked_add(1).ok_or(Error::Full)?;
            if last >= first {
                // This is all of it: once it is said that the log begins behind the lost one, no open takes those files for
                // its own, and none removes them.
                c.lowest = lowest.or(Some(first));
                aside.extend(left_of(&*c.files, kind, first..n)?);
                (c.first, c.last) = (n, last);
                c.set_first(n);
                with_room(&*c.files, &mut || write_first(&*c.files, kind, true, c.lowest.unwrap_or(first), n))?;
            }
            c.begin_at_open(n, if n > 1 { BEGUN_ANEW } else { 0 })?;
            // So a log that has no such word has lost it. In all three places: a word of the lost log says nothing of this one.
            c.vouch_safely()?;
            let opened = Opened {
                covers_ok: covers_nothing,
                lost,
                cut: 0,
                cut_erasure: false,
                cut_tidying: false,
                rest: None,
                last: vec![],
                aside,
            };
            return Ok((c, opened));
        }
        let covers_ok = covers_nothing || c.is_place(covers)?;
        let s = match c.segment(last) {
            // It is noted that there was one, and it is lost. The log goes on behind it, and the walk tells of it.
            Err(Error::Damaged { .. }) => {
                let n = last.checked_add(1).ok_or(Error::Full)?;
                c.next = c.next_after(n)?;
                c.begin_at_open(n, 0)?;
                c.unread = true;
                let (cut_erasure, cut_tidying) = (false, false);
                let last = c.last_erasure(if covers_ok { covers } else { Position::default() })?;
                let last = last.into_iter().collect();
                return Ok((c, Opened { covers_ok, lost, cut: 0, cut_erasure, cut_tidying, rest: None, last, aside }));
            }
            s => s?,
        };
        if covers.segment > last {
            lost.push(Damage::of(Harm::Segment, name(kind, covers.segment, 0), 0, 0));
        } else if covers.segment == last
            && covers.offset > s.size
            && !noted.is_some_and(|p| p.segment == last && p.offset > s.size)
        {
            let (file, at, len) = (s.name.clone(), s.size.into(), (covers.offset - s.size).into());
            lost.push(Damage::of(Harm::End, file, at, len));
        }

        // where to read from, and what is confirmed whatever is read there
        let here = covers_ok && covers.segment == last;
        let covered = if here && covers.offset > HEADER { c.end_before(&s, covers.offset)? } else { None };
        let from = if covered.is_some() { covers.offset } else { HEADER };
        let all = s.size.max(HEADER).next_multiple_of(ALIGN as u32);
        // The index may be gone, or behind; the log's own word says the same. If that is lost too, nobody can say that any of
        // this was not confirmed: all of it stays, and the walk tells what is damaged there.
        let sure = match noted {
            Some(p) if p.segment == last && s.header.is_none_or(|h| h.end == 0) => p.offset,
            Some(_) => HEADER,
            None => all,
        };
        // And what the index has seen was confirmed too, also if no sound end stands there. If it has seen more than there is, all of this was.
        let seen = match covers.segment.cmp(&last) {
            std::cmp::Ordering::Greater => all,
            std::cmp::Ordering::Equal if !c.is_inside_a_tidied(covers)? => covers.offset,
            _ => HEADER,
        };
        let sure = sure.max(seen);
        let floor = sure.min(all).max(HEADER);
        let seal = c.seal(last);
        let mut t = scan::tail(&s.file, seal, from, floor, s.size)?;
        if t.end < s.size || t.last.is_none() {
            // a wrong bit on the way here must not cost a commit that is there
            let again = scan::tail(&s.file, seal, from, floor, s.size)?;
            if again.end > t.end || t.last.is_none() {
                t = again;
            }
        }
        // more was confirmed than the word says: it did not arrive, for it waits for no sync
        if t.sure > t.end && t.sure <= s.size {
            t = scan::tail(&s.file, seal, from, t.sure, s.size)?;
        }
        c.len = t.end;
        // A segment without a sound header and with nothing whole in it had a sound one once, for that is synced
        // before anything is written behind it. So this is damage and no torn end: nothing is cut off, and the
        // log goes on in a new segment, so that the next open finds the same.
        // An index that has all of the file is enough, and nothing is cut off then. If there is more behind its place, a sound end has to stand
        // before that: what is cut off could be the last that proves the salt.
        let goes_on = here && (covered.is_some() || covers.offset == s.size);
        let ruin = s.header.is_none() && t.last.is_none() && (t.end == HEADER || !goes_on);
        if ruin {
            // all of it stays, so what it asks for is looked for in all of it
            c.len = s.size;
        }
        // The next number is after all that an open shows, in a whole commit or not, and after those that may have
        // been in what cannot be read: the index may have them, and others may remember them.
        let (next, dark) = if ruin { (t.next_of_all, t.all_dark) } else { (t.next, t.dark) };
        let next = next.max(covered.map_or(0, |(_, next)| next)).max(s.header.map_or(0, |h| h.next));
        c.next = if next == 0 { c.next_after(last)? } else { next };
        if kind == Kind::Statements {
            c.next = c.next.saturating_add(dark);
        }
        let cut = if ruin { 0 } else { s.size.saturating_sub(t.end) };
        let cut_erasure = cut > 0 && kind == Kind::Statements && c.is_like_an_erasure(&s, t.end)?;
        let cut_tidying = cut > 0 && kind == Kind::Statements && c.is_like_a_tidying(&s, t.end)?;
        // **No witness goes before its word is safe.** What is cut off here may be all that says that the commit before it was confirmed, and
        // that an index knew more is said by nothing else. So it is told first; then that commit is made safe, and the
        // word that it was confirmed; and then it is cut off.
        let mut news = lost.split_off(notes);
        if cut > 0 {
            news.push(Damage::of(Harm::Cut, s.name.clone(), t.end.into(), cut.into()));
        }
        if !news.is_empty() {
            say(&news)?;
        }
        news.retain(|d| d.kind != Harm::Cut);
        lost.extend(news);
        // A sync that failed may have left bytes that can be read and are not on the disk. Only the last
        // commit can be such, and none that the index has: write it once more.
        let mut found = vec![];
        let mut again = None;
        if let Some(start) = t.last {
            let b;
            (b, found) = c.commit(&s, start, t.end)?;
            // What has a mark was confirmed before that, so it needs no second writing. And no checksum says whether a mark was read right.
            let is_new = found.iter().all(|(h, _)| h.mark == Mark::Live);
            again = Some((start, if is_new { b } else { vec![] }));
        } else if t.end == HEADER {
            again = s.header.map(|_| (HEADER, vec![]));
        }
        if let Some((mut from, mut b)) = again {
            // a header that is damaged has nothing that could be lost, and stays as it is
            if let (HEADER, Some(h)) = (from, s.header) {
                let mut all = h.encode();
                all.append(&mut b);
                (from, b) = (0, all);
            }
            // a header of which only a part is there gets longer
            with_room(&*c.files, &mut || s.file.write_at(&b, from.into()))?;
            s.file.sync()?;
        }
        let mut rest = None;
        if cut > 0 {
            c.vouch_or_fail()?;
            let end = c.end();
            match cut_erasure || cut_tidying {
                true => (rest, c.has_rest) = (Some(end), true),
                false => c.cut_rest(end)?,
            }
        }
        // A cut may have come before the note was written, or a process was killed while it was. The second copy is
        // written once the first is safe, so where both say it one is.
        if place.newest != Some(last) || !place.both {
            with_room(&*c.files, &mut || c.note(last))?;
        }
        c.unread = ruin || t.last.is_none() && t.end > from;
        // A segment may have been begun for the second commit of a tidying: then the last one is in the
        // segment before.
        if t.last.is_none() && !here && t.end == HEADER && last > first {
            // a damaged one has no commit to finish; a look that failed is no answer
            let before = match c.segment(last - 1) {
                Err(Error::Damaged { .. }) => None,
                s => Some(s?),
            };
            c.unread |= before.is_none();
            if let Some(before) = before {
                // All of that one was confirmed. So what is whole before a damage there is not the last commit; and the index
                // has none of it, or it is not asked for again.
                let seen = covers_ok && covers.segment == before.number && covers.offset >= before.size;
                let from = if seen { before.size } else { HEADER };
                let t = scan::tail(&before.file, c.seal(before.number), from, before.size, before.size)?;
                match t.last {
                    Some(start) => found = c.commit(&before, start, t.end)?.1,
                    None => c.unread |= t.end > from,
                }
            }
        }
        if t.last.is_none() {
            found.extend(c.last_erasure(if covers_ok { covers } else { Position::default() })?);
        }
        c.publish();
        if ruin || sure > all {
            // the next segment says where this one ended, so every open finds what it has lost
            c.begin_at_open(last.checked_add(1).ok_or(Error::Full)?, sure.max(s.size))?;
        }
        // Also of what only the index knew: whoever opens this without it finds the same. Not once more where it was written and synced
        // before the cut: the log ends where it did then. A cut takes only what is behind that, and where something was cut off no segment is
        // begun: that is for a ruin, which stays as it is, and for a word that says more than the file has, and then nothing is behind it.
        if !c.is_noted() {
            if (0..SURE_PLACES).all(|i| place.sure.contains(&(i, c.salt, c.end()))) {
                // a sync that failed may have left words that can be read and are not on the disk: a sync alone does not mend that
                (0..SURE_PLACES).try_for_each(|i| c.vouch_at(i))?;
                c.everywhere = Some(c.end());
            }
            c.vouch_safely()?;
        }
        Ok((c, Opened { covers_ok, lost, cut: cut.into(), cut_erasure, cut_tidying, rest, last: found, aside }))
    }

    /// The last sound record of all behind `covers`, if it is an erasure. Its commit is not whole, or it would be the last one; and nothing says that it was
    /// done. An end is not asked, and neither is the word of a tidying, for an open may have written it once more: a walk sees it in the same way.
    fn last_erasure(&self, covers: Position) -> Result<Option<(Head, Body)>> {
        if self.kind != Kind::Statements {
            return Ok(None);
        }
        for n in (self.first.max(covers.segment)..=self.last).rev() {
            let s = match self.segment(n) {
                Err(Error::Damaged { .. }) => continue,
                s => s?,
            };
            let from = if n == covers.segment { covers.offset } else { HEADER };
            let mut scan = Scanner::new(&s.file, self.seal(n), from, if n == self.last { self.len } else { s.size });
            let mut last = None;
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(h, b) if !matches!(h.what, What::End { .. } | What::TidyDone { .. }) => {
                        last = Some((h, b))
                    }
                    _ => {}
                }
            }
            if last.is_some() {
                return Ok(last.filter(|(h, _)| h.what.is_erasure()));
            }
        }
        Ok(None)
    }

    /// Whether what begins here and does not count is a commit of one erasure in which something is damaged,
    /// and not only half written: its record is sound, or it is not and there are bytes in its place with a
    /// sound end behind it, or bytes that do not begin like anything else, for an open may have said it once more over the damaged one, and
    /// that write was torn. This may be wrong; it only says that a look is worth its time. After a kill in the middle of a statement it says no.
    fn is_like_an_erasure(&self, s: &Segment<F::File>, at: u32) -> Result<bool> {
        let mut scan = Scanner::new(&s.file, self.seal(s.number), at, s.size);
        match scan.next()? {
            Some(Item::Record(h, _)) => Ok(h.what.is_erasure()),
            Some(Item::Garbage { .. }) => {
                let mut b = [0; ALIGN];
                let n = s.file.read_at(&mut b, at.into())?;
                let end = scan.next()?;
                // or one of several voices, which an open has said once more
                let ends = matches!(&end, Some(Item::Record(h, _)) if h.what.is_erasure()
                    || matches!(h.what, What::End { start, records: 1, .. } if start == at));
                Ok(n == ALIGN && b != [0; ALIGN] && (ends || !record::begins_like_no_erasure(&b)))
            }
            None => Ok(false),
        }
    }

    /// Whether the word that a segment was tidied begins here, or its end is where it would be: one wrong bit
    /// leaves one of the two.
    fn is_like_a_tidying(&self, s: &Segment<F::File>, at: u32) -> Result<bool> {
        let word = What::TidyDone { segment: 0, generation: 0 };
        if self.head_at(s, at, FIXED + 16)?.is_some_and(|h| matches!(h.what, What::TidyDone { .. })) {
            return Ok(true);
        }
        let end = self.head_at(s, at.saturating_add(record::length(&word, 0, 0) as u32), END)?;
        Ok(end.is_some_and(|h| matches!(h.what, What::End { start, records: 1, .. } if start == at)))
    }

    /// The next number where neither the header nor a record of segment `n` says one: the ones before it say it.
    /// How long those were is not known without that header, so there may have been as many more as fit.
    fn next_after(&self, n: u32) -> Result<Number> {
        let mut dark = 0;
        for n in (self.first..n).rev().filter(|_| self.kind == Kind::Statements) {
            dark += u64::from(u32::MAX) / scan::SHORTEST;
            let s = match self.segment(n) {
                Err(Error::Damaged { .. }) => continue,
                s => s?,
            };
            let t = scan::tail(&s.file, self.seal(n), HEADER, s.size, s.size)?;
            if t.next > 0 {
                return Ok(t.next.saturating_add(dark));
            }
        }
        Ok(dark + 1)
    }

    /// The commit from `from` to `to`, which was found whole a moment ago: its bytes, and the records in them. Reads can go wrong once more, and
    /// what comes here is written back and done. So it is taken only if its checksums say so, and two reads in a row
    /// gave the same. Else this is an error, and the next open looks again: that there is nothing to do is never the answer.
    fn commit(&self, s: &Segment<F::File>, from: u32, to: u32) -> Result<(Vec<u8>, Records)> {
        let mut before = None;
        for _ in 0..4 {
            let mut b = vec![0; (to - from) as usize];
            let n = s.file.read_at(&mut b, from.into())?;
            b.truncate(n);
            if before.as_ref() == Some(&b) {
                if let Some(records) = self.records(s.number, from, &b).filter(|_| n == (to - from) as usize) {
                    return Ok((b, records));
                }
            }
            before = Some(b);
        }
        Err(Error::Damaged { file: s.name.clone(), at: from.into() })
    }

    /// The records in these bytes of a segment, if there is nothing else in them and each is sound, or was hurt after it was confirmed.
    fn records(&self, segment: u32, from: u32, bytes: &[u8]) -> Option<Records> {
        let (mut all, mut at) = (vec![], 0);
        while at < bytes.len() {
            let h = record::decode(self.seal(segment), from + at as u32, &bytes[at..])?;
            let end = at + h.at.len as usize;
            let body = h.body(bytes.get(at + h.head_len as usize..end)?);
            if h.what == What::Blank || body == Body::Damaged && h.mark != Mark::Unsound {
                return None;
            }
            all.push((h, body));
            at = end;
        }
        Some(all)
    }

    /// Where its commit begins and the next number, if a sound end record ends at `offset`.
    fn end_before(&self, s: &Segment<F::File>, offset: u32) -> Result<Option<(u32, Number)>> {
        let Some(at) = offset.checked_sub(END as u32) else { return Ok(None) };
        let head = self.head_at(s, at, END)?;
        Ok(head.and_then(|h| match h.what {
            What::End { start, next, .. } => Some((start, next)),
            _ => None,
        }))
    }

    /// Whether this place is inside a segment that was tidied. It is another file since an index covered a place in it, and no
    /// index that was here all the time is so old.
    pub fn is_inside_a_tidied(&self, p: Position) -> Result<bool> {
        if self.kind == Kind::Own || p.offset <= HEADER || p.segment < self.first || p.segment > self.last {
            return Ok(false);
        }
        match self.segment(p.segment) {
            Err(Error::Damaged { .. }) => Ok(false),
            s => Ok(s?.header.is_some_and(|h| h.generation > 0)),
        }
    }

    /// Whether whole commits end here, as far as it can be seen: the sound end of one, or nothing that can be read ends here or goes over
    /// this place. That something next to it is damaged is no reason to say no: an open writes over such places and cuts them off, and if it is
    /// stopped then, the next one would find that the index fits, and tell nothing of what this one had told.
    fn is_place(&self, p: Position) -> Result<bool> {
        if p.segment < self.first
            || p.segment > self.last
            || p.offset < HEADER
            || !p.offset.is_multiple_of(ALIGN as u32)
        {
            return Ok(false);
        }
        let s = match self.segment(p.segment) {
            Err(Error::Damaged { .. }) => return Ok(false),
            s => s?,
        };
        // no more than a header may be missing, and an open writes it again
        if p.offset == HEADER || p.offset > s.size || self.is_inside_a_tidied(p)? {
            return Ok(p.offset == HEADER);
        }
        if self.end_before(&s, p.offset)?.is_some() {
            return Ok(true);
        }
        // to the end of the file: where this one ends is not known yet
        let mut scan = Scanner::new(&s.file, self.seal(p.segment), HEADER, s.size);
        while let Some(i) = scan.next()? {
            if matches!(i, Item::Record(h, _) if h.at.offset < p.offset && h.at.offset + h.at.len >= p.offset) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The sound head at a place, reading at most `len` bytes, and a second time before giving up.
    fn head_at(&self, s: &Segment<F::File>, at: u32, len: usize) -> Result<Option<Head>> {
        for _ in 0..2 {
            let mut b = vec![0; len];
            let n = s.file.read_at(&mut b, at.into())?;
            b.truncate(n);
            if let Some(h) = record::decode(self.seal(s.number), at, &b) {
                return Ok(Some(h));
            }
        }
        Ok(None)
    }

    fn begin_at_open(&mut self, n: u32, previous_end: u32) -> Result<()> {
        let shared = self.shared.clone();
        with_room(&*shared.files, &mut || self.begin(n, previous_end))
    }

    /// Begin a segment: its header, by itself, so that a segment with more than a header had a whole one.
    fn begin(&mut self, n: u32, previous_end: u32) -> Result<()> {
        let name = name(self.kind, n, 0);
        let (kind, salt, next) = (self.kind, self.salt, self.next);
        let header = Header { kind, segment: n, generation: 0, previous_end, salt, next, end: 0 };
        // What is there can be the file of a process that was killed before its folder was synced. Only a file that is
        // made has a safe name when this returns.
        self.close(n);
        self.files.delete(&name)?;
        let file = make(&*self.files, &name)?;
        file.write_at(&header.encode(), 0)?;
        sync(&file)?;
        // it may have been looked at before it was one
        self.close(n);
        self.note(n)?;
        (self.last, self.len) = (n, HEADER);
        self.publish();
        Ok(())
    }

    fn note(&self, newest_one: u32) -> Result<()> {
        write_two(&*self.files, newest(self.kind), NEWEST_MAGIC, self.kind as u32, newest_one)
    }

    /// Write one commit and sync it. Where its records are.
    ///
    /// If there is no room, what arrived of it is cut off again, and if that succeeds `intact` says that the
    /// chain is as it was before: the log goes on then.
    pub fn append(&mut self, new: &[New]) -> Result<Vec<At>> {
        self.intact = false;
        let (last, len) = (self.last, self.len);
        let at = self.append_now(new);
        if matches!(at, Err(Error::Full)) {
            if self.last > last {
                // the segment that was begun for it goes too, or the log would end where no commit does
                self.close(self.last);
                (self.last, self.len) = (last, len);
                self.publish();
            }
            self.intact = self.back().is_ok();
        }
        at
    }

    /// All that was written so far is synced: readers may have it.
    fn publish(&self) {
        self.shared.publish(Ends { first: self.first, last: self.last, len: self.len });
    }

    /// Take back a write that did not fit: a commit's, or the header of the segment it was to be in.
    fn back(&self) -> Result<()> {
        let next = self.last.checked_add(1).map(|n| name(self.kind, n, 0));
        if let Some(next) = next {
            if self.files.open(&next, false)?.is_some() {
                // First, or it would be missed. Some file systems need room to write over it too.
                if read_newest(&*self.files, self.kind)?.0 != Some(self.last) {
                    self.note(self.last)?;
                }
                remove(&*self.files, &next)?;
            }
        }
        // while it is there it is what says that something is to be said again
        if self.has_rest {
            return Ok(());
        }
        self.cut_rest(self.end())
    }

    fn append_now(&mut self, new: &[New]) -> Result<Vec<At>> {
        let len = commit_len(new)?;
        // a commit larger than a segment gets one of its own
        if self.len > HEADER && u64::from(self.len) + len > self.size.into() {
            self.begin(self.last.checked_add(1).ok_or(Error::Full)?, self.len)?;
        }
        let (seal, start) = (self.seal(self.last), self.len);
        let mut b = Vec::with_capacity(len as usize);
        let mut next = self.next;
        let mut at = Vec::with_capacity(new.len());
        for n in new {
            let offset = start + b.len() as u32;
            at.push(record::encode(&mut b, seal, offset, &n.what, n.body, n.reserve));
            if let What::Statement { number, .. } = n.what {
                next = next.max(number.saturating_add(1));
            }
        }
        let end = What::End { start, records: new.len() as u32, next };
        let offset = start + b.len() as u32;
        record::encode(&mut b, seal, offset, &end, &[], 0);
        let s = self.segment(self.last)?;
        s.file.write_at(&b, start.into())?;
        sync(&s.file)?;
        self.len += b.len() as u32;
        self.next = next;
        self.vouch();
        self.publish();
        Ok(at)
    }

    /// Note that all up to the end is confirmed. This waits for a sync only now and then, so it costs nearly nothing. And
    /// it is no error if it cannot be written, for the commit is safe already.
    ///
    /// Two of the three places were synced and are left alone, the third is written until its turn is over: then what it
    /// says is written to one of the others too, both are synced, and the one that was left is the next.
    fn vouch(&mut self) {
        let mut done = self.vouch_at(self.turn);
        self.waiting += 1;
        if done.is_ok() && self.waiting >= SURE_EVERY {
            done = self.vouch_at((self.turn + 1) % SURE_PLACES).and_then(|()| self.vouch_is_safe());
            if done.is_ok() {
                (self.turn, self.waiting) = ((self.turn + 2) % SURE_PLACES, 0);
            }
        }
        self.missed = if done.is_ok() { 0 } else { self.missed.saturating_add(1) };
    }

    fn vouch_at(&self, place: usize) -> Result<()> {
        let (Some(f), end) = (&self.sure, self.end()) else { return Err(Error::Full) };
        let mut b = SURE_MAGIC.to_vec();
        for n in [self.kind as u32, end.segment, end.offset] {
            b.extend(n.to_le_bytes());
        }
        b.extend(self.salt.to_le_bytes());
        b.extend(crc32fast::hash(&b).to_le_bytes());
        f.write_at(&b, sure_at(self.kind, place))
    }

    /// Make the file for these words, if there was no room for it before.
    pub fn have_a_place(&mut self) {
        if self.sure.is_none() {
            self.sure = make(&*self.files, SURE).ok();
        }
    }

    /// What was noted last is safe when this returns.
    pub fn vouch_is_safe(&self) -> Result<()> {
        self.sure.as_ref().map_or(Ok(()), |f| f.sync())
    }

    /// Whether all three places say where it ends, and are safe.
    pub fn is_noted(&self) -> bool {
        self.everywhere == Some(self.end())
    }

    /// The same word in all three places: whichever is hurt later, the others say it too. In two calls, and with a sync
    /// after each, so that one is whole at any time; then [`Chain::is_everywhere`]. False: there is no room for it. The log
    /// can still be read on a full disk.
    pub fn vouch_everywhere(&self, last: bool) -> Result<bool> {
        let places = if last { 2..3 } else { 0..2 };
        for i in places.filter(|_| !self.is_noted()) {
            match self.vouch_at((self.turn + i) % SURE_PLACES) {
                Err(Error::Full) => return Ok(false),
                done => done?,
            }
        }
        Ok(true)
    }

    /// The word was written to `all` places, and the syncs are done.
    pub fn is_everywhere(&mut self, all: bool) {
        if all {
            (self.everywhere, self.waiting, self.missed) = (Some(self.end()), 0, 0);
        } else {
            self.missed = self.missed.saturating_add(1);
        }
    }

    fn vouch_safely(&mut self) -> Result<()> {
        if self.is_noted() {
            return self.vouch_is_safe();
        }
        let first = self.vouch_everywhere(false)?;
        self.vouch_is_safe()?;
        let last = self.vouch_everywhere(true)?;
        self.vouch_is_safe()?;
        self.is_everywhere(first && last);
        Ok(())
    }

    /// [`Chain::vouch_safely`], and an error if there is no room for it, also not in the reserve.
    fn vouch_or_fail(&mut self) -> Result<()> {
        let files = self.files.clone();
        with_room(&*files, &mut || {
            if self.sure.is_none() {
                self.sure = Some(make(&*files, SURE)?);
            }
            self.vouch_safely()?;
            if self.is_noted() {
                Ok(())
            } else {
                Err(Error::Full)
            }
        })
    }

    /// Cut off what is behind the last commit of a segment, which ended here or has got longer since.
    pub fn cut_rest(&self, end: Position) -> Result<()> {
        let len = if end.segment == self.last { self.len } else { end.offset };
        let s = self.segment(end.segment)?;
        s.file.truncate(len.into())?;
        s.file.sync()
    }

    /// What is at a place where `is` should be.
    pub fn look(&self, at: At, is: &dyn Fn(&What) -> bool) -> Result<Found> {
        if at.segment == 0 || at.segment > self.last {
            return Ok(Found::Other);
        }
        if at.segment < self.first {
            return Ok(Found::Gone);
        }
        let s = match self.segment(at.segment) {
            Err(Error::Damaged { .. }) => return Ok(Found::Gone),
            s => s?,
        };
        let (end, last) = (at.offset.saturating_add(at.len), self.end_of(&s)?);
        // In a segment that was tidied the place can be the one from before; `strayed` looks for that.
        let moved = self.kind == Kind::Statements && s.header.is_none_or(|h| h.generation > 0);
        // only a file that is not the last one can have lost its end since the index has seen it
        if end > last && (moved || at.segment == self.last)
            || at.offset < HEADER
            || !at.offset.is_multiple_of(ALIGN as u32)
        {
            return Ok(Found::Other);
        }
        if at.offset >= last {
            return Ok(Found::Gone);
        }
        let most = (at.len as usize).min(FIXED + 16 + record::MAX_KEY);
        Ok(match self.head_at(&s, at.offset, most)? {
            // its end is gone with the end of the file
            Some(h) if h.at.offset.saturating_add(h.at.len) > last && is(&h.what) => Found::Unsound,
            Some(h) if h.at == at && is(&h.what) => Found::It(h),
            // written over already, unless a cut left only the head of that, or its end is gone with the end of the file
            Some(h) if h.what == What::Blank => {
                let end = h.at.offset.saturating_add(h.at.len);
                match Scanner::new(&s.file, self.seal(at.segment), at.offset, end).next()? {
                    Some(Item::Garbage { hole: Hole::Blank, .. }) => Found::Blank,
                    _ => Found::Unsound,
                }
            }
            Some(_) => Found::Other,
            None => {
                // If a record or the end follows it is surely a record's place, but in a segment that was tidied it may be
                // that of another record by now. And if none follows, more is damaged here. So it may be overwritten if
                // nothing sound lies in it. The scan may read what was read wrong here: then it is there.
                let sure = end == last || end < last && self.head_at(&s, end, FIXED + 16 + record::MAX_KEY)?.is_some();
                if sure && !moved {
                    return Ok(Found::Unsound);
                }
                match self.lies_in(&s, HEADER, at.offset, end)? {
                    Some(h) if h.at == at && is(&h.what) => Found::It(h),
                    None if sure || !moved => Found::Unsound,
                    _ => Found::Other,
                }
            }
        })
    }

    /// The first sound record that lies in this place, also if it is only with a part of it. This reads the segment from `start` on.
    fn lies_in(&self, s: &Segment<F::File>, start: u32, from: u32, to: u32) -> Result<Option<Head>> {
        let mut scan = self.scan(s, start)?;
        while let Some(i) = scan.next()? {
            match i {
                Item::Record(h, _) if h.at.offset < to && h.at.offset + h.at.len > from => return Ok(Some(h)),
                Item::Record(h, _) if h.at.offset >= to => break,
                _ => {}
            }
        }
        Ok(None)
    }

    /// Write over what is no record (`holes`), and zeros over what is `left` of a text that was overwritten only half, and
    /// sync: no index has the place of the one, and none has the other as something to erase. So no erasure would reach
    /// it. What comes from another log, by its own header, is left alone: then this one's salt may be the wrong one.
    ///
    /// `Error::Damaged`: a sound record lies in a hole after all, and was read wrong a moment ago. It is not written over, and whoever is told of this walk does not
    /// have it. So this is no walk that ended: the next one reads it again.
    pub fn fill(&self, s: &Segment<F::File>, holes: &[(u32, u32)], left: &[(u32, u32)]) -> Result<()> {
        if holes.is_empty() && left.is_empty() || self.is_another_logs(s) {
            return Ok(());
        }
        for (from, to) in left {
            let _alone = self.alone();
            s.file.write_at(&vec![0; (to - from) as usize], (*from).into())?;
        }
        for (from, to) in holes {
            nothing_in(&mut self.scan(s, *from)?, &s.name, *to)?;
            self.blank(s, *from, to - from)?;
        }
        s.file.sync()
    }

    /// Whether this segment's file is of another log, by its own header.
    pub fn is_another_logs(&self, s: &Segment<F::File>) -> bool {
        s.header.is_some_and(|h| h.salt != self.salt)
    }

    /// Write over bytes in which nothing can be read, and say that it was done.
    fn blank(&self, s: &Segment<F::File>, from: u32, len: u32) -> Result<()> {
        let b = record::encode_blank(self.seal(s.number), from, len).unwrap_or_else(|| vec![0; len as usize]);
        let _alone = self.alone();
        s.file.write_at(&b, from.into())
    }

    /// Overwrite the bodies of records and sync. Readers wait for the writes of one record, not for the sync.
    /// Doing it twice is the same as once. `is` says of a target, by its place in the list, whether a record is that
    /// one: if not it is left alone. One without a sound head is overwritten whole, and one that was before is so once more.
    pub fn wipe<'a>(
        &self,
        targets: impl Iterator<Item = (At, &'a [u8])>,
        is: &dyn Fn(usize, &What) -> bool,
    ) -> Result<()> {
        let mut touched: Vec<Arc<Segment<F::File>>> = vec![];
        for (i, (at, kept)) in targets.enumerate() {
            let found = self.look(at, &|w| is(i, w))?;
            if matches!(found, Found::Other | Found::Gone) {
                continue;
            }
            let s = self.segment(at.segment)?;
            if let Found::It(h) = found {
                let kept = &kept[..kept.len().min(h.area())];
                let mut b = kept.to_vec();
                b.resize(h.area(), 0);
                let mark = record::mark(self.seal(at.segment), at.offset, kept);
                let _alone = self.alone();
                s.file.write_at(&b, u64::from(at.offset) + u64::from(h.head_len))?;
                s.file.write_at(&mark, u64::from(at.offset) + u64::from(MARK_AT))?;
            } else {
                let len = at.len.min(self.end_of(&s)?.saturating_sub(at.offset));
                self.blank(&s, at.offset, len)?;
            }
            if !touched.iter().any(|t| t.name == s.name) {
                touched.push(s);
            }
        }
        touched.iter().try_for_each(|s| s.file.sync())
    }

    /// Whether this one was begun anew, and nobody has said yet that this is judged.
    pub fn is_anew(&self) -> bool {
        self.lowest.is_some()
    }

    /// Remove the files that are set aside. That there are none is written down last, so if this is cut short the next
    /// one goes on.
    pub fn remove_aside(&mut self, aside: &[Aside]) -> Result<()> {
        for a in aside.iter().filter(|a| a.log == self.kind.which()) {
            remove(&*self.files, &a.file)?;
        }
        if self.lowest.is_some() && self.first > 1 {
            write_first(&*self.files, self.kind, false, self.first - 1, self.first)?;
        }
        self.lowest = None;
        Ok(())
    }

    /// Delete every segment before `first`. Nothing in them is needed any more, and the index has all of
    /// what took their place.
    ///
    /// `intact` after an error: there was no room to say so, and none of them is deleted. That is as if the power had gone just
    /// then, for whether the note arrived or not, all of them may go.
    pub fn drop_before(&mut self, first: u32) -> Result<()> {
        let noted =
            write_first(&*self.files, self.kind, self.lowest.is_some(), self.lowest.unwrap_or(self.first), first);
        self.intact = noted.is_err();
        noted?;
        self.set_first(first);
        for n in self.first..first {
            remove(&*self.files, &name(self.kind, n, 0))?;
        }
        self.first = first;
        Ok(())
    }
}

/// That no sound record begins before `to`, where this scan goes on: then what is there may be written over. `Error::Damaged`: one does, and it was read wrong a moment ago.
pub(super) fn nothing_in<F: crate::files::File>(scan: &mut Scanner<'_, F>, file: &str, to: u32) -> Result<()> {
    while let Some(item) = scan.next()? {
        match item {
            Item::Record(h, _) if h.at.offset < to => {
                return Err(Error::Damaged { file: file.to_owned(), at: h.at.offset.into() })
            }
            Item::Record(..) => break,
            Item::Garbage { from, .. } if from >= to => break,
            Item::Garbage { .. } => {}
        }
    }
    Ok(())
}

/// Which segment of a log is the first one, and the lowest number that may still be there. Once it is there, there was
/// more than one. The statements have it only if their log was begun anew behind one that was lost.
pub(super) fn first_note(kind: Kind) -> &'static str {
    match kind {
        Kind::Statements => "log-first",
        Kind::Own => "own-first",
    }
}

fn write_first<F: Files>(files: &F, kind: Kind, aside: bool, lowest: u32, first: u32) -> Result<()> {
    write_two(files, first_note(kind), if aside { ASIDE_MAGIC } else { FIRST_MAGIC }, lowest, first)
}

/// The first segment, the lowest number that may still be there, and whether files are set aside there.
fn read_note<F: Files>(files: &F, kind: Kind) -> Result<Option<(u32, u32, bool)>> {
    let f = files.open(first_note(kind), false)?;
    let read = |magic| read_two(f.as_ref(), magic, &|lowest, first| lowest > 0 && lowest < first);
    // While one is written over the other both may be sound, each in one copy. Then nothing goes by it yet, whichever counts.
    Ok(match read(ASIDE_MAGIC)?.0 {
        Some((first, lowest)) => Some((first, lowest, true)),
        None => read(FIRST_MAGIC)?.0.map(|(first, lowest)| (first, lowest, false)),
    })
}

/// Call this with each file that these segments can have.
fn each<F: Files>(
    files: &F,
    kind: Kind,
    segments: std::ops::Range<u32>,
    f: &mut dyn FnMut(String, F::File) -> Result<()>,
) -> Result<()> {
    for n in segments {
        for generation in 0..if kind == Kind::Statements { 2 } else { 1 } {
            let name = name(kind, n, generation);
            if let Some(file) = files.open(&name, false)? {
                f(name, file)?;
            }
        }
    }
    Ok(())
}

/// The files of these segments that have something in them.
fn left_of<F: Files>(files: &F, kind: Kind, segments: std::ops::Range<u32>) -> Result<Vec<Aside>> {
    let mut left = vec![];
    each(files, kind, segments, &mut |file, f| {
        let (log, bytes) = (kind.which(), f.size()?);
        if bytes > 0 {
            left.push(Aside { log, file, bytes });
        }
        Ok(())
    })?;
    Ok(left)
}

/// The number of the newest segment, noted outside the segments: how far the log goes, whatever is lost of it. A
/// file of its own for each log, so that one hurt costs one of them, and none of what the other notes say.
///
/// It is written after the header of that segment is safe and before anything is written behind it.
fn newest(kind: Kind) -> &'static str {
    match kind {
        Kind::Statements => "newest-log",
        Kind::Own => "newest-own",
    }
}

/// `Error::Newer` if the newest segment of one of the two logs is of a newer format. It has the highest number of
/// all. This writes nothing, and is asked before anything is written.
pub fn refuse_newer<F: Files>(files: &F) -> Result<()> {
    for kind in [Kind::Statements, Kind::Own] {
        // the note is written after the header, so it may be one behind
        let (mut last, gap) = match read_newest(files, kind)?.0 {
            Some(n) => (n.saturating_sub(1), 2),
            None => (read_note(files, kind)?.map_or(0, |(first, ..)| first - 1), GAP),
        };
        let mut n = last;
        while n < last.saturating_add(gap) {
            n += 1;
            if find(files, kind, n, None)?.is_some() {
                last = n;
            }
        }
    }
    Ok(())
}

/// Whether this says that there was such a log. The note follows a synced header, but where syncs are not kept the
/// note of a first open may arrive alone.
pub(super) fn is_said<F: Files>(files: &F, newest: Option<u32>) -> bool {
    newest.unwrap_or(0) > u32::from(files.durability() == Durability::BestEffort)
}

/// What is noted there, if there is a sound copy of it, and whether both copies say it.
pub(super) fn read_newest<F: Files>(files: &F, kind: Kind) -> Result<(Option<u32>, bool)> {
    let f = files.open(newest(kind), false)?;
    let (found, both) = read_two(f.as_ref(), NEWEST_MAGIC, &|a, n| a == kind as u32 && n > 0)?;
    Ok((found.map(|(n, _)| n), both))
}

/// How far each log was confirmed: see "Up to where it is confirmed" in the log's own words.
pub(super) const SURE: &str = "confirmed";
const SURE_MAGIC: [u8; 8] = *b"cegsures";
const SURE_LEN: usize = 32;
const SURE_PLACES: usize = 3;
/// So many words wait for one sync. After a power cut the word is behind by fewer commits than this.
const SURE_EVERY: u32 = 32;

/// One word of how far a log was confirmed: in which of the places, of a log with which salt, and how far.
type Sure = (usize, u64, Position);

fn read_sure<F: Files>(files: &F, kind: Kind) -> Result<Vec<Sure>> {
    let mut found = vec![];
    let Some(f) = files.open(SURE, false)? else { return Ok(found) };
    for i in (0..SURE_PLACES).chain(0..SURE_PLACES) {
        let mut b = [0; SURE_LEN];
        let n = f.read_at(&mut b, sure_at(kind, i))?;
        let mut r = Bytes(b.get(..n).unwrap_or_default());
        let mut word = || {
            let is = r.array()? == SURE_MAGIC && r.u32()? == kind as u32;
            let (segment, offset, salt, crc) = (r.u32()?, r.u32()?, r.u64()?, r.u32()?);
            let is = is && crc == crc32fast::hash(&b[..SURE_LEN - 4]) && segment > 0 && offset >= HEADER;
            is.then_some((i, salt, Position { segment, offset }))
        };
        found.extend(word().filter(|w| !found.contains(w)));
    }
    Ok(found)
}

fn sure_at(kind: Kind, place: usize) -> u64 {
    ((kind as usize * SURE_PLACES + place) * COPY) as u64
}

/// Two numbers with a checksum, twice, in two sectors.
fn write_two<F: Files>(files: &F, name: &str, magic: [u8; 8], a: u32, b: u32) -> Result<()> {
    let mut out = magic.to_vec();
    out.extend(a.to_le_bytes());
    out.extend(b.to_le_bytes());
    out.extend(crc32fast::hash(&out).to_le_bytes());
    let f = make(files, name)?;
    // One after the other: one of them is whole at any time. In a file that is not so long yet the second place comes first: so if
    // there is no room, that is before anything is said, and an open on a full disk can always write the other copy again.
    let second = COPY as u64;
    for at in if f.size()? < second + out.len() as u64 { [second, 0] } else { [0, second] } {
        f.write_at(&out, at)?;
        sync(&f)?;
    }
    Ok(())
}

/// The second number and the first, from the copy that says the most; and whether the other one says the same.
fn read_two<F: File>(f: Option<&F>, magic: [u8; 8], sound: &dyn Fn(u32, u32) -> bool) -> Result<Two> {
    let mut slots = [None; 2];
    for i in [0, 1, 0, 1] {
        let Some(f) = f else { break };
        let mut b = [0; 20];
        let n = f.read_at(&mut b, (i * COPY) as u64)?;
        let mut r = Bytes(b.get(..n).unwrap_or_default());
        let mut slot = || {
            let is = r.array()? == magic;
            let (x, y, crc) = (r.u32()?, r.u32()?, r.u32()?);
            (is && crc == crc32fast::hash(&b[..16]) && sound(x, y)).then_some((y, x))
        };
        let found = slot();
        slots.iter_mut().skip(i).take(1).for_each(|s| *s = (*s).max(found));
    }
    let [a, b] = slots;
    Ok((a.max(b), a == b))
}
type Two = (Option<(u32, u32)>, bool);

/// Where a log begins, by its note or by what is there.
struct First {
    first: u32,
    lowest: u32,
    /// It was not known, and what is there tells.
    mend: bool,
    aside: Vec<Aside>,
    /// See [`Place::anew`].
    anew: bool,
}

/// The first segment of a log. Of those before it the ones that were given up are deleted (again: a deletion may not
/// have outlived a power cut); the files of a lost log stay. The two differ in their headers: that of a segment that
/// was given up is sound, and a log is lost only if none of its headers is.
fn read_first<F: Files>(files: &F, kind: Kind, hint: u32, newest: Option<u32>, new: bool) -> Result<First> {
    let sound = |n: u32| Ok::<_, Error>(find(files, kind, n, None)?.and_then(|s| s.header));
    let Some((first, lowest, aside)) = read_note(files, kind)? else {
        // Nothing is deleted before both copies are safe. So if the first segment of all is there, no copy was ever
        // needed; and a log that is new has none.
        let one = First { first: 1, lowest: 1, mend: false, aside: vec![], anew: false };
        if new || sound(1)?.is_some() {
            return Ok(one);
        }
        // It is lost or damaged: what is there tells. The first segment of a log that was begun anew says so itself.
        let most = newest.map_or(if kind == Kind::Own { 1 << 16 } else { hint.saturating_add(GAP) }, |n| {
            n.max(hint).saturating_add(GAP)
        });
        let (mut first, mut lowest) = (0, 0);
        for n in 1..=most {
            let Some(s) = find(files, kind, n, None)? else { continue };
            lowest = if lowest == 0 { n } else { lowest };
            match s.header {
                Some(h) if h.previous_end == BEGUN_ANEW => first = n,
                // the facts can have lost that segment to a tidying since
                Some(_) if kind == Kind::Own && first == 0 => first = n,
                _ => {}
            }
        }
        if kind == Kind::Statements && first == 0 {
            return Ok(one);
        }
        // none of the facts' headers is sound
        first = if first == 0 { lowest.max(1) } else { first };
        // One before that may have lost its header alone: if a record in it is sound with this log's salt, or if nothing is
        // missing between the two. A lost log has another salt, and what was tidied away lay between.
        let begins = sound(first)?;
        if !begins.is_some_and(|h| h.previous_end == BEGUN_ANEW) {
            for n in (lowest.max(1)..first).rev() {
                let Some(s) = find(files, kind, n, None)? else { continue };
                let seal = Seal { salt: begins.map_or(0, |h| h.salt), segment: n };
                let mut scan = Scanner::new(&s.file, seal, HEADER, s.size);
                let mut is_ours = n + 1 == first;
                while let (false, Some(item)) = (is_ours, scan.next()?) {
                    is_ours = matches!(item, Item::Record(..));
                }
                first = if is_ours { n } else { first };
            }
        }
        let aside = left_of(files, kind, lowest.max(1)..first)?;
        let anew = !aside.is_empty() || begins.is_some_and(|h| h.previous_end == BEGUN_ANEW);
        let lowest = if aside.is_empty() { first.saturating_sub(1).max(1) } else { lowest };
        return Ok(First { first, lowest, mend: first > 1, aside, anew });
    };
    let mut safe = false;
    each(files, kind, lowest..first, &mut |name, f| {
        if aside && f.size()? > 0 && (kind == Kind::Statements || Header::read(&f)?.is_none()) {
            return Ok(());
        }
        // some systems delete no file that is open
        drop(f);
        // A process that ended may have written the note and not synced it, or its sync failed. A sync alone does not
        // bring to the disk what a failed one has left. So it is written again, before anything goes on its word.
        if !std::mem::replace(&mut safe, true) {
            with_room(files, &mut || write_first(files, kind, aside, lowest, first))?;
        }
        remove(files, &name)
    })?;
    Ok(First { first, lowest, mend: false, aside: left_of(files, kind, lowest..first)?, anew: aside })
}
