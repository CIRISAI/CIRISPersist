//! One record: its bytes, and nothing about files. The format is written down in `mod.rs`.
use crate::types::{At, Id, Number, Reading, Rule, Space};

/// Every record begins at a multiple of this.
pub(super) const ALIGN: usize = 8;
/// The part of a head every kind has.
pub(super) const FIXED: usize = 40;
/// The longest key of a fact.
pub(super) const MAX_KEY: usize = 4096;
const MAGIC: u8 = 0xCE;

/// The beginning of a statement or of the word of a tidying, by the first two bytes alone: what else stands in the log of the statements is an
/// erasure, or it cannot be read.
pub fn begins_like_no_erasure(b: &[u8]) -> bool {
    matches!(b, [MAGIC, 1 | 6, ..])
}
const BODY_CRC: std::ops::Range<usize> = 16..20;
const CRC: std::ops::Range<usize> = 20..24;
const MARK: std::ops::Range<usize> = 24..40;
/// Where the mark is in a record.
pub(super) const MARK_AT: u32 = 24;
/// An end record's whole length.
pub(super) const END: usize = FIXED + 16;

/// Which bytes a checksum of a head stands for: the same bytes elsewhere are not a record.
#[derive(Clone, Copy, Debug)]
pub(super) struct Seal {
    pub salt: u64,
    pub segment: u32,
}

/// What a record says, without its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum What {
    Statement {
        number: Number,
        first_held: u64,
        statement: Id,
        row: Id,
    },
    Put {
        space: Space,
        key: Vec<u8>,
        old: Option<At>,
    },
    Delete {
        space: Space,
        key: Vec<u8>,
        old: Option<At>,
    },
    Erase {
        row: Id,
    },
    /// The same for one statement, while the others of its row stay.
    EraseVoice {
        number: Number,
        row: Id,
    },
    TidyDone {
        segment: u32,
        generation: u32,
    },
    End {
        start: u32,
        records: u32,
        next: Number,
    },
    /// Nothing can be read here any more, and this was written over it: see [`encode_blank`].
    Blank,
    /// A sound record of a kind that this program does not know: a newer one wrote it. It is no garbage.
    Other(u8),
}

/// The one part of a record that changes after it was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mark {
    /// Never overwritten.
    Live,
    /// The body is overwritten; its first `len` bytes are what is kept of it.
    Erased { len: u32, crc: u32 },
    /// Neither: half written, or damaged.
    Unsound,
}

/// A record's head that matched its checksum.
#[derive(Clone, Debug)]
pub(super) struct Head {
    pub what: What,
    pub at: At,
    pub head_len: u32,
    pub body_len: u32,
    pub body_crc: u32,
    pub mark: Mark,
}

/// What is behind a head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Body {
    /// As it was written.
    Whole(Vec<u8>),
    /// Overwritten; what is kept of it, unless that is damaged.
    Erased(Option<Vec<u8>>),
    /// It does not match its checksum.
    Damaged,
}

/// Reads numbers from bytes and never past their end.
pub(super) struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|b| b[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }
    pub fn at(&mut self) -> Option<At> {
        Some(At { segment: self.u32()?, offset: self.u32()?, len: self.u32()? })
    }
}

pub(super) fn push_at(out: &mut Vec<u8>, at: At) {
    for n in [at.segment, at.offset, at.len] {
        out.extend(n.to_le_bytes());
    }
}

fn padded(n: usize) -> usize {
    n.next_multiple_of(ALIGN)
}

impl What {
    fn kind(&self) -> u8 {
        match self {
            What::Statement { .. } => 1,
            What::Put { .. } => 2,
            What::Delete { .. } => 3,
            What::Erase { .. } => 4,
            What::EraseVoice { .. } => 5,
            What::TidyDone { .. } => 6,
            What::End { .. } => 7,
            What::Blank => 8,
            What::Other(kind) => *kind,
        }
    }

    fn fields_len(&self) -> usize {
        match self {
            What::Statement { .. } => 80,
            What::Put { key, .. } | What::Delete { key, .. } => 16 + key.len(),
            What::Erase { .. } => 32,
            What::EraseVoice { .. } => 40,
            What::TidyDone { .. } => 8,
            What::End { .. } => 16,
            What::Blank | What::Other(_) => 0,
        }
    }

    fn push_fields(&self, out: &mut Vec<u8>) {
        match self {
            What::Statement { number, first_held, statement, row } => {
                out.extend(number.to_le_bytes());
                out.extend(first_held.to_le_bytes());
                out.extend(statement);
                out.extend(row);
            }
            What::Put { space, key, old } | What::Delete { space, key, old } => {
                out.extend(space.to_le_bytes());
                out.extend((key.len() as u16).to_le_bytes());
                push_at(out, old.unwrap_or(At { segment: 0, offset: 0, len: 0 }));
                out.extend(key);
            }
            What::Erase { row } => out.extend(row),
            What::EraseVoice { number, row } => {
                out.extend(number.to_le_bytes());
                out.extend(row);
            }
            What::TidyDone { segment, generation } => {
                out.extend(segment.to_le_bytes());
                out.extend(generation.to_le_bytes());
            }
            What::Blank | What::Other(_) => {}
            What::End { start, records, next } => {
                out.extend(start.to_le_bytes());
                out.extend(records.to_le_bytes());
                out.extend(next.to_le_bytes());
            }
        }
    }

    /// Whether this is an erasure, of a row or of one voice.
    pub fn is_erasure(&self) -> bool {
        matches!(self, What::Erase { .. } | What::EraseVoice { .. })
    }

    /// The number of a statement.
    pub fn number(&self) -> Option<Number> {
        match self {
            What::Statement { number, .. } => Some(*number),
            _ => None,
        }
    }

    /// Whether this erasure is of that statement.
    pub fn erases(&self, statement: &What) -> bool {
        match (self, statement) {
            (What::Erase { row }, What::Statement { row: of, .. }) => of == row,
            (What::EraseVoice { number, .. }, What::Statement { number: n, .. }) => n == number,
            _ => false,
        }
    }

    fn read(kind: u8, fields: &[u8]) -> Option<What> {
        let mut b = Bytes(fields);
        Some(match kind {
            1 => What::Statement { number: b.u64()?, first_held: b.u64()?, statement: b.array()?, row: b.array()? },
            2 | 3 => {
                let (space, len) = (b.u16()?, b.u16()?);
                let old = Some(b.at()?).filter(|at| at.segment > 0);
                let key = b.take(len.into())?.to_vec();
                match kind {
                    2 => What::Put { space, key, old },
                    _ => What::Delete { space, key, old },
                }
            }
            4 => What::Erase { row: b.array()? },
            5 => What::EraseVoice { number: b.u64()?, row: b.array()? },
            6 => What::TidyDone { segment: b.u32()?, generation: b.u32()? },
            7 => What::End { start: b.u32()?, records: b.u32()?, next: b.u64()? },
            8 => What::Blank,
            _ => What::Other(kind),
        })
    }
}

fn head_crc(seal: Seal, offset: u32, head: &[u8]) -> u32 {
    let mut c = crc32fast::Hasher::new();
    c.update(&seal.salt.to_le_bytes());
    c.update(&seal.segment.to_le_bytes());
    c.update(&offset.to_le_bytes());
    c.update(head.get(..CRC.start).unwrap_or_default());
    c.update(head.get(MARK.end..).unwrap_or_default());
    c.finalize()
}

fn mark_crc(seal: Seal, offset: u32, mark: &[u8]) -> u32 {
    let mut c = crc32fast::Hasher::new();
    c.update(b"mark");
    c.update(&seal.salt.to_le_bytes());
    c.update(&seal.segment.to_le_bytes());
    c.update(&offset.to_le_bytes());
    c.update(mark);
    c.finalize()
}

/// The mark of an overwritten body, of which `kept` is there.
pub(super) fn mark(seal: Seal, offset: u32, kept: &[u8]) -> [u8; 16] {
    let mut m = [0; 16];
    m[0] = 1;
    m[4..8].copy_from_slice(&(kept.len() as u32).to_le_bytes());
    m[8..12].copy_from_slice(&crc32fast::hash(kept).to_le_bytes());
    let crc = mark_crc(seal, offset, &m[..12]);
    m[12..].copy_from_slice(&crc.to_le_bytes());
    m
}

fn read_mark(seal: Seal, offset: u32, m: &[u8]) -> Option<Mark> {
    if m.iter().all(|b| *b == 0) {
        return Some(Mark::Live);
    }
    let mut b = Bytes(m);
    let (state, len, crc, own) = (b.u32()?, b.u32()?, b.u32()?, b.u32()?);
    let sound = state == 1 && own == mark_crc(seal, offset, m.get(..12)?);
    Some(if sound { Mark::Erased { len, crc } } else { Mark::Unsound })
}

/// A record's whole length, with room for `reserve` bytes should its body be overwritten.
pub(super) fn length(what: &What, body: usize, reserve: usize) -> usize {
    padded(FIXED + what.fields_len()) + padded(body.max(reserve))
}

/// Append one record to `out`, where `offset` is its first byte in the segment.
pub(super) fn encode(out: &mut Vec<u8>, seal: Seal, offset: u32, what: &What, body: &[u8], reserve: usize) -> At {
    let s = out.len();
    let head = padded(FIXED + what.fields_len());
    let len = length(what, body.len(), reserve);
    out.extend([MAGIC, what.kind(), 0, 0]);
    out.extend((len as u32).to_le_bytes());
    out.extend((head as u32).to_le_bytes());
    out.extend((body.len() as u32).to_le_bytes());
    out.extend(crc32fast::hash(body).to_le_bytes());
    out.extend([0; 4 + 16]);
    what.push_fields(out);
    out.resize(s + head, 0);
    let crc = head_crc(seal, offset, &out[s..]);
    out[s + CRC.start..s + CRC.end].copy_from_slice(&crc.to_le_bytes());
    out.extend(body);
    out.resize(s + len, 0);
    At { segment: seal.segment, offset, len: len as u32 }
}

/// What is written over `len` bytes in which nothing can be read: zeros, behind a head that says that the log did it. Zeros
/// without that head are none of its doing: something else took what was there. `None`: too short for a head.
pub(super) fn encode_blank(seal: Seal, offset: u32, len: u32) -> Option<Vec<u8>> {
    let body = vec![0; (len as usize).checked_sub(FIXED).filter(|n| n % ALIGN == 0)?];
    let mut out = Vec::with_capacity(len as usize);
    encode(&mut out, seal, offset, &What::Blank, &body, 0);
    Some(out)
}

/// Append a record whose body is overwritten already, with what is kept of it.
pub(super) fn encode_erased(out: &mut Vec<u8>, seal: Seal, offset: u32, what: &What, kept: &[u8]) -> At {
    let s = out.len();
    let at = encode(out, seal, offset, what, &[], kept.len());
    // a checksum no body of 0 bytes has: should the mark be damaged, this is not a statement of 0 bytes
    out[s + BODY_CRC.start..s + BODY_CRC.end].copy_from_slice(&u32::MAX.to_le_bytes());
    let crc = head_crc(seal, offset, &out[s..s + padded(FIXED + what.fields_len())]);
    out[s + CRC.start..s + CRC.end].copy_from_slice(&crc.to_le_bytes());
    out[s + MARK.start..s + MARK.end].copy_from_slice(&mark(seal, offset, kept));
    let body = s + padded(FIXED + what.fields_len());
    out[body..body + kept.len()].copy_from_slice(kept);
    at
}

/// How long the head is that may begin here. Nothing is checked yet but that it can be one.
pub(super) fn head_len(b: &[u8]) -> Option<usize> {
    let mut b = Bytes(b.get(..FIXED)?);
    let (magic, kind, _) = (b.u8()?, b.u8()?, b.u16()?);
    let (len, head) = (b.u32()? as usize, b.u32()? as usize);
    let sane = magic == MAGIC && kind > 0 && len % ALIGN == 0 && head % ALIGN == 0;
    (sane && (FIXED..=FIXED + 16 + MAX_KEY).contains(&head) && head <= len).then_some(head)
}

/// The head at `offset`, if its checksum says that it was written there.
pub(super) fn decode(seal: Seal, offset: u32, b: &[u8]) -> Option<Head> {
    let h = b.get(..head_len(b)?)?;
    let mut r = Bytes(h);
    let (_, kind, _) = (r.u8()?, r.u8()?, r.u16()?);
    let (len, head, body_len, body_crc, crc) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?);
    if crc != head_crc(seal, offset, h) || body_len > len.checked_sub(head)? {
        return None;
    }
    let what = What::read(kind, h.get(FIXED..)?)?;
    let mark = read_mark(seal, offset, h.get(MARK)?)?;
    Some(Head { what, at: At { segment: seal.segment, offset, len }, head_len: head, body_len, body_crc, mark })
}

impl Head {
    /// How many bytes follow the head.
    pub fn area(&self) -> usize {
        self.at.len.saturating_sub(self.head_len) as usize
    }

    /// Where text may be left in the bytes after the head: the body was overwritten, by its mark, and there is more
    /// than what is kept of it. A power cut can leave the mark alone. `(from, to)` in the file.
    pub fn left(&self, area: &[u8]) -> Option<(u32, u32)> {
        let Mark::Erased { len, .. } = self.mark else { return None };
        // what is kept and cannot be read may be the old text too
        let kept = if self.body(area) == Body::Erased(None) { 0 } else { len };
        let rest = area.get(kept as usize..)?;
        let from = self.at.offset + self.head_len;
        rest.iter().any(|b| *b != 0).then_some((from + kept, from + area.len() as u32))
    }

    /// What the bytes after the head are.
    pub fn body(&self, area: &[u8]) -> Body {
        let part = |len: u32, crc: u32| area.get(..len as usize).filter(|b| crc32fast::hash(b) == crc);
        match self.mark {
            Mark::Erased { len, crc } => Body::Erased(part(len, crc).map(<[u8]>::to_vec)),
            // Also if the body is whole: half of a mark can arrive before the zeros over the body do, and be a single bit.
            // So nobody can say that this was not overwritten, and it is not served. Records of other kinds never are.
            Mark::Unsound if matches!(self.what, What::Statement { .. } | What::Put { .. }) => Body::Damaged,
            Mark::Live | Mark::Unsound => match part(self.body_len, self.body_crc) {
                Some(b) if area.len() == self.area() => Body::Whole(b.to_vec()),
                _ => Body::Damaged,
            },
        }
    }
}

impl Body {
    /// What is kept of a statement with this body when it is erased. `None`: that cannot be read any more.
    pub fn kept(&self, room: usize, rule: &dyn Rule) -> Option<Vec<u8>> {
        match self {
            Body::Whole(b) => Some(encode_reading_in(&rule.read(b), room)),
            // once more: a cut may have left its mark and not all of the zeros
            Body::Erased(kept) => kept.clone(),
            Body::Damaged => None,
        }
    }
}

/// What is kept of an erased statement where nobody can say any more what was read from it. It is no reading, so every walk says that something is
/// damaged there.
pub(super) const NOT_KNOWN: &[u8] = &[0xFF];

/// What is kept of an erased statement: what the rule read from it, so that the row keeps its place in
/// every list also when the index is made again. An empty reading is no bytes at all.
pub(super) fn encode_reading(r: &Reading) -> Vec<u8> {
    if *r == Reading::default() {
        return vec![];
    }
    let mut out = vec![u8::from(r.room.is_some())];
    let (room, family) = r.room.unwrap_or_default();
    out.extend(room);
    out.extend(family.to_le_bytes());
    out.extend((r.keys.len() as u32).to_le_bytes());
    r.keys.iter().for_each(|k| out.extend(k));
    out.extend((r.names.len() as u32).to_le_bytes());
    r.names.iter().for_each(|n| out.extend(n));
    out
}

/// The same within `room` bytes: names go first, then keys. Only a later rule that reads more from a
/// short statement than the one it was put with can need this.
pub(super) fn encode_reading_in(r: &Reading, room: usize) -> Vec<u8> {
    let whole = encode_reading(r);
    if whole.len() <= room {
        return whole;
    }
    let Some(left) = room.checked_sub(1 + 16 + 2 + 4 + 4) else { return vec![] };
    let keys = r.keys.len().min(left / 16);
    let names = r.names.len().min((left - keys * 16) / 32);
    encode_reading(&Reading {
        names: r.names[..names].to_vec(),
        keys: r.keys[..keys].to_vec(),
        room: r.room,
        ..Reading::default()
    })
}

pub(super) fn decode_reading(b: &[u8]) -> Option<Reading> {
    if b.is_empty() {
        return Some(Reading::default());
    }
    let mut b = Bytes(b);
    let there = b.u8()? == 1;
    let room = (b.array()?, b.u16()?);
    let n = b.u32()?;
    // `collect` into an Option does not reserve, so a wrong count costs nothing
    let keys = (0..n).map(|_| b.array()).collect::<Option<Vec<_>>>()?;
    let n = b.u32()?;
    let names = (0..n).map(|_| b.array()).collect::<Option<Vec<_>>>()?;
    Some(Reading { names, keys, room: there.then_some(room), ..Reading::default() })
}

/// One statement an erasure overwrites.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target {
    pub at: At,
    pub kept: Vec<u8>,
}

pub(super) fn encode_targets(targets: &[Target]) -> Vec<u8> {
    let mut out = (targets.len() as u32).to_le_bytes().to_vec();
    for t in targets {
        push_at(&mut out, t.at);
        out.extend((t.kept.len() as u32).to_le_bytes());
        out.extend(&t.kept);
    }
    out
}

pub(super) fn decode_targets(b: &[u8]) -> Option<Vec<Target>> {
    let mut b = Bytes(b);
    let n = b.u32()?;
    (0..n)
        .map(|_| {
            let (at, len) = (b.at()?, b.u32()?);
            Some(Target { at, kept: b.take(len as usize)?.to_vec() })
        })
        .collect()
}
