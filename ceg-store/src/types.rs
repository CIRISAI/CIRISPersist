//! What the parts say to each other.

/// A hash of 32 bytes: a statement's id, a row's id, a piece of bytes' name.
pub type Id = [u8; 32];

/// A key the Kernel names. The store compares keys and nothing else: it never reads one.
/// The caller makes it (a tag for the kind of key, then a hash), 16 bytes as in the sketch.
pub type Key = [u8; 16];

/// A row's number in order of arrival, from 1. It stands for the row everywhere in the index,
/// 8 bytes in place of 32. Numbers are never used again; an erased row keeps its number.
pub type Number = u64;

/// Where a record is in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct At {
    /// The segment's number, from 1.
    pub segment: u32,
    /// The record's first byte in the segment.
    pub offset: u32,
    /// The record's whole length.
    pub len: u32,
}

/// A position in the log: everything before it is whole commits. The index says which position it
/// covers, and after a power cut that is some earlier position, never a later one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    /// The segment's number, from 1; 0 before the first record.
    pub segment: u32,
    /// The first byte after the last whole commit in that segment.
    pub offset: u32,
}

/// What the caller gives with a statement to keep. The store checks no signature and no hash:
/// it trusts `statement` and `row` as given, which is the caller's (Persist's and the Kernel's) work.
#[derive(Clone, Copy, Debug)]
pub struct Put<'a> {
    /// The statement's id: the hash of these bytes.
    pub statement: Id,
    /// The row it is a voice of. A row signed by several people is several statements.
    pub row: Id,
    /// When this device first held it: a fact of this device, and a number the caller gives. The store keeps it
    /// and gives it back; it does not read or compare it, and does not know its unit.
    pub first_held: u64,
    /// The statement, byte for byte as it came.
    pub bytes: &'a [u8],
}

/// What a statement says about itself, by the Kernel's rule. Names and keys are not in the log:
/// a new rule makes the index again and leaves the log alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// The rows this one names.
    pub names: Vec<Id>,
    /// The keys it is under.
    pub keys: Vec<Key>,
    /// Keys under which the index gives rows in order of their id, page by page, and not in order of arrival. A key
    /// may be here and in `keys`; each place costs an entry. The index holds no text of a statement, for what an
    /// erasure takes away must be in no file: so there is no order by a text here. An erased statement is in none
    /// of these lists, so the log need not keep them for it.
    pub by_row: Vec<Key>,
    /// The room it belongs to and its family there, if any: for "all rows of a room in these families".
    pub room: Option<(Key, u16)>,
}

/// The Kernel's rule, as the store sees it: from a statement's bytes to what it names and its keys.
/// A function of the statement alone, so that the index can be made again from the log.
pub trait Rule: Send + Sync {
    /// The rule's version. The index is thrown away and made again when it changes.
    fn version(&self) -> u64;
    /// Read one statement. Bytes the rule cannot read give an empty reading, never an error:
    /// the row is still kept and found by id.
    fn read(&self, statement: &[u8]) -> Reading;
}

/// Nobody's rule: it reads nothing in a statement.
pub(crate) struct NoRule;

impl Rule for NoRule {
    fn version(&self) -> u64 {
        0
    }
    fn read(&self, _: &[u8]) -> Reading {
        Reading::default()
    }
}

/// One live record of the log, as the index is told of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its number in order of arrival. The log keeps it with the record, so that an index made again
    /// from the log gives every row the number it had, also where a damaged record is left out: numbers
    /// always rise from entry to entry, but one may be missing.
    pub number: Number,
    /// The statement's id.
    pub statement: Id,
    /// The row's id.
    pub row: Id,
    /// When it was first held, as the caller gave it.
    pub first_held: u64,
    /// Where it is.
    pub at: At,
    /// What the rule read from it.
    pub reading: Reading,
}

/// What the index holds for a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// The row's number in order of arrival.
    pub number: Number,
    /// The statement's id.
    pub statement: Id,
    /// The row's id.
    pub row: Id,
    /// When it was first held, as the caller gave it.
    pub first_held: u64,
    /// Where it is in the log.
    pub at: At,
    /// Its row was erased: it keeps its number and its places, and there is no text to read.
    pub erased: bool,
}

/// A space of this device's own facts: keys, sealed state, encrypted groups, a halt's latch.
/// The caller numbers its spaces; the store only keeps them apart.
pub type Space = u16;
